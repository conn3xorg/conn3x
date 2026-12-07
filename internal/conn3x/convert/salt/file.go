// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package salt

import (
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"
	"golang.org/x/text/unicode/norm"
	"gopkg.in/yaml.v3"
)

// What each file state is read from in Salt 3008.6's salt/states/file.py.
// An argument named here gets its own answer from fileState; any other
// stays for review.
var fileArgs = map[string]map[string]bool{
	"managed": set("source", "source_hash", "contents", "contents_newline", "contents_pillar", "contents_grains", "template",
		"user", "group", "mode", "makedirs", "dir_mode", "replace", "create", "backup", "follow_symlinks", "skip_verify",
		"allow_empty", "show_changes", "keep_source"),
	"directory": set("user", "group", "mode", "dir_mode", "file_mode", "makedirs", "recurse", "clean", "follow_symlinks", "force", "allow_symlink"),
	"absent":    {},
}

func set(keys ...string) map[string]bool {
	m := map[string]bool{}
	for _, k := range keys {
		m[k] = true
	}
	return m
}

// filePath checks a path as the file states take it: absolute once
// os.path.expanduser has run, which depends on the user Salt runs as.
func filePath(fun, p string) string {
	switch {
	case strings.HasPrefix(p, "~"):
		return fmt.Sprintf("has the path %s, which Salt expands for the user it runs as; write it out in full", p)
	case !strings.HasPrefix(p, "/"):
		return fmt.Sprintf("has the path %s, which isn't absolute, and Salt refuses it", p)
	case fun == "absent" && p == "/":
		return "removes /, which Salt refuses"
	}
	return ""
}

func null(n *yaml.Node) bool { return n == nil || n.Tag == "!!null" }

// flag reads a boolean argument, def when it isn't set.
func flag(d *decl, k string, def bool) (bool, string) {
	n := d.get(k)
	if null(n) {
		return def, ""
	}
	b, ok := boolOf(n)
	if !ok {
		return false, fmt.Sprintf("sets %s to %s, which the converter reads only as True or False", k, n.Value)
	}
	return b, ""
}

var octalMode = regexp.MustCompile(`^[0-7]{4}$`)

// saltMode reads a mode as Salt does. Its YAML loader drops the leading
// zeros of an int (construct_scalar in salt/utils/yamlloader.py), so 0644
// and 644 are both 644, and normalize_mode in salt/utils/files.py turns 0o
// into 0, strips quotes and zeros, and pads to four digits.
func saltMode(n *yaml.Node) (string, bool) {
	if n == nil || n.Kind != yaml.ScalarNode || n.Tag != "!!int" && n.Tag != "!!str" {
		return "", false
	}
	m := strings.ReplaceAll(n.Value, "0o", "0")
	m = fmt.Sprintf("%04s", strings.TrimLeft(strings.Trim(strings.Trim(m, `"`), `'`), "0"))
	return m, octalMode.MatchString(m)
}

// modeArg adds the mode n gives, or the note for none, where a step sets def
// and Salt leaves an existing file's mode.
func modeArg(s *step, k string, n *yaml.Node, what, def string) (string, string) {
	if null(n) {
		s.notes = append(s.notes, fmt.Sprintf("Set mode if this %s isn't meant to be %s. The state set none, so Salt left a %s that was already there as it was; this step sets %s.", what, def, what, def))
		return "", ""
	}
	if v, ok := text1(n); ok && strings.EqualFold(v, "keep") {
		return "", "sets mode: keep, which copies the mode the source has in the state tree; write the mode out in octal"
	}
	m, ok := saltMode(n)
	if !ok {
		return "", fmt.Sprintf("sets %s to %s, which isn't an octal mode the converter reads as Salt does", k, n.Value)
	}
	s.attrs = append(s.attrs, [2]any{"mode", cty.StringVal(m)})
	return m, ""
}

// owners adds user as owner, and group.
func owners(d *decl, s *step) string {
	for _, k := range [][2]string{{"user", "owner"}, {"group", "group"}} {
		n := d.get(k[0])
		if null(n) {
			continue
		}
		v, ok := text1(n)
		if !ok || v == "" {
			return fmt.Sprintf("sets %s to %s, which isn't a name Salt's YAML reads as text; quote it", k[0], n.Value)
		}
		s.attrs = append(s.attrs, [2]any{k[1], cty.StringVal(v)})
	}
	return ""
}

// makedirs checks makedirs: True, where Salt creates the missing parents
// with the state's user and group, and dirMode, while a step creates them
// with mkdir -p, as root and 0755 under the usual umask.
func makedirs(d *decl, dirMode string) string {
	mk, why := flag(d, "makedirs", false)
	if why != "" || !mk {
		return why
	}
	if !null(d.get("user")) || !null(d.get("group")) || dirMode != "" && dirMode != "0755" {
		return "sets makedirs, so Salt gives the parent directories it creates the state's user, group and a mode from its own; a step creates them as root with mkdir -p, so add a directory step for each"
	}
	return ""
}

// fileState translates the arguments of file.managed, file.directory and
// file.absent into s.
func (t *tree) fileState(d *decl, s *step) string {
	switch d.fun {
	case "absent":
		// salt.modules.file.remove takes a file, a link or a whole tree.
		s.attrs = append(s.attrs, [2]any{"state", cty.StringVal("absent")})
		s.notes = append(s.notes, "Salt removes whatever is at the path, even a directory and everything in it. This step removes a file and stops with an error at anything else: make it a directory step if that's what's there.")
		return ""
	case "directory":
		return directoryState(d, s)
	}
	return t.managedState(d, s)
}

func (t *tree) managedState(d *decl, s *step) string {
	for _, f := range []struct {
		k        string
		def, bad bool
		why      string
	}{
		{"replace", true, false, "sets replace: False, so Salt leaves the content of a file that's already there; a file step replaces it on every apply"},
		{"create", true, false, "sets create: False, so Salt manages the file only once it exists; a file step creates it"},
		{"skip_verify", false, true, "sets skip_verify, so Salt keeps a download whatever its hash; a download step keeps only one whose SHA-256 matches"},
	} {
		b, why := flag(d, f.k, f.def)
		switch {
		case why != "":
			return why
		case b == f.bad:
			return f.why
		}
	}
	// config.backup_mode reads an empty or false backup as the minion's
	// default, which is none.
	if n := d.get("backup"); !null(n) && n.Value != "" {
		if b, ok := boolOf(n); !ok || b {
			return "sets backup, so Salt keeps the old file in the minion's cache; a file step's backup keeps it beside the file"
		}
	}
	if n := d.get("template"); !null(n) {
		if scalarIs(n, "jinja") {
			return "renders its file with Jinja (template: jinja), which becomes a template step in a later version of the converter"
		}
		return fmt.Sprintf("renders its file with the %s template engine, which Conn3x has no form for", n.Value)
	}
	src, contents := d.get("source"), d.get("contents")
	var why string
	switch {
	case !null(d.get("contents_pillar")):
		return "reads its contents from pillar (contents_pillar), which becomes host data in a later version of the converter"
	case !null(d.get("contents_grains")):
		return "reads its contents from a grain (contents_grains), which Conn3x has no form for"
	case !null(src) && !null(contents):
		return "sets both source and contents, which Salt refuses"
	case !null(src):
		why = t.source(d, s, src)
	case !null(contents):
		why = contentsArg(d, s, contents)
	default:
		return "has neither source nor contents, so Salt creates the file empty when it's missing and leaves the content of one that's there; a file step manages the content"
	}
	if why != "" {
		return why
	}
	mode, why := modeArg(s, "mode", d.get("mode"), "file", "0644")
	if why != "" {
		return why
	}
	// manage_file in salt/modules/file.py makes dir_mode, when unset, from
	// mode with an execute bit added to each digit that isn't 0.
	dirMode := ""
	if n := d.get("dir_mode"); !null(n) {
		var ok bool
		if dirMode, ok = saltMode(n); !ok {
			return fmt.Sprintf("sets dir_mode to %s, which isn't an octal mode the converter reads as Salt does", n.Value)
		}
	} else if mode != "" {
		b := []byte(mode[1:])
		for i, c := range b {
			if c != '0' {
				b[i] = c | 1
			}
		}
		dirMode = "0" + string(b)
	}
	if why := makedirs(d, dirMode); why != "" {
		return why
	}
	follow, why := flag(d, "follow_symlinks", true)
	if why != "" {
		return why
	}
	if follow {
		s.notes = append(s.notes, "If the path is a link on the host, Salt writes to the file it points to, and this step replaces the link with a file. Give the step the link's target if the path is a link.")
	}
	return owners(d, s)
}

// source reads one source: a file in the state tree, or a download.
func (t *tree) source(d *decl, s *step, n *yaml.Node) string {
	if n.Kind == yaml.SequenceNode {
		return "lists fallback sources, and a step takes one"
	}
	src, ok := text1(n)
	switch {
	case !ok:
		return "has a source Salt's YAML reads as something other than text; quote it"
	case strings.HasPrefix(src, "salt://"):
		return t.treeSource(s, src)
	case strings.HasPrefix(src, "http://"), strings.HasPrefix(src, "https://"):
		return download(d, s, src)
	}
	return fmt.Sprintf("copies %s; only a salt:// source in the state tree, or an http or https one with a SHA-256 source_hash, converts", src)
}

// treeSource reads a salt:// source from the state tree into the files the
// circuit is written with, and reads it back with file(). The file server
// copies the bytes as they are, so text file() would change can't go.
func (t *tree) treeSource(s *step, src string) string {
	rel := strings.TrimPrefix(src, "salt://")
	switch {
	case strings.Contains(rel, "?"):
		return fmt.Sprintf("copies %s, whose query, such as saltenv, picks another environment; the converter reads only the state tree it's given", src)
	case rel == "" || path.IsAbs(rel) || path.Clean(rel) != rel || rel == ".." || strings.HasPrefix(rel, "../"):
		return fmt.Sprintf("copies %s, which isn't a plain path in the state tree", src)
	}
	p := filepath.Join(t.dir, filepath.FromSlash(rel))
	if st, err := os.Stat(p); err != nil || !st.Mode().IsRegular() {
		return fmt.Sprintf("copies %s, which isn't a file in the state tree", src)
	}
	b, err := os.ReadFile(p)
	switch {
	case err != nil:
		return fmt.Sprintf("copies %s, which can't be read: %s", src, err)
	case !utf8.Valid(b):
		return fmt.Sprintf("copies %s, which isn't UTF-8 text, the only kind file() reads", src)
	case !norm.NFC.IsNormal(b):
		return fmt.Sprintf("copies %s, which %s", src, notNFC)
	}
	out := "files/" + rel
	s.files = map[string][]byte{out: b}
	s.attrs = append(s.attrs, [2]any{"content", ident1(`file("${path.module}/` + quoted(out) + `")`)})
	return ""
}

const notNFC = "has text that isn't in Unicode NFC, such as e followed by U+0301, which OpenTofu would write composed, as U+00E9, where Salt writes it as given; compose it and convert again"

func quoted(s string) string {
	q := string(hclwrite.TokensForValue(cty.StringVal(s)).Bytes())
	return q[1 : len(q)-1]
}

var hexDigits = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// download makes an http or https source a download step, which needs the
// SHA-256 that get_source_sum in salt/modules/file.py reads from
// source_hash: 64 hex digits, alone or after sha256=.
func download(d *decl, s *step, src string) string {
	u, err := url.Parse(src)
	switch {
	case err != nil || u.Host == "":
		return fmt.Sprintf("has the source %s, which isn't a URL the converter can read", src)
	case u.User != nil:
		return "has a login in its source URL, and a download step refuses one, since the URL is in the plan and state; give the host a netrc file instead"
	}
	n := d.get("source_hash")
	if null(n) {
		return "downloads its source without a source_hash, and a download step keeps only a file whose SHA-256 it's given"
	}
	h, ok := text1(n)
	if !ok {
		return "has a source_hash Salt's YAML reads as something other than text; quote it"
	}
	if typ, sum, ok := strings.Cut(h, "="); ok {
		if strings.TrimSpace(typ) != "sha256" {
			h = ""
		} else {
			h = strings.TrimSpace(sum)
		}
	}
	if !hexDigits.MatchString(h) {
		return "has a source_hash that isn't a SHA-256, such as another hash or a file of them, and a download step checks SHA-256"
	}
	s.block, s.nameKey = "download", "dest"
	s.attrs = append(s.attrs, [2]any{"url", cty.StringVal(src)}, [2]any{"sha256", cty.StringVal(strings.ToLower(h))})
	return ""
}

// contentsArg writes contents as Salt's managed state does: each string
// split at the line boundaries of Python's str.splitlines, every line ended
// with a newline, and with contents_newline: False the newlines at the end
// taken off.
func contentsArg(d *decl, s *step, n *yaml.Node) string {
	var parts []string
	switch n.Kind {
	case yaml.ScalarNode:
		v, ok := text1(n)
		if !ok {
			return "has contents Salt's YAML reads as something other than text; quote them"
		}
		parts = append(parts, v)
	case yaml.SequenceNode:
		if len(n.Content) == 0 {
			return "has an empty list of contents, which Salt refuses"
		}
		for _, c := range n.Content {
			v, ok := text1(c)
			if !ok {
				return "has contents Salt's YAML reads as something other than text; quote them"
			}
			parts = append(parts, v)
		}
	default:
		return "has contents that aren't text or a list of text"
	}
	var b strings.Builder
	for _, p := range parts {
		for _, l := range splitlines(p) {
			b.WriteString(l + "\n")
		}
	}
	c := b.String()
	newline, why := flag(d, "contents_newline", true)
	if why != "" {
		return why
	}
	if !newline {
		c = strings.TrimRight(strings.TrimRight(c, "\n"), "\r")
	}
	empty, why := flag(d, "allow_empty", true)
	switch {
	case why != "":
		return why
	case !empty && n.Kind == yaml.ScalarNode && n.Value == "":
		return "sets allow_empty: False with empty contents, which Salt refuses"
	case !norm.NFC.IsNormalString(c):
		return "has contents with " + strings.TrimPrefix(notNFC, "has ")
	}
	s.attrs = append(s.attrs, [2]any{"content", cty.StringVal(c)})
	return ""
}

// splitlines splits s as Python's str.splitlines does.
func splitlines(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch r {
		case '\r', '\n', '\v', '\f', '\x1c', '\x1d', '\x1e', '\u0085', '\u2028', '\u2029':
			out = append(out, s[start:i])
			if r == '\r' && strings.HasPrefix(s[i+1:], "\n") {
				n++
			}
			start = i + n
		}
		i += n
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

func directoryState(d *decl, s *step) string {
	for _, f := range []struct {
		k, why string
		def    bool
	}{
		{"clean", "sets clean, so Salt deletes everything in the directory that no state manages; a directory step leaves what's in it", false},
		{"force", "sets force, so Salt deletes a file or link in the directory's way; a directory step stops with an error", false},
		{"follow_symlinks", "sets follow_symlinks, and a directory step never follows a link", false},
		{"allow_symlink", "", true},
	} {
		b, why := flag(d, f.k, f.def)
		switch {
		case why != "":
			return why
		case b != f.def && f.why != "":
			return f.why
		}
	}
	// A dir_mode that's set wins over mode, as in the state.
	n := d.get("dir_mode")
	if null(n) {
		n = d.get("mode")
	}
	mode, why := modeArg(s, "mode", n, "directory", "0755")
	if why != "" {
		return why
	}
	if why := makedirs(d, mode); why != "" {
		return why
	}
	if why := owners(d, s); why != "" {
		return why
	}
	// file_mode only counts with mode in recurse, which stays for review.
	n = d.get("recurse")
	if null(n) {
		return ""
	}
	if n.Kind != yaml.SequenceNode {
		return "sets recurse to something other than a list, such as [user, group]"
	}
	in := map[string]bool{}
	for _, c := range n.Content {
		v, _ := text1(c)
		switch v {
		case "user", "group", "silent":
			in[v] = true
		case "mode":
			return "recurses with mode, which Salt gives files as file_mode and directories as dir_mode; a directory step's recurse takes one symbolic mode for both"
		case "ignore_files", "ignore_dirs":
			return "recurses with " + v + ", and a directory step's recurse changes files and directories alike"
		default:
			return fmt.Sprintf("recurses with %s, which Salt refuses", show(c))
		}
	}
	for _, k := range []string{"user", "group"} {
		switch given := !null(d.get(k)); {
		case in[k] && !given:
			return fmt.Sprintf("recurses with %s without setting %s, which Salt refuses", k, k)
		case !in[k] && given && (in["user"] || in["group"]):
			return fmt.Sprintf("sets %s without recursing with it, and a directory step's recurse gives everything under it the owner and group it's given", k)
		}
	}
	if in["user"] || in["group"] {
		s.attrs = append(s.attrs, [2]any{"recurse", cty.True})
	}
	return ""
}
