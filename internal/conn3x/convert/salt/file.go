// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package salt

import (
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"regexp/syntax"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"
	"golang.org/x/text/unicode/norm"
	"gopkg.in/yaml.v3"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"github.com/opentofu/opentofu/internal/conn3x/modules/edit"
)

// What each file state is read from in Salt 3008.6's salt/states/file.py.
// An argument named here gets its own answer from fileState; any other
// stays for review.
var fileArgs = map[string]map[string]bool{
	"managed": set("source", "source_hash", "contents", "contents_newline", "contents_pillar", "contents_grains", "template", "context", "defaults",
		"user", "group", "mode", "makedirs", "dir_mode", "replace", "create", "backup", "follow_symlinks", "skip_verify",
		"allow_empty", "show_changes", "keep_source"),
	"directory": set("user", "group", "mode", "dir_mode", "file_mode", "makedirs", "recurse", "clean", "follow_symlinks", "force", "allow_symlink"),
	"absent":    {},
	"replace": set("pattern", "repl", "count", "flags", "bufsize", "append_if_not_found", "prepend_if_not_found",
		"not_found_content", "backup", "show_changes", "ignore_if_missing", "backslash_literal", "encoding"),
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

// fileState translates the arguments of file.managed, file.directory,
// file.absent and file.replace into s.
func (t *tree) fileState(d *decl, s *step) string {
	switch d.fun {
	case "absent":
		// salt.modules.file.remove takes a file, a link or a whole tree.
		s.attrs = append(s.attrs, [2]any{"state", cty.StringVal("absent")})
		s.notes = append(s.notes, "Salt removes whatever is at the path, even a directory and everything in it. This step removes a file and stops with an error at anything else: make it a directory step if that's what's there.")
		return ""
	case "directory":
		return directoryState(d, s)
	case "replace":
		return replaceState(d, s)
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
	if n := d.get("template"); !null(n) && !scalarIs(n, "jinja") {
		return fmt.Sprintf("renders its file with the %s template engine, which Conn3x has no form for", n.Value)
	}
	src, contents := d.get("source"), d.get("contents")
	var why string
	switch {
	case !null(d.get("template")):
		why = t.templateState(d, s)
	case !null(d.get("contents_pillar")):
		return "reads its contents from pillar (contents_pillar), which becomes host data in a later version of the converter"
	case !null(d.get("contents_grains")):
		return "reads its contents from a grain (contents_grains), which Conn3x has no form for"
	case !null(src) && !null(contents):
		return "sets both source and contents, which Salt refuses"
	case !null(src):
		why = t.source(d, s, src)
	case !null(contents) && secretIn(contents):
		return "has contents that look like they hold a secret, such as a private key; move the secret out of the state"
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
	case strings.HasPrefix(src, "salt://") && convert.SecretURL(src):
		// treeFile's reasons quote the source.
		return "has a secret in its source's query or fragment, such as a token"
	case strings.HasPrefix(src, "salt://"):
		return t.treeSource(s, src)
	case strings.HasPrefix(src, "http://"), strings.HasPrefix(src, "https://"):
		return download(d, s, src)
	case convert.SecretValue.MatchString(src):
		return "has a source that looks like it holds a secret, such as a password in its URL"
	}
	// Not quoted: HTTPS://h/a?sig=x is none of these, and its query may be a secret.
	return "copies a source that isn't salt:// or http(s); only a salt:// source in the state tree, or an http or https one with a SHA-256 source_hash, converts"
}

// treeSource reads a salt:// source from the state tree into the files the
// circuit is written with, and reads it back with file(). The file server
// copies the bytes as they are, so text file() would change can't go.
func (t *tree) treeSource(s *step, src string) string {
	rel, b, why := t.treeFile(src, "copies")
	if why != "" {
		return why
	}
	if convert.LooksSecret(string(b)) {
		return fmt.Sprintf("copies %s, which looks like it holds a secret, such as a password or a private key; a step would copy it into the circuit, its plan and state", src)
	}
	out := "files/" + rel
	// The tree's own files/, where a repository key is saved, isn't doubled,
	// unless the path without it is in the tree too and would land there.
	if r, ok := strings.CutPrefix(rel, "files/"); ok {
		if _, err := os.Lstat(filepath.Join(t.dir, filepath.FromSlash(r))); errors.Is(err, fs.ErrNotExist) {
			out = rel
		}
	}
	s.files = map[string][]byte{out: b}
	s.attrs = append(s.attrs, [2]any{"content", ident1(`file("${path.module}/` + quoted(out) + `")`)})
	return ""
}

// treeFile reads a salt:// source from the state tree, as UTF-8 text in
// NFC, which file() and templatefile read; verb says what the state does
// with it.
func (t *tree) treeFile(src, verb string) (string, []byte, string) {
	rel := strings.TrimPrefix(src, "salt://")
	switch {
	case strings.Contains(rel, "?"):
		return "", nil, fmt.Sprintf("%s %s, whose query, such as saltenv, picks another environment; the converter reads only the state tree it's given", verb, src)
	case rel == "" || path.IsAbs(rel) || path.Clean(rel) != rel || rel == ".." || strings.HasPrefix(rel, "../"):
		return "", nil, fmt.Sprintf("%s %s, which isn't a plain path in the state tree", verb, src)
	}
	b, err := readRegular(filepath.Join(t.dir, filepath.FromSlash(rel)), rel, t.dir, maxSLS)
	var nr notRead
	switch {
	case errors.As(err, &nr):
		return "", nil, fmt.Sprintf("%s %s, which %s", verb, src, nr.why)
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
		return "", nil, fmt.Sprintf("%s %s, which isn't a file in the state tree", verb, src)
	case err != nil:
		return "", nil, fmt.Sprintf("%s %s, which can't be read: %s", verb, src, err)
	case !utf8.Valid(b):
		return "", nil, fmt.Sprintf("%s %s, which isn't UTF-8 text, the only kind %s reads", verb, src, map[string]string{"copies": "file()", "renders": "templatefile"}[verb])
	case !norm.NFC.IsNormal(b):
		return "", nil, fmt.Sprintf("%s %s, which %s", verb, src, notNFC)
	}
	return rel, b, ""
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
	case convert.SecretURL(src):
		return "has a secret in its source URL's query or fragment, such as a token or a signed URL's signature, and a download step would keep the URL in the plan and state; give the host the file another way, or fetch it with a credential the host already has"
	case (err != nil || u.Host == "") && convert.SecretValue.MatchString(src):
		return "has a source that looks like it holds a secret, such as a password in its URL"
	case err != nil || u.Host == "":
		return fmt.Sprintf("has the source %s, which isn't a URL the converter can read", src)
	case u.User != nil:
		return "has a login in its source URL, and a download step refuses one, since the URL is in the plan and state; give the host a netrc file instead"
	case convert.LooksSecret(src):
		return "has a source that looks like it holds a secret, such as a token in its URL, and a download step would keep the URL in the plan and state"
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

// lineState says why a file.line stays for review: _set_line in Salt
// 3008.6's salt/modules/file.py edits in no mode the way a line step does.
func lineState(d *decl) string {
	mode, _ := text1(d.get("mode"))
	mode = strings.ToLower(mode)
	anchor := !null(d.get("before")) || !null(d.get("after"))
	switch {
	case null(d.get("mode")):
		return "has no mode, which Salt refuses"
	case mode == "delete":
		return "deletes only the lines equal to the first line match finds, one kind of line each run; a line step deletes every line its regexp matches"
	case mode == "replace":
		return "replaces the first line match finds, and adds nothing when none does; a line step replaces the last, and adds the line when none matches"
	case mode == "insert" && !null(d.get("location")):
		return "inserts the line at location again on every run, without looking for it; a line step adds it once"
	case mode == "insert" && !null(d.get("before")) && !null(d.get("after")):
		return "inserts the line before the line before matches again on every run, without looking for it; a line step adds it once"
	case (mode == "insert" || mode == "ensure") && anchor:
		return "looks for the line only beside the line before or after matches, and indents it to match that line; a line step looks for it in the whole file"
	case mode == "insert" || mode == "ensure":
		return "has mode " + mode + " without before or after, which Salt refuses"
	}
	return fmt.Sprintf("has mode %s, which Salt refuses", show(d.get("mode")))
}

// replaceState translates file.replace, which runs re.subn over the file's
// bytes in salt/modules/file.py's replace, into a replace step.
func replaceState(d *decl, s *step) string {
	for _, f := range []struct{ k, why string }{
		{"append_if_not_found", "sets append_if_not_found, so Salt adds a line when pattern finds nothing; a replace step only replaces"},
		{"prepend_if_not_found", "sets prepend_if_not_found, so Salt adds a line when pattern finds nothing; a replace step only replaces"},
		{"ignore_if_missing", "sets ignore_if_missing, so Salt passes over a missing file; a replace step fails on one"},
	} {
		b, why := flag(d, f.k, false)
		switch {
		case why != "":
			return why
		case b:
			return f.why
		}
	}
	literal, why := flag(d, "backslash_literal", false)
	if why != "" {
		return why
	}
	pattern, ok := text1(d.get("pattern"))
	if !ok {
		return "has no pattern, or one Salt's YAML reads as something other than text; quote it"
	}
	repl, ok := text1(d.get("repl"))
	if !ok {
		return "has no repl, or one Salt's YAML reads as something other than text; quote it"
	}
	// An argument given as null reaches Salt as None, which count, flags
	// and bufsize can't be.
	if n := d.get("count"); n != nil && !intIs(n, "0") {
		return "sets count, which Salt reads as how many matches to replace; a replace step replaces every one"
	}
	if !multilineOnly(d.get("flags")) {
		return "sets flags other than MULTILINE, Salt's default and the only one a replace step matches with"
	}
	// bufsize sets how Salt buffers the file, which it maps whole either way.
	if n := d.get("bufsize"); n != nil && !intIs(n, "1") && !scalarIs(n, "file") {
		return "sets bufsize to something other than 1 or file, which the converter doesn't read"
	}
	if !null(d.get("encoding")) {
		return "sets encoding, so Salt matches text rather than bytes, which the converter doesn't prove the same"
	}
	if pattern == repl {
		return "has the same pattern and repl, so Salt never writes the file; a replace step writes what repl expands to"
	}
	if why := convert.UnprovableRegexp("pattern", pattern); why != "" {
		return why
	}
	if why := bytesRegexp(pattern); why != "" {
		return why
	}
	if literal {
		repl = strings.ReplaceAll(repl, `\`, `\\`)
	}
	tmpl, why := convert.GoTemplate(repl, regexp.MustCompile(pattern), "repl", "pattern", "Salt")
	if why != "" {
		return why
	}
	if err := (edit.Replace{Regexp: pattern, With: tmpl}).Validate(); err != nil {
		return "never settles or can't be a replace step: " + err.Error()
	}
	// The state's backup defaults to .bak; a null, empty or false one keeps
	// no copy.
	suffix := ".bak"
	if n := d.get("backup"); n != nil {
		b, isBool := boolOf(n)
		v, isText := text1(n)
		switch {
		case null(n) || isBool && !b:
			suffix = ""
		case isText:
			suffix = v
		default:
			return "sets backup to something other than a suffix or False"
		}
	}
	if suffix != "" {
		s.notes = append(s.notes, fmt.Sprintf("Salt copies the file to its name with %s added before each change, and this step keeps no copy. Delete Salt's copies once, and set backup = true if you want one, named with .conn3x-, the time and a ~.", suffix))
	}
	s.attrs = append(s.attrs, [2]any{"regexp", cty.StringVal(pattern)}, [2]any{"replace", cty.StringVal(tmpl)})
	return ""
}

// multilineOnly reads flags as _get_flags in salt/modules/file.py does, and
// says whether they're re.MULTILINE alone: 8, MULTILINE in any case, or a
// list of those names.
func multilineOnly(n *yaml.Node) bool {
	if n == nil || intIs(n, "8") {
		return true
	}
	items := []*yaml.Node{n}
	if n.Kind == yaml.SequenceNode {
		items = n.Content
	}
	for _, c := range items {
		if v, ok := text1(c); !ok || !strings.EqualFold(v, "MULTILINE") {
			return false
		}
	}
	return len(items) > 0
}

// bytesRegexp says why pattern might match differently over the file's
// bytes, as Salt runs it, than over its UTF-8 characters, as Go does. A
// non-ASCII character in pattern is several bytes to Salt, and . or a class
// that takes such bytes takes one byte where Go takes a whole character.
// One of those, repeated with a greedy * or +, can only stop where the rest
// of an ASCII pattern matches, which is between characters, so it's the
// same; any other use isn't.
func bytesRegexp(p string) string {
	for _, r := range p {
		if r >= utf8.RuneSelf {
			return "has a pattern with a character outside ASCII, which Salt matches byte by byte; write it with ASCII only"
		}
	}
	re, _ := syntax.Parse(p, syntax.Perl)
	wide := func(re *syntax.Regexp) bool {
		switch re.Op {
		case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
			return true
		case syntax.OpCharClass:
			return len(re.Rune) > 0 && re.Rune[len(re.Rune)-1] >= utf8.RuneSelf
		}
		return false
	}
	n, ok := 0, true
	var walk func(re, parent *syntax.Regexp)
	walk = func(re, parent *syntax.Regexp) {
		if wide(re) {
			n++
			ok = ok && parent != nil && (parent.Op == syntax.OpStar || parent.Op == syntax.OpPlus) && parent.Flags&syntax.NonGreedy == 0
		}
		for _, sub := range re.Sub {
			walk(sub, re)
		}
	}
	walk(re, nil)
	if n > 1 || !ok {
		return "uses . or a negated class in its pattern other than once, as a greedy .* or .+; Salt matches those a byte at a time and Go a character at a time, which can split a character differently"
	}
	return ""
}

func intIs(n *yaml.Node, v string) bool { return n.Tag == "!!int" && n.Value == v }
