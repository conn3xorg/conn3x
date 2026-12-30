// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"
	"golang.org/x/text/unicode/norm"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"github.com/opentofu/opentofu/internal/conn3x/convert/puppet/pp"
)

// What OpenVox 9.5.0 did with the fixtures in testdata/written.openvox.json
// is behind each note here that says what Puppet does.

const (
	// maxSource is the largest file a source is read from.
	maxSource = 1 << 20

	keepMode   = "Set mode if this %s isn't meant to be %s. The resource sets none, so Puppet leaves the mode of one that's already there, and OpenVox created a new one %s under the umask 022 it ran with; this step sets %s."
	parentNote = "Puppet fails when the parent directory is missing, as OpenVox did; this step creates it, and any missing above it, with mode 0755."
	binary     = "a control character other than tab, newline or carriage return, such as NUL, so it's binary, and a file step writes text"
	notNFC     = "text that isn't in Unicode NFC, such as e followed by U+0301, which OpenTofu would write composed, as U+00E9, where Puppet writes it as given; compose it and convert again"
)

var (
	octal = regexp.MustCompile(`^[0-7]{3,4}$`)
	// shellSyntax is what sh reads differently from plain words, which is
	// all a validate_cmd converts as: a validate runs through sh.
	shellSyntax = regexp.MustCompile("[|&;<>$`\\\\(){}\\[\\]*?~#'\"\\n\\r]")
)

// file converts a file resource, by its ensure, into a file, directory or
// link step.
func (c *catalog) file(r *resource) (string, []attr, string) {
	p := r.title
	if v, ok, why := str(r, "path"); why != "" {
		return "", nil, why
	} else if ok {
		p = v
	}
	if !path.IsAbs(p) || path.Clean(p) != p {
		return "", nil, "has the path " + strconv.Quote(p) + ", which isn't absolute and clean, as a step's path must be"
	}
	attrs := []attr{{k: "path", v: cty.StringVal(p)}}
	ensure, hasEnsure, why := str(r, "ensure")
	if why != "" {
		return "", nil, why
	}
	_, hasContent := r.attrs["content"]
	_, hasSource := r.attrs["source"]
	switch {
	case ensure == "absent":
		if why := other(r, "ensure", "path"); why != "" {
			return "", nil, why
		}
		r.notes = append(r.notes, "Puppet removes a link at the path, and leaves a directory there alone, as OpenVox did, where this step stops with an error at either: make it a link or directory step if that's what's there.")
		return "file", append(attrs, attr{k: "state", v: cty.StringVal("absent")}), ""
	case ensure == "link":
		if why := other(r, "ensure", "path", "target"); why != "" {
			return "", nil, why
		}
		t, ok, why := str(r, "target")
		switch {
		case why != "":
			return "", nil, why
		case !ok || t == "":
			return "", nil, "has ensure => link and no target, which Puppet needs"
		}
		r.notes = append(r.notes, "Puppet replaces a regular file at the path with the link, as OpenVox did, and this step stops with an error there instead: remove such a file first.")
		return "link", append(attrs, attr{k: "target", v: cty.StringVal(t)}), ""
	case ensure == "directory":
		if why := other(r, "ensure", "path", "owner", "group", "mode"); why != "" {
			return "", nil, why
		}
		c.parent(r, p)
		attrs, why := owners(r, attrs, "directory", "0755")
		return "directory", attrs, why
	case hasEnsure && ensure != "file" && ensure != "present":
		return "", nil, "has ensure => " + ensure + ", which the converter doesn't convert"
	case hasContent && hasSource:
		return "", nil, "sets both content and source, where a file step takes one"
	case !hasContent && !hasSource && hasEnsure:
		return "", nil, "has ensure => " + ensure + " and no content or source, so Puppet keeps what's in a file already there, and a file step writes the whole of it"
	case !hasContent && !hasSource:
		return "", nil, "sets no ensure, content or source, so Puppet manages only what it sets of a file that's already there, and a step manages the whole of it"
	}
	if why := other(r, "ensure", "path", "owner", "group", "mode", "content", "source", "validate_cmd"); why != "" {
		return "", nil, why
	}
	var out string
	var raw []byte
	var rend *rendered
	if hasContent {
		v, _, why := str(r, "content")
		rend = c.renders[v]
		switch {
		case why != "":
			return "", nil, why
		case rend != nil:
		case !norm.NFC.IsNormalString(v):
			return "", nil, "has content with " + notNFC
		case controls(v, "\t\n\r"):
			return "", nil, "has content with " + binary
		}
		if rend == nil {
			attrs = append(attrs, attr{k: "content", v: cty.StringVal(v)})
		}
	} else {
		if out, raw, why = c.source(r); why != "" {
			return "", nil, why
		}
		attrs = append(attrs, attr{k: "content", raw: `file("${path.module}/` + quoted(out) + `")`})
	}
	attrs, why = owners(r, attrs, "file", "0644")
	if why != "" {
		return "", nil, why
	}
	if v, ok, why := str(r, "validate_cmd"); why != "" {
		return "", nil, why
	} else if ok {
		switch {
		case !strings.Contains(v, "%"):
			return "", nil, "has a validate_cmd with no %, the file to check"
		case shellSyntax.MatchString(v):
			return "", nil, "has a validate_cmd with quotes or shell syntax, which a validate would run through sh"
		case controls(v, ""):
			return "", nil, "has a validate_cmd with a control character, such as NUL or a form feed"
		}
		// Puppet puts the path where each % is, and a validate where each %s is.
		attrs = append(attrs, attr{k: "validate", v: cty.StringVal(strings.ReplaceAll(v, "%", "%s"))})
	}
	c.parent(r, p)
	if out != "" {
		if c.res.Files == nil {
			c.res.Files = map[string][]byte{}
		}
		c.res.Files[out] = raw
	}
	if rend != nil {
		return "template", c.template(r, rend, attrs), ""
	}
	return "file", attrs, ""
}

// parent notes on r that the step makes p's parent where Puppet fails,
// unless a directory step the catalog converts makes the parent too.
func (c *catalog) parent(r *resource, p string) {
	// A directory just below / is one every host has, such as /etc.
	if d := path.Dir(p); path.Dir(d) != "/" && d != "/" && !c.dirStep(d) {
		r.notes = append(r.notes, parentNote)
	}
}

// dirStep is whether a resource converts to a directory step at p, by the
// path it resolves to, not its title.
func (c *catalog) dirStep(p string) bool {
	if c.dirs == nil {
		// Made first, so the steps converted here, which ask in turn, see
		// it and don't convert all again; their notes are dropped, as each
		// step adds its own.
		c.dirs = map[string]bool{}
		for _, r := range c.resources {
			if e, _, _ := str(r, "ensure"); r.typ != "file" || e != "directory" {
				continue
			}
			notes := r.notes
			// A directory left for review, a bad mode or owner say, has no
			// attributes and makes nothing there.
			if block, attrs, why := c.step(r); block == "directory" && why == "" && len(attrs) > 0 {
				c.dirs[attrs[0].v.AsString()] = true
			}
			r.notes = notes
		}
	}
	return c.dirs[p]
}

// controls is whether s holds a C0 control character or DEL, other than
// those in allow.
func controls(s, allow string) bool {
	return strings.ContainsFunc(s, func(r rune) bool {
		return (r < 0x20 || r == 0x7f) && !strings.ContainsRune(allow, r)
	})
}

// owners adds owner, group and mode to attrs, for a step of kind what,
// whose mode is def when it sets none.
func owners(r *resource, attrs []attr, what, def string) ([]attr, string) {
	for _, k := range []string{"owner", "group"} {
		v, ok, why := str(r, k)
		switch {
		case why != "":
			return nil, "gives " + k + " something other than a name"
		case ok && v == "":
			return nil, "gives " + k + " an empty name"
		case ok:
			attrs = append(attrs, attr{k: k, v: cty.StringVal(v)})
		}
	}
	m, ok, why := str(r, "mode")
	switch {
	case why != "" || ok && !octal.MatchString(m):
		return nil, "gives mode something other than three or four octal digits in quotes, such as '0644'; a symbolic mode doesn't convert"
	case !ok:
		r.notes = append(r.notes, fmt.Sprintf(keepMode, what, def, def, def))
		return attrs, ""
	}
	n, _ := strconv.ParseUint(m, 8, 32)
	if what == "directory" {
		// Puppet adds search wherever a directory's mode reads, as OpenVox
		// made 0640 0750.
		n |= (n & 0o444) >> 2
	}
	return append(attrs, attr{k: "mode", v: cty.StringVal(fmt.Sprintf("%04o", n))}), ""
}

// str is an attribute's value, if it's a string.
func str(r *resource, k string) (string, bool, string) {
	v, ok := r.attrs[k]
	switch {
	case !ok:
		return "", false, ""
	case v.Kind != pp.String:
		return "", false, "sets " + k + " to something other than text"
	}
	return v.Str, true, ""
}

// source reads a file resource's source, puppet:///modules/M/P, from
// files/P of module M, the first on the modulepath, as Puppet finds it,
// into the files the circuit is written with, at out. P must stay in the
// module's files/: a .. or a link out of it is refused.
func (c *catalog) source(r *resource) (out string, raw []byte, why string) {
	src, _, why := str(r, "source")
	if why != "" {
		return "", nil, "gives source something other than one file's URL, such as a list to try in turn"
	}
	rest, ok := strings.CutPrefix(src, "puppet:///modules/")
	mod, rel, _ := strings.Cut(rest, "/")
	switch {
	case !ok:
		return "", nil, "has the source " + strconv.Quote(src) + ", where only puppet:///modules/MODULE/PATH converts"
	case !moduleName.MatchString(mod) || rel == "" || strings.Contains(rel, `\`) || path.Clean(rel) != rel || rel == ".." || strings.HasPrefix(rel, "../"):
		return "", nil, "has the source " + strconv.Quote(src) + ", which isn't a plain path in a module's files/"
	}
	raw, why = c.moduleFile(mod, "files", rel, "has the source ")
	if why == "" && raw == nil {
		why = "has the source " + strconv.Quote(src) + ", and " + mod + " isn't a module on the modulepath"
	}
	if why != "" {
		return "", nil, why
	}
	return "files/" + mod + "/" + rel, raw, ""
}

// moduleFile reads rel from sub/ of module mod, the first on the
// modulepath, as Puppet finds it: rel must stay in sub/, a .. or a link
// out of it refused, and be UTF-8 text in NFC with no secret in it. what
// starts a reason, which names the file. A module that isn't there gives
// nil and no reason.
func (c *catalog) moduleFile(mod, sub, rel, what string) ([]byte, string) {
	dir := ""
	for _, m := range c.mods {
		if st, err := c.root.Stat(m + "/" + mod); err == nil && st.IsDir() {
			dir = m + "/" + mod + "/" + sub
			break
		}
	}
	if dir == "" {
		return nil, ""
	}
	where := what + dir + "/" + rel
	// sub/ itself as a link would lead out of the module.
	files, err := c.root.OpenRoot(dir)
	if st, lerr := c.root.Lstat(dir); lerr == nil && st.Mode()&fs.ModeSymlink != 0 {
		err = errLinkOut
	}
	if files != nil {
		defer files.Close()
	}
	var raw []byte
	if err == nil {
		raw, err = readSource(files, rel)
	}
	if err == nil && raw == nil {
		raw = []byte{}
	}
	switch {
	case convert.LinkOut(err) || errors.Is(err, errLinkOut):
		return nil, where + ", which is a link out of the module's " + sub + "/"
	case errors.Is(err, errTooLarge):
		return nil, where + ", which is larger than " + strconv.Itoa(maxSource) + " bytes"
	case err != nil || !exact(files, rel):
		return nil, where + ", which isn't a file the converter can read in the module's " + sub + "/ by that exact name"
	case !utf8.Valid(raw):
		return nil, where + ", which isn't UTF-8 text, the only kind " + map[string]string{"files": "file()", "templates": "templatefile()"}[sub] + " reads"
	case !norm.NFC.IsNormal(raw):
		return nil, where + ", with " + notNFC
	case controls(string(raw), "\t\n\r"):
		return nil, where + ", with " + binary
	case convert.LooksSecret(string(raw)):
		return nil, where + ", which looks like it holds a secret, such as a private key; a step would copy it into the circuit, its plan and state"
	}
	if c.text += len(raw); c.text > maxAllText {
		return nil, strings.Replace(what, "the ", "a ", 1) + "the converter didn't read, as the class already holds more than " + strconv.Itoa(maxAllText) + " bytes of text"
	}
	return raw, ""
}

var (
	errTooLarge = errors.New("too large")
	errLinkOut  = errors.New("a link")
)

func readSource(root *os.Root, rel string) ([]byte, error) {
	f, err := convert.OpenRegular(root, rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxSource+1))
	if err == nil && len(b) > maxSource {
		err = errTooLarge
	}
	return b, err
}

// exact is whether rel is in root by that exact name, each part listed as
// it's spelled: a filesystem that ignores case finds Motd for motd, and
// Puppet on Linux doesn't.
func exact(root *os.Root, rel string) bool {
	dir := "."
	for _, p := range strings.Split(rel, "/") {
		f, err := root.Open(dir)
		if err != nil {
			return false
		}
		names, _ := f.Readdirnames(-1)
		f.Close()
		if !slices.Contains(names, p) {
			return false
		}
		dir = path.Join(dir, p)
	}
	return true
}

// quoted is s as it goes inside an HCL string, ${ and %{ escaped.
func quoted(s string) string {
	q := string(hclwrite.TokensForValue(cty.StringVal(s)).Bytes())
	return q[1 : len(q)-1]
}
