// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package chef

import (
	"fmt"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"
	"golang.org/x/text/unicode/norm"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"github.com/opentofu/opentofu/internal/conn3x/convert/chef/ruby"
)

// What Cinc 19.4.46 did with the fixtures in testdata/written.cinc.json
// is behind each note and reason here that says what Chef does.

// fileStep converts a file, cookbook_file, remote_file, directory or link
// resource with the title given, whose path is name, in the recipe at rel.
func (c *conv) fileStep(kind, title, name, rel string, actions []string, g given) (step, string) {
	act := "create"
	switch {
	case len(actions) == 0 && actions != nil:
		return step{}, ""
	case len(actions) > 1:
		return step{}, fmt.Sprintf("has actions %s, where the converter takes one", syms(actions))
	case len(actions) == 1:
		act = actions[0]
	}
	if act == "nothing" {
		return step{}, ""
	}
	if !path.IsAbs(name) || path.Clean(name) != name {
		return step{}, fmt.Sprintf("has the path %s, which isn't absolute and clean, as a step's path must be", quote(name))
	}
	st := step{block: kind, attrs: []attr{{k: "path", v: cty.StringVal(name)}}}
	switch kind {
	case "cookbook_file":
		st.block = "file"
	case "remote_file":
		st.block, st.attrs[0].k = "download", "dest"
	case "template":
		st.attrs[0].k = "destination"
	}
	switch {
	case act == "delete" && kind == "remote_file":
		return step{}, "has action :delete, which a download step has no form for; make it a file step with state = \"absent\""
	case act == "delete":
		if v, line, ok := g.take("recursive"); ok && (v.Kind != ruby.Bool || v.Bool) {
			return step{}, fmt.Sprintf("deletes with recursive at line %d, so Chef deletes everything in the directory; a directory step removes only an empty one", line)
		}
		st.attrs = append(st.attrs, attr{k: "state", v: cty.StringVal("absent")})
		return st, ""
	case act != "create":
		return step{}, fmt.Sprintf("has action :%s, which the converter doesn't convert", act)
	}
	var why string
	switch kind {
	case "link":
		return linkStep(st, g)
	case "file":
		why = fileContent(&st, g)
	case "cookbook_file":
		why = c.cookbookFile(&st, strings.SplitN(rel, "/", 2)[0], title, g)
	case "remote_file":
		why = remoteFile(&st, g)
	case "template":
		why = c.templateFile(&st, strings.SplitN(rel, "/", 2)[0], title, g)
	case "directory":
		why = recursive(&st, g)
	}
	if why != "" {
		return step{}, why
	}
	if v, line, ok := g.take("backup"); ok && (v.Kind != ruby.Int || v.Int != 5) {
		return step{}, fmt.Sprintf("sets backup at line %d to something other than 5, Chef's default, which the converter doesn't convert", line)
	}
	what, def := "file", "0644"
	if kind == "directory" {
		what, def = "directory", "0755"
	}
	if why := modeOf(&st, g, what, def); why != "" {
		return step{}, why
	}
	for _, k := range []string{"owner", "group"} {
		if v, line, ok := g.take(k); ok {
			if !plain(v) || v.Str == "" {
				return step{}, fmt.Sprintf("gives %s something other than a name at line %d", k, line)
			}
			st.attrs = append(st.attrs, attr{k: k, v: cty.StringVal(v.Str)})
		}
	}
	return st, ""
}

var octalMode = regexp.MustCompile(`^0?[0-7]{3}$`)

// modeOf adds the mode g sets, or for none the mode a step sets anyway,
// def, with a note.
func modeOf(st *step, g given, what, def string) string {
	v, line, ok := g.take("mode")
	switch {
	case !ok:
		st.notes = append(st.notes, fmt.Sprintf("Set mode if this %s isn't meant to be %s. The resource sets none, so Chef leaves the mode of one that's already there, and Cinc created a new one %s under the umask 022 it ran with; this step sets %s.", what, def, def, def))
		// content_wo's own default is 0600, and write_only renders to it.
		if k := st.attrs[len(st.attrs)-1].k; k == "content_wo" || k == "write_only" {
			st.attrs = append(st.attrs, attr{k: "mode", v: cty.StringVal(def)})
		}
		return ""
	// Chef takes an Integer as the mode it is, so 0640 is 0640, and a
	// String as octal, so '640' is 0640 too.
	case v.Kind == ruby.Int && v.Int >= 0 && v.Int <= 0o777:
		st.attrs = append(st.attrs, attr{k: "mode", v: cty.StringVal(fmt.Sprintf("%04o", v.Int))})
	case plain(v) && octalMode.MatchString(v.Str):
		st.attrs = append(st.attrs, attr{k: "mode", v: cty.StringVal("0" + v.Str[len(v.Str)-3:])})
	default:
		return fmt.Sprintf("gives mode something other than three octal digits at line %d, such as '0644' or 0644, which the converter reads", line)
	}
	return ""
}

const notNFC = "text that isn't in Unicode NFC, such as e followed by U+0301, which OpenTofu would write composed, as U+00E9, where Chef writes it as given; compose it and convert again"

func fileContent(st *step, g given) string {
	sensitive := false
	if v, line, ok := g.take("sensitive"); ok {
		if v.Kind != ruby.Bool {
			return fmt.Sprintf("gives sensitive something other than true or false at line %d", line)
		}
		sensitive = v.Bool
	}
	v, line, ok := g.take("content")
	switch {
	case !ok:
		return "has no content, which a file step needs, to write the whole file"
	case !plain(v):
		return fmt.Sprintf("gives content something other than plain text at line %d", line)
	case !norm.NFC.IsNormalString(v.Str):
		return "has content with " + notNFC
	case sensitive:
		st.attrs = append(st.attrs, attr{k: "content_wo", v: cty.StringVal(v.Str)})
		st.notes = append(st.notes, "Chef keeps this content out of its logs, as it's sensitive. The step takes it in content_wo, so it stays out of the plan and state, but it's still written here: move it into an ephemeral variable.")
	case convert.LooksSecret(v.Str):
		return "has content that looks like it holds a secret, such as a private key, and isn't marked sensitive; move the secret out of the recipe"
	default:
		st.attrs = append(st.attrs, attr{k: "content", v: cty.StringVal(v.Str)})
	}
	return ""
}

// cookbookFile reads a cookbook_file's source from the files/ of cb, the
// cookbook it's in, into the files the circuit is written with, and reads
// it back with file(). Chef copies the bytes as they are, so text file()
// would change can't go.
// Its source defaults to the base name of the resource's title, not of its
// path (lib/chef/resource/cookbook_file.rb in Chef).
func (c *conv) cookbookFile(st *step, cb, title string, g given) string {
	if v, line, ok := g.take("cookbook"); ok && (!plain(v) || v.Str != cb) {
		return fmt.Sprintf("takes its source from another cookbook at line %d, which the converter doesn't convert yet", line)
	}
	src := path.Base(title)
	if v, line, ok := g.take("source"); ok {
		if !plain(v) {
			return fmt.Sprintf("gives source something other than one file's name at line %d", line)
		}
		src = v.Str
	}
	out, _, raw, why := c.bookFile(cb, "files", "source", src)
	if why != "" {
		return why
	}
	st.files = map[string][]byte{out: raw}
	st.attrs = append(st.attrs, attr{k: "content", raw: `file("${path.module}/` + quoted(out) + `")`})
	return ""
}

// source is what bookFile found, kept once: a file's bytes in raw, which
// every step that copies it shares, or a template's text in data.
type source struct {
	out, data, why string
	raw            []byte
}

// bookFile finds src, given as what, in dir, files or templates, of cb,
// the cookbook it's in, as Chef finds a cookbook_file's or a template's
// source, and reads it, once a conversion. out is where the circuit is
// written with it. Each name is charged to the run once a pass, as each
// is a file the circuit is written with, and links can give one file
// many names; none is read once the run holds more than the budget.
func (c *conv) bookFile(cb, dir, what, src string) (out, data string, raw []byte, why string) {
	key := strings.Join([]string{c.books[cb].dir, dir, what, src}, "\x00")
	f, ok := c.srcs[key]
	if !ok {
		if c.full {
			return "", "", nil, fmt.Sprintf("has a %s the converter didn't read, as the run already holds more than the converter converts", what)
		}
		f.out, f.data, f.why = c.findFile(cb, dir, what, src)
		if dir == "files" {
			f.raw, f.data = []byte(f.data), ""
		}
		if c.srcs == nil {
			c.srcs = map[string]source{}
		}
		c.srcs[key] = f
	}
	if !c.charged[key] {
		if c.charged == nil {
			c.charged = map[string]bool{}
		}
		c.charged[key] = true
		c.hold(0, len(f.data)+len(f.raw))
	}
	return f.out, f.data, f.raw, f.why
}

func (c *conv) findFile(cb, dir, what, src string) (out, data, why string) {
	if src == "" || strings.Contains(src, `\`) || path.IsAbs(src) || path.Clean(src) != src || src == ".." || strings.HasPrefix(src, "../") {
		return "", "", fmt.Sprintf("has the %s %s, which isn't a plain path in the cookbook's %s/", what, quote(src), dir)
	}
	// Chef picks the source from files/host-NAME/, files/PLATFORM-VERSION/,
	// files/PLATFORM/ and files/default/, by the host, then files/ itself.
	// Only one that's the same for every host converts.
	b := c.books[cb]
	// A files/ the converter can't list, such as a link out of the
	// cookbook, has no source the converter finds in it either.
	ents, _ := c.readDir(b, dir)
	var found []string
	for _, e := range ents {
		if fi, err := b.root.Stat(dir + "/" + e.Name() + "/" + src); err == nil && fi.Mode().IsRegular() {
			found = append(found, e.Name()+"/"+src)
		}
	}
	if fi, err := b.root.Stat(dir + "/" + src); err == nil && fi.Mode().IsRegular() {
		found = append(found, src)
	}
	// Listed through os.Root, files/ comes in no set order.
	slices.Sort(found)
	switch {
	case len(found) == 0:
		return "", "", fmt.Sprintf("has the %s %s, which isn't a file in the cookbook's %s/", what, quote(src), dir)
	case len(found) > 1:
		return "", "", fmt.Sprintf("has the %s %s in more than one place in %[3]s/, %s, where Chef picks one by the host's name and platform; the converter takes one found only in %[3]s/default/ or %[3]s/", what, quote(src), dir, quote(strings.Join(found, ", ")))
	case found[0] != src && found[0] != "default/"+src:
		return "", "", fmt.Sprintf("has the %s %s only in %s/%s, which Chef uses only on a host whose name or platform matches it", what, quote(src), dir, quote(found[0]))
	}
	where := dir + "/" + quote(found[0])
	data, err := c.readFile(b, dir+"/"+found[0])
	switch {
	case !c.named(b, dir+"/"+found[0]):
		// Found through the filesystem's case; Chef's on Linux doesn't.
		return "", "", fmt.Sprintf("has the %s %s, which isn't in the cookbook's %s/ by that exact name", what, quote(src), dir)
	case err != nil:
		return "", "", fmt.Sprintf("has a %s the converter can't read: %s", what, err.Error())
	case !utf8.ValidString(data):
		return "", "", fmt.Sprintf("has the %s %s, which isn't UTF-8 text, the only kind %s reads", what, where, map[string]string{"files": "file()", "templates": "templatefile"}[dir])
	case !norm.NFC.IsNormalString(data):
		return "", "", fmt.Sprintf("has the %s %s, with %s", what, where, notNFC)
	case convert.LooksSecret(data):
		return "", "", fmt.Sprintf("has the %s %s, which looks like it holds a secret, such as a private key; a step would copy it into the circuit, its plan and state", what, where)
	}
	return dir + "/" + cb + "/" + found[0], data, ""
}

// named is whether rel is in b by that exact name, each part of it
// listed as it's spelled.
func (c *conv) named(b *book, rel string) bool {
	dir := "."
	for _, p := range strings.Split(rel, "/") {
		es, _ := c.readDir(b, dir)
		if !slices.ContainsFunc(es, func(e os.DirEntry) bool { return e.Name() == p }) {
			return false
		}
		dir = path.Join(dir, p)
	}
	return true
}

func quoted(s string) string {
	q := string(hclwrite.TokensForValue(cty.StringVal(s)).Bytes())
	return q[1 : len(q)-1]
}

var (
	sha256Hex      = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	shortHex       = regexp.MustCompile(`^[0-9a-fA-F]{1,63}$`)
	credentialName = regexp.MustCompile(`(?i)^((proxy-)?authorization|cookie)$`)
)

func remoteFile(st *step, g given) string {
	v, line, ok := g.take("source")
	if !ok {
		return "has no source, which Chef needs"
	}
	if !plain(v) {
		return fmt.Sprintf("gives source something other than one URL at line %d, such as a list to try in turn, and a download step takes one", line)
	}
	u, login, err := parseURL(v.Str)
	switch {
	// Before login: a query such as ?password=x also looks like a secret.
	case err == nil && (secretQuery(u.RawQuery, true) || secretQuery(u.Fragment, false)):
		return "has a secret in its source URL's query or fragment, such as a token or a signed URL's signature, and a download step would keep the URL in the plan and state; give the host the file another way, or fetch it with a credential the host already has"
	case login:
		return "has a login in its source URL, and a download step refuses one, since the URL is in the plan and state; give the host a netrc file instead"
	case err != nil:
		return "has a source that isn't a URL the converter can read"
	case u.Scheme == "":
		return "has a source with no scheme, where only an http or https URL converts"
	case u.Scheme != "http" && u.Scheme != "https" || u.Host == "":
		// Only the scheme is named: the rest of a URL can hold a secret,
		// such as a login in its path, that nothing above recognises.
		return fmt.Sprintf("has a source whose scheme is %s, where only an http or https URL with a host converts", quote(u.Scheme))
	}
	sum, line, ok := g.take("checksum")
	switch {
	case !ok:
		return "has no checksum, and a download step keeps only a file whose SHA-256 it's given"
	case plain(sum) && shortHex.MatchString(sum.Str):
		return fmt.Sprintf("has a checksum shorter than a SHA-256's 64 hex digits at line %d, which Chef refuses as a mismatch even when it's the start of the right one", line)
	case !plain(sum) || !sha256Hex.MatchString(sum.Str):
		return fmt.Sprintf("gives checksum something other than a SHA-256's 64 hex digits at line %d", line)
	}
	st.attrs = append(st.attrs, attr{k: "url", v: cty.StringVal(v.Str)}, attr{k: "sha256", v: cty.StringVal(strings.ToLower(sum.Str))})
	h, line, ok := g.take("headers")
	if !ok {
		return ""
	}
	if h.Kind != ruby.Hash || len(h.Keys) == 0 {
		return fmt.Sprintf("gives headers something other than a hash of text at line %d", line)
	}
	m := map[string]cty.Value{}
	for i, k := range h.Keys {
		switch v := h.Items[i]; {
		case !plain(k) || !plain(v):
			return fmt.Sprintf("gives headers something other than a hash of text at line %d", line)
		case credentialName.MatchString(k.Str) || convert.Secretish(k.Str) || convert.LooksSecret(v.Str):
			return fmt.Sprintf("sends a header that looks like a credential at line %d; set it in the step's headers_wo, from an ephemeral variable", line)
		default:
			m[k.Str] = cty.StringVal(v.Str)
		}
	}
	st.attrs = append(st.attrs, attr{k: "headers", v: cty.MapVal(m)})
	return ""
}

func recursive(st *step, g given) string {
	if v, line, ok := g.take("recursive"); ok {
		if v.Kind != ruby.Bool {
			return fmt.Sprintf("gives recursive something other than true or false at line %d", line)
		}
		// Cinc created the parents 0755 and root's, as a step's mkdir -p
		// does, and gave only the directory itself the mode and owner.
		if v.Bool {
			return ""
		}
	}
	st.notes = append(st.notes, "Without recursive true, Chef fails when the parent directory is missing; this step creates it, and any missing above it, with mode 0755.")
	return ""
}

func linkStep(st step, g given) (step, string) {
	to, line, ok := g.take("to")
	switch {
	case !ok:
		return step{}, "has no to, the path the link points to, which Chef needs"
	case !plain(to) || to.Str == "":
		return step{}, fmt.Sprintf("gives to something other than plain text at line %d", line)
	}
	if v, line, ok := g.take("link_type"); ok && (v.Kind != ruby.Symbol || v.Str != "symbolic") {
		return step{}, fmt.Sprintf("sets link_type at line %d to something other than :symbolic, and a link step makes only symbolic links", line)
	}
	st.attrs = append(st.attrs, attr{k: "target", v: cty.StringVal(to.Str)})
	st.notes = append(st.notes, "Chef replaces a regular file at the path with the link, and this step stops with an error there instead: remove such a file first.")
	return st, ""
}

// parseURL parses raw, and says whether it holds a login: text that looks
// like a secret, or a user in its authority. The authority, after any
// scheme and slashes either way and up to the path, query or fragment, is
// where a login goes, even in a URL that url.Parse refuses or reads with
// no host, such as http:/u:p@h/x.
func parseURL(raw string) (*url.URL, bool, error) {
	u, err := url.Parse(raw)
	rest := raw
	if i := strings.IndexAny(rest, `:/\?#@`); i >= 0 && rest[i] == ':' {
		rest = rest[i+1:]
	}
	rest = strings.NewReplacer("?", "/", "#", "/", `\`, "/").Replace(strings.TrimLeft(rest, `/\`))
	authority, _, _ := strings.Cut(rest, "/")
	return u, convert.LooksSecret(raw) || strings.Contains(authority, "@") || err == nil && u.User != nil, err
}

// secretQuery says whether a URL's query or fragment names a secret: a
// key that looks like one, an Authorization as B2 takes, or the signature
// a presigned, SAS or CDN signed URL carries, which Secretish doesn't
// count since "signature" alone usually isn't one. query is false for a
// fragment, where st and md5 are left alone.
func secretQuery(raw string, query bool) bool {
	for _, kv := range strings.FieldsFunc(raw, func(r rune) bool { return r == '&' || r == ';' }) {
		k, _, _ := strings.Cut(kv, "=")
		if dk, err := url.QueryUnescape(k); err == nil {
			k = dk
		}
		switch strings.ToLower(k) {
		case "sig", "signature", "x-amz-signature", "x-goog-signature", "hmac", "hdnea", "hdnts", "verify":
			return true
		case "st", "md5":
			// CDN secure-link keys, too short or plain to tell, so only in a
			// query: a fragment such as PyPI's #md5= is a published digest.
			if query {
				return true
			}
		}
		if convert.Secretish(k) || credentialName.MatchString(k) {
			return true
		}
	}
	return false
}
