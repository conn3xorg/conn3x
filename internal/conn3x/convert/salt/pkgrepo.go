// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package salt

import (
	"fmt"
	"net/url"
	"path"
	"strings"

	"github.com/zclconf/go-cty/cty"
	"gopkg.in/yaml.v3"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"github.com/opentofu/opentofu/internal/conn3x/modules/pkg"
	"github.com/opentofu/opentofu/internal/conn3x/modules/repo"
)

// What pkgrepo.managed is read from in Salt 3008.6's salt/states/pkgrepo.py
// and the mod_repo of salt/modules/aptpkg.py and yumpkg.py, by the family
// the state is for. Any other argument stays for review.
var repoArgs = map[pkg.Family]map[string]bool{
	pkg.Deb: set("file", "key_url", "aptkey", "clean_file", "refresh", "enabled"),
	pkg.RPM: set("baseurl", "gpgcheck", "gpgkey", "humanname", "enabled", "refresh"),
}

// pkgrepoState makes pkgrepo.managed a repository step: a deb line with
// its key on Debian and Ubuntu, or a baseurl and gpgkey on the Red Hat
// family. It returns the repository's name.
func (t *tree) pkgrepoState(d *decl, s *step, name string) (string, string) {
	family := pkg.Deb
	if d.get("baseurl") != nil {
		family = pkg.RPM
	} else if !strings.HasPrefix(name, "deb ") {
		return "", "has neither a deb line for its name nor a baseurl"
	}
	if why := repoLogin("name", name); why != "" {
		return "", why
	}
	for _, a := range d.args {
		// repoKey reads the key URLs, which the circuit doesn't hold.
		if v, ok := text1(a.val); ok && a.key != "key_url" && a.key != "gpgkey" {
			if why := repoLogin(a.key, v); why != "" {
				return "", why
			}
		}
	}
	for _, a := range d.args {
		if !repoArgs[family][a.key] && repoArgs[pkg.Deb][a.key] != repoArgs[pkg.RPM][a.key] {
			return "", fmt.Sprintf("sets %s, which is for the other package manager's repositories", a.key)
		}
	}
	on, why := flag(d, "enabled", true)
	switch {
	case why != "":
		return "", why
	case !on:
		return "", "sets enabled: False, and a repository step always enables the repository"
	}
	refresh, why := flag(d, "refresh", true)
	if why != "" {
		return "", why
	}
	if family == pkg.RPM {
		if d.get("refresh") != nil {
			s.notes = append(s.notes, "refresh dropped: on dnf, Salt writes it into the .repo file as refresh=, which isn't a dnf option.")
		}
		return t.rpmRepo(d, s, name)
	}
	if !refresh {
		s.notes = append(s.notes, "Salt doesn't refresh the package lists here (refresh: False); a repository step runs apt-get update after writing the repository.")
	}
	return t.aptRepo(d, s, name)
}

// aptRepo reads the deb line as _split_repo_str in aptpkg.py does: type,
// [options], URI, suite and components.
func (t *tree) aptRepo(d *decl, s *step, line string) (string, string) {
	rest := strings.TrimSpace(strings.TrimPrefix(line, "deb "))
	signedBy := ""
	if strings.HasPrefix(rest, "[") {
		opts, after, ok := strings.Cut(rest[1:], "]")
		if !ok {
			return "", "has a deb line whose options don't close with ]"
		}
		for _, o := range strings.Fields(opts) {
			v, ok := strings.CutPrefix(o, "signed-by=")
			if !ok {
				return "", fmt.Sprintf("sets the apt option %q, which a repository step doesn't have", o)
			}
			signedBy = v
		}
		rest = after
	}
	f := strings.Fields(rest)
	if len(f) < 2 {
		return "", "has a deb line without a URL and a suite"
	}
	source, suite, comps := f[0], f[1], f[2:]
	if !strings.HasPrefix(signedBy, "/") {
		// mod_repo refuses a line without signed-by where there's no
		// apt-key, and apt-key trusts the key for every repository.
		return "", "doesn't name its key file with signed-by=/path in the deb line; a repository step trusts its key for this repository only"
	}
	if strings.HasSuffix(suite, "/") != (len(comps) == 0) {
		return "", fmt.Sprintf("has the suite %q with %d components; apt wants components unless the suite ends in /", suite, len(comps))
	}
	u, err := url.Parse(source)
	if err != nil || u.Host == "" {
		return "", fmt.Sprintf("has the URL %s, which the converter can't read", source)
	}
	n := d.get("key_url")
	if null(n) {
		return "", "names no key_url, and a repository step needs the armored key itself"
	}
	from, ok := text1(n)
	if !ok {
		return "", "sets key_url to something Salt's YAML doesn't read as text; quote it"
	}
	key, file, why := t.repoKey(d, s, from, "key_url")
	if why != "" {
		return "", why
	}
	name := convert.Slug(strings.Join(append([]string{u.Host + u.Path, suite}, comps...), " "))
	if err := (repo.Repo{Name: name, URL: source, Key: key, Suites: []string{suite}, Components: comps}).Validate(pkg.Deb); err != nil {
		return "", "can't be a repository step: " + err.Error()
	}
	s.attrs = append(s.attrs, [2]any{"url", source}, [2]any{"key", ident1(`file("${path.module}/` + quoted(file) + `")`)}, [2]any{"suites", stringList([]string{suite})})
	if len(comps) > 0 {
		s.attrs = append(s.attrs, [2]any{"components", stringList(comps)})
	}
	list := "/etc/apt/sources.list"
	if v, ok := text1(d.get("file")); ok {
		list = v
	}
	if aptkey, why := flag(d, "aptkey", true); why != "" {
		return "", why
	} else if aptkey {
		s.notes = append(s.notes, "On a host that still has apt-key, Salt adds the key to apt's shared keyring, where it signs every repository, unless the state sets aptkey: False; this step trusts it for this repository only.")
	}
	s.notes = append(s.notes, fmt.Sprintf("Delete the line Salt wrote in %s once this step has run: apt refuses a source named twice with different Signed-By keys.", list))
	return name, ""
}

// rpmRepo reads a dnf repository. mod_repo in yumpkg.py writes the state's
// arguments into /etc/yum.repos.d/NAME.repo, the file a repository step
// writes too, so this one replaces Salt's.
func (t *tree) rpmRepo(d *decl, s *step, name string) (string, string) {
	base, ok := text1(d.get("baseurl"))
	if !ok {
		return "", "sets baseurl to something Salt's YAML doesn't read as text; quote it"
	}
	// Salt writes gpgcheck as it's given, and True as 1.
	n := d.get("gpgcheck")
	if b, _ := boolOf(n); n == nil || n.Kind != yaml.ScalarNode || n.Value != "1" && !b {
		return "", "doesn't set gpgcheck: 1; a repository step always checks signatures, where Salt leaves it to dnf's own setting"
	}
	from, ok := text1(d.get("gpgkey"))
	if !ok {
		return "", "doesn't set gpgkey to one key, and a repository step needs the armored key itself"
	}
	key, file, why := t.repoKey(d, s, from, "gpgkey")
	if why != "" {
		return "", why
	}
	if err := (repo.Repo{Name: name, URL: base, Key: key}).Validate(pkg.RPM); err != nil {
		return "", "can't be a repository step: " + err.Error()
	}
	s.attrs = append(s.attrs, [2]any{"url", base}, [2]any{"key", ident1(`file("${path.module}/` + quoted(file) + `")`)})
	if d.get("humanname") != nil {
		s.notes = append(s.notes, "humanname dropped: Conn3x labels the repository with its name.")
	}
	return name, ""
}

// repoKey finds the armored key a repository step needs: the file itself
// for a salt:// key_url, else the file named like the URL in files/ beside
// the state, which the person converting has to vouch for.
func (t *tree) repoKey(d *decl, s *step, from, k string) (string, string, string) {
	u, err := url.Parse(from)
	// A reason or note shows the URL without a user name or password.
	shown := from
	switch {
	case err == nil && u.User != nil:
		v := *u
		v.User = nil
		shown = v.String()
	case err != nil && convert.SecretValue.MatchString(from):
		shown = "text that looks like it holds a secret"
	}
	switch {
	case err != nil:
		return "", "", fmt.Sprintf("sets %s to %s, which the converter can't read as a URL", k, shown)
	case u.Scheme == "http":
		return "", "", fmt.Sprintf("fetches its key over plain http (%s), where anyone on the way can swap it; save the key in the state tree and convert again with key_url: salt://", k)
	case k == "gpgkey" && u.Scheme == "salt":
		return "", "", "sets gpgkey to a salt:// URL, which Salt writes into the .repo file as it is, and dnf can't fetch"
	case u.Scheme != "salt" && u.Scheme != "https" && u.Scheme != "file":
		return "", "", fmt.Sprintf("sets %s to %s; only a salt://, https:// or file:// key converts", k, shown)
	}
	src, verify := from, false
	if u.Scheme != "salt" {
		src, verify = "salt://"+path.Join(path.Dir(d.file), "files", path.Base(u.Path)), true
	}
	var key step
	if why := t.treeSource(&key, src); why != "" {
		if verify {
			return "", "", fmt.Sprintf("needs the signing key itself, which Conn3x keeps on the host; save %s as %s in the state tree and convert again", shown, strings.TrimPrefix(src, "salt://"))
		}
		return "", "", "has the " + k + " " + strings.TrimPrefix(why, "copies ")
	}
	file := ""
	for p, b := range key.files {
		file = p
		s.files = map[string][]byte{p: b}
	}
	text := string(s.files[file])
	if !strings.Contains(text, "-----BEGIN PGP PUBLIC KEY BLOCK-----") {
		return "", "", fmt.Sprintf("has a key at %s that isn't an ASCII-armored public key, which a repository step needs", src)
	}
	if verify {
		s.notes = append(s.notes, fmt.Sprintf("Check that %s is the key at %s.", strings.TrimPrefix(src, "salt://"), shown))
	}
	return text, file, ""
}

// repoLogin says why a repository whose k holds a login or other secret
// stays for review: a URL with a user name in it, or text convert.SecretValue
// matches. It names k, never the value.
func repoLogin(k, v string) string {
	for _, f := range strings.Fields(v) {
		if u, err := url.Parse(f); convert.SecretValue.MatchString(f) || err == nil && u.User != nil {
			return "has a login or other secret in its " + k + ", and a repository step's URL is in plans and state; give apt or dnf the login on the host instead, in /etc/apt/auth.conf.d or the .repo file's username and password"
		}
	}
	return ""
}

func stringList(ss []string) cty.Value {
	vals := make([]cty.Value, len(ss))
	for i, v := range ss {
		vals[i] = cty.StringVal(v)
	}
	return cty.ListVal(vals)
}
