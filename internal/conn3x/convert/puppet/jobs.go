// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"errors"
	"io/fs"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"github.com/opentofu/opentofu/internal/conn3x/convert/puppet/pp"
	"github.com/opentofu/opentofu/internal/conn3x/modules/account"
	"github.com/opentofu/opentofu/internal/conn3x/modules/edit"
	"github.com/opentofu/opentofu/internal/conn3x/modules/fetch"
	modpkg "github.com/opentofu/opentofu/internal/conn3x/modules/pkg"
	"github.com/opentofu/opentofu/internal/conn3x/modules/repo"
	"github.com/opentofu/opentofu/internal/conn3x/modules/schedule"
)

// What OpenVox 9.5.0 did with the jobs fixtures, in testdata/cron,
// hosts, yum, apt and git.openvox.json, with the cron, host and yumrepo
// modules its agent bundles, puppetlabs-apt 11.5.0 and puppetlabs-vcsrepo
// 8.0.0, is behind each note and reason here that says what Puppet does:
//
//   - cron writes the job into the user's crontab, below the line
//     "# Puppet Name: NAME", with unset time fields as *, a list joined
//     with commas, special as @special, and a % as it is.
//   - host rewrites /etc/hosts with "# HEADER" lines on top and every
//     entry's fields joined by tabs, aliases by spaces, and the comment
//     last, after a tab, as "# comment"; an entry that sets no comment
//     keeps the one it had.
//   - yumrepo writes /etc/yum.repos.d/NAME.repo, the file a repository
//     step writes, with gpgkey as it's given.
//   - apt::source writes /etc/apt/sources.list.d/NAME.list, signed by the
//     key at /etc/apt/keyrings/KEY, and declares class apt, which writes
//     /etc/apt/sources.list, preferences and apt.conf.d/15update-stamp.
//     apt then refuses a step's .sources file for the same source, signed
//     by its own key file.
//   - vcsrepo checks a branch out on a local branch of that name, a tag
//     detached, and with ensure => present and no revision clones once
//     and leaves the checkout where it is when the branch moves on.
//
// apt::source and vcsrepo are converted from the parameters their
// modules document, and the converter never reads the modules' code.

// forge are the types of Forge modules the converter maps by their
// documented interface, by the module each comes from, so it never looks
// for their code.
var forge = map[string]string{"apt::source": "puppetlabs-apt", "vcsrepo": "puppetlabs-vcsrepo"}

// shadowWhy is why a resource of the Forge type typ stays for review
// when the code Puppet reads may define typ in place of the Forge
// module's, or "": a define or class of that name in any file the reader
// read, or a file Puppet autoloads typ from on the modulepath, which the
// converter doesn't read. It can't tell the Forge module from a local one
// of the same name without reading its code, and a local one may declare
// anything. It runs once the catalog is compiled, so every file read
// counts, and a catalog with a class or defined type left for review,
// whose code wasn't followed, sends every such resource to review.
func (c *catalog) shadowWhy(typ string) string {
	if why, ok := c.shadows[typ]; ok {
		return why
	}
	why := c.shadow(typ)
	if c.shadows == nil {
		c.shadows = map[string]string{}
	}
	c.shadows[typ] = why
	return why
}

// shadow works out shadowWhy's answer, once per type.
func (c *catalog) shadow(typ string) string {
	if c.reviewing {
		// The code of a class or defined type left for review wasn't
		// followed, and may define typ: inherits, a declaration in a fact
		// branch, or code the reader doesn't take.
		what := "a class or defined type"
		if is := c.classIssues; len(is) > 0 && strings.Contains(is[0].Task, "[") {
			what = is[0].Task
		} else {
			for _, k := range sortedInstances(c.instances) {
				if in := c.instances[k]; in.review != "" {
					what = in.ref()
					break
				}
			}
		}
		return "is a " + typ + ", and the catalog has " + what + " left for review, whose code the converter didn't follow and may define " + typ + " in place of " + forge[typ] + "'s, so the resource stays for review"
	}
	if p := c.loadIncluded(); p != "" {
		return "is a " + typ + ", and " + p + ", the file of a class included somewhere the converter read, can't be read, and may define it in place of " + forge[typ] + "'s, so the resource stays for review"
	}
	var at string
	for _, p := range sortedFiles(c.files) {
		if f := c.files[p]; f != nil && defines(f.Stmts, typ) {
			at = p
			break
		}
	}
	for _, p := range c.autoload(typ) {
		if _, err := c.root.Lstat(p); at == "" && !errors.Is(err, fs.ErrNotExist) {
			at = p
		}
	}
	if at == "" && !strings.Contains(typ, "::") {
		for _, m := range c.mods {
			ps, err := fs.Glob(c.root.FS(), m+"/*/lib/puppet/type/"+typ+".rb")
			if err != nil {
				at = m + "/*/lib/puppet/type/" + typ + ".rb"
			} else if len(ps) > 0 {
				at = ps[0]
			}
			if at != "" {
				break
			}
		}
	}
	if at == "" {
		return ""
	}
	return "is a " + typ + ", and " + at + " may define it in place of " + forge[typ] + "'s, whose documented parameters the converter maps; it doesn't follow that code, which may declare anything, so the resource stays for review"
}

// scanned, when a test sets it, hears each file loadIncluded takes from
// its queue, so a test can hold the walk to one scan per file.
var scanned func(path string)

// loadIncluded reads the files of the classes that the files read
// include, contain or require, or inherit from, the main manifest's
// among them, including those the catalog never enters, so shadowWhy
// sees what they define. It returns the file of one it can't read, or
// "". Each file is scanned once, and find reads each once, so it's
// linear in the classes and the names they include.
func (c *catalog) loadIncluded() string {
	queue := sortedFiles(c.files)
	queued := map[string]bool{}
	for _, p := range queue {
		queued[p] = true
	}
	for len(queue) > 0 {
		if scanned != nil {
			scanned(queue[0])
		}
		f := c.files[queue[0]]
		queue = queue[1:]
		if f == nil {
			continue
		}
		for _, n := range includes(f.Stmts) {
			n = strings.ToLower(strings.TrimPrefix(n, "::"))
			if _, at, err := c.find(n, pp.Class); err != nil {
				return at
			}
			// Every file find read for n, not only the one it found.
			for _, q := range c.autoload(n) {
				if !queued[q] && c.files[q] != nil {
					queued[q] = true
					queue = append(queue, q)
				}
			}
		}
	}
	return ""
}

// includes are the class names include, contain and require name in ss,
// and the classes they inherit from, or in a statement within them.
func includes(ss []pp.Stmt) []string {
	var out []string
	for i := range ss {
		s := &ss[i]
		if s.Kind == pp.Include && (s.Name == "include" || s.Name == "contain" || s.Name == "require") {
			for _, a := range s.Args {
				out = append(out, classNames(a)...)
			}
		}
		if s.Kind == pp.Class && s.Parent != "" {
			out = append(out, s.Parent)
		}
		out = append(out, includes(s.Body)...)
		for _, b := range s.Branches {
			out = append(out, includes(b.Body)...)
		}
	}
	return out
}

// refusedDefinition is whether why is the reader's reason for refusing a
// class or define: one inside a block, or one whose name it doesn't
// take, as with define Apt::Source.
func refusedDefinition(why string) bool {
	return strings.HasPrefix(why, "defines a ") || strings.HasSuffix(why, " where the define's name goes") || strings.HasSuffix(why, " where the class's name goes")
}

// defines is whether ss, or a statement within them, defines a class or
// defined type named typ, Puppet's names read without case, or is a
// class or define the reader refused, which may be one. It looks inside
// every class, define and node, whether the catalog enters it or not.
func defines(ss []pp.Stmt, typ string) bool {
	for i := range ss {
		s := &ss[i]
		switch {
		case (s.Kind == pp.Define || s.Kind == pp.Class) && strings.EqualFold(strings.TrimPrefix(s.Name, "::"), typ),
			s.Kind == pp.Unknown && refusedDefinition(s.Why),
			defines(s.Body, typ):
			return true
		}
		for _, b := range s.Branches {
			if defines(b.Body, typ) {
				return true
			}
		}
	}
	return false
}

func sortedFiles(m map[string]*pp.File) []string {
	keys := map[string]string{}
	for k := range m {
		keys[k] = ""
	}
	return sortedKeys(keys)
}

// forgeNote is the note on a step converted from the Forge type typ.
func forgeNote(typ string) string {
	return "This step follows " + forge[typ] + "'s documented " + typ + ", as the version CI pins behaved under OpenVox; no file the converter read defines " + typ + ", and no file Puppet would autoload it from is on the modulepath, so check the hosts get it from " + forge[typ] + " and not from a module of your own."
}

var (
	cronName  = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	cronPart  = regexp.MustCompile(`^(?:\*|([0-9]{1,2})(?:-([0-9]{1,2}))?)(?:/([0-9]{1,2}))?$`)
	cronMacro = map[string]bool{"reboot": true, "yearly": true, "annually": true, "monthly": true, "weekly": true, "daily": true, "midnight": true, "hourly": true}
	hostName  = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)
	// As the repository and git steps check them.
	repoName  = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	aptWord   = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	keyName   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)
	gitRef    = regexp.MustCompile(`^[A-Za-z0-9._/][A-Za-z0-9._/-]*$`)
	commitHex = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// cronFields are the time attributes, in a cron line's order, with the
// numbers each takes.
var cronFields = []struct {
	k      string
	lo, hi int
}{{"minute", 0, 59}, {"hour", 0, 23}, {"monthday", 1, 31}, {"month", 1, 12}, {"weekday", 0, 7}}

const (
	cronPath  = "The step's file also sets PATH to the usual system directories, where Puppet sets none and cron uses its own default, /usr/bin:/bin."
	cronPlain = "Puppet kept this command in its catalog as plain text, and this step writes it into this circuit file, and keeps it in plans and state too: check it holds no secret, such as a password a tool takes as a plain argument, before you apply."
	cronWo    = "; a cron step's command is in plans and state, so have the command read the secret from a file on the host"
	hostsNote = "Puppet rewrites every entry of /etc/hosts it reads with tabs between the fields, and adds # HEADER lines at the top, as OpenVox did; this step changes this entry's line only."
	gitForce  = "A git step forces the checkout, discarding changes to tracked files, on every apply that moves it; check nothing on the host edits this checkout."
	saveKey   = "give key a hash with name and a source of puppet:///modules/MODULE/PATH, the armored key in a module's files/, or the armored key as content"
)

// word is attribute k as text: a string, or a number as written.
func word(r *resource, k string) (string, bool, string) {
	v, ok := r.attrs[k]
	switch {
	case !ok:
		return "", false, ""
	case v.Kind == pp.String:
		return v.Str, true, ""
	case v.Kind == pp.Int:
		return strconv.FormatInt(v.Int, 10), true, ""
	}
	return "", false, "sets " + k + " to something other than text or a number"
}

// flag is attribute k as Puppet's yumrepo and vcsrepo read a boolean.
func flag(r *resource, k string) (b, ok bool, why string) {
	v, ok := r.attrs[k]
	switch {
	case !ok:
		return false, false, ""
	case v.Kind == pp.Bool:
		return v.Bool, true, ""
	case v.Kind == pp.Int && (v.Int == 0 || v.Int == 1):
		return v.Int == 1, true, ""
	case v.Kind == pp.String && (v.Str == "0" || v.Str == "1"):
		return v.Str == "1", true, ""
	}
	return false, false, "sets " + k + " to something other than true, false, 1 or 0"
}

// nameOf is the resource's name: its name attribute, or its title.
func nameOf(r *resource, k string) (string, string) {
	n, ok, why := str(r, k)
	if !ok {
		n = r.title
	}
	return n, why
}

// cronFile is the /etc/cron.d file name a cron step for the job name
// gets: cron skips names with anything but letters, digits, - and _.
func cronFile(name string) string {
	if cronName.MatchString(name) {
		return name
	}
	return strings.Map(func(r rune) rune {
		if r < 0x80 && (unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_') {
			return r
		}
		return '-'
	}, name)
}

// cronValue reads one time field: a number, *, a range, any of those with
// a step, or a list of them, as text or a list.
func cronValue(v pp.Value, lo, hi int) (string, bool) {
	var parts []string
	switch v.Kind {
	case pp.Int:
		parts = []string{strconv.FormatInt(v.Int, 10)}
	case pp.String:
		parts = strings.Split(v.Str, ",")
	case pp.Array:
		for _, it := range v.Items {
			s, ok := cronValue(it, lo, hi)
			if !ok || it.Kind == pp.Array {
				return "", false
			}
			parts = append(parts, s)
		}
		if len(parts) == 0 {
			return "", false
		}
		return strings.Join(parts, ","), true
	default:
		return "", false
	}
	for _, p := range parts {
		m := cronPart.FindStringSubmatch(p)
		if m == nil {
			return "", false
		}
		n := func(i int) int { x, _ := strconv.Atoi(m[i]); return x }
		switch {
		case m[1] != "" && (n(1) < lo || n(1) > hi),
			m[2] != "" && (n(2) < n(1) || n(2) > hi),
			m[3] != "" && n(3) < 1:
			return "", false
		}
	}
	return strings.Join(parts, ","), true
}

// cron converts a cron resource to a cron step, whose job lives in a file
// of its own in /etc/cron.d. The command is never quoted: it may hold a
// password.
func (c *catalog) cron(r *resource) (string, []attr, string) {
	if why := other(r, "command", "minute", "hour", "monthday", "month", "weekday", "special", "user", "ensure", "name"); why != "" {
		return "", nil, why
	}
	switch e, _, why := str(r, "ensure"); {
	case why != "":
		return "", nil, why
	case e == "absent":
		return "", nil, "has ensure => absent, which a cron step has no form for: it deletes its job only when the step itself goes"
	case e != "" && e != "present":
		return "", nil, "has ensure => " + e + ", which the converter doesn't convert"
	}
	name, why := nameOf(r, "name")
	switch {
	case why != "":
		return "", nil, why
	case name == "" || strings.ContainsFunc(name, unicode.IsControl):
		return "", nil, "has an empty name, or one with a line break or other control character, which Puppet writes into the crontab's # Puppet Name: line"
	}
	file := cronFile(name)
	for _, o := range c.resources {
		if o == r || o.typ != "cron" {
			continue
		}
		if n, _ := nameOf(o, "name"); cronFile(n) == file {
			return "", nil, "has a name that becomes the same file in /etc/cron.d, " + file + ", as " + o.ref() + "'s"
		}
	}
	when := ""
	if s, ok, why := str(r, "special"); why != "" {
		return "", nil, why
	} else if ok {
		if !cronMacro[s] {
			return "", nil, "gives special something other than one of cron's @ schedules, such as daily"
		}
		when = "@" + s
	}
	var fields []string
	for _, f := range cronFields {
		v, ok := r.attrs[f.k]
		if !ok || v.Kind == pp.String && v.Str == "absent" {
			fields = append(fields, "*")
			continue
		}
		if when != "" {
			return "", nil, "sets both special and " + f.k + ", where the converter takes one or the other"
		}
		s, ok := cronValue(v, f.lo, f.hi)
		if !ok {
			return "", nil, "gives " + f.k + " something other than numbers from " + strconv.Itoa(f.lo) + " to " + strconv.Itoa(f.hi) + ", *, ranges, steps and lists of them, which the converter reads"
		}
		fields = append(fields, s)
	}
	if when == "" {
		when = strings.Join(fields, " ")
	}
	cmd, ok, why := str(r, "command")
	switch {
	case why != "":
		return "", nil, why
	case !ok || strings.TrimSpace(cmd) == "":
		return "", nil, "has no command, which Puppet needs"
	case strings.ContainsFunc(cmd, unicode.IsControl):
		return "", nil, "has a command with a line break or other control character, which would break the job's line"
	case convert.LooksSecret(cmd) || credential(cmd):
		return "", nil, "has a command that may pass a secret on its command line, such as a password flag or a variable named like one" + cronWo
	case strings.Contains(cmd, "%"):
		return "", nil, "has a % in its command, which Puppet writes as it is, as OpenVox did, so cron reads it as a line break, and a cron step escapes it"
	}
	user := "root"
	if u, ok, why := str(r, "user"); why != "" {
		return "", nil, why
	} else if ok {
		if (account.UserSpec{Name: u}).Validate() != nil {
			return "", nil, "gives user something other than a user's name"
		}
		user = u
	}
	job := schedule.Cron{Name: file, Schedule: when, User: user, Command: cmd}
	if job.Validate() != nil {
		return "", nil, "can't be a cron step"
	}
	// 0600, as a crontab is, so only root can read the command.
	attrs := []attr{{k: "name", v: cty.StringVal(file)}, {k: "schedule", v: cty.StringVal(when)}, {k: "command", v: cty.StringVal(cmd)}, {k: "mode", v: cty.StringVal("0600")}}
	if user != "root" {
		attrs = append(attrs, attr{k: "user", v: cty.StringVal(user)})
	}
	marker := "its # Puppet Name: line"
	if plainWord.MatchString(name) && !convert.LooksSecret(name) {
		marker = "the line # Puppet Name: " + name
	}
	r.notes = append(r.notes, "Puppet keeps this job in "+user+"'s crontab, below "+marker+", as OpenVox did, where this step keeps it in "+job.Path()+", 0600. Delete both lines from "+user+"'s crontab, with crontab -e -u "+user+", or the job runs twice. "+cronPath, cronPlain)
	return "cron", attrs, ""
}

// host converts a host resource to a line step on /etc/hosts, matching
// the entry by its name, the second field, as Puppet finds it.
func (c *catalog) host(r *resource) (string, []attr, string) {
	if why := other(r, "ip", "host_aliases", "comment", "ensure", "name"); why != "" {
		return "", nil, why
	}
	name, why := nameOf(r, "name")
	switch {
	case why != "":
		return "", nil, why
	case !hostName.MatchString(name):
		return "", nil, "has a name that isn't a host name: letters, digits, ., - and _"
	}
	attrs := []attr{{k: "path", v: cty.StringVal("/etc/hosts")}, {k: "regexp", v: cty.StringVal(`^[ \t]*[^ \t#]+[ \t]+` + regexp.QuoteMeta(name) + `([ \t]|$)`)}}
	switch e, _, why := str(r, "ensure"); {
	case why != "":
		return "", nil, why
	case e == "absent":
		r.notes = append(r.notes, hostsNote)
		return "line", append(attrs, attr{k: "state", v: cty.StringVal("absent")}), ""
	case e != "" && e != "present":
		return "", nil, "has ensure => " + e + ", which the converter doesn't convert"
	}
	ip, ok, why := str(r, "ip")
	switch {
	case why != "":
		return "", nil, why
	case !ok:
		return "", nil, "has no ip, which Puppet needs"
	}
	if _, err := netip.ParseAddr(ip); err != nil {
		return "", nil, "gives ip something other than an IPv4 or IPv6 address"
	}
	line := ip + "\t" + name
	aliases, _, why := texts(r, "host_aliases")
	if why != "" {
		return "", nil, why
	}
	for _, a := range aliases {
		if !hostName.MatchString(a) {
			return "", nil, "gives host_aliases something other than host names"
		}
	}
	if len(aliases) > 0 {
		line += "\t" + strings.Join(aliases, " ")
	}
	cm, hasComment, why := str(r, "comment")
	switch {
	case why != "":
		return "", nil, why
	case strings.ContainsFunc(cm, unicode.IsControl):
		return "", nil, "has a comment with a line break or other control character"
	case hasComment && cm != "":
		line += "\t# " + cm
	default:
		r.notes = append(r.notes, "Puppet keeps the comment an entry for "+name+" already has, as OpenVox did, where this step's line has none.")
	}
	if (edit.Line{Line: line, Regexp: attrs[1].v.AsString()}).Validate() != nil {
		return "", nil, "can't be a line step"
	}
	r.notes = append(r.notes, hostsNote)
	return "line", append(attrs, attr{k: "line", v: cty.StringVal(line)}), ""
}

// login is why the URL raw, given to k, holds a credential, or "": a
// password, any user for http or https, text that looks like a secret,
// or a query or fragment that names one or a signature, as
// convert.SecretQuery reads them. git@host:path is a user and no
// credential.
func login(raw, k, step string) string {
	web := strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://")
	rest := raw
	if _, after, ok := strings.Cut(raw, "://"); ok {
		rest = after
	}
	authority, _, _ := strings.Cut(rest, "/")
	pass := false
	if u, err := url.Parse(raw); err == nil && u.User != nil {
		_, pass = u.User.Password()
	}
	switch {
	case convert.LooksSecret(raw) || pass || web && strings.Contains(authority, "@"):
		return "has a login in its " + k + ", and a " + step + " step's URL is in plans and state; keep the login on the host instead"
	}
	_, q, _ := strings.Cut(rest, "?")
	q, frag, _ := strings.Cut(q, "#")
	if _, f, ok := strings.Cut(rest, "#"); ok {
		frag = f
	}
	if convert.SecretQuery(q, true) || convert.SecretQuery(frag, false) {
		return "has a secret in its " + k + "'s query or fragment, such as a token or a signed URL's signature, and a " + step + " step's URL is in plans and state; keep the credential on the host instead"
	}
	return ""
}

// repoURL takes the attribute k of r as a repository's URL, or says why
// not. The URL is never quoted: it can hold a login.
func repoURL(r *resource, k string) (string, string) {
	v, ok, why := str(r, k)
	switch {
	case why != "":
		return "", "gives " + k + " something other than one URL"
	case !ok:
		return "", "has no " + k + ", and a repository step takes one"
	}
	if why := login(v, k, "repository"); why != "" {
		return "", why
	}
	if u, err := url.Parse(v); err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" || strings.HasPrefix(u.Host, "-") || strings.ContainsFunc(v, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return "", "gives " + k + " something other than an http or https URL with a host, which a repository step needs"
	}
	return v, ""
}

// armored reads the key from src, puppet:///modules/MODULE/PATH, as a
// repository step's key, which has to be ASCII-armored, into the files
// the circuit is written with.
func (c *catalog) armored(src pp.Value) (attr, string, string) {
	out, raw, why := c.source(&resource{attrs: map[string]pp.Value{"source": src}})
	switch {
	case why != "":
		return attr{}, "", strings.Replace(why, "source", "key source", 1)
	case !strings.Contains(string(raw), "-----BEGIN PGP PUBLIC KEY BLOCK-----"):
		return attr{}, "", "has the key " + out + ", which isn't an ASCII-armored public key, as a repository step needs"
	}
	if c.res.Files == nil {
		c.res.Files = map[string][]byte{}
	}
	c.res.Files[out] = raw
	return attr{k: "key", raw: `file("${path.module}/` + quoted(out) + `")`}, string(raw), ""
}

// placesKey is whether f is a file resource that puts a source at its
// path and converts to a file step: one left for review, such as with
// replace => false, may leave another key there. Its step is worked out
// here as write does, and the notes that adds are dropped, as write adds
// them again.
func (c *catalog) placesKey(f *resource) bool {
	if f == nil || f.typ != "file" || f.inBranch {
		return false
	}
	if _, ok := f.attrs["source"]; !ok {
		return false
	}
	notes := f.notes
	block, _, why := c.step(f)
	f.notes = notes
	return block == "file" && why == ""
}

// keyText is an armored key given as content, or why it isn't one.
func keyText(v pp.Value) (attr, string, string) {
	if v.Kind != pp.String || !strings.Contains(v.Str, "-----BEGIN PGP PUBLIC KEY BLOCK-----") || controls(v.Str, "\t\n\r") {
		return attr{}, "", "gives its key content something other than an ASCII-armored public key, as a repository step needs"
	}
	return attr{k: "key", v: cty.StringVal(v.Str)}, v.Str, ""
}

// yumrepo converts a yumrepo resource to a repository step. Puppet
// writes the same file the step does, /etc/yum.repos.d/NAME.repo, so the
// step replaces it.
func (c *catalog) yumrepo(r *resource) (string, []attr, string) {
	if why := other(r, "baseurl", "gpgkey", "gpgcheck", "enabled", "descr", "priority", "ensure", "name"); why != "" {
		return "", nil, why
	}
	switch e, _, why := str(r, "ensure"); {
	case why != "":
		return "", nil, why
	case e == "absent":
		return "", nil, "has ensure => absent, which a repository step has no form for: on_remove = \"delete\" removes its files only when the step itself goes"
	case e != "" && e != "present":
		return "", nil, "has ensure => " + e + ", which the converter doesn't convert"
	}
	name, why := nameOf(r, "name")
	switch {
	case why != "":
		return "", nil, why
	case !repoName.MatchString(name):
		return "", nil, "has a name that isn't one a repository step takes: letters, digits, ., - and _"
	}
	base, why := repoURL(r, "baseurl")
	if why != "" {
		return "", nil, why
	}
	var notes []string
	for _, k := range []string{"gpgcheck", "enabled"} {
		b, ok, why := flag(r, k)
		switch {
		case why != "":
			return "", nil, why
		case ok && !b && k == "gpgcheck":
			return "", nil, "sets gpgcheck to 0, and a repository step always checks signatures"
		case ok && !b:
			return "", nil, "sets enabled to 0, and a repository step always enables the repository"
		case !ok && k == "gpgcheck":
			notes = append(notes, "Puppet writes no gpgcheck into the .repo file, so dnf takes the one in dnf.conf; this step writes gpgcheck=1.")
		}
	}
	key, ok, why := str(r, "gpgkey")
	keyPath, isFile := strings.CutPrefix(key, "file://")
	switch {
	case ok && login(key, "gpgkey", "repository") != "":
		return "", nil, login(key, "gpgkey", "repository")
	case why != "":
		return "", nil, "gives gpgkey something other than one file:// path"
	case !ok:
		return "", nil, "has no gpgkey, and a repository step needs the armored key itself; put it in place with a file resource from a module's files/ and point gpgkey at it with file://"
	case !isFile:
		return "", nil, "gives gpgkey something other than one file:// path, such as a URL dnf downloads, and a repository step needs the armored key itself"
	case strings.ContainsAny(keyPath, "%?#") || !path.IsAbs(keyPath) || path.Clean(keyPath) != keyPath:
		// dnf reads gpgkey as a URL, decoding %xx and cutting at ? or #.
		return "", nil, "gives gpgkey a file:// path that isn't absolute and clean, or has %, ? or # in it, which dnf decodes or cuts off"
	}
	// Puppet only writes gpgkey into the .repo file, so the key is what the
	// file resource at that path puts there.
	f := c.index[refKey("file", keyPath)]
	if !c.placesKey(f) {
		return "", nil, "gives gpgkey a path that no file resource the converter converts puts a source from a module's files/ at, so the converter can't tell which key dnf checks it against"
	}
	src, data, why := c.armored(f.attrs["source"])
	if why != "" {
		return "", nil, why
	}
	rp := repo.Repo{Name: name, URL: base, Key: data}
	if p, ok, why := word(r, "priority"); why != "" {
		return "", nil, why
	} else if ok {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 99 {
			return "", nil, "gives priority something other than a whole number from 1 to 99"
		}
		rp.Priority = n
	}
	if rp.Validate(modpkg.RPM) != nil {
		return "", nil, "can't be a repository step"
	}
	attrs := []attr{{k: "name", v: cty.StringVal(name)}, {k: "url", v: cty.StringVal(base)}, src}
	if rp.Priority != 0 {
		attrs = append(attrs, attr{k: "priority", v: cty.NumberIntVal(int64(rp.Priority))})
	}
	notes = append(notes, "Puppet only writes gpgkey=file://"+keyPath+" into the .repo file and leaves the key to "+f.ref()+"; this step writes the key that file puts there to /etc/pki/rpm-gpg/RPM-GPG-KEY-conn3x-"+name+" and points the repository at that.")
	if _, ok := r.attrs["descr"]; ok {
		notes = append(notes, "descr dropped: Puppet writes it into the .repo file as name=, where this step writes the repository's own name.")
	}
	r.notes = append(r.notes, append(notes, "Apply this step to Red Hat family hosts only: on Debian and Ubuntu a repository step needs suites, which a dnf repository has none of, so it stops with an error there.")...)
	return "repository", attrs, ""
}

// aptSource converts an apt::source, from puppetlabs-apt, to a
// repository step, from the parameters the module documents.
func (c *catalog) aptSource(r *resource) (string, []attr, string) {
	if why := c.shadowWhy(r.typ); why != "" {
		return "", nil, why
	}
	if why := other(r, "location", "release", "repos", "key", "ensure", "comment", "notify_update"); why != "" {
		return "", nil, why
	}
	switch e, _, why := str(r, "ensure"); {
	case why != "":
		return "", nil, why
	case e == "absent":
		return "", nil, "has ensure => absent, which a repository step has no form for: on_remove = \"delete\" removes its files only when the step itself goes"
	case e != "" && e != "present":
		return "", nil, "has ensure => " + e + ", which apt::source doesn't take"
	}
	name := r.title
	if !repoName.MatchString(name) {
		return "", nil, "has a title that isn't a name a repository step takes: letters, digits, ., - and _"
	}
	uri, why := repoURL(r, "location")
	if why != "" {
		return "", nil, why
	}
	suite, ok, why := str(r, "release")
	switch {
	case why != "":
		return "", nil, "gives release something other than one suite"
	case !ok:
		return "", nil, "has no release, so apt::source uses the host's codename, and a repository step needs the suite itself"
	case !aptWord.MatchString(suite):
		return "", nil, "gives release something other than one suite, such as trixie; a flat repository's path doesn't convert"
	}
	comps := []string{"main"}
	if cs, ok, why := texts(r, "repos"); why != "" {
		return "", nil, why
	} else if ok {
		comps = strings.Fields(strings.Join(cs, " "))
	}
	if len(comps) == 0 {
		return "", nil, "gives repos no component"
	}
	for _, w := range comps {
		if !aptWord.MatchString(w) {
			return "", nil, "gives repos something other than components, such as main"
		}
	}
	var notes []string
	if b, ok, why := flag(r, "notify_update"); why != "" {
		return "", nil, why
	} else if ok && !b {
		notes = append(notes, "notify_update dropped: Puppet doesn't run apt-get update for this source, and this step does after writing it.")
	}
	k, ok := r.attrs["key"]
	switch {
	case !ok:
		return "", nil, "has no key, and a repository step needs the armored key itself; " + saveKey
	case k.Kind != pp.Hash:
		return "", nil, "gives key a key ID, which Puppet looks up on a keyserver, and a repository step needs the armored key itself; " + saveKey
	}
	kv := map[string]pp.Value{}
	for i, kk := range k.Keys {
		if kk.Kind != pp.String {
			return "", nil, "gives key a hash with a key that isn't text"
		}
		kv[kk.Str] = k.Items[i]
	}
	for kk := range kv {
		if kk != "name" && kk != "source" && kk != "content" {
			return "", nil, "gives key a hash with " + shown(kk, "a key") + ", where only name with source or content converts; " + saveKey
		}
	}
	kn, hasName := kv["name"]
	ksrc, hasSrc := kv["source"]
	kc, hasContent := kv["content"]
	var key attr
	var data string
	switch {
	case !hasName || kn.Kind != pp.String || !keyName.MatchString(kn.Str):
		return "", nil, "gives key no name, or one that isn't a plain file name, such as example.asc; " + saveKey
	case hasSrc == hasContent:
		return "", nil, "gives key neither or both of source and content; " + saveKey
	case hasSrc && (ksrc.Kind != pp.String || !strings.HasPrefix(ksrc.Str, "puppet:///modules/")):
		return "", nil, "gives key a source other than puppet:///modules/MODULE/PATH, such as a URL Puppet downloads, and a repository step needs the armored key itself; " + saveKey
	case hasSrc:
		key, data, why = c.armored(ksrc)
	default:
		key, data, why = keyText(kc)
	}
	if why != "" {
		return "", nil, why
	}
	rp := repo.Repo{Name: name, URL: uri, Key: data, Suites: []string{suite}, Components: comps}
	if rp.Validate(modpkg.Deb) != nil {
		return "", nil, "can't be a repository step"
	}
	attrs := []attr{{k: "name", v: cty.StringVal(name)}, {k: "url", v: cty.StringVal(uri)}, key,
		{k: "suites", v: cty.ListVal([]cty.Value{cty.StringVal(suite)})}}
	if len(comps) != 1 || comps[0] != "main" {
		vs := make([]cty.Value, len(comps))
		for i, s := range comps {
			vs[i] = cty.StringVal(s)
		}
		attrs = append(attrs, attr{k: "components", v: cty.ListVal(vs)})
	}
	if _, ok := r.attrs["comment"]; ok {
		notes = append(notes, "comment dropped: Puppet writes it into the .list file, and this step's .sources file has none.")
	}
	r.notes = append(r.notes, append(notes,
		"Delete /etc/apt/sources.list.d/"+name+".list and /etc/apt/keyrings/"+kn.Str+", which Puppet wrote, before this step runs: apt refuses one source signed by two key files, as it did beside OpenVox's, so the step's apt-get update fails until they're gone.",
		"apt::source also declares class apt, which wrote /etc/apt/sources.list, /etc/apt/preferences and /etc/apt/apt.conf.d/15update-stamp, as OpenVox did; this step writes none of them.",
		"Apply this step to Debian and Ubuntu hosts only: elsewhere a repository step writes a dnf or zypper repository from the same URL.", forgeNote("apt::source"))...)
	return "repository", attrs, ""
}

// vcsrepo converts a vcsrepo, from puppetlabs-vcsrepo, with provider =>
// git, to a git step, from the parameters the module documents. The
// source is never quoted: it can hold a login.
func (c *catalog) vcsrepo(r *resource) (string, []attr, string) {
	if why := c.shadowWhy(r.typ); why != "" {
		return "", nil, why
	}
	if why := other(r, "ensure", "provider", "source", "revision", "depth", "identity", "submodules", "path", "keep_local_changes"); why != "" {
		return "", nil, why
	}
	if p, _, why := str(r, "provider"); why != "" || p != "git" {
		return "", nil, "sets no provider => git, and only git converts"
	}
	ensure, _, why := str(r, "ensure")
	if why != "" {
		return "", nil, why
	}
	rev, hasRev, why := str(r, "revision")
	switch {
	case why != "":
		return "", nil, "gives revision something other than a branch, tag or commit"
	case hasRev && (!gitRef.MatchString(rev) || strings.HasPrefix(rev, "-")):
		return "", nil, "gives revision something other than a branch, tag or commit"
	case ensure == "latest":
	case ensure == "":
		return "", nil, "sets no ensure, where the converter takes latest, or present with a revision"
	case ensure == "present" && !hasRev:
		return "", nil, "has ensure => present and no revision, so Puppet clones it once and leaves it there when the branch moves on, as OpenVox did, where a git step follows the remote's default branch"
	case ensure == "present":
	default:
		return "", nil, "has ensure => " + ensure + ", which the converter doesn't convert"
	}
	if b, _, why := flag(r, "keep_local_changes"); why != "" {
		return "", nil, why
	} else if b {
		return "", nil, "sets keep_local_changes, and a git step forces the checkout, discarding changes to tracked files"
	}
	dest, why := nameOf(r, "path")
	if why != "" || !path.IsAbs(dest) || path.Clean(dest) != dest || strings.ContainsFunc(dest, unicode.IsControl) {
		return "", nil, "has a path that isn't absolute and clean, as a git step's dest must be"
	}
	src, ok, why := str(r, "source")
	switch {
	case why != "":
		return "", nil, "gives source something other than one URL, such as a hash of remotes"
	case !ok:
		return "", nil, "has no source, and a git step clones one"
	}
	if why := login(src, "source", "git"); why != "" {
		return "", nil, why
	}
	g := fetch.Git{Repo: src, Dest: dest, Ref: rev, Submodules: true}
	if strings.ContainsFunc(src, unicode.IsControl) || dashHost(src) {
		return "", nil, "gives source a URL with a control character, or whose user or host starts with -, which ssh would read as an option"
	}
	if d, ok, why := word(r, "depth"); why != "" {
		return "", nil, why
	} else if ok {
		n, err := strconv.Atoi(d)
		if err != nil || n < 1 {
			return "", nil, "gives depth something other than a whole number from 1"
		}
		g.Depth = n
	}
	if id, ok, why := str(r, "identity"); why != "" {
		return "", nil, why
	} else if ok {
		g.KeyFile = id
	}
	// vcsrepo checks submodules out unless told not to, and a git step
	// only when told to.
	if b, ok, why := flag(r, "submodules"); why != "" {
		return "", nil, why
	} else if ok {
		g.Submodules = b
	}
	if err := g.Validate(); err != nil {
		return "", nil, "can't be a git step: its source, identity or revision is one a git step refuses, such as plain http with a branch, or an identity for an https URL"
	}
	attrs := []attr{{k: "repo", v: cty.StringVal(src)}, {k: "dest", v: cty.StringVal(dest)}}
	if rev != "" {
		attrs = append(attrs, attr{k: "ref", v: cty.StringVal(rev)})
	}
	if g.Depth > 0 {
		attrs = append(attrs, attr{k: "depth", v: cty.NumberIntVal(int64(g.Depth))})
	}
	if g.KeyFile != "" {
		attrs = append(attrs, attr{k: "key_file", v: cty.StringVal(g.KeyFile)})
	}
	if g.Submodules {
		attrs = append(attrs, attr{k: "submodules", v: cty.True})
	}
	if !commitHex.MatchString(rev) {
		r.notes = append(r.notes, "Puppet checks a branch out on a local branch of that name, as OpenVox did, and with no revision the remote's default branch, where this step checks out its commit detached, on no branch; a tag both check out detached.")
	}
	r.notes = append(r.notes, gitForce, forgeNote("vcsrepo"))
	return "git", attrs, ""
}

// dashHost is whether the user or host of raw, a URL or git's
// user@host:path, starts with -, which ssh would read as an option, as
// in ssh://-oProxyCommand=x/a.git.
func dashHost(raw string) bool {
	rest, scheme := raw, strings.Contains(raw, "://")
	if scheme {
		_, rest, _ = strings.Cut(raw, "://")
	}
	authority, _, _ := strings.Cut(rest, "/")
	if !scheme {
		authority, _, _ = strings.Cut(rest, ":")
	}
	if a, err := url.PathUnescape(authority); err == nil {
		authority = a
	}
	user, host, ok := strings.Cut(authority, "@")
	if !ok {
		user, host = "", authority
	}
	return strings.HasPrefix(raw, "-") || strings.HasPrefix(user, "-") || strings.HasPrefix(host, "-")
}
