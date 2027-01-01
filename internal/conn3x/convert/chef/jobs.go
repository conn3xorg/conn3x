// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package chef

import (
	"fmt"
	"maps"
	"math"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"github.com/opentofu/opentofu/internal/conn3x/convert/chef/ruby"
	"github.com/opentofu/opentofu/internal/conn3x/modules/account"
	"github.com/opentofu/opentofu/internal/conn3x/modules/fetch"
	modpkg "github.com/opentofu/opentofu/internal/conn3x/modules/pkg"
	"github.com/opentofu/opentofu/internal/conn3x/modules/repo"
	"github.com/opentofu/opentofu/internal/conn3x/modules/schedule"
)

// What Cinc 19.4.46 did with the cron, repos and checkout cookbooks, in
// testdata/cron.cinc.json, apt.cinc.json, yum.cinc.json and
// checkout.cinc.json, is behind each note and reason here that says what
// Chef does:
//
//   - cron writes the job into the user's crontab, below the line
//     "# Chef Name: NAME". cron_d writes /etc/cron.d/NAME, mode 0600 or
//     the mode it sets, as the step does with mode = "0600", with
//     a comment and a blank line above the job line a cron step writes,
//     and fails on a name with anything but letters, digits, - and _.
//     Neither sets PATH, and neither escapes a %.
//   - apt_repository writes /etc/apt/sources.list.d/NAME.list, signed by
//     the key it dearmors into /etc/apt/keyrings/NAME.gpg, and does
//     nothing on Rocky Linux. apt then refuses a step's .sources file for
//     the same source, signed by its own key file.
//   - yum_repository writes /etc/yum.repos.d/NAME.repo, the file a
//     repository step writes, with gpgkey as it's given.
//   - git checks out a branch named in revision on a local branch of that
//     name, or of checkout_branch's, and HEAD or a tag detached, and fails
//     when the directory above destination isn't there.

var (
	cronName  = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	cronPart  = regexp.MustCompile(`^(?:\*|([0-9]{1,2})(?:-([0-9]{1,2}))?)(?:/([0-9]{1,2}))?$`)
	cronMacro = set("@reboot", "@yearly", "@annually", "@monthly", "@weekly", "@daily", "@midnight", "@hourly")
	// As the repository and git steps check them.
	repoName  = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	aptWord   = regexp.MustCompile(`^[A-Za-z0-9_./-]+$`)
	keyID     = regexp.MustCompile(`^(?:0x)?(?:[0-9A-Fa-f]{8}|[0-9A-Fa-f]{16}|[0-9A-Fa-f]{40})$`)
	gitRef    = regexp.MustCompile(`^[A-Za-z0-9._/][A-Za-z0-9._/-]*$`)
	commitHex = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// cronFields are the time fields, in a cron line's order, with the
// numbers each takes.
var cronFields = []struct {
	k      string
	lo, hi int
}{{"minute", 0, 59}, {"hour", 0, 23}, {"day", 1, 31}, {"month", 1, 12}, {"weekday", 0, 7}}

// cronPath is said of both cron resources, as neither sets PATH.
const cronPath = "The step's file also sets PATH to the usual system directories, where Chef sets none and cron uses its own default, /usr/bin:/bin."

// oneAction is the one action of actions, def when none is set, or none
// for a resource that does nothing.
func oneAction(actions []string, def string) (act string, none bool, why string) {
	switch {
	case actions == nil:
		return def, false, ""
	case len(actions) == 0 || slices.Equal(actions, []string{"nothing"}):
		return "", true, ""
	case len(actions) > 1:
		return "", false, fmt.Sprintf("has actions %s, where the converter takes one", syms(actions))
	}
	return actions[0], false, ""
}

// controlOrSpace is whether s holds a control character or white space.
func controlOrSpace(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) })
}

// cronField reads v as one cron time field taking numbers from lo to hi:
// a number, *, a range, any of those with a step, or a list of them.
func cronField(v ruby.Value, lo, hi int) (string, bool) {
	s := v.Str
	switch {
	case v.Kind == ruby.Int:
		s = strconv.FormatInt(v.Int, 10)
	case !plain(v):
		return "", false
	}
	for _, part := range strings.Split(s, ",") {
		m := cronPart.FindStringSubmatch(part)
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
	return s, true
}

// cronStep converts a cron or cron_d resource named name to a cron step,
// whose job lives in a file of its own in /etc/cron.d. The command is
// never quoted: it often holds a password or token.
func cronStep(kind, name string, actions []string, g given) (step, string) {
	act, none, why := oneAction(actions, "create")
	switch {
	case why != "":
		return step{}, why
	case none:
		return step{}, ""
	case act == "delete":
		return step{}, "has action :delete, which a cron step has no form for: it deletes its job only when the step itself goes"
	case act != "create":
		return step{}, fmt.Sprintf("has action :%s, which the converter doesn't convert", act)
	}
	file := name
	switch {
	case kind == "cron_d" && !cronName.MatchString(name):
		return step{}, fmt.Sprintf("has the name %s, with something other than letters, digits, - and _, which Chef refuses for cron_d, as Cinc did with a dot in it", quote(name))
	case strings.ContainsFunc(name, unicode.IsControl):
		return step{}, "has a name with a line break or other control character, which Chef writes into the crontab's # Chef Name: line"
	case !cronName.MatchString(name):
		file = convert.Slug(name)
	}
	macro := "predefined_value"
	if kind == "cron" {
		macro = "time"
	}
	when := ""
	if v, line, ok := g.take(macro); ok {
		switch {
		case kind == "cron_d" && plain(v) && cronMacro[v.Str]:
			when = v.Str
		case kind == "cron" && v.Kind == ruby.Symbol && cronMacro["@"+v.Str]:
			when = "@" + v.Str
		default:
			return step{}, fmt.Sprintf("gives %s something other than one of cron's @ schedules, such as @daily, at line %d", macro, line)
		}
	}
	var fields []string
	for _, f := range cronFields {
		v, line, ok := g.take(f.k)
		if !ok {
			fields = append(fields, "*")
			continue
		}
		if when != "" {
			return step{}, fmt.Sprintf("sets both %s and %s, at line %d, where the converter takes one or the other", macro, f.k, line)
		}
		s, ok := cronField(v, f.lo, f.hi)
		if !ok {
			return step{}, fmt.Sprintf("gives %s something other than a cron field at line %d: numbers from %d to %d, *, ranges, steps and lists of them, which the converter reads", f.k, line, f.lo, f.hi)
		}
		fields = append(fields, s)
	}
	if when == "" {
		when = strings.Join(fields, " ")
	}
	v, line, ok := g.take("command")
	switch {
	case !ok:
		return step{}, "has no command, which Chef needs"
	case !plain(v):
		return step{}, fmt.Sprintf("gives command something other than plain text at line %d", line)
	case strings.ContainsRune(v.Str, 0):
		return step{}, fmt.Sprintf("gives command a NUL byte at line %d", line)
	case strings.ContainsFunc(v.Str, unicode.IsControl):
		return step{}, fmt.Sprintf("gives command a line break or other control character at line %d, which would break the job's line", line)
	case strings.TrimSpace(v.Str) == "":
		return step{}, fmt.Sprintf("gives command no command at line %d", line)
	case strings.Contains(v.Str, "%"):
		return step{}, fmt.Sprintf("has a %% in its command at line %d, which Chef writes as it is, as Cinc did, so cron reads it as a line break, and a cron step escapes it", line)
	case convert.LooksSecret(v.Str) || credentialCommand(v.Str):
		return step{}, fmt.Sprintf("has a command at line %d that looks like it holds a password or token, such as mysql's -p, --password, a user:password login, a variable named like a secret or a token in a URL. A cron step's command is in plans and state; have the command read the secret from a file on the host", line)
	}
	user := "root"
	if u, line, ok := g.take("user"); ok {
		if !plain(u) || (account.UserSpec{Name: u.Str}).Validate() != nil {
			return step{}, fmt.Sprintf("gives user something other than a user's name at line %d", line)
		}
		user = u.Str
	}
	job := schedule.Cron{Name: file, Schedule: when, User: user, Command: v.Str}
	if job.Validate() != nil {
		return step{}, "can't be a cron step"
	}
	// 0600, as Chef's cron_d writes by default and a crontab is, so only
	// root can read the command; or cron_d's own mode.
	mode := "0600"
	if m, line, ok := g.take("mode"); ok {
		if mode, ok = octal(m); !ok || mode != "0600" && mode != "0644" {
			return step{}, fmt.Sprintf("gives mode something other than 0600 or 0644 at line %d, the two a cron step writes", line)
		}
	}
	st := step{block: "cron", attrs: []attr{{k: "name", v: cty.StringVal(file)}, {k: "schedule", v: cty.StringVal(when)}, {k: "command", v: cty.StringVal(v.Str)}, {k: "mode", v: cty.StringVal(mode)}}}
	if user != "root" {
		st.attrs = append(st.attrs, attr{k: "user", v: cty.StringVal(user)})
	}
	if kind == "cron_d" {
		st.notes = append(st.notes, cronPath)
	} else {
		st.notes = append(st.notes, fmt.Sprintf("Chef keeps this job in %[1]s's crontab, below the line # Chef Name: %[2]s, as Cinc did, where this step keeps it in %[3]s, 0600. Delete both lines from %[1]s's crontab, with crontab -e -u %[1]s, or the job runs twice. %[4]s", user, quote(name), job.Path(), cronPath))
	}
	return st, ""
}

// mysqlClients are the programs that take a password glued to -p.
var mysqlClients = set("mysql", "mysqldump", "mysqladmin", "mysqlcheck", "mysqlimport", "mysqlshow", "mysqlpump",
	"mariadb", "mariadb-dump", "mariadb-admin", "mariadb-check", "mariadb-import", "mariadb-show")

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*$`)

// credentialCommand is whether cmd has a part shaped like a credential:
// mysql's -pSECRET, --password, a user:password after -u or --user, an
// Authorization header, NAME=value or --name=value where the name looks
// like a secret's, or a URL with a secret in its query or fragment,
// read from the whole command (convert.CommandURLSecret).
//
// -p with a value glued on counts only when a MySQL or MariaDB client is
// anywhere in the command, not only first, so that cd /x && mysqldump and
// /usr/bin/mysql are caught; elsewhere -p is too common a flag, as in
// find -perm or -print, to be read as a password. A false match only
// leaves the job for review.
func credentialCommand(cmd string) bool {
	// Whole, since splitting at & would cut a query short of its signature.
	if convert.CommandURLSecret(cmd) {
		return true
	}
	// Each command of a list or pipeline on its own, so a client's -p rule
	// doesn't reach pigz -p4 after a |.
	for _, seg := range strings.FieldsFunc(cmd, func(r rune) bool { return strings.ContainsRune(";&|\n", r) }) {
		if credentialSegment(seg) {
			return true
		}
	}
	return false
}

// placeName is a name for where a secret is, or what kind, not the secret,
// such as password_file or key_id.
var placeName = regexp.MustCompile(`(^|_)(file|path|command|type|key_id)$`)

func credentialSegment(seg string) bool {
	words := strings.FieldsFunc(seg, func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune("()`", r) })
	for i := range words {
		words[i] = strings.Trim(words[i], `'"`)
	}
	mysql := slices.ContainsFunc(words, func(w string) bool { return mysqlClients[path.Base(w)] })
	for i, w := range words {
		lw := strings.ToLower(w)
		next := ""
		if i+1 < len(words) {
			next = words[i+1]
		}
		switch {
		case mysql && len(w) > 2 && strings.HasPrefix(w, "-p"),
			lw == "--password" || strings.HasPrefix(lw, "--password="),
			(w == "-u" || w == "--user") && strings.Contains(next, ":"),
			(strings.HasPrefix(w, "--user=") || len(w) > 2 && strings.HasPrefix(w, "-u")) && strings.Contains(w, ":"),
			lw == "authorization:" || lw == "proxy-authorization:",
			strings.Contains(w, "://") && convert.SecretURL(w):
			return true
		}
		if k, _, ok := strings.Cut(w, "="); ok {
			k = strings.TrimLeft(k, "-")
			if envName.MatchString(k) && !placeName.MatchString(strings.ToLower(strings.ReplaceAll(k, "-", "_"))) && convert.Secretish(k) {
				return true
			}
		}
	}
	return false
}

// dashHost is whether the user or host of raw, a URL or git's user@host:path,
// starts with -, which ssh would read as an option, as in
// ssh://-oProxyCommand=x/a.git.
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

// repoURL takes v, given to k, as a repository's URL, or says why not.
// The URL is never quoted: it can hold a login.
func repoURL(v ruby.Value, k string, line int) (string, string) {
	if v.Kind == ruby.Array && len(v.Items) == 1 {
		v = v.Items[0]
	}
	switch {
	case v.Kind == ruby.Array:
		return "", fmt.Sprintf("gives %s more than one URL at line %d, and a repository step takes one", k, line)
	case !plain(v):
		return "", fmt.Sprintf("gives %s something other than one URL at line %d", k, line)
	case strings.ContainsRune(v.Str, 0):
		return "", fmt.Sprintf("gives %s a NUL byte at line %d", k, line)
	case strings.HasPrefix(v.Str, "ppa:"):
		return "", fmt.Sprintf("gives %s a Launchpad PPA at line %d, which Chef looks up on Launchpad, and a repository step needs the URL and key themselves", k, line)
	}
	u, login, err := parseURL(v.Str)
	switch {
	// Before login: a query such as ?token=x also looks like a secret.
	case err == nil && (convert.SecretQuery(u.RawQuery, true) || convert.SecretQuery(u.Fragment, false)):
		return "", fmt.Sprintf("has a secret in its %s's query or fragment, such as a token, and a repository step's URL is in plans and state; give apt or dnf the credential on the host instead", k)
	case login:
		return "", fmt.Sprintf("has a login in its %s, and a repository step's URL is in plans and state; give apt or dnf the login on the host instead, in /etc/apt/auth.conf.d or the .repo file's username and password", k)
	case err != nil, u.Scheme != "http" && u.Scheme != "https", u.Host == "", controlOrSpace(v.Str), dashHost(v.Str):
		return "", fmt.Sprintf("gives %s something other than an http or https URL with a host at line %d, which a repository step needs", k, line)
	}
	return v.Str, ""
}

// armored reads the key at src, given as what, from the files/ of cb, for
// a repository step's key, which has to be ASCII-armored.
func (c *conv) armored(cb, what, src string) (attr, map[string][]byte, string, string) {
	out, _, raw, why := c.bookFile(cb, "files", what, src)
	if why != "" {
		return attr{}, nil, "", why
	}
	data := string(raw)
	if !strings.Contains(data, "-----BEGIN PGP PUBLIC KEY BLOCK-----") {
		return attr{}, nil, "", fmt.Sprintf("has the %s %s, which isn't an ASCII-armored public key, as a repository step needs", what, quote(out))
	}
	return attr{k: "key", raw: `file("${path.module}/` + quoted(out) + `")`}, map[string][]byte{out: raw}, data, ""
}

func stringList(ss []string) cty.Value {
	vals := make([]cty.Value, len(ss))
	for i, v := range ss {
		vals[i] = cty.StringVal(v)
	}
	return cty.ListVal(vals)
}

const saveKey = "save the armored key in the cookbook's files/ and give its file name as key"

// aptStep converts an apt_repository resource for the repository name, in
// the cookbook cb, to a repository step.
func (c *conv) aptStep(name, cb string, actions []string, g given) (step, string) {
	act, none, why := oneAction(actions, "add")
	switch {
	case why != "":
		return step{}, why
	case none:
		return step{}, ""
	case act == "remove":
		return step{}, "has action :remove, which a repository step has no form for: on_remove = \"delete\" removes its files only when the step itself goes"
	case act != "add":
		return step{}, fmt.Sprintf("has action :%s, which the converter doesn't convert", act)
	case !repoName.MatchString(name):
		return step{}, fmt.Sprintf("has the name %s, which isn't one a repository step takes: letters, digits, ., - and _", quote(name))
	}
	v, line, ok := g.take("uri")
	if !ok {
		return step{}, "has no uri, which Chef needs"
	}
	uri, why := repoURL(v, "uri", line)
	if why != "" {
		return step{}, why
	}
	v, line, ok = g.take("distribution")
	switch {
	case !ok:
		return step{}, "has no distribution, so Chef uses the host's own codename, and a repository step needs the suite itself"
	case !plain(v) || !aptWord.MatchString(v.Str):
		return step{}, fmt.Sprintf("gives distribution something other than one suite at line %d, such as trixie, or a path ending in / for a flat repository", line)
	}
	suite := v.Str
	var comps []string
	if v, line, ok := g.take("components"); ok {
		if v.Kind != ruby.Array {
			return step{}, fmt.Sprintf("gives components something other than a list at line %d", line)
		}
		for _, it := range v.Items {
			if !plain(it) || !aptWord.MatchString(it.Str) {
				return step{}, fmt.Sprintf("gives components something other than a list of components at line %d, such as ['main']", line)
			}
			comps = append(comps, it.Str)
		}
	}
	if strings.HasSuffix(suite, "/") != (len(comps) == 0) {
		return step{}, fmt.Sprintf("has the distribution %s with %d components, and apt wants components unless the distribution ends in /", quote(suite), len(comps))
	}
	for _, k := range []string{"signed_by", "cache_rebuild"} {
		b, set, why := boolOf(g, k)
		switch {
		case why != "":
			return step{}, why
		case set && !b && k == "signed_by":
			return step{}, "sets signed_by false, so Chef trusts the key for every repository, where a repository step trusts it for this one only"
		case set && !b:
			return step{}, "sets cache_rebuild false, so Chef doesn't run apt-get update, and a repository step always does"
		}
	}
	if v, line, ok := g.take("cookbook"); ok && (!plain(v) || v.Str != cb) {
		return step{}, fmt.Sprintf("takes its key from another cookbook at line %d, which the converter doesn't convert yet", line)
	}
	v, line, ok = g.take("key")
	if v.Kind == ruby.Array && len(v.Items) == 1 {
		v = v.Items[0]
	}
	switch {
	case !ok:
		return step{}, "has no key, and a repository step needs the armored key itself; " + saveKey
	case !plain(v) || strings.ContainsRune(v.Str, 0):
		return step{}, fmt.Sprintf("gives key something other than one key at line %d", line)
	case keyID.MatchString(v.Str):
		return step{}, fmt.Sprintf("gives key a key ID at line %d, which Chef looks up on a keyserver, and a repository step needs the armored key itself; %s", line, saveKey)
	case strings.Contains(v.Str, "://"):
		return step{}, fmt.Sprintf("gives key a URL at line %d, which Chef downloads, and a repository step needs the armored key itself; %s", line, saveKey)
	}
	key, files, data, why := c.armored(cb, "key", v.Str)
	if why != "" {
		return step{}, why
	}
	r := repo.Repo{Name: name, URL: uri, Key: data, Suites: []string{suite}, Components: comps}
	if r.Validate(modpkg.Deb) != nil {
		return step{}, "can't be a repository step"
	}
	st := step{block: "repository", files: files, attrs: []attr{{k: "name", v: cty.StringVal(name)}, {k: "url", v: cty.StringVal(uri)}, key,
		{k: "suites", v: cty.ListVal([]cty.Value{cty.StringVal(suite)})}}}
	if len(comps) > 0 {
		st.attrs = append(st.attrs, attr{k: "components", v: stringList(comps)})
	}
	st.notes = append(st.notes,
		fmt.Sprintf("Delete /etc/apt/sources.list.d/%[1]s.list and /etc/apt/keyrings/%[1]s.gpg, which Chef wrote, before this step runs: apt refuses one source signed by two key files, as it did beside Cinc's, so the step's apt-get update fails until they're gone.", name),
		"Chef's apt_repository does nothing outside the Debian family, as Cinc showed on Rocky Linux, where this step would write a dnf repository from the same URL: apply it to Debian and Ubuntu hosts only.")
	return st, ""
}

// yumStep converts a yum_repository resource for the repository name, in
// the cookbook cb, to a repository step. Chef writes the same file the
// step does, /etc/yum.repos.d/NAME.repo, so the step replaces it.
func (c *conv) yumStep(name string, actions []string, g given) (step, string) {
	act, none, why := oneAction(actions, "create")
	switch {
	case why != "":
		return step{}, why
	case none:
		return step{}, ""
	case act == "delete" || act == "remove":
		return step{}, fmt.Sprintf("has action :%s, which a repository step has no form for: on_remove = \"delete\" removes its files only when the step itself goes", act)
	case act != "create":
		return step{}, fmt.Sprintf("has action :%s, which the converter doesn't convert", act)
	case !repoName.MatchString(name):
		return step{}, fmt.Sprintf("has the name %s, which isn't one a repository step takes: letters, digits, ., - and _", quote(name))
	}
	v, line, ok := g.take("baseurl")
	if !ok {
		return step{}, "has no baseurl, and a repository step takes one"
	}
	base, why := repoURL(v, "baseurl", line)
	if why != "" {
		return step{}, why
	}
	for _, k := range []string{"gpgcheck", "enabled"} {
		b, set, why := boolOf(g, k)
		switch {
		case why != "":
			return step{}, why
		case set && !b && k == "gpgcheck":
			return step{}, "sets gpgcheck false, and a repository step always checks signatures"
		case set && !b:
			return step{}, "sets enabled false, and a repository step always enables the repository"
		}
	}
	// A repository step doesn't build dnf's cache, which Chef does by
	// default only to fail early on a repository it can't reach.
	if _, _, why := boolOf(g, "make_cache"); why != "" {
		return step{}, why
	}
	v, line, ok = g.take("gpgkey")
	if v.Kind == ruby.Array && len(v.Items) == 1 {
		v = v.Items[0]
	}
	switch {
	case !ok:
		return step{}, "has no gpgkey, and a repository step needs the armored key itself; save it in the cookbook's files/ and point gpgkey at its path on the host with file://"
	case plain(v) && (strings.HasPrefix(v.Str, "https://") || strings.HasPrefix(v.Str, "http://")):
		return step{}, fmt.Sprintf("gives gpgkey a URL at line %d, which dnf downloads, and a repository step needs the armored key itself; save it in the cookbook's files/ and point gpgkey at its path on the host with file://", line)
	case !plain(v) || !strings.HasPrefix(v.Str, "file://"):
		return step{}, fmt.Sprintf("gives gpgkey something other than one file:// path at line %d", line)
	}
	if strings.ContainsAny(strings.TrimPrefix(v.Str, "file://"), "%?#") {
		// dnf reads gpgkey as a URL, decoding %xx and cutting at ? or #,
		// so the file it opens isn't the one the converter would find.
		return step{}, fmt.Sprintf("gives gpgkey a file:// URL with %%, ? or # in it at line %d, which dnf decodes or cuts off, so the file it reads isn't the path as written; spell the path plainly", line)
	}
	keyPath, why := cleanPath(ruby.Value{Kind: ruby.String, Str: strings.TrimPrefix(v.Str, "file://")}, "gpgkey", line)
	switch {
	case why != "":
		return step{}, why
	case controlOrSpace(keyPath) || strings.Contains(keyPath, ":"):
		return step{}, fmt.Sprintf("gives gpgkey a path with a colon, white space or a control character at line %d", line)
	}
	// Chef only writes gpgkey into the .repo file, so the key is the file
	// a cookbook_file of the run puts at that path.
	book, src, writers, maybe := c.placedAt(keyPath)
	switch {
	case writers > 1:
		return step{}, fmt.Sprintf("gives gpgkey a path at line %d, and more than one resource writes the gpgkey path, so the converter can't tell which key dnf would check it against", line)
	case maybe != "":
		return step{}, fmt.Sprintf("gives gpgkey a path at line %d, and %s has a path the converter can't read as an absolute one, which could be the gpgkey path, so the converter can't tell which key dnf would check it against", line, maybe)
	case book == "":
		return step{}, fmt.Sprintf("gives gpgkey a path at line %d that no cookbook_file of the run puts a file at, from its cookbook's files/, so the converter can't tell which key dnf would check it against", line)
	}
	key, files, data, why := c.armored(book, "gpgkey file", src)
	if why != "" {
		return step{}, why
	}
	r := repo.Repo{Name: name, URL: base, Key: data}
	if v, line, ok := g.take("priority"); ok {
		// Chef takes a number, or its digits as text.
		n, err := v.Int, error(nil)
		if v.Kind != ruby.Int {
			n, err = strconv.ParseInt(v.Str, 10, 64)
		}
		if err != nil || !plain(v) && v.Kind != ruby.Int || n < 1 || n > 99 {
			return step{}, fmt.Sprintf("gives priority something other than a whole number from 1 to 99 at line %d", line)
		}
		r.Priority = int(n)
	}
	if r.Validate(modpkg.RPM) != nil {
		return step{}, "can't be a repository step"
	}
	st := step{block: "repository", files: files, attrs: []attr{{k: "name", v: cty.StringVal(name)}, {k: "url", v: cty.StringVal(base)}, key}}
	if r.Priority != 0 {
		st.attrs = append(st.attrs, attr{k: "priority", v: cty.NumberIntVal(int64(r.Priority))})
	}
	out := ""
	for p := range files {
		out = p
	}
	st.notes = append(st.notes, fmt.Sprintf("Chef only writes gpgkey=file://%s into the .repo file and leaves the key to whatever puts it there; this step writes the key the cookbook_file puts there, from %s, to /etc/pki/rpm-gpg/RPM-GPG-KEY-conn3x-%s and points the repository at that.", quote(keyPath), quote(out), name))
	if slices.ContainsFunc(c.items, func(it item) bool { return it.s.Name == "execute" || it.s.Name == "bash" }) {
		st.notes = append(st.notes, fmt.Sprintf("The run has execute or bash resources, and the converter can't tell whether one of their commands replaces the key at %s; check that none does.", quote(keyPath)))
	}
	// The description is never quoted: it's free text.
	if v, line, ok := g.take("description"); ok {
		if !plain(v) {
			return step{}, fmt.Sprintf("gives description something other than plain text at line %d", line)
		}
		st.notes = append(st.notes, "description dropped: Chef writes it into the .repo file as name=, where this step writes the repository's own name.")
	}
	st.notes = append(st.notes, "Apply this step to Red Hat family hosts only: on Debian and Ubuntu a repository step needs suites, which a dnf repository has none of, so it stops with an error there.")
	return st, ""
}

// writes are the files on the host that st, a step for a resource of
// kind, writes: a file step's path, a cron step's file in /etc/cron.d and
// a repository step's source and key, a directory step's path, a
// checkout's destination and the path a command step's creates names.
func writes(kind string, st step) []string {
	var name string
	for _, a := range st.attrs {
		switch {
		case a.k == "name" && (st.block == "cron" || st.block == "repository"):
			name = a.v.AsString()
		case (a.k == "path" || a.k == "destination" || a.k == "dest") && (st.block == "file" || st.block == "template" || st.block == "download" || st.block == "link" || st.block == "directory" || st.block == "git"):
			return []string{a.v.AsString()}
		}
	}
	switch {
	case st.creates != "":
		return []string{st.creates}
	case name == "":
		return nil
	case st.block == "cron":
		return []string{schedule.Cron{Name: name}.Path()}
	case kind == "apt_repository":
		return slices.Sorted(maps.Keys(repo.Repo{Name: name}.Files(modpkg.Deb)))
	case kind == "yum_repository":
		return slices.Sorted(maps.Keys(repo.Repo{Name: name}.Files(modpkg.RPM)))
	}
	return nil
}

// pathBy are the resources whose name stands for a path on the host,
// with the property that sets it instead.
var pathBy = map[string]string{"file": "path", "cookbook_file": "path", "remote_file": "path", "directory": "path",
	"link": "target_file", "template": "path", "git": "destination"}

// placedAt is the cookbook and source of the cookbook_file of the run that
// writes the file at p, from its own cookbook, with action :create and no
// guard, and how many resources of the run write or delete p, of any kind
// and with any action, by any spelling of it, or move or remove it with a
// link or a deleted directory above it: with more than one, which one's
// file is there depends on the order they run in and what they do, so
// none counts. maybe is the first resource with a path the converter
// can't read as an absolute one that could still be p: one not written
// plainly, or a relative one, which Chef reads from wherever it runs,
// whose clean form could end p, or for a link, checkout or deleted
// directory, be a part of it. A backslash is a letter on Linux, as Ruby
// has no other separator there.
func (c *conv) placedAt(p string) (book, src string, writers int, maybe string) {
	for _, it := range c.items {
		s := it.s
		prop, ok := pathBy[s.Name]
		if !ok {
			continue
		}
		dest, known := "", len(s.Args) == 1 && plain(s.Args[0])
		if known {
			dest = s.Args[0].Str
		}
		from, cb, places, deletes := path.Base(dest), strings.SplitN(it.rel, "/", 2)[0], s.Name == "cookbook_file", false
		for _, b := range s.Body {
			if len(b.Args) != 1 {
				places = false
				continue
			}
			a := b.Args[0]
			switch b.Name {
			case prop:
				dest, known = a.Str, plain(a)
			case "source":
				from, places = a.Str, places && plain(a)
			case "cookbook":
				places = places && plain(a) && a.Str == cb
			case "action":
				// :create_if_missing leaves a key already on the host.
				places = places && a.Kind == ruby.Symbol && a.Str == "create"
				deletes = a.Kind != ruby.Symbol || a.Str == "delete"
			case "not_if", "only_if":
				places = false
			}
		}
		// A link, a checkout or a directory deleted above p moves,
		// replaces or removes it too.
		moves := s.Name == "link" || s.Name == "git" || s.Name == "directory" && deletes
		if known && path.IsAbs(dest) {
			d := path.Clean(dest)
			above := (d == "/" || strings.HasPrefix(p, d+"/")) && moves
			if d != p && !above {
				continue
			}
			places = places && d == dest && d == p
		} else {
			r := path.Clean(dest)
			could := !known || r == "." || r == ".." || strings.HasPrefix(r, "../") ||
				strings.HasSuffix(p, "/"+r) || moves && strings.Contains(p+"/", "/"+r+"/")
			if could && maybe == "" {
				maybe = fmt.Sprintf("the %s resource at %s line %d", s.Name, it.rel, s.Line)
			}
			continue
		}
		writers++
		if places {
			book, src = cb, from
		}
	}
	if writers != 1 {
		return "", "", writers, maybe
	}
	return book, src, writers, maybe
}

// gitStep converts a git resource checking out into dest to a git step.
// The repository URL is never quoted: it can hold a login.
func gitStep(dest string, actions []string, g given) (step, string) {
	act, none, why := oneAction(actions, "sync")
	switch {
	case why != "":
		return step{}, why
	case none:
		return step{}, ""
	case act == "checkout":
		return step{}, "has action :checkout, with which Chef checks out only when the destination isn't there yet, where a git step keeps it at the revision on every apply"
	case act != "sync":
		return step{}, fmt.Sprintf("has action :%s, which the converter doesn't convert", act)
	case strings.Contains(dest, `\`) || !path.IsAbs(dest) || path.Clean(dest) != dest || strings.ContainsFunc(dest, unicode.IsControl):
		return step{}, fmt.Sprintf("has the destination %s, which isn't an absolute, clean path, as a git step's dest must be", quote(dest))
	}
	if _, line, ok := g.take("checkout_branch"); ok {
		return step{}, fmt.Sprintf("sets checkout_branch at line %d, so Chef checks the revision out on a local branch of that name, as Cinc did, and a git step checks out the commit detached, on no branch", line)
	}
	v, line, ok := g.take("repository")
	switch {
	case !ok:
		return step{}, "has no repository, which Chef needs"
	case !plain(v):
		return step{}, fmt.Sprintf("gives repository something other than one URL at line %d", line)
	case strings.ContainsRune(v.Str, 0):
		return step{}, fmt.Sprintf("gives repository a NUL byte at line %d", line)
	case controlOrSpace(v.Str):
		return step{}, fmt.Sprintf("gives repository a URL with white space or a control character at line %d", line)
	}
	gr := fetch.Git{Repo: v.Str, Dest: dest}
	u, login, err := parseURL(gr.Repo)
	web := strings.HasPrefix(gr.Repo, "https://") || strings.HasPrefix(gr.Repo, "http://")
	pass := false
	if err == nil {
		_, pass = u.User.Password()
	}
	switch {
	// An ssh URL's user, such as git@, is no secret; a password is.
	case web && login, !web && (convert.LooksSecret(gr.Repo) || pass):
		return step{}, "has a login in its repository URL, and a git step's repo is in plans and state; use an ssh key or a git credential helper on the host"
	case convert.SecretURL(gr.Repo):
		return step{}, "has a secret in its repository URL's query or fragment, such as a token, and a git step's repo is in plans and state; use an ssh key or a git credential helper on the host"
	case dashHost(gr.Repo):
		return step{}, fmt.Sprintf("gives repository a URL whose user or host starts with - at line %d, which ssh would read as an option", line)
	case !slices.ContainsFunc([]string{"https://", "http://", "ssh://", "git@", "file://"}, func(p string) bool { return strings.HasPrefix(gr.Repo, p) }):
		return step{}, fmt.Sprintf("gives repository something other than an https, ssh, git@ or file:// URL at line %d, which a git step takes", line)
	}
	if v, line, ok := g.take("revision"); ok {
		switch {
		case !plain(v) || !gitRef.MatchString(v.Str):
			return step{}, fmt.Sprintf("gives revision something other than a branch, tag or commit at line %d", line)
		case v.Str != "HEAD":
			// HEAD, Chef's default, is the step's.
			gr.Ref = v.Str
		}
	}
	if strings.HasPrefix(gr.Repo, "http://") && !commitHex.MatchString(gr.Ref) {
		return step{}, "fetches over plain http, where anyone on the way can change what a branch or tag holds, and a git step takes plain http only with a full commit as revision"
	}
	if v, line, ok := g.take("depth"); ok {
		if v.Kind != ruby.Int || v.Int < 1 || v.Int > math.MaxInt32 {
			return step{}, fmt.Sprintf("gives depth something other than a whole number from 1 at line %d", line)
		}
		gr.Depth = int(v.Int)
	}
	sub, _, why := boolOf(g, "enable_submodules")
	if why != "" {
		return step{}, why
	}
	gr.Submodules = sub
	if v, line, ok := g.take("user"); ok {
		if !plain(v) || (account.UserSpec{Name: v.Str}).Validate() != nil {
			return step{}, fmt.Sprintf("gives user something other than a user's name at line %d", line)
		}
		gr.User = v.Str
	}
	if gr.Validate() != nil {
		return step{}, "can't be a git step"
	}
	st := step{block: "git", attrs: []attr{{k: "repo", v: cty.StringVal(gr.Repo)}, {k: "dest", v: cty.StringVal(dest)}}}
	if gr.Ref != "" {
		st.attrs = append(st.attrs, attr{k: "ref", v: cty.StringVal(gr.Ref)})
	}
	if gr.Depth > 0 {
		st.attrs = append(st.attrs, attr{k: "depth", v: cty.NumberIntVal(int64(gr.Depth))})
	}
	if sub {
		st.attrs = append(st.attrs, attr{k: "submodules", v: cty.True})
	}
	if gr.User != "" {
		st.attrs = append(st.attrs, attr{k: "user", v: cty.StringVal(gr.User)})
	}
	st.notes = append(st.notes, "Chef fails when the directory above destination isn't there, as Cinc did; this step's clone creates it.")
	if gr.Ref != "" && !commitHex.MatchString(gr.Ref) {
		st.notes = append(st.notes, "If revision names a branch, Chef checks it out on a local branch of that name, as Cinc did, where this step checks out its commit detached, on no branch; a tag both check out detached.")
	}
	return st, ""
}
