// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"fmt"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"

	"github.com/zclconf/go-cty/cty"
	"gopkg.in/yaml.v3"

	"github.com/opentofu/opentofu/internal/conn3x/modules/edit"
	"github.com/opentofu/opentofu/internal/conn3x/modules/gem"
	"github.com/opentofu/opentofu/internal/conn3x/modules/npm"
	"github.com/opentofu/opentofu/internal/conn3x/modules/pip"
	"github.com/opentofu/opentofu/internal/conn3x/modules/sshkey"
)

// text reads an argument that has to reach the host exactly as Ansible would
// see it, and refuses it when it can't be sure of that: an unquoted value,
// or one filled in from a variable, that YAML 1.1 reads as other text.
func (in *input) text(key string) string {
	n, ok := in.args[key]
	if !ok {
		return ""
	}
	v := in.str(key)
	quoted := n.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle|yaml.LiteralStyle|yaml.FoldedStyle) != 0
	templated := strings.Contains(n.Value, "{{")
	if kind, passed := yaml11Scalar(v); (!quoted || templated) && kind != "" && passed != v {
		in.fail(fmt.Sprintf("has %s %q, which Ansible may read as something other than that text; quote it in the playbook and in any variable it comes from", key, v))
	}
	if strings.Contains(v, "{#") {
		in.fail(key + " has a Jinja comment, which Ansible would strip")
	}
	return v
}

// exactTask is what a task needs before its text can be trusted at all.
func exactTask(in *input) string {
	if in.has("_raw") {
		return "is written as key=value text; write its arguments as YAML so the converter can read them exactly"
	}
	if in.loop {
		return "loops, which the converter can't prove the same here; write one task for each"
	}
	return ""
}

func iniFileModule(in *input) ([]step, string) {
	if why := exactTask(in); why != "" {
		return nil, why
	}
	st := in.state("present", "present", "absent")
	if !in.has("option") {
		return nil, "changes a whole section; an ini step changes one option"
	}
	c := edit.INI{Option: in.text("option"), Value: in.text("value"), NoExtraSpaces: in.bool("no_extra_spaces", false), Uncomment: in.bool("modify_inactive_option", true) && st == "present"}
	attrs := []attr{s("path", in.str("path", "dest"))}
	if n, ok := in.args["section"]; ok && n.ShortTag() == "!!null" {
		in.ignore("section")
	} else if ok {
		if c.Section = in.text("section"); c.Section == "" {
			return nil, "has an empty section; leave section out to put the option before the first section"
		}
		attrs = append(attrs, s("section", c.Section))
	}
	attrs = append(attrs, s("option", c.Option))
	create := in.bool("create", true)
	switch st {
	case "present":
		if !in.has("value") {
			return nil, "sets an option with no value, which the converter can't translate"
		}
		attrs = append(attrs, s("value", c.Value))
		if create {
			attrs = append(attrs, attr{key: "create", val: cty.True})
		}
	case "absent":
		if in.has("value") {
			return nil, "sets value with state: absent; an ini step removes the option whatever its value"
		}
		if !create {
			return nil, "sets create: no with state: absent, so Ansible fails on a missing file; an ini step has nothing to remove and carries on"
		}
		c.State = edit.Absent
		attrs = append(attrs, s("state", st))
	}
	if c.NoExtraSpaces {
		attrs = append(attrs, attr{key: "no_extra_spaces", val: cty.True})
	}
	if c.Uncomment {
		attrs = append(attrs, attr{key: "uncomment", val: cty.True})
	}
	if !in.bool("exclusive", true) {
		return nil, "sets exclusive: no; an ini step keeps one line for each option"
	}
	if in.bool("backup", false) {
		attrs = append(attrs, attr{key: "backup", val: cty.True})
	}
	for _, key := range []string{"allow_no_value", "ignore_spaces"} {
		if in.bool(key, false) {
			return nil, "sets " + key + ", which an ini step doesn't have"
		}
	}
	if err := c.Validate(); err != nil {
		return nil, "can't be an ini step: " + err.Error()
	}
	var notes []string
	if !in.bool("follow", false) {
		notes = append(notes, "Without follow, Ansible replaces a symlink at this path with a file; Conn3x writes through the link.")
	}
	notes = append(notes, "Ansible rewrites Windows line endings to Unix ones here; Conn3x keeps them.")
	return one("ini", attrs, notes...)
}

func replaceModule(in *input) ([]step, string) {
	if why := exactTask(in); why != "" {
		return nil, why
	}
	if !in.has("regexp") {
		return nil, "has no regexp"
	}
	pattern, with := in.text("regexp"), in.text("replace")
	if in.problem != "" {
		return nil, in.problem
	}
	if why := unprovableRegexp(pattern); why != "" {
		return nil, why
	}
	tmpl, why := goTemplate(with, regexp.MustCompile(pattern))
	if why != "" {
		return nil, why
	}
	if e := strings.ToLower(in.str("encoding")); in.has("encoding") && e != "utf-8" && e != "utf8" {
		return nil, fmt.Sprintf("sets encoding %q; Conn3x edits files as UTF-8", e)
	}
	// Ansible pastes after and before around the section's group, so a |
	// in one would reach past it; Conn3x keeps each marker whole.
	markers := map[string]string{}
	for _, k := range []string{"after", "before"} {
		if !in.has(k) {
			continue
		}
		m := in.text(k)
		if in.problem != "" {
			return nil, in.problem
		}
		if strings.Contains(m, "|") {
			return nil, "has a | in " + k + ", which Ansible's replace reads across the whole section pattern; rewrite it without one"
		}
		if why := unprovableRegexp(m); why != "" {
			return nil, why
		}
		markers[k] = m
	}
	r := edit.Replace{Regexp: pattern, With: tmpl, After: markers["after"], Before: markers["before"]}
	if err := r.Validate(); err != nil {
		return nil, "never settles or can't be a replace step: " + err.Error()
	}
	attrs := []attr{s("path", in.str("path", "dest", "destfile", "name")), s("regexp", pattern), s("replace", tmpl)}
	for _, k := range []string{"after", "before"} {
		if m, ok := markers[k]; ok {
			attrs = append(attrs, s(k, m))
		}
	}
	if in.bool("backup", false) {
		attrs = append(attrs, attr{key: "backup", val: cty.True})
	}
	return one("replace", attrs)
}

// unprovableRegexp says why a Python regexp might not match what the same
// text matches in Go, or "" when it can't differ. It lists what is safe, not
// what's known to differ, so anything unforeseen is refused.
func unprovableRegexp(p string) string {
	refuse := func(what, why string) string {
		return fmt.Sprintf("has a regexp using %s, %s; rewrite it without that or use a guarded command step", what, why)
	}
	inClass := false
	for i := 0; i < len(p); i++ {
		c := p[i]
		next := byte(0)
		if i+1 < len(p) {
			next = p[i+1]
		}
		switch {
		case c == '\\':
			if (next >= '0' && next <= '9') || (next >= 'a' && next <= 'z') || (next >= 'A' && next <= 'Z') {
				if !strings.ContainsRune("tnrfvaA", rune(next)) {
					return refuse(`\`+string(next), "which means something else in Python, such as Unicode rather than ASCII classes, or a backreference Go doesn't have")
				}
			}
			i++
		case inClass:
			if c == '[' && next == ':' {
				return refuse("[:", "a POSIX class in Go and plain characters in Python")
			}
			inClass = c != ']'
		case c == '[':
			inClass = true
			if next == '^' {
				i++
				next = 0
				if i+1 < len(p) {
					next = p[i+1]
				}
			}
			if next == ']' {
				i++
			}
		case c == '(' && next == '?':
			if !strings.HasPrefix(p[i:], "(?:") && !strings.HasPrefix(p[i:], "(?P<") {
				return refuse(p[i:min(i+3, len(p))], "a lookaround, flag or group form that Go lacks or reads differently")
			}
		case c == '{' && next == ',':
			return refuse("{,n}", "a repeat in Python and plain text in Go")
		}
	}
	re, err := syntax.Parse(p, syntax.Perl)
	if err != nil {
		return "has a regexp Go can't compile: " + err.Error()
	}
	if nullable(re) {
		return refuse("a pattern that can match nothing", "where Python and Go replace different empty matches")
	}
	if loopsOnEmpty(re) {
		return refuse("a repeat of something that can match nothing", "where Python and Go can capture differently")
	}
	return ""
}

func nullable(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpLiteral, syntax.OpCharClass, syntax.OpAnyChar, syntax.OpAnyCharNotNL, syntax.OpNoMatch:
		return false
	case syntax.OpCapture, syntax.OpPlus:
		return nullable(re.Sub[0])
	case syntax.OpRepeat:
		return re.Min == 0 || nullable(re.Sub[0])
	case syntax.OpConcat:
		for _, sub := range re.Sub {
			if !nullable(sub) {
				return false
			}
		}
		return true
	case syntax.OpAlternate:
		for _, sub := range re.Sub {
			if nullable(sub) {
				return true
			}
		}
		return false
	}
	return true // stars, optionals and anchors
}

func loopsOnEmpty(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpStar, syntax.OpPlus, syntax.OpQuest, syntax.OpRepeat:
		if nullable(re.Sub[0]) {
			return true
		}
	}
	for _, sub := range re.Sub {
		if loopsOnEmpty(sub) {
			return true
		}
	}
	return false
}

var groupName = regexp.MustCompile(`^(0|[1-9][0-9]*|[A-Za-z_][A-Za-z0-9_]*)$`)

// goTemplate rewrites a Python replacement for Go: backreferences become
// ${n}, and a dollar sign, plain text in Python, becomes $$. A reference to
// a group that isn't there is an error in Python, and only blank in Go.
func goTemplate(py string, re *regexp.Regexp) (string, string) {
	escapes := map[byte]string{'\\': `\`, 'n': "\n", 't': "\t", 'r': "\r", 'f': "\f", 'v': "\v", 'a': "\a", 'b': "\b"}
	var b strings.Builder
	ref := func(name string) string {
		n, err := strconv.Atoi(name)
		if (err == nil && n > re.NumSubexp()) || (err != nil && re.SubexpIndex(name) < 0) {
			return fmt.Sprintf(`has a replace naming group %s, which regexp doesn't have, so Ansible fails`, name)
		}
		b.WriteString("${" + name + "}")
		return ""
	}
	for i := 0; i < len(py); i++ {
		switch c := py[i]; {
		case c == '$':
			b.WriteString("$$")
		case c != '\\':
			b.WriteByte(c)
		case i+1 == len(py):
			return "", `has a replace ending in a lone \, which Ansible fails on`
		default:
			i++
			next := py[i]
			if v, ok := escapes[next]; ok {
				b.WriteString(v)
				continue
			}
			var name string
			switch {
			case next >= '1' && next <= '9' && (i+1 == len(py) || py[i+1] < '0' || py[i+1] > '9'):
				name = string(next)
			case next == 'g' && i+1 < len(py) && py[i+1] == '<' && strings.IndexByte(py[i:], '>') > 0:
				end := i + strings.IndexByte(py[i:], '>')
				name = py[i+2 : end]
				i = end
				if !groupName.MatchString(name) {
					return "", fmt.Sprintf(`has a replace with the reference \g<%s>, which the converter can't read`, name)
				}
			default:
				return "", fmt.Sprintf(`has a replace with \%c, which the converter can't prove means the same in Conn3x`, next)
			}
			if why := ref(name); why != "" {
				return "", why
			}
		}
	}
	return b.String(), ""
}

// knownHostsModule proves which file a task changes before it converts. An
// explicit home path under become runs as root in Ansible, leaving a root-owned
// file there, while the step acts as the user, so only the default path counts:
// there Ansible and the step are the same user on the same file.
func knownHostsModule(in *input) ([]step, string) {
	if why := exactTask(in); why != "" {
		return nil, why
	}
	st := in.state("present", "present", "absent")
	name := in.text("name")
	if name == "" {
		name = in.text("host")
	}
	if name != strings.ToLower(name) {
		return nil, "has a name with capitals; Ansible lowers it but keeps the key's text as written, so write both in lowercase"
	}
	if in.bool("hash_host", false) {
		return nil, "sets hash_host, which a known_hosts step doesn't have"
	}
	attrs := []attr{s("host", name)}
	if st == "present" {
		key := strings.TrimRight(in.text("key"), "\n")
		if in.problem != "" {
			return nil, in.problem
		}
		first, rest, _ := strings.Cut(key, " ")
		if first != name {
			return nil, "has a key line that doesn't start with exactly its name; a known_hosts step has one host and can't write several names, a hashed name or a marker"
		}
		if err := sshkey.ValidateKnownHost(name, strings.TrimSpace(rest)); err != nil {
			return nil, "can't be a known_hosts step: " + err.Error()
		}
		attrs = append(attrs, s("key", strings.TrimSpace(rest)))
	} else {
		if in.has("key") {
			return nil, "sets key with state: absent; a known_hosts step removes all of a host's keys and takes no key"
		}
		if err := sshkey.ValidateKnownHost(name, ""); err != nil {
			return nil, "can't be a known_hosts step: " + err.Error()
		}
		attrs = append(attrs, s("state", st))
	}
	notes := []string{"If a line already lists this host with other names, Ansible rewrites or removes that whole line; Conn3x keeps the other names."}
	switch path := in.str("path"); path {
	case sshkey.SystemKnownHosts:
		notes = append(notes, "Ansible replaces a symlink at this path with a file; Conn3x writes through the link.")
	case "", "~/.ssh/known_hosts":
		if in.runAs == "" {
			return nil, "uses the default known_hosts of whoever Ansible runs as, and this play leaves that open: it, or a file beside it, can change the user (become_user, remote_user, ansible_user, ansible_become, vars_files, ansible.cfg, group_vars or host_vars). Set the step's user by hand"
		}
		attrs = append(attrs, attr{key: "user", raw: in.runAs})
		notes = append(notes, "This is ~/.ssh/known_hosts of the user Ansible runs as. Ansible fails when ~/.ssh is missing; Conn3x creates it.")
	default:
		return nil, "edits " + path + "; a known_hosts step changes a user's own file, as that user, or " + sshkey.SystemKnownHosts + ", and Ansible may have acted on this path as root. Use one of those, or a file step"
	}
	return one("known_hosts", attrs, notes...)
}

func pamLimitsModule(in *input) ([]step, string) {
	if why := exactTask(in); why != "" {
		return nil, why
	}
	for _, key := range []string{"use_min", "use_max", "backup"} {
		if in.bool(key, false) {
			return nil, "sets " + key + ", which a limit step doesn't have"
		}
	}
	if in.str("comment") != "" {
		return nil, "sets comment, which a limit step doesn't have"
	}
	l := edit.Limit{Domain: in.text("domain"), Type: in.text("limit_type"), Item: in.text("limit_item"), Value: in.text("value")}
	if in.problem != "" {
		return nil, in.problem
	}
	if err := l.Validate(); err != nil {
		return nil, "can't be a limit step: " + err.Error()
	}
	path := firstNonEmpty(in.str("dest"), "/etc/security/limits.conf")
	return one("limit", []attr{
		s("path", path), s("domain", l.Domain), s("type", l.Type), s("item", l.Item), s("value", l.Value),
		{key: "create", val: cty.True},
	}, "Ansible replaces a symlink at this path with a file and keeps repeated lines for a limit; Conn3x writes through the link and keeps one line. PAM ends up with the same limit.")
}

var plainVarName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// debugModule drops the task, since it changes nothing on a host. What it
// printed is never copied: a message can hold a secret, and a variable's value
// isn't known here, so at most the comment names the variable.
func debugModule(in *input) ([]step, string) {
	if in.has("msg") && in.has("var") {
		return nil, "sets both msg and var, which Ansible refuses"
	}
	in.ignore("msg", "var", "verbosity")
	note := "It printed nothing worth keeping here."
	switch v, m := in.args["var"], in.args["msg"]; {
	case v != nil && plainVarName.MatchString(scalar(v)):
		note = "It printed the variable " + scalar(v) + "; check whether anything still needs that value."
	case v != nil:
		note = "It printed an expression; check whether anything still needs that value."
	case m != nil && m.Kind != yaml.ScalarNode, m != nil && strings.Contains(m.Value, "{"), in.has("_raw") && strings.Contains(in.args["_raw"].Value, "{"):
		note = "It printed a templated message; check whether anything still needs those values."
	case m != nil, in.has("_raw"):
		note = "Its message isn't copied here, in case it holds a secret; see the playbook."
	}
	return []step{{notes: []string{"debug only prints, so it changes nothing on hosts and is left out. " + note}}}, ""
}

// factsModule drops setup, service_facts and package_facts, which only read
// from the host to gather facts for later tasks. The converter doesn't carry
// facts over: a later task that reads them is left for review, because it uses
// when or a Jinja expression the converter can't translate. The note says when
// the play has one. args are the module's options, which only shape what's read.
func factsModule(name string, args ...string) func(*input) ([]step, string) {
	return func(in *input) ([]step, string) {
		in.ignore(args...)
		note := name + " only gathers facts and changes nothing on hosts, so it's left out."
		if name == "package_facts" {
			note += " A role task's when on ansible_facts.packages reads the conn3x_packages data source at plan instead."
		}
		if in.factsLater {
			note += " A later task in this play reads those facts, and it's left for review: a step can't read Ansible's facts, so check what it did with them."
		}
		return []step{{notes: []string{note}}}, ""
	}
}

// networkFacts drops a network facts module, as factsModule does, and
// points at the device data source that reads the same facts at plan.
func networkFacts(platform string) func(*input) ([]step, string) {
	facts := factsModule(platform+"_facts", "gather_subset", "gather_network_resources", "available_network_resources")
	return func(in *input) ([]step, string) {
		steps, reason := facts(in)
		if reason == "" && len(steps) == 1 && len(steps[0].notes) == 1 {
			steps[0].notes[0] += " The conn3x_" + platform + "_device data source reads the device's model and version when you plan, for a precondition in its place."
		}
		return steps, reason
	}
}

// pingModule drops ping, which only proves Ansible can reach the host: Conn3x
// connects to every host before it does anything. data: crash fails the task
// on purpose to stop the play, so that, and a data template that could turn
// out to be crash, goes to review.
func pingModule(in *input) ([]step, string) {
	if d := in.args["data"]; d != nil {
		switch v := scalar(d); {
		case v == "crash":
			return nil, "sets data: crash, which fails the task on purpose so the play stops there; Conn3x has no step that fails like that"
		case d.Kind != yaml.ScalarNode, strings.Contains(v, "{"):
			return nil, "sets data from a template, which fails the task when it comes out as crash"
		}
	}
	in.ignore("data")
	return []step{{notes: []string{"ping only checks that Ansible can reach the host, and Conn3x connects to every host before it does anything, so it's left out."}}}, ""
}

// pipModule converts what's plainly a named package in a named venv, run by
// the same user. Everything else pip can do goes to review: a requirements
// file is on the host, where the converter can't read it, extra_args and
// executable can change where packages come from or go, and forcereinstall
// never settles.
func pipModule(in *input) ([]step, string) {
	if why := exactTask(in); why != "" {
		return nil, why
	}
	if in.has("requirements") {
		return nil, "installs a requirements file, which is on the host, so the converter can't see what it pins; give each package a pip step with its version"
	}
	if !in.has("virtualenv") {
		return nil, "installs outside a virtualenv; a pip step only installs into a venv, so name one, or use a package step for the OS's own"
	}
	if !in.has("name") {
		return nil, "names no package"
	}
	if cmd := in.str("virtualenv_command"); in.has("virtualenv_command") && cmd != "python3 -m venv" && cmd != "virtualenv" {
		return nil, fmt.Sprintf("builds its virtualenv with %q; a pip step builds a missing one with python3 -m venv", cmd)
	}
	if in.bool("virtualenv_site_packages", false) {
		return nil, "sets virtualenv_site_packages; a pip step's venv can't see system packages"
	}
	if in.bool("editable", false) {
		return nil, "sets editable, which a pip step doesn't have"
	}
	venv := in.text("virtualenv")
	version := in.text("version")
	st := in.state("present", "present", "installed", "latest", "absent")
	if st == "installed" {
		st = "present"
	}
	if (strings.HasPrefix(venv, "/home/") || strings.HasPrefix(venv, "/root/")) && !in.has("become_user") {
		return nil, "uses a virtualenv under a home directory; Ansible may have built it as root there, and a pip step won't run as root in a directory a user controls. Set the step's user to the owner by hand"
	}
	names := in.list("name")
	if in.problem != "" {
		return nil, in.problem
	}
	if version != "" && len(names) != 1 {
		return nil, "sets version with several names, which Ansible refuses"
	}
	var steps []step
	for _, n := range names {
		name, pinned, hasPin := strings.Cut(n, "==")
		if hasPin && version != "" {
			return nil, fmt.Sprintf("pins %q and also sets version; write one of them", n)
		}
		if !hasPin {
			pinned = version
		}
		d := pip.Desired{Name: name, Venv: venv, State: pip.State(st), Version: pinned}
		if err := d.Validate(); err != nil {
			return nil, "can't be a pip step: " + err.Error()
		}
		attrs := []attr{s("name", name), s("venv", venv)}
		attrs = in.optional(attrs, "user", "become_user")
		if pinned != "" {
			attrs = append(attrs, s("version", pinned))
		}
		if st != "present" {
			attrs = append(attrs, s("state", st))
		}
		steps = append(steps, step{module: "pip", attrs: attrs, suffix: name})
	}
	if len(steps) == 0 {
		return nil, "names no package"
	}
	switch {
	case st == "absent":
		steps[0].notes = []string{"Ansible builds a missing venv even to remove from it; Conn3x leaves it missing."}
	case in.str("virtualenv_command") != "python3 -m venv":
		steps[0].notes = []string{"A missing venv is built with python3 -m venv, not the virtualenv tool, which Ansible fails without. The packages are the same; the venv's own seed packages can differ."}
	}
	return steps, ""
}

// npmModule converts what's plainly one named package, global or in a named
// project directory. The rest of community.general.npm goes to review: a
// task without a name installs whatever the project's package.json says,
// and executable, registry and the install flags change where packages come
// from or what runs.
func npmModule(in *input) ([]step, string) {
	if why := exactTask(in); why != "" {
		return nil, why
	}
	if !in.has("name") {
		return nil, "installs every package in the project's package.json; an npm step keeps one package, so give each one a step"
	}
	for _, k := range []string{"executable", "registry", "production", "ignore_scripts", "unsafe_perm", "ci", "no_optional", "no_bin_links", "force"} {
		if in.has(k) {
			return nil, fmt.Sprintf("sets %s, which an npm step doesn't have", k)
		}
	}
	global := in.bool("global", false)
	if global {
		in.ignore("path") // a global install lands in the same place from any directory
	}
	d := npm.Desired{Name: in.text("name"), Global: global, Version: in.text("version")}
	if !global {
		d.Path = in.text("path")
	}
	d.State = npm.State(in.state("present", "present", "latest", "absent"))
	if in.problem != "" {
		return nil, in.problem
	}
	if err := d.Validate(); err != nil {
		return nil, "can't be an npm step: " + err.Error()
	}
	attrs := in.optional([]attr{s("name", d.Name)}, "user", "become_user")
	if global {
		attrs = append(attrs, attr{key: "global", val: cty.True})
	} else {
		attrs = append(attrs, s("path", d.Path))
	}
	if d.Version != "" {
		attrs = append(attrs, s("version", d.Version))
	}
	if d.State != npm.Present {
		attrs = append(attrs, s("state", string(d.State)))
	}
	return one("npm", attrs)
}

// gemModule converts community.general.gem for a named gem from the default
// source. Ansible's user_install defaults to true, so a task without it puts
// the gem in the home of whoever the play runs as, and so does its step.
// Options that change where the gem comes from or goes, or how it builds, go
// to review, and so do the flags, but only when they're off their defaults.
func gemModule(in *input) ([]step, string) {
	if why := exactTask(in); why != "" {
		return nil, why
	}
	for _, f := range []struct {
		key string
		def bool
	}{{"include_doc", false}, {"pre_release", false}, {"env_shebang", false}, {"force", false}, {"override_platform_install_dir", false}, {"include_dependencies", true}, {"norc", true}} {
		if in.bool(f.key, f.def) != f.def {
			return nil, fmt.Sprintf("sets %s to %v, which a gem step doesn't have", f.key, !f.def)
		}
	}
	d := gem.Desired{Name: in.text("name"), UserInstall: in.bool("user_install", true), Version: in.text("version")}
	if in.has("become_user") {
		d.User = in.str("become_user")
	}
	d.State = gem.State(in.state("present", "present", "latest", "absent"))
	if in.problem != "" {
		return nil, in.problem
	}
	if err := d.Validate(); err != nil {
		return nil, "can't be a gem step: " + err.Error()
	}
	attrs := []attr{s("name", d.Name)}
	if in.has("become_user") {
		attrs = append(attrs, s("user", d.User))
	}
	if d.Version != "" {
		attrs = append(attrs, s("version", d.Version))
	}
	if d.UserInstall {
		attrs = append(attrs, attr{key: "user_install", val: cty.True})
	}
	if d.State != gem.Present {
		attrs = append(attrs, s("state", string(d.State)))
	}
	return one("gem", attrs)
}
