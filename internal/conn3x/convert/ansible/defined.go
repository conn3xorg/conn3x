// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// A when that tests whether a name is defined reads, inside a role, from
// where the name can be set:
//
//	- name: Set JAVA_HOME if configured.
//	  template: {src: java_home.sh.j2, dest: /etc/profile.d/java_home.sh}
//	  when: java_home is defined and java_home != ""
//
// A role default is always defined there: a caller can override it, but
// nothing undefines it, so the test is true, and a task whose when needs it
// undefined never runs. So is a name vars/main.yml sets, which Ansible
// loads with the role. A name nothing in the role sets is defined only when
// the caller sets it: a variable that's null by default, tested against
// null. A name the role sets as it runs (set_fact, register, vars, a vars
// file some hosts load) or Ansible sets itself (facts) stays for review,
// unless it's a set_fact defaulting the name to a value when it isn't
// defined, and the only thing in the role that sets it.

// setter is a task that sets a name: where it is, by taskKey, and where to
// say it is.
type setter struct{ key, where string }

// definedTest matches a test of whether a name is defined.
var definedTest = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*) is (not )?(defined|undefined)$`)

// defaultFilter matches a name through the default filter, with no second
// argument or a false one, so only an undefined name takes the value, and
// what follows it, as in x | default("") | length > 0.
var defaultFilter = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*) ?\| ?default\((?:'[^']*'|"[^"]*"|-?[0-9.]+|true|false|True|False|\[\]|\{\})(?:, ?(?:false|False))?\)(.*)$`)

// bareName matches a when that's a name alone, or not and a name.
var bareName = regexp.MustCompile(`^(?:not )?([A-Za-z_][A-Za-z0-9_]*)$`)

// magicVars are names Ansible sets for each host or play, beside the
// ansible_ ones.
var magicVars = map[string]bool{"hostvars": true, "groups": true, "group_names": true, "inventory_hostname": true, "inventory_hostname_short": true, "inventory_dir": true, "inventory_file": true, "omit": true, "play_hosts": true, "playbook_dir": true, "role_name": true, "role_names": true, "role_path": true, "item": true, "environment": true, "vars": true}

const (
	definedUnknown = iota
	definedAlways
	definedCaller
)

// scanDefined notes, for defined, every name the role's defaults and
// vars/main.yml set and every task that sets one, in any file under tasks/
// or handlers/.
func (c *converter) scanDefined(defaults, vars *yaml.Node) {
	r := c.role
	r.definedScan = true
	r.defaultNodes, r.varsKeys, r.setters = map[string]*yaml.Node{}, map[string]bool{}, map[string][]setter{}
	r.callerCand, r.callerUsed = map[string]bool{}, map[string]bool{}
	for _, kv := range pairs(defaults) {
		r.defaultNodes[kv[0].Value] = kv[1]
	}
	for _, kv := range pairs(vars) {
		r.varsKeys[kv[0].Value] = true
	}
	meta, err := c.readFile(c.path("meta/main.yml"))
	if err != nil {
		meta, err = c.readFile(c.path("meta/main.yaml"))
	}
	if err == nil {
		var doc yaml.Node
		if parse(meta, &doc) == nil && len(doc.Content) > 0 && len(seq(mapping(doc.Content[0])["dependencies"])) > 0 {
			r.unknownVars = "the role has dependencies in meta/main.yml, whose defaults and vars Ansible reads too"
			for _, d := range seq(mapping(doc.Content[0])["dependencies"]) {
				r.varNodes = append(r.varNodes, d, mapping(d)["vars"]) // what it passes ties as task vars do
				r.passed = append(r.passed, d)
			}
		}
	}
	c.varsWalk("vars")
	for _, dir := range []string{"tasks", "handlers"} {
		_ = filepath.WalkDir(c.path(dir), func(p string, e fs.DirEntry, err error) error {
			if err != nil || e.IsDir() {
				return nil
			}
			src, err := c.readFile(p)
			var doc yaml.Node
			if err != nil || parse(src, &doc) != nil || len(doc.Content) == 0 {
				return nil
			}
			rel, _ := filepath.Rel(c.path("."), p)
			c.scanSetters(filepath.ToSlash(rel), doc.Content[0])
			r.taskFiles = append(r.taskFiles, taskFile{filepath.ToSlash(rel), doc.Content[0]})
			return nil
		})
	}
}

// varsWalk ties every vars file under dir, in the role, as vars/main.yml
// is, at any depth: a vars file only, and one with no extension that
// reads as one (#2220).
func (c *converter) varsWalk(dir string) {
	_ = filepath.WalkDir(c.path(dir), func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(c.path("."), p)
		switch ext := filepath.Ext(p); {
		case slices.Contains([]string{".yml", ".yaml", ".json"}, ext):
			c.varsNode(filepath.ToSlash(rel))
		case ext == "":
			b, err := c.scan(p)
			var doc yaml.Node
			if err != nil || bytes.HasPrefix(b, []byte("$ANSIBLE_VAULT")) {
				c.role.varsUnread = true
			} else if parse(b, &doc) == nil && len(doc.Content) > 0 && doc.Content[0].Kind == yaml.MappingNode {
				c.varsNode(filepath.ToSlash(rel))
			}
		}
		return nil
	})
}

// scanSetters notes the names each mapping under n, in file, sets.
func (c *converter) scanSetters(file string, n *yaml.Node) {
	r := c.role
	if n == nil {
		return
	}
	for _, k := range n.Content {
		c.scanSetters(file, k)
	}
	if n.Kind != yaml.MappingNode {
		return
	}
	at := setter{taskKey(file, n), fmt.Sprintf("%s line %d", file, n.Line)}
	add := func(x, how string) {
		if x != "" {
			r.setters[x] = append(r.setters[x], setter{at.key, at.where + ", " + how})
		}
	}
	m := mapping(n)
	r.varNodes = append(r.varNodes, setsOf(m)...) // tied as vars/ files are; see scanSecrets
	add(scalar(m["register"]), "register")
	add(scalar(mapping(m["loop_control"])["loop_var"]), "loop_var")
	for _, kv := range pairs(m["vars"]) {
		add(kv[0].Value, "vars")
	}
	switch mod, args := taskModule(m); mod {
	case "set_fact":
		for x := range args {
			if x != "_raw" && x != "cacheable" {
				add(x, "set_fact")
			}
		}
	case "include_vars":
		file := firstNode(args["file"], args["_raw"])
		files := varsCandidates(scalar(file), m)
		if dir := args["dir"]; dir != nil {
			// Each place it could be, in vars/ or the role, walked as vars/
			// is; one with Jinja, or out of the role, could be anything.
			files = nil
			for _, d := range []string{path.Join("vars", scalar(dir)), scalar(dir)} {
				if dir.Kind != yaml.ScalarNode || jinjaIn(d) || !filepath.IsLocal(d) {
					r.varsUnread = true
				} else {
					c.varsWalk(d)
				}
			}
		}
		for _, f := range files {
			switch {
			case !jinjaIn(f) && !strings.ContainsAny(f, "*?["): // not a glob
				for _, d := range []string{"vars", "."} {
					c.varsNode(path.Join(d, f))
				}
			// shortcut: trusts a Jinja name like "{{ site }}.yml" to stay in vars/, but a value with ../ leaves it; withhold every name to close it.
			case !walkedName(f):
				r.varsUnread = true // it could load a file the scan doesn't read
			}
		}
		if name := scalar(args["name"]); name != "" {
			add(name, "include_vars")
		} else if args["dir"] != nil || strings.Contains(scalar(file), "/") {
			r.unknownVars = firstOf(r.unknownVars, at.where+" loads variables with include_vars from outside vars/, which the converter doesn't read")
		}
	case "include_role", "import_role":
		r.unknownVars = firstOf(r.unknownVars, at.where+" runs another role, whose defaults and vars Ansible reads too")
		r.passed = append(r.passed, m["vars"])
	}
}

// varsCandidates are the files an include_vars that names file could
// load, as written, with t its task: those of a loop over literal items
// for {{ item }}, with_fileglob's patterns among them, or of a first_found lookup's literal terms or task
// vars. A first_found term's files go under each of its paths. "" is one
// it can't tell, which could be any file.
func varsCandidates(file string, t map[string]*yaml.Node) []string {
	var terms []*yaml.Node
	switch ff := firstFound.FindStringSubmatch(file); {
	case !jinjaIn(file):
		return []string{file}
	case itemName.MatchString(file):
		loop := deref(firstNode(t["loop"], t["with_items"], t["with_list"], t["with_first_found"], t["with_fileglob"]))
		if loop == nil || loop.Kind == yaml.ScalarNode {
			return []string{""}
		}
		terms = []*yaml.Node{loop}
	case ff != nil && identifier.MatchString(ff[1]):
		terms = []*yaml.Node{mapping(t["vars"])[ff[1]]}
	case ff != nil && litList.MatchString(ff[1]):
		for _, q := range quotedLit.FindAllStringSubmatch(ff[1], -1) {
			terms = append(terms, &yaml.Node{Kind: yaml.ScalarNode, Value: q[1] + q[2]})
		}
	case ff != nil:
		return []string{""}
	default:
		return []string{file}
	}
	var out []string
	var add func(n *yaml.Node)
	add = func(n *yaml.Node) {
		switch n = deref(n); {
		case n == nil:
			out = append(out, "")
		case n.Kind == yaml.ScalarNode:
			out = append(out, n.Value)
		case n.Kind == yaml.SequenceNode:
			for _, e := range n.Content {
				add(e)
			}
		case n.Kind == yaml.MappingNode:
			m := mapping(n)
			files, paths := seq(deref(m["files"])), seq(deref(m["paths"]))
			if s := deref(m["files"]); s != nil && s.Kind == yaml.ScalarNode {
				files = []*yaml.Node{s}
			}
			if s := deref(m["paths"]); s != nil && s.Kind == yaml.ScalarNode {
				paths = []*yaml.Node{s}
			}
			if len(paths) == 0 {
				paths = []*yaml.Node{{Kind: yaml.ScalarNode}}
			}
			if len(files) == 0 {
				out = append(out, "")
			}
			for _, f := range files {
				for _, p := range paths {
					if deref(f).Kind != yaml.ScalarNode || deref(p).Kind != yaml.ScalarNode {
						out = append(out, "")
						continue
					}
					out = append(out, path.Join(deref(p).Value, deref(f).Value))
				}
			}
		}
	}
	for _, n := range terms {
		add(n)
	}
	return out
}

// walkedName reports whether a vars file named f with Jinja in it is one
// the scan of vars/ reads: its text outside the Jinja is more than a
// path's separators, has no .. and no / but in a leading vars/, and ends
// as a file the walk reads, as {{ ansible_os_family }}.yml and
// vars/{{ x }}-{{ y }}.yml do. {{ role_path }}/ is the role's own.
func walkedName(f string) bool {
	f = rolePath.ReplaceAllString(f, "")
	lit := jinjaPart.ReplaceAllString(f, "\x00")
	lit = strings.TrimPrefix(path.Clean(lit), "vars/")
	return !strings.Contains(lit, "..") && !strings.Contains(lit, "/") && strings.Trim(lit, "\x00") != "" && !strings.Contains(lit, "{") &&
		slices.Contains([]string{".yml", ".yaml", ".json", ""}, path.Ext(lit))
}

func jinjaIn(s string) bool { return strings.Contains(s, "{{") || strings.Contains(s, "{%") }

var (
	itemName   = regexp.MustCompile(`^\{\{\s*item\s*\}\}$`)
	firstFound = regexp.MustCompile(`^\{\{\s*(?:lookup|query|q)\(\s*['"](?:ansible\.builtin\.)?first_found['"]\s*,\s*(.*?)\s*\)\s*\}\}$`)
	litList    = regexp.MustCompile(`^\[\s*(?:'[^']*'|"[^"]*")(?:\s*,\s*(?:'[^']*'|"[^"]*"))*\s*,?\s*\]$`)
	quotedLit  = regexp.MustCompile(`'([^']*)'|"([^"]*)"`)
	rolePath   = regexp.MustCompile(`^\{\{\s*role_path\s*\}\}/`)
)

// defined is whether x is always defined in the role, defined only where
// the caller sets it, or neither, with why.
func (r *role) defined(x string) (int, string) {
	if r == nil || !r.definedScan {
		return definedUnknown, "the converter reads whether a name is defined only in a role"
	}
	if d, ok := r.defaultNodes[x]; ok {
		if strings.Contains(nodeText(d), "{{") || strings.Contains(nodeText(d), "{%") {
			return definedUnknown, x + "'s role default is a template, and whether Ansible finds it defined turns on the names that template reads"
		}
		return definedAlways, ""
	}
	if r.varsKeys[x] || r.defaults[x] != nil {
		return definedAlways, ""
	}
	sets := r.setters[x]
	switch {
	case strings.HasPrefix(x, "ansible_") || magicVars[x]:
		return definedUnknown, x + " is a name Ansible sets itself"
	case r.unknownVars != "":
		return definedUnknown, r.unknownVars
	case len(r.varFiles[x]) > 0:
		return definedUnknown, fmt.Sprintf("%s sets %s, so whether it's defined turns on the vars file each host loads", joinAnd(r.varFiles[x]), x)
	case reserved[x] || circuitLocals[x]:
		return definedUnknown, x + " is a name the circuit can't use for a variable"
	case len(sets) == 1 && sets[0].key == r.selfFact:
	case len(sets) > 0:
		i := slices.IndexFunc(sets, func(s setter) bool { return s.key != r.selfFact })
		return definedUnknown, fmt.Sprintf("the role sets %s as it runs (%s), so whether it's defined turns on whether that ran", x, sets[i].where)
	}
	return definedCaller, ""
}

// definedLeaf reads a test of whether a name is defined as true or false,
// where the name always is, noting the name in names.
func (r *role) definedLeaf(names *[]string) func(string) (string, int) {
	return func(cond string) (string, int) {
		m := definedTest.FindStringSubmatch(cond)
		if m == nil {
			return cond, 0
		}
		if k, _ := r.defined(m[1]); k != definedAlways {
			return cond, 0
		}
		if !slices.Contains(*names, m[1]) {
			*names = append(*names, m[1])
		}
		if (m[2] != "") != (m[3] == "undefined") {
			return "", -1
		}
		return "", 1
	}
}

// foldDefined reads the tests in cond of names always defined: v is 1
// when cond is true, -1 when false, else 0 with e what's left of it.
func (r *role) foldDefined(cond string) (e string, v int, names []string) {
	cond, ok := squash(cond)
	if !ok {
		return "", 0, nil
	}
	if !strings.Contains(cond, "defined") {
		return cond, 0, nil
	}
	e, v = fold(cond, r.definedLeaf(&names))
	return e, v, names
}

// neverDefinedReason is why a task whose when needs one of names
// undefined never runs.
func neverDefinedReason(names []string) string {
	return fmt.Sprintf("tests whether %s is defined, and inside the role it always is: a caller can override a role default but not undefine it, so the when is false and the task never runs", joinAnd(names))
}

// dropDefined folds the tests of names always defined out of a task's
// when, as dropAnsibleVersion does ansible_version: a true one drops out,
// and a false one means the task never runs, which it returns the reason
// for.
func (r *role) dropDefined(t map[string]*yaml.Node) string {
	w := deref(t["when"])
	if w == nil || r == nil {
		return ""
	}
	conds := []*yaml.Node{w}
	if w.Kind == yaml.SequenceNode {
		conds = w.Content
	}
	var kept []*yaml.Node
	changed := false
	for _, c := range conds {
		if c.Kind != yaml.ScalarNode {
			kept = append(kept, c)
			continue
		}
		e, v, names := r.foldDefined(c.Value)
		switch {
		case v < 0:
			return neverDefinedReason(names)
		case v > 0:
			changed = true
			continue
		case len(names) == 0:
			kept = append(kept, c)
			continue
		}
		changed = true
		for _, p := range splitTop(e, " and ") {
			kept = append(kept, &yaml.Node{Kind: yaml.ScalarNode, Value: strings.TrimSpace(p), Line: c.Line, Column: c.Column})
		}
	}
	switch {
	case !changed:
	case len(kept) == 0:
		delete(t, "when")
	case len(kept) == 1:
		t["when"] = kept[0]
	default:
		t["when"] = &yaml.Node{Kind: yaml.SequenceNode, Content: kept}
	}
	return ""
}

// definedWhen is a step's when for a test of whether a name is defined:
// a test against null for one only the caller sets. A name always defined through the default filter
// reads as the name. "" for any other when.
func (r *role) definedWhen(n *yaml.Node) string {
	cond, ok := squash(n.Value)
	if !ok {
		return ""
	}
	if m := defaultFilter.FindStringSubmatch(cond); m != nil {
		if k, _ := r.defined(m[1]); k == definedAlways {
			return r.whenAtom(m[1] + m[2])
		}
		return ""
	}
	m := definedTest.FindStringSubmatch(cond)
	if m == nil {
		return ""
	}
	want := (m[2] != "") != (m[3] == "undefined") // true: x must be undefined
	// A name always defined is settled before a when gets here (see
	// dropDefined), so only one the caller sets is left to translate.
	switch k, _ := r.defined(m[1]); k {
	case definedCaller:
		r.callerCand[m[1]] = true
		if want {
			return "var." + m[1] + " == null"
		}
		return "var." + m[1] + " != null"
	}
	return ""
}

// whenWhy is why the converter can't read a when through a test of
// whether a name is defined, the default filter, or a name alone; "" when
// none says why.
func (r *role) whenWhy(n *yaml.Node) string {
	if r == nil || n == nil {
		return ""
	}
	conds := []*yaml.Node{n}
	if n.Kind == yaml.SequenceNode {
		conds = n.Content
	}
	for _, c := range conds {
		if c.Kind != yaml.ScalarNode {
			continue
		}
		cond, ok := squash(c.Value)
		if !ok {
			return "leaves a quote open, which Jinja can't read"
		}
		for _, a := range whenAtoms(cond) {
			if r.combined(a) != "" {
				continue
			}
			if why := r.atomWhy(a); why != "" {
				return why
			}
		}
	}
	return ""
}

// atomWhy is why one condition doesn't convert, if whenWhy can say.
func (r *role) atomWhy(a string) string {
	if m := definedTest.FindStringSubmatch(a); m != nil {
		if _, why := r.defined(m[1]); why != "" {
			return fmt.Sprintf("tests whether %s is defined, and %s", m[1], why)
		}
		return ""
	}
	if m := defaultFilter.FindStringSubmatch(a); m != nil {
		k, why := r.defined(m[1])
		if k == definedAlways {
			return r.atomWhy(m[1] + m[2])
		}
		if why == "" {
			why = m[1] + " has no role default, and the caller's value could be of any type"
		}
		return fmt.Sprintf("reads %s through the default filter, and %s", m[1], why)
	}
	if m := bareName.FindStringSubmatch(a); m != nil {
		what := ""
		d := r.defaults[m[1]]
		_, list := r.lists[m[1]]
		switch {
		case d != nil && d.number:
			what = "a number"
		case d != nil && !d.boolean:
			what = "text"
		case list || r.maps[m[1]] != nil:
			what = "a list"
		}
		if what != "" {
			return fmt.Sprintf("reads %s, whose role default is %s, as true or false: ansible-core 2.16 to 2.18 take any value but an empty or zero one as true, and 2.19 on stop the play, as a when must give true or false; test it with == or | length > 0", m[1], what)
		}
	}
	return r.readsWhy(a)
}

var (
	quotedText = regexp.MustCompile(`'[^']*'|"[^"]*"`)
	// nameRead finds the names a condition reads: not a field after a dot.
	nameRead = regexp.MustCompile(`(?:^|[^.\w])([A-Za-z_]\w*)`)
	factRead = regexp.MustCompile(`\bansible_facts(?:\.(\w+)|\[["'](\w+)["']\])|\bansible_(\w+)`)
	itemRead = regexp.MustCompile(`\bitem\.(\w+)`)
	textPart = regexp.MustCompile(`^([A-Za-z_]\w*)(?:\[|\.split\()`)
	textLen  = regexp.MustCompile(`^\(?([A-Za-z_]\w*) ?\| ?length\b`)
)

// factWhys are why a when on a host fact stays, by Ansible's name for it.
var factWhys = map[string]string{
	"pkg_mgr":                    "which ansible-core works out on a Red Hat family host from /run/ostree-booted and whether /usr/bin/dnf or /usr/bin/microdnf leads to /usr/bin/dnf5, and conn3x_host has no such fact; test what the task needs in a probe, a command with changed_when: false",
	"virtualization_type":        "which ansible-core works out from markers such as /.dockerenv and /proc/1/cgroup, and conn3x_host has no such fact",
	"services":                   "which service_facts gathers on the host as the play runs, and conn3x_host has no such fact; test the service in a probe, a command with changed_when: false",
	"getent_group":               "which a getent task sets as the play runs",
	"getent_passwd":              "which a getent task sets as the play runs",
	"distribution_version":       hostFacts["ansible_distribution_version"].why,
	"distribution_major_version": "and the converter reads it only through | int, compared with a number",
	"distribution":               "and the converter reads it only compared with == or != to a name it knows the os-release ID of, such as Ubuntu or Rocky",
	"system":                     `which is Linux on every host a role's circuit runs on; only == "Linux" converts, as true`,
}

// readsWhy is why condition a stays, from what it reads: a name the role
// sets as it runs, a default the circuit doesn't keep, a host fact, a loop
// item's field, or part or the length of a text. "" when none says why.
func (r *role) readsWhy(a string) string {
	bare := quotedText.ReplaceAllString(a, `""`)
	for _, m := range nameRead.FindAllStringSubmatch(bare, -1) {
		x := m[1]
		sets := r.setters[x]
		switch {
		case r.factLeft[x]:
			return fmt.Sprintf("reads %s after a set_fact of it that stays for review, so its value here isn't known", x)
		case len(r.probeLeft[x]) == 1 && (r.probes[x] == nil || r.stale(x)):
			return fmt.Sprintf("reads %s, the result of the probe at %s, which stays for review, so it isn't known here", x, r.probeLeft[x][0])
		case len(r.probeLeft[x]) > 1 && r.probes[x] == nil:
			return fmt.Sprintf("reads %s, the result of the probes at %s, which stay for review, so it isn't known here", x, joinAnd(r.probeLeft[x]))
		case len(sets) > 0 && r.probes[x] == nil && strings.HasSuffix(sets[0].where, ", register"):
			return fmt.Sprintf("reads %s, which %s registers, and the converter reads a registered result in a when only from a probe: a stat, or a command with changed_when: false", x, strings.TrimSuffix(sets[0].where, ", register"))
		case r.probes[x] != nil && !r.stale(x) && probeStatus.MatchString(a) && r.probes[x].mayFail:
			return fmt.Sprintf("tests whether %s failed, and its probe sets failed_when: false, so Ansible never marks it failed; test %s.rc", x, x)
		case r.probes[x] != nil && !r.stale(x) && probeStatus.MatchString(a) && r.probes[x].guarded:
			return fmt.Sprintf("tests whether %s failed, and its probe has a when: where that's false Ansible skips it, and a skipped task counts as succeeded", x)
		case r.probes[x] != nil && !r.stale(x) && !r.probes[x].stat && nonASCIIIn(r, a) != "":
			return fmt.Sprintf("looks for %s in %s.stdout, and its value isn't ASCII: Conn3x compares text after Unicode normalization and Ansible doesn't, so the two could disagree", nonASCIIIn(r, a), x)
		case r.probes[x] != nil && !r.stale(x) && !r.probes[x].stat:
			return fmt.Sprintf("reads %s, and the converter reads a probe's result only as %s.rc compared with a number, %s.stdout compared with or holding text, or %s is failed or succeeded", x, x, x, x)
		case r.objects[x] != nil:
			return r.objectAtomWhy(x, a)
		case r.defaultWhy[x] != "":
			return fmt.Sprintf("reads the role default %s; it %s", x, r.defaultWhy[x])
		}
	}
	for _, m := range factRead.FindAllStringSubmatch(a, -1) {
		x := m[1] + m[2] + m[3]
		if why := factWhys[x]; why != "" {
			return fmt.Sprintf("reads the host fact %s, %s", x, why)
		}
		if m[3] == "" {
			return fmt.Sprintf("reads the host fact %s, which conn3x_host has no exact match for", x)
		}
	}
	if m := itemRead.FindStringSubmatch(bare); m != nil {
		return fmt.Sprintf("reads item.%s, a field of each loop item: a step's when can test it item by item, but an item it turns false for on a later run leaves the step's for_each, and Conn3x removes that instance, as its module's on_remove says, and runs the handlers the step notifies, where Ansible skips the item and leaves the host as it is", m[1])
	}
	d := func(x string) bool { d := r.defaults[x]; return d != nil && !d.boolean && !d.number }
	if m := textPart.FindStringSubmatch(bare); m != nil && d(m[1]) {
		return fmt.Sprintf("reads part of %s, a text default, by index or Python's split, which the converter doesn't translate in a when yet", m[1])
	}
	if m := textLen.FindStringSubmatch(bare); m != nil && d(m[1]) {
		return fmt.Sprintf("counts the characters of %s, a text default: Python counts its code points, and HCL its characters once it has normalized the text to NFC, so only a test against 0 converts", m[1])
	}
	return ""
}

// whenAtoms splits cond into the conditions and, or, not and parentheses
// join.
func whenAtoms(cond string) []string {
	cond = strings.TrimSpace(cond)
	for _, op := range []string{" or ", " and "} {
		if parts := splitTop(cond, op); len(parts) > 1 {
			var out []string
			for _, p := range parts {
				out = append(out, whenAtoms(p)...)
			}
			return out
		}
	}
	if inner, ok := unwrap(cond); ok {
		return whenAtoms(inner)
	}
	if rest, ok := strings.CutPrefix(cond, "not "); ok {
		return whenAtoms(rest)
	}
	return []string{cond}
}

// withoutDefinedTest is a copy of the when n with each test of whether x
// is defined taken out.
func withoutDefinedTest(n *yaml.Node, x string) *yaml.Node {
	re := regexp.MustCompile(`\b` + regexp.QuoteMeta(x) + ` +is +(?:not +)?(?:un)?defined\b`)
	out := *n
	if n.Kind == yaml.ScalarNode {
		out.Value = re.ReplaceAllString(n.Value, "true")
	}
	out.Content = nil
	for _, c := range n.Content {
		out.Content = append(out.Content, withoutDefinedTest(c, x))
	}
	return &out
}

// callerRef finds the variables only a caller sets that HCL reads.
var callerRef = regexp.MustCompile(`var\.([A-Za-z_][A-Za-z0-9_]*)`)

// callerUses notes the variables only a caller sets that expr reads, so
// the circuit declares them.
func (r *role) callerUses(expr string) {
	if r == nil || len(r.callerCand) == 0 {
		return
	}
	for _, m := range callerRef.FindAllStringSubmatch(expr, -1) {
		if r.callerCand[m[1]] {
			r.callerUsed[m[1]] = true
		}
	}
}

// varsNode adds the vars file at rel, under the role, if there's one, to
// the role's tie graph, or notes in varsUnread that it can't be read, as a
// vaulted one can't: it could tie anything. vars/main is already in it.
func (c *converter) varsNode(rel string) {
	b, err := c.scan(c.path(rel))
	var doc yaml.Node
	switch rel = path.Clean(rel); {
	case errors.Is(err, fs.ErrNotExist) || rel == "vars/main" || rel == "vars/main.yml" || rel == "vars/main.yaml" || rel == "vars/main.json":
	case err != nil || parse(b, &doc) != nil:
		c.role.varsUnread = true
	case len(doc.Content) == 0:
	case doc.Content[0].Kind != yaml.MappingNode:
		c.role.varsUnread = true
	default:
		c.role.varNodes = append(c.role.varNodes, doc.Content[0])
	}
}

// setsOf are what task t sets, for a tie graph: its vars, and its
// set_fact's arguments in any form.
func setsOf(t map[string]*yaml.Node) []*yaml.Node {
	sets := &yaml.Node{Kind: yaml.MappingNode}
	if mod, args := taskModule(t); mod == "set_fact" {
		for x, v := range args {
			if x != "_raw" && x != "cacheable" {
				sets.Content = append(sets.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: x}, v)
			}
		}
	}
	return []*yaml.Node{t["vars"], sets}
}
