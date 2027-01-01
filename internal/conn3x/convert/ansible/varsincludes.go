// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Roles load their per-OS values with one include_vars or several. A later
// file's keys win, and an include can be for some hosts only:
//
//	- include_vars: "{{ ansible_facts.os_family }}.yml"
//	- include_vars: "{{ item }}"
//	  with_first_found:
//	    - files: ["{{ ansible_facts.distribution }}-{{ ansible_facts.distribution_major_version }}.yml"]
//	      skip: true
//	- include_vars: "{{ ansible_facts.distribution }}.yml"
//	  when: ansible_facts.os_family == 'Debian'
//
// For each distribution and release Conn3x configures, familyVars works out
// the files Ansible would load, in order, and merges their values. Each
// distinct list of files is one entry on the axis values are looked up by.

// varsInclude is one include_vars task familyVars reads: the files it tries,
// first match wins, whether a host may load none, and which hosts it runs on.
type varsInclude struct {
	node      *yaml.Node
	templates [][]namePart
	skip      bool
	when      []hostTest // all must hold
}

// hostTest is a when condition on the host's family or distribution: true
// when the host's name, in Ansible's spelling, is among names, or isn't,
// with not.
type hostTest struct {
	fact  string // "family" or "distribution"
	not   bool
	names []string
}

func (t hostTest) holds(fam, d string, versions ...string) bool {
	v := fam
	if t.fact == "distribution" {
		v = d
	} else if t.fact == "major" && len(versions) > 0 {
		v = strings.SplitN(versions[0], ".", 2)[0]
	}
	in := false
	for _, n := range t.names {
		in = in || n == v
	}
	return in != t.not
}

// hcl is the test as an expression over the locals versionBlocks writes.
func (t hostTest) hcl() string {
	ref := "local.os_family_name[name]"
	if t.fact == "distribution" {
		ref = "local.os_distribution[name]"
	}
	quoted := make([]string, len(t.names))
	for i, n := range t.names {
		quoted[i] = hclString(n)
	}
	out := fmt.Sprintf("contains([%s], %s)", strings.Join(quoted, ", "), ref)
	if t.not {
		out = "!" + out
	}
	return out
}

func (inc varsInclude) applies(fam, d string) bool {
	for _, t := range inc.when {
		if !t.holds(fam, d) {
			return false
		}
	}
	return true
}

// hostTests reads a when that only tests the family or the distribution.
func hostTests(w *yaml.Node) ([]hostTest, bool) {
	if w == nil {
		return nil, true
	}
	var conds []string
	switch w.Kind {
	case yaml.ScalarNode:
		conds = []string{w.Value}
	case yaml.SequenceNode:
		for _, e := range w.Content {
			if e.Kind != yaml.ScalarNode {
				return nil, false
			}
			conds = append(conds, e.Value)
		}
	default:
		return nil, false
	}
	var tests []hostTest
	for _, c := range conds {
		c, ok := squash(c)
		if !ok {
			return nil, false
		}
		if m := familyCompare.FindStringSubmatch(c); m != nil {
			tests = append(tests, hostTest{fact: "family", not: m[1] == "!=", names: []string{m[2]}})
			continue
		}
		if m := distributionCompare.FindStringSubmatch(c); m != nil {
			tests = append(tests, hostTest{fact: "distribution", not: m[1] == "!=", names: []string{m[2]}})
			continue
		}
		if m := familyIn.FindStringSubmatch(c); m != nil {
			var names []string
			for _, q := range strings.Split(m[2], ",") {
				w := quotedWord.FindStringSubmatch(q)
				if w == nil {
					return nil, false
				}
				names = append(names, w[1])
			}
			tests = append(tests, hostTest{fact: "family", not: m[1] == "not in", names: names})
			continue
		}
		return nil, false
	}
	return tests, true
}

// readInclude reads an include_vars task. is is false for any other task;
// ok false for an include the converter can't follow.
func (c *converter) readInclude(n *yaml.Node) (inc varsInclude, is, ok bool) {
	t := mapping(n)
	arg, is := t["include_vars"]
	if !is {
		arg, is = t["ansible.builtin.include_vars"]
	}
	if !is {
		return inc, false, false
	}
	for k := range t {
		if k != "name" && k != "include_vars" && k != "ansible.builtin.include_vars" && k != "with_first_found" && k != "with_fileglob" && k != "when" && k != "vars" {
			return inc, true, false
		}
	}
	if arg.Kind == yaml.MappingNode && len(arg.Content) == 2 && arg.Content[0].Value == "file" {
		arg = arg.Content[1]
	}
	if arg.Kind != yaml.ScalarNode {
		return inc, true, false
	}
	if inc.when, ok = hostTests(t["when"]); !ok {
		return inc, true, false
	}
	inc.node = n
	if v := t["vars"]; v != nil {
		ff, found := lookupFirstFound(arg.Value, v)
		if !found || t["with_first_found"] != nil {
			return inc, true, false
		}
		inc.templates, inc.skip, ok = firstFoundEntries(ff)
		return inc, true, ok && !inc.skip
	}
	if fg := t["with_fileglob"]; fg != nil {
		var why string
		inc.templates, why = c.globTemplates(fg)
		inc.skip = true // a pattern that matches nothing loads nothing
		m := bareRef.FindStringSubmatch(arg.Value)
		return inc, true, why == "" && m != nil && m[1] == "item" && t["with_first_found"] == nil
	}
	if ff := t["with_first_found"]; ff != nil {
		if m := bareRef.FindStringSubmatch(arg.Value); m == nil || m[1] != "item" {
			return inc, true, false
		}
		inc.templates, inc.skip, ok = firstFoundEntries(ff)
		return inc, true, ok
	}
	segs, ok := nameTemplate(arg.Value)
	if !ok {
		return inc, true, false
	}
	inc.templates = [][]namePart{segs}
	return inc, true, true
}

func (c *converter) unfollowedInclude(n *yaml.Node) unfollowedInclude {
	u := unfollowedInclude{}
	t := mapping(n)
	u.when, u.whenKnown = literalIncludeWhen(t["when"])
	file, ok := literalVarsFile(t)
	if !ok {
		return u
	}
	if _, folded := c.exactlyNamed(c.path(file)); folded {
		return u // there only in another case: unread, whatever the disk (#2553)
	}
	src, err := c.readFile(c.path(file))
	var doc yaml.Node
	if err != nil || parse(src, &doc) != nil || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return u
	}
	u.knownFile = true
	u.values = map[string]includeValue{}
	for _, kv := range pairs(doc.Content[0]) {
		value, _, why := plainValue(kv[1])
		u.values[kv[0].Value] = includeValue{value: value, ok: why == ""}
	}
	return u
}

func literalVarsFile(task map[string]*yaml.Node) (string, bool) {
	arg := task["include_vars"]
	if arg == nil {
		arg = task["ansible.builtin.include_vars"]
	}
	if arg != nil && arg.Kind == yaml.MappingNode {
		fields := pairs(arg)
		if len(fields) != 1 || fields[0][0].Value != "file" {
			return "", false
		}
		arg = fields[0][1]
	}
	if arg == nil || arg.Kind != yaml.ScalarNode {
		return "", false
	}
	name := strings.TrimSpace(arg.Value)
	if name == "" || strings.ContainsAny(name, "{}*$") || strings.Contains(name, "{{") || strings.Contains(name, "{%") || path.IsAbs(name) {
		return "", false
	}
	name = strings.TrimPrefix(strings.ReplaceAll(name, "\\", "/"), "./")
	for _, part := range strings.Split(name, "/") {
		if part == ".." {
			return "", false
		}
	}
	name = path.Clean(name)
	if !strings.HasPrefix(name, "vars/") {
		if strings.Contains(name, "/") {
			return "", false
		}
		name = path.Join("vars", name)
	}
	if name == "vars" || strings.HasPrefix(name, "vars/../") || (path.Ext(name) != ".yml" && path.Ext(name) != ".yaml") {
		return "", false
	}
	return name, true
}

func literalIncludeWhen(w *yaml.Node) ([]hostTest, bool) {
	if w == nil {
		return nil, true
	}
	var parts []string
	switch w.Kind {
	case yaml.SequenceNode:
		for _, item := range w.Content {
			if item.Kind != yaml.ScalarNode {
				return nil, false
			}
			parts = append(parts, strings.TrimSpace(item.Value))
		}
	case yaml.ScalarNode:
		parts = strings.Split(w.Value, " and ")
	default:
		return nil, false
	}
	var tests []hostTest
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if m := majorVersionStringCompare.FindStringSubmatch(part); m != nil {
			tests = append(tests, hostTest{fact: "major", not: m[1] == "!=", names: []string{m[2]}})
			continue
		}
		item := &yaml.Node{Kind: yaml.SequenceNode, Content: []*yaml.Node{{Kind: yaml.ScalarNode, Value: part}}}
		parsed, ok := hostTests(item)
		if !ok {
			return nil, false
		}
		tests = append(tests, parsed...)
	}
	return tests, true
}

var majorVersionStringCompare = regexp.MustCompile(`^` + majorFact + `\s*(==|!=)\s*["']([^"']+)["']$`)

var firstFoundLookup = regexp.MustCompile(`^\{\{\s*lookup\(\s*['"](?:ansible\.builtin\.)?first_found['"]\s*,\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)\s*\}\}$`)

// lookupFirstFound reads include_vars: "{{ lookup('first_found', params) }}"
// whose task vars set only params, to files and paths of [vars], as a
// with_first_found list of vars/ names. In include_vars the lookup looks
// under the role's vars/, as with_first_found does.
func lookupFirstFound(arg string, vars *yaml.Node) (*yaml.Node, bool) {
	m := firstFoundLookup.FindStringSubmatch(arg)
	kv := pairs(vars)
	if m == nil || len(kv) != 1 || kv[0][0].Value != m[1] {
		return nil, false
	}
	params := mapping(kv[0][1])
	paths := seq(params["paths"])
	if len(params) != 2 || params["files"] == nil || len(paths) != 1 || strings.TrimSuffix(scalar(paths[0]), "/") != "vars" {
		return nil, false
	}
	files := &yaml.Node{Kind: yaml.SequenceNode}
	for _, f := range seq(params["files"]) {
		if f.Kind != yaml.ScalarNode {
			return nil, false
		}
		files.Content = append(files.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: "vars/" + f.Value})
	}
	return &yaml.Node{Kind: yaml.MappingNode, Content: []*yaml.Node{{Kind: yaml.ScalarNode, Value: "files"}, files}}, true
}

// familyVars finds the role's include_vars tasks among its tasks and reads
// the files a Debian or Red Hat family host would load. It returns the
// includes, the axis values are looked up by, whether that axis is per list
// of files rather than per family, the values by axis entry and name, and
// for a value it can't use, such as a list, why; or nil includes when
// there's none it can follow or a file is missing, and the includes then go
// to review as before.
func (c *converter) familyVars(tasks []*yaml.Node, fileOf func(*yaml.Node) string) ([]varsInclude, []osFamily, bool, map[string]map[string]string, map[string]map[string]string) {
	var incs []varsInclude
	for _, n := range tasks {
		if inc, _, ok := c.readInclude(n); ok {
			incs = append(incs, inc)
		}
	}
	if len(incs) == 0 {
		return nil, nil, false, nil, nil
	}
	type combo struct {
		fam   osFamily
		files []string
	}
	var combos []combo
	seen := map[string]bool{}
	failed := false            // some hosts would stop at an include that finds no file
	loads := map[string]bool{} // a family some of whose hosts load their files
	for _, f := range osFamilies {
		for _, d := range familyDistributions[f.ansible] {
			for _, v := range osVersions[d] {
				var files []string
				stops := false
				for _, inc := range incs {
					if !inc.applies(f.ansible, d) {
						continue
					}
					file, ok := c.firstFile(inc.templates, path.Dir(fileOf(inc.node)), f.ansible, d, v)
					if !ok {
						return nil, nil, false, nil, nil
					}
					if file == "" {
						stops = stops || !inc.skip
						continue
					}
					files = append(files, file)
				}
				if stops {
					failed = true
					continue
				}
				loads[f.conn3x] = true
				k := f.conn3x + "/" + strings.Join(files, "+")
				if !seen[k] {
					seen[k] = true
					combos = append(combos, combo{fam: f, files: files})
				}
			}
		}
	}
	// A family none of whose hosts get past the includes doesn't read as
	// per-OS values at all; leave the includes for review.
	if !loads["debian"] || !loads["redhat"] {
		return nil, nil, false, nil, nil
	}
	byFam := map[string]int{}
	for _, cb := range combos {
		byFam[cb.fam.conn3x]++
	}
	// Values are a family's when each family's hosts load the same files and
	// none stops; otherwise the circuit works out each host's files at plan.
	versioned := failed || byFam["debian"] > 1 || byFam["redhat"] > 1
	var axis []osFamily
	for _, cb := range combos {
		a := cb.fam
		for _, file := range cb.files {
			a.files = append(a.files, "vars/"+file)
		}
		a.file = strings.Join(a.files, " and ")
		if versioned {
			a.key = cb.fam.conn3x + "/" + strings.Join(cb.files, "+")
		}
		axis = append(axis, a)
	}
	sort.SliceStable(axis, func(i, j int) bool { return axis[i].id() < axis[j].id() })
	vals, whys, ok := c.loadFamilyFiles(axis)
	if !ok {
		return nil, nil, false, nil, nil
	}
	return incs, axis, versioned, vals, whys
}

// loadFamilyFiles reads each axis entry's variables files, in order, a later
// file's keys winning, by entry. An entry with no file has no values. false
// when a file can't be read.
func (c *converter) loadFamilyFiles(axis []osFamily) (map[string]map[string]string, map[string]map[string]string, bool) {
	vals, whys := map[string]map[string]string{}, map[string]map[string]string{}
	for _, f := range osFamilies {
		vals[f.conn3x], whys[f.conn3x] = map[string]string{}, map[string]string{}
	}
	for _, f := range axis {
		vals[f.id()], whys[f.id()] = map[string]string{}, map[string]string{}
		for _, rel := range f.files {
			path := c.path(rel)
			// One there only in another case isn't read, and is false as
			// an absent one is.
			if exact, _ := c.exactlyNamed(path); !exact {
				return nil, nil, false
			}
			src, err := c.readFile(path)
			var doc yaml.Node
			if err != nil || parse(src, &doc) != nil || len(doc.Content) == 0 {
				return nil, nil, false
			}
			for _, kv := range pairs(doc.Content[0]) {
				k := kv[0].Value
				delete(vals[f.id()], k)
				delete(whys[f.id()], k)
				if v, _, why := plainValue(kv[1]); why == "" {
					vals[f.id()][k] = v
				} else {
					whys[f.id()][k] = why
				}
			}
		}
	}
	return vals, whys, true
}

// rolePathVars matches the start of a with_fileglob pattern under the
// role's vars/.
var rolePathVars = regexp.MustCompile(`^\{\{\s*role_path\s*\}\}/vars/`)

// globTemplates reads an include_vars with_fileglob over the role's vars/
// as the one name a host can load, like with_first_found with skip.
// fileglob runs on the controller, so the converter sees the same files
// Ansible would. A pattern built from a role default rather than a fact
// loads nothing when no file under vars/ starts with the text before it,
// whatever the caller sets: the glob can't reach anything else. why says
// what stops it.
func (c *converter) globTemplates(n *yaml.Node) ([][]namePart, string) {
	terms := seq(n)
	if n.Kind == yaml.ScalarNode {
		terms = []*yaml.Node{n}
	}
	var entries []string
	if des, err := c.readDir("vars"); err == nil {
		for _, e := range des {
			entries = append(entries, e.Name())
		}
	}
	var live [][]namePart
	for _, term := range terms {
		loc := rolePathVars.FindStringIndex(scalar(term))
		if term.Kind != yaml.ScalarNode || loc == nil {
			return nil, fmt.Sprintf("loads files with_fileglob finds as %q, and the converter follows it only under {{ role_path }}/vars/", scalar(term))
		}
		rest := term.Value[loc[1]:]
		if strings.ContainsAny(jinjaExpr.ReplaceAllString(rest, ""), "/*?[") {
			return nil, fmt.Sprintf("loads files with_fileglob matches with %q, and the converter follows it only over plain file names", term.Value)
		}
		if segs, ok := nameTemplate(rest); ok {
			live = append(live, segs)
			continue
		}
		// The first name that isn't a fact must be a role default, so
		// Ansible fills it in rather than failing, and nothing may start
		// with the text before it.
		at := jinjaExpr.FindAllStringSubmatchIndex(rest, -1)
		var cut []int
		for _, m := range at {
			if _, ok := nameTemplate(rest[m[0]:m[1]]); !ok {
				cut = m
				break
			}
		}
		if cut == nil {
			return nil, fmt.Sprintf("loads files with_fileglob matches with %q, a name the converter can't read", term.Value)
		}
		x := bareRef.FindStringSubmatch(rest[cut[0]:cut[1]])
		if x == nil || c.role == nil || c.role.defaults[x[1]] == nil && c.role.defaultWhy[x[1]] == "" {
			return nil, fmt.Sprintf("loads files with_fileglob matches with %s, which neither a host fact nor a role default fills in", rest[cut[0]:cut[1]])
		}
		pre, _ := nameTemplate(rest[:cut[0]])
		for _, f := range osFamilies {
			for _, d := range familyDistributions[f.ansible] {
				for _, v := range osVersions[d] {
					name, pattern := fill(pre, f.ansible, d, v)
					for _, e := range entries {
						if pattern || strings.HasPrefix(e, name) {
							return nil, fmt.Sprintf("loads files with_fileglob matches with %s, and which of the role's vars files that loads turns on the value the caller sets", x[1])
						}
					}
				}
			}
		}
	}
	if len(live) != 1 {
		return nil, fmt.Sprintf("loads every vars file its %d with_fileglob patterns match, and the converter follows an include_vars that loads one file per host", len(live))
	}
	return live, ""
}

// firstFoundNames are the file names a with_first_found list tries.
func firstFoundNames(n *yaml.Node) []string {
	var out []string
	for _, e := range append(seq(n), n) {
		switch e.Kind {
		case yaml.ScalarNode:
			out = append(out, e.Value)
		case yaml.MappingNode:
			for _, f := range seq(mapping(e)["files"]) {
				out = append(out, scalar(f))
			}
		}
	}
	return out
}
