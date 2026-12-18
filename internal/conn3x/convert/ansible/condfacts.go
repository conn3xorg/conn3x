// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// A set_fact runs at its place in the play, for each host, and the tasks
// after it read the new value, over the role's default. Most only pick
// between values the plan can know:
//
//	- set_fact:
//	    update_utility: dnf-automatic
//	  when: ansible_facts.distribution_major_version | int >= 8
//
// When each value is plain text, or text with role defaults in braces, and
// each when is one whenExpr reads (defaults, the family, the distribution
// and its version), a step after it that uses the name picks the value per
// host: from the last set_fact before it whose when holds, else the role
// default. With no default, a host none of them sets it for stops at plan,
// where Ansible stops on the undefined name. Anything else, such as a value
// built from a registered result, stays for review with the reason.

// factSet is one set_fact of a name: where it is, when it holds, as HCL
// ("" for always), and the value, as HCL and, when plain, as text.
type factSet struct {
	key   string
	cond  string
	value string
	lit   *string
}

// factPart matches what's inside each {{ }}, and factIdent each name in it.
var (
	factPart  = regexp.MustCompile(`\{\{(.*?)\}\}`)
	factIdent = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*`)
	factPipe  = regexp.MustCompile(`\|\s*([A-Za-z_][A-Za-z0-9_.]*)`)
)

// conditionalFacts reads the set_fact tasks of the flattened tasks: the
// names steps can read per host, and why each set_fact it can't convert
// stays for review, by task. It also drops the plain facts no task reads,
// and notes those whose task has a when from its include and whose readers
// all share its file, which expand as before.
func (c *converter) conditionalFacts(flat []taskAt, vars map[string]string) {
	r := c.role
	r.condFacts, r.factPassed, r.factWhy, r.factSameFile, r.factWhen = map[string][]factSet{}, map[string]int{}, map[string]string{}, map[string]bool{}, map[string]*yaml.Node{}
	registered := map[string]bool{}
	for _, t := range flat {
		if reg := scalar(mapping(t.node)["register"]); reg != "" {
			registered[reg] = true
		}
	}
	for name := range c.rawRegistered() {
		registered[name] = true
	}
	type setAt struct {
		ta   taskAt
		args map[string]*yaml.Node
	}
	var sets []setAt
	names := map[string]bool{}
	files := map[string]bool{}
	for _, t := range flat {
		files[t.file] = true
		if t.reason != "" {
			continue
		}
		if mod, args := moduleOf(mapping(t.node)); mod == "set_fact" {
			delete(args, "_raw") // x=y form, also read into args
			sets = append(sets, setAt{t, args})
			for k := range args {
				if !c.role.secretVia[k] { // a secret isn't written into locals
					names[k] = true
				}
			}
		}
	}
	if len(names) == 0 {
		return
	}
	// Where each name is read: by file for a task's arguments, and why
	// anywhere else rules it out.
	readFiles, readWhy := map[string]map[string]bool{}, map[string]string{}
	for _, t := range flat {
		m := mapping(t.node)
		mod, args := moduleOf(m)
		for x := range names {
			read := false
			for k, v := range args {
				if mod == "set_fact" && (k == x || k == "_raw") {
					continue
				}
				read = read || bareMentions(v, x)
			}
			for k, v := range m {
				if k == "when" && mod == "set_fact" && args[x] != nil {
					v = withoutDefinedTest(v, x) // the default's own test; see defined
				}
				if (keywords[k] || strings.HasPrefix(k, "with_")) && k != "name" && k != "tags" && bareMentions(v, x) {
					read = true
					if readWhy[x] == "" {
						readWhy[x] = fmt.Sprintf("%s reads it in its %s (%s line %d), which the converter can't read a set_fact's value in yet", taskLabel(m), k, t.file, t.node.Line)
					}
				}
			}
			if read {
				if readFiles[x] == nil {
					readFiles[x] = map[string]bool{}
				}
				readFiles[x][t.file] = true
			}
		}
	}
	alsoVars := map[string]bool{}
	// bigWhy says, by name, which file was too large to tell whether it
	// reads it: a fact is then neither unread nor safe to expand.
	bigWhy := map[string]string{}
	for x := range names {
		key := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(x) + `\s*:`)
		for _, f := range c.mentioningFiles(x, files) {
			if c.unscanned(c.path(f)) {
				bigWhy[x] = firstOf(bigWhy[x], fmt.Sprintf("sets %s, and %s is larger than %d MiB, so the converter can't tell whether it reads it", x, f, maxSource>>20))
				continue
			}
			if strings.HasPrefix(f, "vars/") && c.mentions(c.path(f), x, key) {
				alsoVars[x] = true
			}
			if readFiles[x] == nil {
				readFiles[x] = map[string]bool{}
			}
			readFiles[x][f] = true
			switch {
			case readWhy[x] != "" || strings.HasPrefix(f, "defaults/") || strings.HasPrefix(f, "vars/"):
			case strings.HasPrefix(f, "tasks/"):
				readWhy[x] = f + " names it too, and the converter doesn't follow that file"
			default:
				readWhy[x] = f + " reads it, where a step can't take a value a set_fact picks per host"
			}
		}
	}

	// Plain facts expand where used. One no task reads is for a role later
	// in the play; one whose task an include gave a when expands only when
	// every reader is in its file, under the same when.
	for _, s := range sets {
		_, hasWhen := mapping(s.ta.node)["when"]
		for x := range s.args {
			if _, plain := r.facts[x]; !plain {
				continue
			}
			switch {
			case len(readFiles[x]) == 0 || bigWhy[x] != "":
				delete(r.facts, x)
			case hasWhen && len(readFiles[x]) == 1 && readFiles[x][s.ta.file]:
				r.factSameFile[x] = true
			case hasWhen:
				delete(r.facts, x)
			}
		}
	}

	noReader := func(x string) string {
		return fmt.Sprintf("sets %s, which nothing in the role reads: it's for a role later in the play, and a circuit doesn't hand facts to another. Set the value where you call the circuit that reads it", x)
	}
	byName := map[string][]factSet{}
	nameWhy := map[string]string{}
	taskNames := map[string][]string{}
	whenWhy, whenOf := map[string]string{}, map[string]*yaml.Node{}
	for _, s := range sets {
		key := taskKey(s.ta.file, s.ta.node)
		if _, ok := r.defaultTasks[key]; ok {
			continue
		}
		if _, ok := r.factTask(s.ta.node); ok {
			continue
		}
		m := mapping(s.ta.node)
		taskWhy := ""
		for k := range m {
			if (keywords[k] || strings.HasPrefix(k, "with_")) && k != "name" && k != "tags" && k != "when" {
				taskWhy = "-" // the task's own keyword says why
			}
		}
		if s.args["cacheable"] != nil && taskWhy == "" {
			taskWhy = "sets cacheable, which keeps the facts for later plays, and a circuit has no fact cache"
		}
		cond, never := "", false
		if w := m["when"]; w != nil && taskWhy == "" {
			conds := []*yaml.Node{w}
			if w.Kind == yaml.SequenceNode {
				conds = w.Content
			}
			var parts []string
			// The set_fact's own when can test the name it defaults.
			r.selfFact = key
			for _, cn := range conds {
				e, v := "", 0
				if cn.Kind == yaml.ScalarNode {
					e, v, _ = r.foldDefined(cn.Value)
				}
				if v < 0 {
					never = true // the task says so; see dropDefined
					break
				}
				if v > 0 {
					continue
				}
				if cn.Kind == yaml.ScalarNode {
					e = r.combined(e)
				}
				if e == "" {
					taskWhy = fmt.Sprintf("sets %s only where its when holds, and the converter can't work that when out at plan", joinAnd(sortedKeys(s.args)))
					if why := r.whenWhy(cn); why != "" {
						taskWhy = fmt.Sprintf("sets %s only where its when holds, which %s", joinAnd(sortedKeys(s.args)), why)
					}
					whenWhy[key], whenOf[key] = taskWhy, cn
					break
				}
				parts = append(parts, "("+e+")")
			}
			r.selfFact = ""
			cond = strings.Join(parts, " && ")
		}
		if never {
			continue
		}
		for _, x := range sortedKeys(s.args) {
			if x == "cacheable" {
				continue
			}
			taskNames[key] = append(taskNames[key], x)
			why := taskWhy
			switch {
			case why != "-" && bigWhy[x] != "":
				why = bigWhy[x]
			case why != "-" && len(readFiles[x]) == 0:
				why = noReader(x)
			}
			set := factSet{}
			if why == "" {
				set, why = r.factValue(x, s.args[x], registered)
			}
			if why != "" {
				nameWhy[x] = firstOf(nameWhy[x], why)
				continue
			}
			set.key, set.cond = key, cond
			byName[x] = append(byName[x], set)
		}
	}
	for x := range byName {
		d := r.defaults[x]
		why := ""
		switch {
		case !identifier.MatchString(x) || reserved[x] || circuitLocals[x] || r.computed[x] != "":
			why = fmt.Sprintf("sets %s, a name the circuit can't use for its local", x)
		case has(vars, x) || len(r.varFiles[x]) > 0 || alsoVars[x]:
			why = fmt.Sprintf("sets %s, which the role's vars files also set, so its value depends on which loaded last", x)
		case registered[x]:
			why = fmt.Sprintf("sets %s, which a task also registers, so its value changes as the play runs", x)
		case r.defaultWhy[x] != "":
			why = fmt.Sprintf("sets %s over its role default, which the circuit doesn't keep: it %s", x, r.defaultWhy[x])
		case d != nil && d.boolean:
			why = fmt.Sprintf("sets %s over a true-or-false role default, which Ansible prints as True or False and Conn3x as true or false", x)
		case r.lists[x] != nil || r.maps[x] != nil || r.defaultOf[x] != "":
			why = fmt.Sprintf("sets %s over a role default that's a list or comes from vars/, which the converter can't mix with a set_fact yet", x)
		case readWhy[x] != "":
			why = fmt.Sprintf("sets %s, but %s", x, readWhy[x])
		case d != nil && r.builtFrom(x):
			why = fmt.Sprintf("sets %s, which other role defaults are built from, and those keep the default's value", x)
		}
		if why != "" {
			nameWhy[x] = why
		}
	}
	// A name converts only when every set_fact of it does, and a task only
	// when every name it sets does.
	for x := range nameWhy {
		delete(byName, x)
	}
	r.condFacts = byName
	for key, xs := range taskNames {
		for _, x := range xs {
			if why := nameWhy[x]; why != "" {
				if why != "-" {
					r.factWhy[key] = why
				}
				if why == whenWhy[key] {
					r.factWhen[key] = whenOf[key]
				}
				break
			}
		}
	}
}

// factValue reads the value a set_fact gives x as HCL, or why it can't.
func (r *role) factValue(x string, n *yaml.Node, registered map[string]bool) (factSet, string) {
	if _, ok := yamlBool(n); ok {
		return factSet{}, fmt.Sprintf("sets %s to true or false, which Ansible prints as True or False and Conn3x as true or false", x)
	}
	v, _, why := plainValue(n)
	if why == "" {
		return factSet{value: hclString(v), lit: &v}, ""
	}
	if why != "a Jinja expression" {
		return factSet{}, fmt.Sprintf("sets %s to %s, which the converter can't carry over yet", x, why)
	}
	src := n.Value
	for _, part := range factPart.FindAllStringSubmatch(src, -1) {
		for _, w := range factIdent.FindAllString(part[1], -1) {
			if registered[w] {
				return factSet{}, fmt.Sprintf("builds %s from %s, which a task registers as the play runs; a step's arguments are fixed when Conn3x plans, and only a when or an only_if can read a probe's result", x, w)
			}
		}
	}
	if strings.Contains(src, "lookup(") || strings.Contains(src, "query(") {
		return factSet{}, fmt.Sprintf("builds %s with a lookup, which the converter can't translate yet", x)
	}
	if strings.Contains(src, "{%") || strings.Contains(jinja.ReplaceAllString(src, ""), "{{") {
		if m := factPipe.FindStringSubmatch(src); m != nil {
			return factSet{}, fmt.Sprintf("builds %s with the %s filter, which the converter can't translate yet", x, m[1])
		}
		return factSet{}, fmt.Sprintf("builds %s with a Jinja expression the converter can't translate yet", x)
	}
	for _, m := range jinja.FindAllStringSubmatch(src, -1) {
		d := r.defaults[m[1]]
		switch {
		case m[1] == x:
			return factSet{}, fmt.Sprintf("builds %s from itself", x)
		case d == nil && r.familyValueWhy(x, m[1]) != "":
			return factSet{}, r.familyValueWhy(x, m[1])
		case d == nil:
			return factSet{}, fmt.Sprintf("builds %s from %q, which isn't a role default the converter keeps", x, m[1])
		case d.boolean:
			return factSet{}, fmt.Sprintf("builds %s from the true-or-false role default %q, which Ansible prints as True or False and Conn3x as true or false", x, m[1])
		}
	}
	if t := strings.TrimSpace(jinja.ReplaceAllString(src, "x")); strings.HasPrefix(t, "[") || strings.HasPrefix(t, "{") {
		return factSet{}, fmt.Sprintf("sets %s to text Ansible could read back as a list or a map", x)
	}
	expr := markTemplate(jinja.ReplaceAllStringFunc(src, func(m string) string {
		return refMark(r.ref(jinja.FindStringSubmatch(m)[1]))
	}))
	return factSet{value: expr}, ""
}

// builtFrom reports whether a default kept as a local is built from x.
func (r *role) builtFrom(x string) bool {
	for _, refs := range r.computedRefs {
		if slices.Contains(refs, x) {
			return true
		}
	}
	return false
}

// rawRegistered is every register in the role's task files, including
// those the converter doesn't follow.
func (c *converter) rawRegistered() map[string]bool {
	out := map[string]bool{}
	files := c.glob("tasks", "*")
	for _, f := range files {
		src, err := c.readFile(f)
		var doc yaml.Node
		if err != nil || parse(src, &doc) != nil || len(doc.Content) == 0 {
			continue
		}
		var walk func(n *yaml.Node)
		walk = func(n *yaml.Node) {
			for _, t := range seq(n) {
				m := mapping(t)
				if reg := scalar(m["register"]); reg != "" {
					out[reg] = true
				}
				for _, k := range []string{"block", "rescue", "always"} {
					walk(m[k])
				}
			}
		}
		walk(doc.Content[0])
	}
	return out
}

// mentioningFiles lists the role's files, by path from the role, that name
// x outside the task files followed: handlers, templates, defaults, vars,
// and task files no task flattened from.
func (c *converter) mentioningFiles(x string, followed map[string]bool) []string {
	word := regexp.MustCompile(`\b` + regexp.QuoteMeta(x) + `\b`)
	var out []string
	for _, dir := range []string{"tasks", "handlers", "templates", "defaults", "vars"} {
		root := c.path(dir)
		_ = filepath.WalkDir(root, func(p string, e os.DirEntry, err error) error {
			if err != nil || e.IsDir() {
				return nil
			}
			rel, _ := filepath.Rel(c.path("."), p)
			rel = filepath.ToSlash(rel)
			if dir == "tasks" && followed[rel] {
				return nil
			}
			if c.mentions(p, x, word) {
				out = append(out, rel)
			}
			return nil
		})
	}
	return out
}

func taskLabel(m map[string]*yaml.Node) string {
	if n := scalar(m["name"]); n != "" {
		return fmt.Sprintf("task %q", hideName(n))
	}
	return "a task"
}

func firstOf(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// condFactTask reports whether node is a set_fact whose names steps after
// it read per host, and the names. Each name's value from here on includes
// this task's.
func (r *role) condFactTask(file string, node *yaml.Node) ([]string, bool) {
	if r == nil || len(r.condFacts) == 0 {
		return nil, false
	}
	key := taskKey(file, node)
	var names []string
	for _, x := range slices.Sorted(maps.Keys(r.condFacts)) {
		for i, s := range r.condFacts[x] {
			if s.key == key {
				names = append(names, x)
				r.factPassed[x] = i + 1
			}
		}
	}
	return names, len(names) > 0
}

// factExpr is the HCL for x where a step reads it: the local holding, per
// host when it reads one, the value of the last set_fact passed whose when
// holds, else the role default, else null, where Ansible would stop on the
// undefined name. lits are the values it can take, when all are plain
// text. ok is false when x isn't such a fact, or no set_fact of it has
// been passed.
func (r *role) factExpr(x string) (ref, expr string, lits []string, ok bool) {
	if r == nil {
		return "", "", nil, false
	}
	sets, n := r.condFacts[x], r.factPassed[x]
	if len(sets) == 0 || n == 0 {
		return "", "", nil, false
	}
	allLit, null := true, false
	base, i := "", n-1
	for ; i >= 0; i-- {
		s := sets[i]
		if s.lit == nil {
			allLit = false
		} else {
			lits = append(lits, *s.lit)
		}
		if s.cond == "" {
			base = s.value
			break
		}
	}
	if base == "" {
		switch d := r.defaults[x]; {
		case d != nil:
			base = r.ref(x)
			lits = append(lits, d.value)
			// A secret's value isn't one a reason can quote.
			allLit = allLit && !r.secretDefault(x)
		case r.callerCand[x]:
			// Only the caller sets it, as the set_fact's own when tests.
			base, allLit, null = "var."+x, false, true
		default:
			base = "null"
		}
		i = 0
	}
	expr = base
	for j := i; j < n; j++ {
		if s := sets[j]; s.cond != "" {
			expr = fmt.Sprintf("%s ? %s : %s", s.cond, s.value, expr)
		}
	}
	if !allLit {
		lits = nil
	}
	// The reader quotes a ref that can be null; see factRef.
	if base == "null" || null {
		ref = "?"
	}
	// A step between two set_facts of x reads its own local.
	name := x
	if n < len(sets) {
		name = fmt.Sprintf("%s_%d", x, n)
	}
	null = ref == "?"
	ref = "local." + name
	if strings.Contains(expr, "[each.key]") {
		expr = fmt.Sprintf("{ for name, h in var.hosts : name => %s }", strings.ReplaceAll(expr, "[each.key]", "[name]"))
		ref += "[each.key]"
	}
	if null {
		ref = "?" + ref
	}
	return ref, name + " = " + expr, lits, true
}

// factLocalsBlock is the locals block of the facts steps read, after the
// circuit, or "".
func (r *role) factLocalsBlock() string {
	if len(r.factLocals) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n# The values the role's set_facts give, for the steps after them that\n# read them. Null where none of them holds and the role has no default,\n# which stops the plan for a step that reads it there, as Ansible stops\n# on the undefined name.\nlocals {\n")
	for _, name := range slices.Sorted(maps.Keys(r.factLocals)) {
		r.callerUses(r.factLocals[name])
		fmt.Fprintf(&b, "  %s\n", r.factLocals[name])
	}
	b.WriteString("}\n")
	return b.String()
}

// factRef is the mark for the fact name a set_fact picks, read in argument
// key as match m of s, or m and the task failed with why it can't go there.
func (in *input) factRef(key, name, mark, local string, lits []string, inPath bool, s string, refs [][]int, ref int, m string) string {
	switch {
	case inPath && lits == nil:
		in.fail(fmt.Sprintf("%s reads %q, which a set_fact builds from role defaults, in a path, which the converter can't check yet", key, name))
		return m
	case inPath:
		if why := in.pathRef(s, refs, ref, name, lits); why != "" {
			in.fail(fmt.Sprintf("%s reads %q, which a set_fact picks per host, and %s", key, name, why))
			return m
		}
	case !slices.Contains(verbatim[in.mod], key):
		in.fail(fmt.Sprintf("%s reads %q, which a set_fact picks per host, and the converter keeps such a value only where Conn3x uses it exactly as Ansible does; here it would have to check it first", key, name))
		return m
	}
	if packageModules[in.mod] {
		if lits == nil && in.role.callerCand[name] {
			in.fail(fmt.Sprintf("%s reads %q, which the caller can set, and Ansible reads a comma there as a list of packages", key, name))
			return m
		}
		for _, v := range lits {
			if strings.Contains(v, ",") {
				in.fail(fmt.Sprintf("%s reads %q, which a set_fact can set to %q, and Ansible reads a comma there as a list of packages", key, name, v))
				return m
			}
		}
		if in.role.defaults[name] != nil {
			in.commaFree = append(in.commaFree, name)
		}
	}
	in.factLocals = append(in.factLocals, local)
	if mark, null := strings.CutPrefix(mark, "?"); null && s == m {
		// Alone, a null would leave the argument out; in a string it
		// stops the plan, as Ansible stops on the undefined name.
		return refMark(`"${` + mark + `}"`)
	}
	return refMark(strings.TrimPrefix(mark, "?"))
}

// setFactWhy is why the set_fact node stays for review, or "". A reason
// from its own when is worked out again here, where the probes are known:
// conditionalFacts runs before steps finds them.
func (r *role) setFactWhy(file string, node *yaml.Node) string {
	if r == nil {
		return ""
	}
	key := taskKey(file, node)
	cn := r.factWhen[key]
	if cn == nil {
		return r.factWhy[key]
	}
	_, args := moduleOf(mapping(node))
	delete(args, "_raw")
	delete(args, "cacheable")
	xs := joinAnd(sortedKeys(args))
	r.selfFact = key // as conditionalFacts read it
	why := r.whenWhy(cn)
	r.selfFact = ""
	if why != "" {
		return fmt.Sprintf("sets %s only where its when holds, which %s", xs, why)
	}
	cond, _ := squash(cn.Value)
	for _, a := range whenAtoms(cond) {
		for _, m := range nameRead.FindAllStringSubmatch(quotedText.ReplaceAllString(a, `""`), -1) {
			p := r.probes[m[1]]
			if p == nil {
				continue
			}
			at := m[1]
			if sets := r.setters[m[1]]; len(sets) > 0 {
				at += ", the result of the probe at " + strings.TrimSuffix(sets[0].where, ", register")
			}
			if r.stale(m[1]) {
				return fmt.Sprintf("sets %s only where its when holds, which reads %s; a task after that probe registers %s again, and the converter reads a registered result in a when only from a probe: a stat, or a command with changed_when: false", xs, strings.Replace(at, ", the result of", ", not the result of", 1), m[1])
			}
			if p.late {
				return fmt.Sprintf("sets %s only where its when holds, which reads %s: that probe runs during the apply, and a set_fact the converter keeps picks its value when Conn3x plans, so only a step's when or only_if can test that probe", xs, at)
			}
			return fmt.Sprintf("sets %s only where its when holds, which reads %s, and the converter reads a probe's result only in a step's when, not in a set_fact's yet", xs, at)
		}
	}
	return r.factWhy[key]
}

// factNote says what the set_fact of xs became, for its comment.
func (r *role) factNote(xs []string, when bool) string {
	named := "a local named after it, which holds"
	if len(xs) > 1 {
		named = "locals named after them, which hold"
	}
	if !when {
		return fmt.Sprintf("sets %s: the steps after it that read %s use %s its value", joinAnd(xs), pronoun(xs), named)
	}
	var withDefault []string
	caller := false
	for _, x := range xs {
		if r.defaults[x] != nil || r.callerCand[x] {
			withDefault = append(withDefault, x)
			caller = caller || r.callerCand[x]
		}
	}
	rest := "else the role default"
	if caller {
		// Its when tests whether the caller set it; see defined.
		rest = "else the role default or the caller's value"
		if len(xs) == 1 {
			rest = "else the caller's value"
		}
	}
	switch {
	case len(withDefault) == 0:
		rest = "and a host none of them holds for stops at plan, as Ansible stops on the undefined name"
	case len(withDefault) < len(xs):
		rest = "else the role default for " + joinAnd(withDefault) + "; a host with neither stops at plan, as Ansible stops on the undefined name"
	}
	return fmt.Sprintf("sets %s where its when holds: the steps after it that read %s use %s for each host the value of the last such set_fact whose when holds, %s", joinAnd(xs), pronoun(xs), named, rest)
}

func pronoun(xs []string) string {
	if len(xs) == 1 {
		return "it"
	}
	return "them"
}

// leftFacts notes the names the set_facts in node, a task or a block left
// for review, set: steps after it can't read them.
func (r *role) leftFacts(node *yaml.Node) {
	if r == nil {
		return
	}
	m := mapping(node)
	for _, k := range []string{"block", "rescue", "always"} {
		for _, t := range seq(m[k]) {
			r.leftFacts(t)
		}
	}
	if mod, args := moduleOf(m); mod == "set_fact" {
		if r.factLeft == nil {
			r.factLeft = map[string]bool{}
		}
		for x := range args {
			if x != "_raw" && x != "cacheable" {
				r.factLeft[x] = true
			}
		}
	}
}
