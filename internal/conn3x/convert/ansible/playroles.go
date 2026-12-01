// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"
	"gopkg.in/yaml.v3"

	"github.com/opentofu/opentofu/internal/configs"
)

// A play's roles, and the include_role and import_role tasks at the top of
// its task lists, each become a module block calling the role converted
// into its own circuit directory. Ansible runs a play's parts in order, so
// the play splits around each call into circuits and modules that each
// wait for the one before.

// segment is a run of tasks, or one role call.
type segment struct {
	tasks []taskAt
	call  *roleCall
}

// roleCall is a role a play runs, with what it passes in.
type roleCall struct {
	node   *yaml.Node
	role   string
	vars   map[string]*yaml.Node
	become *bool
	task   bool   // an include_role or import_role, which counts as a task
	file   string // where the call is written, when not the playbook: a role's meta/
	// family is the one OS family a when on the call allows, such as
	// "debian": the call passes only that family's hosts. Empty for all.
	family string
	// entry is the file include_role's tasks_from, vars_from,
	// defaults_from and handlers_from name, by the directory it's in.
	entry map[string]string
	// items are an include_role's loop, which runs the role once for each,
	// with the item as loopVar.
	items   []*yaml.Node
	loopVar string
}

// convertedRole is a role written into the result as a circuit directory.
type convertedRole struct {
	dir  string // the directory in Result.Files, such as circuit-web
	vars map[string]bool
	deps []*roleCall // its meta/ dependencies, which run before it
	// again is meta/'s allow_duplicates: the role runs each time it's
	// listed, not once a play.
	again bool
	// from and converted are where its tasks are, relative to the
	// playbook, and how many converted, to take them back out of the
	// result when nothing calls it.
	from      string
	converted int
	// handlers and notified are its handlers and what its tasks notify.
	handlers handlerSet
	notified map[string]bool
}

// includeRoleOptions are include_role's own arguments, which a roles entry
// would pass to the role as variables instead; refused either way.
var includeRoleOptions = map[string]bool{
	"tasks_from": true, "vars_from": true, "defaults_from": true, "handlers_from": true,
	"apply": true, "public": true, "allow_duplicates": true, "rolespec_validate": true,
}

// entryOptions are include_role's options that start the role from
// another file than main, by the directory the file is in.
var entryOptions = map[string]string{
	"tasks_from": "tasks", "vars_from": "vars", "defaults_from": "defaults", "handlers_from": "handlers",
}

// setEntry reads a tasks_from or the like: a file in the role's sub/, with
// or without its extension, which may be in a directory under it.
func (call *roleCall) setEntry(opt string, n *yaml.Node) string {
	v := scalar(n)
	switch {
	case v == "" || n.Kind != yaml.ScalarNode:
		return "sets " + opt + " to something other than a file name"
	case strings.Contains(v, "{{") || strings.Contains(v, "{%"):
		return "sets " + opt + " with a Jinja expression, which the converter can't translate"
	case filepath.IsAbs(v) || !filepath.IsLocal(v):
		return "sets " + opt + " to " + v + ", which isn't a file inside the role's " + entryOptions[opt] + "/"
	}
	if call.entry == nil {
		call.entry = map[string]string{}
	}
	call.entry[entryOptions[opt]] = filepath.ToSlash(filepath.Clean(v))
	return ""
}

// setWhen reads a when on a role call. Ansible tests it on each host, and a
// host where it's false skips the role. One that only tests the host's
// family narrows the hosts the call passes; anything else is refused.
func (call *roleCall) setWhen(n *yaml.Node, on string) string {
	allowed, _, ok := familyWhen(n)
	switch {
	case !ok:
		return "sets when on " + on + ", which the converter can't translate yet: only a when on the host's OS family converts"
	case len(allowed) == 0:
		return "uses a when no Debian or Red Hat family host meets, so it would never run"
	case len(allowed) < len(osFamilies):
		call.family = allowed[0].conn3x
	}
	return ""
}

// setBecome reads a call's become, which must be a plain true or false:
// anything else, such as a Jinja expression, would be read as false.
func (call *roleCall) setBecome(n *yaml.Node) string {
	switch strings.ToLower(scalar(n)) {
	case "true", "yes", "on":
		b := true
		call.become = &b
	case "false", "no", "off":
		b := false
		call.become = &b
	default:
		return "sets become to something other than true or false, which the converter can't translate"
	}
	return ""
}

// segments splits a play's tasks around the roles it runs, in the order
// Ansible runs them: pre_tasks, roles, tasks, post_tasks. A call that can't
// convert stays among the tasks, and flatten leaves it for review.
func (c *converter) segments(p map[string]*yaml.Node) []segment {
	var segs []segment
	var tasks []taskAt
	for i, key := range []string{"pre_tasks", "roles", "tasks", "post_tasks"} {
		var items []segItem
		if key == "roles" {
			for _, n := range seq(p[key]) {
				items = append(items, segItem{task: taskAt{node: n, file: c.file, stack: []string{c.file}}, call: c.playRole(n)})
			}
		} else {
			items = c.splitCalls(seq(p[key]), c.file, []string{c.file})
		}
		for _, it := range items {
			if it.call == nil {
				it.task.section = []int{0, 1, 1, 2}[i] // roles and tasks share a section
				tasks = append(tasks, it.task)
				continue
			}
			if len(tasks) > 0 {
				segs = append(segs, segment{tasks: tasks})
				tasks = nil
			}
			segs = append(segs, segment{call: it.call})
		}
	}
	if len(tasks) > 0 || len(segs) == 0 {
		segs = append(segs, segment{tasks: tasks})
	}
	return segs
}

// segItem is a task, or a role call in its place.
type segItem struct {
	task taskAt
	call *roleCall
}

// splitCalls goes through tasks written in file and finds the role calls
// among them. An import_tasks whose file, or a file it imports, calls a
// role is read here, the way flatten reads it, so the call takes its place
// in the play's order. Any other import is left as it is for flatten, and
// not counted twice.
func (c *converter) splitCalls(nodes []*yaml.Node, file string, stack []string) []segItem {
	var out []segItem
	for _, n := range nodes {
		task := taskAt{node: n, file: file, stack: stack}
		mod, args := moduleOf(mapping(n))
		switch mod {
		case "include_role", "import_role":
			call := c.includeRole(n, mod, args)
			if call != nil && file != c.file {
				call.file = file
			}
			out = append(out, segItem{task: task, call: call})
			continue
		case "import_tasks":
			before := c.imports
			if sub, tasks, why := c.importFile(n, args, file, stack); why == "" {
				items := c.splitCalls(tasks, sub, append(slices.Clone(stack), sub))
				if slices.ContainsFunc(items, func(it segItem) bool { return it.call != nil }) {
					out = append(out, items...)
					continue
				}
			}
			c.imports = before
		}
		out = append(out, segItem{task: task})
	}
	return out
}

// playRole reads an entry of a play's roles list.
func (c *converter) playRole(n *yaml.Node) *roleCall {
	call := &roleCall{node: n, vars: map[string]*yaml.Node{}}
	if n.Kind == yaml.ScalarNode {
		call.role = n.Value
		return c.checkCall(call, "")
	}
	m := mapping(n)
	call.role = firstNonEmpty(scalar(m["role"]), scalar(m["name"]))
	why := ""
	for _, k := range sortedKeys(m) {
		switch {
		case k == "role" || k == "name":
		case k == "tags":
			if neverTagged(m[k]) {
				why = firstNonEmpty(why, neverReason)
			}
		case k == "vars":
			for kk, v := range mapping(m[k]) {
				call.vars[kk] = v
			}
		case k == "become":
			why = firstNonEmpty(why, call.setBecome(m[k]))
		case k == "when":
			why = firstNonEmpty(why, call.setWhen(m[k], "the role"))
		case keywords[k] || includeRoleOptions[k]:
			why = firstNonEmpty(why, "sets "+k+" on the role, which the converter can't translate yet")
		default:
			// The older way to pass a role its variables.
			call.vars[k] = m[k]
		}
	}
	return c.checkCall(call, why)
}

// includeRole reads an include_role or import_role task.
func (c *converter) includeRole(n *yaml.Node, mod string, args map[string]*yaml.Node) *roleCall {
	call := &roleCall{node: n, role: scalar(args["name"]), vars: map[string]*yaml.Node{}, task: true}
	why := ""
	for _, k := range sortedKeys(args) {
		switch {
		case k == "name":
		case entryOptions[k] != "":
			why = firstNonEmpty(why, call.setEntry(k, args[k]))
		default:
			why = firstNonEmpty(why, "sets "+k+" on "+mod+", which the converter can't translate yet")
		}
	}
	m := mapping(n)
	for _, k := range sortedKeys(m) {
		switch {
		case k == "loop" && mod == "import_role":
			why = firstNonEmpty(why, "sets loop on import_role, which Ansible doesn't allow; use include_role")
		case k == "loop":
			// Items with Jinja are lowered only for a task's for_each.
			if items, w := literalLoop(m[k]); w != "" || slices.ContainsFunc(items, templated) {
				why = firstNonEmpty(why, w, notDistinct)
			} else if call.items = m[k].Content; len(call.items) == 0 {
				why = firstNonEmpty(why, "loops over no items, so it never runs")
			}
		case k == "loop_control":
			why = firstNonEmpty(why, call.setLoopControl(m[k]))
		case k == "tags" && neverTagged(m[k]):
			why = firstNonEmpty(why, neverReason)
		case k == "name" || k == "tags" || k[strings.LastIndex(k, ".")+1:] == mod && !keywords[k]:
		case k == "vars":
			for kk, v := range mapping(m[k]) {
				call.vars[kk] = v
			}
		case k == "become":
			why = firstNonEmpty(why, call.setBecome(m[k]))
		case k == "when":
			why = firstNonEmpty(why, call.setWhen(m[k], mod))
		default:
			why = firstNonEmpty(why, "sets "+k+" on "+mod+", which the converter can't translate yet")
		}
	}
	if call.items != nil && call.loopVar == "" {
		call.loopVar = "item"
	}
	return c.checkCall(call, why)
}

// setLoopControl reads a looped include_role's loop_control, which may
// rename item and label it; anything else changes how the loop runs.
func (call *roleCall) setLoopControl(n *yaml.Node) string {
	m := mapping(n)
	for _, k := range sortedKeys(m) {
		switch v := scalar(m[k]); {
		case k == "label":
		case k == "loop_var" && identifier.MatchString(v) && !reserved[v]:
			call.loopVar = v
		case k == "loop_var":
			return "sets loop_var to a name the circuit can't use for a variable"
		default:
			return "sets " + k + " in loop_control, which the converter can't translate yet"
		}
	}
	return ""
}

// checkCall returns the call when its role can be converted, and otherwise
// records why for flatten and returns nil.
func (c *converter) checkCall(call *roleCall, why string) *roleCall {
	switch {
	case why != "":
	case c.playNever:
		why = neverReason
	case c.playNoLog:
		why = "runs a role in a play that sets no_log, which its circuit wouldn't keep; convert the role with -role and check what it writes before calling it"
	case c.otherUser != "":
		why = "runs a role in a play where " + c.otherUser + ", which its circuit wouldn't keep; convert the role with -role and set who it runs as"
	default:
		var r *convertedRole
		if r, why = c.convertRole(call.role, call.entry, call.loopVar); why == "" {
			why = c.shadowWhy(call, r)
		}
	}
	if why != "" {
		c.callWhy[call.node] = why
		return nil
	}
	return call
}

// convertRole converts the named role once for each set of entry files and
// loop variable, into Result.Files, and returns it, or why it can't.
func (c *converter) convertRole(name string, entry map[string]string, loopVar string) (*convertedRole, string) {
	switch {
	case name == "":
		return nil, "runs a role without naming it"
	case strings.Contains(name, "{{") || strings.Contains(name, "{%"):
		return nil, "names its role with a Jinja expression, which the converter can't translate"
	}
	rel := filepath.Join("roles", name)
	if strings.Contains(name, "/") {
		rel = filepath.Clean(name)
	}
	isRole := func(rel string) bool {
		st, err := os.Stat(filepath.Join(c.path(rel), "tasks"))
		return err == nil && st.IsDir()
	}
	// After roles/, Ansible looks beside the playbook itself.
	if !strings.Contains(name, "/") && !isRole(rel) && isRole(name) {
		rel = name
	}
	if !isRole(rel) {
		return nil, fmt.Sprintf("runs the role %s, which isn't at %s beside the playbook; install it there, as with ansible-galaxy role install -p roles, and convert again", name, rel)
	}
	// Calls that name the same files, with or without .yml, share one
	// directory.
	key, suffix := rel, ""
	for _, sub := range []string{"tasks", "vars", "defaults", "handlers"} {
		f, ok := entry[sub]
		if !ok {
			continue
		}
		file := entryFile(c.path(rel), sub, f)
		if file == "" {
			return nil, fmt.Sprintf("runs the role %s from %s/%s, which isn't in the role", name, sub, f)
		}
		key += " " + file
		suffix += "-" + slug(strings.TrimSuffix(f, filepath.Ext(f)))
	}
	// A looped call needs the item as a variable, which a plain call
	// mustn't have to set.
	if loopVar != "" {
		key += " loop=" + loopVar
		suffix += "-each"
	}
	if r, ok := c.roles[key]; ok {
		return r, ""
	}
	if c.converting[rel] {
		return nil, fmt.Sprintf("runs the role %s, which depends on itself through meta/ dependencies", name)
	}
	c.converting[rel] = true
	defer delete(c.converting, rel)
	// Dependencies read like entries of a play's roles list.
	meta, metaFile := (&converter{dir: c.path(rel)}).main(hclwrite.NewEmptyFile().Body(), "meta")
	var deps []*roleCall
	for _, d := range seq(mapping(meta)["dependencies"]) {
		dep := c.playRole(d)
		if dep == nil {
			return nil, fmt.Sprintf("runs the role %s, whose dependency can't convert: it %s", name, c.callWhy[d])
		}
		dep.file = filepath.ToSlash(filepath.Join(rel, metaFile))
		deps = append(deps, dep)
	}
	res, err := convertRoleDir(c.path(rel), true, entry, loopVar)
	if err != nil {
		return nil, fmt.Sprintf("runs the role %s, which can't be converted: %s", name, err)
	}
	base := filepath.Base(rel)
	dir := unique("circuit-"+strings.ReplaceAll(slug(base[strings.LastIndex(base, ".")+1:])+suffix, "_", "-"), c.roleDirs)
	if c.res.Files == nil {
		c.res.Files = map[string][]byte{}
	}
	for p, b := range res.Files {
		c.res.Files[dir+"/"+p] = b
	}
	from := filepath.ToSlash(rel) + "/"
	for _, r := range res.Review {
		r.File = from + r.File
		c.res.Review = append(c.res.Review, r)
	}
	for _, r := range res.Notes {
		r.File = from + r.File
		c.res.Notes = append(c.res.Notes, r)
	}
	c.res.Converted += res.Converted
	r := &convertedRole{dir: dir, vars: map[string]bool{}, deps: deps, again: truthy(scalar(mapping(meta)["allow_duplicates"])),
		from: from, converted: res.Converted, handlers: res.handlers, notified: res.notified}
	for _, v := range res.Variables {
		r.vars[v] = true
	}
	c.roles[key] = r
	return r, ""
}

// calls writes the blocks that call a role's circuit and, before it, its
// dependencies', each waiting for the one before, starting after after. It
// returns what the next part waits for. A role from a roles list or meta/
// that the play already ran, with the same vars, runs once, as in Ansible;
// an include_role always runs.
func (c *converter) calls(call *roleCall, head *hclwrite.Body, playVars map[string]*yaml.Node, after string) ([]*hclwrite.Block, string) {
	r, _ := c.convertRole(call.role, call.entry, call.loopVar)
	if !call.task && !r.again {
		key := r.dir + " " + callKey(call)
		if c.ran[key] {
			return nil, after
		}
		c.ran[key] = true
	}
	var blocks []*hclwrite.Block
	if call.family != "" {
		if b := c.factsBlock(head); b != nil {
			blocks = append(blocks, b)
		}
	}
	for _, dep := range r.deps {
		// A host that skips the role skips its dependencies too.
		if call.family != "" {
			if dep.family != "" && dep.family != call.family {
				continue // no host is both families
			}
			d := *dep
			d.family = call.family
			dep = &d
		}
		b, a := c.calls(dep, head, playVars, after)
		blocks, after = append(blocks, b...), a
	}
	if call.items == nil {
		mb := c.module(call, head, playVars, after)
		return append(blocks, mb), "module." + mb.Labels()[0]
	}
	// Ansible runs the items one after another, and for_each would run
	// them at once, so each item gets a module that waits for the one
	// before.
	for i, item := range call.items {
		each := *call
		each.vars = maps.Clone(call.vars)
		each.vars[call.loopVar] = item
		each.task = call.task && i == 0
		mb := c.module(&each, head, playVars, after)
		blocks, after = append(blocks, mb), "module."+mb.Labels()[0]
	}
	return blocks, after
}

// callKey is what a role call passes, so two calls that pass the same count
// as one.
func callKey(call *roleCall) string {
	keys := make([]string, 0, len(call.vars))
	for k, v := range call.vars {
		b, _ := yaml.Marshal(v)
		keys = append(keys, fmt.Sprintf("%q=%q", k, b))
	}
	sort.Strings(keys)
	if call.become != nil {
		keys = append(keys, fmt.Sprint("become=", *call.become))
	}
	if call.family != "" {
		keys = append(keys, "family="+call.family)
	}
	return strings.Join(keys, " ")
}

// module writes the block that calls a role's circuit. head is the play's
// first circuit, whose hosts and login the module takes; after is what it
// waits for, if anything.
func (c *converter) module(call *roleCall, head *hclwrite.Body, playVars map[string]*yaml.Node, after string) *hclwrite.Block {
	r, _ := c.convertRole(call.role, call.entry, call.loopVar)
	c.called[r.dir] = true
	if call.file != "" {
		file := c.file
		c.file = call.file
		defer func() { c.file = file }()
	}
	base := filepath.Base(call.role)
	name := unique(slug(base[strings.LastIndex(base, ".")+1:]), c.modules)
	mb := hclwrite.NewBlock("module", []string{name})
	b := mb.Body()
	b.SetAttributeValue("source", cty.StringVal("./"+r.dir))
	b.AppendNewline()
	hosts := head.GetAttribute("hosts").Expr().BuildTokens(nil)
	if call.family != "" {
		b.SetAttributeRaw("hosts", rawTokens(fmt.Sprintf("{ for h, addr in %s : h => addr if data.conn3x_host.%s[h].os_family == %s }",
			strings.TrimSpace(string(hosts.Bytes())), c.facts[strings.TrimSpace(string(hosts.Bytes()))], hclString(call.family))))
	} else {
		b.SetAttributeRaw("hosts", hosts)
	}
	var ssh *hclwrite.Body
	for _, blk := range head.Blocks() {
		if blk.Type() == "ssh" {
			ssh = blk.Body()
		}
	}
	for _, k := range []string{"user", "port", "private_key_file", "known_hosts_file", "become"} {
		if k == "become" && call.become != nil {
			b.SetAttributeValue("ssh_become", cty.BoolVal(*call.become))
			continue
		}
		if a := ssh.GetAttribute(k); a != nil {
			b.SetAttributeRaw("ssh_"+k, a.Expr().BuildTokens(nil))
		}
	}

	// A role sees the play's vars over its own defaults, and what the call
	// passes over both.
	what := firstNonEmpty(scalar(mapping(call.node)["name"]), "role "+call.role)
	vals := map[string]*yaml.Node{}
	for k, v := range playVars {
		if r.vars[k] {
			vals[k] = v
		}
	}
	for k, v := range call.vars {
		if !r.vars[k] {
			c.issue(b, what, call.node, fmt.Sprintf("passes %s, which %s has no variable for, because the role fixes it in vars/ or its default isn't a plain value; set it in the circuit by hand", k, r.dir))
			continue
		}
		vals[k] = v
	}
	keys := make([]string, 0, len(vals))
	for k := range vals {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) > 0 {
		b.AppendNewline()
	}
	for _, k := range keys {
		v, number, why := plainValue(vals[k])
		switch {
		case why != "":
			c.issue(b, what, vals[k], fmt.Sprintf("sets %s to %s, which the converter can't carry over yet", k, why))
		case number:
			b.SetAttributeRaw(k, rawTokens(v))
		default:
			b.SetAttributeValue(k, cty.StringVal(v))
		}
	}
	if after != "" {
		b.AppendNewline()
		b.SetAttributeRaw("depends_on", rawTokens("["+after+"]"))
	}
	if call.task {
		c.res.Converted++
	}
	return mb
}

// factsBlock returns the conn3x_host data source that reads the OS family of
// head's hosts, the first time a role call there filters by family, and nil
// after. It logs in as the play's circuit does, with a host object's own
// address, port, user and host_key where it has them.
func (c *converter) factsBlock(head *hclwrite.Body) *hclwrite.Block {
	hosts := strings.TrimSpace(string(head.GetAttribute("hosts").Expr().BuildTokens(nil).Bytes()))
	if c.facts[hosts] != "" {
		return nil
	}
	name := "hosts"
	if v, ok := strings.CutPrefix(hosts, "var."); ok {
		name = slug(v)
	}
	name = unique(name, c.factsNames)
	c.facts[hosts] = name
	var ssh *hclwrite.Body
	for _, blk := range head.Blocks() {
		if blk.Type() == "ssh" {
			ssh = blk.Body()
		}
	}
	setting := func(k string) string {
		if a := ssh.GetAttribute(k); a != nil {
			return strings.TrimSpace(string(a.Expr().BuildTokens(nil).Bytes()))
		}
		return ""
	}
	db := hclwrite.NewBlock("data", []string{"conn3x_host", name})
	b := db.Body()
	b.SetAttributeRaw("for_each", rawTokens(hosts))
	b.AppendNewline()
	sb := b.AppendNewBlock("ssh", nil).Body()
	sb.SetAttributeRaw("host", rawTokens("try(each.value.address, each.value)"))
	for _, k := range []string{"port", "user", "host_key"} {
		sb.SetAttributeRaw(k, rawTokens(fmt.Sprintf("try(each.value.%s, %s)", k, firstNonEmpty(setting(k), "null"))))
	}
	for _, k := range []string{"private_key_file", "known_hosts_file", "become"} {
		if v := setting(k); v != "" {
			sb.SetAttributeRaw(k, rawTokens(v))
		}
	}
	return db
}

// finished is what to wait for so a circuit is done: its last step, which
// every step before it runs ahead of, and its handlers' runs after it,
// which Ansible runs before the play's next section: at a flush below the
// last step, and at the end for those notified after the last flush. A
// handler with nothing to run for has no resource to wait for. Empty when
// it has no steps.
func finished(circuit *hclwrite.Block) string {
	name := circuit.Labels()[0]
	types := map[string]string{}
	for _, blk := range circuit.Body().Blocks() {
		if blk.Type() == "handler" {
			types[blk.Labels()[0]] = "conn3x_service_action"
			if blk.Body().FirstMatchingBlock("command", nil) != nil {
				types[blk.Labels()[0]] = "conn3x_command_action"
			}
		}
	}
	last := ""
	var runs []string
	pending := map[string]bool{}
	for _, blk := range circuit.Body().Blocks() {
		switch blk.Type() {
		case "step":
			for _, inner := range blk.Body().Blocks() {
				if t, ok := configs.CircuitStepType(inner.Type()); ok {
					last = t + "." + name + "__" + blk.Labels()[0]
					runs = nil
				}
			}
			if n := blk.Body().GetAttribute("notify"); n != nil {
				for _, ref := range strings.FieldsFunc(string(n.Expr().BuildTokens(nil).Bytes()), func(r rune) bool { return strings.ContainsRune("[], \n", r) }) {
					pending[strings.TrimPrefix(ref, "handler.")] = true
				}
			}
		case "flush":
			for _, h := range circuit.Body().Blocks() {
				if h.Type() == "handler" && pending[h.Labels()[0]] {
					runs = append(runs, types[h.Labels()[0]]+"."+name+"__"+h.Labels()[0]+"__"+blk.Labels()[0])
				}
			}
			// With when, a flush passes over some hosts, whose
			// notifications wait for the end.
			if blk.Body().GetAttribute("when") == nil {
				pending = map[string]bool{}
			}
		case "handler":
			if pending[blk.Labels()[0]] {
				runs = append(runs, types[blk.Labels()[0]]+"."+name+"__"+blk.Labels()[0])
			}
		}
	}
	if last == "" {
		return ""
	}
	return strings.Join(append([]string{last}, runs...), ", ")
}

// waitFor makes a circuit's first step wait for addr, so the circuit runs
// after it.
func waitFor(circuit *hclwrite.Block, addr string) {
	for _, blk := range circuit.Body().Blocks() {
		if blk.Type() == "step" {
			blk.Body().SetAttributeRaw("depends_on", rawTokens("["+addr+"]"))
			return
		}
	}
}
