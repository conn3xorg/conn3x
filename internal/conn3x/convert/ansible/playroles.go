// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"fmt"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"
	"gopkg.in/yaml.v3"

	"github.com/opentofu/opentofu/internal/configs"
	"github.com/opentofu/opentofu/internal/conn3x/convert"
)

// A play's roles, and the include_role and import_role tasks at the top of
// its task lists, each become a module block calling the role converted
// into its own circuit directory. Ansible runs a play's parts in order, so
// the play splits around each call into circuits and modules that each
// wait for the one before.

// segment is a run of tasks, or one role call.
type segment struct {
	tasks   []taskAt
	call    *roleCall
	section int // a call's play section, as taskAt's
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
	// withheld are its variables whose secret default it left out, which
	// each call passes from a root variable.
	withheld  []string
	sensitive map[string]bool // its variables a no_log task marks sensitive
	reads     map[string]bool // Result.secretReads
	calls     []string        // Result.roleCalls
	deps      []*roleCall     // its meta/ dependencies, which run before it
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
	// events are what its circuit does, in order, for refuseEarlyRuns.
	events []runEvent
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
	case jinjaIn(v):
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
	b, ok := becomeValue(n)
	if !ok {
		return "sets become to something other than true or false, which the converter can't translate"
	}
	call.become = &b
	return ""
}

func becomeValue(n *yaml.Node) (bool, bool) {
	switch strings.ToLower(scalar(n)) {
	case "true", "yes", "on":
		return true, true
	case "false", "no", "off":
		return false, true
	default:
		return false, false
	}
}

func (call *roleCall) setApply(n *yaml.Node, taskBecome *bool) string {
	if n == nil || n.Kind != yaml.MappingNode {
		return "sets apply to something other than a mapping on include_role, which the converter can't translate yet"
	}
	m := mapping(n)
	var reasons []string
	for _, k := range sortedKeys(m) {
		if k != "become" {
			reasons = append(reasons, "sets "+keyText(k)+" in include_role apply, which the converter can't translate yet")
		}
	}
	become, ok := m["become"]
	if !ok {
		if len(reasons) == 0 {
			reasons = append(reasons, "sets apply without a become key, which the converter can't translate yet")
		}
		return strings.Join(reasons, "; ")
	}
	value, valid := becomeValue(become)
	if !valid {
		reasons = append(reasons, call.setBecome(become))
	} else {
		call.become = &value
		if taskBecome != nil && *taskBecome != value {
			reasons = append(reasons, "sets conflicting become values on include_role and apply")
		}
	}
	return strings.Join(reasons, "; ")
}

// keyText is key k for a review reason: a key that isn't a plain name,
// as Jinja is, could evaluate to a secret, so it's not quoted (#2220).
func keyText(k string) string {
	if plainKey.MatchString(k) {
		return k
	}
	return "a key that isn't a plain name"
}

var plainKey = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.]*$`)

// segments splits a play's tasks around the roles it runs, in the order
// Ansible runs them: pre_tasks, roles, tasks, post_tasks. A call that can't
// convert stays among the tasks, and flatten leaves it for review, as does
// one refuseEarlyRuns refuses, after which the play splits again.
func (c *converter) segments(p map[string]*yaml.Node) []segment {
	imports := c.imports
	for {
		c.imports = imports
		segs := c.split(p)
		if !c.refuseEarlyRuns(segs, seq(p["handlers"])) {
			return segs
		}
	}
}

// split is segments, before refuseEarlyRuns.
func (c *converter) split(p map[string]*yaml.Node) []segment {
	var segs []segment
	var tasks []taskAt
	for i, key := range []string{"pre_tasks", "roles", "tasks", "post_tasks"} {
		var items []segItem
		if key == "roles" {
			for _, n := range seq(p[key]) {
				items = append(items, segItem{task: taskAt{node: n, file: c.file, stack: []string{c.file}}, call: c.early(c.file, n, c.playRole(n))})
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
			segs = append(segs, segment{call: it.call, section: []int{0, 1, 1, 2}[i]})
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
			call := c.early(file, n, c.includeRole(n, mod, args))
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
	m := mapping(n)
	var taskBecome *bool
	if b, ok := becomeValue(m["become"]); ok {
		taskBecome = &b
	}
	for _, k := range sortedKeys(args) {
		switch {
		case k == "name":
		case entryOptions[k] != "":
			why = firstNonEmpty(why, call.setEntry(k, args[k]))
		case k == "public" && mod == "import_role" && truthy(scalar(args[k])):
		case k == "apply" && mod == "include_role":
			why = firstNonEmpty(why, call.setApply(args[k], taskBecome))
		default:
			why = firstNonEmpty(why, "sets "+keyText(k)+" on "+mod+", which the converter can't translate yet")
		}
	}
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
			why = firstNonEmpty(why, "sets "+keyText(k)+" on "+mod+", which the converter can't translate yet")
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
	rel, why := c.findRole(name)
	if why != "" {
		return nil, why
	}
	outside := fmt.Sprintf("runs the role %s, which is outside the playbook's directory, or is a link out of it or an absolute link, and the converter follows no link out of the directory, nor any absolute one; copy the role in if it belongs there", name)
	// Held open from here, so a link swapped in after this can't move it.
	root, err := c.subRoot(c.path(rel))
	if convert.LinkOut(err) {
		return nil, outside
	} else if err != nil {
		return nil, fmt.Sprintf("runs the role %s, which can't be read: %s", name, err)
	}
	defer root.Close()
	// Calls that name the same files, with or without .yml, share one
	// directory.
	key, suffix := rel, ""
	for _, sub := range []string{"tasks", "vars", "defaults", "handlers"} {
		f, ok := entry[sub]
		if !ok {
			continue
		}
		file := (&converter{dir: c.path(rel), root: root, rootDir: c.path(rel)}).entryFile(sub, f)
		if file == "" {
			return nil, fmt.Sprintf("runs the role %s from %s/%s, which isn't in the role", name, sub, f)
		}
		key += " " + file
		suffix += "-" + convert.Slug(strings.TrimSuffix(f, filepath.Ext(f)))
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
	meta, metaFile := (&converter{dir: c.path(rel), root: root, rootDir: c.path(rel)}).main(hclwrite.NewEmptyFile().Body(), "meta")
	var deps []*roleCall
	for _, d := range seq(mapping(meta)["dependencies"]) {
		dep := c.playRole(d)
		if dep == nil {
			return nil, fmt.Sprintf("runs the role %s, whose dependency can't convert: it %s", name, c.callWhy[d])
		}
		dep.file = filepath.ToSlash(filepath.Join(rel, metaFile))
		deps = append(deps, dep)
	}
	res, err := convertRoleDir(c.path(rel), c.outerPlaces(), root, true, entry, loopVar, c.hostModules, c.spent, c.unionOrEmpty())
	if err != nil {
		return nil, fmt.Sprintf("runs the role %s, which can't be converted: %s", name, err)
	}
	c.res.gateTripped = c.res.gateTripped || res.gateTripped
	base := filepath.Base(rel)
	dir := convert.Unique("circuit-"+strings.ReplaceAll(convert.Slug(base[strings.LastIndex(base, ".")+1:])+suffix, "_", "-"), c.roleDirs)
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
		from: from, converted: res.Converted, handlers: res.handlers, notified: res.notified, withheld: res.withheld, sensitive: res.sensitive, reads: res.secretReads, calls: res.roleCalls,
		events: roleEvents(res.Files["main.circuit.hcl"])}
	for _, v := range res.Variables {
		r.vars[v] = true
	}
	c.roles[key] = r
	return r, ""
}

// prescan is what a role reads as a secret before any play's union is
// applied, the roles it runs, by meta/ or include_role, its meta/
// dependencies' entries, and whether it uses include_vars.
type prescan struct {
	reads     map[string]bool
	hides     bool // it has a no_log task, or reads every name
	ties      map[string][]string
	calls     []string
	deps      []*yaml.Node
	readsVars bool
	factMods  bool
	factNamed bool
}

// prescanRole reads the role named for prescan, once a conversion, or
// returns nil for one it can't find or read.
func (c *converter) prescanRole(name string) *prescan {
	rel, why := c.findRole(name)
	if why != "" {
		return nil
	}
	if p, ok := c.prescans[rel]; ok {
		return p
	}
	if c.prescans == nil {
		c.prescans = map[string]*prescan{}
	}
	c.prescans[rel] = nil // a cycle reads as one it can't read
	root, err := c.subRoot(c.path(rel))
	if err != nil {
		return nil
	}
	defer root.Close()
	res, err := convertRoleDir(c.path(rel), c.outerPlaces(), root, true, nil, "", c.hostModules, c.spent, map[string]bool{})
	if err != nil {
		return nil
	}
	meta, _ := (&converter{dir: c.path(rel), root: root, rootDir: c.path(rel)}).main(hclwrite.NewEmptyFile().Body(), "meta")
	// A dependency is looked for beside the role too, before beside the
	// playbook, and collections change what any name finds: neither is a
	// place the converter looks, so the role reads as one it can't read.
	if d := filepath.Dir(rel); mapping(meta)["collections"] != nil || len(seq(mapping(meta)["dependencies"])) > 0 && d != "roles" && d != "." && !slices.Contains(c.rolesPath(), d) {
		return nil
	}
	p := &prescan{reads: res.secretReads, hides: res.hides, ties: res.ties, calls: res.roleCalls, deps: seq(mapping(meta)["dependencies"]), readsVars: res.readsVars, factMods: res.factMods, factNamed: res.factNamed}
	c.prescans[rel] = p
	return p
}

// outerDirs are where first_found looks for a role a play runs once the
// role's own places miss (testdata/role/setfactdef.ansible.json's search):
// the playbook's directory, and each role that runs it by meta/ or
// include_role. Rather than follow who runs whom, every role where
// findRole looks counts, which can only send more includes to review.
func (c *converter) outerDirs() []string {
	out := []string{c.dir}
	root, rootDir := c.lookRoot()
	for _, d := range append(append([]string{"roles"}, c.rolesPath()...), ".") {
		// Through root, so no link is followed out of the repo, on the
		// way or at the end; firstFile sends an include to review past a
		// link it meets, as here one on d's way out.
		st, err := statIn(root, rootDir, c.path(d), true)
		if convert.LinkOut(err) {
			out = append(out, c.path(d))
		}
		if err != nil || !st.IsDir() {
			continue
		}
		entries, _ := readDirIn(root, rootDir, c.path(d))
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			if st, err := statIn(root, rootDir, filepath.Join(c.path(d), e.Name(), "tasks"), true); err == nil && st.IsDir() {
				out = append(out, filepath.Join(c.path(d), e.Name()))
			}
		}
	}
	return out
}

// outerPlaces is outerDirs, with the root first_found looks at them
// through: this converter's. It's worked out once, and every role the
// play runs shares it and what's been seen there (#2547).
func (c *converter) outerPlaces() *outerPlaces {
	if c.outerMemo == nil {
		root, rootDir := c.lookRoot()
		c.outerMemo = &outerPlaces{dirs: c.outerDirs(), root: root, rootDir: rootDir}
	}
	return c.outerMemo
}

// unionOrEmpty is the play's union, empty but not nil outside a play scan,
// so a role a play runs never reads as one under -role.
func (c *converter) unionOrEmpty() map[string]bool {
	if c.union == nil {
		return map[string]bool{}
	}
	return c.union
}

// rolesPath is ansible.cfg's roles_path, beside the playbook: each entry
// inside the playbook's directory, as the converter reads no other. An
// entry Ansible may resolve outside it, absolute, through .., or from ~,
// an environment variable or Jinja, is "..", so findRole refuses a role
// it would look for there first, rather than read a later one.
func (c *converter) rolesPath() []string {
	b, err := c.readFile(c.path("ansible.cfg"))
	if err != nil {
		return nil
	}
	// As Ansible's ConfigParser reads it: a key in any case, after = or :,
	// an inline ; comment, and [defaults] by its exact name, which falls
	// back to [DEFAULT] only once a [defaults] header is there: with none,
	// ConfigParser's get finds no section and Ansible reads no roles_path.
	// A later line of either wins, where Ansible stops on the duplicate.
	var val [2]*string
	section, hasDefaults := "", false
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(cfgUncomment(line))
		if e := strings.LastIndex(line, "]"); strings.HasPrefix(line, "[") && e > 1 {
			section = line[1:e]
			hasDefaults = hasDefaults || section == "defaults"
			continue
		}
		i := strings.IndexAny(line, "=:")
		if i < 0 || !strings.EqualFold(strings.TrimSpace(line[:i]), "roles_path") {
			continue
		}
		v := strings.TrimSpace(line[i+1:])
		switch section {
		case "defaults":
			val[0] = &v
		case "DEFAULT":
			val[1] = &v
		}
	}
	v := val[0]
	if v == nil && hasDefaults {
		v = val[1]
	}
	if v == nil {
		return nil
	}
	var out []string
	for _, d := range strings.Split(*v, ":") {
		d = strings.TrimSpace(d)
		// Ansible expands ~ and $VAR, then Jinja, in each entry.
		if strings.HasPrefix(d, "~") || strings.Contains(d, "$") || jinjaIn(d) || !filepath.IsLocal(filepath.Clean(d)) {
			d = ".."
		}
		out = append(out, filepath.Clean(d))
	}
	return out
}

// fqcnRole is a role named namespace.collection.role.
var fqcnRole = regexp.MustCompile(`^[^./]+\.[^./]+\.[^/]+$`)

// findRole is where the role named is, relative to the playbook, as
// Ansible looks: roles/, then roles_path, then beside the playbook; or
// why it isn't one the converter can read.
func (c *converter) findRole(name string) (string, string) {
	switch {
	case name == "":
		return "", "runs a role without naming it"
	case jinjaIn(name):
		return "", "names its role with a Jinja expression, which the converter can't translate"
	case dotDot(name):
		return "", "names its role through .., which the converter doesn't follow"
	case fqcnRole.MatchString(name):
		// Ansible looks in the collection first, which the converter doesn't read.
		return "", fmt.Sprintf("runs the role %s from a collection, which the converter doesn't read; convert the role's directory with -role", name)
	}
	rel, base := filepath.Join("roles", name), "roles"
	if strings.Contains(name, "/") {
		rel, base = filepath.Clean(name), "."
	}
	// Through the root, so no link out is followed (#2547): one there is
	// where the role may be, so it's taken, and refused as outside.
	root, rootDir := c.lookRoot()
	isDir := func(p string) bool {
		st, err := statIn(root, rootDir, p, false)
		return convert.LinkOut(err) || err == nil && st.IsDir()
	}
	isRole := func(rel string) bool { return isDir(filepath.Join(c.path(rel), "tasks")) }
	// A name that's inexact is never looked at by a stat, which would
	// take the disk's case, or its Unicode form, as APFS does.
	inexact := func(d, rel string) bool {
		_, f := c.looks().exactlyNamed(place{c.path(d), root, rootDir}, c.path(rel))
		return f
	}
	// Whether the name, below the directory it's looked for in, is there
	// only in another case: Ansible on Linux doesn't find that role, and
	// on a case-insensitive disk does, so it's refused on any (#2553).
	// Only when the role is a directory there in some case, by the
	// listings: with none, as for a plain file, Linux looks on, and so
	// does this, whatever the disk.
	folded := func(d, rel string) bool {
		if !inexact(d, rel) {
			return false
		}
		q, _ := filepath.Rel(d, rel)
		return c.looks().dirAnyCase(place{c.path(d), root, rootDir}, q)
	}
	// Ansible looks in roles/, then roles_path, then beside the playbook,
	// and takes the first directory there, with tasks/ or not: one without
	// isn't one the converter reads, so the play withholds every var.
	// shortcut: a roles_path set outside ansible.cfg beside the playbook,
	// by ANSIBLE_ROLES_PATH, another ansible.cfg or the defaults such as
	// ~/.ansible/roles, comes before beside the playbook on the machine
	// Ansible runs on, which the converter can't see; a role found beside
	// the playbook is trusted as that one, until the converter is told the
	// roles path.
	if filepath.IsLocal(filepath.Clean(name)) {
		for _, d := range append(append([]string{"roles"}, c.rolesPath()...), ".") {
			// A roles_path entry is a name the user gives, matched part by
			// part from the playbook's directory; the fixed roles/ keeps
			// the disk's case, an open question in #2553.
			b := d
			if d != "roles" {
				b = "."
			}
			p := filepath.Join(d, name)
			if d == ".." {
				// Where Ansible looks first, which may hold the role.
				rel = p
				break
			}
			if folded(b, p) || !inexact(b, p) && isDir(c.path(p)) {
				rel, base = p, b
				break
			}
		}
	}
	outside := fmt.Sprintf("runs the role %s, which is outside the playbook's directory, or is a link out of it or an absolute link, and the converter follows no link out of the directory, nor any absolute one; copy the role in if it belongs there", name)
	if !filepath.IsLocal(rel) {
		return "", outside
	}
	if slices.ContainsFunc(strings.Split(filepath.ToSlash(rel), "/"), isGit) {
		// The no_log gate skips the top .git, so it can't vouch for one there.
		return "", fmt.Sprintf("runs the role %s, from a .git directory, which the converter doesn't read", name)
	}
	if underTasks(filepath.Dir(c.path(rel)), 1) {
		return "", fmt.Sprintf("runs the role %s, from a directory named tasks, where Ansible looks for files another way, which the converter doesn't follow", name)
	}
	if folded(base, rel) {
		return "", fmt.Sprintf("runs the role %s, which is there only in another case; Ansible on a case-insensitive disk would run it", name)
	}
	if inexact(base, rel) || !isRole(rel) {
		return "", fmt.Sprintf("runs the role %s, which isn't at %s beside the playbook; install it there, as with ansible-galaxy role install -p roles, and convert again", name, rel)
	}
	return rel, ""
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

// secretVar is a root variable a role's withheld secret comes from: id
// is the role's directory and the variable's name.
type secretVar struct {
	id, desc  string
	sensitive bool
}

// secretRoot is the root variable for the role r's secret k, declared the
// first time. For one r withholds, val is "" and every call shares
// <role>_<k>. For one a call passes, val is the value and module the
// call's module, so calls that pass the same value share <module>_<k> and
// those that pass another each get their own. It's <base>__<k> instead if
// another secret or the root's own variable has that name, as web's
// db_password and web_db's password would.
func (c *converter) secretRoot(r *convertedRole, k, val, module string) string {
	id := r.dir + "/" + k
	base := strings.ReplaceAll(strings.TrimPrefix(r.dir, "circuit-"), "-", "_")
	if val != "" {
		// Only an id: the value is never written.
		id, base = id+"="+val, module
	}
	for name, v := range c.secretVars {
		if v.id == id {
			return name
		}
	}
	// The root declares these itself.
	taken := func(n string) bool {
		return c.secretVars[n] != nil || n == "ssh_user" || n == "ssh_private_key_file" || strings.HasSuffix(n, "_hosts")
	}
	name := base + "_" + k
	if taken(name) {
		name = base + "__" + k
	}
	for n := 2; taken(name); n++ {
		name = fmt.Sprintf("%s__%s_%d", base, k, n)
	}
	if c.secretVars == nil {
		c.secretVars = map[string]*secretVar{}
	}
	// Sensitive only where the role's own variable is: a when or a loop
	// can't read a sensitive value, and the converter keeps those out of
	// both.
	desc := fmt.Sprintf("%s for %s: a secret in %sdefaults or %svars, or a value free text such as a command line or a template reads, which the converter leaves out, so set it yourself.", k, r.dir, r.from, r.from)
	if val != "" {
		desc = fmt.Sprintf("%s for module %s: a secret the playbook passes, or a value free text reads, which the converter leaves out, so set it yourself.", k, module)
	}
	c.secretVars[name] = &secretVar{id: id, sensitive: r.sensitive[k], desc: desc}
	return name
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
	name := convert.Unique(convert.Slug(base[strings.LastIndex(base, ".")+1:]), c.modules)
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
	// The become password stays in its file: only the path is passed (#2430).
	for _, k := range []string{"user", "port", "private_key_file", "known_hosts_file", "become", "become_password_file"} {
		if k == "become" && call.become != nil {
			b.SetAttributeValue("ssh_become", cty.BoolVal(*call.become))
			continue
		}
		if a := ssh.GetAttribute(k); a != nil {
			b.SetAttributeRaw("ssh_"+k, a.Expr().BuildTokens(nil))
			if k == "become_password_file" {
				c.becomeFile[r.dir] = true
				c.modsFile = true
			}
		}
	}

	// A role sees the play's vars over its own defaults, and what the call
	// passes over both.
	what := firstNonEmpty(hideName(scalar(mapping(call.node)["name"])), "role "+call.role)
	vals := map[string]*yaml.Node{}
	for k, v := range playVars {
		if r.vars[k] {
			vals[k] = v
		}
	}
	for k, v := range call.vars {
		if !r.vars[k] {
			c.issue(b, what, call.node, fmt.Sprintf("passes %s, which %s has no variable for, because the role fixes it in vars/ or its default isn't a plain value; set it in the circuit by hand", keyText(k), r.dir))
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
	var secret []string
	for _, k := range keys {
		v, number, why := plainValue(vals[k])
		// With any value withheld, every value is: a loop's item too
		// (#2220 rescan 50).
		secretish := slices.Contains(r.withheld, k) || r.sensitive[k] || c.playSecrets[k] || secretNode(k, vals[k]) || c.withholdsAny()
		switch {
		case why != "":
			// Not echoed: a literal in it can be the secret.
			n := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: secretLeftOut, Line: vals[k].Line}
			c.issue(b, what, n, fmt.Sprintf("sets %s to %s, which the converter can't carry over yet", k, why))
		case secretish && v != "":
			// A secret: the module gets it from a root variable instead.
			// An empty value holds none, and the caller meant it.
			secret = append(secret, k)
		case number:
			b.SetAttributeRaw(k, rawTokens(v))
		default:
			b.SetAttributeValue(k, cty.StringVal(v))
		}
	}
	// One blank line before the secrets, unless only secrets follow the
	// one above.
	gap := len(keys) == 0 || len(secret) < len(keys)
	for _, k := range r.withheld {
		if _, _, why := plainValue(vals[k]); vals[k] != nil && why == "" {
			continue // in secret
		}
		secret = append(secret, k)
	}
	for _, k := range secret {
		if gap {
			b.AppendNewline()
			gap = false
		}
		val := ""
		if _, _, why := plainValue(vals[k]); vals[k] != nil && why == "" {
			// Only a value carried over: one left for review, as an
			// alias, shares the withheld secret's.
			val = vals[k].Value
		}
		b.SetAttributeRaw(k, rawTokens("var."+c.secretRoot(r, k, val, name)))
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
// address, port, user and host_key where it has them, and fails the plan on
// a family other than Debian or Red Hat.
func (c *converter) factsBlock(head *hclwrite.Body) *hclwrite.Block {
	hosts := strings.TrimSpace(string(head.GetAttribute("hosts").Expr().BuildTokens(nil).Bytes()))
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
	// Only the path is copied, as the module calls get it (#2458): never
	// for doas or a play with no password, whose ssh block has none.
	file := setting("become_password_file")
	c.factsFile = c.factsFile || file != ""
	if c.facts[hosts] != "" {
		// An earlier play's data source serves these hosts: it needs the
		// file too if this play's sudo does.
		if sb := c.factsSSH[hosts]; file != "" && sb.GetAttribute("become_password_file") == nil {
			sb.SetAttributeRaw("become_password_file", rawTokens(file))
		}
		return nil
	}
	name := "hosts"
	if v, ok := strings.CutPrefix(hosts, "var."); ok {
		name = convert.Slug(v)
	}
	name = convert.Unique(name, c.factsNames)
	c.facts[hosts] = name
	db := hclwrite.NewBlock("data", []string{"conn3x_host", name})
	b := db.Body()
	b.SetAttributeRaw("for_each", rawTokens(hosts))
	b.AppendNewline()
	sb := b.AppendNewBlock("ssh", nil).Body()
	sb.SetAttributeRaw("host", rawTokens("try(each.value.address, each.value)"))
	for _, k := range []string{"port", "user", "host_key"} {
		sb.SetAttributeRaw(k, rawTokens(fmt.Sprintf("try(each.value.%s, %s)", k, firstNonEmpty(setting(k), "null"))))
	}
	for _, k := range []string{"private_key_file", "known_hosts_file", "become", "become_password_file"} {
		if v := setting(k); v != "" {
			sb.SetAttributeRaw(k, rawTokens(v))
		}
	}
	if c.factsSSH == nil {
		c.factsSSH = map[string]*hclwrite.Body{}
	}
	c.factsSSH[hosts] = sb
	b.AppendNewline()
	pc := b.AppendNewBlock("lifecycle", nil).Body().AppendNewBlock("postcondition", nil).Body()
	pc.SetAttributeRaw("condition", rawTokens(`contains(["debian", "redhat"], self.os_family)`))
	pc.SetAttributeRaw("error_message", rawTokens(`"Host ${each.key} is ${self.os_family} family. This play picks its roles for the Debian and Red Hat families only."`))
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
			for _, h := range notified(blk) {
				pending[h] = true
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

// notified is the handlers a circuit's step notifies, by name.
func notified(step *hclwrite.Block) []string {
	n := step.Body().GetAttribute("notify")
	if n == nil {
		return nil
	}
	var out []string
	for _, ref := range strings.FieldsFunc(string(n.Expr().BuildTokens(nil).Bytes()), func(r rune) bool { return strings.ContainsRune("[], \n", r) }) {
		out = append(out, strings.TrimPrefix(ref, "handler."))
	}
	return out
}

// runEvent is something a part of a play does, in the order Conn3x runs
// it: a step, a flush that runs every handler notified so far, or the
// handler runs a circuit has at its end.
type runEvent struct {
	kind    int
	section int
}

const (
	runStep = iota
	runFlush
	runAtEnd
)

// roleEvents reads a role's converted circuit, src, into what it does.
func roleEvents(src []byte) []runEvent {
	f, diags := hclwrite.ParseConfig(src, "main.circuit.hcl", hcl.InitialPos)
	if diags.HasErrors() {
		return nil
	}
	var out []runEvent
	pending := false
	for _, circuit := range f.Body().Blocks() {
		for _, blk := range circuit.Body().Blocks() {
			switch blk.Type() {
			case "step", "probe", "rescue", "always", "prereq":
				out = append(out, runEvent{kind: runStep})
				pending = pending || len(notified(blk)) > 0
			case "flush":
				// One with when passes over some hosts.
				if blk.Body().GetAttribute("when") == nil {
					out = append(out, runEvent{kind: runFlush})
					pending = false
				}
			}
		}
	}
	if pending {
		out = append(out, runEvent{kind: runAtEnd})
	}
	return out
}

// taskEvents is what a run of a play's tasks does, read before they
// convert: handlers is the play's handlers that convert to one, by name.
// A notifier counts if it has no reason to stay for review yet, so one
// that stays later still counts.
func (c *converter) taskEvents(tasks []taskAt, handlers map[string]bool) []runEvent {
	imports := c.imports
	defer func() { c.imports = imports }()
	var flat []taskAt
	for _, t := range tasks {
		for _, f := range c.flatten([]*yaml.Node{t.node}, t.file, t.stack) {
			f.section = t.section
			flat = append(flat, f)
		}
	}
	markFlushes(flat)
	var out []runEvent
	pending := -1 // the section of the last notifier no flush has run for
	for i, t := range flat {
		if i > 0 && t.section != flat[i-1].section && flat[i-1].flushAt != "" {
			pending = -1 // steps writes a flush at the section's end
		}
		switch {
		case isFlushHandlers(t.node) && t.reason == "" && t.kind == "" && mapping(t.node)["when"] == nil:
			out = append(out, runEvent{kind: runFlush, section: t.section})
			pending = -1
		case acts(t):
			out = append(out, runEvent{kind: runStep, section: t.section})
			if slices.ContainsFunc(listOf(mapping(t.node)["notify"]), func(n string) bool { return handlers[n] }) {
				pending = t.section
			}
		}
	}
	if pending >= 0 {
		out = append(out, runEvent{kind: runAtEnd, section: pending})
	}
	return out
}

// callEvents is what a role call does: its dependencies, then the role,
// once or for each item, as calls writes them. ran is calls' c.ran.
func (c *converter) callEvents(call *roleCall, ran map[string]bool) []runEvent {
	r, _ := c.convertRole(call.role, call.entry, call.loopVar)
	if !call.task && !r.again {
		key := r.dir + " " + callKey(call)
		if ran[key] {
			return nil
		}
		ran[key] = true
	}
	var out []runEvent
	for _, dep := range r.deps {
		if call.family != "" {
			if dep.family != "" && dep.family != call.family {
				continue
			}
			d := *dep
			d.family = call.family
			dep = &d
		}
		out = append(out, c.callEvents(dep, ran)...)
	}
	for range max(len(call.items), 1) {
		out = append(out, r.events...)
	}
	return out
}

// refuseEarlyRuns finds a circuit that runs handlers at its end which
// Ansible runs later, at the end of the play section, after a step that
// follows in another circuit; Conn3x would run them before that step, and
// twice if it notifies the same handler. It refuses the role call that
// splits them apart, and reports whether it did. handlerNodes are the
// play's handlers.
func (c *converter) refuseEarlyRuns(segs []segment, handlerNodes []*yaml.Node) bool {
	handlers := map[string]bool{}
	for _, h := range handlerNodes {
		if _, ok := daemonReloadOnly(h); !ok {
			handlers[scalar(mapping(h)["name"])] = true
		}
	}
	type owned struct {
		runEvent
		seg int
	}
	var events []owned
	ran := maps.Clone(c.ran)
	for i, seg := range segs {
		es := c.taskEvents(seg.tasks, handlers)
		if seg.call != nil {
			es = c.callEvents(seg.call, ran)
		}
		for _, e := range es {
			if seg.call != nil {
				e.section = seg.section
			}
			events = append(events, owned{e, i})
		}
	}
	section := []string{"pre_tasks", "the roles and tasks", "post_tasks"}
	if c.earlyWhy == nil {
		c.earlyWhy = map[string]string{}
	}
	for k, e := range events {
		if e.kind != runAtEnd {
			continue
		}
		for _, later := range events[k+1:] {
			if later.section > e.section || later.kind == runFlush {
				break
			}
			if later.kind != runStep {
				continue
			}
			call, why := segs[e.seg].call, "runs a role whose handlers Ansible runs at the end of %s, after what the play runs next; its circuit would run them first, and again if what follows notifies one of the same name. If they can run right after the role, add meta: flush_handlers after it and convert again"
			if call == nil {
				call, why = segs[e.seg+1].call, "runs a role after tasks that notify handlers, which Ansible runs at the end of %s, after the role; the tasks' circuit would run them before it. If the handlers can run before the role, add meta: flush_handlers above this call and convert again"
			}
			site := callSite(firstNonEmpty(call.file, c.file), call.node)
			if c.earlyWhy[site] != "" {
				return false // refused already: splitting again wouldn't change it
			}
			c.earlyWhy[site] = fmt.Sprintf(why, section[e.section])
			return true
		}
	}
	return false
}

// callSite is where a role call is written, by file, line and column: an
// imported file's nodes are read again each time the play splits.
func callSite(file string, n *yaml.Node) string {
	return fmt.Sprintf("%s:%d:%d", file, n.Line, n.Column)
}

// early returns call, or nil if refuseEarlyRuns refused the call written
// at n in file, whose reason flatten then gives.
func (c *converter) early(file string, n *yaml.Node, call *roleCall) *roleCall {
	if why := c.earlyWhy[callSite(file, n)]; why != "" {
		c.callWhy[n] = why
		return nil
	}
	return call
}

// leftOut is n with each value under it that keep refuses, by its key,
// left out.
func leftOut(n *yaml.Node, keep func(string, *yaml.Node) bool) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode && n.Kind != yaml.SequenceNode {
		return n
	}
	c := *n
	c.Content = slices.Clone(n.Content)
	for i, e := range n.Content {
		c.Content[i] = leftOut(e, keep)
		if n.Kind == yaml.MappingNode && i%2 == 1 && !keep(n.Content[i-1].Value, e) {
			c.Content[i] = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: secretLeftOut}
		}
	}
	return &c
}

// varsLeftOut is n with each value it sets as a variable left out: a vars:
// mapping's at any depth, an import_playbook's too, and a set_fact's or
// set_stats's arguments, whose literal values a review echo would print
// even where the no_log gate withholds every var (#2220 rescan 20). It
// follows no alias.
func varsLeftOut(n *yaml.Node) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode && n.Kind != yaml.SequenceNode {
		return n
	}
	c := *n
	c.Content = slices.Clone(n.Content)
	// A task that sets variables, by any form: its module's value, action:,
	// local_action: and args: all go.
	mod := ""
	if n.Kind == yaml.MappingNode {
		mod, _ = taskModule(mapping(n))
	}
	setter := mod == "set_fact" || mod == "set_stats" || mod == "add_host"
	for i, e := range n.Content {
		k := ""
		if n.Kind == yaml.MappingNode && i%2 == 1 {
			k = n.Content[i-1].Value
		}
		if m := k[strings.LastIndex(k, ".")+1:]; m == "vars" || m == "set_fact" || m == "set_stats" || m == "add_host" ||
			setter && (k == "action" || k == "local_action" || k == "args" || !keywords[k]) {
			c.Content[i] = leftOut(e, func(string, *yaml.Node) bool { return false })
			if e.Kind != yaml.MappingNode {
				c.Content[i] = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: secretLeftOut}
			}
			continue
		}
		c.Content[i] = varsLeftOut(e)
	}
	return &c
}

// valuesLeftOut is n with every scalar value under it left out, keys
// kept, and an action:'s or local_action:'s free form cut to its module's
// name: what a review echo prints where the conversion withholds any
// value (#2220 rescan 21). It follows no alias.
func valuesLeftOut(n *yaml.Node) *yaml.Node {
	if n == nil {
		return n
	}
	switch n.Kind {
	case yaml.ScalarNode, yaml.AliasNode:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: secretLeftOut}
	case yaml.MappingNode, yaml.SequenceNode:
	default:
		return n
	}
	c := *n
	c.Content = slices.Clone(n.Content)
	for i, e := range n.Content {
		switch {
		case n.Kind == yaml.MappingNode && i%2 == 0:
		case n.Kind == yaml.MappingNode && (n.Content[i-1].Value == "action" || n.Content[i-1].Value == "local_action") && e.Kind == yaml.ScalarNode:
			mod, _, _ := strings.Cut(strings.TrimSpace(e.Value), " ")
			c.Content[i] = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: mod + " " + secretLeftOut}
		default:
			c.Content[i] = valuesLeftOut(e)
		}
	}
	return &c
}

// callsLeftOut is n with each role call under it, a roles: entry or an
// include_role or import_role task, given only its keywords' values: the
// role can read any other where no_log hides it. It follows no alias.
func callsLeftOut(n *yaml.Node) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode && n.Kind != yaml.SequenceNode {
		return n
	}
	if mod, _ := taskModule(mapping(n)); mapping(n)["role"] != nil || strings.HasSuffix(mod, "_role") {
		return leftOut(n, func(k string, _ *yaml.Node) bool {
			return keywords[k] || k == "role" || strings.HasSuffix(k, "_role") || strings.HasSuffix(k, "_from")
		})
	}
	c := *n
	c.Content = slices.Clone(n.Content)
	for i, e := range n.Content {
		c.Content[i] = callsLeftOut(e)
	}
	return &c
}

// roleBecomeFile gives the role circuit in dir an ssh_become_password_file
// input, null by default, and every ssh block that becomes as var.ssh_become
// the file it names, for a play whose own ssh block reads one (#2430).
func (c *converter) roleBecomeFile(dir string) {
	for p, src := range c.res.Files {
		if !strings.HasPrefix(p, dir+"/") || !strings.HasSuffix(p, ".hcl") {
			continue
		}
		f, diags := hclwrite.ParseConfig(src, p, hcl.InitialPos)
		if diags.HasErrors() {
			continue
		}
		changed := false
		for _, blk := range f.Body().Blocks() {
			for _, ssh := range blk.Body().Blocks() {
				if a := ssh.Body().GetAttribute("become"); ssh.Type() == "ssh" && a != nil && strings.TrimSpace(string(a.Expr().BuildTokens(nil).Bytes())) == "var.ssh_become" {
					ssh.Body().SetAttributeRaw("become_password_file", rawTokens("var.ssh_become_password_file"))
					changed = true
				}
			}
		}
		if changed {
			c.res.Files[p] = hclwrite.Format(f.Bytes())
		}
	}
	c.res.Files[dir+"/variables.tf"] = append(c.res.Files[dir+"/variables.tf"], []byte(`
variable "ssh_become_password_file" {
  type        = string
  default     = null
  description = "File holding the become password on one line, yours alone (chmod 600). When null, become runs without one."
}
`)...)
}
