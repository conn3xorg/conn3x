// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"gopkg.in/yaml.v3"
)

// taskAt is a task and the file it came from, relative to the converter's
// dir. reason is set when it's an include the converter can't inline.
// stack holds the files being imported to reach it, for flatten. A task
// from a block with rescue or always has group, and kind says whether it's
// in the block ("") or its "rescue" or "always".
type taskAt struct {
	node   *yaml.Node
	file   string
	reason string
	stack  []string
	kind   string
	group  *blockGroup
	// section is the play section the task is in: 0 for pre_tasks, 1 for
	// roles and tasks, 2 for post_tasks. Ansible runs the handlers notified
	// in a section at its end, and flushAt names the section when a step in
	// a later one follows in the same circuit.
	section int
	flushAt string
}

// blockGroup collects the steps a block's tasks became, for its rescue and
// always tasks to watch.
type blockGroup struct {
	steps []string
}

// blockKeys are what a block may set and still be flattened. Any other
// keyword, such as become, would apply to every task inside it; a when
// goes onto each task (see flattenBlock).
var blockKeys = map[string]bool{"name": true, "tags": true, "block": true, "rescue": true, "always": true}

// at gives each of nodes, written in file, as a task still to flatten.
func at(nodes []*yaml.Node, file string) []taskAt {
	out := make([]taskAt, len(nodes))
	for i, n := range nodes {
		out[i] = taskAt{node: n, file: file, stack: []string{file}}
	}
	return out
}

// maxImports is how many files one conversion reads through import_tasks.
const maxImports = 1000

// importKeys are what an import_tasks may set and still be inlined. Any other
// keyword, such as when, become or vars, would apply to every task it imports.
var importKeys = map[string]bool{"name": true, "tags": true}

// flatten inlines static imports, so their tasks convert as if written in
// place, the way Ansible reads them before the play starts. stack holds the
// files being read, to catch a file that imports itself.
func (c *converter) flatten(nodes []*yaml.Node, file string, stack []string) []taskAt {
	return c.flattenIn(nodes, file, stack, "", nil)
}

// flattenIn is flatten for tasks in a block's group, or its rescue or
// always (kind). A block's own tasks join the list in its place, as do
// those of a block inside it, and its rescue and always tasks follow them.
func (c *converter) flattenIn(nodes []*yaml.Node, file string, stack []string, kind string, group *blockGroup) []taskAt {
	var out []taskAt
	for _, n := range nodes {
		if why, ok := c.callWhy[n]; ok || c.earlyWhy[callSite(file, n)] != "" {
			why = firstNonEmpty(why, c.earlyWhy[callSite(file, n)])
			out = append(out, taskAt{node: n, file: file, reason: why, kind: kind, group: group})
			continue
		}
		t := mapping(n)
		if _, ok := t["block"]; ok && !c.hidesValues(n) {
			out = append(out, c.flattenBlock(n, file, stack, kind, group)...)
			continue
		}
		if kind == "rescue" && (holds(n, "ansible_failed_task") || holds(n, "ansible_failed_result")) {
			out = append(out, taskAt{node: n, file: file, reason: "reads ansible_failed_task or ansible_failed_result, which a Conn3x rescue has nothing like yet"})
			continue
		}
		mod, args := moduleOf(t)
		switch mod {
		case "import_tasks":
			// Ansible gives an import's when to every task it imports.
			if w := mapping(n)["when"]; w != nil {
				out = append(out, c.inlineWhen(n, args, file, stack, kind, group, w)...)
				continue
			}
			sub, tasks, why := c.importFile(n, args, file, stack)
			if why != "" {
				out = append(out, taskAt{node: n, file: file, reason: why, kind: kind, group: group})
				continue
			}
			out = append(out, c.flattenIn(tasks, sub, append(stack, sub), kind, group)...)
		case "include_tasks", "include":
			if tasks, ok := c.familyInclude(n, args, file, stack); ok {
				out = append(out, tasks...)
				continue
			}
			// An include tests its when once, where an import tests it for
			// every task; for what no step can change, as a role default,
			// a probe or a host fact, that's the same. A when on a variable
			// an included task sets can change in between, so it stays.
			if w := mapping(n)["when"]; w != nil && staticInclude(withoutWhen(n), args) && c.switchesOnly(w) {
				if tasks := c.inlineWhen(n, args, file, stack, kind, group, w); !setsWhenVar(tasks, w) {
					out = append(out, tasks...)
					continue
				}
			}
			// One fixed file, with nothing that applies to the include
			// itself, reads the same tasks as an import of it would.
			if staticInclude(n, args) {
				sub, tasks, why := c.importFile(n, args, file, stack)
				if why != "" {
					out = append(out, taskAt{node: n, file: file, reason: why, kind: kind, group: group})
					continue
				}
				out = append(out, c.flattenIn(tasks, sub, append(stack, sub), kind, group)...)
				continue
			}
			out = append(out, taskAt{node: n, file: file, reason: "uses " + mod + ", which Ansible reads only when the play reaches it, so its file, loop and when can change from run to run; the converter can't translate that yet. If it names one file and has no loop or when, change it to import_tasks and convert again"})
		case "include_role", "import_role":
			out = append(out, taskAt{node: n, file: file, reason: "uses " + mod + ", which runs another role here; the converter only calls roles run from a play's own task lists, with -out, so convert that role with -role and call its circuit as a module"})
		default:
			out = append(out, taskAt{node: n, file: file, kind: kind, group: group})
		}
	}
	return out
}

// inlineWhen inlines the file an import or include names, each of its
// tasks given the when w, before any when of its own.
func (c *converter) inlineWhen(n *yaml.Node, args map[string]*yaml.Node, file string, stack []string, kind string, group *blockGroup, w *yaml.Node) []taskAt {
	sub, tasks, why := c.importFile(withoutWhen(n), args, file, stack)
	if why != "" {
		return []taskAt{{node: n, file: file, reason: why, kind: kind, group: group}}
	}
	conds := []*yaml.Node{w}
	if w.Kind == yaml.SequenceNode {
		conds = w.Content
	}
	out := c.flattenIn(tasks, sub, append(stack, sub), kind, group)
	for i := range out {
		if mod, _ := moduleOf(mapping(out[i].node)); mod == "include_role" || mod == "import_role" {
			out[i].reason = "calls a role from a file imported with a when, which the converter can't put on a role call yet"
			continue
		}
		if out[i].reason != "" {
			continue
		}
		if slices.ContainsFunc(conds, func(cnd *yaml.Node) bool { return cnd.Kind != yaml.ScalarNode }) {
			out[i].reason = "is imported with a when the converter can't read"
			continue
		}
		// ansible-core tests the import's when first, as a block's.
		out[i].node = withWhenFirst(out[i].node, w)
	}
	return out
}

// switchesOnly reports whether every condition in w is one whenExpr reads,
// on role defaults, probes and host facts, or tests the host's family:
// what no step can change between an include and its tasks, unless an
// included task sets it (see setsWhenVar).
func (c *converter) switchesOnly(w *yaml.Node) bool {
	if c.role == nil {
		return false
	}
	conds := []*yaml.Node{w}
	if w.Kind == yaml.SequenceNode {
		conds = w.Content
	}
	for _, cnd := range conds {
		// A family no host here has keeps the include whole, as one note.
		if allowed, _, family := familyWhen(cnd); c.role.whenExpr(cnd) == "" && (!family || len(allowed) == 0) {
			return false
		}
	}
	return len(conds) > 0
}

// setsWhenVar reports whether any of tasks registers or set_facts a name
// the when w mentions, which the include read before that task ran.
func setsWhenVar(tasks []taskAt, w *yaml.Node) bool {
	for _, t := range tasks {
		m := mapping(t.node)
		names := []string{scalar(m["register"])}
		if mod, args := moduleOf(m); mod == "set_fact" {
			names = append(names, sortedKeys(args)...)
		}
		for _, name := range names {
			if name != "" && bareMentions(w, name) {
				return true
			}
		}
	}
	return false
}

// bareMentions reports whether any scalar in n names the variable name,
// as a whole word, in bare Jinja as a when holds it.
func bareMentions(n *yaml.Node, name string) bool {
	if n == nil {
		return false
	}
	if n.Kind == yaml.ScalarNode {
		return regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `\b`).MatchString(n.Value)
	}
	for _, c := range n.Content {
		if bareMentions(c, name) {
			return true
		}
	}
	return false
}

// staticInclude reports whether an include_tasks names one file without
// Jinja and sets nothing but a name or tags: no when, loop or vars, whose
// meaning differs between an include and an import.
func staticInclude(n *yaml.Node, args map[string]*yaml.Node) bool {
	for k := range mapping(n) {
		if (keywords[k] || strings.HasPrefix(k, "with_")) && !importKeys[k] {
			return false
		}
	}
	name := scalar(args["file"])
	if raw := scalar(args["_raw"]); raw != "" && len(args) == 1 {
		name = raw
	} else if len(args) != 1 {
		return false
	}
	return name != "" && !jinjaIn(name) && !dotDot(name)
}

// flattenBlock flattens a block: its tasks, then its rescue tasks, which become
// rescue blocks watching the steps its tasks became, then its always tasks,
// which become always blocks. kind and group are the block's own place, if
// it's inside another.
func (c *converter) flattenBlock(n *yaml.Node, file string, stack []string, kind string, group *blockGroup) []taskAt {
	t := mapping(n)
	_, rescue := t["rescue"]
	_, always := t["always"]
	for _, k := range sortedKeys(t) {
		switch {
		case k == "when" && (rescue || always):
			return []taskAt{{node: n, file: file, reason: "sets when on a block with rescue or always, which the converter can't translate yet"}}
		case !blockKeys[k] && k != "when":
			return []taskAt{{node: n, file: file, reason: "sets " + k + " on a block, which applies it to every task inside; the converter can't translate that yet"}}
		}
	}
	if neverTagged(t["tags"]) {
		return []taskAt{{node: n, file: file, reason: neverReason}}
	}
	if !rescue && !always {
		tasks := seq(t["block"])
		if w := t["when"]; w != nil {
			// ansible-core tests a block's when on each task inside it,
			// before the task's own (Conditional.when is extend=True,
			// prepend=True), so each task converts with both.
			tasks = slices.Clone(tasks)
			for i := range tasks {
				tasks[i] = withWhenFirst(tasks[i], w)
			}
		}
		return c.flattenIn(tasks, file, stack, kind, group)
	}
	if group != nil {
		return []taskAt{{node: n, file: file, reason: "has a block with rescue or always inside another block's, which the converter can't translate yet"}}
	}
	g := &blockGroup{}
	out := c.flattenIn(seq(t["block"]), file, stack, "", g)
	out = append(out, c.flattenIn(seq(t["rescue"]), file, stack, "rescue", g)...)
	return append(out, c.flattenIn(seq(t["always"]), file, stack, "always", g)...)
}

// withWhenFirst is a copy of task whose when holds the conditions of w,
// then its own.
func withWhenFirst(task, w *yaml.Node) *yaml.Node {
	if task.Kind != yaml.MappingNode {
		return task // not a task; flatten says so as for any
	}
	list := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Line: w.Line, Column: w.Column}
	if w.Kind == yaml.SequenceNode {
		list.Content = append(list.Content, w.Content...)
	} else {
		list.Content = append(list.Content, w)
	}
	out := *task
	out.Content = nil
	added := false
	for i := 0; i+1 < len(task.Content); i += 2 {
		k, v := task.Content[i], task.Content[i+1]
		if k.Value == "when" {
			if v.Kind == yaml.SequenceNode {
				list.Content = append(list.Content, v.Content...)
			} else {
				list.Content = append(list.Content, v)
			}
			v, added = list, true
		}
		out.Content = append(out.Content, k, v)
	}
	if !added {
		out.Content = append(out.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "when"}, list)
	}
	return &out
}

// holds reports whether any scalar in n holds s, in Jinja or out of it, as
// a bare when does.
func holds(n *yaml.Node, s string) bool {
	if n == nil {
		return false
	}
	if n.Kind == yaml.ScalarNode {
		return strings.Contains(n.Value, s)
	}
	for _, c := range n.Content {
		if holds(c, s) {
			return true
		}
	}
	return false
}

// importFile finds and reads the file an import_tasks names. Ansible looks
// beside the file doing the importing, and in a role, in its tasks/.
func (c *converter) importFile(n *yaml.Node, args map[string]*yaml.Node, file string, stack []string) (string, []*yaml.Node, string) {
	for _, k := range sortedKeys(mapping(n)) {
		if keywords[k] && !importKeys[k] {
			return "", nil, "sets " + k + " on import_tasks, which applies it to every task it imports; the converter can't translate that yet"
		}
	}
	if neverTagged(mapping(n)["tags"]) {
		return "", nil, neverReason
	}
	name := scalar(args["file"])
	if raw := scalar(args["_raw"]); raw != "" && len(args) == 1 {
		name = raw
	} else if len(args) != 1 || name == "" {
		return "", nil, "has an import_tasks without a single file to read"
	}
	if jinjaIn(name) {
		return "", nil, "names the file to import with a Jinja expression, which the converter can't translate"
	}
	if dotDot(name) {
		return "", nil, "names the file to import through .., which the converter doesn't follow"
	}
	dirs := []string{filepath.Dir(file)}
	if c.role != nil {
		dirs = append(dirs, "tasks")
	}
	var found []string
	for _, d := range dirs {
		p := filepath.Clean(filepath.Join(d, name))
		// Before anything looks at it: a playbook or role from someone else
		// could otherwise read any file on this machine into a step, or
		// learn whether one exists.
		if filepath.IsAbs(name) || !filepath.IsLocal(p) {
			return "", nil, fmt.Sprintf("imports %s, outside the playbook's or role's directory, which the converter doesn't read; copy the file in if it belongs there", name)
		}
		switch exact, folded := c.exactlyNamed(c.path(p)); {
		case folded:
			// Ansible on a case-insensitive disk would read it: not the
			// next place's file either (#2551).
			return "", nil, fmt.Sprintf("imports %s, which wasn't found beside %s", name, file)
		case exact && !slices.Contains(found, p):
			found = append(found, p)
		}
	}
	switch {
	case len(found) == 0:
		return "", nil, fmt.Sprintf("imports %s, which wasn't found beside %s", name, file)
	case len(found) > 1:
		return "", nil, fmt.Sprintf("imports %s, and both %s exist; the converter can't tell which Ansible would read", name, strings.Join(found, " and "))
	case slices.Contains(stack, found[0]):
		return "", nil, fmt.Sprintf("imports %s, which is already being imported, so it would never finish", found[0])
	}
	// A file can import another many times over, and that one the next, so
	// the count is what bounds the work, not the depth.
	if c.imports++; c.imports > maxImports {
		return "", nil, fmt.Sprintf("is past the %d files one conversion imports; more than that is taken for imports that multiply", maxImports)
	}
	src, err := c.readFile(c.path(found[0]))
	if err != nil {
		return "", nil, fmt.Sprintf("imports %s, which can't be read: %s", found[0], err)
	}
	var doc yaml.Node
	if err := parse(src, &doc); err != nil {
		return "", nil, fmt.Sprintf("imports %s, which can't be read as YAML: %s", found[0], err)
	}
	if len(doc.Content) == 0 {
		return found[0], nil, ""
	}
	if doc.Content[0].Kind != yaml.SequenceNode {
		return "", nil, fmt.Sprintf("imports %s, which isn't a list of tasks", found[0])
	}
	return found[0], doc.Content[0].Content, ""
}

// path is where a file relative to the converter's dir is on disk.
func (c *converter) path(rel string) string {
	if filepath.IsAbs(rel) {
		return rel
	}
	return filepath.Join(c.dir, rel)
}

// exactlyNamed reports whether path exists with exactly that name, or
// folded, only in another case. On a case-insensitive disk, as macOS and
// Windows have by default, Debian.yml would also find debian.yml, and
// Ansible there would read it, where on a Linux controller it wouldn't:
// folded is a file Ansible may read, so the include goes to review, never
// read and never passed over for another (#2551). Each part below c.dir,
// the directories too, is matched in its parent's listing, so the answer
// doesn't depend on the disk the converter runs on. Each look goes through
// the root: a link out on the way may be the file, so it's exact, and the
// read that follows refuses it, whatever is outside (#2549).
func (c *converter) exactlyNamed(path string) (exact, folded bool) {
	root, rootDir := c.lookRoot()
	return c.looks().exactlyNamed(place{c.dir, root, rootDir}, path)
}

// exactlyNamed is converter.exactlyNamed of path under at.dir, each
// directory's listing taken from m, so that a play's many copy tasks
// list each directory once, not once per task (#2553).
func (m *lookMemo) exactlyNamed(at place, path string) (exact, folded bool) {
	dir, parts := filepath.Dir(path), []string{filepath.Base(path)}
	if rel, err := filepath.Rel(at.dir, path); err == nil && filepath.IsLocal(rel) {
		dir, parts = at.dir, strings.Split(rel, string(filepath.Separator))
	}
	for _, part := range parts {
		l := m.at(place{dir, at.root, at.rootDir})
		_, ok := l.names[part]
		switch {
		case l.out:
			return true, false
		case l.odd:
			return false, false
		case ok:
		case l.folded(part):
			return false, true
		default:
			return false, false
		}
		dir = filepath.Join(dir, part)
	}
	_, err := statIn(at.root, at.rootDir, path, false)
	return err == nil || convert.LinkOut(err), false
}
