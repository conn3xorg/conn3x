// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// taskWalker adds to a conversion's tie graph what tasks do, by their
// shape rather than by module (#2220):
//   - each name a task can set, any key of its vars or its module's
//     arguments, its register or its loop variable, gets an edge to every
//     name the task reads, its enclosing blocks' and play's other keys too;
//   - a no_log task's reads, those of its blocks and play included, are
//     seeds;
//   - an include it can't read seeds "*", and one whose file holds a
//     no_log task seeds what the include itself reads.
type taskWalker struct {
	g *secretGraph
	// resolve gives the files an include in file naming name could be,
	// each with its tasks, or false for one it can't read; t is the
	// include task.
	resolve func(name, file string, t map[string]*yaml.Node) ([]taskFile, bool)
	// roleHides reports whether the role named has a no_log task, or
	// can't be read.
	roleHides func(name string) bool
	files     map[bareFile]bool // walked, with whether it hides
	nodes     map[bareNode]bool
}

type bareFile struct {
	noLog bool
	path  string
}

func newTaskWalker(g *secretGraph, resolve func(name, file string, t map[string]*yaml.Node) ([]taskFile, bool), roleHides func(string) bool) *taskWalker {
	return &taskWalker{g: g, resolve: resolve, roleHides: roleHides, files: map[bareFile]bool{}, nodes: map[bareNode]bool{}}
}

// reads lists each name the Jinja under the keys of m reads, but for
// those skip names.
func readsOf(m map[string]*yaml.Node, skip func(string) bool) []string {
	var out []string
	seen := map[bareNode]bool{}
	for k, v := range m {
		if !skip(k) {
			jinjaNames(k, false, func(x string) { out = append(out, x) })
			readsIn(k, v, seen, func(x string) { out = append(out, x) })
		}
	}
	return out
}

// jinjaDict finds free-form arguments that are a Jinja dict, as
// set_fact: "{{ {'x': y} }}" is, whose names the walker can't see.
var jinjaDict = regexp.MustCompile(`^\s*\{\{-?\s*(\{|dict\s*\()`)

// setsVars are modules whose mapping-valued arguments' keys are names
// they set.
var setsVars = map[string]bool{"set_fact": true, "set_stats": true, "add_host": true, "group_by": true,
	"include_role": true, "import_role": true, "include_vars": true, "include_tasks": true, "import_tasks": true, "include": true}

var taskLists = map[string]bool{"block": true, "rescue": true, "always": true}

// tasks walks a list of tasks in file, under ctx, the names its blocks
// and play read, and reports whether any hides its values.
func (w *taskWalker) tasks(list []*yaml.Node, file string, ctx []string, noLog bool) bool {
	hides := false
	for _, n := range list {
		if n = deref(n); n == nil || w.nodes[bareNode{noLog, n}] {
			continue
		}
		w.nodes[bareNode{noLog, n}] = true
		t := mapping(n)
		hide := noLog
		if v := noLogOf(n); v != nil {
			hide = !noLogOff(v)
		}
		reads := append(readsOf(t, func(k string) bool { return taskLists[k] }), ctx...)
		mod, args := taskModule(t)
		// What it can set.
		var sets []string
		for _, m := range []*yaml.Node{t["vars"], t["args"]} {
			for _, kv := range pairs(deref(m)) {
				sets = append(sets, kv[0].Value)
			}
		}
		for k, v := range args {
			sets = append(sets, k)
			// A module that sets vars from a mapping, as set_stats's data is.
			if setsVars[mod[strings.LastIndex(mod, ".")+1:]] {
				for _, kv := range pairs(deref(v)) {
					sets = append(sets, kv[0].Value)
				}
			}
		}
		if r := scalar(t["register"]); r != "" {
			sets = append(sets, r)
		}
		for k := range t {
			if k == "loop" || strings.HasPrefix(k, "with_") {
				sets = append(sets, firstOf(scalar(mapping(t["loop_control"])["loop_var"]), "item"))
			}
		}
		for _, s := range sets {
			if jinjaIn(s) {
				w.g.seeds["*"] = true // a name built at run time could be any
			}
			w.g.edges[s] = append(w.g.edges[s], reads...)
		}
		if jinjaDict.MatchString(scalar(args["_raw"])) {
			w.g.seeds["*"] = true // free-form arguments a Jinja dict builds
		}
		if hide {
			hides = true
			for _, r := range reads {
				w.g.seeds[r] = true
			}
		}
		for k := range taskLists {
			if w.tasks(seq(deref(t[k])), file, reads, hide) {
				hides = true
			}
		}
		if v := mapping(deref(args["apply"]))["no_log"]; v != nil && !noLogOff(v) {
			hide = true
		}
		inner := false
		switch mod {
		case "include_tasks", "import_tasks", "include":
			// The free form's first word, its Jinja kept whole.
			name := strings.TrimSpace(firstOf(scalar(args["file"]), scalar(args["_raw"])))
			if i := strings.IndexByte(jinjaPart.ReplaceAllStringFunc(name, func(m string) string { return strings.Repeat("x", len(m)) }), ' '); i >= 0 {
				name = name[:i]
			}
			files, ok := w.resolve(name, file, t)
			if !ok {
				w.g.seeds["*"] = true
			}
			for _, f := range files {
				inner = w.file(f, hide) || inner
			}
		case "include_role", "import_role":
			inner = hide || w.roleHides(scalar(args["name"]))
		case "group_by":
			// The groups it builds are read through these.
			for _, g := range []string{"group_names", "groups"} {
				w.g.edges[g] = append(w.g.edges[g], reads...)
			}
		}
		if inner {
			hides = true
			for _, r := range reads {
				w.g.seeds[r] = true
			}
		}
	}
	return hides
}

// file walks the tasks of f once for each no_log setting, and reports
// whether any hides its values.
func (w *taskWalker) file(f taskFile, noLog bool) bool {
	key := bareFile{noLog, f.path}
	if h, ok := w.files[key]; ok {
		return h
	}
	w.files[key] = false // a file that includes itself
	h := w.tasks(seq(f.node), f.path, nil, noLog)
	w.files[key] = h
	return h
}

// play walks a play's task lists, under every name its other keys read,
// and ties each vars_prompt name to what its entry reads.
func (w *taskWalker) play(p map[string]*yaml.Node, file string, noLog bool) {
	lists := map[string]bool{"pre_tasks": true, "tasks": true, "post_tasks": true, "handlers": true, "roles": true}
	ctx := readsOf(p, func(k string) bool { return lists[k] })
	for _, e := range seq(p["vars_prompt"]) {
		name := scalar(mapping(e)["name"])
		scalarsIn(e, func(s string) { jinjaNames(s, false, func(x string) { w.g.edges[name] = append(w.g.edges[name], x) }) })
	}
	for _, e := range seq(p["roles"]) {
		m := mapping(e)
		if w.roleHides(firstNonEmpty(scalar(m["role"]), scalar(m["name"]), scalar(e))) {
			for _, r := range append(readsOf(m, func(string) bool { return false }), ctx...) {
				w.g.seeds[r] = true
			}
		}
	}
	for _, k := range []string{"pre_tasks", "tasks", "post_tasks", "handlers"} {
		w.tasks(seq(p[k]), file, ctx, noLog)
	}
}

// roleTaskFiles resolves an include in a role's file to every file in
// the role its name could be, by its exact name: beside the including
// file, in tasks/, and at the role's root, each walked, rather than the
// one Ansible's version picks. read gives a file in the role that isn't
// a task file the role scanned, false for a link or one it can't read or
// parse. Under -role (alone), a name not in tasks/ is false, as the
// playbook Ansible might also look beside isn't known; in a play, note
// gets each name, which the play walks beside the playbook. A name with
// Jinja could be any file at all, so it's false, but for a literal loop
// over the files with {{ item }} itself, read item by item.
func roleTaskFiles(files []taskFile, read func(string) (*yaml.Node, bool, bool), alone bool, note func(string)) func(name, file string, t map[string]*yaml.Node) ([]taskFile, bool) {
	byPath := map[string]*yaml.Node{}
	for _, f := range files {
		byPath[f.path] = f.node
	}
	find := func(name, file string) ([]taskFile, bool) {
		if name == "" || jinjaIn(name) || path.IsAbs(name) || strings.Contains(name, `\`) {
			return nil, false
		}
		note(name)
		var out []taskFile
		inTasks := false
		for _, p := range slices.Compact([]string{path.Join(path.Dir(file), name), path.Join("tasks", name), path.Clean(name)}) {
			if !filepath.IsLocal(p) {
				return nil, false
			}
			n := byPath[p]
			if n == nil {
				var exists, ok bool
				if n, exists, ok = read(p); !exists {
					continue
				} else if !ok {
					return nil, false
				}
			}
			inTasks = inTasks || p == path.Join("tasks", name)
			out = append(out, taskFile{p, n})
		}
		return out, len(out) > 0 && (inTasks || !alone)
	}
	return func(name, file string, t map[string]*yaml.Node) ([]taskFile, bool) {
		if !jinjaIn(name) {
			return find(name, file)
		}
		loopVar := firstOf(scalar(mapping(t["loop_control"])["loop_var"]), "item")
		loop := deref(firstNode(t["loop"], t["with_items"], t["with_list"]))
		if !regexp.MustCompile(`^\{\{\s*`+regexp.QuoteMeta(loopVar)+`\s*\}\}$`).MatchString(name) || loop == nil || loop.Kind != yaml.SequenceNode {
			return nil, false
		}
		var out []taskFile
		for _, e := range seq(loop) {
			if e = deref(e); e.Kind != yaml.ScalarNode {
				return nil, false
			}
			f, ok := find(e.Value, file)
			if !ok {
				return nil, false
			}
			out = append(out, f...)
		}
		return out, true
	}
}
