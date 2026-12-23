// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"fmt"
	"path"
	"regexp"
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
		if !plainTask(t) {
			w.g.seeds["*"] = true
		}
		hide := noLog
		if v := noLogOf(n); v != nil {
			hide = !noLogOff(v)
		}
		reads := append(readsOf(t, func(k string) bool { return taskLists[k] }), ctx...)
		mod, args := taskModule(t)
		if k := moduleKey(t); k != "" {
			short := k[strings.LastIndex(k, ".")+1:]
			if out, ok := factOutputs[short]; ok && (!strings.Contains(k, ".") || strings.HasPrefix(k, "ansible.builtin.") || strings.HasPrefix(k, "ansible.legacy.")) {
				// A builtin fact module's names, which beat any file's.
				for _, n := range out {
					w.g.edges[n] = append(w.g.edges[n], "*")
				}
			} else if factModule(k) {
				w.g.factMods = true
			}
			// package and service run the module use names, or one the
			// host's pkg_mgr or service_mgr picks, and pass on its facts
			// (#2220 rescan 31).
			if short == "package" || short == "service" {
				w.g.edges[pkgSvcMark] = nil
				if u := args["use"]; u != nil && !knownManagers[scalar(u)] {
					w.g.factMods = true
				}
			}
		}
		keywordTies(t, w.g)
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
			// What the host returns, which no file shows (#2220 rescan 28).
			w.g.edges[r] = append(w.g.edges[r], "*")
		}
		for k := range t {
			if k == "loop" || strings.HasPrefix(k, "with_") {
				sets = append(sets, firstOf(scalar(mapping(t["loop_control"])["loop_var"]), "item"), "ansible_loop")
			}
		}
		w.g.markStatic(sets...)
		for _, s := range sets {
			if jinjaIn(s) {
				w.g.seeds["*"] = true // a name built at run time could be any
			}
			w.g.addEdges(s, reads)
		}
		// An argument the module hides is a no_log read, no_log or not.
		if !hide {
			for _, x := range w.g.hiddenReads(n, t) {
				w.g.seeds[x] = true
			}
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
		} else if a := deref(args["apply"]); a != nil && a.Kind != yaml.MappingNode {
			w.g.seeds["*"] = true // apply: built by Jinja could set no_log
		}
		inner := false
		switch mod {
		case "include_tasks", "import_tasks", "include":
			name, ok := includeTarget(t, "file")
			files, found := w.resolve(name, file, t)
			if !ok || !found {
				w.g.seeds["*"] = true
			}
			for _, f := range files {
				inner = w.file(f, hide) || inner
			}
		case "include_role", "import_role":
			name, ok := includeTarget(t, "name")
			if !ok {
				w.g.seeds["*"] = true
			}
			inner = hide || w.roleHides(name)
		case "group_by", "add_host":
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

// moduleKey is the key that names the module a task runs, the module an
// action: or local_action: names, or "" for a block.
func moduleKey(t map[string]*yaml.Node) string {
	for _, k := range sortedKeys(t) {
		switch {
		case k == "action" || k == "local_action":
			a := deref(t[k])
			if f := strings.Fields(scalar(a)); len(f) > 0 {
				return f[0]
			}
			return firstOf(scalar(mapping(a)["module"]), "?")
		case keywords[k] || strings.HasPrefix(k, "with_") || k == "<<" || taskLists[k]:
		default:
			return k
		}
	}
	return ""
}

// keywordVars are the variables a play's, a block's or a task's keyword
// sets for the connection when the inventory doesn't, as Ansible's
// PlayContext does by MAGIC_VARIABLE_MAPPING (#2220 rescan 29).
var keywordVars = map[string][]string{
	"remote_user":   {"ansible_user", "ansible_ssh_user"},
	"port":          {"ansible_port", "ansible_ssh_port"},
	"connection":    {"ansible_connection"},
	"become_user":   {"ansible_become_user"},
	"become_method": {"ansible_become_method"},
	"become_exe":    {"ansible_become_exe"},
	"become_flags":  {"ansible_become_flags"},
	"timeout":       {"ansible_timeout", "ansible_ssh_timeout"},
}

// keywordTies ties each variable keywordVars gives to what the keyword's
// value in m reads.
func keywordTies(m map[string]*yaml.Node, g *secretGraph) {
	for k, vars := range keywordVars {
		if m[k] == nil {
			continue
		}
		readsIn(k, m[k], map[bareNode]bool{}, func(x string) {
			for _, v := range vars {
				g.edges[v] = append(g.edges[v], x)
			}
		})
	}
}

// The walker trusts only the shapes below; anything else withholds every
// name (#2220 rescan 14).
var (
	// safeName is a file or role name as one word, with nothing a free
	// form could split on or a template rewrite; loopItem is {{ item }}
	// itself, read item by item.
	safeName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@+/-]*$`)
	loopItem = regexp.MustCompile(`^\{\{\s*[A-Za-z_]\w*\s*\}\}$`)
	// plainLoops are with_ lookups that give their terms back, or paths,
	// and read no variable or file text by a name.
	plainLoops = map[string]bool{"items": true, "list": true, "dict": true, "indexed_items": true, "nested": true, "cartesian": true,
		"together": true, "sequence": true, "subelements": true, "flattened": true, "random_choice": true, "first_found": true, "fileglob": true}
)

// plainTask reports whether a task, block or play has only shapes the
// walker reads: no YAML merge, whose keys it doesn't see, no collections,
// which change what a module or role name finds, and no with_ lookup but
// a plain one.
func plainTask(t map[string]*yaml.Node) bool {
	if t["<<"] != nil || t["collections"] != nil {
		return false
	}
	for k := range t {
		if l, ok := strings.CutPrefix(k, "with_"); ok && !plainLoops[l] {
			return false
		}
	}
	return true
}

// includeTarget is the file, or the role by key "name", an include names,
// given once as one plain word or {{ item }}, and false for any other
// shape: by action:, in more than one place, as module value and args:
// or the free form and a key, by a YAML merge, or with a space, a quote
// or an =.
func includeTarget(t map[string]*yaml.Node, key string) (string, bool) {
	if t["action"] != nil || t["local_action"] != nil {
		return "", false
	}
	var names []string
	for _, k := range sortedKeys(t) {
		if keywords[k] || strings.HasPrefix(k, "with_") || k == "<<" {
			continue
		}
		switch v := deref(t[k]); {
		case v == nil:
		case v.Kind == yaml.ScalarNode:
			names = append(names, v.Value)
		case mapping(v)["<<"] != nil:
			return "", false // a merge, whose keys it doesn't count
		default:
			for _, a := range []string{key, "_raw_params"} {
				if n := mapping(v)[a]; n != nil {
					names = append(names, scalar(n))
				}
			}
		}
		break // the module's key, as moduleOf takes it
	}
	if mapping(deref(t["args"]))["<<"] != nil {
		return "", false
	}
	for _, a := range []string{key, "_raw_params", "_raw"} {
		if n := mapping(deref(t["args"]))[a]; n != nil {
			names = append(names, scalar(n))
		}
	}
	if len(names) != 1 || !safeName.MatchString(names[0]) && !loopItem.MatchString(names[0]) {
		return "", false
	}
	return names[0], true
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
	if !plainTask(p) {
		w.g.seeds["*"] = true
	}
	ctx := readsOf(p, func(k string) bool { return lists[k] })
	// Every task under the play reads what its keys do: tie the tasks to
	// one name standing for them, not each to all of them (#2220 rescan
	// 56, D8).
	if len(ctx) > 1 {
		w.g.plays++
		key := fmt.Sprintf("\x00play %d", w.g.plays)
		w.g.addEdges(key, ctx)
		ctx = []string{key}
	}
	keywordTies(p, w.g)
	// What the play's name and hosts read, these magic variables hold.
	for k, names := range map[string][]string{"name": {"ansible_play_name"}, "hosts": {"ansible_play_hosts", "ansible_play_hosts_all", "ansible_play_batch", "play_hosts"}} {
		for _, n := range names {
			readsIn(k, p[k], map[bareNode]bool{}, func(x string) { w.g.edges[n] = append(w.g.edges[n], x) })
		}
	}
	for _, e := range seq(p["vars_prompt"]) {
		name := scalar(mapping(e)["name"])
		w.g.edges[name] = append(w.g.edges[name], name) // defined, even with a literal default
		w.g.markStatic(name)
		scalarsIn(e, func(s string) { jinjaNames(s, false, func(x string) { w.g.edges[name] = append(w.g.edges[name], x) }) })
	}
	// An environment: that gives a no_log argument's fallback, the play's
	// or a role entry's, as a task's does (envSignal).
	if envSignal(p["environment"]) {
		w.g.seeds["*"] = true
	}
	// A play var the gate a step passes would trip on, as "--password x"
	// or a URL with a token, is a signal too (#2220 rescan 46).
	if textGate(nodeTexts(p["vars"])) != "" {
		w.g.seeds["*"] = true
	}
	for _, e := range seq(p["roles"]) {
		m := mapping(e)
		// A role entry's environment, or a parameter the gate trips on,
		// as a task's (#2220 rescan 47).
		if envSignal(m["environment"]) || textGate(nodeTexts(e)) != "" {
			w.g.seeds["*"] = true
		}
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

// roleTaskFiles resolves an include in a role's file by its exact name,
// trusting only the role's own tasks/<name>, which Ansible finds first
// for an include_tasks, and for an import_tasks only in tasks/main.yml:
// one in a file another include reached looks first beside that include,
// in the playbook's tasks/ and the directory Ansible runs from, so it's
// false, as an include naming tasks/main.yml, whose imports then nest,
// is (#2220 rescan 13); a handlers file's include too, as which of
// handlers/ and the playbook's tasks/ wins isn't settled. Anywhere else it could
// be a file beside the playbook, in its tasks/ or in the directory
// Ansible runs from, none of which the converter can know, so it's
// false. read gives a file in the role the scan didn't parse as tasks,
// false for a link or one it can't read or parse. A name with Jinja is
// false too, but for a literal loop over the files with {{ item }}
// itself, read item by item.
func roleTaskFiles(files []taskFile, read func(string) (*yaml.Node, bool, bool)) func(name, file string, t map[string]*yaml.Node) ([]taskFile, bool) {
	byPath := map[string]*yaml.Node{}
	for _, f := range files {
		byPath[f.path] = f.node
	}
	find := func(name, file string, static bool) ([]taskFile, bool) {
		// ~ is a home directory to Ansible, as an absolute path is.
		if name == "" || jinjaIn(name) || dotDot(name) || path.IsAbs(name) || strings.HasPrefix(name, "~") || strings.Contains(name, `\`) || static && file != "tasks/main.yml" {
			return nil, false
		}
		p := path.Join("tasks", name)
		if !strings.HasPrefix(p, "tasks/") || p == "tasks/main.yml" {
			return nil, false
		}
		if n := byPath[p]; n != nil {
			return []taskFile{{p, n}}, n.Kind == yaml.SequenceNode // one not a list of tasks the scan can't read
		}
		n, exists, ok := read(p)
		return []taskFile{{p, n}}, exists && ok
	}
	return func(name, file string, t map[string]*yaml.Node) ([]taskFile, bool) {
		mod, _ := taskModule(t)
		static := mod != "include_tasks"
		if !jinjaIn(name) {
			return find(name, file, static)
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
			f, ok := find(e.Value, file, static)
			if !ok {
				return nil, false
			}
			out = append(out, f...)
		}
		return out, true
	}
}

// addEdges adds each of reads to s's edges once: thousands of tasks
// that set the same argument, each reading a long chain, would repeat
// them all (#2220 rescan 55).
func (g *secretGraph) addEdges(s string, reads []string) {
	if g.edgeSeen == nil {
		g.edgeSeen = map[string]map[string]bool{}
	}
	seen := g.edgeSeen[s]
	if seen == nil {
		seen = map[string]bool{}
		g.edgeSeen[s] = seen
	}
	for _, r := range reads {
		if !seen[r] {
			seen[r] = true
			g.edges[s] = append(g.edges[s], r)
		}
	}
}

// hiddenReads is hiddenArgReads of task t, node n, read once a
// conversion: plays that alias the same tasks share it (#2220 rescan
// 55, D5).
func (g *secretGraph) hiddenReads(n *yaml.Node, t map[string]*yaml.Node) []string {
	if r, ok := g.hiddenMemo[n]; ok {
		return r
	}
	var r []string
	hiddenArgReads(t, map[bareNode]bool{}, func(x string) { r = append(r, x) })
	if g.hiddenMemo == nil {
		g.hiddenMemo = map[*yaml.Node][]string{}
	}
	g.hiddenMemo[n] = r
	return r
}
