// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"gopkg.in/yaml.v3"
)

// worked, when a test sets it, hears each step of the walks kept linear:
// a pending default tried, an alias chain's terminals worked out, the
// no_log table read for a module. It's nil outside tests.
var worked func(n int)

// jinjaSpans gives where each Jinja span in s starts and ends: {{ … }},
// {% … %} or {# … #}, read past quoted strings and nested brackets, as
// Jinja's lexer reads {{ {'a': {'b': x}} }} as one. A span with no end
// runs to the end of s.
func jinjaSpans(s string) [][2]int {
	var out [][2]int
	for i := 0; i+1 < len(s); {
		if s[i] != '{' || !strings.ContainsRune("{%#", rune(s[i+1])) {
			i++
			continue
		}
		open, end, depth := s[i+1], len(s), 0
		var quote byte
		for j := i + 2; j < len(s); j++ {
			c := s[j]
			switch {
			case open == '#':
				if c == '#' && j+1 < len(s) && s[j+1] == '}' {
					end = j + 2
				}
			case quote != 0:
				switch c {
				case '\\':
					j++
				case quote:
					quote = 0
				}
			case c == '\'' || c == '"':
				quote = c
			case c == '{' || c == '(' || c == '[':
				depth++
			case depth > 0 && (c == '}' || c == ')' || c == ']'):
				depth--
			case j+1 < len(s) && s[j+1] == '}' && (open == '{' && c == '}' || open == '%' && c == '%'):
				end = j + 2
			}
			if end != len(s) {
				break
			}
		}
		out = append(out, [2]int{i, end})
		i = end
	}
	return out
}

// jinjaReplace is s with each Jinja span replaced by what f gives for it.
func jinjaReplace(s string, f func(span string) string) string {
	spans := jinjaSpans(s)
	if len(spans) == 0 {
		return s
	}
	var b strings.Builder
	last := 0
	for _, sp := range spans {
		b.WriteString(s[last:sp[0]])
		b.WriteString(f(s[sp[0]:sp[1]]))
		last = sp[1]
	}
	b.WriteString(s[last:])
	return b.String()
}

// jinjaOneWord is s with each Jinja span one word, with no space, slash or
// quote, so its shape can't hide what's around it.
func jinjaOneWord(s string) string {
	return jinjaReplace(s, func(string) string { return "J1nja" })
}

// jinjaLiteralWord is s with each Jinja span that is only a string
// literal, as {{ ':' }}, the literal it gives, and each other span one
// word.
func jinjaLiteralWord(s string) string {
	return jinjaReplace(s, func(span string) string {
		if m := literalSpan.FindStringSubmatch(span); m != nil {
			return m[1] + m[2]
		}
		return "J1nja"
	})
}

var (
	literalSpan = regexp.MustCompile(`^\{\{-?\s*(?:'([^'\\]*)'|"([^"\\]*)")\s*-?\}\}$`)
	rawBlock    = regexp.MustCompile(`\{%-?\s*raw\b`)
)

// joinsLines are modules whose command lines are read with their line
// breaks as spaces too: command and win_command split them so, and for
// the others a literal flag on the next line is still not to be echoed.
var joinsLines = map[string]bool{"command": true, "win_command": true, "shell": true, "win_shell": true, "raw": true, "script": true, "expect": true}

// maxSignalBytes is the most YAML treeSignals reads, and maxSignalFile
// the most of one file, whose parsed tree takes many times its size;
// past either, it trips.
const (
	maxSignalBytes = 64 << 20
	maxSignalFile  = 4 << 20
)

// withUnread adds to res a review item for a file under the playbook or
// role the converter couldn't read, if unread names one.
func withUnread(res Result, unread string) Result {
	if unread != "" {
		res.Review = append(res.Review, Issue{File: redactedWords(unread), Reason: "can't be read: a link that leads nowhere or out of the directory, a FIFO or a file without read permission can't be, so every value is withheld; fix or remove it"})
	}
	return res
}

// unreadable is p, if it's a file the converter couldn't read for a
// reason worth saying: a link that leads nowhere, a FIFO or another file
// that isn't one, or no permission. A link inside the tree, or one out
// of it, which the review says elsewhere, is "".
func unreadable(root *os.Root, p string, d fs.DirEntry, err error) string {
	if errors.Is(err, fs.ErrPermission) {
		return p
	}
	if d == nil {
		return ""
	}
	if d.Type()&fs.ModeSymlink != 0 {
		if _, serr := root.Stat(p); errors.Is(serr, fs.ErrNotExist) {
			return p
		}
		return ""
	}
	if !d.Type().IsRegular() && !d.IsDir() {
		return p
	}
	return ""
}

// sreadKey is what tells one structured read from another. It's built in
// one buffer: a += per check was quadratic in the checks (#2409).
func sreadKey(r argRead, mod, k string) string {
	var b strings.Builder
	b.WriteString(mod + "\x00" + k)
	for _, c := range r.checks {
		fmt.Fprintf(&b, "\x00%+v", c) // every field: an exact read mustn't stand for a loose one (rescan 60)
	}
	b.WriteString("\x00\x00" + strings.Join(r.seeds, "\x00"))
	return b.String()
}

// treeSignals reads every YAML file under root for what the gate in
// front of a step can't see: a YAML inventory, which is an inventory
// signal as -i is, and a file it can't read, which it names. tripped is
// true for either, and past maxSignalFile or maxSignalBytes. reads are
// the names free text reads in any task of any file, one nothing
// includes too.
func treeSignals(root *os.Root) (tripped bool, why string, reads []string) {
	seen := map[string]bool{}
	add := func(x string) {
		if !seen[x] {
			seen[x] = true
			reads = append(reads, x)
		}
	}
	// What each name is bound to, where the tree binds it, and what
	// structured arguments read, for the shape of the values they read.
	type structRead struct {
		argRead
		mod, k string
	}
	var sreads []structRead
	sreadSeen := map[string]bool{}
	sr := func(r argRead, mod, k string) {
		key := sreadKey(r, mod, k)
		if !sreadSeen[key] {
			sreadSeen[key] = true
			sreads = append(sreads, structRead{r, mod, k})
		}
	}
	// runtime are the names something gives a value as the play runs, a
	// register, a loop var, include_vars's name, an apply's vars, a magic
	// variable: a binding elsewhere in the tree doesn't settle what they
	// hold (#2220 rescan 57). composite are the names bound to a list or
	// a map somewhere.
	runtime := map[string]bool{"item": true, "ansible_loop": true, "hostvars": true, "groups": true, "group_names": true,
		"inventory_hostname": true, "inventory_hostname_short": true, "ansible_facts": true, "play_hosts": true, "omit": true,
		"ansible_play_hosts": true, "ansible_play_batch": true, "ansible_play_hosts_all": true, "ansible_play_name": true,
		"ansible_play_role_names": true, "ansible_role_names": true, "role_names": true, "ansible_index_var": true,
		// Names Ansible or Jinja gives a value of its own, whatever the
		// tree binds (rescan 61).
		"vars": true, "environment": true, "lookup": true, "query": true, "q": true, "undef": true, "now": true,
		"range": true, "dict": true, "lipsum": true, "cycler": true, "joiner": true, "namespace": true,
		"playbook_dir": true, "role_path": true, "role_name": true, "inventory_dir": true, "inventory_file": true,
		"ansible_check_mode": true, "ansible_diff_mode": true, "ansible_version": true, "ansible_run_tags": true,
		"ansible_skip_tags": true, "ansible_limit": true, "ansible_forks": true, "ansible_verbosity": true,
		"ansible_config_file": true, "ansible_collection_name": true, "ansible_dependent_role_names": true,
		"ansible_parent_role_names": true, "ansible_parent_role_paths": true, "ansible_role_name": true,
		"ansible_search_path": true, "ansible_local": true, "ansible_env": true, "ansible_delegated_vars": true,
		"ansible_failed_result": true, "ansible_failed_task": true, "ansible_loop_var": true,
		"ansible_inventory_sources": true, "ansible_playbook_python": true, "ansible_included_var_files": true}
	composite, scalarBound := map[string]bool{}, map[string]bool{}
	aliases, noAlias, notMaps, hasItems := map[string][]string{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	// listy are the names bound to a list somewhere, mapy to a map, nested
	// to a list that holds a list or a map (rescan 59).
	listy, mapy, nested, ownComp := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	ownList, notPlainList := map[string]bool{}, map[string]bool{}
	refName := func(x ref) string {
		if x.field != "" {
			return x.root + "." + x.field
		}
		return x.root
	}
	hostChange := false // an add_host or group_by: inventory names from the tree
	var dropped []string
	drop := func(x string) { dropped = append(dropped, x) }
	vals, bound := map[string][]string{}, map[*yaml.Node]bool{}
	var bindAs func(k string, v *yaml.Node, depth int)
	bindAs = func(k string, v *yaml.Node, depth int) {
		if _, ok := vals[k]; !ok {
			vals[k] = nil // bound, if only to an empty list
		}
		n := deref(v)
		if n != nil && (n.Kind == yaml.SequenceNode || n.Kind == yaml.MappingNode) {
			composite[k], ownComp[k] = true, true
			hasItems[k] = hasItems[k] || len(n.Content) > 0
			if n.Kind == yaml.SequenceNode {
				listy[k] = true
				if depth == 0 {
					ownList[k] = true
				}
				for _, it := range n.Content {
					m := deref(it)
					if m != nil && (m.Kind == yaml.SequenceNode || m.Kind == yaml.MappingNode) {
						nested[k] = true
					}
					// Only a literal list of plain values, reading no name,
					// goes into a list argument whole (rescan 60).
					if m == nil || m.Kind != yaml.ScalarNode || jinjaIn(m.Value) || strings.Contains(m.Value, "{%") {
						notPlainList[k] = true
					}
				}
			} else {
				mapy[k] = true
			}
		} else if n != nil {
			scalarBound[k] = true // what it holds as a list, if it does, isn't written here
			// A name that only stands for others, as x: "{{ y }}" does,
			// holds their items and fields.
			// Only a lone {{ name }}, or {{ name | default(name) }}, is
			// one (rescan 58): anything else is checked as a value.
			if m := aliasRef.FindStringSubmatch(n.Value); m != nil {
				for _, a := range m[1:] {
					if a != "" && !slices.Contains(aliases[k], a) {
						aliases[k] = append(aliases[k], a)
					}
				}
			} else {
				noAlias[k] = true
			}
		}
		scalarsIn(v, func(s string) { vals[k] = append(vals[k], s) })
		if depth > 0 || n == nil {
			return
		}
		// A loop over it reads its items whole or by field, its keys and
		// values, under names no key can spell; a read of name.field reads
		// a map's field. A list's items' fields are a loop's only: a
		// direct read of one is free text (rescan 59).
		switch n.Kind {
		case yaml.SequenceNode:
			for _, it := range n.Content {
				if m := deref(it); m == nil || m.Kind != yaml.MappingNode {
					notMaps[k] = true // an item a field read can't find a field in
				}
				bindAs(k+itemsTag, it, 1)
				for _, kv := range pairs(deref(it)) {
					bindAs(k+fieldTag+kv[0].Value, kv[1], 1)
				}
			}
		case yaml.MappingNode:
			// Two keys Python holds as one, 1 and true or 01: a map that
			// could read either way (rescan 61).
			canon := map[string]string{}
			for _, kv := range pairs(n) {
				c := pyKey(kv[0].Value)
				if o, dup := canon[c]; dup && o != kv[0].Value {
					nested[k] = true
				}
				canon[c] = kv[0].Value
			}
			for _, kv := range pairs(n) {
				bindAs(k+keyTag, kv[0], 1)
				bindAs(k+valueTag, kv[1], 1)
				bindAs(k+"."+kv[0].Value, kv[1], 1)
			}
		}
	}
	bindOne := func(k string, v *yaml.Node) {
		// A key with a dot is no name Jinja reads, and would stand for a
		// field of another (rescan 58).
		if !strings.ContainsAny(k, ".[]") {
			bindAs(k, v, 0)
		}
		connectionVar(k, v, add, sr) // a connection var bound anywhere
	}
	bind := func(n *yaml.Node) {
		if n = deref(n); n == nil || bound[n] {
			return // plays that alias one vars map bind it once
		}
		// No binding from a map with an alias for a key (rescan 62).
		if aliasKey(n, map[*yaml.Node]bool{}) {
			tripped = true
		}
		bound[n] = true
		for _, kv := range pairs(n) {
			bindOne(kv[0].Value, kv[1])
		}
	}
	twins := func(m map[string]*yaml.Node) {
		for k := range connectionTwins {
			if v := m[k]; v != nil {
				connectionVar(k, v, add, sr)
			}
		}
	}
	var walked map[*yaml.Node]bool
	var tasks func(list []*yaml.Node)
	tasks = func(list []*yaml.Node) {
		for _, n := range list {
			if n = deref(n); n == nil || walked[n] {
				continue // an alias back to a task it's in reads nothing new
			}
			walked[n] = true
			t := mapping(n)
			bind(t["vars"])
			twins(t)
			if r := scalar(t["register"]); r != "" {
				runtime[r] = true
			}
			lc := mapping(deref(t["loop_control"]))
			// An include's literal loop gives its loop_var only those
			// items, checked as values; any other loop sets it as the play
			// runs (rescan 58).
			litInclude := false
			if mod, _ := taskModule(t); scalar(lc["loop_var"]) != "" && t["with_items"] == nil {
				switch mod[strings.LastIndex(mod, ".")+1:] {
				case "include_role", "include_tasks":
					if l := deref(t["loop"]); l != nil && l.Kind == yaml.SequenceNode && !hasJinja(l) {
						litInclude = true
						for _, it := range l.Content {
							bindAs(scalar(lc["loop_var"]), it, 0)
						}
					}
				}
			}
			for _, k := range []string{"loop_var", "index_var"} {
				if x := scalar(lc[k]); x != "" && (k != "loop_var" || !litInclude) {
					runtime[x] = true
				}
			}
			if t["hosts"] == nil && t["import_playbook"] == nil {
				freeTextReadsTo(t, map[bareNode]bool{}, add, drop)
				structuredReads(t, sr)
				mod, args := taskModule(t)
				short := mod[strings.LastIndex(mod, ".")+1:]
				switch short {
				case "add_host", "group_by":
					hostChange = true
				case "include_vars":
					if x := scalar(args["name"]); x != "" {
						runtime[x] = true
					}
				}
				// An include's apply is a block over what it includes.
				if ap := mapping(deref(args["apply"])); len(ap) > 0 {
					freeKeywordReadsTo(ap, map[bareNode]bool{}, add, drop)
					bind(ap["vars"])
					for _, kv := range pairs(deref(ap["vars"])) {
						runtime[kv[0].Value] = true
					}
					twins(ap)
				}
				if setsVars[short] {
					for k, a := range args {
						bind(a) // set_stats's data, include_role's vars
						bindOne(k, a)
					}
				}
				// include_vars into a connection var's name: what the file
				// holds is its value, which the scan doesn't tie.
				if short == "include_vars" {
					if nm := scalar(args["name"]); strings.HasPrefix(nm, "ansible_") && !connectionAllowed[nm] || jinjaIn(nm) {
						add("*")
					}
				}
			} else {
				for _, e := range seq(deref(t["roles"])) {
					bind(e) // a role entry's parameters
					bind(mapping(deref(e))["vars"])
					twins(mapping(deref(e)))
				}
				for _, e := range seq(deref(t["vars_prompt"])) {
					if m := mapping(deref(e)); m["default"] != nil {
						bindOne(scalar(m["name"]), m["default"])
					}
				}
				// A play's keywords, and each role entry's, as a task's
				// (#2220 rescan 55).
				freeKeywordReadsTo(t, map[bareNode]bool{}, add, drop)
				for _, e := range seq(deref(t["roles"])) {
					freeKeywordReadsTo(mapping(deref(e)), map[bareNode]bool{}, add, drop)
				}
			}
			for _, k := range []string{"block", "rescue", "always", "tasks", "pre_tasks", "post_tasks", "handlers"} {
				tasks(seq(deref(t[k])))
			}
		}
	}
	total := 0
	err := fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			why = unreadable(root, p, d, err)
			return err
		case p == ".git" && d.IsDir():
			return fs.SkipDir // as noLogAnywhere: Ansible reads nothing there
		case d.IsDir():
			return nil
		}
		f, err := convert.OpenRegular(root, p)
		if err != nil {
			why = unreadable(root, p, d, err)
			return err
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, maxGateFile+1))
		if total += len(b); err != nil || len(b) > maxSignalFile || total > maxSignalBytes {
			tripped = true
			return fs.SkipAll
		}
		dec := yaml.NewDecoder(bytes.NewReader(b))
		for !tripped {
			n := &yaml.Node{}
			if dec.Decode(n) != nil {
				return nil // a template or a binary: noLogAnywhere reads it
			}
			if n.Kind == yaml.DocumentNode && len(n.Content) > 0 {
				n = n.Content[0]
			}
			walked = map[*yaml.Node]bool{} // so no node outlives its document
			// A key that's an alias, or a list or a map, binds a name the
			// scan doesn't read as written: withhold every value (rescan
			// 61).
			// An alias as a key, in any file the scan binds from, whatever
			// its path or extension (rescan 62): Ansible binds the anchor's
			// value, the scan its name. A list or a map as a key, which a
			// template decoded as YAML can give, trips a vars-like file.
			if aliasKey(n, map[*yaml.Node]bool{}) || varsLike(p) && oddKey(n, map[*yaml.Node]bool{}) {
				tripped = true
			}
			if n.Kind == yaml.SequenceNode {
				tasks(n.Content)
			} else {
				bind(n) // a vars file, defaults, group_vars
			}
			// A lookup anywhere, a var's value too.
			scalarsIn(n, func(s string) { lookupReads(s, add) })
			// A YAML inventory, Ansible's when ansible.cfg or a -i names it.
			for _, v := range mapping(n) {
				if g := mapping(deref(v)); g["hosts"] != nil || g["children"] != nil {
					tripped = true
				}
			}
		}
		return nil
	})
	// A structured argument stays one only if every name it reads is
	// bound in the tree and set by nothing at run time, and every value
	// it's bound to, through every name that value reads in turn, is plain
	// references in the argument's shape, a list or a map only where the
	// argument takes one. Otherwise every name the argument reads is free
	// text. Per class of shape, the names a bad value reaches are found
	// once, back along what each value reads, then dropped (#2220 rescans
	// 56, 57).
	readers := map[string][]string{}
	var unplain []string
	for x, vs := range vals {
		plain := true
		for _, v := range vs {
			if !plainRefs(&yaml.Node{Kind: yaml.ScalarNode, Value: v}) {
				plain = false
			}
			for _, sp := range jinjaSpans(v) {
				head, rest := spanRefs(v[sp[0]:sp[1]])
				for _, y := range append([]ref{head}, rest...) {
					if y.root != "" {
						readers[refName(y)] = append(readers[refName(y)], x)
					}
				}
			}
		}
		if root, _, _ := splitName(x); !plain || runtime[root] {
			unplain = append(unplain, x)
		}
	}
	// A name read that nothing binds, or that the run sets, can't be
	// resolved; a value that is one name stands for what it holds, a
	// list or a map too.
	for y := range readers {
		if root, _, _ := splitName(y); !ok(vals, y) || runtime[root] {
			unplain = append(unplain, y)
		}
	}
	// A value that is one span stands for what it reads: a list or a map
	// it reads makes it one too (rescan 58), spread back along a worklist.
	spanReaders := map[string][]string{}
	for x, vs := range vals {
		for _, v := range vs {
			sp := jinjaSpans(v)
			if len(sp) != 1 || sp[0][0] != 0 || sp[0][1] != len(v) {
				continue
			}
			head, rest := spanRefs(v)
			for _, y := range append([]ref{head}, rest...) {
				if y.root != "" {
					spanReaders[refName(y)] = append(spanReaders[refName(y)], x)
					if y.field != "" {
						spanReaders[y.root] = append(spanReaders[y.root], x)
					}
				}
			}
		}
	}
	spread := func(set map[string]bool) {
		var q []string
		for x := range set {
			q = append(q, x)
		}
		for ; len(q) > 0; q = q[1:] {
			for _, x := range spanReaders[q[0]] {
				if !set[x] {
					set[x] = true
					q = append(q, x)
				}
			}
		}
	}
	spread(composite)
	spread(listy)
	spread(nested)
	// A value of text and spans that reads a list or a map holds its
	// text, as "pre{{ us }}" does: free text wherever it's read (rescan
	// 59); and a list whose item reads one nests it.
	for x, vs := range vals {
		for _, v := range vs {
			sp := jinjaSpans(v)
			whole := len(sp) == 1 && sp[0][0] == 0 && sp[0][1] == len(v)
			for _, s := range sp {
				head, rest := spanRefs(v[s[0]:s[1]])
				for _, y := range append([]ref{head}, rest...) {
					if y.root == "" || !composite[refName(y)] && !composite[y.root] {
						continue
					}
					if !whole {
						unplain = append(unplain, x)
					}
					if root, sep, _ := splitName(x); sep == itemsTag {
						nested[root] = true
					}
				}
			}
		}
	}
	// terminals are the names an alias chain from root ends at, those
	// with a value of their own, worked out once per root (rescan 59,
	// D12); bad is whether one of them is bound as a string that only
	// part stands for a name, whose fields can't be read.
	type chain struct {
		names      []string
		bad, cycle bool
	}
	chains := map[string]chain{}
	inProgress := map[string]bool{}
	kept := 0
	const maxKept = 1 << 20
	// terminals of root: its own name if it has a value of its own, and
	// those of every name it stands for, each worked out once over the
	// alias graph (rescan 60, D13); a cycle is bad, as Ansible can't
	// resolve one either.
	var terminals func(root string) chain
	terminals = func(root string) chain {
		if c, ok := chains[root]; ok {
			return c
		}
		if inProgress[root] {
			return chain{bad: true, cycle: true}
		}
		inProgress[root] = true
		if worked != nil {
			worked(1)
		}
		var c chain
		if _, bound := vals[root]; !bound || runtime[root] || noAlias[root] {
			c.bad = true // a name nothing binds, the run sets or a string only part names
		}
		seen := map[string]bool{}
		if ownComp[root] {
			c.names, seen[root] = append(c.names, root), true
		}
		for _, a := range aliases[root] {
			t := terminals(a)
			c.bad, c.cycle = c.bad || t.bad, c.cycle || t.cycle
			for _, n := range t.names {
				if !seen[n] {
					seen[n] = true
					c.names = append(c.names, n)
				}
			}
		}
		// Past a cap on the names kept across every chain, fail closed
		// (rescan 61, D15): a chain whose every link has a value of its
		// own would keep the rest of it at each link.
		if kept += len(c.names); kept > maxKept {
			c.bad, c.names = true, nil
		}
		delete(inProgress, root)
		chains[root] = c
		return c
	}
	// resolves reports whether check c holds: its name bound and set by
	// nothing at run time, its values good in the class b was worked out
	// for, a list or a map only where it may stand. A list goes only, a
	// list of plain values, where the argument takes one and is that one
	// name (rescan 59); no field of a list is read but by a loop. A
	// field no binding has is the root's, read whole (rescan 58); a name
	// that only stands for others gives what its chain ends at holds.
	// memo is the class's word on each check, false while it's being
	// worked out, so a cycle fails; past its cap every check fails.
	type memoKey struct {
		name                    string
		listOK, rootOnly, exact bool
	}
	const memoCap = 1 << 20
	var resolves func(c nameCheck, b map[string]bool, memo map[memoKey]bool) bool
	resolves = func(c nameCheck, b map[string]bool, memo map[memoKey]bool) bool {
		key := memoKey(c)
		if r, ok := memo[key]; ok {
			return r
		}
		if len(memo) > memoCap {
			return false // too many to work out: withhold
		}
		memo[key] = false
		r := func() bool {
			root, sep, suffix := splitName(c.name)
			sub := sep != "" // a field, the items, the keys or the values
			// A field Jinja or YAML could read as a number or a bool, as
			// x.1 or x.true: the root read whole (rescan 61).
			if (sep == "." || sep == fieldTag) && numericField(strings.SplitN(suffix, ".", 2)[0]) {
				if sep == fieldTag {
					return resolves(nameCheck{root + itemsTag, c.listOK, false, c.exact}, b, memo)
				}
				return resolves(nameCheck{root, c.listOK, false, false}, b, memo)
			}
			_, isBound := vals[c.name]
			_, rootBound := vals[root]
			if runtime[root] || sub && !rootBound {
				return false
			}
			// No direct read of a list's field: Jinja reads x.0 as x[0].
			if sep == "." && listy[root] {
				return false
			}
			// A name that stands for others in a cycle holds nothing
			// Ansible can read (rescan 60).
			if !sub && len(aliases[root]) > 0 && terminals(root).cycle {
				return false
			}
			// A field of a name bound both as a string and as a list or a
			// map: free text (rescan 60).
			if sub && scalarBound[root] && ownComp[root] {
				return false
			}
			// A field or the items of a name bound as one string: only
			// what the names its chain ends at hold.
			if sub && scalarBound[root] {
				ch := terminals(root)
				if ch.bad {
					return false
				}
				for _, t := range ch.names {
					if t == root {
						continue
					}
					if !resolves(nameCheck{t + sep + suffix, c.listOK, c.rootOnly, c.exact}, b, memo) {
						return false
					}
				}
				if !isBound {
					return true // the names it stands for settle it
				}
			}
			switch {
			case !isBound && !sub:
				return false
			case !isBound && sep == itemsTag && composite[root] && !scalarBound[root] && !hasItems[root]:
				return true // an empty list or map: no item to read
			case !isBound:
				// No binding has this field: the root whole, as Jinja may
				// read a key 01 as 1.
				return resolves(nameCheck{root, c.listOK, false, false}, b, memo)
			case sep == fieldTag && notMaps[root]:
				return false // an item that isn't a map, a list or a name: its field isn't here
			case c.rootOnly:
				return true
			case b[c.name], !c.listOK && composite[c.name]:
				return false
			case c.listOK && composite[c.name] && sep == "":
				// Only a name bound itself to a literal list of plain
				// values, read as the argument's one {{ name }} (rescan
				// 60): no alias, map, nested list or list built of names.
				if !c.exact || !ownList[c.name] || notPlainList[c.name] || scalarBound[c.name] || mapy[c.name] || nested[c.name] {
					return false
				}
			case c.listOK && composite[c.name]:
				// A loop's item: only a literal list of plain values that
				// read no name, as the argument's one span (rescan 60);
				// never a map, a list of lists or maps, or one a name holds.
				if mapy[c.name] || nested[c.name] || !c.exact || scalarBound[c.name] || notPlainList[c.name] {
					return false
				}
			}
			return true
		}()
		memo[key] = r
		return r
	}
	byClass := map[string][]structRead{}
	for _, r := range sreads {
		c := shapeClass(r.mod, r.k)
		byClass[c] = append(byClass[c], r)
	}
	for _, rs := range byClass {
		mod, k := rs[0].mod, rs[0].k
		b := map[string]bool{}
		queue := append([]string(nil), unplain...)
		for _, x := range queue {
			b[x] = true
		}
		for x, vs := range vals {
			for _, v := range vs {
				if !shapeOK(mod, k, v) {
					if !b[x] {
						b[x] = true
						queue = append(queue, x)
					}
					break
				}
			}
		}
		for ; len(queue) > 0; queue = queue[1:] {
			for _, r := range readers[queue[0]] {
				if !b[r] {
					b[r] = true
					queue = append(queue, r)
				}
			}
		}
		memo := map[memoKey]bool{}
		for _, r := range rs {
			ok := true
			for _, c := range r.checks {
				if !resolves(c, b, memo) {
					ok = false
				}
			}
			if !ok {
				for _, x := range r.seeds {
					switch x {
					case "vars", "hostvars", "ansible_delegated_vars":
						add("*") // every name, as these hold them all
					default:
						add(x)
					}
				}
			}
		}
	}
	// With an add_host or a group_by, the inventory names free text reads
	// can hold what the tree gave them.
	if hostChange {
		for _, x := range dropped {
			switch x {
			case "inventory_hostname", "inventory_hostname_short", "groups", "group_names", "play_hosts":
				add(x)
			}
		}
	}
	return tripped || err != nil, why, reads
}

// hasJinja reports whether any scalar under n holds Jinja.
func hasJinja(n *yaml.Node) bool {
	j := false
	scalarsIn(n, func(s string) { j = j || jinjaIn(s) || strings.Contains(s, "{%") })
	return j
}

// The tags a synthetic name's suffix starts with, which no key can spell:
// a list's items, an item's field, a map's keys and values (rescan 59).
const (
	itemsTag = "\x00[]"
	fieldTag = "\x00."
	keyTag   = "\x00key"
	valueTag = "\x00value"
)

// splitName parts a checked name into its root, the separator before its
// suffix, a dot or a tag, and the rest.
func splitName(name string) (root, sep, suffix string) {
	i := strings.IndexAny(name, ".\x00")
	if i < 0 {
		return name, "", ""
	}
	root, rest := name[:i], name[i:]
	for _, t := range []string{itemsTag, keyTag, valueTag, fieldTag} {
		if strings.HasPrefix(rest, t) {
			return root, t, rest[len(t):]
		}
	}
	return root, ".", rest[1:]
}

// ok reports whether vals binds name.
func ok(vals map[string][]string, name string) bool {
	_, b := vals[name]
	return b
}

// pyKey is the value Python's YAML loader gives a plain map key, as text:
// 1, 01, 0x1, +1, 1.0, true and yes are all 1; 0, false, no and off 0.
func pyKey(k string) string {
	switch strings.ToLower(k) {
	case "true", "yes", "on", "y":
		return "1"
	case "false", "no", "off", "n":
		return "0"
	}
	if i, err := strconv.ParseInt(strings.ReplaceAll(k, "_", ""), 0, 64); err == nil {
		return strconv.FormatInt(i, 10)
	}
	if f, err := strconv.ParseFloat(k, 64); err == nil && f == math.Trunc(f) {
		return strconv.FormatInt(int64(f), 10)
	} else if err == nil {
		return strconv.FormatFloat(f, 'g', -1, 64)
	}
	return "s:" + k
}

// numericField reports whether field f of a read is one Jinja or YAML
// could take as a number or a bool, so which key it reads isn't sure.
func numericField(f string) bool {
	return !strings.HasPrefix(pyKey(f), "s:")
}

// oddKey reports whether a mapping under n has a key that isn't a plain
// scalar: an alias, a list or a map.
func oddKey(n *yaml.Node, seen map[*yaml.Node]bool) bool {
	if n == nil || seen[n] {
		return false
	}
	seen[n] = true
	if n.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(n.Content); i += 2 {
			if k := n.Content[i]; k.Kind != yaml.ScalarNode {
				return true
			}
		}
	}
	if n.Kind == yaml.AliasNode {
		return oddKey(n.Alias, seen)
	}
	for _, c := range n.Content {
		if oddKey(c, seen) {
			return true
		}
	}
	return false
}

// varsLike reports whether path p is a file Ansible could read as YAML
// vars or tasks: not a template's or a file's, and named .yml, .yaml,
// .json or with no extension.
func varsLike(p string) bool {
	for _, d := range strings.Split(path.Dir(p), "/") {
		if d == "templates" || d == "files" {
			return false
		}
	}
	switch path.Ext(p) {
	case ".yml", ".yaml", ".json", "":
		return true
	}
	return false
}

// aliasKey reports whether a mapping under n has an alias for a key.
func aliasKey(n *yaml.Node, seen map[*yaml.Node]bool) bool {
	if n == nil || seen[n] {
		return false
	}
	seen[n] = true
	if n.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Kind == yaml.AliasNode {
				return true
			}
		}
	}
	if n.Kind == yaml.AliasNode {
		return aliasKey(n.Alias, seen)
	}
	for _, c := range n.Content {
		if aliasKey(c, seen) {
			return true
		}
	}
	return false
}
