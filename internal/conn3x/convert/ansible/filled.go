// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"regexp"
	"strings"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"gopkg.in/yaml.v3"
)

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
		names  []string
		mod, k string
	}
	var sreads []structRead
	sreadSeen := map[string]bool{}
	sr := func(names []string, mod, k string) {
		if key := mod + "\x00" + k + "\x00" + strings.Join(names, "\x00"); !sreadSeen[key] {
			sreadSeen[key] = true
			sreads = append(sreads, structRead{names, mod, k})
		}
	}
	vals, bound := map[string][]string{}, map[*yaml.Node]bool{}
	bindOne := func(k string, v *yaml.Node) {
		if _, ok := vals[k]; !ok {
			vals[k] = nil // bound, if only to an empty list
		}
		scalarsIn(v, func(s string) { vals[k] = append(vals[k], s) })
		// A loop over it reads its items' fields, or its keys and values.
		field := func(f string, n *yaml.Node) {
			if _, ok := vals[k+"."+f]; !ok {
				vals[k+"."+f] = nil
			}
			scalarsIn(n, func(s string) { vals[k+"."+f] = append(vals[k+"."+f], s) })
		}
		switch n := deref(v); {
		case n == nil:
		case n.Kind == yaml.SequenceNode:
			for _, it := range n.Content {
				for _, kv := range pairs(deref(it)) {
					field(kv[0].Value, kv[1])
				}
			}
		case n.Kind == yaml.MappingNode:
			for _, kv := range pairs(n) {
				field("key", kv[0])
				field("value", kv[1])
			}
		}
		connectionVar(k, v, add, sr) // a connection var bound anywhere
	}
	bind := func(n *yaml.Node) {
		if n = deref(n); n == nil || bound[n] {
			return // plays that alias one vars map bind it once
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
			if t["hosts"] == nil && t["import_playbook"] == nil {
				freeTextReads(t, map[bareNode]bool{}, add)
				structuredReads(t, sr)
				mod, args := taskModule(t)
				short := mod[strings.LastIndex(mod, ".")+1:]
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
				freeKeywordReads(t, map[bareNode]bool{}, add)
				for _, e := range seq(deref(t["roles"])) {
					freeKeywordReads(mapping(deref(e)), map[bareNode]bool{}, add)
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
	// bound in the tree, and every value it's bound to, through every name
	// that value reads in turn, is plain references in the argument's
	// shape. Otherwise every name the argument reads is free text. Per
	// class of shape, the names a bad value reaches are found once, back
	// along what each value reads, then dropped (#2220 rescan 56).
	readers := map[string][]string{}
	var unplain []string
	for x, vs := range vals {
		plain := true
		for _, v := range vs {
			if !plainRefs(&yaml.Node{Kind: yaml.ScalarNode, Value: v}) {
				plain = false
			}
			for _, y := range plainRoots(v) {
				readers[y] = append(readers[y], x)
			}
		}
		if !plain {
			unplain = append(unplain, x)
		}
	}
	// A name read that nothing binds can't be resolved.
	for y := range readers {
		if _, ok := vals[y]; !ok && y != "omit" {
			unplain = append(unplain, y)
		}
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
		for _, r := range rs {
			ok := true
			for _, x := range r.names {
				if _, bound := vals[x]; x != "omit" && (!bound || b[x]) {
					ok = false
				}
			}
			if !ok {
				for _, x := range r.names {
					add(x)
				}
			}
		}
	}
	return tripped || err != nil, why, reads
}
