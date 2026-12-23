// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// scanTokens is a fixture's files, with each var only structured
// arguments read, as /srv/{{ p }} does, given a value of its own, which
// the rule writes, and the secret tokens the structural rule must keep
// out: each one in a value free text reads, a command line's literal, a
// free-text-read var's value or a var that one reads in turn, or a loop
// item free text reads; all of them when free text reads a name built at
// run time.
func scanTokens(t *testing.T, files map[string]string, all []string, textFree map[string]bool) (map[string]string, []string) {
	t.Helper()
	defs := map[string][]string{}
	free := map[string]bool{}
	var secret []string
	var walk func(n *yaml.Node, seen map[*yaml.Node]bool)
	walk = func(n *yaml.Node, seen map[*yaml.Node]bool) {
		if n == nil || seen[n] {
			return
		}
		seen[n] = true
		if n.Kind == yaml.AliasNode {
			walk(n.Alias, seen)
			return
		}
		if n.Kind == yaml.MappingNode {
			m := mapping(n)
			for i := 0; i+1 < len(n.Content); i += 2 {
				k := n.Content[i].Value
				scalarsIn(n.Content[i+1], func(s string) { defs[k] = append(defs[k], s) })
			}
			mk := moduleKey(m)
			short := mk[strings.LastIndex(mk, ".")+1:]
			if _, ok := modules[short]; m["hosts"] == nil && (ok || bindsNames[short] || strings.Contains(mk, ".") || m["block"] != nil) {
				freeTextReads(m, map[bareNode]bool{}, func(x string) { free[x] = true })
				// What free text holds literally.
				mod, args := taskModule(m)
				for _, am := range argMaps(m, args) {
					for k, v := range am {
						if !structured(mod, k) {
							scalarsIn(v, func(s string) { secret = append(secret, s) })
						}
					}
				}
				loopVar := firstOf(scalar(mapping(deref(m["loop_control"]))["loop_var"]), "item")
				read := false
				freeTextReads(m, map[bareNode]bool{}, func(x string) { read = read || x == loopVar || x == "*" })
				for k, v := range m {
					if read && (k == "loop" || strings.HasPrefix(k, "with_")) {
						scalarsIn(v, func(s string) {
							secret = append(secret, s)
							freeNames(s, false, func(x string) { free[x] = true })
						})
					}
				}
			}
		}
		for _, c := range n.Content {
			walk(c, seen)
		}
	}
	for p, src := range files {
		if strings.Contains(p, "/templates/") {
			freeNames(src, false, func(x string) { free[x] = true })
			continue
		}
		dec := yaml.NewDecoder(strings.NewReader(src))
		for {
			var n yaml.Node
			if dec.Decode(&n) != nil {
				break
			}
			walk(&n, map[*yaml.Node]bool{})
		}
	}
	if free["*"] {
		return files, all
	}
	// What a free name's value reads is free too.
	for queue := mapKeys(free); len(queue) > 0; {
		n := queue[0]
		queue = queue[1:]
		for _, v := range defs[n] {
			secret = append(secret, v)
			freeNames(v, false, func(x string) {
				if !free[x] {
					free[x] = true
					queue = append(queue, x)
				}
			})
		}
	}
	if free["*"] {
		return files, all
	}
	// A var no free text reads gets a value of its own: no text either,
	// as textFreeNames reads it, independent of the converter's scan.
	for x := range textFree {
		free[x] = true
	}
	out := map[string]string{}
	for p, src := range files {
		out[p] = plainDef.ReplaceAllStringFunc(src, func(m string) string {
			sm := plainDef.FindStringSubmatch(m)
			if free[sm[2]] {
				return m
			}
			return sm[1] + sm[2] + ": " + strings.ReplaceAll(sm[3], "ZZS", "PLN")
		})
	}
	for x := range textFree {
		secret = append(secret, defs[x]...)
	}
	joined := strings.Join(secret, "\x00")
	var toks []string
	for _, tok := range all {
		if strings.Contains(joined, tok) {
			toks = append(toks, tok)
		}
	}
	return out, toks
}

// freeTokens is scanTokens, with the names the text alone shows free
// text reading added, so a read the converter's own scan misses still
// puts its tokens on the list (#2220 rescan 55, T-1).
func freeTokens(t *testing.T, files map[string]string, all []string) (map[string]string, []string) {
	t.Helper()
	free, vals := textFreeNames(files)
	if free["*"] {
		return files, all
	}
	out, toks := scanTokens(t, files, all, free)
	// And every token a free var's value, a loop item free text reads,
	// a vars_files name, a notify or a play's name holds, none of which
	// the rule writes.
	joined := strings.Join(vals, "\x00")
	have := map[string]bool{}
	for _, tok := range toks {
		have[tok] = true
	}
	for _, tok := range all {
		if !have[tok] && strings.Contains(joined, tok) {
			toks = append(toks, tok)
		}
	}
	return out, toks
}

// textFreeNames reads the fixture as text: each var, a key a value is
// set under, is free when its name is written anywhere but its own
// definition, a path as "/srv/{{ x }}" or "/opt/{{ x }}", or the value
// of a var nothing reads; and so is each name a free var's value names.
// item is free with it, so a loop's items are. "*" for a lookup, a
// query, vars[...] or hostvars, which could read any.
func textFreeNames(files map[string]string) (map[string]bool, []string) {
	defs := map[string][]string{}
	var text, names []string
	for p, src := range files {
		text = append(text, src)
		top := strings.Contains(p, "defaults/") || strings.Contains(p, "vars/")
		dec := yaml.NewDecoder(strings.NewReader(src))
		for {
			var n yaml.Node
			if dec.Decode(&n) != nil {
				break
			}
			// A var is a key of a vars file's top mapping, or of a vars:,
			// set_fact: or role entry's mapping; item is a loop's.
			var walk func(n *yaml.Node, varsHere bool, seen map[*yaml.Node]bool)
			walk = func(n *yaml.Node, varsHere bool, seen map[*yaml.Node]bool) {
				if n == nil || seen[n] {
					return
				}
				seen[n] = true
				switch n.Kind {
				case yaml.AliasNode:
					walk(n.Alias, varsHere, seen)
					return
				case yaml.DocumentNode:
					for _, c := range n.Content {
						walk(c, top, seen)
					}
					return
				case yaml.MappingNode:
					for i := 0; i+1 < len(n.Content); i += 2 {
						k := n.Content[i].Value
						var vals []string
						scalarsIn(n.Content[i+1], func(s string) { vals = append(vals, s) })
						if varsHere {
							defs[k] = append(defs[k], vals...)
						}
						m := mapping(n)
						if k == "loop" || strings.HasPrefix(k, "with_") {
							lv := firstOf(scalar(mapping(deref(m["loop_control"]))["loop_var"]), "item")
							defs[lv] = append(defs[lv], vals...)
						}
						if k == "vars_files" || k == "notify" || k == "listen" || k == "name" && m["hosts"] != nil {
							names = append(names, vals...)
						}
						walk(n.Content[i+1], k == "vars" || k == "set_fact" || k == "ansible.builtin.set_fact" || k == "roles", seen)
					}
					return
				case yaml.SequenceNode:
					for _, c := range n.Content {
						walk(c, varsHere, seen) // a role entry's params
					}
					return
				}
			}
			walk(&n, false, map[*yaml.Node]bool{})
		}
	}
	all := strings.Join(text, "\n")
	if regexp.MustCompile(`\b(?:lookup|query|q)\s*\(|\bvars\s*\[|\bhostvars\b`).MatchString(all) {
		return map[string]bool{"*": true}, nil
	}
	count := func(re, s string) int { return len(regexp.MustCompile(re).FindAllStringIndex(s, -1)) }
	// Where a name is read: a Jinja span, or a bare condition's line.
	reads := func(s string) string {
		parts := jinjaParts(s)
		parts = append(parts, regexp.MustCompile(`(?m)(?:when|until|changed_when|failed_when|that)\s*:.*$`).FindAllString(s, -1)...)
		return strings.Join(parts, "\n")
	}
	read := reads(all)
	unread := map[string]bool{}
	for k := range defs {
		if count(`\b`+regexp.QuoteMeta(k)+`\b`, read) == 0 {
			unread[k] = true
		}
	}
	free := map[string]bool{}
	for k := range defs {
		name := regexp.QuoteMeta(k)
		uses := count(`\b`+name+`\b`, read) - count(`"/(?:srv|opt)/\{\{-?\s*`+name+`\s*-?\}\}"`, all)
		for u := range unread {
			for _, v := range defs[u] {
				uses -= count(`\b`+name+`\b`, reads(v))
			}
		}
		if uses > 0 && !unread[k] {
			free[k] = true
		}
	}
	for queue := mapKeys(free); len(queue) > 0; {
		n := queue[0]
		queue = queue[1:]
		for _, v := range defs[n] {
			for _, m := range regexp.MustCompile(`[A-Za-z_]\w*`).FindAllString(strings.Join(jinjaParts(v), " "), -1) {
				if _, ok := defs[m]; ok && !free[m] {
					free[m] = true
					queue = append(queue, m)
				}
			}
		}
	}
	var vals []string
	for k := range free {
		vals = append(vals, defs[k]...)
	}
	return free, append(vals, names...)
}

// jinjaParts are the Jinja spans of s, by its braces alone.
func jinjaParts(s string) []string {
	return regexp.MustCompile(`\{\{.*?\}\}|\{%.*?%\}`).FindAllString(s, -1)
}

// plainDef is a var's definition on a line of its own, to a plain token.
var plainDef = regexp.MustCompile(`(?m)^(\s*(?:- )?)([A-Za-z_]\w*): ("?[^"\n{}]*ZZS[^"\n{}]*"?)$`)

func mapKeys(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
