// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// freeTokens is a fixture's files, with each var only structured
// arguments read, as /srv/{{ p }} does, given a value of its own, which
// the rule writes, and the secret tokens the structural rule must keep
// out: each one in a value free text reads, a command line's literal, a
// free-text-read var's value or a var that one reads in turn, or a loop
// item free text reads; all of them when free text reads a name built at
// run time.
func freeTokens(t *testing.T, files map[string]string, all []string) (map[string]string, []string) {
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
	// A var no free text reads gets a value of its own.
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
	joined := strings.Join(secret, "\x00")
	var toks []string
	for _, tok := range all {
		if strings.Contains(joined, tok) {
			toks = append(toks, tok)
		}
	}
	return out, toks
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
