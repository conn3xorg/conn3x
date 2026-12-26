// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Roles often name a value once and use it in several tasks:
//
//	- set_fact:
//	    certbot_script: "{{ certbot_dir }}/certbot-auto"
//
// When the value is text with only role defaults in braces, and the role
// sets the name nowhere else, it's the same as writing that text wherever
// the name is used. So the converter does just that: render expands it in
// place, and the default inside it is held to the same rules as if the task
// had named it, paths and validations included.

// plainFactValue is text with only {{ name }} references in braces.
var plainFactValue = regexp.MustCompile(`^(?:[^{}]|\{\{\s*[A-Za-z_][A-Za-z0-9_]*\s*\}\})*$`)

// plainFacts finds the set_fact values the converter can expand where
// they're used: by name, the value's text.
func (c *converter) plainFacts() map[string]string {
	r := c.role
	candidates, count := map[string]string{}, map[string]int{}
	registered := map[string]bool{}
	files := c.glob("tasks", "*")
	sort.Strings(files)
	for _, f := range files {
		if ext := filepath.Ext(f); ext != ".yml" && ext != ".yaml" {
			continue
		}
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
					registered[reg] = true
				}
				for _, k := range []string{"block", "rescue", "always"} {
					walk(m[k])
				}
				sf := firstNode(m["set_fact"], m["ansible.builtin.set_fact"])
				if sf == nil {
					continue
				}
				plain := sf.Kind == yaml.MappingNode
				for k := range m {
					if k != "name" && k != "tags" && k != "set_fact" && k != "ansible.builtin.set_fact" {
						plain = false // a when, a loop: the value isn't the same everywhere
					}
				}
				for _, kv := range pairs(sf) {
					x := kv[0].Value
					count[x]++
					// A bare yes or true is a bool, which Ansible prints as True.
					if _, isBool := yamlBool(kv[1]); plain && kv[1].Kind == yaml.ScalarNode && !isBool {
						candidates[x] = kv[1].Value
					}
				}
			}
		}
		walk(doc.Content[0])
	}
	facts := map[string]string{}
	for x, v := range candidates {
		if count[x] != 1 || registered[x] || reserved[x] || !identifier.MatchString(x) || r.defaults[x] != nil || len(r.varFiles[x]) > 0 || r.secretVia[x] || !plainFactValue.MatchString(v) {
			continue
		}
		if _, isDefault := r.defaultOf[x]; isDefault {
			continue
		}
		facts[x] = v
	}
	// Every name in a value must be a role default that prints as Ansible
	// prints it, or another fact kept here. Drop the rest until it settles.
	for changed := true; changed; {
		changed = false
		for x, v := range facts {
			for _, m := range jinja.FindAllStringSubmatch(v, -1) {
				d := r.defaults[m[1]]
				_, isFact := facts[m[1]]
				if (d == nil || d.boolean) && !isFact || m[1] == x {
					delete(facts, x)
					changed = true
					break
				}
			}
		}
	}
	return facts
}

// expandFacts writes each plain fact's text in place of its name, so render
// sees only role defaults and literal text. ok is false once the text grows
// past maxDefaultBytes: a fact can name every later one, so each pass could
// multiply it (#2388). Growth past smallFactBytes also counts toward
// maxDefaultBytes across all the role's readers, failed tries included, as
// each reader paid for it again (#2397); smaller growth neither counts nor
// stops, so another fact's spend never blocks a small one.
func (r *role) expandFacts(s string) (_ string, ok bool) {
	if r == nil || len(r.facts) == 0 {
		return s, true
	}
	// How much a text grows hangs only on the facts it names, in order,
	// and on how long their tags are, a longer tag growing it by less; and
	// once one fails the budget is spent for good. So a text that names
	// the same facts in tags short enough fails again: say so at once
	// (#2397). Braces around a fact's tag could pair up with what it fills
	// in, as {{ {{ a }} }} does, so such a text is known only by itself,
	// whatever its tags (#2402).
	var key strings.Builder
	tags := 0
	for _, m := range jinja.FindAllString(s, -1) {
		n := jinja.FindStringSubmatch(m)[1]
		if _, ok := r.facts[n]; ok {
			key.WriteString(n + "\x00")
			tags += len(m)
		}
	}
	if r.bracesAroundFact(s) {
		key.Reset()
		key.WriteString("\x01" + s)
		tags = 0
	}
	if tags < r.factFailed[key.String()] {
		return "", false
	}
	room, in := min(maxDefaultBytes, max(maxDefaultBytes-r.factBytes, smallFactBytes)), len(s)
	// paid is the length of the text's own tags written over so far.
	paid := 0
	for i := 0; i < 8 && jinja.MatchString(s); i++ {
		size, over := len(s), false
		next := jinja.ReplaceAllStringFunc(s, func(m string) string {
			// Stop before writing what would take it past room.
			if v, ok := r.facts[jinja.FindStringSubmatch(m)[1]]; ok && !over {
				if i == 0 {
					paid += len(m)
				}
				grow := size + len(v) - len(m) - in
				if over = grow > room; !over {
					size += len(v) - len(m)
					return v
				}
				// A text naming the same facts grows, by here, by paid less
				// the length of its own tags more than this did, and a later
				// read has only what's left after a failure: it fails too
				// if its tags are shorter, in all, than what's recorded.
				if r.factFailed == nil {
					r.factFailed = map[string]int{}
				}
				k := key.String()
				r.factFailed[k] = max(r.factFailed[k], grow+paid-min(maxDefaultBytes, smallFactBytes))
			}
			return m
		})
		if over {
			r.factBytes = maxDefaultBytes
			return "", false
		}
		if next == s {
			break
		}
		s = next
	}
	if len(s)-in > smallFactBytes {
		r.factBytes += len(s) - in
	}
	return s, true
}

// bracesAroundFact reports whether a fact's tag in s sits between a {{ and
// the }} that closes it, if the first } after it is one, counting only the
// braces left once all the tags are taken out, as they would be if each
// filled in to nothing. Only there can what a fact fills in pair up with
// the text around it into a new tag: values hold no brace but their tags,
// and a tag left in place breaks a name. A filter's {{ svc | lower }}
// holds no fact's tag, so it doesn't count.
func (r *role) bracesAroundFact(s string) bool {
	// Walking s without its tags: open is where the first {{ since the last
	// } starts, closing where it was when a } came just before, and fact
	// where the last fact's tag starts.
	open, closing, fact, prev, prevAt, k := -1, -1, -1, byte(0), 0, 0
	for _, m := range append(jinja.FindAllStringSubmatchIndex(s, -1), []int{len(s), len(s), len(s), len(s)}) {
		for ; k < m[0]; k++ {
			switch c := s[k]; {
			case c == '}' && prev == '}':
				if closing >= 0 && fact > closing {
					return true
				}
				closing = -1
			case c == '}':
				closing, open = open, -1
			default:
				if c == '{' && prev == '{' && open < 0 {
					open = prevAt
				}
				closing = -1
			}
			prev, prevAt = s[k], k
		}
		if _, ok := r.facts[s[m[2]:m[3]]]; ok {
			fact = m[0]
		}
		k = m[1]
	}
	return false
}

// factTask reports whether node only sets plain facts, which render expands
// where they're used, and the names it sets.
func (r *role) factTask(node *yaml.Node) ([]string, bool) {
	if r == nil || len(r.facts) == 0 {
		return nil, false
	}
	m := mapping(node)
	sf := firstNode(m["set_fact"], m["ansible.builtin.set_fact"])
	if sf == nil || sf.Kind != yaml.MappingNode {
		return nil, false
	}
	_, when := m["when"]
	for k := range m {
		if k != "name" && k != "tags" && k != "set_fact" && k != "ansible.builtin.set_fact" && k != "when" {
			return nil, false
		}
	}
	var names []string
	for _, kv := range pairs(sf) {
		// A when here is the include's, which every reader shares.
		if v, ok := r.facts[kv[0].Value]; !ok || v != kv[1].Value || when && !r.factSameFile[kv[0].Value] {
			return nil, false
		}
		names = append(names, kv[0].Value)
	}
	return names, len(names) > 0
}
