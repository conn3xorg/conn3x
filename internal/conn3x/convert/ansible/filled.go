// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"bytes"
	"io"
	"io/fs"
	"os"
	"regexp"
	"strings"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"gopkg.in/yaml.v3"
)

// filledMark is a key of the union a conversion withholds where a value
// filled in anywhere in the tree trips the gate: a review echo then
// leaves out the arguments of every task with Jinja (#2220 rescan 49).
const filledMark = "\x00filled"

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

var (
	freeKV = regexp.MustCompile(`(?:^|\s)([A-Za-z_][A-Za-z0-9_]*)=(?:"([^"]*)"|'([^']*)'|(\S+))`)
)

// maxFills bounds the values a name gets as one filled in from another is
// filled in turn; past it the check trips.
const maxFills = 4096

// knownValues is every value the tree could give a name: each key of a
// mapping anywhere, a play's or a role entry's vars, a role's defaults, a
// role call's parameters, a set_fact's, with every scalar under it, keys
// too; a free form's name=value; and a loop's variable, with every
// scalar its loop lists. A value with Jinja is filled in from the others
// too, a few rounds deep, so tgt: "{{ cred }}@h" holds cred's value. ok
// is false when that grows past maxFills.
func knownValues(docs []*yaml.Node) (known map[string][]string, ok bool) {
	sets := map[string]map[string]bool{}
	add := func(k, v string) {
		if v == "" {
			return
		}
		if sets[k] == nil {
			sets[k] = map[string]bool{}
		}
		sets[k][v] = true
	}
	var leaves func(n *yaml.Node, seen map[*yaml.Node]bool, f func(string))
	leaves = func(n *yaml.Node, seen map[*yaml.Node]bool, f func(string)) {
		if n == nil || seen[n] {
			return
		}
		seen[n] = true
		if n.Kind == yaml.AliasNode {
			leaves(n.Alias, seen, f)
			return
		}
		if n.Kind == yaml.ScalarNode {
			f(n.Value)
		}
		for _, c := range n.Content {
			leaves(c, seen, f)
		}
	}
	var walk func(n *yaml.Node, seen map[*yaml.Node]bool)
	walk = func(n *yaml.Node, seen map[*yaml.Node]bool) {
		if n == nil || seen[n] {
			return
		}
		seen[n] = true
		switch n.Kind {
		case yaml.AliasNode:
			walk(n.Alias, seen)
			return
		case yaml.ScalarNode:
			for _, m := range freeKV.FindAllStringSubmatch(n.Value, -1) {
				add(m[1], m[2]+m[3]+m[4])
			}
		case yaml.MappingNode:
			m := mapping(n)
			loopVar := firstOf(scalar(mapping(deref(m["loop_control"]))["loop_var"]), "item")
			for i := 0; i+1 < len(n.Content); i += 2 {
				k := n.Content[i].Value
				f := func(v string) { add(k, v) }
				if k == "loop" || strings.HasPrefix(k, "with_") {
					f = func(v string) { add(loopVar, v) }
				}
				leaves(n.Content[i+1], map[*yaml.Node]bool{}, f)
			}
		}
		for _, c := range n.Content {
			walk(c, seen)
		}
	}
	seen := map[*yaml.Node]bool{}
	for _, d := range docs {
		walk(d, seen)
	}
	known = map[string][]string{}
	flat := func() {
		for k, vs := range sets {
			known[k] = known[k][:0]
			for v := range vs {
				known[k] = append(known[k], v)
			}
		}
	}
	flat()
	for round := 0; round < 3; round++ {
		grew := false
		for k, vs := range known {
			for _, v := range vs {
				if !jinjaIn(v) {
					continue
				}
				for _, f := range fills(v, known) {
					if !sets[k][f] {
						sets[k][f] = true
						grew = true
					}
				}
				if len(sets[k]) > maxFills {
					return nil, false
				}
			}
		}
		if !grew {
			break
		}
		flat()
	}
	return known, true
}

// fills is s with one Jinja span at a time filled in with each value any
// name it mentions could have, the other spans one word each: so a loop
// item's field, item.0, item.value, a nested key, cred ~ ” or .get()
// each read every value the name could hold.
func fills(s string, known map[string][]string) []string {
	spans := jinjaSpans(s)
	var out []string
	for i, sp := range spans {
		seen := map[string]bool{}
		for _, id := range jinjaWord.FindAllString(s[sp[0]:sp[1]], -1) {
			for _, v := range known[id] {
				if seen[v] {
					continue
				}
				seen[v] = true
				var b strings.Builder
				last := 0
				for j, o := range spans {
					b.WriteString(s[last:o[0]])
					if j == i {
						b.WriteString(v)
					} else {
						b.WriteString("J1nja")
					}
					last = o[1]
				}
				b.WriteString(s[last:])
				out = append(out, b.String())
			}
		}
	}
	return out
}

// filledAnywhere reports whether any text in any YAML file under root, a
// task's in a block, an include, a file nothing includes or a role
// another calls alike, trips the gate with the values knownValues finds
// filled in, or can't be checked. The gate in front of each step sees
// only the task it's on, with the play's vars and the role's defaults;
// this reads every task the converter could reach, whatever path reaches
// it (#2220 rescan 49).
func filledAnywhere(root *os.Root) bool {
	var docs []*yaml.Node
	err := fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case isGit(d.Name()) && d.IsDir():
			return fs.SkipDir
		case d.IsDir():
			return nil
		}
		f, err := convert.OpenRegular(root, p)
		if err != nil {
			return err
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, maxGateFile+1))
		if err != nil || len(b) > maxGateFile {
			return fs.ErrInvalid
		}
		dec := yaml.NewDecoder(bytes.NewReader(b))
		for {
			n := &yaml.Node{}
			if dec.Decode(n) != nil {
				return nil // a template or a binary: noLogAnywhere reads it
			}
			docs = append(docs, n)
		}
	})
	if err != nil {
		return true
	}
	known, ok := knownValues(docs)
	if !ok {
		return true
	}
	tripped := false
	seen := map[*yaml.Node]bool{}
	var walk func(n *yaml.Node)
	walk = func(n *yaml.Node) {
		if tripped || n == nil || seen[n] {
			return
		}
		seen[n] = true
		if n.Kind == yaml.ScalarNode && jinjaIn(n.Value) {
			tripped = textGate(fills(n.Value, known)) != ""
		}
		for _, c := range n.Content {
			walk(c)
		}
	}
	for _, d := range docs {
		walk(d)
	}
	return tripped
}
