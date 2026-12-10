// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package edit

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// FuzzApplyYAMLValue checks what must hold for any file and any edit: no
// panic; a result that is YAML and stays put when applied again; and,
// taking a key out, no word of its value left anywhere in the file.
// go test runs the seeds; go test -fuzz FuzzApplyYAMLValue looks further.
func FuzzApplyYAMLValue(f *testing.F) {
	for _, s := range []struct {
		in, key, value string
		absent         bool
	}{
		{"a: 1\nb: [x, 'y']\n", "b[1]", `"z"`, false},
		{"server:\n  port: 8080  # keep\n  tls: false\n", "server.host", `"h"`, false},
		{"db:\n  password: &pw 'pass\n!word'\ny: 1\n", "db", "", true},
		{"db: !!str\n  'pass\n!word'\ny: 1\n", "db", "", true},
		{"db: [!!str 'pass]\n!word']\ny: 1\n", "db", "", true},
		{"x:\n  a: 1\n  db:\n    password: &pw 'pass\n  #word'\n# end\n\n  z: 1\n", "x.db", "", true},
		{"users:\n- name: a\n  db:\n    password: &pw 'pass\n# word'\n  # end\n\n- [b]\n", "users[0].db", "", true},
		{"l:\n- a: [!!str 'p #q']\n  b: 2\n", "l[0].a", "", true},
		{"l:\n- a: [x, # c\n  'p #q']\n  b: 2\n", "l[0].a", "", true},
		{"a: {k: [ &x 'p, ' ] , d: { 'q': r }}\n", "a.d", "", true},
		{"a: [!!str 'p #q']\n\n# keep me\n", "a", "[2]", false},
		{"l:\n  - x\n  # c\n# d\n\n  - {k: 1}\n", "l[1]", "false", false},
		{"a: {x: 1, # cx\n  y: 2} # cy\nb: 1\n", "a.y", "", true},
		{"b: 2\na: \"x\n#y\n# z\"\n", "a", "", true},
		{"users:\n- name: a\n  password: x\n-\n  name: b\n", "users[0].password", "", true},
		{"x:\n  b: 2\n     # d1\n# col0\n    # d2\n", "x.b", "", true},
		{"a: !<tag:yaml.org,2002:str> 'x'\nb: 1\n", "a", "", true},
		{"a: {\"k\":\"v]\"}\nb: 1\n", "a", "", true},
		{"a: >+\n  x\n\n# c\n\nb: 1\n", "a", "", true},
		{"a: {\"k\":\"x,\"}\n# \"note\" ]\nb: 1\n", "a", "5", false},
		// Block scalars: indentation digits, tags on their own line, # lines,
		// and merge-hidden values the decoded data doesn't show.
		{"DROPME:\n  x: override\n  <<:\n    x: |2\n         v\n      #SECRET\nnext: 1\n", "DROPME", "", true},
		{"top:\n  DROPME:\n    x: o\n    <<:\n      x: !!str\n        |+ \n       #T11t\n       ...\n         #C25c\n", "top.DROPME", "", true},
		{"m:\n  a: 1\n  q: |2\n      x\n    #text\nz: 1\n", "m.q", "", true},
		{"m:\n  q: !!str\n      |\n    #text\nz: 1\n", "m.new", "1", false},
		{"l:\n- q: |\n  # c\n- b\n", "l[0].q", "", true},
		{"a:\n  k: >4-\n        deep\n    #word\n  j: 1\n", "a.k", "", true},
		{"b: &base\n  s: |1\n    x\n   #hid\nc:\n  <<: *base\n  s: shown\n", "b", "", true},
		{"A: &base\n 00A00\nc:\n A: *base", "c", "0", true},
		{"A: {<<: {{}},0}", "0", "0", false},
		{"---", "a", "1", false},
		{"? a", "a.b", "1", false},
	} {
		f.Add(s.in, s.key, s.value, s.absent)
	}
	f.Fuzz(func(t *testing.T, in, key, value string, absent bool) {
		c := YAMLValue{Path: key, Value: value}
		if absent {
			c.State = Absent
		}
		if c.Validate() != nil {
			return
		}
		out, err := ApplyYAMLValue(in, c)
		if err != nil {
			return
		}
		if _, err := yamlDocs(out); err != nil {
			t.Fatalf("%q -> %q isn't YAML: %v", in, out, err)
		}
		if again, err := ApplyYAMLValue(out, c); err != nil || again != out {
			t.Fatalf("%q -> %q, then %q, %v", in, out, again, err)
		}
		if !absent || out == in {
			return
		}
		// The words written in the dropped key and its value; an alias's
		// value is written elsewhere and stays there.
		docs, err := yamlDocs(in)
		if err != nil || len(docs) != 1 || len(docs[0].Content) == 0 {
			return
		}
		steps, _ := (JSONValue{Path: key}).steps()
		n := docs[0].Content[0]
		for _, st := range steps {
			if n = child(n, st); n == nil {
				return
			}
		}
		for _, w := range words(n) {
			if strings.Count(in, w) == 1 && strings.Contains(out, w) {
				t.Fatalf("%q -> %q: %q from the dropped value is still there", in, out, w)
			}
		}
	})
}

// child is n's value at step st: the last key of that name, or the
// element at that index.
func child(n *yaml.Node, st jsonStep) *yaml.Node {
	switch {
	case st.index >= 0 && n.Kind == yaml.SequenceNode && st.index < len(n.Content):
		return n.Content[st.index]
	case st.index < 0 && n.Kind == yaml.MappingNode:
		var v *yaml.Node
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Value == st.key {
				v = n.Content[i+1]
			}
		}
		return v
	}
	return nil
}

// words are the words of four or more bytes in the scalars written in
// n, not following aliases.
func words(n *yaml.Node) []string {
	var out []string
	if n.Kind == yaml.ScalarNode {
		for _, w := range strings.Fields(n.Value) {
			if len(w) >= 4 {
				out = append(out, w)
			}
		}
	}
	for _, c := range n.Content {
		out = append(out, words(c)...)
	}
	return out
}
