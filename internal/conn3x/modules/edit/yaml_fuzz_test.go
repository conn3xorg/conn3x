// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package edit

import (
	"strings"
	"testing"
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
		docs, err := decodeDocs(in)
		if err != nil || len(docs) != 1 {
			return
		}
		steps, _ := (JSONValue{Path: key}).steps()
		v, ok := getAny(docs[0], steps)
		if !ok {
			return
		}
		for _, w := range words(v) {
			if strings.Count(in, w) == 1 && strings.Contains(out, w) {
				t.Fatalf("%q -> %q: %q from the dropped value is still there", in, out, w)
			}
		}
	})
}

// words are the words of four or more bytes in v's strings and keys.
func words(v any) []string {
	var out []string
	add := func(s string) {
		for _, w := range strings.Fields(s) {
			if len(w) >= 4 {
				out = append(out, w)
			}
		}
	}
	switch x := v.(type) {
	case string:
		add(x)
	case []any:
		for _, e := range x {
			out = append(out, words(e)...)
		}
	case map[string]any:
		for k, e := range x {
			add(k)
			out = append(out, words(e)...)
		}
	}
	return out
}
