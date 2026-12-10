// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package edit

import (
	"strings"
	"testing"
	"time"
)

func TestApplyYAMLValue(t *testing.T) {
	doc := "# k3s\nwrite-kubeconfig-mode: \"0644\"\ntls-san:\n  - old.example.com  # the API name\n  - 10.0.0.1\nserver:\n  port: 8080   # keep me\n  tls: false\n\n# the end\nlabels: {app: web, tier: 'front'}\n"
	zero, one, two, neg := 0, 1, 5, -1
	for _, c := range []struct {
		name string
		in   string
		c    YAMLValue
		want string
	}{
		{"replace a list element, comment kept", doc, YAMLValue{Path: "tls-san[0]", Value: `"k3s.example.com"`},
			strings.Replace(doc, "old.example.com  #", "k3s.example.com  #", 1)},
		{"replace a number beside a comment", doc, YAMLValue{Path: "server.port", Value: "9090"},
			strings.Replace(doc, "8080   #", "9090   #", 1)},
		{"equal however written", doc, YAMLValue{Path: "server.port", Value: "8080.0"}, doc},
		{"equal in hex", "a: 0x1F90\n", YAMLValue{Path: "a", Value: "8080"}, "a: 0x1F90\n"},
		{"a string stays a string", doc, YAMLValue{Path: "server.port", Value: `"8080"`},
			strings.Replace(doc, "8080   #", `"8080"   #`, 1)},
		{"double quotes kept", doc, YAMLValue{Path: "write-kubeconfig-mode", Value: `"0600"`},
			strings.Replace(doc, `"0644"`, `"0600"`, 1)},
		{"single quotes kept, in flow", doc, YAMLValue{Path: "labels.tier", Value: `"it's"`},
			strings.Replace(doc, "'front'", "'it''s'", 1)},
		{"flow plain scalar", doc, YAMLValue{Path: "labels.app", Value: `"api"`},
			strings.Replace(doc, "app: web", "app: api", 1)},
		{"flow value needing quotes", doc, YAMLValue{Path: "labels.app", Value: `"a, b"`},
			strings.Replace(doc, "app: web", `app: "a, b"`, 1)},
		{"add to a flow mapping", doc, YAMLValue{Path: "labels.env", Value: `"prod"`},
			strings.Replace(doc, "'front'}", "'front', env: prod}", 1)},
		{"replace a flow mapping", doc, YAMLValue{Path: "labels", Value: `{"b": [1, true, null], "a": "x"}`},
			strings.Replace(doc, "{app: web, tier: 'front'}", "{b: [1, true, null], a: x}", 1)},
		{"add a key, indented as its siblings", doc, YAMLValue{Path: "server.host", Value: `"0.0.0.0"`},
			strings.Replace(doc, "  tls: false\n", "  tls: false\n  host: 0.0.0.0\n", 1)},
		{"add a nested path at the top", doc, YAMLValue{Path: "log.level", Value: `"info"`},
			doc[:len(doc)-1] + "\nlog:\n  level: info\n"},
		{"add a list value", "a: 1\n", YAMLValue{Path: "b", Value: `["x", "y"]`}, "a: 1\nb: [x, \"y\"]\n"},
		{"set an empty value", "a:\nb: 2\n", YAMLValue{Path: "a", Value: "1"}, "a: 1\nb: 2\n"},
		{"drop a middle key, the comment above the next kept", doc, YAMLValue{Path: "server", State: Absent},
			strings.Replace(doc, "server:\n  port: 8080   # keep me\n  tls: false\n", "", 1)},
		{"drop a key under a list dash", "l:\n- a: 1\n  b: 2\n", YAMLValue{Path: "l[0].a", State: Absent}, "l:\n- b: 2\n"},
		{"drop the only key", "x:\n  a: 1\ny: 2\n", YAMLValue{Path: "x.a", State: Absent}, "x:\n  {}\ny: 2\n"},
		{"drop from a flow mapping", doc, YAMLValue{Path: "labels.app", State: Absent},
			strings.Replace(doc, "app: web, ", "", 1)},
		{"drop the last of a flow mapping", doc, YAMLValue{Path: "labels.tier", State: Absent},
			strings.Replace(doc, ", tier: 'front'", "", 1)},
		{"drop a key with a block scalar", "a: |\n  x\n  # not a comment\nb: 2\n", YAMLValue{Path: "a", State: Absent}, "b: 2\n"},
		{"absent and missing", doc, YAMLValue{Path: "nope.x", State: Absent}, doc},
		{"empty file", "", YAMLValue{Path: "a.b", Value: "true"}, "a:\n  b: true\n"},
		{"comments only", "# nothing yet", YAMLValue{Path: "a", Value: "1"}, "# nothing yet\na: 1\n"},
		{"CRLF", "a:\r\n  b: 1\r\nc: 2\r\n", YAMLValue{Path: "a.d", Value: "3"}, "a:\r\n  b: 1\r\n  d: 3\r\nc: 2\r\n"},
		{"no newline at the end", "a: 1\nb: 2", YAMLValue{Path: "c", Value: "3"}, "a: 1\nb: 2\nc: 3"},
		{"drop the last line, no newline at the end", "a: 1\nb: 2", YAMLValue{Path: "b", State: Absent}, "a: 1"},
		{"after a block scalar", "a: |\n  x\nb: 1\n", YAMLValue{Path: "c", Value: "2"}, "a: |\n  x\nb: 1\nc: 2\n"},
		{"newline in a value stays in the value", "a: 1\n", YAMLValue{Path: "a", Value: `"x\nevil: 1"`}, "a: \"x\\nevil: 1\"\n"},
		{"a value that looks like a key", "a: 1\n", YAMLValue{Path: "a", Value: `"b: c"`}, "a: \"b: c\"\n"},
		{"non-ASCII before the value", "ü: é\n", YAMLValue{Path: "ü", Value: `"ö"`}, "ü: ö\n"},
		{"a dash list at the key's column", "a:\n- 1\n- 2\nb: 3\n", YAMLValue{Path: "a[1]", Value: "5"}, "a:\n- 1\n- 5\nb: 3\n"},
		{"one document of several", "a: 1\n---\na: 1\n", YAMLValue{Path: "a", Value: "2", Document: &one}, "a: 1\n---\na: 2\n"},
		{"byte order mark kept", "\ufeffa: 1\nb: 2\n", YAMLValue{Path: "a", Value: "3"}, "\ufeffa: 3\nb: 2\n"},
		{"byte order mark kept, first key out", "\ufeffa: 1\nb: 2\n", YAMLValue{Path: "a", State: Absent}, "\ufeffb: 2\n"},
		{"a plain = is quoted", "a: 1\n", YAMLValue{Path: "a", Value: `"="`}, "a: \"=\"\n"},
		{"a << key is quoted", "a: 1\n", YAMLValue{Path: "<<", Value: "2"}, "a: 1\n\"<<\": 2\n"},
		{"an exponent YAML 1.1 reads as a float", "a: 1\n", YAMLValue{Path: "a", Value: "1e5"}, "a: 1.0e+5\n"},
		{"a negative exponent", "a: 1\n", YAMLValue{Path: "a", Value: "1.5E-7"}, "a: 1.5e-7\n"},
		{"a NaN elsewhere", "x: .nan\na: 1\n", YAMLValue{Path: "a", Value: "2"}, "x: .nan\na: 2\n"},
		{"fill an empty parent", "server:\nnext: 1\n", YAMLValue{Path: "server.port", Value: "80"}, "server:\n  port: 80\nnext: 1\n"},
		{"fill a ~ parent, comment kept", "server: ~  # off\n", YAMLValue{Path: "server.tls.port", Value: "80"}, "server:  # off\n  tls:\n    port: 80\n"},
		{"fill a null list element", "a: [~]\n", YAMLValue{Path: "a[0].k", Value: "1"}, "a: [{k: 1}]\n"},
		{"absent under a null", "server:\n", YAMLValue{Path: "server.port", State: Absent}, "server:\n"},
		{"drop a key under a list dash, the next key's comment kept", "l:\n- a: 1\n  # about b\n  b: 2\n", YAMLValue{Path: "l[0].a", State: Absent}, "l:\n- # about b\n  b: 2\n"},
		{"an apostrophe in a flow plain scalar", "a: {k: it's}\nb: 1\n", YAMLValue{Path: "a", Value: `{"k": "x"}`}, "a: {k: x}\nb: 1\n"},
		{"an empty flow value", "a: {k: }\n", YAMLValue{Path: "a.k", Value: "5"}, "a: {k: 5}\n"},
		{"yes is a string", "enabled: yes\n", YAMLValue{Path: "enabled", Value: `"yes"`}, "enabled: yes\n"},
		{"true replaces yes", "enabled: yes\n", YAMLValue{Path: "enabled", Value: "true"}, "enabled: true\n"},
		{"a lone ---", "---", YAMLValue{Path: "a", Value: "1"}, "---\na: 1\n"},
		{"a lone --- with a space", "--- ", YAMLValue{Path: "a", Value: "1"}, "--- \na: 1\n"},
		{"a lone --- with a comment", "--- # c", YAMLValue{Path: "a", Value: "1"}, "--- # c\na: 1\n"},
		{"a lone --- and a newline", "---\n", YAMLValue{Path: "a", Value: "1"}, "---\na: 1\n"},
		{"an empty document ended by ...", "---\n...\n", YAMLValue{Path: "a", Value: "1"}, "---\na: 1\n...\n"},
		{"an empty last document", "a: 1\n---", YAMLValue{Path: "a", Value: "1", Document: &one}, "a: 1\n---\na: 1\n"},
		{"an empty last document, CRLF", "---\r\n---", YAMLValue{Path: "a", Value: "1", Document: &one}, "---\r\n---\r\na: 1\r\n"},
		{"after a comment and ---", "# c\n---", YAMLValue{Path: "a.b", Value: "1"}, "# c\n---\na:\n  b: 1\n"},
		{"a ? in a flow list is quoted", "a: [1]\n", YAMLValue{Path: "a", Value: `["?x"]`}, "a: [\"?x\"]\n"},
		{"drop a quoted value running on to lines starting #", "b: 2\na: \"x\n#y\n# z\"\n", YAMLValue{Path: "a", State: Absent}, "b: 2\n"},
		{"add after a quoted value running on to lines starting #", "a: \"x\n#y\"\n", YAMLValue{Path: "b", Value: "2"}, "a: \"x\n#y\"\nb: 2\n"},
		{"drop a tagged quoted value running on", "a: !!str \"x\n#y\"\nb: 2\n", YAMLValue{Path: "a", State: Absent}, "b: 2\n"},
		{"drop a ! quoted value running on", "a: ! 'x\n#y\n# z'\nb: 2\n", YAMLValue{Path: "a", State: Absent}, "b: 2\n"},
		{"drop a mapping whose last value runs on", "a:\n  b: \"x\n#y\"\nc: 1\n", YAMLValue{Path: "a", State: Absent}, "c: 1\n"},
		{"drop a list whose last element runs on", "a:\n  - \"x\n#y\"\nc: 1\n", YAMLValue{Path: "a", State: Absent}, "c: 1\n"},
		{"drop a password running on", "a:\n  b: 'pass\n#word'\nc: 1\n", YAMLValue{Path: "a", State: Absent}, "c: 1\n"},
		{"drop a nested tagged value running on", "x:\n  a: !!str \"x\n#y\"\n  b: 1\nc: 2\n", YAMLValue{Path: "x.a", State: Absent}, "x:\n  b: 1\nc: 2\n"},
		{"drop a custom-tagged value running on, no newline at the end", "a: !t \"x\n#y\"", YAMLValue{Path: "a", State: Absent}, "{}"},
		{"a byte order mark alone", "\ufeff", YAMLValue{Path: "a", Value: "1"}, "\ufeffa: 1\n"},
		{"drop, a value running on to a line starting !", "db:\n  password: &pw 'pass\n!word'\ny: 1\n", YAMLValue{Path: "db", State: Absent}, "y: 1\n"},
		{"drop, a tag before a line break", "db: !!str\n  'pass\n!word'\ny: 1\n", YAMLValue{Path: "db", State: Absent}, "y: 1\n"},
		{"drop, a flow list running on", "db: [!!str 'pass]\n!word']\ny: 1\n", YAMLValue{Path: "db", State: Absent}, "y: 1\n"},
		{"drop, an anchored value with # lines", "x:\n  a: 1\n  db:\n    password: &pw 'pass\n  #word'\n# end\n\n  z: 1\n", YAMLValue{Path: "x.db", State: Absent}, "x:\n  a: 1\n# end\n\n  z: 1\n"},
		{"drop in a list entry, an anchored value with # lines", "users:\n- name: a\n  db:\n    password: &pw 'pass\n# word'\n  # end\n\n- [b]\n", YAMLValue{Path: "users[0].db", State: Absent}, "users:\n- name: a\n  # end\n\n- [b]\n"},
		{"drop, a tagged quoted item with # in a flow list", "l:\n- a: [!!str 'p #q']\n  b: 2\n", YAMLValue{Path: "l[0].a", State: Absent}, "l:\n- b: 2\n"},
		{"drop, an anchored quoted item with # in a flow list", "l:\n- a: [&x 'p #q']\n  b: 2\n", YAMLValue{Path: "l[0].a", State: Absent}, "l:\n- b: 2\n"},
		{"drop, a tagged quoted value with # in a flow mapping", "l:\n- a: {k: !!str 'p #q'}\n  b: 2\n", YAMLValue{Path: "l[0].a", State: Absent}, "l:\n- b: 2\n"},
		{"drop, a comment then a quoted item in a flow list", "l:\n- a: [x, # c\n  'p #q']\n  b: 2\n", YAMLValue{Path: "l[0].a", State: Absent}, "l:\n- b: 2\n"},
		{"drop after an anchored quoted item with a comma", "a: {k: [ &x 'p, ' ] , d: { 'q': r }}\n", YAMLValue{Path: "a.d", State: Absent}, "a: {k: [ &x 'p, ' ]}\n"},
		{"replace a tagged flow list, comments after kept", "a: [!!str 'p #q']\n\n# keep me\n", YAMLValue{Path: "a", Value: "[2]"}, "a: [2]\n\n# keep me\n"},
		{"a comment yaml.v3 drops is no reason to refuse", "l:\n  - x\n  # c\n# d\n\n  - {k: 1}\n", YAMLValue{Path: "l[1]", Value: "false"}, "l:\n  - x\n  # c\n# d\n\n  - false\n"},
		{"drop before a list dash alone", "users:\n- name: a\n  password: x\n-\n  name: b\n", YAMLValue{Path: "users[0].password", State: Absent}, "users:\n- name: a\n-\n  name: b\n"},
		{"drop before a list dash and a comment", "users:\n- name: a\n  password: x\n- # c\n  name: b\n", YAMLValue{Path: "users[0].password", State: Absent}, "users:\n- name: a\n- # c\n  name: b\n"},
		{"drop before a comment and a list dash alone", "users:\n- name: a\n  password: x\n# above\n-\n  name: b\n", YAMLValue{Path: "users[0].password", State: Absent}, "users:\n- name: a\n# above\n-\n  name: b\n"},
		{"drop before a nested list dash alone", "x:\n  users:\n  - name: a\n    password: x\n  -\n    name: b\n", YAMLValue{Path: "x.users[0].password", State: Absent}, "x:\n  users:\n  - name: a\n  -\n    name: b\n"},
		{"a deeper comment after the value stays", "a: 1\nb: 2\n  # deeper\n", YAMLValue{Path: "b", State: Absent}, "a: 1\n  # deeper\n"},
		{"comments after the only key stay", "x:\n  b: 2\n     # d1\n# col0\n    # d2\n", YAMLValue{Path: "x.b", State: Absent}, "x:\n  {}\n     # d1\n# col0\n    # d2\n"},
		{"a block scalar's # lines go with it", "a: |\n  x\n  # in the text\nb: 1\n", YAMLValue{Path: "a", State: Absent}, "b: 1\n"},
		{"drop a verbatim tag with a comma", "a: !<tag:yaml.org,2002:str> 'x'\nb: 1\n", YAMLValue{Path: "a", State: Absent}, "b: 1\n"},
		{"drop a verbatim tag in a flow list", "a: [!<tag:yaml.org,2002:str> 'x']\nb: 1\n", YAMLValue{Path: "a", State: Absent}, "b: 1\n"},
		{"drop compact JSON with a bracket in a string", "a: {\"k\":\"v]\"}\nb: 1\n", YAMLValue{Path: "a", State: Absent}, "b: 1\n"},
		{"drop before a %TAG directive", "a: 1\nb: 2\n...\n%TAG ! tag:example.com,2000:\n---\nc: 1\n", YAMLValue{Path: "b", State: Absent, Document: &zero}, "a: 1\n...\n%TAG ! tag:example.com,2000:\n---\nc: 1\n"},
		{"drop a >+ scalar before a comment", "a: >+\n  x\n\n# c\n\nb: 1\n", YAMLValue{Path: "a", State: Absent}, "\n# c\n\nb: 1\n"},
		{"drop compact JSON, a comment after kept", "a: {\"k\":\"x,\"}\n# \"note\" ]\nb: 1\n", YAMLValue{Path: "a", State: Absent}, "# \"note\" ]\nb: 1\n"},
		{"replace compact JSON, a comment after kept", "a: {\"k\":\"x,\"}\n# \"note\" ]\nb: 1\n", YAMLValue{Path: "a", Value: "5"}, "a: 5\n# \"note\" ]\nb: 1\n"},
		{"drop a merge-hidden |2 scalar with # lines", "DROPME:\n  x: override\n  <<:\n    x: |2\n         v\n      #SECRET\nnext: 1\n", YAMLValue{Path: "DROPME", State: Absent}, "next: 1\n"},
		{"drop a merge-hidden tagged |+ scalar on its own line", "top:\n  DROPME:\n    x: o\n    <<:\n      x: !!str\n        |+ \n       #T11t\n       ...\n         #C25c\n", YAMLValue{Path: "top.DROPME", State: Absent}, "top:\n  {}\n"},
		{"drop a |2 scalar whose first line is deeper", "m:\n  a: 1\n  q: |2\n      x\n    #text\nz: 1\n", YAMLValue{Path: "m.q", State: Absent}, "m:\n  a: 1\nz: 1\n"},
		{"drop a block scalar after a tag on its own line", "m:\n  q: !!str\n      |\n    #text\nz: 1\n", YAMLValue{Path: "m.q", State: Absent}, "m:\n  {}\nz: 1\n"},
		{"add after a block scalar after a tag on its own line", "m:\n  q: !!str\n      |\n    #text\nz: 1\n", YAMLValue{Path: "m.new", Value: "1"}, "m:\n  q: !!str\n      |\n    #text\n  new: 1\nz: 1\n"},
		{"drop an empty block scalar before a sibling", "l:\n- q: |\n  next: 1\n", YAMLValue{Path: "l[0].q", State: Absent}, "l:\n- next: 1\n"},
		{"drop an empty block scalar, the comment after kept", "l:\n- q: |\n  # c\n- b\n", YAMLValue{Path: "l[0].q", State: Absent}, "l:\n- {}\n  # c\n- b\n"},
		{"a document that isn't there, absent", "a: 1\n", YAMLValue{Path: "a", State: Absent, Document: &two}, "a: 1\n"},
	} {
		got, err := ApplyYAMLValue(c.in, c.c)
		if err != nil || got != c.want {
			t.Errorf("%s:\n got %q, %v\nwant %q", c.name, got, err, c.want)
		}
		if err == nil {
			again, err := ApplyYAMLValue(got, c.c)
			if again != got {
				t.Errorf("%s: not idempotent: %q, %v", c.name, again, err)
			}
		}
	}
	for name, in := range map[string]struct {
		in string
		c  YAMLValue
	}{
		"not JSON":                  {doc, YAMLValue{Path: "a", Value: "info"}},
		"bad path":                  {doc, YAMLValue{Path: "a..b", Value: "1"}},
		"index too far":             {doc, YAMLValue{Path: "tls-san[5]", Value: "1"}},
		"key on a list":             {doc, YAMLValue{Path: "tls-san.x", Value: "1"}},
		"drop an element":           {doc, YAMLValue{Path: "tls-san[0]", State: Absent}},
		"make a list":               {doc, YAMLValue{Path: "new[0]", Value: "1"}},
		"not YAML":                  {"a: [1\n", YAMLValue{Path: "a", Value: "1"}},
		"tab indentation":           {"a:\n\tb: 1\n", YAMLValue{Path: "a.b", Value: "2"}},
		"several documents":         {"a: 1\n---\na: 2\n", YAMLValue{Path: "a", Value: "3"}},
		"document not there":        {"a: 1\n", YAMLValue{Path: "a", Value: "3", Document: &two}},
		"negative document":         {"a: 1\n", YAMLValue{Path: "a", Value: "3", Document: &neg}},
		"under an anchor":           {"base: &b\n  x: 1\nother: *b\n", YAMLValue{Path: "base.x", Value: "2"}},
		"through an alias":          {"base: &b\n  x: 1\nother: *b\n", YAMLValue{Path: "other.x", Value: "2"}},
		"an anchored value":         {"a: &v 1\nb: *v\n", YAMLValue{Path: "a", Value: "2"}},
		"a merge key":               {"base: &b {x: 1}\nother:\n  <<: *b\n", YAMLValue{Path: "other.x", Value: "2"}},
		"block list to flow":        {doc, YAMLValue{Path: "tls-san", Value: `["a"]`}},
		"block mapping replace":     {doc, YAMLValue{Path: "server", Value: `{"port": 1}`}},
		"block scalar replace":      {"a: |\n  x\n", YAMLValue{Path: "a", Value: `"y"`}},
		"multi-line plain":          {"a: one\n  two\n", YAMLValue{Path: "a", Value: `"x"`}},
		"tagged value":              {"a: !!str 5\n", YAMLValue{Path: "a", Value: `"6"`}},
		"lone CR line breaks":       {"a: 1\rb: 2\r", YAMLValue{Path: "b", Value: "3"}},
		"U+2028 line break":         {"a: 1\u2028b: 2\n", YAMLValue{Path: "b", Value: "3"}},
		"a key that's a number":     {"1: a\nb: 2\n", YAMLValue{Path: "b", Value: "3"}},
		"an explicit ? key":         {"? a", YAMLValue{Path: "a", Value: "1"}},
		"an explicit ? key, deeper": {"? a", YAMLValue{Path: "a.b", Value: "1"}},
	} {
		if got, err := ApplyYAMLValue(in.in, in.c); err == nil {
			t.Errorf("%s passed: %q", name, got)
		}
	}
}

// A line between a dropped pair's end and the next node must be a
// comment: one whose removal changes data was part of a value.
func TestYAMLValueLeftovers(t *testing.T) {
	for in, ok := range map[string]bool{
		"db:\n  p: 'pass\n!word'\ny: 1\n":  false,
		"db:\n  p: 'pass\n#word'\ny: 1\n":  false,
		"db:\n  p: 1\n# a comment\ny: 1\n": true,
		"db:\n  p: 1\n\n---\ny: 1\n":       true,
	} {
		e := newYAMLEditor(in, YAMLValue{Path: "db", State: Absent})
		e.docs, _ = yamlDocs(in)
		if err := e.leftovers(1); (err == nil) != ok {
			t.Errorf("%q: %v", in, err)
		}
	}
}

// The check on the lines a drop leaves reads the file once, not once a
// line: 10,000 comments took minutes when it read it per line.
func TestYAMLValueManyCommentsAfterADrop(t *testing.T) {
	in := "a:\n  b: 1\n  c: 2\n" + strings.Repeat("# a comment line\n", 10000) + "d: 1\n"
	start := time.Now()
	got, err := ApplyYAMLValue(in, YAMLValue{Path: "a.c", State: Absent})
	if err != nil || got != strings.Replace(in, "  c: 2\n", "", 1) {
		t.Fatalf("got %d bytes, %v", len(got), err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("took %v", d)
	}
}

func BenchmarkYAMLValueDropBeforeComments(b *testing.B) {
	in := "a:\n  b: 1\n  c: 2\n" + strings.Repeat("# a comment line\n", 10000) + "d: 1\n"
	for b.Loop() {
		if _, err := ApplyYAMLValue(in, YAMLValue{Path: "a.c", State: Absent}); err != nil {
			b.Fatal(err)
		}
	}
}

// yaml.v3 panics decoding a mapping with a key that isn't a string and a
// << merge of one with a list or mapping for a key, anywhere in the file;
// every edit refuses instead.
func TestYAMLValueRefusesWhatYAMLV3PanicsOn(t *testing.T) {
	zero := 0
	for _, c := range []struct {
		in string
		c  YAMLValue
	}{
		{"A: {<<: {{}},0}", YAMLValue{Path: "0", Value: "0"}},
		{"b: 1\nA: {<<: {{}: 1}, 0: x}\n", YAMLValue{Path: "b", Value: "2"}},
		{"b: 1\nA: {<<: {{}: 1}, 0: x}\n", YAMLValue{Path: "b", State: Absent}},
		{"b: 1\nA: {<<: {{}: 1}, 0: x}\n", YAMLValue{Path: "new", Value: "1"}},
		{"b: 1\nA:\n  0: x\n  <<:\n    ? [k]\n    : 1\n", YAMLValue{Path: "b", Value: "2"}},
		{"b: 1\n---\nA: {<<: {[k]: 1}, 1: x}\n", YAMLValue{Path: "b", Value: "2", Document: &zero}},
	} {
		got, err := ApplyYAMLValue(c.in, c.c)
		if err == nil || got != "" || !strings.Contains(err.Error(), "can't read") {
			t.Errorf("%q %s: got %q, %v", c.in, c.c.Path, got, err)
		}
	}
}
