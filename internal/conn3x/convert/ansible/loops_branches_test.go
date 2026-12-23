// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"

	"github.com/zclconf/go-cty/cty"
)

func TestLiteralLoop(t *testing.T) {
	for src, want := range map[string]string{
		"[a, a]":       "can't prove are distinct plain values",
		"'{{ list }}'": "uses a loop over a variable",
		"[{a: 1}]":     "loops over items with fields",
		// The same length around the same names can render the same.
		"['{{ a }}x', 'x{{ a }}']":              notDistinct,
		"['{{ a }}', '{{ b }}']":                notDistinct,
		"['{{ a }}', '{{ a }}{{ a }}']":         notDistinct,
		"['{{ a }}', 'x']":                      notDistinct,
		"['{{ a | lower }}', '{{ a }}/x']":      notDistinct,
		"['{{ a }}', '{{ a }}/é']":              notDistinct,
		"['{{ a }}', \"{{ a }}\\n\"]":           notDistinct,
		"['{{ a }}', '{{ a }}{% raw %}']":       notDistinct,
		"['{{ a }}', '{{ a }}/x', 'xy{{ a }}']": notDistinct,
	} {
		if _, why := literalLoop(parseTask(t, src)); !strings.Contains(why, want) {
			t.Errorf("%s: %q, want %q", src, why, want)
		}
	}
	for src, want := range map[string]string{
		"[a, b]":                   "a,b",
		"['{{ x }}']":              "{{ x }}",
		"['{{ a }}', '{{ a }}/x']": "{{ a }},{{ a }}/x",
		"['{{ a }}/{{ b }}.tgz', '{{ b }}/{{ a }}']": "{{ a }}/{{ b }}.tgz,{{ b }}/{{ a }}",
	} {
		if items, why := literalLoop(parseTask(t, src)); why != "" || strings.Join(items, ",") != want {
			t.Errorf("%s: got %v, %s", src, items, why)
		}
	}
}

// A mark anywhere but in a plain string attribute stops the task, naming
// where; in a string, it becomes a reference.
func TestResolveMarks(t *testing.T) {
	item := cty.StringVal("/srv/" + itemMark)
	def := cty.StringVal(refMark("var.port"))
	for name, c := range map[string]struct {
		s    step
		want string
	}{
		"in a block":    {step{blocks: []stepBlock{{name: "entry", attrs: []attr{{key: "principal", val: item}}}}}, "uses item inside entry.principal"},
		"in raw":        {step{attrs: []attr{{key: "content", raw: "file(" + refMark("var.f") + ")"}}}, "uses a role default in content"},
		"in a list":     {step{attrs: []attr{{key: "groups", val: cty.ListVal([]cty.Value{def})}}}, "uses a role default inside groups"},
		"in a list too": {step{attrs: []attr{{key: "names", val: cty.ListVal([]cty.Value{item})}}}, "uses item inside names"},
	} {
		if why := resolveMarks([]step{c.s}); why != c.want+", which the converter can't translate yet" {
			t.Errorf("%s: %q", name, why)
		}
	}
	s := step{attrs: []attr{{key: "path", val: item}, {key: "port", val: def}, {key: "n", val: cty.NumberIntVal(1)}, {key: "x", val: cty.NullVal(cty.String)}, {key: "raw", raw: "var.ok"}}}
	if why := resolveMarks([]step{s}); why != "" {
		t.Fatal(why)
	}
	if s.attrs[0].raw != `"/srv/${item.value}"` || s.attrs[1].raw != "var.port" || s.attrs[4].raw != "var.ok" {
		t.Errorf("got %+v", s.attrs)
	}
}

func TestSameForItem(t *testing.T) {
	marked := []step{{module: "user", attrs: []attr{{key: "name", val: cty.StringVal(itemMark)}, {key: "x", val: cty.NullVal(cty.String)}}, blocks: []stepBlock{{name: "b", attrs: []attr{{key: "k", val: cty.StringVal("v")}}}}}}
	got := []step{{module: "user", attrs: []attr{{key: "name", val: cty.StringVal("alice")}, {key: "x", val: cty.NullVal(cty.String)}}, blocks: []stepBlock{{name: "b", attrs: []attr{{key: "k", val: cty.StringVal("v")}}}}}}
	if !sameForItem(marked, got, "alice") {
		t.Fatal("the same steps differ")
	}
	for name, change := range map[string]func(s *step){
		"value":       func(s *step) { s.attrs[0].val = cty.StringVal("bob") },
		"module":      func(s *step) { s.module = "group" },
		"attrs":       func(s *step) { s.attrs = s.attrs[:1] },
		"key":         func(s *step) { s.attrs[1].key = "y" },
		"null":        func(s *step) { s.attrs[1].val = cty.StringVal("") },
		"blocks":      func(s *step) { s.blocks = nil },
		"block name":  func(s *step) { s.blocks[0].name = "c" },
		"block attrs": func(s *step) { s.blocks[0].attrs[0].val = cty.StringVal("w") },
	} {
		g := got[0]
		g.attrs = append([]attr{}, g.attrs...)
		g.blocks = []stepBlock{{name: "b", attrs: []attr{{key: "k", val: cty.StringVal("v")}}}}
		change(&g)
		if sameForItem(marked, []step{g}, "alice") {
			t.Errorf("%s: a different step is the same", name)
		}
	}
	if sameForItem(marked, nil, "alice") {
		t.Error("no steps are the same as one")
	}
}

// Written items with role defaults in them become for_each over templates,
// each checked by itself as Ansible renders it.
func TestTemplatedLoop(t *testing.T) {
	res, err := ConvertRole(writeRole(t, map[string]string{
		"defaults/main.yml": "conf_path: /etc/sup\nwork: /tmp/w\n",
		"tasks/main.yml": `- name: Conf dirs
  file: {path: "{{ item }}", state: directory, mode: "0755"}
  loop: ["{{ conf_path }}", "{{ conf_path }}/conf.d"]
- name: Trim
  file: {path: "{{ item }}", state: absent}
  with_items: ["{{ work }}/solr.tgz", "{{ work }}/solr"]
- name: One
  file: {path: "{{ item }}", state: directory, mode: "0755"}
  with_items: ["{{ work }}/one"]
- name: Same length
  file: {path: "{{ item }}", state: directory, mode: "0755"}
  loop: ["{{ conf_path }}x", "x{{ conf_path }}"]
- name: Registered
  file: {path: "{{ item }}", state: directory, mode: "0755"}
  with_items: ["{{ out.stdout }}"]
`,
	}))
	if err != nil {
		t.Fatal(err)
	}
	hcl := strings.Join(strings.Fields(string(res.Files["main.circuit.hcl"])), " ")
	for _, want := range []string{
		`for_each = [var.conf_path, "${var.conf_path}/conf.d"]`,
		`for_each = ["${var.work}/solr.tgz", "${var.work}/solr"]`,
		`for_each = ["${var.work}/one"]`,
		`path = item.value`,
	} {
		if !strings.Contains(hcl, want) {
			t.Errorf("no %s in:\n%s", want, res.Files["main.circuit.hcl"])
		}
	}
	want := map[string]string{"Same length": notDistinct, "Registered": `loops over an item, and for that item`} // a register's value can't be checked, so it isn't quoted (#2220)
	if res.Converted != 3 || len(res.Review) != len(want) {
		t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
	}
	for _, r := range res.Review {
		if !strings.Contains(r.Reason, want[r.Task]) {
			t.Errorf("%s: %q, want %q", r.Task, r.Reason, want[r.Task])
		}
	}
}
