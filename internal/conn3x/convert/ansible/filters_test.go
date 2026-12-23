// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/ext/tryfunc"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"
	"github.com/zclconf/go-cty/cty/function/stdlib"
)

// TestFiltersMatchAnsible checks the HCL the converter writes for
// dirname, basename and lower, and what it works out when it converts,
// against what Ansible's templating gives in testdata/filters.ansible.json
// (see filters.gen.py): equal for every value, and for lower, equal on
// ASCII and refused by the validation on anything else.
func TestFiltersMatchAnsible(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "filters.ansible.json"))
	if err != nil {
		t.Fatal(err)
	}
	var golden struct{ Cases [][4]string }
	if err := json.Unmarshal(b, &golden); err != nil {
		t.Fatal(err)
	}
	fns := map[string]function.Function{"regex": stdlib.RegexFunc, "can": tryfunc.CanFunc, "lower": stdlib.LowerFunc}
	eval := func(e, v string) cty.Value {
		t.Helper()
		expr, diags := hclsyntax.ParseExpression([]byte(e), "filter", hcl.InitialPos)
		if diags.HasErrors() {
			t.Fatal(diags)
		}
		got, diags := expr.Value(&hcl.EvalContext{Variables: map[string]cty.Value{"var": cty.ObjectVal(map[string]cty.Value{"v": cty.StringVal(v)})}, Functions: fns})
		if diags.HasErrors() {
			t.Fatalf("%s with %q: %s", e, v, diags)
		}
		return got
	}
	ascii, lowerDiffers := 0, 0
	for _, c := range golden.Cases {
		v, dir, base, low := c[0], c[1], c[2], c[3]
		if got := eval(hclDirname("var.v"), v).AsString(); got != dir {
			t.Errorf("dirname(%q): HCL %q, Ansible %q", v, got, dir)
		}
		if got := pyDirname(v); got != dir {
			t.Errorf("dirname(%q): converter %q, Ansible %q", v, got, dir)
		}
		if got := eval(hclBasename("var.v"), v).AsString(); got != base {
			t.Errorf("basename(%q): HCL %q, Ansible %q", v, got, base)
		}
		if got := pyBasename(v); got != base {
			t.Errorf("basename(%q): converter %q, Ansible %q", v, got, base)
		}
		ok := eval(`!can(regex("[^\\x00-\\x7f]", var.v))`, v).True()
		if ok != isASCII(v) {
			t.Errorf("lower(%q): validation %v, but ASCII is %v", v, ok, isASCII(v))
		}
		if !ok {
			if eval("lower(var.v)", v).AsString() != low {
				lowerDiffers++
			}
			continue
		}
		ascii++
		if got := eval("lower(var.v)", v).AsString(); got != low {
			t.Errorf("lower(%q): HCL %q, Ansible %q", v, got, low)
		}
		if got := strings.ToLower(v); got != low {
			t.Errorf("lower(%q): converter %q, Ansible %q", v, got, low)
		}
	}
	// The validation is what makes lower exact: without it, they differ.
	if len(golden.Cases) < 300 || ascii < 50 || lowerDiffers == 0 {
		t.Fatalf("%d cases, %d ASCII, %d where HCL's lower differs: the golden file doesn't test enough", len(golden.Cases), ascii, lowerDiffers)
	}
}

// A filter on a role default, or on a value the converter knows, is
// translated where Conn3x matches Ansible, and anything else names what
// it can't translate.
func TestArgumentFilters(t *testing.T) {
	// It tests a translation; a name only the caller or the host gives,
	// or a filter past the plain ones, would make the rule withhold the
	// values it translates (#2220 rescan 56).
	noFreeTextRule(t)
	for _, c := range []struct {
		name, defaults, vars, task, review string
		want                               []string
	}{
		{name: "dirname of a default", defaults: "f: /etc/sysctl.d/90-swap.conf",
			task: `file: {path: "{{ f | dirname }}", state: directory}`,
			want: []string{hclDirname("var.f"), `startswith(var.f, "/")`, `!strcontains(var.f, "$")`}},
		{name: "basename of a default", defaults: "f: /opt/app.conf",
			task: `file: {path: "/etc/{{ f | basename }}", state: absent}`,
			want: []string{`"/etc/${` + hclBasename("var.f") + `}"`}},
		{name: "lower of a default", defaults: "d: Ubuntu",
			task: `file: {path: "/etc/apt/{{ d | lower }}.list", state: absent}`,
			want: []string{`"/etc/apt/${lower(var.d)}.list"`, `!can(regex("[^\\x00-\\x7f]", var.d))`, "d goes through the lower filter"}},
		{name: "lower of a vars value", vars: "d: Ubuntu",
			task: `file: {path: "/etc/apt/{{ d | lower }}.list", state: absent}`,
			want: []string{`"/etc/apt/ubuntu.list"`}},
		{name: "dirname of a vars value", vars: "d: a/b/",
			task: `file: {path: "/srv/{{ d | dirname }}", state: absent}`,
			want: []string{`"/srv/a/b"`}},
		{name: "basename of a vars value", vars: "d: /a/b/",
			task: `file: {path: "/srv/x{{ d | basename }}", state: absent}`,
			want: []string{`"/srv/x"`}},
		{name: "same default", defaults: "f: /etc/a",
			task: `file: {path: "{{ f | default(f) }}", state: absent}`,
			want: []string{`= var.f`}},
		{name: "basename starts a path", defaults: "f: /opt/app.conf",
			task:   `file: {path: "{{ f | basename }}", state: absent}`,
			review: "has no / in it, so it isn't an absolute path"},
		{name: "dirname ends a dest", defaults: "f: /opt/app.conf",
			task:   `copy: {src: f, dest: "/srv/{{ f | dirname }}"}`,
			review: "which can end in /"},
		{name: "built from defaults", defaults: "a: /x\nf: \"{{ a }}/y\"",
			task:   `file: {path: "{{ f | dirname }}", state: directory}`,
			review: `refers to the role default "f", which is built from other defaults`},
		{name: "item field", defaults: "fs: [{src: a/b.cnf}]",
			task:   `file: {path: "/etc/{{ item.src | basename }}", state: absent}` + "\n  loop: \"{{ fs }}\"",
			review: "the filter basename, in {{ item.src | basename }}, which the converter translates only on a role default"},
		{name: "regex_replace", defaults: "v: 20.x",
			task:   `package: {name: "nodejs-{{ v | regex_replace('x', '', ignorecase=True) }}"}`,
			review: "the filter regex_replace, in {{ v | regex_replace('x', '', ignorecase=True) }}"},
		{name: "ternary", defaults: "d: true",
			task:   `lineinfile: {line: "{{ d | ternary(0, 1) }}", path: /etc/x, create: true}`,
			review: "the filter ternary, in {{ d | ternary(0, 1) }}"},
		{name: "inline if", defaults: "d: true",
			task:   `lineinfile: {line: "{{ 'a' if d | bool else 'b' }}", path: /etc/x, create: true}`,
			review: "an inline if, in {{ 'a' if d | bool else 'b' }}"},
		{name: "host fact", task: `file: {path: "/usr/lib/python3.{{ ansible_facts['python']['version']['minor'] }}/x", state: absent}`,
			review: "the host fact ansible_facts['python']['version']['minor'], in"},
		{name: "list +", defaults: "a: [x]\nb: [y]",
			task:   `package: {name: "{{ a + b }}"}`,
			review: "the operator +, in {{ a + b }}"},
		{name: "statement", defaults: "a: x",
			task:   `lineinfile: {line: "{% if a %}x{% endif %}", path: /etc/x, create: true}`,
			review: "the statement {% if a %}"},
	} {
		t.Run(c.name, func(t *testing.T) {
			files := map[string]string{
				"defaults/main.yml": c.defaults + "\n",
				"tasks/main.yml":    "- name: t\n  " + c.task + "\n",
				"files/f":           "x\n",
			}
			if c.vars != "" {
				files["vars/main.yml"] = c.vars + "\n"
			}
			res, err := ConvertRole(writeRole(t, files))
			if err != nil {
				t.Fatal(err)
			}
			hcl := string(res.Files["main.circuit.hcl"]) + string(res.Files["variables.tf"])
			if c.review != "" {
				if len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, redactedText(c.review)) {
					t.Fatalf("want review %q, got %+v\n%s", c.review, res.Review, hcl)
				}
				return
			}
			if res.Converted != 1 || len(res.Review) != 0 {
				t.Fatalf("converted %d, review %+v\n%s", res.Converted, res.Review, hcl)
			}
			for _, w := range c.want {
				if !strings.Contains(hcl, w) {
					t.Errorf("want %s in:\n%s", w, hcl)
				}
			}
		})
	}
}

// item.name | default(item) is item.name in a loop over maps whose type
// makes every item have the field, and stays for review in a loop over
// plain values.
func TestItemFieldOrItem(t *testing.T) {
	res, err := ConvertRole(writeRole(t, map[string]string{
		"defaults/main.yml": "admins: [{name: a}, {name: b}]\n",
		"tasks/main.yml":    "- name: t\n  user: {name: \"{{ item.name | default(item) }}\"}\n  loop: \"{{ admins }}\"\n",
	}))
	if err != nil {
		t.Fatal(err)
	}
	hcl := string(res.Files["main.circuit.hcl"]) + string(res.Files["variables.tf"])
	if res.Converted != 1 || len(res.Review) != 0 || !strings.Contains(hcl, "name = item.value.name") || !strings.Contains(hcl, "list(object({ name = string }))") {
		t.Fatalf("converted %d, review %+v\n%s", res.Converted, res.Review, hcl)
	}
	res, err = ConvertRole(writeRole(t, map[string]string{
		"defaults/main.yml": "admins: [a, b]\n",
		"tasks/main.yml":    "- name: t\n  user: {name: \"{{ item.name | default(item) }}\"}\n  loop: \"{{ admins }}\"\n",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, "which is the whole item where it has no such field") {
		t.Fatalf("want review, got %+v", res.Review)
	}
}

// lower of a value that isn't ASCII stays for review: Python and Go
// lowercase İ differently.
func TestLowerNonASCII(t *testing.T) {
	in := &input{}
	if got := in.filter("path", "lower", "İstanbul", "{{ d }}", true, false, false); got != "{{ d }}" || !strings.Contains(in.problem, `"İstanbul" isn't ASCII`) {
		t.Fatalf("got %q, problem %q", got, in.problem)
	}
	in = &input{role: &role{defaults: map[string]*roleDefault{"d": {value: "İstanbul"}}, computed: map[string]string{}}}
	if in.filter("path", "lower", refMark("var.d"), "{{ d }}", true, false, false); !strings.Contains(in.problem, `the role's own value, "İstanbul", isn't ASCII`) {
		t.Fatalf("problem %q", in.problem)
	}
}
