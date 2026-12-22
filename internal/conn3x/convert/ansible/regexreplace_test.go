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
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"

	"github.com/opentofu/opentofu/internal/lang/funcs"
)

// A regex_replace with a plain-text pattern on a role default becomes
// HCL's replace.
func TestConvertRegexReplace(t *testing.T) {
	res, err := ConvertRole(filepath.Join("testdata", "role", "regexreplace"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Converted != 3 || len(res.Review) != 0 {
		t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
	}
	main := string(res.Files["main.circuit.hcl"])
	for _, want := range []string{
		`line   = "version=nodejs-${replace(var.regexreplace_version, "x", "")}*"`,
		`line   = "text=${replace(var.regexreplace_text, "-", "$${x}%%{")}|${replace(var.regexreplace_text, "a", "")}|${replace(var.regexreplace_text, "a-", "é")}"`,
	} {
		if !strings.Contains(main, want) {
			t.Errorf("missing %s:\n%s", want, main)
		}
	}
}

// geerlingguy.nodejs's two package tasks, for Red Hat and Debian, convert,
// and the version keeps the validation a package name's default has.
func TestRegexReplacePackageName(t *testing.T) {
	res, err := ConvertRole(writeRole(t, map[string]string{
		"defaults/main.yml": "---\nnodejs_version: \"16.x\"\n",
		"tasks/main.yml": `---
- name: Ensure Node.js and npm are installed.
  yum:
    name: "nodejs-{{ nodejs_version | regex_replace('x', '') }}*"
    state: present
    enablerepo: nodesource
- name: Ensure Node.js and npm are installed.
  ansible.builtin.apt:
    name: "nodejs={{ nodejs_version | regex_replace('x', '') }}*"
    state: present
`,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if res.Converted != 2 || len(res.Review) != 0 {
		t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
	}
	main, vars := string(res.Files["main.circuit.hcl"]), string(res.Files["variables.tf"])
	for _, want := range []string{
		`name                = "nodejs-${replace(var.nodejs_version, "x", "")}*"`,
		`name = "nodejs=${replace(var.nodejs_version, "x", "")}*"`,
	} {
		if !strings.Contains(main, want) {
			t.Errorf("missing %s:\n%s", want, main)
		}
	}
	if !strings.Contains(vars, `condition     = !strcontains(var.nodejs_version, ",")`) {
		t.Errorf("no comma validation:\n%s", vars)
	}
}

// TestRegexReplaceMatchesAnsible converts testdata/role/regexreplace and,
// for each case in regexreplace.ansible.json, works out the file its line
// steps leave and compares it with the file ansible-core 2.22.0 left. Each
// step's regexp matches no other step's line, so lineinfile with create
// appends each line in order.
func TestRegexReplaceMatchesAnsible(t *testing.T) {
	res, err := ConvertRole(filepath.Join("testdata", "role", "regexreplace"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join("testdata", "role", "regexreplace.ansible.json"))
	if err != nil {
		t.Fatal(err)
	}
	var golden struct {
		Ansible string
		Cases   map[string]struct {
			Vars  map[string]string
			Files map[string]string
		}
	}
	if err := json.Unmarshal(b, &golden); err != nil {
		t.Fatal(err)
	}
	if golden.Ansible != "2.22.0" || len(golden.Cases) != 4 {
		t.Fatalf("goldens: %s, %d cases", golden.Ansible, len(golden.Cases))
	}
	defaults := map[string]cty.Value{}
	for _, b := range parseHCL(t, res.Files["variables.tf"]).Blocks {
		if a := b.Body.Attributes["default"]; b.Type == "variable" && a != nil {
			v, diags := a.Expr.Value(nil)
			if diags.HasErrors() {
				t.Fatal(diags)
			}
			defaults[b.Labels[0]] = v
		}
	}
	// What the structural rule withholds, the caller sets.
	for k, v := range roleDefaults(t, filepath.Join("testdata", "role", "regexreplace")) {
		if _, ok := defaults[k]; !ok {
			defaults[k] = v
		}
	}
	fns := map[string]function.Function{"replace": funcs.ReplaceFunc}
	for name, c := range golden.Cases {
		vars := map[string]cty.Value{}
		for k, v := range defaults {
			vars[k] = v
		}
		for k, v := range c.Vars {
			vars[k] = cty.StringVal(v)
		}
		ctx := &hcl.EvalContext{Variables: map[string]cty.Value{"var": cty.ObjectVal(vars)}, Functions: fns}
		got := map[string]string{}
		for _, cb := range parseHCL(t, res.Files["main.circuit.hcl"]).Blocks {
			for _, s := range cb.Body.Blocks {
				for _, lb := range s.Body.Blocks {
					if lb.Type != "line" {
						continue
					}
					p, diags := lb.Body.Attributes["path"].Expr.Value(ctx)
					line, ldiags := lb.Body.Attributes["line"].Expr.Value(ctx)
					if diags = append(diags, ldiags...); diags.HasErrors() {
						t.Fatalf("%s %s: %s", name, s.Labels[0], diags)
					}
					got[filepath.Base(p.AsString())] += line.AsString() + "\n"
				}
			}
		}
		for f, want := range c.Files {
			if got[f] != want {
				t.Errorf("case %s, %s: the steps leave\n%q\nAnsible left\n%q", name, f, got[f], want)
			}
		}
		if len(got) != len(c.Files) {
			t.Errorf("case %s: the steps leave %d files, Ansible %d", name, len(got), len(c.Files))
		}
	}
}

// A value known when the role converts is replaced now, as Python would.
func TestRegexReplaceKnown(t *testing.T) {
	in := &input{}
	if got := in.filter("line", "regex_replace('x', 'y')", "2.x-xx", "{{ d }}", false, false, false); got != "2.y-yy" || in.problem != "" {
		t.Fatalf("got %q, problem %q", got, in.problem)
	}
}

// A regex_replace stays for review where Conn3x can't write Ansible's text
// exactly, whatever the caller sets.
func TestRegexReplaceLeftForReview(t *testing.T) {
	const defaults = "---\nv: \"16.x\"\nn: 16\nb: true\n"
	for want, task := range map[string]string{
		// Python's . is any character but a line break.
		`uses {{ v | regex_replace('.x', '') }}, and the converter translates regex_replace only with a pattern of plain text`: `lineinfile: { path: /etc/x, line: "{{ v | regex_replace('.x', '') }}" }`,
		// Python puts the replacement between every two characters.
		`uses {{ v | regex_replace('', 'y') }}, and the converter translates regex_replace only with a pattern of plain text`: `lineinfile: { path: /etc/x, line: "{{ v | regex_replace('', 'y') }}" }`,
		`HCL's replace reads a pattern wrapped in slashes as a regular expression`:                                            `lineinfile: { path: /etc/x, line: "{{ v | regex_replace('/x/', '') }}" }`,
		// Python's \1 is RE2's $1.
		`the filter regex_replace, in {{ v | regex_replace('(x)', '\\1') }}`:                                `lineinfile: { path: /etc/x, line: "{{ v | regex_replace('(x)', '\\\\1') }}" }`,
		`the filter regex_replace, in {{ v | regex_replace('X', '', ignorecase=True) }}`:                    `lineinfile: { path: /etc/x, line: "{{ v | regex_replace('X', '', ignorecase=True) }}" }`,
		`in a path, and the converter checks a role default goes in a path before regex_replace changes it`: `lineinfile: { path: "/etc/{{ v | regex_replace('x', '') }}", line: x }`,
		`whose comma Ansible would read as a second package`:                                                `package: { name: "{{ v | regex_replace('x', ',') }}" }`,
		// Python's str of a number can differ from HCL's: 1.0 and 1.
		`uses {{ n | regex_replace('6', '') }}, and the converter translates the filter regex_replace only on a role default`: `lineinfile: { path: /etc/x, line: "{{ n | regex_replace('6', '') }}" }`,
		`prints the true-or-false role default "b"`: `lineinfile: { path: /etc/x, line: "{{ b | regex_replace('T', '') }}" }`,
	} {
		res, err := ConvertRole(writeRole(t, map[string]string{
			"defaults/main.yml": defaults,
			"tasks/main.yml":    "---\n- name: Task\n  " + task + "\n",
		}))
		if err != nil {
			t.Fatal(err)
		}
		if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, redactedText(want)) {
			t.Errorf("%s: converted %d, review %+v", task, res.Converted, res.Review)
		}
	}
}
