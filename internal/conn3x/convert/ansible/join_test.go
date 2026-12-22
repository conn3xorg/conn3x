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
	"github.com/zclconf/go-cty/cty/function/stdlib"
	ctyjson "github.com/zclconf/go-cty/cty/json"

	"github.com/opentofu/opentofu/internal/lang/funcs"
)

// A join on a list default in a lineinfile line, as geerlingguy.security
// writes AllowUsers, becomes HCL's join, and the list a variable that
// doesn't claim a loop reads it.
func TestConvertJoin(t *testing.T) {
	res, err := ConvertRole(filepath.Join("testdata", "role", "join"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Converted != 6 || len(res.Review) != 0 {
		t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
	}
	main, vars := string(res.Files["main.circuit.hcl"]), string(res.Files["variables.tf"])
	for _, want := range []string{
		`line   = "AllowUsers ${join(" ", var.join_users)}"`,
		`when = length(var.join_users) > 0`,
		`line   = "ports=${join(",", var.join_ports)}"`,
		`line   = "users=[${join(", ", var.join_users)}]"`,
		`line   = "words=${join("", var.join_words)}|${join("", var.join_words)}|${join("$${x}%%{", var.join_words)}"`,
	} {
		if !strings.Contains(main, want) {
			t.Errorf("missing %s:\n%s", want, main)
		}
	}
	// Each list is read in a line, free text, so its default is withheld
	// (#2220, the structural rule).
	for _, no := range []string{`default     = ["80", "443"]`, `default     = ["a b", "é"]`} {
		if strings.Contains(vars, no) {
			t.Errorf("has %s:\n%s", no, vars)
		}
	}
	if strings.Contains(vars, "one pass of the loop") {
		t.Errorf("a list only joined is described as looped over:\n%s", vars)
	}
}

// TestJoinMatchesAnsible converts testdata/role/join and, for each case in
// join.ansible.json, works out each file its line steps leave and compares
// it with the file ansible-core 2.22.0 left. Each step's regexp matches no
// other step's line, so lineinfile with create appends each line whose
// when holds, in order.
func TestJoinMatchesAnsible(t *testing.T) {
	res, err := ConvertRole(filepath.Join("testdata", "role", "join"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join("testdata", "role", "join.ansible.json"))
	if err != nil {
		t.Fatal(err)
	}
	var golden struct {
		Ansible string
		Cases   map[string]struct {
			Vars  map[string][]string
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
	for k, v := range roleDefaults(t, filepath.Join("testdata", "role", "join")) {
		if _, ok := defaults[k]; !ok {
			defaults[k] = v
		}
	}
	fns := map[string]function.Function{"join": stdlib.JoinFunc, "length": funcs.LengthFunc}
	for name, c := range golden.Cases {
		vars := map[string]cty.Value{}
		for k, v := range defaults {
			vars[k] = v
		}
		for k, items := range c.Vars {
			raw, _ := json.Marshal(items)
			v, err := ctyjson.Unmarshal(raw, cty.List(cty.String))
			if err != nil {
				t.Fatal(err)
			}
			vars[k] = v
		}
		ctx := &hcl.EvalContext{Variables: map[string]cty.Value{"var": cty.ObjectVal(vars)}, Functions: fns}
		got := map[string]string{}
		for _, cb := range parseHCL(t, res.Files["main.circuit.hcl"]).Blocks {
			for _, s := range cb.Body.Blocks {
				if w := s.Body.Attributes["when"]; w != nil {
					v, diags := w.Expr.Value(ctx)
					if diags.HasErrors() {
						t.Fatalf("%s %s: %s", name, s.Labels[0], diags)
					}
					if v.False() {
						continue
					}
				}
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

// A join stays for review where Conn3x can't write Ansible's text exactly,
// whatever the caller sets.
func TestJoinLeftForReview(t *testing.T) {
	const defaults = "---\nusers: [a, b]\nname: abc\nsites: [{name: a}]\n"
	for want, task := range map[string]string{
		// Python joins the letters of text: "a,b,c".
		`uses {{ name | join(',') }}, and the converter translates join only on a role default that's a list of plain values`: `lineinfile: { path: /etc/x, line: "{{ name | join(',') }}" }`,
		`uses {{ sites | join(',') }}, and the converter translates join only`:                                                `lineinfile: { path: /etc/x, line: "{{ sites | join(',') }}" }`,
		`uses {{ users | join('/') }}, and the converter keeps a list default as a variable only where`:                       `lineinfile: { path: "/etc/{{ users | join('/') }}", line: x }`,
		`command uses {{ users | join(' ') }}`:                                                                                `command: "echo {{ users | join(' ') }}"`,
		`the filter join, in {{ users | join(',', attribute='x') }}`:                                                          `lineinfile: { path: /etc/x, line: "{{ users | join(',', attribute='x') }}" }`,
		`the filter join, in {{ users | join('\n') }}`:                                                                        `lineinfile: { path: /etc/x, line: "{{ users | join('\\n') }}" }`,
	} {
		dir := t.TempDir()
		for p, s := range map[string]string{
			"defaults/main.yml": defaults,
			"tasks/main.yml":    "---\n- name: Task\n  " + task + "\n",
		} {
			if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(p)), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, p), []byte(s), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		res, err := ConvertRole(dir)
		if err != nil {
			t.Fatal(err)
		}
		if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, redactedText(want)) {
			t.Errorf("%s: converted %d, review %+v", task, res.Converted, res.Review)
		}
	}
}
