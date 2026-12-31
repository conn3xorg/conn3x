// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"
	ctyjson "github.com/zclconf/go-cty/cty/json"

	"github.com/opentofu/opentofu/internal/lang/funcs"
)

const muninPackages = `- include_vars: "{{ item }}"
  with_first_found:
    - "{{ ansible_facts.os_family }}.yml"
- name: gather required munin packages
  set_fact:
    munin_required_packages: "{{ munin_packages | default(munin_default_packages) }}"
- name: Install required packages for munin.
  package:
    name: "{{ munin_required_packages }}"
    state: present
`

// geerlingguy.munin's set_fact, the caller's munin_packages if defined,
// else the family's list, becomes a loop over the caller's list or the
// family's, and munin_packages the variable the caller sets.
func TestSetFactListOrDefault(t *testing.T) {
	// It tests a translation; a name only the caller or the host gives,
	// or a filter past the plain ones, would make the rule withhold the
	// values it translates (#2220 rescan 56).
	noFreeTextRule(t)
	dir := writeRole(t, map[string]string{
		"vars/Debian.yml": "munin_default_packages:\n  - python3-passlib\n  - munin\n",
		"vars/RedHat.yml": "munin_default_packages:\n  - munin\n",
		"tasks/main.yml":  muninPackages,
	})
	res, err := ConvertRole(dir)
	if err != nil {
		t.Fatal(err)
	}
	main := strings.Join(strings.Fields(string(res.Files["main.circuit.hcl"])), " ")
	if len(res.Review) != 0 || res.Converted != 3 {
		t.Fatalf("converted %d, review %+v\n%s", res.Converted, res.Review, main)
	}
	if want := `for_each = var.munin_packages != null ? var.munin_packages : { "debian" = ["python3-passlib", "munin"], "redhat" = ["munin"] }[local.os_family[each.key]]`; !strings.Contains(main, want) {
		t.Errorf("no %s in:\n%s", want, main)
	}
	vars := strings.Join(strings.Fields(string(res.Files["variables.tf"])), " ")
	if !strings.Contains(vars, `variable "munin_packages" { type = list(string) default = null`) || strings.Contains(vars, `variable "munin_required_packages"`) {
		t.Errorf("variables:\n%s", vars)
	}
	if !strings.Contains(vars, `alltrue([for p in var.munin_packages : !strcontains(p, ",")])`) {
		t.Errorf("no comma check on munin_packages:\n%s", vars)
	}
}

// Each change keeps the set_fact for review: a name the role defines, a
// default that also replaces an empty list, a set_fact with a when, a read
// before the set_fact, a family with no list, and the caller's name used
// anywhere else, which would declare it a second time.
func TestSetFactListOrDefaultStays(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"role default":     {"defaults/main.yml": "munin_packages: [munin]\n"},
		"boolean":          {"tasks/main.yml": strings.Replace(muninPackages, "default(munin_default_packages)", "default(munin_default_packages, true)", 1)},
		"when":             {"tasks/main.yml": strings.Replace(muninPackages, "\n- name: Install", "\n  when: munin_packages is not defined\n- name: Install", 1)},
		"read before":      {"tasks/main.yml": strings.Replace(muninPackages, "- name: gather", "- debug:\n    msg: \"{{ munin_required_packages }}\"\n- name: gather", 1)},
		"gap":              {"vars/RedHat.yml": "other: x\n"},
		"tested elsewhere": {"tasks/main.yml": muninPackages + "- package:\n    name: foo\n  when: munin_packages is defined\n"},
		"in a handler":     {"handlers/main.yml": "- name: h\n  debug:\n    msg: \"{{ munin_packages }}\"\n"},
		"in a template":    {"templates/t.j2": "{{ munin_packages | join(' ') }}\n"},
	} {
		all := map[string]string{
			"vars/Debian.yml": "munin_default_packages:\n  - munin\n",
			"vars/RedHat.yml": "munin_default_packages:\n  - munin\n",
			"tasks/main.yml":  muninPackages,
		}
		for k, v := range files {
			all[k] = v
		}
		res, err := ConvertRole(writeRole(t, all))
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(res.Review, func(r Issue) bool { return strings.Contains(r.Task, "gather required munin packages") }) {
			t.Errorf("%s: the set_fact converted:\n%s", name, res.Files["main.circuit.hcl"])
		}
		if n := strings.Count(string(res.Files["variables.tf"]), `variable "munin_packages"`); n > 1 {
			t.Errorf("%s: munin_packages declared %d times:\n%s", name, n, res.Files["variables.tf"])
		}
	}
}

// TestSetFactDefaultMatchesAnsible converts testdata/role/setfactdef and,
// for each case in setfactdef.ansible.json, works out the files its loop
// writes and compares them with the ones ansible-core 2.22.0 left.
func TestSetFactDefaultMatchesAnsible(t *testing.T) {
	// It tests a translation; a name only the caller or the host gives,
	// or a filter past the plain ones, would make the rule withhold the
	// values it translates (#2220 rescan 56).
	noFreeTextRule(t)
	// As a play runs it: under -role, its versioned candidate, which no
	// file has, could be beside a playbook the converter can't see (#2275).
	res := setfactdefPlay(t, "")
	if len(res.Review) != 0 {
		t.Fatalf("review %+v", res.Review)
	}
	b, err := os.ReadFile(filepath.Join("testdata", "role", "setfactdef.ansible.json"))
	if err != nil {
		t.Fatal(err)
	}
	var golden struct {
		Ansible string
		Cases   map[string]struct {
			Family string
			Vars   map[string][]string
			Files  []string
		}
		Search map[string][]string
	}
	if err := json.Unmarshal(b, &golden); err != nil {
		t.Fatal(err)
	}
	if golden.Ansible != "2.22.0" || len(golden.Cases) != 6 {
		t.Fatalf("goldens: %s, %d cases", golden.Ansible, len(golden.Cases))
	}
	var forEach hcl.Expression
	for _, cb := range parseHCL(t, res.Files["circuit-setfactdef/main.circuit.hcl"]).Blocks {
		for _, s := range cb.Body.Blocks {
			if s.Type == "step" && s.Labels[0] == "write_one_file_per_name" {
				forEach = s.Body.Attributes["for_each"].Expr
			}
		}
	}
	if forEach == nil {
		t.Fatalf("no loop step:\n%s", res.Files["circuit-setfactdef/main.circuit.hcl"])
	}
	for name, c := range golden.Cases {
		vars := map[string]cty.Value{"setfactdef_files": cty.NullVal(cty.List(cty.String))}
		for k, items := range c.Vars {
			raw, _ := json.Marshal(items)
			v, err := ctyjson.Unmarshal(raw, cty.List(cty.String))
			if err != nil {
				t.Fatal(err)
			}
			vars[k] = v
		}
		ctx := &hcl.EvalContext{Variables: map[string]cty.Value{
			"var":   cty.ObjectVal(vars),
			"local": cty.ObjectVal(map[string]cty.Value{"os_family": cty.MapVal(map[string]cty.Value{"h": cty.StringVal(strings.ToLower(c.Family))})}),
			"each":  cty.ObjectVal(map[string]cty.Value{"key": cty.StringVal("h")}),
		}, Functions: map[string]function.Function{"length": funcs.LengthFunc}}
		v, diags := forEach.Value(ctx)
		if diags.HasErrors() {
			t.Fatalf("%s: %s", name, diags)
		}
		got := []string{}
		for it := v.ElementIterator(); it.Next(); {
			_, e := it.Element()
			got = append(got, e.AsString())
		}
		slices.Sort(got)
		if !slices.Equal(got, c.Files) {
			t.Errorf("%s: the loop writes %q, Ansible left %q", name, got, c.Files)
		}
	}
}

// setfactdefPlay converts a playbook that runs the setfactdef role, with
// the role's Debian-12.yml put in place, a setfactdef.ansible.json search
// entry, as setfactdef.gen.py sets it up; none for "".
func setfactdefPlay(t *testing.T, place string) Result {
	t.Helper()
	dir := t.TempDir()
	role := filepath.Join(dir, "roles", "setfactdef")
	if err := os.CopyFS(role, os.DirFS(filepath.Join("testdata", "role", "setfactdef"))); err != nil {
		t.Fatal(err)
	}
	top, sub, _ := strings.Cut(place+"/", "/")
	run, at := "setfactdef", filepath.Join(role, sub)
	switch top {
	case "playbook":
		at = filepath.Join(dir, sub)
	case "parent", "includer":
		run, at = top, filepath.Join(dir, "roles", top, sub)
		files := map[string]string{"tasks/main.yml": "- include_role: {name: setfactdef}\n"}
		if top == "parent" {
			files = map[string]string{"meta/main.yml": "dependencies: [setfactdef]\n", "tasks/main.yml": "- meta: noop\n"}
		}
		for f, text := range files {
			p := filepath.Join(dir, "roles", top, f)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			writeFile(t, p, text)
		}
	case "nested":
		tasks := filepath.Join(role, "tasks")
		if err := os.MkdirAll(filepath.Join(tasks, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(filepath.Join(tasks, "main.yml"), filepath.Join(tasks, "sub", "inc.yml")); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(tasks, "main.yml"), "- include_tasks: sub/inc.yml\n")
	}
	if place != "" {
		if err := os.MkdirAll(at, 0o755); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(at, "Debian-12.yml"), "__setfactdef_files: [versioned]\n")
	}
	writeFile(t, filepath.Join(dir, "site.yml"), "- hosts: all\n  roles: ["+run+"]\n")
	res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Roles: true})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// TestFirstFoundSearchMatchesAnsible puts the setfactdef role's missing
// versioned file, Debian-12.yml, in each place setfactdef.ansible.json
// tried, and converts a playbook that runs it. Where ansible-core 2.22.0
// loaded it, the conversion must not give Debian the family's list: it
// reads the file or sends the include to review. Where Ansible loaded the
// family's file, so does the conversion (#2275).
func TestFirstFoundSearchMatchesAnsible(t *testing.T) {
	noFreeTextRule(t)
	b, err := os.ReadFile(filepath.Join("testdata", "role", "setfactdef.ansible.json"))
	if err != nil {
		t.Fatal(err)
	}
	var golden struct{ Search map[string][]string }
	if err := json.Unmarshal(b, &golden); err != nil {
		t.Fatal(err)
	}
	if len(golden.Search) != 17 {
		t.Fatalf("%d search places", len(golden.Search))
	}
	for place, files := range golden.Search {
		t.Run(place, func(t *testing.T) {
			res := setfactdefPlay(t, place)
			var all strings.Builder
			for _, f := range res.Files {
				all.Write(f)
			}
			all.Write(res.HCL)
			out := strings.Join(strings.Fields(all.String()), " ")
			family := strings.Contains(out, `"debian" = ["deb-a", "deb-b"]`)
			if slices.Equal(files, []string{"versioned"}) && family && !strings.Contains(out, "versioned") {
				t.Errorf("Ansible loads %s/Debian-12.yml, the conversion gives Debian the family's list:\n%s", place, out)
			}
			if !slices.Equal(files, []string{"versioned"}) && !family {
				t.Errorf("Ansible loads the family's list with %s/Debian-12.yml, the conversion doesn't:\n%s", place, out)
			}
		})
	}
}
