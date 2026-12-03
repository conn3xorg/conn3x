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
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

// A handler restarting a service a set_fact defaults to the family's
// vars/ value, as geerlingguy.ntp's restart ntp does, restarts the caller's
// service when it's set and the family's otherwise (#1522).
func TestHandlerFamilyDefault(t *testing.T) {
	res, err := ConvertRole(filepath.Join("testdata", "role", "famhandler"))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) != 0 {
		t.Fatalf("review %+v", res.Review)
	}
	main := string(res.Files["main.circuit.hcl"])
	if want := `name   = var.famhandler_daemon != null ? var.famhandler_daemon : { debian = "fh-deb", redhat = "fh-rh" }[local.os_family[each.key]]`; !strings.Contains(main, want) {
		t.Errorf("no %s in:\n%s", want, main)
	}
	vars := strings.Join(strings.Fields(string(res.Files["variables.tf"])), " ")
	if want := `variable "famhandler_daemon" { type = string default = null`; !strings.Contains(vars, want) {
		t.Errorf("no %s in:\n%s", want, vars)
	}
}

// What still stays, each with its own reason: a family's value in Jinja, a
// release whose vars file doesn't set it, and a probe, which doesn't take
// the caller's value yet.
func TestHandlerFamilyDefaultStays(t *testing.T) {
	setFact := "- set_fact:\n    d: \"{{ __d }}\"\n  when: d is not defined\n"
	notify := "- copy: {dest: /etc/x, content: x}\n  notify: h\n"
	handler := "- name: h\n  service: {name: \"{{ d }}\", state: restarted}\n"
	for name, c := range map[string]struct {
		files map[string]string
		want  string
	}{
		"jinja": {map[string]string{"vars/RedHat.yml": "__d: \"{{ e }}-rh\"\ne: x\n"},
			`refers to "d", defaulted by a set_fact to __d, which vars/RedHat.yml sets to a Jinja expression, and a handler needs it as plain text for every family`},
		"gap": {map[string]string{
			"vars/RedHat.yml":     "",
			"vars/RedHat-9.yml":   "__d: rh\n",
			"tasks/main.yml":      "- include_tasks: variables.yml\n" + notify,
			"tasks/variables.yml": "- include_vars: \"{{ item }}\"\n  with_first_found:\n    - files:\n        - \"vars/{{ ansible_facts.os_family }}-{{ ansible_facts.distribution_major_version }}.yml\"\n        - \"vars/{{ ansible_facts.os_family }}.yml\"\n      skip: true\n" + setFact,
		}, `refers to "d", defaulted by a set_fact to __d, which some RedHat hosts load no vars file to set, so Ansible would stop on them unless the caller sets it, and a handler can't stop there yet`},
		"probe": {map[string]string{"tasks/main.yml": "- include_vars: \"{{ ansible_facts.os_family }}.yml\"\n" + setFact + "- command: \"{{ d }} -v\"\n  changed_when: false\n  register: v\n- file: {path: /etc/y, state: directory}\n  when: v.rc == 0\n"},
			`refers to "d", which a set_fact defaults to __d from vars/<family>.yml, so the caller can set it, and a probe takes only the vars file's own value yet`},
	} {
		files := map[string]string{
			"vars/Debian.yml":   "__d: deb\n",
			"vars/RedHat.yml":   "__d: rh\n",
			"tasks/main.yml":    "- include_vars: \"{{ ansible_facts.os_family }}.yml\"\n" + setFact + notify,
			"handlers/main.yml": handler,
		}
		for k, v := range c.files {
			files[k] = v
			if v == "" {
				delete(files, k)
			}
		}
		res, err := ConvertRole(writeRole(t, files))
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, r := range res.Review {
			got = append(got, r.Reason)
		}
		if len(got) == 0 || !strings.Contains(got[0], c.want) {
			t.Errorf("%s: want %q first, got %q", name, c.want, got)
		}
	}
}

// TestHandlerFamilyDefaultMatchesAnsible converts testdata/role/famhandler
// and, for each case in famhandler.ansible.json, works out the service its
// handler restarts and compares it with the one ansible-core 2.22.0
// restarted.
func TestHandlerFamilyDefaultMatchesAnsible(t *testing.T) {
	res, err := ConvertRole(filepath.Join("testdata", "role", "famhandler"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join("testdata", "role", "famhandler.ansible.json"))
	if err != nil {
		t.Fatal(err)
	}
	var golden struct {
		Ansible string
		Cases   map[string]struct {
			Family    string
			Vars      map[string]string
			Restarted []string
		}
	}
	if err := json.Unmarshal(b, &golden); err != nil {
		t.Fatal(err)
	}
	if golden.Ansible != "2.22.0" || len(golden.Cases) != 4 {
		t.Fatalf("goldens: %s, %d cases", golden.Ansible, len(golden.Cases))
	}
	var name hcl.Expression
	for _, cb := range parseHCL(t, res.Files["main.circuit.hcl"]).Blocks {
		for _, h := range cb.Body.Blocks {
			if h.Type == "handler" && h.Labels[0] == "restart_famhandler" && len(h.Body.Blocks) == 1 {
				if a := h.Body.Blocks[0].Body.Attributes["name"]; a != nil {
					name = hclsyntax.Expression(a.Expr)
				}
			}
		}
	}
	if name == nil {
		t.Fatalf("no handler name:\n%s", res.Files["main.circuit.hcl"])
	}
	for k, c := range golden.Cases {
		daemon := cty.NullVal(cty.String)
		if v, ok := c.Vars["famhandler_daemon"]; ok {
			daemon = cty.StringVal(v)
		}
		ctx := &hcl.EvalContext{Variables: map[string]cty.Value{
			"var":   cty.ObjectVal(map[string]cty.Value{"famhandler_daemon": daemon}),
			"local": cty.ObjectVal(map[string]cty.Value{"os_family": cty.MapVal(map[string]cty.Value{"h": cty.StringVal(strings.ToLower(c.Family))})}),
			"each":  cty.ObjectVal(map[string]cty.Value{"key": cty.StringVal("h")}),
		}}
		v, diags := name.Value(ctx)
		if diags.HasErrors() {
			t.Fatalf("%s: %s", k, diags)
		}
		if len(c.Restarted) != 1 || v.AsString() != c.Restarted[0] {
			t.Errorf("%s: the handler restarts %q, Ansible restarted %q", k, v.AsString(), c.Restarted)
		}
	}
}
