// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2/hclparse"
)

func convertHostModules(t *testing.T, playbook string) Result {
	t.Helper()
	path := filepath.Join(t.TempDir(), "play.yml")
	if err := os.WriteFile(path, []byte(playbook), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := ConvertWith(path, Options{HostModules: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, diags := hclparse.NewParser().ParseHCL(res.HCL, "play.tf"); diags.HasErrors() {
		t.Fatalf("output is not valid HCL: %s\n%s", diags, res.HCL)
	}
	return res
}

// With HostModules, a module Conn3x has no step for becomes a script step
// that runs it on the host, with its arguments typed as Ansible reads them
// and play variables filled in; the program is written once (#1770).
func TestHostModules(t *testing.T) {
	// No play var: wait_for_x, a module nothing knows, is a secret signal,
	// which would withhold one (#2220).
	const play = `- hosts: box
  tasks:
    - name: Tag the report
      community.general.xattr:
        path: /srv/report.csv
        key: owner
        value: finance
        follow: yes
        mode: 0644
        extra: { "a-b": [1, "x", null] }
    - name: Quiet
      ansible.builtin.wait_for_x: delay=1 host=db
    - name: Short
      wait_for_x: { port: "22" }
`
	off := convertString(t, play)
	if len(off.Review) != 3 || !strings.Contains(off.Review[0].Reason, "has no Conn3x equivalent yet") || off.Files != nil {
		t.Fatalf("without the option the tasks should stay for review, as before:\n%+v", off.Review)
	}

	res := convertHostModules(t, play)
	if len(res.Review) != 0 || res.Converted != 3 {
		t.Fatalf("review %+v, converted %d", res.Review, res.Converted)
	}
	out := string(res.HCL)
	for _, want := range []string{
		`source      = "${path.module}/conn3x_ansible_module.py"`,
		`interpreter = ["python3"]`,
		`module = "community.general.xattr"`,
		`follow = true`,
		`mode   = 420`,
		`value  = "finance"`,
		`extra  = { "a-b" = [1, "x", null] }`,
		`module = "ansible.builtin.wait_for_x"`,
		`delay = "1"`,
		`port = "22"`,
		// A short name stays as written, for the program to route on the
		// host: gem is community.general.gem, not a builtin.
		`module = "wait_for_x"`,
		"TODO(convert): This runs community.general.xattr on the host through conn3x_ansible_module.py",
		"The task names wait_for_x without its collection, so the program finds it on the host as Ansible does",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if len(res.Notes) != 3 {
		t.Errorf("want a note on each step, got %+v", res.Notes)
	}
	if len(res.Files) != 1 || string(res.Files[HostModuleFile]) != string(hostModuleSource) {
		t.Fatalf("want the program once in Files, got %d files", len(res.Files))
	}
}

// A play's collections go to the program, which looks a short name up in
// them first; a full name doesn't need them, and a role doesn't see them.
func TestHostModulesPlayCollections(t *testing.T) {
	res := convertHostModules(t, `- hosts: box
  collections: [my.coll, community.general]
  tasks:
    - ssh_config: { host: web, hostname: 192.0.2.1, ssh_config_file: /etc/ssh/ssh_config }
    - community.general.xattr: { path: /a, key: k }
`)
	out := string(res.HCL)
	if len(res.Review) != 0 || strings.Count(out, `collections = ["my.coll", "community.general"]`) != 1 || !strings.Contains(out, `module      = "ssh_config"`) {
		t.Fatalf("review %+v:\n%s", res.Review, out)
	}
}

// What the converter can't write out, or that a script step can't run
// safely, stays for review with why.
func TestHostModulesRefuses(t *testing.T) {
	for want, task := range map[string]string{
		"looks like a secret": "community.general.foo: { login_password: x }",
		"sets no_log":         "community.general.foo: { name: x }\n      no_log: true",
		// An unknown module's arguments are free text, so its loop's items
		// are withheld first (#2220, the structural rule).
		"loops over items it reads":   "community.general.foo: { name: \"{{ item }}\" }\n      loop: [a, b]",
		"Jinja expression":            "community.general.foo: { name: \"{{ lookup('env', 'X') }}\" }",
		"isn't a play variable":       "community.general.foo: { name: \"{{ nope }}\" }",
		"runs on the controller":      "pause: { seconds: 1 }",
		"as PowerShell":               "ansible.windows.win_foo: { name: x }",
		"through become_user":         "community.general.foo: { name: x }\n      become_user: app",
		"can't split into key=value":  "community.general.foo: just words",
		"isn't NAME or NAMESPACE":     "community.foo: { name: x }",
		"uses async":                  "community.general.foo: { name: x }\n      async: 10",
		"a number HCL can't write":    "community.general.foo: { n: .inf }",
		"uses a YAML anchor or alias": "community.general.foo: { a: &x 1, b: *x }",
		"delegates to the controller": "community.general.foo: { name: x }\n      delegate_to: localhost",
		"merges in or builds keys":    "community.general.foo: { m: { <<: { a: 1 } } }",
	} {
		res := convertHostModules(t, "- hosts: box\n  become: true\n  tasks:\n    - name: t\n      "+task+"\n")
		if len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, want) {
			t.Errorf("%s: want review %q, got %+v", task, want, res.Review)
		}
		if res.Files != nil {
			t.Errorf("%s: the program is written only when a step runs it", task)
		}
	}
}

// In a role, the program goes in the role's circuit directory, and a role
// default stays a variable.
func TestHostModulesRole(t *testing.T) {
	dir := writeRole(t, map[string]string{
		"defaults/main.yml": "report_owner: finance\n",
		"tasks/main.yml":    "- name: Tag\n  community.general.xattr: { path: /srv/r.csv, key: owner, value: \"{{ report_owner }}\" }\n",
	})
	res, err := ConvertRoleWith(dir, Options{HostModules: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) != 0 {
		t.Fatalf("review: %+v", res.Review)
	}
	if string(res.Files[HostModuleFile]) != string(hostModuleSource) {
		t.Fatal("the role's circuit lacks the program")
	}
	if main := string(res.Files["main.circuit.hcl"]); !strings.Contains(main, "value = var.report_owner") {
		t.Fatalf("want the default as a variable:\n%s", main)
	}
}
