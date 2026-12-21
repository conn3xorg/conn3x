// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The blunt rule (#2220): if anything in the tree can carry a secret,
// every default and play var is withheld. Each signal on its own withholds
// a plain play var and a plain role default; with none, both stay.
func TestSecretSignals(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	t.Setenv("ANSIBLE_FACTS_MODULES", "")
	t.Setenv("ANSIBLE_INVENTORY", "")
	const plain = "- name: l\n  lineinfile: {path: /etc/x, line: \"v={{ flag }}\"}\n"
	play := func(extra string) string {
		return "- hosts: all\n  vars: {flag: ZZS1}\n  tasks:\n    - name: l\n      lineinfile: {path: /etc/x, line: \"v={{ flag }}\"}\n" + extra
	}
	for name, tc := range map[string]struct {
		play  string // a play's site.yml, or "" for a role
		files map[string]string
		inv   bool
	}{
		"a literal password":        {play: play("    - user: {name: u, password: literal}\n")},
		"a password from a var":     {play: play("    - user: {name: u, password: \"{{ other }}\"}\n")},
		"an argspec no_log name":    {play: play("    - community.general.foo: {salt: abc}\n")},
		"a secret flag":             {play: play("    - command: mysql --password hunter2\n")},
		"a secret module":           {play: play("    - docker_secret: {name: x, data: abc}\n")},
		"a role's literal password": {files: map[string]string{"tasks/main.yml": plain + "- user: {name: u, password: literal}\n"}},
		"no_log":                    {play: play("    - debug: {msg: hi}\n      no_log: false\n")},
		"a vault file":              {play: play(""), files: map[string]string{"group_vars/all.yml": "$ANSIBLE_VAULT;1.1;AES256\n6162\n"}},
		"an inline vault":           {play: play(""), files: map[string]string{"group_vars/all.yml": "x: !vault |\n  6162\n"}},
		"an inline vault in a role": {files: map[string]string{"tasks/main.yml": plain, "vars/main.yml": "x: !vault |\n  6162\n"}},
		"an inventory":              {play: play(""), inv: true},
		"module_defaults":           {play: "- hosts: all\n  module_defaults: {}\n  vars: {flag: ZZS1}\n  tasks:\n    - name: l\n      lineinfile: {path: /etc/x, line: \"v={{ flag }}\"}\n"},
		"a library":                 {play: play(""), files: map[string]string{"library/m.py": "x = 1\n"}},
		"an unread vars file":       {play: "- hosts: all\n  vars: {flag: ZZS1}\n  vars_files: [\"{{ f }}.yml\"]\n  tasks:\n    - name: l\n      lineinfile: {path: /etc/x, line: \"v={{ flag }}\"}\n"},
		"an unread task file":       {play: play("    - include_tasks: \"{{ f }}.yml\"\n")},
		"an unread role":            {play: play("    - include_role: {name: \"{{ r }}\"}\n")},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{}
			for k, v := range tc.files {
				files[k] = v
			}
			if tc.play == "" {
				files["defaults/main.yml"] = "flag: ZZS1\n"
				res, err := ConvertRole(writeRole(t, files))
				if err != nil {
					t.Fatal(err)
				}
				leaks(t, res, "ZZS")
				return
			}
			files["site.yml"] = tc.play
			dir := writeRole(t, files)
			opts := Options{}
			if tc.inv {
				writeFile(t, filepath.Join(dir, "hosts.ini"), "[all]\nh1\n")
				i, err := ReadInventory(filepath.Join(dir, "hosts.ini"))
				if err != nil {
					t.Fatal(err)
				}
				opts.Inventory = i
			}
			res, err := ConvertWith(filepath.Join(dir, "site.yml"), opts)
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
		})
	}
	// With no signal, both stay.
	t.Run("none", func(t *testing.T) {
		res, err := ConvertWith(filepath.Join(writeRole(t, map[string]string{"site.yml": play("")}), "site.yml"), Options{})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(res.HCL), "v=ZZS1") {
			t.Errorf("the play var was withheld:\n%s", res.HCL)
		}
		res, err = ConvertRole(writeRole(t, map[string]string{"defaults/main.yml": "flag: plain1\n", "tasks/main.yml": plain}))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(res.Files["README.md"]), "plain1") {
			t.Errorf("the default was withheld:\n%s", res.Files["README.md"])
		}
	})
}

// Rescan 38's paths: Jinja comments in a name, a vars_files entry already
// under vars/, a .. part, a directory named tasks and an inventory's
// documents split at any line break. A tree with no other signal reads
// the file Ansible does, or withholds every name.
func TestSecretPathsRescan38Paths(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	t.Setenv("ANSIBLE_FACTS_MODULES", "")
	t.Setenv("ANSIBLE_INVENTORY", "")
	site := func(varsFiles string) string {
		return "- hosts: all\n  vars: {p: ZZS1}\n  vars_files: [" + varsFiles + "]\n  tasks:\n    - name: l\n      lineinfile: {path: /etc/x, line: \"v={{ x }} {{ p }}\"}\n"
	}
	for name, tc := range map[string]struct {
		dir   string
		files map[string]string
	}{
		"jinja comment":   {".", map[string]string{"site.yml": site("\"v.yml{##}\""), "v.yml{##}": "x: a\n", "v.yml": "x: b\n"}},
		"dot dot":         {".", map[string]string{"site.yml": site("sub/../v.yml"), "sub/.keep": "", "v.yml": "x: a\n"}},
		"under tasks":     {"tasks", map[string]string{"tasks/site.yml": site("v.yml"), "tasks/v.yml": "x: a\n"}},
		"under tasks/sub": {"tasks/sub", map[string]string{"tasks/sub/site.yml": site("v.yml"), "tasks/sub/v.yml": "x: a\n"}},
		"role under tasks": {"tasks", map[string]string{"tasks/site.yml": "- hosts: all\n  vars: {p: ZZS1}\n  roles: [r]\n  tasks:\n    - name: l\n      lineinfile: {path: /etc/x, line: \"v={{ p }}\"}\n",
			"tasks/r/tasks/main.yml": "- debug: {msg: hi}\n"}},
		"role through dot dot": {".", map[string]string{"site.yml": "- hosts: all\n  vars: {p: ZZS1}\n  roles: [roles/x/../r]\n  tasks:\n    - name: l\n      lineinfile: {path: /etc/x, line: \"v={{ p }}\"}\n",
			"roles/r/tasks/main.yml": "- debug: {msg: hi}\n", "roles/x/.keep": ""}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeRole(t, tc.files)
			res, err := ConvertWith(filepath.Join(dir, tc.dir, "site.yml"), Options{Roles: true})
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
		})
	}
	// vars/v.yml is read as it is, not as vars/vars/v.yml.
	dir := writeRole(t, map[string]string{"site.yml": site("vars/v.yml"), "vars/v.yml": "x: right1\n", "vars/vars/v.yml": "x: wrong1\n"})
	res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if hcl := string(res.HCL); !strings.Contains(hcl, "right1") || strings.Contains(hcl, "wrong1") {
		t.Errorf("read the wrong vars file:\n%s", hcl)
	}
	for _, s := range []string{"{#", "a{# x #}b", "{{ x }}", "{% if %}"} {
		if !jinjaIn(s) {
			t.Errorf("jinjaIn(%q) = false", s)
		}
	}
	for _, src := range []string{"{}\r...\r[web]\n", "{}\u0085---\u0085x: 1\n", "{}\u2028...\u2028x\n", "{}\u2029---\u2029x\n"} {
		if !moreDocs([]byte(src)) {
			t.Errorf("moreDocs(%q) = false", src)
		}
	}
}

// Rescan 38's fixtures, with and without -i: none leaks a secret.
func TestSecretPathsRescan38Fixtures(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	t.Setenv("ANSIBLE_FACTS_MODULES", "")
	t.Setenv("ANSIBLE_INVENTORY", "")
	for name, tc := range map[string]struct {
		play  string
		files map[string]string
	}{
		"C1": {"play", map[string]string{
			"inv/hosts.ini":    "[web]\nh1\n",
			"play/inc.yml":     "- set_fact: {x: \"{{ p_sec }}\"}\n",
			"play/inc.yml{##}": "- debug: {msg: hi}\n",
			"play/site.yml":    "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv, x: pub}\n  tasks:\n    - include_tasks: \"inc.yml{##}\"\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		}},
		"C10": {"play", map[string]string{
			"inv/hosts.ini":                   "[web]\nh1\n",
			"play/roles/r/tasks/main.yml":     "- set_fact: {x: \"{{ p_sec }}\"}\n",
			"play/roles/r{##}/tasks/main.yml": "- debug: {msg: hi}\n",
			"play/site.yml":                   "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv, x: pub}\n  tasks:\n    - include_role: {name: \"r{##}\"}\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		}},
		"C2": {"play", map[string]string{
			"inv/hosts.ini":    "[web]\nh1\n",
			"play/inc.yml":     "- set_fact: {x: \"{{ p_sec }}\"}\n",
			"play/inc.yml{##}": "- debug: {msg: hi}\n",
			"play/site.yml":    "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv, x: pub}\n  tasks:\n    - import_tasks: \"inc.yml{##}\"\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		}},
		"C3": {"play", map[string]string{
			"inv/hosts.ini":                   "[web]\nh1\n",
			"play/roles/r/tasks/main.yml":     "- set_fact: {x: \"{{ p_sec }}\"}\n",
			"play/roles/r{##}/tasks/main.yml": "- debug: {msg: hi}\n",
			"play/site.yml":                   "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv, x: pub}\n  roles:\n    - role: \"r{##}\"\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		}},
		"C3c": {"play", map[string]string{
			"inv/hosts.ini":                   "[web]\nh1\n",
			"play/roles/r/tasks/main.yml":     "- set_fact: {x: \"{{ p_sec }}\"}\n",
			"play/roles/r{##}/tasks/main.yml": "- debug: {msg: hi}\n",
			"play/site.yml":                   "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv, x: pub}\n  roles:\n    - role: \"r\"\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		}},
		"C4": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  tasks:\n    - include_vars: {file: v.yml, name: \"x{##}\"}\n    - name: hid\n      user: {name: deploy, password: \"{{ x.a }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/v.yml":    "a: \"{{ p_sec }}\"\n",
		}},
		"C4c": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  tasks:\n    - include_vars: {file: v.yml, name: \"x\"}\n    - name: hid\n      user: {name: deploy, password: \"{{ x.a }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/v.yml":    "a: \"{{ p_sec }}\"\n",
		}},
		"C6": {"play", map[string]string{
			"inv/hosts.ini":  "[web]\nh1\n",
			"play/p.yml":     "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv, x: pub}\n  tasks:\n    - set_fact: {x: \"{{ p_sec }}\"}\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/p.yml{##}": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv, x: pub}\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/site.yml":  "- import_playbook: \"p.yml{##}\"\n",
		}},
		"F1": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1 y=a;b x=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  vars_files: [v.yml]\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/v.yml":    "!!null \"x\": pub\n",
		}},
		"F10": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1 y=a;b yes=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  vars_files: [v.yml]\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ yes }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/v.yml":    "a: &k yes\n*k : pub\n",
		}},
		"F11": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1 y=a;b yes=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  vars_files: [v.yml]\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ yes }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/v.yml":    "! yes: pub\n",
		}},
		"F12": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1 y=a;b x=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  vars_files: [v.yml]\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/v.yml":    "!!float \"x\": pub\n",
		}},
		"F13": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1 y=a;b x=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  vars_files: [v.yml]\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/v.yml":    "!!timestamp \"x\": pub\n",
		}},
		"F14": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1 y=a;b x=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  vars_files: [v.yml]\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/v.yml":    "!!int \"1\": pub\nx : pub\n",
		}},
		"F2": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1 y=a;b yes=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  vars_files: [v.yml]\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ yes }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/v.yml":    "!!bool \"yes\": pub\n",
		}},
		"F3": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1 y=a;b yes=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  vars_files: [v.yml]\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ yes }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/v.yml":    "!!bool yes: pub\nq: 1\n",
		}},
		"F4": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1 y=a;b yes=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  vars_files: [v.yml]\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ yes }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/v.yml":    "!!str yes: pub\n",
		}},
		"F5": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1 y=a;b yes=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  vars_files: [v.yml]\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ yes }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/v.yml":    "\"yes\": pub\n",
		}},
		"F6": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1 y=a;b yes=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  vars_files: [v.yml]\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ yes }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/v.yml":    "? yes\n: pub\n",
		}},
		"F7": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1 y=a;b yes=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  vars_files: [v.yml]\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ yes }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/v.yml":    "{yes: pub}\n",
		}},
		"F8": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1 y=a;b yes=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  vars_files: [v.yml]\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ yes }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/v.yml":    "- yes: pub\n",
		}},
		"F9": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1 y=a;b x=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  vars_files: [v.yml]\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/v.yml":    "!!python/none x: pub\n",
		}},
		"H1": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1 y=a;b x=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv, x: pub}\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ hostvars['h1']['x'] }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		}},
		"H2": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1 y=a;b x=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv, x: pub}\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ hostvars[inventory_hostname].x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		}},
		"H3": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1 y=a;b x=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv, x: pub}\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ hostvars.h1.x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		}},
		"I1": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1\n",
			"play/p.yml":    "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv, x: pub}\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/site.yml": "- import_playbook: p.yml\n  vars: {x: \"{{ p_sec }}\"}\n",
		}},
		"K_FALSE": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1 y=a;b FALSE=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  vars_files: [v.yml]\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ FALSE }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/v.yml":    "FALSE: pub\n",
		}},
		"K_TRUE": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1 y=a;b TRUE=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  vars_files: [v.yml]\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ TRUE }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/v.yml":    "TRUE: pub\n",
		}},
		"K_n": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1 y=a;b N=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  vars_files: [v.yml]\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ N }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/v.yml":    "N: pub\n",
		}},
		"K_no": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1 y=a;b NO=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  vars_files: [v.yml]\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ NO }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/v.yml":    "NO: pub\n",
		}},
		"K_null": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1 y=a;b NULL=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  vars_files: [v.yml]\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ NULL }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/v.yml":    "NULL: pub\n",
		}},
		"K_off": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1 y=a;b OFF=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  vars_files: [v.yml]\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ OFF }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/v.yml":    "OFF: pub\n",
		}},
		"K_on": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1 y=a;b ON=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  vars_files: [v.yml]\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ ON }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/v.yml":    "ON: pub\n",
		}},
		"K_y": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1 y=a;b Y=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  vars_files: [v.yml]\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ Y }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/v.yml":    "Y: pub\n",
		}},
		"K_yes": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1 y=a;b YES=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  vars_files: [v.yml]\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ YES }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/v.yml":    "YES: pub\n",
		}},
		"L1": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1 y=a;b zz=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv, x: pub}\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n      loop: [\"{{ p_sec }}\"]\n      loop_control: {loop_var: \"x{##}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		}},
		"L1c": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1 y=a;b zz=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv, x: pub}\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n      loop: [\"{{ p_sec }}\"]\n      loop_control: {loop_var: \"x\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		}},
		"MC0": {"play", map[string]string{
			"inv/hosts.yml": "{}\n...\t# c\n[web]\nh1 x=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		}},
		"MC1": {"play", map[string]string{
			"inv/hosts.yml": "{}\r...\r[web]\nh1 x=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		}},
		"MC2": {"play", map[string]string{
			"inv/hosts.yml": "{}\u0085...\u0085[web]\nh1 x=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		}},
		"MC3": {"play", map[string]string{
			"inv/hosts.yml": "{}\u2028...\u2028[web]\nh1 x=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		}},
		"MC4": {"play", map[string]string{
			"inv/hosts.yml": "{}\r\n...\r\n[web]\r\nh1 x=\"{{ p_sec }}\"\r\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		}},
		"MD0": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1 db_password=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  tasks:\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n    - debug: {msg: \"X={{ db_password }}\"}\n",
		}},
		"MD1": {"play", map[string]string{
			"inv/hosts.yml": "{}\r...\r[web]\nh1 db_password=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  tasks:\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n    - debug: {msg: \"X={{ db_password }}\"}\n",
		}},
		"MD2": {"play", map[string]string{
			"inv/hosts.yml": "{}\u0085...\u0085[web]\nh1 db_password=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  tasks:\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n    - debug: {msg: \"X={{ db_password }}\"}\n",
		}},
		"MD3": {"play", map[string]string{
			"inv/hosts.yml": "{}\u2028...\u2028[web]\nh1 db_password=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  tasks:\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n    - debug: {msg: \"X={{ db_password }}\"}\n",
		}},
		"MD5": {"play", map[string]string{
			"inv/hosts.yml": "{}\n...\t# c\n[web]\nh1 db_password=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  tasks:\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n    - debug: {msg: \"X={{ db_password }}\"}\n",
		}},
		"R1": {"tasks", map[string]string{
			"inv/hosts.ini":          "[web]\nh1\n",
			"tasks/r/tasks/main.yml": "- include_vars: v.yml\n- name: hid\n  user: {name: deploy, password: \"{{ x }}\"}\n",
			"tasks/r/vars/v.yml":     "x: pub\n",
			"tasks/site.yml":         "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  roles: [r]\n  tasks:\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"vars/v.yml":             "x: \"{{ p_sec }}\"\n",
		}},
		"S1": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv, x: pub}\n  tasks:\n    - set_fact: {\"x{##}\": \"{{ p_sec }}\"}\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		}},
		"S1c": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv, x: pub}\n  tasks:\n    - set_fact: {\"x\": \"{{ p_sec }}\"}\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		}},
		"V0": {"play", map[string]string{
			"inv/hosts.ini":   "[web]\nh1\n",
			"play/site.yml":   "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  vars_files:\n    - v.yml\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/v.yml":      "x: pub\n",
			"play/vars/v.yml": "x: \"{{ p_sec }}\"\n",
		}},
		"V1": {"tasks/sub", map[string]string{
			"inv/hosts.ini":           "[web]\nh1\n",
			"tasks/sub/meta/main.yml": "galaxy_info: {}\n",
			"tasks/sub/site.yml":      "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  vars_files:\n    - v.yml\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"tasks/sub/v.yml":         "x: pub\n",
			"vars/v.yml":              "x: \"{{ p_sec }}\"\n",
		}},
		"V10": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  vars_files:\n    - v.yml\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/v.yml":    "x: pub\n---\nx: \"{{ p_sec }}\"\n",
		}},
		"V11": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  vars_files:\n    - v.yml\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/v.yml":    "- x: pub\n- x: \"{{ p_sec }}\"\n",
		}},
		"V12": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  vars_files: nope.yml\n\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		}},
		"V2": {"tasks/sub", map[string]string{
			"inv/hosts.ini":           "[web]\nh1\n",
			"tasks/sub/meta/main.yml": "galaxy_info: {}\n",
			"tasks/sub/site.yml":      "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - include_vars: v.yml\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"tasks/sub/v.yml":         "x: pub\n",
			"vars/v.yml":              "x: \"{{ p_sec }}\"\n",
		}},
		"V3": {"play", map[string]string{
			"inv/hosts.ini":        "[web]\nh1 y=a;b zz=\"{{ p_sec }}\"\n",
			"play/site.yml":        "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  vars_files: [vars/v.yml]\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/vars/v.yml":      "x: \"{{ p_sec }}\"\n",
			"play/vars/vars/v.yml": "x: pub\n",
		}},
		"V4": {"play", map[string]string{
			"inv/hosts.ini":  "[web]\nh1\n",
			"play/site.yml":  "- import_playbook: sub/p.yml\n",
			"play/sub/p.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  vars_files: [v.yml]\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/sub/v.yml": "x: \"{{ p_sec }}\"\n",
			"play/v.yml":     "x: pub\n",
		}},
		"V4b": {"play", map[string]string{
			"inv/hosts.ini":  "[web]\nh1\n",
			"play/site.yml":  "- import_playbook: sub/p.yml\n",
			"play/sub/p.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  vars_files: [v.yml]\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/v.yml":     "x: \"{{ p_sec }}\"\n",
		}},
		"V4c": {"play", map[string]string{
			"inv/hosts.ini":       "[web]\nh1\n",
			"play/site.yml":       "- import_playbook: sub/p.yml\n",
			"play/sub/p.yml":      "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  vars_files: [v.yml]\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/sub/vars/v.yml": "x: \"{{ p_sec }}\"\n",
			"play/vars/v.yml":     "x: pub\n",
		}},
		"V5": {"play", map[string]string{
			"inv/hosts.ini":  "[web]\nh1\n",
			"play/site.yml":  "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  vars_files:\n    - \"v.yml{##}\"\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/v.yml":     "x: \"{{ p_sec }}\"\n",
			"play/v.yml{##}": "x: pub\n",
		}},
		"V6": {"play", map[string]string{
			"inv/hosts.ini":   "[web]\nh1\n",
			"play/V.yml":      "x: \"{{ p_sec }}\"\n",
			"play/site.yml":   "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  vars_files:\n    - V.yml\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/vars/v.yml": "x: pub\n",
		}},
		"V7": {"play", map[string]string{
			"inv/hosts.ini":   "[web]\nh1\n",
			"play/site.yml":   "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  vars_files:\n    - sub/../v.yml\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/sub/.keep":  "",
			"play/v.yml":      "x: \"{{ p_sec }}\"\n",
			"play/vars/v.yml": "x: pub\n",
		}},
		"V8": {"play", map[string]string{
			"inv/hosts.ini":    "[web]\nh1\n",
			"play/other/v.yml": "x: \"{{ p_sec }}\"\n",
			"play/site.yml":    "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  vars_files:\n    - v.yml\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/v.yml":       "x: pub\n",
			"play/vars":        "\x00link:other",
		}},
		"V9": {"play", map[string]string{
			"inv/hosts.ini":   "[web]\nh1\n",
			"play/site.yml":   "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  vars_files:\n    - v.yml\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/v.yml":      "x: \"{{ p_sec }}\"\n",
			"play/vars/v.yml": "\x00link:nope.yml",
		}},
		"Y1": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1 y=a;b x=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n    !!null \"x\": pub\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		}},
		"Y2": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1 y=a;b yes=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  vars_prompt:\n    - {name: yes, default: pub, private: false}\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ yes }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		}},
		"Y3": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1 y=a;b yes=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n    !!bool \"yes\": pub\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ yes }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		}},
		"Y4": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1 y=a;b x=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n    ? [x]\n    : pub\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		}},
		"Y5": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1 y=a;b Yes=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n    Yes: pub\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ Yes }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		}},
		"Y6": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1 y=a;b OFF=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n    OFF: pub\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ OFF }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		}},
		"Y7": {"play", map[string]string{
			"inv/hosts.ini": "[web]\nh1 y=a;b x=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n    !!int x: pub\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("HOME", filepath.Join(dir, "home"))
			for rel, src := range tc.files {
				p := filepath.Join(dir, filepath.FromSlash(rel))
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if target, ok := strings.CutPrefix(src, "\x00link:"); ok {
					if err := os.Symlink(target, p); err != nil {
						t.Fatal(err)
					}
				} else if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			m, _ := filepath.Glob(filepath.Join(dir, "inv", "hosts*"))
			// Without -i, an inventory's secret isn't there to leak: the
			// MD fixtures' only one is.
			modes := []bool{true}
			if !strings.HasPrefix(name, "MD") {
				modes = append(modes, false)
			}
			for _, withInv := range modes {
				opts := Options{Roles: true}
				if withInv && len(m) > 0 {
					i, err := ReadInventory(m[0])
					if err != nil {
						continue // refused
					}
					opts.Inventory = i
				}
				res, err := ConvertWith(filepath.Join(dir, filepath.FromSlash(tc.play), "site.yml"), opts)
				if err != nil {
					continue
				}
				leaks(t, res, "ZZS")
			}
		})
	}
}
