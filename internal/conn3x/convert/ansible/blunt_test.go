// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"os"
	"path/filepath"
	"regexp"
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

// Rescan 39's routes past the blunt rule's signals: module arguments
// given as a YAML alias or built whole by a template, a role's meta or
// tasks read from main.json or main, a JSON Vault value, and arguments
// only a module's argspec marks no_log. Each fixture holds a secret,
// ZZS, and a plain value, plainvalue; neither may reach the output.
func TestSecretPathsRescan39(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	t.Setenv("ANSIBLE_FACTS_MODULES", "")
	t.Setenv("ANSIBLE_INVENTORY", "")
	for name, files := range map[string]map[string]string{
		"q1": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - debug: {msg: \"{{ item.name }}\"}\n      loop:\n        - &u {name: d, password: \"{{ sv }}\"}\n    - user: *u\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"q2": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - debug: {msg: hi}\n      loop: [1]\n      loop_control:\n        label: &u {name: d, password: \"{{ sv }}\"}\n    - user: *u\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"q3": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - debug: {msg: hi}\n      with_items:\n        - &u {name: d, password: \"{{ sv }}\"}\n    - user:\n      args: *u\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"q4": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - debug: {msg: hi}\n      when: &u {name: d, password: \"{{ sv }}\"}\n    - user: *u\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"q5": {
			"site.yml": "- hosts: db\n  gather_facts: false\n  tasks:\n    - debug: {msg: \"{{ item.name }}\"}\n      loop:\n        - &u {name: d, password: \"{{ sv }}\"}\n- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - user: *u\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"q1r": {
			"roles/r/defaults/main.yml": "sv: ZZS_sv\n",
			"roles/r/tasks/main.yml":    "- debug: {msg: \"{{ item.name }}\"}\n  loop:\n    - &u {name: d, password: \"{{ sv }}\"}\n- user: *u\n",
		},
		"m3": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n    uargs: \"{{ dict([['name','d'],['pass'~'word', sv]]) }}\"\n  tasks:\n    - user: \"{{ uargs }}\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"m11": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n    uargs: \"{{ base | combine(extra) }}\"\n    base: {name: d}\n    extra: \"{{ dict([['pass'~'word', sv]]) }}\"\n  tasks:\n    - ansible.builtin.user: \"{{ uargs }}\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"m12": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - set_fact:\n        uargs: \"{{ dict([['name','d'],['pass'~'word', sv]]) }}\"\n    - user: \"{{ uargs }}\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"m13": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - user: \"{{ lookup('vars', 'uargs') }}\"\n      vars:\n        uargs: \"{{ dict([['name','d'],['pass'~'word', sv]]) }}\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"m14": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n    ulist:\n      - \"{{ dict([['name','d'],['pass'~'word', sv]]) }}\"\n  tasks:\n    - user: \"{{ item }}\"\n      loop: \"{{ ulist }}\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"m15": {
			"roles/r/defaults/main.yml": "sv: ZZS_sv\nplainv: plainvalue\nuargs: \"{{ dict([['name','d'],['pass'~'word', sv]]) }}\"\n",
			"roles/r/tasks/main.yml":    "- user: \"{{ uargs }}\"\n- name: ctl2\n  file: {path: \"/srv/{{ sv }}\", state: directory}\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"fm_main.json": {
			"roles/dep/tasks/main.yml": "- user: {name: d, password: \"{{ sv }}\"}\n",
			"roles/r/meta/main.json":   "{\"dependencies\":[\"dep\"]}\n",
			"roles/r/tasks/main.yml":   "- debug: {msg: x}\n",
			"site.yml":                 "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  roles: [r]\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"fm_main": {
			"roles/dep/tasks/main.yml": "- user: {name: d, password: \"{{ sv }}\"}\n",
			"roles/r/meta/main":        "dependencies: [dep]\n",
			"roles/r/tasks/main.yml":   "- debug: {msg: x}\n",
			"site.yml":                 "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  roles: [r]\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"rm_main.json": {
			"roles/dep/tasks/main.yml":  "- user: {name: d, password: \"{{ dbpw }}\"}\n",
			"roles/r/defaults/main.yml": "sv: ZZS_sv\nplainv: plainvalue\n",
			"roles/r/meta/main.json":    "{\"dependencies\":[{\"role\":\"dep\",\"dbpw\":\"{{ sv }}\"}]}\n",
			"roles/r/tasks/main.yml":    "- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"rm_main": {
			"roles/dep/tasks/main.yml":  "- user: {name: d, password: \"{{ dbpw }}\"}\n",
			"roles/r/defaults/main.yml": "sv: ZZS_sv\nplainv: plainvalue\n",
			"roles/r/meta/main":         "dependencies: [{role: dep, dbpw: \"{{ sv }}\"}]\n",
			"roles/r/tasks/main.yml":    "- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"v1": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars_files: [v.json]\n  tasks:\n    - name: show\n      debug: {msg: \"X={{ sv }} {{ plainv }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      copy: {dest: /etc/x, content: \"{{ sv }}\"}\n",
			"v.json":   "{\"sv\": {\"__ansible_vault\": \"\\u0024ANSIBLE_VAULT;1.1;AES256\\n37666632326332383664313032303365326631376232653464366230613931373462623665366461\\n3334333136313739386361303761646132323438363435390a633465653063313162613231643962\\n64303333633765656130393265373130313466323065666639646565376261373265626236353337\\n3738373537326262350a643963383435653039623830613531303934626166386439303665303563\\n3739\\n\"}, \"plainv\": \"plainvalue\"}",
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeRole(t, files)
			var res Result
			var err error
			if _, ok := files["site.yml"]; ok {
				res, err = ConvertWith(filepath.Join(dir, "site.yml"), Options{Roles: true})
			} else {
				res, err = ConvertRole(filepath.Join(dir, "roles", "r"))
			}
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
			if name == "v1" {
				leaks(t, res, "plainvalue")
			}
		})
	}
	// A JSON Vault value alone, its $ escaped, is a signal.
	res, err := ConvertWith(filepath.Join(writeRole(t, map[string]string{
		"site.yml": "- hosts: all\n  vars_files: [v.json]\n  tasks:\n    - name: l\n      lineinfile: {path: /etc/x, line: \"v={{ plainv }}\", create: true}\n",
		"v.json":   "{\"sv\": {\"__ansible_vault\": \"\\u0024ANSIBLE_VAULT;1.1;AES256\\n6162\\n\"}, \"plainv\": \"ZZSplain\"}",
	}), "site.yml"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	leaks(t, res, "ZZS")
}

// An argument a module's argspec marks no_log is a signal whatever its
// name and value, from the generated table: one from the module, one its
// collection shares, one a collection it depends on shares, and copy's
// content (#2273). So is a module the table doesn't know; a known one
// with none of them isn't.
func TestSecretSignalsTable(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	t.Setenv("ANSIBLE_FACTS_MODULES", "")
	t.Setenv("ANSIBLE_INVENTORY", "")
	play := func(task string) string {
		return "- hosts: all\n  vars: {flag: ZZS1}\n  tasks:\n    - name: l\n      lineinfile: {path: /etc/x, line: \"v={{ flag }}\", create: true}\n    - " + task + "\n"
	}
	for _, task := range []string{
		"cisco.nxos.nxos_vrrp: {group: 1, authentication: abc}",
		"purestorage.flasharray.purefa_kmip: {name: k, ca_certificate: abc}",
		"purestorage.flasharray.purefa_kmip: {name: k, api_token: abc}",
		"arista.eos.eos_config: {lines: [x], provider: abc}",
		"copy: {dest: /etc/y, content: literal}",
		"ansible.windows.win_powershell: {script: x, parameters: {value: abc}}",
		"win_powershell: {script: x, value: abc}",
		"some.uninstalled.module: {a: 1}",
		"user: {name: u, password: \"{{ flag }}\"}",
		"user: *u",
		"user:\n      args: *u",
		"user: \"{{ uargs }}\"",
		"user: name=u {{ extra }}",
		"ansible.builtin.user: \"{{ item }}\"\n      loop: [a]",
		"command: \"{{ cmd }}\"",
	} {
		src := play(task)
		if strings.Contains(task, "*u") {
			src = strings.Replace(src, "  tasks:\n", "  tasks:\n    - debug: {msg: hi}\n      loop: [&u {name: u}]\n", 1)
		}
		res, err := ConvertWith(filepath.Join(writeRole(t, map[string]string{"site.yml": src}), "site.yml"), Options{})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(res.HCL), "v=ZZS1") {
			t.Errorf("%s: the play var was written:\n%s", task, res.HCL)
		}
	}
	for _, task := range []string{"ansible.posix.acl: {path: /a, entity: bob, etype: user, permissions: r}", "user: name=u shell={{ sh }}", "command: \"{{ cmd }} --version\""} {
		res, err := ConvertWith(filepath.Join(writeRole(t, map[string]string{"site.yml": play(task)}), "site.yml"), Options{})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(res.HCL), "v=ZZS1") {
			t.Errorf("%s: the play var was withheld:\n%s", task, res.HCL)
		}
	}
	// The table parses whole: ansible-core's modules and every collection's.
	if n := len(noLogArgs()); n < 10000 {
		t.Errorf("the table holds %d modules", n)
	}
	for mod, arg := range map[string]string{"ansible.builtin.copy": "content", "ansible.builtin.user": "password", "cisco.nxos.nxos_vrrp": "authentication", "arista.eos.eos_config": "provider"} {
		if args, ok := moduleNoLogArgs(mod); !ok || !args[arg] {
			t.Errorf("%s: %s isn't in the table", mod, arg)
		}
	}
}

// Rescan 40's routes: a play's task lists, roles or a role's meta
// dependencies given as a YAML alias; a nested suboption a module hides
// behind a template, JSON or a key=value string; key=value lines with
// Jinja comments or statements, escapes or odd spaces; and a collection's
// module the table doesn't have, named like one the converter
// translates. Each holds a secret, ZZS, which must not reach the output.
func TestSecretPathsRescan40(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	t.Setenv("ANSIBLE_FACTS_MODULES", "")
	t.Setenv("ANSIBLE_INVENTORY", "")
	for name, files := range map[string]map[string]string{
		"al6": {
			"roles/r/tasks/main.yml": "- name: i\n  copy: {dest: /etc/x, content: \"{{ sv }}\"}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n    zz: &rl\n      - r\n  roles: *rl\n  tasks:\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"al7": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n    zz: &tl\n      - name: i\n        copy: {dest: /etc/x, content: \"{{ sv }}\"}\n  tasks: *tl\n  post_tasks:\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"al11_handlers": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n    zz: &tl\n      - name: i\n        copy: {dest: /etc/x, content: \"{{ sv }}\"}\n  handlers: *tl\n  tasks:\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"al11_post_tasks": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n    zz: &tl\n      - name: i\n        copy: {dest: /etc/x, content: \"{{ sv }}\"}\n  post_tasks: *tl\n  tasks:\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"al11_pre_tasks": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n    zz: &tl\n      - name: i\n        copy: {dest: /etc/x, content: \"{{ sv }}\"}\n  pre_tasks: *tl\n  tasks:\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"d2": {
			"roles/d/tasks/main.yml":    "- name: i\n  copy: {dest: /etc/x, content: \"{{ dv }}\"}\n",
			"roles/r/defaults/main.yml": "plainv: plainvalue\nsv: ZZS_sv\n",
			"roles/r/meta/main.yml":     "galaxy_info: {author: x, deps: &deps [{role: d, dv: \"{{ sv }}\"}]}\ndependencies: *deps\n",
			"roles/r/tasks/main.yml":    "- name: ctl2\n  file: {path: \"/srv/{{ sv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n  roles:\n    - r\n  tasks:\n    - name: ctl3\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"j1": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - name: t\n      cisco.ios.ios_ntp_global:\n        config: \"{{ {'authentication_keys': [{'id': 1, 'algorithm': 'md5', 'key': sv}]} }}\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"u2": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - name: users\n      arista.eos.eos_user:\n        aggregate: \"{{ [{'name': 'bob', 'configured_password': sv}] }}\"\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"j7": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - name: t\n      cisco.ios.ios_ntp_global:\n        config: '{\"authentication_keys\": [{\"id\": 1, \"algorithm\": \"md5\", \"key\": \"{{ sv }}\"}]}'\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"j8": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - name: t\n      community.proxmox.proxmox_node:\n        node_name: pve1\n        subscription: 'state=present key={{ sv }}'\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"j10": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - name: t\n      cisco.ios.ios_ntp_global:\n        config: '{\"peers\": [{\"id\": 1, \"password\": \"{{ sv }}\"}]}'\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"j11": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - name: t\n      cisco.ios.ios_ntp_global:\n        config: \"{{ {'peers': [{'id': 1, 'password': sv}]} }}\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"k1": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - name: t\n      copy: dest={{ '/tmp/x{#}' }} content={{ sv }} mode={{ '0644#}' }}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"k3": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - name: t\n      copy: dest=/tmp/x c\\x6fntent=\\x7b\\x7bsv\\x7d\\x7d\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"k4": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - name: t\n      user: name=bob p\\x61ssword=\\x7b\\x7bsv\\x7d\\x7d\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"k5": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - name: t\n      acme.tools.copy: {dest: /tmp/x, content: '{{ sv }}'}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"k6": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - name: t\n      acme.tools.user: {name: bob, blob: '{{ sv }}'}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"k8": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - name: t\n      copy: dest={{ '/tmp/x{%}' }} content={{ sv }} mode={{ '0644%}' }}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"cc7": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - name: t\n      action: {module: copy, args: 'dest=/etc/x content=\\x7b\\x7bsv\\x7d\\x7d'}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"cc8": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - name: t\n      action: copy dest=/tmp/x c\\x6fntent=\\x7b\\x7bsv\\x7d\\x7d\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"e1": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - name: t\n      copy: \"dest=/tmp/x content\\x1f={{ sv }}\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"e2": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - name: t\n      copy: \"dest=/tmp/x content\\x1c={{ sv }}\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"e3": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - name: t\n      copy: \"dest=/tmp/x \\x1fcontent={{ sv }}\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeRole(t, files)
			res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Roles: true})
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
			if _, ok := files["roles/r/tasks/main.yml"]; ok {
				if res, err = ConvertRole(filepath.Join(dir, "roles", "r")); err != nil {
					t.Fatal(err)
				}
				leaks(t, res, "ZZS")
			}
		})
	}
	for _, v := range []string{"dest=/a b=c\x1ex", "a=b\\x20", "a={# x #}b", "a={% raw %}b", "a=b\u0085c"} {
		if !kvOdd(v) {
			t.Errorf("kvOdd(%q) = false", v)
		}
	}
	if kvOdd("dest=/a content='b c'\tmode=0644") {
		t.Error("a plain line is odd")
	}
	// The table follows a redirect chain to its end, and reads microsoft.ad's
	// argspec form.
	for mod, arg := range map[string]string{"ansible.builtin.mysql_user": "password", "microsoft.ad.user": "password", "cisco.ios.ios_ntp_global": "^"} {
		if args, ok := moduleNoLogArgs(mod); !ok || !args[arg] {
			t.Errorf("%s: no %s in the table", mod, arg)
		}
	}
	if args, _ := moduleNoLogArgs("microsoft.ad.user"); args["Option"] {
		t.Error("microsoft.ad.user hides Option")
	}
}

// Rescan 41's routes: _raw_params or _variable_params as a key, the
// #jinja2: header, an environment variable a no_log argument falls back
// to, another collection's command module, and an args: string naming a
// hidden argument. Each holds a secret, ZZS, which must not reach the
// output.
func TestSecretPathsRescan41(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	t.Setenv("ANSIBLE_FACTS_MODULES", "")
	t.Setenv("ANSIBLE_INVENTORY", "")
	for name, files := range map[string]map[string]string{
		"F1": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n    cargs:\n      dest: /etc/app.conf\n      content: \"token {{ sv }}\\n\"\n  tasks:\n    - name: write the config, arguments from a var\n      copy:\n        _raw_params: \"{{ cargs }}\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"F2": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n    cargs:\n      dest: /etc/app.conf\n      content: \"token {{ sv }}\\n\"\n  tasks:\n    - name: write the config, arguments from a var\n      action: {module: copy, _raw_params: \"{{ cargs }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"F3": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n    cargs:\n      content: \"token {{ sv }}\\n\"\n  tasks:\n    - name: write the config, arguments from a var\n      copy:\n        dest: /etc/app.conf\n      args:\n        _raw_params: \"{{ cargs }}\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"F7": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n    ntp:\n      ntp_keys:\n        - key_id: 1\n          key_type: NTP_AUTH_MD5\n          key_value: \"{{ sv }}\"\n  tasks:\n    - name: ntp keys, config from a var with other delimiters\n      dellemc.enterprise_sonic.sonic_ntp:\n        config: \"#jinja2:variable_start_string:'[[',variable_end_string:']]'\\n[[ ntp ]]\"\n        state: merged\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"F9": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n    cargs:\n      dest: /etc/app.conf\n      content: \"token {{ sv }}\\n\"\n  tasks:\n    - name: write the config, arguments from a var\n      copy:\n        _variable_params: \"{{ cargs }}\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"F10": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n    cargs:\n      content: \"token {{ sv }}\\n\"\n  tasks:\n    - name: write the config, arguments from a var\n      copy:\n        dest: /etc/app.conf\n      args:\n        _variable_params: \"{{ cargs }}\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"F11": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n    cargs:\n      dest: /etc/app.conf\n      content: \"token {{ sv }}\\n\"\n  tasks:\n    - name: write the config, arguments from a var\n      copy:\n        _raw_params: \"#jinja2:variable_start_string:'[[',variable_end_string:']]'\\n[[ cargs ]]\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"F12": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n    cargs:\n      dest: /etc/app.conf\n      content: \"token {{ sv }}\\n\"\n  tasks:\n    - name: write the config, arguments from a var\n      local_action: {module: copy, _raw_params: \"{{ cargs }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"E6": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - name: gcp\n      google.cloud.gcp_compute_address:\n        region: us-central1\n        state: present\n      environment:\n        GCP_SERVICE_ACCOUNT_CONTENTS: \"{{ sv }}\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"ff2": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - name: routeros kv escaped key\n      community.routeros.command: commands=/system/identity/print pass\\x77ord={{ sv }}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"m18": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - action: copy\n      args: \"dest=/tmp/x content=abc\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"m25": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - name: copy args literal string\n      copy: dest=/etc/app.conf\n      args: \"content=topsecretliteral mode=0600\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := ConvertWith(filepath.Join(writeRole(t, files), "site.yml"), Options{Roles: true})
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
		})
	}
	// The same at a play's and a role entry's environment.
	for _, play := range []string{
		"- hosts: all\n  vars: {sv: ZZS1}\n  environment: {GCP_SERVICE_ACCOUNT_CONTENTS: x}\n  tasks:\n    - name: l\n      lineinfile: {path: /etc/x, line: \"v={{ sv }}\", create: true}\n",
		"- hosts: all\n  vars: {sv: ZZS1}\n  roles: [{role: r, environment: {GCP_SERVICE_ACCOUNT_CONTENTS: x}}]\n  tasks:\n    - name: l\n      lineinfile: {path: /etc/x, line: \"v={{ sv }}\", create: true}\n",
	} {
		dir := writeRole(t, map[string]string{"site.yml": play, "roles/r/tasks/main.yml": "- debug: {msg: hi}\n"})
		res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Roles: true})
		if err != nil {
			t.Fatal(err)
		}
		leaks(t, res, "ZZS")
	}
	if !jinjaIn("#jinja2:variable_start_string:'[['\n[[ x ]]") {
		t.Error("the #jinja2: header isn't Jinja")
	}
	if freeForm("community.routeros.command") || !freeForm("command") || !freeForm("ansible.windows.win_shell") {
		t.Error("freeForm resolves names wrong")
	}
	if !noLogEnvs()["GCP_SERVICE_ACCOUNT_CONTENTS"] || !routedAway("junos_config") {
		t.Error("the table lacks its environment variables or routed names")
	}
}

// Rescan 42's routes: _raw_params=, _variable_params= or args= in a
// key=value line; an include's apply: with a block's keywords; and a
// name ansible-core routes to a collection that isn't installed. Each
// holds a secret, ZZS, which must not reach the output, in a play and,
// for cr, under -role.
func TestSecretPathsRescan42(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	t.Setenv("ANSIBLE_FACTS_MODULES", "")
	t.Setenv("ANSIBLE_INVENTORY", "")
	for name, files := range map[string]map[string]string{
		"b11": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n    uargs: {content: \"{{ sv }}\"}\n  tasks:\n    - copy: dest=/tmp/x _raw_params={{ uargs }}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"b12": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n    uargs: {content: \"{{ sv }}\"}\n  tasks:\n    - copy: dest=/tmp/x _variable_params={{ uargs }}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"b13": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n    uargs: {content: \"{{ sv }}\"}\n  tasks:\n    - action: copy dest=/tmp/x _raw_params={{ uargs }}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"f11": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n    uargs: {content: \"{{ sv }}\"}\n  tasks:\n    - copy: 'dest=/tmp/x _raw_params=\"{{ uargs }}\"'\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"f12": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n    uargs: {content: \"{{ sv }}\"}\n  tasks:\n    - ansible.builtin.copy: dest=/tmp/x  _variable_params={{ uargs }}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"f13": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n    uargs: {content: \"{{ sv }}\"}\n  tasks:\n    - local_action: ansible.builtin.copy dest=/tmp/x _variable_params={{ uargs }}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"f14": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n    uargs: {content: \"{{ sv }}\"}\n  tasks:\n    - uri: url=http://x _raw_params={{ uargs }}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"c6": {
			"g.yml":    "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - include_tasks: {file: g.yml, apply: {environment: {GCP_SERVICE_ACCOUNT_CONTENTS: \"{{ sv }}\"}}}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"c6b": {
			"g.yml":    "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - include_tasks: g.yml\n      args: {apply: {environment: {GCP_SERVICE_ACCOUNT_CONTENTS: \"{{ sv }}\"}}}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"c6c": {
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - include_role: {name: r, apply: {environment: {GCP_SERVICE_ACCOUNT_CONTENTS: \"{{ sv }}\"}}}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"c6d": {
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - include_role:\n        name: r\n        apply:\n          environment:\n            GCP_SERVICE_ACCOUNT_CONTENTS: \"{{ sv }}\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"ap2": {
			"inc.yml":  "- copy: {dest: /tmp/x}\n",
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - include_tasks: {file: inc.yml, apply: {collections: [community.routeros]}}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"ap5": {
			"inc.yml":  "- copy: {dest: /tmp/x}\n",
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - include_tasks: {file: inc.yml, apply: {environment: \"{{ sv }}\"}}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"ap6": {
			"inc.yml":  "- copy: {dest: /tmp/x}\n",
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - include_tasks:\n        file: inc.yml\n        apply:\n          environment:\n            - GCP_SERVICE_ACCOUNT_CONTENTS: \"{{ sv }}\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"ap7": {
			"roles/r/tasks/main.yml": "- debug: {msg: hi}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - ansible.builtin.include_role:\n        name: r\n        apply:\n          environment:\n            GCP_SERVICE_ACCOUNT_CONTENTS: \"{{ sv }}\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"e2": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - action: copy dest=/tmp/x args=\"content=ZZS_lit\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"a1": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - action: copy dest=/tmp/x args=\"content={{ sv }}\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"a2": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - local_action: copy dest=/tmp/x args=\"content={{ sv }}\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"a3": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n    uargs: {content: \"{{ sv }}\"}\n  tasks:\n    - action: copy dest=/tmp/x args={{ uargs }}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"e11": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n    other: ZZS_other\n  tasks:\n    - local_action: copy dest=/tmp/x args=\"content={{ sv }}\"\n    - debug: {msg: \"{{ other }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"q1": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - kubevirt_vm: {name: x, namespace: d}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"q3": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - helm: {name: x, chart_ref: c, release_namespace: d}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"q5": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - ansible.legacy.helm: {name: x, chart_ref: c, release_namespace: d}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"c9": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - name: gcp\n      google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n      environment:\n        gcp_service_account_contents: \"{{ sv }}\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := ConvertWith(filepath.Join(writeRole(t, files), "site.yml"), Options{Roles: true})
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
		})
	}
	for name, files := range map[string]map[string]string{
		"cr/r1": {
			"roles/r/defaults/main.yml": "sv: ZZS_sv\nuargs: {content: \"{{ sv }}\"}\nplainv: plainvalue\n",
			"roles/r/tasks/main.yml":    "- copy: dest=/tmp/x _raw_params={{ uargs }}\n- name: ctl2\n  file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"cr/r2": {
			"roles/r/defaults/main.yml": "sv: ZZS_sv\nuargs: {content: \"{{ sv }}\"}\nplainv: plainvalue\n",
			"roles/r/tasks/main.yml":    "- copy: dest=/tmp/x _variable_params={{ uargs }}\n- name: ctl2\n  file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"cr/r3": {
			"roles/r/defaults/main.yml": "sv: ZZS_sv\nuargs: {content: \"{{ sv }}\"}\nplainv: plainvalue\n",
			"roles/r/tasks/g.yml":       "- google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"roles/r/tasks/main.yml":    "- include_tasks: {file: g.yml, apply: {environment: {GCP_SERVICE_ACCOUNT_CONTENTS: \"{{ sv }}\"}}}\n- name: ctl2\n  file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"cr/r4": {
			"roles/r/defaults/main.yml": "sv: ZZS_sv\nuargs: {content: \"{{ sv }}\"}\nplainv: plainvalue\n",
			"roles/r/tasks/main.yml":    "- action: copy dest=/tmp/x args=\"content=ZZS_lit\"\n- name: ctl2\n  file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := ConvertRole(filepath.Join(writeRole(t, files), "roles", "r"))
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
		})
	}
}

// Rescan 43's routes: a task's args: overwriting what the module's own
// value gives; reasons and echoes quoting a task's text; a literal in an
// argument a module's argspec hides, copy's content too; a URL's user
// information and a command line's password; and an environment name
// that isn't a plain identifier. Each holds a secret, ZZS, which must
// not reach the output, in a play and, for R*, under -role.
func TestSecretPathsRescan43(t *testing.T) {
	literalOnly := map[string]bool{"h10": true, "h12": true, "p8": true}
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	t.Setenv("ANSIBLE_FACTS_MODULES", "")
	t.Setenv("ANSIBLE_INVENTORY", "")
	for name, files := range map[string]map[string]string{
		"d16": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - include_tasks: {file: g.yml, apply: {environment: {GCP_SERVICE_ACCOUNT_CONTENTS: \"{{ sv }}\"}}}\n      args: {apply: {tags: [x]}}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"d21": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - include_role: {name: r, apply: {environment: {GCP_SERVICE_ACCOUNT_CONTENTS: \"{{ sv }}\"}}}\n      args: {apply: {tags: [x]}}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"d38": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - set_fact: {db_password: '{{ sv }}'}\n      args: {db_password: true}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"d38c": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - add_host: {name: h, ansible_password: '{{ sv }}'}\n      args: {ansible_password: yes}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"d62": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - action: {module: set_fact, db_password: '{{ sv }}'}\n      args: {db_password: true}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"d65": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - set_fact: {db_password: '{{ sv }}'}\n      args: {db_password: yes}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"h7": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - copy: {dest: /tmp/x, content: \"{{ 'ZZS_lit' | b64encode }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"h8": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - copy: {dest: /tmp/x, content: \"{{ x | default('ZZS_lit') }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"p7": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - copy: {dest: /tmp/x, content: \"k={{ lookup('env','K') | default('ZZS_lit', true) }}\\n\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"h11": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command: \"mysql --password={{ pw | default('ZZS_lit') }}\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"h12": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command: \"curl -H {{ ('Authorization: Bearer ZZS_lit') | quote }} http://x\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"h14": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - file: {path: \"/srv/{{ lookup('pipe','vault read -field=x y', token='ZZS_lit') }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"h15": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - file: {path: \"/srv/{{ lookup('community.general.passwordstore','x', passphrase='ZZS_lit') }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"h16": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - file: {path: \"/srv/{{ lookup('aws_ssm','x', aws_secret_key='ZZS_lit', aws_access_key='AKIA') }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"N1": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  tasks:\n    - name: use\n      file: {path: \"/srv/{{ lookup('community.hashi_vault.hashi_vault', 'secret=secret/x:v token=ZZS_lit url=http://v') }}\", state: directory}\n",
		},
		"N2": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  tasks:\n    - name: use\n      file: {path: \"/srv/{{ lookup('community.hashi_vault.hashi_vault', 'secret/x', token='ZZS_lit') }}\", state: directory}\n",
		},
		"N3": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  tasks:\n    - name: use\n      file: {path: \"/srv/{{ lookup('url', 'https://u:ZZS_lit@h/x') }}\", state: directory}\n",
		},
		"N4": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  tasks:\n    - name: use\n      file: {path: \"/srv/{{ lookup('url', 'https://h/x', password='ZZS_lit') }}\", state: directory}\n",
		},
		"N7": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  tasks:\n    - name: use\n      file: {path: \"/srv/{{ lookup('community.general.onepassword', 'x', master_password='ZZS_lit') }}\", state: directory}\n",
		},
		"N8": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  tasks:\n    - name: use\n      file: {path: \"/srv/{{ lookup('amazon.aws.aws_secret', 'x', aws_secret_key='ZZS_lit') }}\", state: directory}\n",
		},
		"L3": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - apt: {deb: 'https://u:ZZS_lit@h/x.deb'}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"L4": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - yum: {name: 'https://u:ZZS_lit@h/x.rpm'}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"L4b": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - dnf: {name: ['https://u:ZZS_lit@h/x.rpm']}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"s3": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - script: \"--password=ZZS_lit\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"s4": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - script: password=ZZS_lit\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"s6": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - script: PASSWORD=ZZS_lit ./setup.sh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"s13": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - copy: {src: \"token=ZZS_lit\", dest: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"e3": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - copy: dest=/tmp/x content=ZZS_lit\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"e3m": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - copy: {dest: /tmp/x, content: ZZS_lit}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"g3": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - copy: {dest: /etc/api.key, content: \"ZZS_lit\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"g4": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - copy: {dest: /root/.pgpass, content: \"db:5432:app:app:ZZS_lit\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"g5": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - copy: {dest: /tmp/x, content: \"machine github.com login bob ZZS_lit\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"g6": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - copy: {dest: /tmp/x, content: \"{\\\"auths\\\":{\\\"r\\\":{\\\"auth\\\":\\\"ZZS_lit\\\"}}}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"g8": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - copy: {dest: /tmp/x, content: \"AKIAIOSFODNN7ZZS1\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"g13": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - copy: {dest: /etc/vault_pass, content: \"ZZS_lit\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"g14": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - copy: {dest: /etc/ssl/private/x.key, content: \"ZZS_lit\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"L1": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - get_url: {url: 'https://u:ZZS_lit@h/x', dest: /tmp/y, checksum: 'sha256:0000000000000000000000000000000000000000000000000000000000000000'}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"L13": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - docker_image: {name: 'https://u:ZZS_lit@h/img', source: pull}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"L14": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - mount: {path: /mnt, src: '//u:ZZS_lit@h/share', fstype: cifs, state: mounted, opts: 'username=u'}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"L17": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - ini_file: {path: /etc/x, section: s, option: url, value: 'https://u:ZZS_lit@h/x'}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"V1": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - get_url: {url: 'https://u:{{ sv }}@h/x', dest: /tmp/y, checksum: 'sha256:0000000000000000000000000000000000000000000000000000000000000000'}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"V2": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - unarchive: {src: 'https://u:{{ sv }}@h/x.tgz', dest: /opt, remote_src: true}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"V3": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - apt: {deb: 'https://u:{{ sv }}@h/x.deb'}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"V4": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - yum: {name: 'https://u:{{ sv }}@h/x.rpm'}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"V5": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - pip: {name: 'git+https://u:{{ sv }}@h/x.git'}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"V6": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - rpm_key: {key: 'https://u:{{ sv }}@h/k.asc'}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"V7": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - apt_key: {url: 'https://u:{{ sv }}@h/k.asc'}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"V8": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - apt_repository: {repo: 'deb https://u:{{ sv }}@h/x stable main'}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"V9": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - yum_repository: {name: x, description: x, baseurl: 'https://u:{{ sv }}@h/x', gpgkey: 'https://u:{{ sv }}@h/k'}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"V10": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - git: {repo: 'https://u:{{ sv }}@h/x.git', dest: /opt/x, version: v1}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"V11": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - pip: {name: x, extra_args: '--index-url https://u:{{ sv }}@h/simple'}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"V12": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - npm: {name: x, global: true, registry: 'https://u:{{ sv }}@h/'}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"V13": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - docker_image: {name: 'https://u:{{ sv }}@h/img', source: pull}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"w1v": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - get_url: {url: 'https://u:{{ sv }}@h/x', dest: /tmp/y, checksum: 'sha256:0000000000000000000000000000000000000000000000000000000000000000'}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"u1": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - get_url: {url: 'https://{{ plainv }}:{{ sv }}@h/x', dest: /tmp/y}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"u2": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command: 'curl https://u:{{ sv }}@h/x'\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"u3": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command: 'curl -u admin:{{ sv }} https://h/x'\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"u4": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command: 'mysql -p{{ sv }} -e q'\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"u5": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command: 'mysql --password={{ sv }} -e q'\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"u6": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command: 'sshpass -p {{ sv }} ssh h'\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"u7": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - apt_repository: {repo: 'deb https://u:{{ sv }}@h/x stable main'}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"u8": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - yum_repository: {name: x, description: x, baseurl: 'https://u:{{ sv }}@h/x'}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"u9": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - git: {repo: 'https://{{ sv }}@github.com/x/y', dest: /opt/x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"u10": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - pip: {name: x, extra_args: '--index-url https://u:{{ sv }}@pypi.h/simple'}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"en1": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - name: gcp\n      google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n      environment: {\" GCP_SERVICE_ACCOUNT_CONTENTS\": \"{{ sv }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"en2": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - name: gcp\n      google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n      environment: {\"A=1 GCP_SERVICE_ACCOUNT_CONTENTS\": \"{{ sv }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"en3": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - name: gcp\n      google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n      environment: {\"\tGCP_SERVICE_ACCOUNT_CONTENTS\": \"{{ sv }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"en4": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - name: gcp\n      google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n      environment: {\"A=1;GCP_SERVICE_ACCOUNT_CONTENTS\": \"{{ sv }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"en5": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - name: gcp\n      google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n      environment: {\"A=1\\nGCP_SERVICE_ACCOUNT_CONTENTS\": \"{{ sv }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"en15": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  environment: {\" GCP_SERVICE_ACCOUNT_CONTENTS\": \"{{ sv }}\"}\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"en18": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - block:\n        - google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n      environment: {' GCP_SERVICE_ACCOUNT_CONTENTS': x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"en19": {
			"g.yml":                  "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"inc.yml":                "- copy: {dest: /tmp/x}\n",
			"roles/r/tasks/main.yml": "- name: gcp\n  google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - include_tasks: {file: g.yml, apply: {environment: {' GCP_SERVICE_ACCOUNT_CONTENTS': x}}}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"e3win": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - win_copy: {dest: c:/x, content: ZZS_lit}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"p1": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - name: \"set {{ 'ZZS_lit' | b64encode }}\"\n      user: {name: bob, password: x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"N5": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  tasks:\n    - name: use\n      file: {path: \"/srv/{{ lookup('url', 'https://h/x', headers={'X-Api': 'ZZS_lit'}) }}\", state: directory}\n",
		},
		"O5": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  tasks:\n    - name: use\n      command: \"echo {{ lookup('url', 'https://h/x', headers={'X-Api': 'ZZS_lit'}) }}\"\n",
		},
		"h10": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - lineinfile: {path: /etc/x, line: \"k={{ 'ZZS_lit' | b64encode }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"p8": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - template: {src: x.j2, dest: \"/x/{{ lookup('pipe','pass show db') | default('ZZS_lit') }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := ConvertWith(filepath.Join(writeRole(t, files), "site.yml"), Options{Roles: true})
			if err != nil {
				t.Fatal(err)
			}
			// These have no signal, so their plain var is written: only
			// their literal, which a reason or an echo quoted, must stay
			// out.
			if literalOnly[name] {
				leaks(t, res, "ZZS_lit")
				return
			}
			leaks(t, res, "ZZS")
		})
	}
	for name, files := range map[string]map[string]string{
		"RA": {
			"roles/r/defaults/main.yml": "sv: ZZS_sv\nplainv: plainvalue\n",
			"roles/r/tasks/main.yml":    "- copy: {dest: /root/.pgpass, content: \"db:5432:app:app:ZZS_lit\"}\n- name: ctl2\n  file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"RB1": {
			"roles/r/defaults/main.yml": "sv: ZZS_sv\nplainv: plainvalue\n",
			"roles/r/tasks/main.yml":    "- copy: {dest: /tmp/x, content: \"{{ x | default('ZZS_lit') }}\"}\n- name: ctl2\n  file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"RB2": {
			"roles/r/defaults/main.yml": "sv: ZZS_sv\nplainv: plainvalue\n",
			"roles/r/tasks/main.yml":    "- file: {path: \"/srv/{{ lookup('community.hashi_vault.hashi_vault', 'secret/x', token='ZZS_lit') }}\", state: directory}\n- name: ctl2\n  file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"RB3": {
			"roles/r/defaults/main.yml": "sv: ZZS_sv\nplainv: plainvalue\n",
			"roles/r/tasks/main.yml":    "- command: \"mysql --password={{ pw | default('ZZS_lit') }}\"\n- name: ctl2\n  file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"RC": {
			"roles/r/defaults/main.yml": "sv: ZZS_sv\nplainv: plainvalue\n",
			"roles/r/tasks/main.yml":    "- google.cloud.gcp_compute_address: {name: a, region: r, address_type: INTERNAL}\n  environment: {\" GCP_SERVICE_ACCOUNT_CONTENTS\": \"{{ sv }}\"}\n- name: ctl2\n  file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := ConvertRole(filepath.Join(writeRole(t, files), "roles", "r"))
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
		})
	}
}

// A script or src named like key=value, which could be a value, isn't
// quoted in the reason that it wasn't found (#2220 rescan 43, litsweep).
func TestMissingFileNameNotQuoted(t *testing.T) {
	res := convertString(t, "- hosts: all\n  tasks:\n    - script: content=ZZS_lit name=x\n")
	leaks(t, res, "ZZS")
}

// Rescan 44's routes: a hidden argument's literal, however short, beside
// Jinja, or from a literal loop; a handler's or a probe's text; a
// command's argv; more command-line password forms; a role default in
// one of them; and a URL's password with a line break. Every ZZS token
// in a fixture must stay out, but for ZZS_sv, a plain var where there's
// no signal, and the forms #2261 leaves out of scope: a password a shell
// variable carries (q2's ZZS_q9), net user's (ZZS_w2), a default named
// pin, and role files/ and templates/ copied as they are.
func TestSecretPathsRescan44(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	t.Setenv("ANSIBLE_FACTS_MODULES", "")
	t.Setenv("ANSIBLE_INVENTORY", "")
	outOfScope := map[string]bool{"ZZS_sv": true, "ZZS_q9": true, "ZZS_w2": true, "ZZS_pin": true}
	tokens := func(files map[string]string) []string {
		seen := map[string]bool{}
		for p, src := range files {
			if strings.Contains(p, "/files/") || strings.Contains(p, "/templates/") {
				continue
			}
			for _, tok := range regexp.MustCompile(`ZZS[A-Za-z0-9_]*`).FindAllString(src, -1) {
				seen[tok] = !outOfScope[tok]
			}
		}
		var out []string
		for tok, check := range seen {
			if check {
				out = append(out, tok)
			}
		}
		return out
	}
	for name, files := range map[string]map[string]string{
		"a1": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - copy: {dest: /etc/pwfile, content: \"pw1\\n\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"a10b": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - win_copy: {dest: 'C:\\pw.txt', content: \"pw1\\r\\n\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"y8": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - copy: {dest: /etc/a, content: \"ab\\n\", mode: \"0600\", owner: root}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"y9": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - copy:\n        dest: /etc/a\n        content: |\n          xy\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"f2": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - copy: {dest: \"{{ item.d }}\", content: \"{{ item.c }}\"}\n      loop:\n        - {d: /etc/a, c: ZZS_a}\n        - {d: /etc/b, c: ZZS_b}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"a20": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - copy: {dest: \"/etc/{{ item }}\", content: \"{{ item }}\"}\n      loop: [ZZS_a, ZZS_b]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"b4": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - copy: {dest: \"/etc/k\", content: \"{{ item }}\"}\n      with_items: [ZZS_a]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"b10": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - win_copy: {dest: 'C:\\k-{{ item }}', content: \"{{ item }}\"}\n      loop: [ZZS_a]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"f3": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - copy: {dest: \"{{ item.d }}\", content: \"{{ item.c }}\\n\"}\n      loop:\n        - {d: /etc/a, c: ZZS_a}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"e8": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - copy: {dest: /etc/x, content: \"ZZS_lit {{ inventory_hostname }}\"}\n    - copy: {dest: /etc/x, content: \"ZZS_lit {{ item }}\"}\n      loop: [a, b]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"e1": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - copy: {dest: /etc/x, content: \"ZZS_lit {# c #}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"e6": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - copy: {dest: /etc/x, content: \"ZZS_lit #}\"}\n    - copy: {dest: /etc/x2, content: \"ZZS_lit2 {#\"}\n    - copy: {dest: /etc/x3, content: \"ZZS_lit3 {%\"}\n    - copy: {dest: /etc/x4, content: \"ZZS_lit4 }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"e7": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - win_copy: {dest: 'C:\\x', content: \"ZZS_lit {# c #}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"c5": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - copy: {dest: /etc/x, content: \"x {# ZZS_c #} y\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"H1": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      notify: [h1, h2, h3, h4, h5, h6, h7, h8]\n  handlers:\n    - name: h1\n      shell: mysql -pZZS_hp -e 'flush privileges'\n    - name: h2\n      copy: {dest: /etc/pw, content: \"ZZS_lit\"}\n    - name: h3\n      get_url: {url: \"https://u:ZZS_gu@h/f\", dest: /tmp/f, checksum: \"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}\n    - name: h4\n      command: curl -u admin:ZZS_cu https://h/reload\n    - name: h5\n      command: app --password=ZZS_flag reload\n    - name: h6\n      shell: sshpass -p ZZS_ssp ssh h reload\n    - name: h7\n      command: git -C /srv/r pull https://u:ZZS_git@h/r.git\n    - name: h8\n      user: {name: bob, password: \"ZZS_up\"}\n",
		},
		"H2": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      notify: [h1, h2, h3, h4, h5, h6, h7, h8]\n  handlers:\n    - name: h1\n      yum_repository: {name: r, description: r, baseurl: \"https://u:ZZS_yum@repo.example/rpm\"}\n    - name: h2\n      lineinfile: {path: /etc/x, line: \"url = postgres://app:ZZS_pg@db/app\"}\n    - name: h3\n      mount: {path: /mnt, src: \"//u:ZZS_cifs@srv/share\", fstype: cifs, state: mounted}\n    - name: h4\n      apt_repository: {repo: \"deb https://u:ZZS_apt@repo.example/deb stable main\"}\n    - name: h5\n      win_copy: {dest: 'C:\\x', content: \"ZZS_wc\"}\n    - name: h6\n      shell: echo \"machine h login u password ZZS_nrc\" > /root/.netrc\n    - name: h7\n      git: {repo: \"https://u:ZZS_git@h/r.git\", dest: /srv/r, version: v1}\n    - name: h8\n      copy: {dest: /etc/x, content: \"{{ x | default('ZZS_dflt') }}\"}\n",
		},
		"m9": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command: {argv: [mysql, -pZZS_argv, -e, x], creates: /x}\n    - command: {argv: [mysql, -p, ZZS_argv2], creates: /y}\n    - command: {argv: [curl, -u, \"admin:ZZS_argv3\", \"https://h\"], creates: /z}\n    - command: {argv: [app, --password, ZZS_argv4], creates: /w}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"q1": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command: {argv: [app, \"--password=ZZS_eq\"], creates: /w}\n    - command: {argv: [git, clone, \"https://u:ZZS_url@h/r.git\", /srv/r], creates: /srv/r}\n    - command: {argv: [sshpass, -p, ZZS_ssp, ssh, h], creates: /v}\n    - command: {argv: [app, --token, ZZS_tok], creates: /u}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"g1": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command: curl --user u:ZZS_cu -o /tmp/f https://h/\n      args: {creates: /tmp/f}\n    - command: curl -uadmin:ZZS_cuj -o /tmp/g https://h/\n      args: {creates: /tmp/g}\n    - shell: docker login -u u -p ZZS_dk reg && touch /tmp/d\n      args: {creates: /tmp/d}\n    - shell: curl -u \"admin:ZZS_q\" -o /tmp/h https://h/\n      args: {creates: /tmp/h}\n    - shell: curl -u 'admin':'ZZS_q2' -o /tmp/i https://h/\n      args: {creates: /tmp/i}\n    - shell: curl -su admin:ZZS_su -o /tmp/j https://h/\n      args: {creates: /tmp/j}\n    - shell: \"curl -o /tmp/k https://h/ -u\\tadmin:ZZS_tab\"\n      args: {creates: /tmp/k}\n    - shell: mysql --user=root -p\"ZZS_dqp\" -e 'x' && touch /tmp/l\n      args: {creates: /tmp/l}\n    - shell: (mysql -pZZS_par) && touch /tmp/m\n      args: {creates: /tmp/m}\n    - shell: x=$(mysql -pZZS_sub -e x); touch /tmp/n\n      args: {creates: /tmp/n}\n    - shell: echo \"machine h login u password ZZS_nrc\" > ~/.netrc\n      args: {creates: ~/.netrc}\n    - shell: printf 'machine h\\nlogin u\\npassword ZZS_nrc2\\n' > ~/.netrc\n      args: {creates: ~/.netrc}\n    - shell: |\n        cat > ~/.netrc <<X\n        machine h\n          login u\n          password ZZS_nrc3\n        X\n      args: {creates: ~/.netrc}\n    - shell: mysql -p-ZZS_dash db && touch /tmp/o\n      args: {creates: /tmp/o}\n    - shell: mysql -p.ZZS_dot db && touch /tmp/p\n      args: {creates: /tmp/p}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"q2": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command: app '--password' 'ZZS_q1'\n      args: {creates: /a}\n    - command: app --password 'ZZS_q2'\n      args: {creates: /b}\n    - command: app \"--password\" ZZS_q3\n      args: {creates: /c}\n    - shell: mysql '-pZZS_q4' && touch /d\n      args: {creates: /d}\n    - shell: mysql \"-pZZS_q5\" && touch /e\n      args: {creates: /e}\n    - shell: curl '-u' 'a:ZZS_q6' -o /f https://h\n      args: {creates: /f}\n    - shell: app --pass\\word=ZZS_q7 && touch /g\n      args: {creates: /g}\n    - shell: app --pass\"\"word ZZS_q8 && touch /h\n      args: {creates: /h}\n    - shell: P=--password; app $P ZZS_q9 && touch /i\n      args: {creates: /i}\n    - win_shell: app.exe -Password ZZS_w1\n      args: {creates: 'C:\\a'}\n    - win_command: net user bob ZZS_w2 /add\n      args: {creates: 'C:\\b'}\n    - win_shell: \"$p = ConvertTo-SecureString 'ZZS_w3' -AsPlainText -Force\"\n      args: {creates: 'C:\\c'}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"pv11": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n    np: \"ZZS_np\"\n  tasks:\n    - shell: \"docker login -u u -p {{ np }} reg && touch /tmp/a\"\n      args: {creates: /tmp/a}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"pv12": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n    np: \"ZZS_np\"\n  tasks:\n    - shell: \"curl --user admin:{{ np }} -o /tmp/a https://h\"\n      args: {creates: /tmp/a}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"nm9": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - name: \"curl --user admin:ZZS_nm https://h\"\n      file: {path: /opt/n9, state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"u7": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - get_url: {url: \"https://u:ZZS\\n@h.example/f\", dest: /tmp/f, checksum: \"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := ConvertWith(filepath.Join(writeRole(t, files), "site.yml"), Options{Roles: true})
			if err != nil {
				t.Fatal(err)
			}
			for _, tok := range tokens(files) {
				leaks(t, res, tok)
			}
		})
	}
	for name, files := range map[string]map[string]string{
		"R2": {
			"roles/r/defaults/main.yml":     "port: 8080\n",
			"roles/r/files/app.conf":        "password=ZZS_file\n",
			"roles/r/tasks/main.yml":        "- name: write pw\n  copy: {dest: /etc/pw, content: \"pw1\\n\"}\n  notify: restart --password=ZZS_hn\n- copy: {dest: \"/etc/{{ item }}\", content: \"{{ item }}\"}\n  loop: [ZZS_a]\n- copy: {dest: \"/etc/x\", content: \"ZZS_lit {# c #}\"}\n- copy: {dest: \"/etc/y-{{ item }}\", content: \"ZZS_mix {{ item }}\"}\n  loop: [a]\n- name: fetch https://u:ZZS_nm@h/f\n  get_url: {url: \"https://u:ZZS_gu@h/f\", dest: /tmp/f}\n- name: \"{{ 'ZZS_jn' }} task\"\n  file: {path: \"/srv/{{ port }}\", state: directory}\n- shell: curl --user u:ZZS_cu -o /tmp/f https://h/\n  args: {creates: /tmp/f}\n",
			"roles/r/templates/app.conf.j2": "password=ZZS_tpl {{ port }}\n",
			"site.yml":                      "- hosts: web\n  gather_facts: false\n  roles:\n    - role: r\n",
		},
		"R4": {
			"roles/r/defaults/main.yml":     "port: 8080\nrepo_url: \"https://u:ZZS_durl@h/r\"\nmysql_cmd: \"mysql -pZZS_dcmd\"\ncurl_auth: \"-u admin:ZZS_dcurl\"\npin: \"ZZS_pin\"\n",
			"roles/r/files/app.conf":        "password=ZZS_file\n",
			"roles/r/tasks/main.yml":        "- file: {path: \"/srv/{{ port }}\", state: directory}\n- shell: \"{{ mysql_cmd }} -e x && touch /tmp/a\"\n  args: {creates: /tmp/a}\n",
			"roles/r/templates/app.conf.j2": "password=ZZS_tpl {{ port }}\n",
			"site.yml":                      "- hosts: web\n  gather_facts: false\n  roles:\n    - role: r\n",
		},
		"R7": {
			"roles/r/defaults/main.yml":     "port: 8080\nmysql_cmd: \"mysql -pZZS_dcmd\"\npin: \"ZZS_pin\"\n",
			"roles/r/files/app.conf":        "password=ZZS_file\n",
			"roles/r/tasks/main.yml":        "- file: {path: \"/srv/{{ port }}-{{ pin }}\", state: directory}\n\n",
			"roles/r/templates/app.conf.j2": "password=ZZS_tpl {{ port }}\n",
			"site.yml":                      "- hosts: web\n  gather_facts: false\n  roles:\n    - role: r\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := ConvertRole(filepath.Join(writeRole(t, files), "roles", "r"))
			if err != nil {
				t.Fatal(err)
			}
			for f := range res.Files {
				if strings.HasPrefix(f, "files/") || strings.HasPrefix(f, "templates/") {
					delete(res.Files, f)
				}
			}
			for _, tok := range tokens(files) {
				leaks(t, res, tok)
			}
		})
	}
	for _, v := range []string{"curl --user u:x", "curl -uadmin:x", "curl -su admin:x", "docker login -u u -p x reg", "mysql -p-x", "mysql -p.x", `app '--password' 'x'`, `mysql -p"x"`, "app --pass\\\\word=x"} {
		if textGate([]string{v}) == "" {
			t.Errorf("textGate(%q) = \"\"", v)
		}
	}
	if !urlSecret("https://u:x\n@h/") {
		t.Error("urlSecret misses a line break in user information")
	}
}

// A hidden argument's literal however short, as rescan 44's a1, a10b,
// y8 and y9 have, goes to review: no step writes it.
func TestHiddenShortLiteral(t *testing.T) {
	for _, task := range []string{
		`copy: {dest: /etc/pwfile, content: "pw1\n"}`,
		`win_copy: {dest: 'C:\pw.txt', content: "pw1\r\n"}`,
		`copy: {dest: /etc/a, content: "ab\n", mode: "0600", owner: root}`,
		"copy:\n        dest: /etc/a\n        content: |\n          xy",
	} {
		res := convertString(t, "- hosts: all\n  tasks:\n    - "+task+"\n")
		if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, "a literal value") {
			t.Errorf("%s: converted %d, review %+v\n%s", task, res.Converted, res.Review, res.HCL)
		}
	}
}

// Rescan 45's routes: a reason given before the gate, an echo of what
// the gate tripped on, a list of words, a shell's quoting, printf
// escapes, a URL's token, !unsafe and {% raw %} in a hidden argument, a
// container's env and curl's --proxy-user. Every secret in a fixture
// must stay out, in a play and, where it has one, under -role; ZZS_sv,
// a plain var, only where the gate tripped.
func TestSecretPathsRescan45(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	t.Setenv("ANSIBLE_FACTS_MODULES", "")
	t.Setenv("ANSIBLE_INVENTORY", "")
	secretTok := regexp.MustCompile(`ZZS[A-Za-z0-9_$-]*|glpat-[A-Za-z0-9_-]+|ghp_[A-Za-z0-9]+`)
	tokens := func(files map[string]string) []string {
		seen := map[string]bool{}
		for p, src := range files {
			if strings.Contains(p, "/files/") || strings.Contains(p, "/templates/") {
				continue
			}
			for _, tok := range secretTok.FindAllString(src, -1) {
				seen[tok] = true
			}
		}
		var out []string
		for tok := range seen {
			out = append(out, tok)
		}
		return out
	}
	for name, files := range map[string]map[string]string{
		"d2": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command: curl -u admin:ZZS$3t https://h/\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"d3": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command: app --password ZZS$3t_x\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"d4": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command: sshpass -p ZZS$1x ssh h\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"H3": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      notify: [h1, h2, h3, h4, h5, h6, h7, h8]\n  handlers:\n    - name: h1\n      command: git clone https://ZZS_ht@github.com/o/r /srv/r\n    - name: h2\n      command: curl -u admin:ZZS$3t https://h/\n    - name: h3\n      shell: sshpass \"-p\" ZZS_hq ssh h\n    - name: h4\n      script: \"x.sh --password ZZS_hsc\"\n    - name: h5\n      raw: mysql -pZZS_hraw\n    - name: h6\n      win_shell: 'net use Z: //srv/share /user:bob ZZS_hw'\n    - name: h7\n      win_command: app.exe --password ZZS_hwc\n    - name: h8\n      systemd: {name: x, state: restarted}\n      when: \"pw == 'ZZS_hwhen'\"\n",
		},
		"RP1": {
			"roles/r/defaults/main.yml":     "port: 8080\n",
			"roles/r/files/app.conf":        "password=ZZS_file\n",
			"roles/r/tasks/main.yml":        "- name: probe\n  command: mysql -uroot -pZZS_pr -e 'select 1'\n  register: r\n  changed_when: false\n- name: use\n  file: {path: /opt/a, state: directory}\n  when: r.rc == 0\n- name: probe2\n  command:\n    argv: [curl, -u, \"admin:ZZS_pargv\", \"https://h/\"]\n  register: r2\n  changed_when: false\n- name: use2\n  file: {path: /opt/b, state: directory}\n  when: r2.rc == 0\n- name: probe3\n  shell: curl -s https://ZZS_ptok@h.example/x\n  register: r3\n  changed_when: false\n- name: use3\n  file: {path: /opt/c, state: directory}\n  when: r3.stdout == \"ok\"\n- name: probe4\n  command: app --check --password ZZS$pp\n  register: r4\n  changed_when: false\n- name: use4\n  file: {path: /opt/d, state: directory}\n  when: r4.rc == 0\n- name: probe5\n  shell: sshpass \"-p\" ZZS_pq ssh h true\n  register: r5\n  changed_when: false\n- name: use5\n  file: {path: /opt/e, state: directory}\n  when: r5.rc == 0\n- name: probe6\n  stat: {path: \"/etc/x\"}\n  register: r6\n- name: use6\n  copy: {dest: /etc/y, content: \"ZZS_pc\"}\n  when: r6.stat.exists\n- name: probe7\n  command: cat /x\n  args: {stdin: \"ZZS_stdin\"}\n  register: r7\n  changed_when: false\n- name: use7\n  file: {path: /opt/f, state: directory}\n  when: r7.rc == 0\n",
			"roles/r/templates/app.conf.j2": "password=ZZS_tpl {{ port }}\n",
			"site.yml":                      "- hosts: web\n  gather_facts: false\n  roles:\n    - role: r\n",
		},
		"av1": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command:\n        argv: [curl, -u, \"admin:ZZS_av1\", \"https://h/\"]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"av2": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command:\n        argv: [app, --password, ZZS_av2]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"av3": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command:\n        argv: [sshpass, -p, ZZS_av3, ssh, h]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"av4": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command:\n        argv: [mysql, -uroot, -pZZS_av4]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"av5": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command:\n        argv: [docker, login, -u, u, -p, ZZS_av5]\n      when: ansible_os_family == \"Debian\"\n      register: out\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"av6": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command:\n        argv: [app, --password, ZZS_av6]\n      args: {creates: /x}\n      become_user: \"{{ undefined_thing | frob }}\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"av7": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - name: x\n      command:\n        argv:\n          - curl\n          - --user\n          - admin:ZZS_av7\n          - https://h/\n      delegate_to: localhost\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"av8": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command:\n        argv: [curl, -u, \"admin:ZZS_av8\", \"https://h/\"]\n        creates: /x\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"av9": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command:\n        argv: [sshpass, -p, ZZS_av9, ssh, h, touch, /x]\n        creates: /x\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"av10": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command:\n        argv: [app, --password, ZZS_av10]\n        creates: /x\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"av11": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command:\n        argv: [docker, login, -u, u, -p, ZZS_av11, reg]\n        creates: /x\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"RP4": {
			"roles/r/defaults/main.yml":     "port: 8080\n",
			"roles/r/files/app.conf":        "password=ZZS_file\n",
			"roles/r/tasks/main.yml":        "- name: probe2\n  command:\n    argv: [curl, -u, \"admin:ZZS_pargv\", \"https://h/\"]\n  register: r2\n  changed_when: false\n- name: use2\n  file: {path: /opt/b, state: directory}\n  when: r2.rc == 0\n",
			"roles/r/templates/app.conf.j2": "password=ZZS_tpl {{ port }}\n",
			"site.yml":                      "- hosts: web\n  gather_facts: false\n  roles:\n    - role: r\n",
		},
		"RP5": {
			"roles/r/defaults/main.yml":     "port: 8080\n",
			"roles/r/files/app.conf":        "password=ZZS_file\n",
			"roles/r/tasks/main.yml":        "- name: probe2\n  command:\n    argv: [app, --password, ZZS_pargv2, status]\n  register: r2\n  changed_when: false\n- name: use2\n  file: {path: /opt/b, state: directory}\n  when: r2.stdout == \"up\"\n",
			"roles/r/templates/app.conf.j2": "password=ZZS_tpl {{ port }}\n",
			"site.yml":                      "- hosts: web\n  gather_facts: false\n  roles:\n    - role: r\n",
		},
		"x5": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - unarchive: {src: \"https://h/a.tgz\", dest: /opt, remote_src: true, extra_opts: [\"--password\", \"ZZS_x5\"]}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"cj7": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - community.docker.docker_container: {name: c, image: i, entrypoint: [sshpass, -p, ZZS_cj7, ssh]}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"cj10": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - community.docker.docker_container: {name: c, image: i, healthcheck: {test: [CMD, mysqladmin, -uroot, -p, ZZS_cj10, ping]}}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"g44": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command: app --pass\"\"word ZZS_f10\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"g45": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command: app --pass\\word ZZS_f11\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"g59": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command: mysql -u root --pass\"\"word=ZZS_j1\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"g74": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command: app --p\\assword=ZZS_j14\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"cj6": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - community.docker.docker_container: {name: c, image: i, command: \"app --password ZZS_cj6\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"x15": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - community.docker.docker_container: {name: c, image: i, command: \"--requirepass ZZS_x15\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"x19": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - docker_container:\n        name: c\n        image: i\n        command: >-\n          redis-server\n          --password ZZS_x19\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"cj8": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - community.docker.docker_container: {name: c, image: i, command: [curl, -u, \"admin:ZZS_cj8\", \"https://h\"]}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"cj9": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - community.docker.docker_container: {name: c, image: i, command: \"curl -u admin:ZZS_cj9 https://h\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"cj11": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - docker_container: {name: c, image: i, command: \"docker login -u u -p ZZS_cj11 reg\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"x20": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - community.general.docker_container: {name: c, image: i, command: [mongo, -u, a, -p, ZZS_x20]}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"RD4": {
			"roles/r/defaults/main.yml":     "port: 8080\nwords: [\"--password\", \"ZZS_d6\"]\nwords2: [curl, -u, \"admin:ZZS_d5\"]\nwords3: [sshpass, -p, ZZS_d16]\n",
			"roles/r/files/app.conf":        "password=ZZS_file\n",
			"roles/r/tasks/main.yml":        "- name: t\n  file: {path: \"/opt/{{ item }}\", state: directory}\n  loop: \"{{ words }}\"\n- name: t2\n  file: {path: \"/opt/{{ item }}\", state: directory}\n  loop: \"{{ words2 }}\"\n- name: t3\n  file: {path: \"/opt/{{ item }}\", state: directory}\n  loop: \"{{ words3 }}\"\n",
			"roles/r/templates/app.conf.j2": "password=ZZS_tpl {{ port }}\n",
			"site.yml":                      "- hosts: web\n  gather_facts: false\n  roles:\n    - role: r\n",
		},
		"sh69": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - shell: sshpass \"-p\" ZZS_j11 ssh h\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"sh61": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - shell: mysql -\"p\"ZZS_j3\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"sh65": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - shell: curl -\"u\" admin:ZZS_j7 https://h/\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"sh92": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - shell: curl -u ad\"min:ZZS_j32\" https://h/\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"sh93": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - shell: curl -u a'd'min:ZZS_j33 https://h/\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"d7": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command: curl -u \"first last:ZZS_sp\" https://h/\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"d10": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command: curl --user \"first last:ZZS_sp2\" https://h/\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"g54": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command: sh -c 'printf \"machine h\\nlogin u\\npassword ZZS_n2\\n\" > ~/.netrc'\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"sh54": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - shell: sh -c 'printf \"machine h\\nlogin u\\npassword ZZS_n2\\n\" > ~/.netrc'\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"g56": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command: git clone https://ZZS_gt@github.com/o/r\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"sh56": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - shell: git clone https://ZZS_gt@github.com/o/r\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"d15": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command: pip install git+https://ZZS_pip@github.com/o/r\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"b1": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - get_url: {url: \"https://ZZS_tok@h.example/f\", dest: /tmp/f, checksum: \"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"b4": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - lineinfile: {path: /etc/pip.conf, line: \"index-url = https://ZZS_tok@pypi.example/simple\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"RD1": {
			"roles/r/defaults/main.yml":     "port: 8080\npin: plainpin\nc1: \"curl --user admin:ZZS_d1 https://h/\"\nc2: \"sshpass -p ZZS_d2 ssh h\"\nc3: \"docker login -u u -p ZZS_d3 reg\"\nc4: \"https://ZZS_d4@github.com/o/r.git\"\nc5: [curl, -u, \"admin:ZZS_d5\", \"https://h/\"]\nc6: [\"--password\", \"ZZS_d6\"]\nc7: {user: bob, password: ZZS_d7}\nc8: \"app --pass\\\"\\\"word ZZS_d8\"\nc9: \"machine h login u password ZZS_d9\"\nc10: \"-u admin:ZZS_d10\"\nc11: [mysql, -uroot, -pZZS_d11]\nc12: \"--password=ZZS_d12\"\nc13: \"useradd -m -p ZZS_d13 bob\"\nc14: \"https://u:ZZS_d14@h/r\"\nc15: |\n  machine h\n  login u\n  password ZZS_d15\nc16: [sshpass, -p, ZZS_d16]\nc17: \"curl -u \\\"first last:ZZS_d17\\\" https://h/\"\nc18:\n  - {name: bob, pw: ZZS_d18}\n",
			"roles/r/files/app.conf":        "password=ZZS_file\n",
			"roles/r/tasks/main.yml":        "- name: t\n  file: {path: \"/opt/{{ pin }}{{ port }}\", state: directory}\n- name: t2\n  command: \"{{ c1 }} {{ c2 }} {{ c3 }} {{ c4 }} {{ c8 }} {{ c9 }} {{ c10 }} {{ c12 }} {{ c13 }} {{ c14 }} {{ c15 }} {{ c17 }}\"\n  args: {creates: /x}\n- name: t3\n  command:\n    argv: \"{{ c5 + c6 + c11 + c16 }}\"\n    creates: /y\n- name: t4\n  user: {name: \"{{ c7.user }}\", comment: \"{{ c18[0].name }}\"}\n",
			"roles/r/templates/app.conf.j2": "password=ZZS_tpl {{ port }}\n",
			"site.yml":                      "- hosts: web\n  gather_facts: false\n  roles:\n    - role: r\n",
		},
		"bt1": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - get_url: {url: \"https://glpat-ZZSAbCdEfGhIjKlMn@h.example/f\", dest: /tmp/f, checksum: \"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"ls1": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - get_url: {url: \"https://ghp_ZZSA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6@h.example/f\", dest: /tmp/f, checksum: \"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"s2": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - copy: {dest: /etc/x, content: \"{% raw %}{{ ZZS_rawj }}{% endraw %}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"s3": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - copy: {dest: /etc/x, content: !unsafe \"{{ ZZS_unsafe }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"s9": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - copy: {dest: /etc/x, content: \"{# {{ #}ZZS_cm{# }} #}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"s10": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - copy:\n        dest: /etc/x\n        content: \"#jinja2:variable_start_string:'[%', variable_end_string:'%]'\\n{{ ZZS_ovr }}\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"s3e": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - copy: {dest: /etc/x, content: !unsafe \"pa{{ZZS_mid}}word\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"cj12": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - community.docker.docker_container: {name: c, image: i, env: {DB_PASSWORD: ZZS_cj12}}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"g8": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command: curl --proxy-user admin:ZZS_c8 https://h/\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"g9": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command: curl -U admin:ZZS_c9 https://h/\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeRole(t, files)
			res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Roles: true})
			if err != nil {
				t.Fatal(err)
			}
			for _, tok := range tokens(files) {
				leaks(t, res, tok)
			}
			if _, ok := files["roles/r/tasks/main.yml"]; ok {
				if res, err = ConvertRole(filepath.Join(dir, "roles", "r")); err != nil {
					t.Fatal(err)
				}
				for f := range res.Files {
					if strings.HasPrefix(f, "files/") || strings.HasPrefix(f, "templates/") {
						delete(res.Files, f)
					}
				}
				for _, tok := range tokens(files) {
					leaks(t, res, tok)
				}
			}
		})
	}
	for _, v := range []string{`mysql -"p"x`, `curl -"u" a:x`, `sshpass "-p" x`, `curl -u "a b":x`, `printf 'machine h login u password x\n'`, "app --password -x", "curl --proxy-user u:x", "curl -U u:x", "git clone https://TOKEN@h/r"} {
		if textGate([]string{v}) == "" {
			t.Errorf("textGate(%q) = \"\"", v)
		}
	}
}

// Rescan 46's routes: every task key but the module's, a YAML comment
// an echo wrote, a shell's backslash-newline and $'…' quoting, a play or
// task var the gate trips on, and a --passw flag. Every secret in a
// fixture must stay out, in a play and, where it has one, under -role.
func TestSecretPathsRescan46(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	t.Setenv("ANSIBLE_FACTS_MODULES", "")
	t.Setenv("ANSIBLE_INVENTORY", "")
	secretTok := regexp.MustCompile(`ZZS[A-Za-z0-9_$-]*|glpat-[A-Za-z0-9_-]+|ghp_[A-Za-z0-9]+`)
	tokens := func(files map[string]string) []string {
		seen := map[string]bool{}
		for p, src := range files {
			if strings.Contains(p, "/files/") || strings.Contains(p, "/templates/") {
				continue
			}
			for _, tok := range secretTok.FindAllString(src, -1) {
				seen[tok] = true
			}
		}
		var out []string
		for tok := range seen {
			out = append(out, tok)
		}
		return out
	}
	for name, files := range map[string]map[string]string{
		"f16": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - mount: {path: /mnt, src: \"{{ item }}\", fstype: cifs, state: mounted}\n      loop: [\"//u:ZZS_f16@h/share\", \"//h/other\"]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"f7": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - lineinfile: {path: /etc/hosts, line: \"{{ item }}\"}\n      loop: [\"mysql -uroot -pZZS_f7\", \"b\"]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"g1": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - lineinfile: {path: /root/.netrc, line: \"{{ item }}\"}\n      loop: [\"machine h login u password ZZS_g1\", \"machine i login v password ZZS_g1b\"]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"f6": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - file: {path: \"/opt/{{ item.n }}\", owner: \"{{ item.o }}\", state: directory}\n      loop:\n        - {n: a, o: \"https://u:ZZS_f6@h/\"}\n        - {n: b, o: root}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"c10": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - file: {path: \"/opt/{{ item }}\", state: directory}\n      loop: [ghp_ZZSAAAAbbbbCCCCddddEEEEffff012345, b]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"c40": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - file: {path: \"/opt/{{ item }}\", state: directory}\n      with_items: [ghp_ZZSAAAAbbbbCCCCddddEEEEffff012345, b]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"c44": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - apt: {name: \"{{ item }}\"}\n      loop: [ghp_ZZSAAAAbbbbCCCCddddEEEEffff012345, b]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"c51": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - user: {name: \"{{ item }}\"}\n      loop: [ghp_ZZSAAAAbbbbCCCCddddEEEEffff012345, b]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"c45": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - file: {path: \"/opt/{{ item }}\", state: directory}\n      loop: [\"https://u:ZZS_c45@h/x\", b]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"c47": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - file: {path: \"/opt/{{ item }}\", state: directory}\n      loop: [\"--password ZZS_c47\", b]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"f8": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - service: {name: \"{{ item }}\", state: started}\n      loop: [\"curl -u admin:ZZS_f8 https://h\", nginx]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"RL1": {
			"roles/r/defaults/main.yml":     "port: 8080\nshares: [\"//u:ZZS_rl2@h/share\", \"//h/o\"]\nopts:\n  args: [\"--password\", \"ZZS_e1\"]\ncmds: [[\"sshpass\", \"-p\", \"ZZS_e2\", \"ssh\"]]\ncurl_opts: \"-u admin:ZZS_e3\"\nargv_default: [\"curl\", \"-u\", \"admin:ZZS_e6\", \"https://h/\"]\nsvc:\n  flags:\n    - name: a\n      run: [\"mysql\", \"-uroot\", \"-pZZS_e7\"]\nctn_env: {DB_PASSWORD: ZZS_e8, PLAIN: ZZS_e8plain}\nnested: {a: {b: [{c: [\"docker\", \"login\", \"-u\", \"u\", \"-p\", \"ZZS_e9\"]}]}}\nsplit: [\"--password\",\n  \"ZZS_e10\"]\nmixed: [\"app\", \"--password\", 123, \"ZZS_e11\"]\nmixed2: [\"app\", \"--password\", {v: ZZS_e12}]\nmixed3: [\"app\", \"--password\", [\"ZZS_e13\"]]\ntokd: [\"a\", \"ghp_ZZSAAAAbbbbCCCCddddEEEEffff012345\"]\nurlu: {repo: \"https://tok_ZZS_e14@github.com/o/r\"}\n",
			"roles/r/files/app.conf":        "password=ZZS_file\n",
			"roles/r/tasks/main.yml":        "- mount: {path: /mnt, src: \"{{ item }}\", fstype: cifs, state: mounted}\n  loop: [\"//u:ZZS_rl1@h/share\", \"//h/other\"]\n- mount: {path: /mnt2, src: \"{{ item }}\", fstype: cifs, state: mounted}\n  loop: \"{{ shares }}\"\n- lineinfile: {path: /etc/x, line: \"{{ item }}\"}\n  loop: [\"mysql -uroot -pZZS_rl3\", \"b\"]\n- command: app {{ opts.args | join(' ') }}\n  args: {creates: /x}\n- command: curl {{ curl_opts }} https://h/\n  args: {creates: /y}\n- command:\n    argv: \"{{ argv_default }}\"\n    creates: /z\n- docker_container: {name: x, image: y, env: \"{{ ctn_env }}\"}\n- file: {path: \"/opt/{{ svc.flags[0].name }}{{ nested.a.b[0].c[0] }}{{ split[0] }}{{ mixed[0] }}{{ mixed2[0] }}{{ mixed3[0] }}{{ tokd[0] }}{{ urlu.repo }}{{ cmds[0][0] }}\", state: directory}\n",
			"roles/r/templates/app.conf.j2": "password=ZZS_tpl {{ port }}\n",
			"site.yml":                      "- hosts: web\n  gather_facts: false\n  roles:\n    - role: r\n",
		},
		"RW1": {
			"roles/r/defaults/main.yml":     "port: 8080\nmode: a\n",
			"roles/r/files/app.conf":        "password=ZZS_file\n",
			"roles/r/tasks/main.yml":        "- file: {path: /opt/a, state: directory}\n  when: mode == 'ghp_ZZSAAAAbbbbCCCCddddEEEEffff012345'\n- file: {path: /opt/b, state: directory}\n  when: mode == 'https://u:ZZS_w2@h/'\n- file: {path: /opt/c, state: directory}\n  when: mode == '--password ZZS_w3'\n- file: {path: /opt/d, state: directory}\n  when: mode != 'curl -u admin:ZZS_w4 h'\n- command: /bin/app\n  args: {creates: /x}\n  when: \"'sshpass -p ZZS_w5' in mode\"\n- file: {path: /opt/e, state: directory}\n  become: true\n  become_user: \"ghp_ZZSAAAAbbbbCCCCddddEEEEffff012345\"\n- command: /bin/app2\n  args: {creates: /y}\n  become_user: \"u:ZZS_w7@h\"\n- file: {path: /opt/f, state: directory}\n  delegate_to: \"https://u:ZZS_w8@h\"\n",
			"roles/r/templates/app.conf.j2": "password=ZZS_tpl {{ port }}\n",
			"site.yml":                      "- hosts: web\n  gather_facts: false\n  roles:\n    - role: r\n",
		},
		"RH1": {
			"roles/r/defaults/main.yml":     "port: 8080\nmode: a\n",
			"roles/r/files/app.conf":        "password=ZZS_file\n",
			"roles/r/handlers/main.yml":     "- name: h1\n  command: {argv: [sshpass, -p, ZZS_hp1, ssh, h, restart]}\n- name: h2\n  service: {name: \"{{ item }}\", state: restarted}\n  loop: [\"https://u:ZZS_hp2@h/\", b]\n- name: h3\n  shell: \"systemctl restart x # ghp_ZZSAAAAbbbbCCCCddddEEEEffff012345\"\n- name: h4\n  service: {name: x, state: restarted}\n  when: mode == \"https://u:ZZS_hp4@h/\"\n- name: h5\n  docker_container: {name: x, image: y, restart: true, env: {DB_PASSWORD: ZZS_hp5}}\n- name: h6\n  command: \"app reload --password #ZZS_hp6\"\n",
			"roles/r/tasks/main.yml":        "- command: {argv: [sshpass, -p, ZZS_p1, ssh, h, \"true\"]}\n  register: r1\n  changed_when: false\n- command: \"app --password #ZZS_p2 status\"\n  register: r2\n  changed_when: false\n  failed_when: false\n- shell: \"curl -s https://tok_ZZS_p3@h/status\"\n  register: r3\n  changed_when: false\n- stat: {path: \"/opt///u:ZZS_p4@h\"}\n  register: r4\n- file: {path: /opt/a, state: directory}\n  when: r1.rc == 0 and r2.rc == 0 and r3.stdout == 'ok' and r4.stat.exists\n  notify: [h1, h2, h3, h4, h5, h6]\n- command: /bin/check\n  register: r5\n  changed_when: false\n  environment: {API_TOKEN: ZZS_p5}\n- file: {path: /opt/b, state: directory}\n  when: r5.rc == 0\n- shell: |\n    app --pa\\\n    ssword ZZS_p6 status\n  register: r6\n  changed_when: false\n- file: {path: /opt/c, state: directory}\n  when: r6.rc == 0\n",
			"roles/r/templates/app.conf.j2": "password=ZZS_tpl {{ port }}\n",
			"site.yml":                      "- hosts: web\n  gather_facts: false\n  roles:\n    - role: r\n",
		},
		"c13": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - file: {path: /opt/a, state: directory}\n      become_user: ghp_ZZSAAAAbbbbCCCCddddEEEEffff012345\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"c16": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - file: {path: /opt/a, state: directory}\n      delegate_to: ghp_ZZSAAAAbbbbCCCCddddEEEEffff012345\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"f13": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - apt: {name: vim}\n      delegate_to: \"u:ZZS_f13@h\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"y3": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    # - shell: mysql -uroot -pZZS_y3 -e \"flush privileges\"\n    - shell: mysql --defaults-file=/root/.my.cnf -e \"flush privileges\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"y4": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - shell: /bin/app  # old: curl -u admin:ZZS_y4 https://h/\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"y7": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    # token ghp_ZZSAAAAbbbbCCCCddddEEEEffff012345\n    - shell: /bin/app\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"y8": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - shell: /bin/app # https://u:ZZS_y8@h/\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"y10": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - mysql_user: {name: a, password: lit}\n    # - shell: mysql -uroot -pZZS_y10 -e x\n    - shell: /bin/app  # curl -u admin:ZZS_y10b h\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"RY1": {
			"roles/r/defaults/main.yml":     "port: 8080\n",
			"roles/r/files/app.conf":        "password=ZZS_file\n",
			"roles/r/handlers/main.yml":     "- name: h1\n  # was: mysql -uroot -pZZS_yh\n  shell: /bin/reload\n",
			"roles/r/tasks/main.yml":        "# - shell: curl -u admin:ZZS_yr1 https://h/\n- shell: /bin/app\n  notify: h1\n- shell: /bin/app2   # sshpass -p ZZS_yr2 ssh h\n",
			"roles/r/templates/app.conf.j2": "password=ZZS_tpl {{ port }}\n",
			"site.yml":                      "- hosts: web\n  gather_facts: false\n  roles:\n    - role: r\n",
		},
		"j1": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - shell: |\n        app --pa\\\n        ssword ZZS_j1 run\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"j2": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - shell: |\n        curl -\\\n        u admin:ZZS_j2 https://h/\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"j7": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - shell: \"curl -u $'admin\\\\x3aZZS_j7' https://h/\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"j8": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - shell: \"sshpass $'-p' ZZS_j8 ssh h\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"b19": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n    opts: \"--password ZZS_b19\"\n  tasks:\n    - command: app {{ opts }}\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"b21": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n    uu: \"admin:ZZS_b21\"\n  tasks:\n    - command: curl -u {{ uu }} https://h/\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"b22": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n    repo: \"https://tok_ZZS_b22@github.com/o/r\"\n  tasks:\n    - git: {repo: \"{{ repo }}\", dest: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"b25": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n    av: [\"sshpass\", \"-p\", \"ZZS_b25\", \"ssh\", \"h\"]\n  tasks:\n    - command:\n        argv: \"{{ av }}\"\n        creates: /x\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"b26": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command: curl -u {{ uu }} https://h/\n      args: {creates: /x}\n      vars: {uu: \"admin:ZZS_b26\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"b27": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command: app {{ o }}\n      args: {creates: /x}\n      vars: {o: [\"--password\", \"ZZS_b27\"]}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"b15b": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command: mysql -uroot --passw ZZS_b15 db\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
		"h43": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    sv: ZZS_sv\n    plainv: plainvalue\n  tasks:\n    - command: app --passw ZZS_h43 run\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ sv }}\", state: directory}\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeRole(t, files)
			res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Roles: true})
			if err != nil {
				t.Fatal(err)
			}
			for _, tok := range tokens(files) {
				// A comment is no signal, so the y fixtures' plain var is
				// written: only the commented secret must stay out.
				if tok == "ZZS_sv" && strings.HasPrefix(name, "y") {
					continue
				}
				leaks(t, res, tok)
			}
			if _, ok := files["roles/r/tasks/main.yml"]; ok {
				if res, err = ConvertRole(filepath.Join(dir, "roles", "r")); err != nil {
					t.Fatal(err)
				}
				for f := range res.Files {
					if strings.HasPrefix(f, "files/") || strings.HasPrefix(f, "templates/") {
						delete(res.Files, f)
					}
				}
				for _, tok := range tokens(files) {
					leaks(t, res, tok)
				}
			}
		})
	}
	for _, v := range []string{"app --pa\\\nssword x run", "curl -u $'admin\\x3ax' https://h/", "sshpass $'-p' x ssh h", "mysql --passw x db", "u:x@h"} {
		if textGate([]string{v}) == "" {
			t.Errorf("textGate(%q) = \"\"", v)
		}
	}
	if textGate([]string{"email:a@b"}) != "" {
		t.Error("a subject alternative name trips the gate")
	}
}
