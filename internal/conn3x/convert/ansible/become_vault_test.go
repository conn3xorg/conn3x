// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A become password set with Ansible Vault in group_vars or host_vars is
// seen as set, never read: a sudo play gets become_password_file and its
// TODO, a doas play the doas TODO. A file encrypted whole, in group_vars or
// vars_files, may set one, and says so. Neither the ciphertext nor the
// vault header reaches the output (#2423).
func TestConvertBecomeVaultPassword(t *testing.T) {
	const cipher = "ZZSvaultcipher3q"
	inline := " !vault |\n  $ANSIBLE_VAULT;1.1;AES256\n  " + cipher + "\n"
	whole := "$ANSIBLE_VAULT;1.1;AES256\n" + cipher + "\n"
	task := "    - lineinfile: {path: /tmp/t, line: x, create: true}\n"
	heads := map[string]string{
		"sudo": "- hosts: web\n  become: true\n",
		"doas": "- hosts: web\n  become: true\n  become_method: doas\n",
	}
	type want struct {
		passFile bool   // become_password_file in the ssh block
		reason   string // in the review, or "" for none about become
	}
	type tcase struct {
		files map[string]string
		want  want
	}
	cases := map[string]tcase{}
	for hn, head := range heads {
		todo := "becomes with " + hn + " and a become password from "
		may := "becomes with " + hn + ", and "
		keys := []string{"ansible_become_password", "ansible_become_pass", "ansible_" + hn + "_pass"}
		for _, key := range keys {
			w := want{hn == "sudo", todo + key + ", which the converter never copies"}
			for name, files := range map[string]map[string]string{
				"group_vars":     {"group_vars/web.yml": key + ":" + inline},
				"group_vars all": {"group_vars/all.yml": key + ":" + inline},
				"group_vars dir": {"group_vars/web/vault.yml": "x: 1\n" + key + ":" + inline},
				"host_vars":      {"host_vars/h1.yml": key + ":" + inline},
			} {
				files["site.yml"] = head + "  tasks:\n" + task
				cases[hn+"/"+key+"/"+name] = tcase{files, w}
			}
		}
		// doas already stays off for a file it can't read, which may set
		// ansible_become_method.
		mayWant := want{true, may + "a Vault-encrypted group_vars or host_vars file may set a become password"}
		if hn == "doas" {
			mayWant = want{reason: "may set ansible_become_method"}
		}
		for name, tc := range map[string]tcase{
			"whole group_vars": {map[string]string{"site.yml": head + "  tasks:\n" + task, "group_vars/web.yml": whole},
				mayWant},
			"whole host_vars": {map[string]string{"site.yml": head + "  tasks:\n" + task, "host_vars/h1.yml": whole},
				mayWant},
			"whole vars_files": {map[string]string{"site.yml": head + "  vars_files: [s.yml]\n  tasks:\n" + task, "s.yml": whole},
				map[bool]want{true: {true, may + "the Vault-encrypted vars_files s.yml may set a become password"}, false: mayWant}[hn == "sudo"]},
			// Another group's vault, or another vaulted key, isn't this play's.
			"other group": {map[string]string{"site.yml": head + "  tasks:\n" + task, "group_vars/db.yml": "ansible_become_password:" + inline}, want{}},
			"other key":   {map[string]string{"site.yml": head + "  tasks:\n" + task, "group_vars/web.yml": "db_password:" + inline}, want{}},
			"whole other": {map[string]string{"site.yml": head + "  tasks:\n" + task, "group_vars/db.yml": whole}, want{}},
			// Ansible's BOOLEANS_TRUE has t, in any case; # starts no
			// inline comment, so "True # x" is no boolean; keys match in
			// any case.
			"cfg t":      {map[string]string{"site.yml": head + "  tasks:\n" + task, "ansible.cfg": "[privilege_escalation]\nbecome_ask_pass = t\n"}, want{hn == "sudo", todo + "become_ask_pass in ansible.cfg"}},
			"cfg T":      {map[string]string{"site.yml": head + "  tasks:\n" + task, "ansible.cfg": "[privilege_escalation]\nbecome_ask_pass = T\n"}, want{hn == "sudo", todo + "become_ask_pass in ansible.cfg"}},
			"cfg f":      {map[string]string{"site.yml": head + "  tasks:\n" + task, "ansible.cfg": "[privilege_escalation]\nbecome_ask_pass = f\n"}, want{}},
			"cfg hash":   {map[string]string{"site.yml": head + "  tasks:\n" + task, "ansible.cfg": "[privilege_escalation]\nbecome_ask_pass = True # note\n"}, want{}},
			"cfg case":   {map[string]string{"site.yml": head + "  tasks:\n" + task, "ansible.cfg": "[privilege_escalation]\nBecome_Ask_Pass = True\n"}, want{hn == "sudo", todo + "become_ask_pass in ansible.cfg"}},
			"cfg hashed": {map[string]string{"site.yml": head + "  tasks:\n" + task, "ansible.cfg": "[privilege_escalation]\n#become_ask_pass = True\n"}, want{}},
		} {
			cases[hn+"/"+name] = tc
		}
	}
	// A network play's become is enable, never sudo, whatever sets a sudo
	// password.
	ios := "- hosts: web\n  gather_facts: false\n  connection: network_cli\n  become: true\n  tasks:\n    - cisco.ios.ios_config: {lines: ['ntp server 192.0.2.10']}\n"
	cases["network sudo_pass"] = tcase{map[string]string{"site.yml": ios, "group_vars/web.yml": "ansible_sudo_pass: x\n"}, want{}}
	cases["network sudo_pass vault"] = tcase{map[string]string{"site.yml": ios, "group_vars/web.yml": "ansible_sudo_pass:" + inline}, want{}}
	cases["network vault enable"] = tcase{map[string]string{"site.yml": ios, "group_vars/web.yml": "ansible_become_password:" + inline},
		want{true, "has an enable password in ansible_become_password"}}
	passAttr := regexp.MustCompile(`(?m)^\s*become_password_file\s*=\s*var\.become_password_file$`)
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			tc.files["hosts.ini"] = "[web]\nh1 ansible_host=192.0.2.1\n[db]\nd1 ansible_host=192.0.2.2\n"
			dir := writeRole(t, tc.files)
			i, err := ReadInventory(filepath.Join(dir, "hosts.ini"))
			if err != nil {
				t.Fatal(err)
			}
			res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Inventory: i, Roles: true})
			if err != nil {
				t.Fatal(err)
			}
			hcl := string(res.HCL)
			leaks(t, res, cipher)
			leaks(t, res, "$ANSIBLE_VAULT")
			leaks(t, res, "AES256")
			if got := passAttr.MatchString(hcl); got != tc.want.passFile {
				t.Errorf("become_password_file: %v, want %v\n%s", got, tc.want.passFile, hcl)
			}
			switch r := reasons(res); {
			case tc.want.reason == "" && (strings.Contains(r, "becomes with") || strings.Contains(r, "enable password")):
				t.Errorf("review %q, want none for a become password", r)
			case !strings.Contains(r, tc.want.reason):
				t.Errorf("review %q, want %q", r, tc.want.reason)
			}
		})
	}
}

// A playbook with an enable play and a sudo play says, once, on the
// second of them, that the one become_password_file serves both.
func TestConvertBecomeSharedPasswordFile(t *testing.T) {
	const shared = "that one var.become_password_file serves the enable plays and the sudo plays alike"
	enable := "- hosts: routers\n  gather_facts: false\n  connection: network_cli\n  become: true\n  become_method: enable\n  tasks:\n    - cisco.ios.ios_config: {lines: ['ntp server 192.0.2.10']}\n"
	sudo := "- hosts: web\n  become: true\n  tasks:\n    - lineinfile: {path: /tmp/t, line: x, create: true}\n"
	for name, tc := range map[string]struct {
		site string
		want string // the play whose TODO says it, or ""
	}{
		"enable then sudo":   {enable + sudo, "web"},
		"sudo then enable":   {sudo + enable, "routers"},
		"sudo, enable, sudo": {sudo + enable + sudo, "routers"},
		"enable only":        {enable + enable, ""},
		"sudo only":          {sudo + sudo, ""},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeRole(t, map[string]string{
				"site.yml":               tc.site,
				"hosts.ini":              "[routers]\nr1 ansible_host=192.0.2.1\n[web]\nh1 ansible_host=192.0.2.2\n",
				"group_vars/routers.yml": "ansible_become_password: ZZSenable2\n",
				"group_vars/web.yml":     "ansible_become_password: ZZSsudo2\n",
			})
			i, err := ReadInventory(filepath.Join(dir, "hosts.ini"))
			if err != nil {
				t.Fatal(err)
			}
			res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Inventory: i, Roles: true})
			if err != nil {
				t.Fatal(err)
			}
			var said []string
			for _, r := range res.Review {
				if strings.Contains(r.Reason, shared) {
					said = append(said, r.Task)
				}
			}
			want := []string{}
			if tc.want != "" {
				want = []string{"play " + tc.want}
			}
			if strings.Join(said, ",") != strings.Join(want, ",") || strings.Count(string(res.HCL), shared) != len(want) {
				t.Errorf("said by %q, want %q\n%s", said, want, res.HCL)
			}
		})
	}
}

// With the inventory in a directory of its own, a group_vars or host_vars
// file there encrypted whole, wherever it sits, may set
// ansible_become_method, so a doas play stays off doas, and a sudo play
// gets become_password_file and its TODO; a vaulted key, YAML or JSON, is
// set as before (#2423).
func TestConvertBecomeVaultInventoryApart(t *testing.T) {
	const cipher = "ZZSvaultcipher5j"
	whole := "$ANSIBLE_VAULT;1.1;AES256\n" + cipher + "\n"
	inv := "[grandparent:children]\nparent\n[parent:children]\nweb\n[web]\nh1 ansible_host=192.0.2.1\nh2 ansible_host=192.0.2.2\n[db]\nd1 ansible_host=192.0.2.3\n"
	task := "    - lineinfile: {path: /tmp/t, line: x, create: true}\n"
	heads := map[string]string{"sudo": "- hosts: web\n  become: true\n", "doas": "- hosts: web\n  become: true\n  become_method: doas\n"}
	doasAttr := regexp.MustCompile(`become_method += "doas"`)
	passAttr := regexp.MustCompile(`(?m)^\s*become_password_file\s*=\s*var\.become_password_file$`)
	type tcase struct {
		file, src string
		hn        string
		passFile  bool
		doas      bool
		reason    string
	}
	var cases []tcase
	for _, f := range []string{"group_vars/web.yml", "group_vars/all.yml", "group_vars/parent.yml", "group_vars/grandparent.yml",
		"group_vars/web/vault.yml", "group_vars/web/sub/vault.yml", "group_vars/web", "host_vars/h1.yml", "host_vars/h2/vault.yml"} {
		cases = append(cases,
			tcase{f, whole, "sudo", true, false, "a Vault-encrypted group_vars or host_vars file may set a become password"},
			tcase{f, whole, "doas", false, false, "a Vault-encrypted group_vars or host_vars file may set ansible_become_method"})
	}
	cases = append(cases,
		tcase{"group_vars/db.yml", whole, "doas", false, true, ""},
		tcase{"group_vars/web.yml", "ansible_become_method:" + " !vault |\n  $ANSIBLE_VAULT;1.1;AES256\n  " + cipher + "\n", "doas", false, false, "the inventory sets ansible_become_method"},
		tcase{"group_vars/web.yml", "ansible_doas_pass: !vault |\n  $ANSIBLE_VAULT;1.1;AES256\n  " + cipher + "\n", "doas", false, true, "becomes with doas and a become password from ansible_doas_pass"},
		tcase{"group_vars/web.json", `{"ansible_become_password": {"__ansible_vault": "$ANSIBLE_VAULT;1.1;AES256\n` + cipher + `\n"}}`, "sudo", true, false, "becomes with sudo and a become password from ansible_become_password"},
		tcase{"group_vars/web.json", `{"ansible_become_password": {"__ansible_vault": "$ANSIBLE_VAULT;1.1;AES256\n` + cipher + `\n"}}`, "doas", false, true, "becomes with doas and a become password from ansible_become_password"},
		tcase{"group_vars/web.json", `{"ansible_become_pass": {"y": 1, "__ansible_vault": "a"}}`, "sudo", true, false, "becomes with sudo and a become password from ansible_become_pass"},
		tcase{"group_vars/web.json", `{"ansible_become_pass": {"y": 1}}`, "sudo", false, false, ""},
	)
	for _, tc := range cases {
		t.Run(tc.hn+"/"+tc.file+"/"+tc.reason, func(t *testing.T) {
			dir := writeRole(t, map[string]string{"pb/site.yml": heads[tc.hn] + "  tasks:\n" + task, "inv/hosts.ini": inv, "inv/" + tc.file: tc.src})
			i, err := ReadInventory(filepath.Join(dir, "inv", "hosts.ini"))
			if err != nil {
				t.Fatal(err)
			}
			res, err := ConvertWith(filepath.Join(dir, "pb", "site.yml"), Options{Inventory: i, Roles: true})
			if err != nil {
				t.Fatal(err)
			}
			hcl := string(res.HCL)
			leaks(t, res, cipher)
			leaks(t, res, "$ANSIBLE_VAULT")
			if got := passAttr.MatchString(hcl); got != tc.passFile {
				t.Errorf("become_password_file: %v, want %v\n%s", got, tc.passFile, hcl)
			}
			if got := doasAttr.MatchString(hcl); got != tc.doas {
				t.Errorf("doas: %v, want %v\n%s", got, tc.doas, hcl)
			}
			switch r := reasons(res); {
			case tc.reason == "" && (strings.Contains(r, "becomes with") || strings.Contains(r, "become_method")):
				t.Errorf("review %q, want none about become", r)
			case !strings.Contains(r, tc.reason):
				t.Errorf("review %q, want %q", r, tc.reason)
			}
		})
	}
}
