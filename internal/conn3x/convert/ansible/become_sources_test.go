// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A become password set in a role's defaults or vars, in group_vars or
// host_vars beside the playbook that no inventory reads, for a play whose
// hosts: names one host, or possibly in a file encrypted whole under an
// enable play, gets become_password_file and its TODO, or doas's permit
// nopass TODO. The key is seen, the value never written (#2428).
func TestConvertBecomePasswordSources(t *testing.T) {
	const secret = "ZZSbecome2428"
	whole := "$ANSIBLE_VAULT;1.1;AES256\nZZSvaultcipher2428\n"
	task := "  tasks:\n    - lineinfile: {path: /tmp/t, line: x, create: true}\n"
	sudo := "- hosts: web\n  become: true\n"
	doas := "- hosts: web\n  become: true\n  become_method: doas\n"
	enable := "- hosts: web\n  gather_facts: false\n  connection: network_cli\n  become: true\n  become_method: enable\n  tasks:\n    - cisco.ios.ios_config: {lines: ['ntp server 192.0.2.10']}\n"
	roleTask := "- lineinfile: {path: /tmp/r, line: x, create: true}\n"
	inv := "[web]\nh1 ansible_host=192.0.2.1\nh2 ansible_host=192.0.2.2\n"
	passAttr := regexp.MustCompile(`(?m)^\s*become_password_file\s*=\s*var\.become_password_file$`)
	sudoTODO := "becomes with sudo and a become password from "
	for name, tc := range map[string]struct {
		files    map[string]string
		inv      string // the inventory's path, or "" for none
		play     string // the playbook's path, or "" for site.yml
		passFile bool
		reason   string // in the review, or "" for none about become
	}{
		// 1: a role's defaults and vars.
		"role vars": {files: map[string]string{"site.yml": sudo + "  roles: [web]\n" + task, "roles/web/tasks/main.yml": roleTask,
			"roles/web/vars/main.yml": "ansible_become_password: " + secret + "\n"}, passFile: true, reason: sudoTODO + "ansible_become_password"},
		"role defaults": {files: map[string]string{"site.yml": sudo + "  roles: [web]\n" + task, "roles/web/tasks/main.yml": roleTask,
			"roles/web/defaults/main.yml": "ansible_become_pass: " + secret + "\n"}, passFile: true, reason: sudoTODO + "ansible_become_pass"},
		"role by include_role": {files: map[string]string{"site.yml": sudo + task + "    - include_role: {name: web}\n", "roles/web/tasks/main.yml": roleTask,
			"roles/web/vars/main.yml": "ansible_sudo_pass: " + secret + "\n"}, passFile: true, reason: sudoTODO + "ansible_sudo_pass"},
		"role vault": {files: map[string]string{"site.yml": sudo + "  roles: [web]\n" + task, "roles/web/tasks/main.yml": roleTask,
			"roles/web/vars/main.yml": whole}, passFile: true, reason: "an unreadable file in roles/web/vars may set a become password"},
		"role doas": {files: map[string]string{"site.yml": doas + "  roles: [web]\n" + task, "roles/web/tasks/main.yml": roleTask,
			"roles/web/defaults/main.yml": "ansible_doas_pass: " + secret + "\n"}, passFile: true, reason: "becomes with doas and a become password from ansible_doas_pass"},
		"role vault doas": {files: map[string]string{"site.yml": doas + "  roles: [web]\n" + task, "roles/web/tasks/main.yml": roleTask,
			"roles/web/vars/main.yml": whole}, passFile: true, reason: "becomes with doas, and an unreadable file in roles/web/vars may set a become password"},
		"role other key": {files: map[string]string{"site.yml": sudo + "  roles: [web]\n" + task, "roles/web/tasks/main.yml": roleTask,
			"roles/web/vars/main.yml": "db_password: " + secret + "\n"}},
		"role not run": {files: map[string]string{"site.yml": sudo + task, "roles/web/tasks/main.yml": roleTask,
			"roles/web/vars/main.yml": "ansible_become_password: " + secret + "\n"}},
		// 2: group_vars and host_vars beside the playbook, with no -i or
		// one elsewhere.
		"no -i group_vars": {files: map[string]string{"site.yml": sudo + task, "group_vars/web.yml": "ansible_become_password: " + secret + "\n"},
			passFile: true, reason: sudoTODO + "ansible_become_password"},
		"no -i group_vars all": {files: map[string]string{"site.yml": sudo + task, "group_vars/all/x.yml": "ansible_become_pass: " + secret + "\n"},
			passFile: true, reason: sudoTODO + "ansible_become_pass"},
		"no -i host_vars": {files: map[string]string{"site.yml": sudo + task, "host_vars/h1.yml": "ansible_sudo_pass: " + secret + "\n"},
			passFile: true, reason: sudoTODO + "ansible_sudo_pass"},
		"no -i vault": {files: map[string]string{"site.yml": sudo + task, "group_vars/web.yml": whole},
			passFile: true, reason: "an unreadable file in group_vars may set a become password"},
		"no -i doas": {files: map[string]string{"site.yml": doas + task, "host_vars/h1.yml": "ansible_doas_pass: " + secret + "\n"},
			passFile: true, reason: "becomes with doas and a become password from ansible_doas_pass"},
		"no -i enable": {files: map[string]string{"site.yml": enable, "group_vars/web.yml": "ansible_become_password: " + secret + "\n"},
			passFile: true, reason: "has an enable password in ansible_become_password"},
		// A $ in the playbook's path withholds a walk, but only of a
		// directory that's there.
		"no -i, $ in path, no vars dirs": {files: map[string]string{"dol$x/site.yml": sudo + task}, play: "dol$x/site.yml"},
		"no -i other key":                {files: map[string]string{"site.yml": sudo + task, "group_vars/web.yml": "db_password: " + secret + "\n"}},
		"inventory apart": {files: map[string]string{"site.yml": sudo + task, "inv/hosts.ini": inv, "group_vars/web.yml": "ansible_become_password: " + secret + "\n"},
			inv: "inv/hosts.ini", passFile: true, reason: sudoTODO + "ansible_become_password"},
		// Beside the inventory, the inventory says whose a file is.
		"inventory beside, other group": {files: map[string]string{"site.yml": sudo + task, "hosts.ini": inv + "[db]\nd1\n", "group_vars/db.yml": "ansible_become_password: " + secret + "\n"},
			inv: "hosts.ini"},
		// 3: enable, with a file encrypted whole.
		"enable vault group_vars": {files: map[string]string{"site.yml": enable, "hosts.ini": inv, "group_vars/web.yml": whole},
			inv: "hosts.ini", passFile: true, reason: "becomes with enable, and a Vault-encrypted group_vars or host_vars file may set a become password"},
		"enable vault vars_files": {files: map[string]string{"site.yml": strings.Replace(enable, "  tasks:", "  vars_files: [s.yml]\n  tasks:", 1), "hosts.ini": inv, "s.yml": whole},
			inv: "hosts.ini", passFile: true, reason: "put the enable secret on one line"},
		"enable vault other group": {files: map[string]string{"site.yml": enable, "hosts.ini": inv + "[db]\nd1\n", "group_vars/db.yml": whole},
			inv: "hosts.ini"},
		// 4: one host in hosts:.
		"one host host_vars": {files: map[string]string{"site.yml": strings.Replace(sudo, "web", "h1", 1) + task, "hosts.ini": inv, "host_vars/h1.yml": "ansible_become_password: " + secret + "\n"},
			inv: "hosts.ini", passFile: true, reason: sudoTODO + "ansible_become_password"},
		"one host group_vars": {files: map[string]string{"site.yml": strings.Replace(sudo, "web", "h1", 1) + task, "hosts.ini": inv, "group_vars/web.yml": "ansible_become_pass: " + secret + "\n"},
			inv: "hosts.ini", passFile: true, reason: sudoTODO + "ansible_become_pass"},
		"one host, another's host_vars": {files: map[string]string{"site.yml": strings.Replace(sudo, "web", "h1", 1) + task, "hosts.ini": inv, "host_vars/h2.yml": "ansible_become_password: " + secret + "\n"},
			inv: "hosts.ini"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeRole(t, tc.files)
			var opts Options
			if tc.inv != "" {
				i, err := ReadInventory(filepath.Join(dir, tc.inv))
				if err != nil {
					t.Fatal(err)
				}
				opts.Inventory = i
			}
			res, err := ConvertWith(filepath.Join(dir, firstNonEmpty(tc.play, "site.yml")), opts)
			if err != nil {
				t.Fatal(err)
			}
			hcl := string(res.HCL)
			leaks(t, res, secret)
			leaks(t, res, "ZZSvaultcipher2428")
			if got := passAttr.MatchString(hcl); got != tc.passFile {
				t.Errorf("become_password_file: %v, want %v\n%s", got, tc.passFile, hcl)
			}
			if got := strings.Contains(hcl, `variable "become_password_file"`); got != tc.passFile {
				t.Errorf("variable become_password_file: %v, want %v\n%s", got, tc.passFile, hcl)
			}
			switch r := reasons(res); {
			case tc.reason == "" && (strings.Contains(r, "become password") || strings.Contains(r, "enable password")):
				t.Errorf("review %q, want none for a become password", r)
			case !strings.Contains(r, tc.reason):
				t.Errorf("review %q, want %q", r, tc.reason)
			}
		})
	}
}

// A play whose hosts: names one inventory host now reads that host's vars:
// its address is still withheld, as any secret-bearing inventory's is, its
// port and login are left to the user, and doas is kept, which no group
// to check ansible_become_method in used to refuse (#2428).
func TestConvertBecomeOneHost(t *testing.T) {
	dir := writeRole(t, map[string]string{
		"hosts.ini": "[web]\nh1 ansible_host=192.0.2.1 ansible_port=2222 ansible_user=ops\n",
		"site.yml":  "- hosts: h1\n  become: true\n  become_method: doas\n  tasks:\n    - lineinfile: {path: /tmp/t, line: x, create: true}\n",
	})
	i, err := ReadInventory(filepath.Join(dir, "hosts.ini"))
	if err != nil {
		t.Fatal(err)
	}
	res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Inventory: i})
	if err != nil {
		t.Fatal(err)
	}
	hcl, r := string(res.HCL), reasons(res)
	for _, want := range []string{`hosts = var.h1_hosts`, `become_method    = "doas"`} {
		if !strings.Contains(hcl, want) {
			t.Errorf("want %q in\n%s", want, hcl)
		}
	}
	for _, want := range []string{"has inventory addresses the converter withholds", "has an inventory ansible_port the converter withholds"} {
		if !strings.Contains(r, want) {
			t.Errorf("review %q, want %q", r, want)
		}
	}
	if strings.Contains(r, "doesn't define as a group") || strings.Contains(r, "aren't an inventory group") {
		t.Errorf("review %q still treats h1 as no group", r)
	}
}
