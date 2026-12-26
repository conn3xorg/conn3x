// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A play that becomes with doas keeps become_method = "doas" on its ssh
// block. A become password anywhere convert finds one gets a TODO, as the
// ssh block refuses become_password_file with doas, and is never written;
// su, a templated method and a task's own method stay for review (#1961).
func TestConvertBecomeDoas(t *testing.T) {
	const secret, pwTODO = "ZZSdoaspass4k", "becomes with doas and a become password from "
	inv := "[web]\nh1 ansible_host=192.0.2.1\n"
	head := "- hosts: web\n  become: true\n  become_method: doas\n"
	task := "    - lineinfile: {path: /tmp/t, line: x, create: true}\n"
	doasAttr := regexp.MustCompile(`become_method += "doas"`)
	type want struct {
		doas   bool   // become_method = "doas" on the ssh block
		reason string // in the review, or "" for none
	}
	cases := map[string]struct {
		files map[string]string
		want  want
	}{
		"nopass": {map[string]string{"site.yml": head + "  tasks:\n" + task}, want{doas: true}},
		"su": {map[string]string{"site.yml": "- hosts: web\n  become: true\n  become_method: su\n  tasks:\n" + task},
			want{reason: "sets become_method, which the converter doesn't carry over"}},
		"templated": {map[string]string{"site.yml": "- hosts: web\n  become: true\n  become_method: '{{ m }}'\n  tasks:\n" + task},
			want{reason: "sets become_method, which the converter doesn't carry over"}},
		"task doas": {map[string]string{"site.yml": "- hosts: web\n  tasks:\n    - lineinfile: {path: /tmp/t, line: x, create: true}\n      become: true\n      become_method: doas\n"},
			want{reason: "uses become_method, which the converter can't translate yet"}},
		// An earlier play's own vars end with it.
		"earlier play vars": {map[string]string{"site.yml": "- hosts: web\n  vars: {ansible_doas_pass: " + secret + "}\n  tasks:\n" + task + head + "  tasks:\n" + task},
			want{doas: true}},
		"cfg become_ask_pass": {map[string]string{"site.yml": head + "  tasks:\n" + task, "ansible.cfg": "[defaults]\nforks = 5\n[privilege_escalation]\nbecome_ask_pass = True\n"},
			want{doas: true, reason: pwTODO + "become_ask_pass in ansible.cfg"}},
		"cfg become_ask_pass false": {map[string]string{"site.yml": head + "  tasks:\n" + task, "ansible.cfg": "[privilege_escalation]\nbecome_ask_pass = False\n[defaults]\npassword = x\n"},
			want{doas: true}},
		"cfg doas password": {map[string]string{"site.yml": head + "  tasks:\n" + task, "ansible.cfg": "[doas_become_plugin]\npassword: " + secret + "\n"},
			want{doas: true, reason: pwTODO + "the doas_become_plugin password in ansible.cfg"}},
		// doas a role stops gets no TODO that says it was carried over.
		"refused with a password": {map[string]string{"site.yml": head + "  vars: {ansible_doas_pass: " + secret + "}\n  roles: [r]\n",
			"roles/r/tasks/main.yml": task[4:]},
			want{reason: "a role's circuit can't take yet"}},
		"block doas": {map[string]string{"site.yml": "- hosts: web\n  tasks:\n    - block:\n    " + task + "      become: true\n      become_method: doas\n"},
			want{reason: "sets become on a block"}},
	}
	for _, key := range []string{"ansible_become_password", "ansible_become_pass", "ansible_doas_pass"} {
		pw := want{doas: true, reason: pwTODO + key + ", which the converter never copies"}
		for name, files := range map[string]map[string]string{
			"play vars":    {"site.yml": head + "  vars:\n    " + key + ": " + secret + "\n  tasks:\n" + task},
			"vars_files":   {"site.yml": head + "  vars_files: [s.yml]\n  tasks:\n" + task, "s.yml": key + ": " + secret + "\n"},
			"include_vars": {"site.yml": head + "  tasks:\n    - include_vars: s.yml\n" + task, "s.yml": key + ": " + secret + "\n"},
			"set_fact":     {"site.yml": head + "  tasks:\n    - set_fact: {" + key + ": " + secret + "}\n" + task},
			"block vars":   {"site.yml": head + "  tasks:\n    - block:\n    " + task + "      vars:\n        " + key + ": " + secret + "\n"},
			"vars_prompt":  {"site.yml": head + "  vars_prompt:\n    - name: " + key + "\n      private: true\n      default: " + secret + "\n  tasks:\n" + task},
			"inventory":    {"site.yml": head + "  tasks:\n" + task, "hosts.ini": "[web]\nh1 ansible_host=192.0.2.1 " + key + "=" + secret + "\n"},
			// Facts an earlier play sets last for the plays after it.
			"earlier set_fact": {"site.yml": "- hosts: web\n  tasks:\n    - set_fact: {" + key + ": " + secret + "}\n" + head + "  tasks:\n" + task},
			"earlier include_vars": {"site.yml": "- hosts: web\n  tasks:\n    - include_vars: s.yml\n" + head + "  tasks:\n" + task,
				"s.yml": key + ": " + secret + "\n"},
		} {
			cases[key+"/"+name] = struct {
				files map[string]string
				want  want
			}{files, pw}
		}
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if tc.files["hosts.ini"] == "" {
				tc.files["hosts.ini"] = inv
			}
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
			leaks(t, res, secret)
			if got := doasAttr.MatchString(hcl); got != tc.want.doas {
				t.Errorf("doas: %v, want %v\n%s", got, tc.want.doas, hcl)
			}
			if strings.Contains(hcl, "become_password_file") || regexp.MustCompile(`become_method += "su"`).MatchString(hcl) {
				t.Errorf("wrote become_password_file or su\n%s", hcl)
			}
			switch r := reasons(res); {
			case tc.want.reason == "" && strings.Contains(r, "become"):
				// Any inventory withholds the addresses (#2220), so only
				// become's own review counts.
				t.Errorf("review %q, want none for become", r)
			case !strings.Contains(r, tc.want.reason):
				t.Errorf("review %q, want %q", r, tc.want.reason)
			case !tc.want.doas && strings.Contains(r, pwTODO):
				t.Errorf("review %q says doas was carried over", r)
			}
		})
	}
}
