// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A play that becomes with sudo, by default or by name, and has a become
// password anywhere convert finds one points its ssh block at
// var.become_password_file and gets a TODO naming the key, as an enable
// password does; the password is never written (#2419). ansible.cfg's
// inline ; comments are cut as Ansible cuts them (#2420).
func TestConvertBecomeSudoPassword(t *testing.T) {
	const secret = "ZZSsudopass8m"
	const sudoTODO, doasTODO = "becomes with sudo and a become password from ", "becomes with doas and a become password from "
	inv := "[web]\nh1 ansible_host=192.0.2.1\n"
	task := "    - lineinfile: {path: /tmp/t, line: x, create: true}\n"
	heads := map[string]string{
		"default": "- hosts: web\n  become: true\n",
		"sudo":    "- hosts: web\n  become: true\n  become_method: sudo\n",
	}
	type want struct {
		passFile bool   // become_password_file in the ssh block, and its variable
		reason   string // in the review, or "" for none about become
	}
	type tcase struct {
		files map[string]string
		want  want
	}
	cases := map[string]tcase{}
	for hn, head := range heads {
		for _, key := range []string{"ansible_become_password", "ansible_become_pass", "ansible_sudo_pass"} {
			pw := want{passFile: true, reason: sudoTODO + key + ", which the converter never copies"}
			for name, files := range map[string]map[string]string{
				"play vars":        {"site.yml": head + "  vars:\n    " + key + ": " + secret + "\n  tasks:\n" + task},
				"vars_files":       {"site.yml": head + "  vars_files: [s.yml]\n  tasks:\n" + task, "s.yml": key + ": " + secret + "\n"},
				"include_vars":     {"site.yml": head + "  tasks:\n    - include_vars: s.yml\n" + task, "s.yml": key + ": " + secret + "\n"},
				"set_fact":         {"site.yml": head + "  tasks:\n    - set_fact: {" + key + ": " + secret + "}\n" + task},
				"block vars":       {"site.yml": head + "  tasks:\n    - block:\n    " + task + "      vars:\n        " + key + ": " + secret + "\n"},
				"vars_prompt":      {"site.yml": head + "  vars_prompt:\n    - name: " + key + "\n      private: true\n      default: " + secret + "\n  tasks:\n" + task},
				"inventory":        {"site.yml": head + "  tasks:\n" + task, "hosts.ini": "[web]\nh1 ansible_host=192.0.2.1 " + key + "=" + secret + "\n"},
				"group_vars":       {"site.yml": head + "  tasks:\n" + task, "group_vars/web.yml": key + ": " + secret + "\n"},
				"host_vars":        {"site.yml": head + "  tasks:\n" + task, "host_vars/h1.yml": key + ": " + secret + "\n"},
				"earlier set_fact": {"site.yml": "- hosts: web\n  tasks:\n    - set_fact: {" + key + ": " + secret + "}\n" + head + "  tasks:\n" + task},
				"earlier include_vars": {"site.yml": "- hosts: web\n  tasks:\n    - include_vars: s.yml\n" + head + "  tasks:\n" + task,
					"s.yml": key + ": " + secret + "\n"},
			} {
				cases[hn+"/"+key+"/"+name] = tcase{files, pw}
			}
		}
		for name, tc := range map[string]tcase{
			"nopass":       {map[string]string{"site.yml": head + "  tasks:\n" + task}, want{}},
			"doas key":     {map[string]string{"site.yml": head + "  vars: {ansible_doas_pass: " + secret + "}\n  tasks:\n" + task}, want{}},
			"become false": {map[string]string{"site.yml": "- hosts: web\n  become: false\n  vars: {ansible_become_password: " + secret + "}\n  tasks:\n" + task}, want{}},
			// An earlier play's own vars end with it.
			"earlier play vars": {map[string]string{"site.yml": "- hosts: web\n  vars: {ansible_sudo_pass: " + secret + "}\n  tasks:\n" + task + head + "  tasks:\n" + task}, want{}},
			"cfg sudo password": {map[string]string{"site.yml": head + "  tasks:\n" + task, "ansible.cfg": "[sudo_become_plugin]\npassword = " + secret + "\n"},
				want{true, sudoTODO + "the sudo_become_plugin password in ansible.cfg"}},
			"cfg doas password": {map[string]string{"site.yml": head + "  tasks:\n" + task, "ansible.cfg": "[doas_become_plugin]\npassword = " + secret + "\n"}, want{}},
		} {
			cases[hn+"/"+name] = tc
		}
	}
	// su points at the file too, for root's password (#1961).
	cases["su"] = tcase{map[string]string{"site.yml": "- hosts: web\n  become: true\n  become_method: su\n  vars: {ansible_become_password: " + secret + "}\n  tasks:\n" + task},
		want{true, "becomes with su and a become password from ansible_become_password, which the converter never copies"}}
	// become_ask_pass, read the way Ansible's ConfigParser reads it, for
	// sudo and doas alike (#2420).
	for name, tc := range map[string]struct {
		cfg string
		ask bool
	}{
		"ask":                   {"[privilege_escalation]\nbecome_ask_pass = True\n", true},
		"ask false":             {"[privilege_escalation]\nbecome_ask_pass = False\n", false},
		"ask inline comment":    {"[privilege_escalation]\nbecome_ask_pass = True ; note\n", true},
		"ask tab comment":       {"[privilege_escalation]\nbecome_ask_pass = yes\t;note\n", true},
		"ask comment says true": {"[privilege_escalation]\nbecome_ask_pass = False ; True\n", false},
		"ask no space before ;": {"[privilege_escalation]\nbecome_ask_pass = True;note\n", false},
		"ask commented out":     {"[privilege_escalation]\n;become_ask_pass = True\n", false},
		"header inline comment": {"[privilege_escalation] ; escalation\nbecome_ask_pass = True\n", true},
		"header trailing text":  {"[privilege_escalation] # escalation\nbecome_ask_pass = True\n", true},
		// Ansible reads neither as privilege_escalation; the converter
		// warns anyway, the safe side for a password.
		"header padded":           {"[ privilege_escalation ]\nbecome_ask_pass = True\n", true},
		"header case":             {"[Privilege_Escalation]\nbecome_ask_pass = True\n", true},
		"other section":           {"[defaults]\nbecome_ask_pass = True\n", false},
		"section after a comment": {"[privilege_escalation] ; x\n[defaults] ; y\nbecome_ask_pass = True\n", false},
	} {
		for hn, head := range map[string]string{"sudo": heads["default"], "doas": "- hosts: web\n  become: true\n  become_method: doas\n"} {
			w := want{}
			if tc.ask {
				w = want{true, sudoTODO + "become_ask_pass in ansible.cfg"}
				if hn == "doas" {
					w.reason = doasTODO + "become_ask_pass in ansible.cfg"
				}
			}
			cases["cfg/"+hn+"/"+name] = tcase{map[string]string{"site.yml": head + "  tasks:\n" + task, "ansible.cfg": tc.cfg}, w}
		}
	}
	passAttr := regexp.MustCompile(`(?m)^\s*become_password_file\s*=\s*var\.become_password_file$`)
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
			if got := passAttr.MatchString(hcl); got != tc.want.passFile {
				t.Errorf("become_password_file: %v, want %v\n%s", got, tc.want.passFile, hcl)
			}
			if got := strings.Contains(hcl, `variable "become_password_file"`); got != tc.want.passFile {
				t.Errorf("variable become_password_file: %v, want %v\n%s", got, tc.want.passFile, hcl)
			}
			if tc.want.passFile && !regexp.MustCompile(`File holding the (sudo password|doas password|root password su asks for) on one line`).MatchString(hcl) {
				t.Errorf("variable become_password_file isn't described as the sudo password\n%s", hcl)
			}
			switch r := reasons(res); {
			case tc.want.reason == "" && strings.Contains(r, "become"):
				t.Errorf("review %q, want none for become", r)
			case !strings.Contains(r, tc.want.reason):
				t.Errorf("review %q, want %q", r, tc.want.reason)
			}
		})
	}
}

// A circuit with both an enable password and a sudo password describes
// the one variable as either.
func TestConvertBecomeSudoAndEnable(t *testing.T) {
	files := map[string]string{
		"site.yml": "- hosts: routers\n  gather_facts: false\n  connection: network_cli\n  become: true\n  become_method: enable\n  tasks:\n    - cisco.ios.ios_config: {lines: ['ntp server 192.0.2.10']}\n" +
			"- hosts: web\n  become: true\n  tasks:\n    - lineinfile: {path: /tmp/t, line: x, create: true}\n",
		"hosts.ini":              "[routers]\nr1 ansible_host=192.0.2.1\n[web]\nh1 ansible_host=192.0.2.2\n",
		"group_vars/routers.yml": "ansible_become_password: ZZSenable1\n",
		"group_vars/web.yml":     "ansible_become_password: ZZSsudo1\n",
	}
	dir := writeRole(t, files)
	i, err := ReadInventory(filepath.Join(dir, "hosts.ini"))
	if err != nil {
		t.Fatal(err)
	}
	res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Inventory: i, Roles: true})
	if err != nil {
		t.Fatal(err)
	}
	leaks(t, res, "ZZSenable1")
	leaks(t, res, "ZZSsudo1")
	hcl := string(res.HCL)
	if n := strings.Count(hcl, "become_password_file = var.become_password_file"); n != 2 {
		t.Errorf("%d ssh blocks read var.become_password_file, want 2\n%s", n, hcl)
	}
	if !strings.Contains(hcl, "File holding the enable secret or sudo password on one line") {
		t.Errorf("variable become_password_file isn't described as either\n%s", hcl)
	}
}
