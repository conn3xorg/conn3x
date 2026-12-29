// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// With -out, a play whose ssh block reads var.become_password_file passes
// that path to every role circuit it calls, a dependency's too, and each
// such circuit takes it as ssh_become_password_file, null by default, in
// every ssh block that becomes as var.ssh_become. A play without one, or
// with doas, which refuses the file, passes none, and its role circuits
// don't change. Only the path moves, never the password (#2430).
func TestConvertBecomeFileRoles(t *testing.T) {
	const secret = "ZZSrolepass4k"
	inv := "[web]\nh1 ansible_host=192.0.2.1\n"
	roles := map[string]string{
		"roles/web/tasks/main.yml": "- name: web\n  package: {name: nginx}\n  become: true\n" +
			"- name: deb\n  package: {name: curl}\n  when: ansible_os_family == 'Debian'\n",
		"roles/web/defaults/main.yml": "port: 80\n",
		"roles/web/meta/main.yml":     "dependencies: [base]\n",
		"roles/base/tasks/main.yml":   "- name: base\n  package: {name: vim}\n",
		"roles/net/tasks/main.yml":    "- name: hostname\n  cisco.ios.ios_hostname:\n    config: {hostname: r1}\n",
	}
	// web twice with different vars, so two modules share one circuit,
	// and base through web's meta/ dependencies.
	calls := "  roles:\n    - {role: web, vars: {port: 80}}\n    - {role: web, vars: {port: 81}}\n"
	type tcase struct {
		files map[string]string
		pass  bool // the play passes the file and its role circuits take it
	}
	cases := map[string]tcase{
		"sudo password": {map[string]string{"site.yml": "- hosts: web\n  become: true\n  vars: {ansible_become_password: " + secret + "}\n" + calls}, true},
		"include_role": {map[string]string{"site.yml": "- hosts: web\n  become: true\n  vars: {ansible_become_password: " + secret + "}\n" +
			"  tasks:\n    - include_role: {name: web}\n"}, true},
		// The inventory's password may apply to hosts the converter can't
		// resolve (#2444): the play gets the file, so its roles do too.
		"may apply": {map[string]string{"site.yml": "- hosts: \"{{ target }}\"\n  become: true\n" + calls,
			"hosts.ini": inv + "[db]\nh2 ansible_host=192.0.2.2 ansible_become_password=" + secret + "\n"}, true},
		"doas password": {map[string]string{"site.yml": "- hosts: web\n  become: true\n  become_method: doas\n  vars: {ansible_become_password: " + secret + "}\n" + calls}, false},
		"no password":   {map[string]string{"site.yml": "- hosts: web\n  become: true\n" + calls}, false},
		"enable password": {map[string]string{"site.yml": "- hosts: web\n  gather_facts: false\n  connection: ansible.netcommon.network_cli\n  become: true\n  become_method: enable\n" +
			"  vars: {ansible_network_os: cisco.ios.ios, ansible_become_password: " + secret + "}\n  roles: [net]\n"}, false},
	}
	playPass := regexp.MustCompile(`(?m)^\s*become_password_file\s*=\s*var\.become_password_file$`)
	modPass := regexp.MustCompile(`(?m)^\s*ssh_become_password_file\s*=\s*var\.become_password_file$`)
	rolePass := regexp.MustCompile(`(?m)^\s*become_password_file\s*=\s*var\.ssh_become_password_file$`)
	becomes := regexp.MustCompile(`(?m)^\s*become\s*=\s*var\.ssh_become$`)
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{"hosts.ini": inv}
			for k, v := range roles {
				files[k] = v
			}
			for k, v := range tc.files {
				files[k] = v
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
			leaks(t, res, secret)
			hcl := string(res.HCL)
			// Each module passes the file exactly when the play's own ssh
			// block reads it.
			if got := playPass.MatchString(hcl); got != tc.pass {
				t.Fatalf("play's become_password_file: %v, want %v\n%s", got, tc.pass, hcl)
			}
			mods, passed := strings.Count(hcl, "\nmodule "), len(modPass.FindAllString(hcl, -1))
			if mods == 0 {
				t.Fatalf("no module calls a role\n%s\n%s", hcl, reasons(res))
			}
			// base, then web twice, which share one circuit.
			if strings.HasSuffix(tc.files["site.yml"], calls) && (mods != 3 || !strings.Contains(hcl, "./circuit-base")) {
				t.Errorf("%d modules, want base and web twice\n%s", mods, hcl)
			}
			if want := map[bool]int{true: mods, false: 0}[tc.pass]; passed != want {
				t.Errorf("%d of %d modules pass ssh_become_password_file, want %d\n%s", passed, mods, want, hcl)
			}
			dirs := 0
			for p, b := range res.Files {
				src := string(b)
				switch {
				case strings.HasSuffix(p, "/variables.tf"):
					dirs++
					decl := strings.Contains(src, "variable \"ssh_become_password_file\" {\n  type        = string\n  default     = null\n")
					if decl != tc.pass {
						t.Errorf("%s declares ssh_become_password_file: %v, want %v\n%s", p, decl, tc.pass, src)
					}
				case strings.HasSuffix(p, ".hcl"):
					n, want := len(rolePass.FindAllString(src, -1)), 0
					if tc.pass {
						want = len(becomes.FindAllString(src, -1))
					}
					if n != want {
						t.Errorf("%s: %d ssh blocks read var.ssh_become_password_file, want %d\n%s", p, n, want, src)
					}
				}
			}
			if dirs == 0 {
				t.Errorf("no role circuit written: %v", res.Files)
			}
		})
	}
}
