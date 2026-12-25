// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// become with become_method: enable on an IOS play maps to the ssh block's
// become, as on EOS (#2327). An enable password in the inventory or the
// play becomes become_password_file, a variable the user points at a file,
// and is never written anywhere.
func TestConvertIOSBecomeEnable(t *testing.T) {
	const secret = "ZZSenable9x"
	play := func(become string, mod string) string {
		return "- hosts: routers\n  gather_facts: false\n  connection: network_cli\n" + become + "  tasks:\n    - " + mod + "\n"
	}
	ios := "cisco.ios.ios_config: {lines: ['ntp server 192.0.2.10']}"
	enable := "  become: true\n  become_method: enable\n"
	inv := "[routers]\nr1 ansible_host=192.0.2.1\n"
	becomeLine := regexp.MustCompile(`(?m)^\s*become\s*=\s*true$`)
	for name, tc := range map[string]struct {
		files    map[string]string
		become   bool   // become = true in the ssh block
		passFile bool   // become_password_file in the ssh block
		reason   string // a review reason that must be there
	}{
		"group_vars password": {files: map[string]string{"site.yml": play(enable, ios), "hosts.ini": inv,
			"group_vars/routers.yml": "ansible_user: netops\nansible_become_password: " + secret + "\n"},
			become: true, passFile: true, reason: "set var.become_password_file to its path"},
		"host_vars password, old name": {files: map[string]string{"site.yml": play(enable, ios), "hosts.ini": inv,
			"host_vars/r1.yml": "ansible_become_pass: " + secret + "\n"},
			become: true, passFile: true, reason: "set var.become_password_file to its path"},
		"play vars password": {files: map[string]string{"site.yml": play(enable+"  vars:\n    ansible_become_password: "+secret+"\n", ios), "hosts.ini": inv},
			become: true, passFile: true, reason: "set var.become_password_file to its path"},
		"EOS too": {files: map[string]string{"site.yml": play(enable, "arista.eos.eos_config: {lines: ['ntp server 192.0.2.10']}"), "hosts.ini": inv,
			"group_vars/routers.yml": "ansible_become_password: " + secret + "\n"},
			become: true, passFile: true, reason: "set var.become_password_file to its path"},
		"no password": {files: map[string]string{"site.yml": play(enable, ios), "hosts.ini": inv}, become: true},
		"become false": {files: map[string]string{"site.yml": play("  become: false\n  become_method: enable\n", ios), "hosts.ini": inv,
			"group_vars/routers.yml": "ansible_become_password: " + secret + "\n"}},
		"become_method sudo": {files: map[string]string{"site.yml": play("  become: true\n  become_method: sudo\n", ios), "hosts.ini": inv,
			"group_vars/routers.yml": "ansible_become_password: " + secret + "\n"},
			reason: "takes become only as enable, so become is left off"},
		"Junos keeps its TODO": {files: map[string]string{"site.yml": play(enable, "junipernetworks.junos.junos_config: {lines: ['set system ntp server 192.0.2.10']}"), "hosts.ini": inv,
			"group_vars/routers.yml": "ansible_become_password: " + secret + "\n"},
			reason: "only an Arista EOS or Cisco IOS ssh block takes"},
	} {
		t.Run(name, func(t *testing.T) {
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
			if got := becomeLine.MatchString(hcl); got != tc.become {
				t.Errorf("become = true: %v, want %v\n%s", got, tc.become, hcl)
			}
			if got := strings.Contains(hcl, "become_password_file = var.become_password_file"); got != tc.passFile {
				t.Errorf("become_password_file: %v, want %v\n%s", got, tc.passFile, hcl)
			}
			if got := strings.Contains(hcl, `variable "become_password_file"`); got != tc.passFile {
				t.Errorf("variable become_password_file: %v, want %v\n%s", got, tc.passFile, hcl)
			}
			if tc.reason != "" && !strings.Contains(reasons(res), tc.reason) {
				t.Errorf("review %q, want %q", reasons(res), tc.reason)
			}
			if tc.reason == "" && strings.Contains(reasons(res), "become") {
				t.Errorf("review %q mentions become", reasons(res))
			}
		})
	}
}
