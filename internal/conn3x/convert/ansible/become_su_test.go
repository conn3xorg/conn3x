// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A play that becomes with su keeps become_method = "su" on its ssh block,
// which always points at var.become_password_file, as su asks for root's
// password. A password var is named in the TODO, never written (#1961).
func TestConvertBecomeSu(t *testing.T) {
	const secret = "ZZSsupass7r"
	inv := "[web]\nh1 ansible_host=192.0.2.1\n"
	task := "  tasks:\n    - lineinfile: {path: /tmp/t, line: x, create: true}\n"
	suAttr := regexp.MustCompile(`become_method += "su"`)
	passAttr := regexp.MustCompile(`(?m)^\s*become_password_file\s*=\s*var\.become_password_file$`)
	head := func(m string) string { return "- hosts: web\n  become: true\n  become_method: " + m + "\n" }
	type want struct {
		su     bool
		reason string
	}
	cases := map[string]struct {
		site string
		want want
	}{
		"su":                 {head("su") + task, want{true, "becomes with su; su asks for root's password"}},
		"ansible.builtin.su": {head("ansible.builtin.su") + task, want{true, "becomes with su; su asks for root's password"}},
		"ansible.legacy.su":  {head("ansible.legacy.su") + task, want{true, "becomes with su; su asks for root's password"}},
		// No collection ships su.
		"community.general.su": {head("community.general.su") + task, want{false, "sets become_method, which the converter doesn't carry over"}},
		"without become":       {"- hosts: web\n  become_method: su\n" + task, want{false, "sets become_method, which the converter doesn't carry over"}},
		"outranked":            {head("su") + "  vars: {ansible_become_method: sudo}\n" + task, want{false, "su, but ansible_become_method, which outranks it, is set too"}},
	}
	for _, key := range []string{"ansible_become_password", "ansible_become_pass", "ansible_su_pass"} {
		cases[key] = struct {
			site string
			want want
		}{head("su") + "  vars: {" + key + ": " + secret + "}\n" + task, want{true, "becomes with su and a become password from " + key + ", which the converter never copies"}}
	}
	// Another method, such as runas or pbrun, stays for review.
	for _, m := range []string{"runas", "pbrun", "machinectl", "community.general.pfexec", "dzdo", "ksu"} {
		cases[m] = struct {
			site string
			want want
		}{head(m) + task, want{false, "sets become_method, which the converter doesn't carry over"}}
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			dir := writeRole(t, map[string]string{"site.yml": tc.site, "hosts.ini": inv})
			i, err := ReadInventory(filepath.Join(dir, "hosts.ini"))
			if err != nil {
				t.Fatal(err)
			}
			res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Inventory: i})
			if err != nil {
				t.Fatal(err)
			}
			hcl, r := string(res.HCL), reasons(res)
			leaks(t, res, secret)
			if got := suAttr.MatchString(hcl); got != tc.want.su {
				t.Errorf("su: %v, want %v\n%s", got, tc.want.su, hcl)
			}
			if got := passAttr.MatchString(hcl); got != tc.want.su {
				t.Errorf("become_password_file: %v, want %v\n%s", got, tc.want.su, hcl)
			}
			if tc.want.su && !strings.Contains(hcl, "File holding the root password su asks for on one line") {
				t.Errorf("variable become_password_file isn't described for su\n%s", hcl)
			}
			if !strings.Contains(r, tc.want.reason) {
				t.Errorf("review %q, want %q", r, tc.want.reason)
			}
		})
	}
}

// A sudo play and a su play share the one var.become_password_file, for
// two different passwords, and the second of them says so.
func TestConvertBecomeSuSharedFile(t *testing.T) {
	site := "- hosts: web\n  become: true\n  vars: {ansible_become_password: ZZSsudo3}\n  tasks:\n    - lineinfile: {path: /tmp/t, line: x, create: true}\n" +
		"- hosts: web\n  become: true\n  become_method: su\n  tasks:\n    - lineinfile: {path: /tmp/u, line: x, create: true}\n"
	res := convertString(t, site)
	const shared = "serves the sudo plays and the su plays alike, so if the sudo password and the root password su asks for differ"
	if n := strings.Count(reasons(res), shared); n != 1 {
		t.Errorf("said %d times, want once: %q", n, reasons(res))
	}
	if !strings.Contains(string(res.HCL), "File holding the sudo password or root password su asks for on one line") {
		t.Errorf("variable description\n%s", res.HCL)
	}
}

// A task's own become_method is fine where it's the play's, unread where
// the task doesn't become, and stays for review where it differs (#1961).
func TestConvertTaskBecomeMethod(t *testing.T) {
	play := func(method, taskKeys string) string {
		s := "- hosts: all\n  become: true\n"
		if method != "" {
			s += "  become_method: " + method + "\n"
		}
		return s + "  tasks:\n    - name: t\n      lineinfile: {path: /tmp/t, line: x, create: true}\n" + taskKeys
	}
	const differs = "sets become_method differently from its play"
	for name, tc := range map[string]struct {
		site   string
		review bool
	}{
		"sudo, sudo":                 {play("", "      become_method: sudo\n"), false},
		"doas, doas":                 {play("doas", "      become_method: doas\n"), false},
		"doas, community.general":    {play("doas", "      become_method: community.general.doas\n"), false},
		"su, ansible.builtin.su":     {play("su", "      become_method: ansible.builtin.su\n"), false},
		"sudo, su":                   {play("", "      become_method: su\n"), true},
		"doas, sudo":                 {play("doas", "      become_method: sudo\n"), true},
		"su, doas":                   {play("su", "      become_method: doas\n"), true},
		"sudo, runas":                {play("", "      become_method: runas\n"), true},
		"sudo, templated":            {play("", "      become_method: '{{ m }}'\n"), true},
		"not becoming":               {strings.Replace(play("", "      become_method: su\n"), "  become: true\n", "", 1), false},
		"not becoming, become false": {strings.Replace(play("", "      become: false\n      become_method: su\n"), "  become: true\n", "", 1), false},
		"becoming on its own":        {play("", "      become: true\n      become_method: su\n"), true},
		"becoming on its own, same":  {play("", "      become: true\n      become_method: sudo\n"), false},
	} {
		t.Run(name, func(t *testing.T) {
			res := convertString(t, tc.site)
			r := reasons(res)
			if got := strings.Contains(r, differs); got != tc.review {
				t.Errorf("review %q, want %q: %v", r, differs, tc.review)
			}
			if got := strings.Contains(string(res.HCL), `step "t"`); got == tc.review {
				t.Errorf("step written: %v\n%s", got, res.HCL)
			}
		})
	}
}
