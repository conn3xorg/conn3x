// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"path/filepath"
	"strings"
	"testing"
)

// leaks fails t for each file, review reason or note res holds secret in.
func leaks(t *testing.T, res Result, secret string) {
	t.Helper()
	if strings.Contains(string(res.HCL), secret) {
		t.Errorf("main.tf holds the secret:\n%s", res.HCL)
	}
	for f, b := range res.Files {
		if strings.Contains(string(b), secret) {
			t.Errorf("%s holds the secret:\n%s", f, b)
		}
	}
	for _, i := range append(res.Review, res.Notes...) {
		if strings.Contains(i.Reason, secret) || strings.Contains(i.Task, secret) {
			t.Errorf("an issue holds the secret: %+v", i)
		}
	}
}

// No secret a role's vars/, a default reached through another, an anchor
// or a no_log task's map holds is written out, nor quoted in a review
// reason (#2191).
func TestRoleSecretVars(t *testing.T) {
	line := func(v string) string {
		return "- name: l\n  lineinfile: {path: /etc/x, line: \"pw={{ " + v + " }}\"}\n"
	}
	for name, files := range map[string]map[string]string{
		"vars/main":                      {"vars/main.yml": "db_password: ZZS1\n", "tasks/main.yml": line("db_password")},
		"vars/main over a plain default": {"defaults/main.yml": "db_password: \"\"\n", "vars/main.yml": "db_password: ZZS1\n", "tasks/main.yml": line("db_password")},
		"vars/main no_log": {"vars/main.yml": "rhsm_code: ZZS1\n",
			"tasks/main.yml": "- name: register\n  no_log: true\n  community.general.redhat_subscription: {activationkey: \"{{ rhsm_code }}\", org_id: '1'}\n"},
		"through another default": {"defaults/main.yml": "base_x: ZZS1\nconn: \"{{ base_x }}\"\n",
			"tasks/main.yml": "- name: register\n  no_log: true\n  community.general.redhat_subscription: {activationkey: \"{{ conn }}\", org_id: '1'}\n"},
		"through a secret name": {"defaults/main.yml": "base_x: ZZS1\napp_password: \"{{ base_x }}\"\n", "tasks/main.yml": line("app_password")},
		"anchor":                {"defaults/main.yml": "base: &pw ZZS1\ndb_password: *pw\n", "tasks/main.yml": line("db_password")},
		"object no_log": {"defaults/main.yml": "app_conf: {user: app, code: ZZS1}\n",
			"tasks/main.yml": "- name: gone\n  file: {path: /tmp/x, state: absent}\n  when: app_conf.user == 'app'\n- name: register\n  no_log: true\n  community.general.redhat_subscription: {activationkey: \"{{ app_conf.code }}\", org_id: '1'}\n"},
		"list of maps no_log": {"defaults/main.yml": "app_users:\n  - {name: app, code: ZZS1}\n",
			"tasks/main.yml": "- name: users\n  user: {name: \"{{ item.name }}\"}\n  loop: \"{{ app_users }}\"\n- name: register\n  no_log: true\n  community.general.redhat_subscription: {activationkey: \"{{ item.code }}\", org_id: '1'}\n  loop: \"{{ app_users }}\"\n"},
		"family vars": {"vars/Debian.yml": "db_password: ZZS1\n", "vars/RedHat.yml": "db_password: ZZS2\n",
			"tasks/main.yml": "- include_vars: \"{{ ansible_os_family }}.yml\"\n" + line("db_password")},
		"pw":              {"defaults/main.yml": "base_pw: ZZS1\n"},
		"htpasswd":        {"defaults/main.yml": "app_htpasswd: ZZS1\n"},
		"salt":            {"defaults/main.yml": "app_salt: ZZS1\n"},
		"secret_key_base": {"defaults/main.yml": "app_secret_key_base: ZZS1\n"},
		"secretKeyBase":   {"defaults/main.yml": "appSecretKeyBase: ZZS1\n"},
		"command rule":    {"defaults/main.yml": "app_token: \"ZZS1 x\"\n", "tasks/main.yml": "- name: c\n  command: \"setup --token {{ app_token }}\"\n  args: {creates: /etc/x}\n"},
		"lower":           {"defaults/main.yml": "app_token: ZZS1É\n", "tasks/main.yml": line("app_token | lower")},
		"enablerepo":      {"defaults/main.yml": "app_token: \"ZZS1*\"\n", "tasks/main.yml": "- name: p\n  yum: {name: x, enablerepo: \"{{ app_token }}\"}\n"},
	} {
		t.Run(name, func(t *testing.T) {
			if files["tasks/main.yml"] == "" {
				files["tasks/main.yml"] = line("x")
			}
			res, err := ConvertRole(writeRole(t, files))
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
		})
	}
}

// A play's vars and a role's parameters that hold a secret reach the
// role's module from a root variable, not as text (#2191).
func TestPlaySecretVars(t *testing.T) {
	role := map[string]string{"roles/web/defaults/main.yml": "db_password: \"\"\nmode: a\n",
		"roles/web/tasks/main.yml": "- name: l\n  lineinfile: {path: /etc/x, line: \"pw={{ db_password }} {{ mode }}\"}\n"}
	for name, tc := range map[string]struct{ site, want string }{
		"play vars":      {"- hosts: all\n  vars: {db_password: ZZS1, mode: b}\n  roles: [web]\n", "db_password = var.web_db_password"},
		"role parameter": {"- hosts: all\n  roles:\n    - {role: web, db_password: ZZS1, mode: b}\n", "db_password = var.web_db_password"},
		"anchor":         {"- hosts: all\n  vars: {pw: &pw ZZS1}\n  roles:\n    - {role: web, db_password: *pw}\n", "TODO(convert)"},
		"play task":      {"- hosts: all\n  vars: {db_password: ZZS1}\n  tasks:\n    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ db_password }}\"}\n", "TODO(convert)"},
		"name clash": {"- hosts: all\n  roles:\n    - role: ssh\n",
			"user = var.ssh__user"},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{"site.yml": tc.site, "roles/ssh/defaults/main.yml": "user: ZZS1x\n",
				"roles/ssh/tasks/main.yml": "- name: register\n  no_log: true\n  community.general.redhat_subscription: {activationkey: \"{{ user }}\", org_id: '1'}\n"}
			for k, v := range role {
				files[k] = v
			}
			res, err := ConvertWith(filepath.Join(writeRole(t, files), "site.yml"), Options{Roles: true})
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
			if !strings.Contains(string(res.HCL), tc.want) {
				t.Errorf("missing %q:\n%s", tc.want, res.HCL)
			}
		})
	}
}
