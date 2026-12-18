// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"path/filepath"
	"testing"
)

// No secret reaches a file or a review reason by the paths #2201 left
// open: set_fact and task vars, vars files other than main, include_role
// vars and meta dependencies, the play's no_log tasks, the inventory,
// tasks, blocks, includes and apply reached by an alias or a merge,
// include_role's tasks_from, templates, free-form debug, a TODO echo of a
// role parameter, and Jinja the scan can't split (#2200).
func TestSecretPaths(t *testing.T) {
	line := func(v string) string {
		return "- name: l\n  lineinfile: {path: /etc/x, line: \"pw={{ " + v + " }}\"}\n"
	}
	reg := func(expr string) string {
		return "- name: register\n  no_log: true\n  community.general.redhat_subscription: {activationkey: \"" + expr + "\", org_id: '1'}\n"
	}
	fam := "- include_vars: \"{{ ansible_os_family }}.yml\"\n"
	for name, files := range map[string]map[string]string{
		"set_fact reach":        {"defaults/main.yml": "code: ZZS1\n", "tasks/main.yml": "- set_fact: {mid: \"{{ code }}\"}\n" + reg("{{ mid }}")},
		"set_fact secret name":  {"defaults/main.yml": "seed: ZZS1\n", "tasks/main.yml": "- set_fact: {db_password: \"{{ seed }}\"}\n" + line("seed")},
		"task vars secret name": {"defaults/main.yml": "seed: ZZS1\n", "tasks/main.yml": line("seed") + "  vars: {db_password: \"{{ seed }}\"}\n"},
		"set_fact literal":      {"tasks/main.yml": "- set_fact: {db_password: ZZS1hunter}\n" + line("db_password")},
		"vars extra":            {"vars/extra.yml": "seed: ZZS1\ndb_password: \"{{ seed }}\"\n", "tasks/main.yml": "- include_vars: extra.yml\n" + line("seed")},
		"family files": {"vars/Debian.yml": "seed: ZZS1\ndb_password: \"{{ seed }}\"\n", "vars/RedHat.yml": "seed: ZZS2\ndb_password: \"{{ seed }}\"\n",
			"tasks/main.yml": fam + line("seed")},
		"family anchor": {"vars/Debian.yml": "seed: &a ZZS1\ndb_password: *a\n", "vars/RedHat.yml": "seed: &a ZZS2\ndb_password: *a\n",
			"tasks/main.yml": fam + line("seed")},
		"alias task in block": {"defaults/main.yml": "code: ZZS1\n",
			"tasks/main.yml": "- &t {name: a, command: \"x {{ code }}\", when: false}\n- no_log: true\n  block: [*t]\n"},
		"alias block": {"defaults/main.yml": "code: ZZS1\n",
			"tasks/main.yml": "- name: b\n  when: false\n  block: &l\n    - {name: a, command: \"x {{ code }}\"}\n- no_log: true\n  block: *l\n"},
		"merged include": {"defaults/main.yml": "code: ZZS1\n", "tasks/inc.yml": line("code"),
			"tasks/main.yml": "- &i {include_tasks: inc.yml, when: false}\n- <<: *i\n  no_log: true\n"},
		"apply alias": {"defaults/main.yml": "code: ZZS1\n", "tasks/inc.yml": line("code"),
			"tasks/main.yml": "- name: a\n  vars: {x: &ap {no_log: true}}\n  file: {path: /tmp/x, state: absent}\n- include_tasks: {file: inc.yml, apply: *ap}\n"},
		"block alias cycle": {"defaults/main.yml": "code: ZZS1\n",
			"tasks/main.yml": "- &t\n  no_log: true\n  block: [*t, {name: a, command: \"x {{ code }}\"}]\n"},
		"template computed": {"defaults/main.yml": "base_x: ZZS1\nconn: \"{{ base_x }}\"\n", "templates/t.j2": "{{ conn }}\n",
			"tasks/main.yml": "- name: t\n  no_log: true\n  template: {src: t.j2, dest: /etc/x}\n"},
		"free-form debug": {"defaults/main.yml": "code: ZZS1\n", "tasks/main.yml": "- no_log: true\n  debug: var=code\n"},
		"unsplittable":    {"defaults/main.yml": "seed: ZZS1\ndb_password: \"{{ '}}' ~ seed }}\"\n", "tasks/main.yml": line("seed")},
		"dynamic lookup":  {"defaults/main.yml": "seed: ZZS1\ndb_password: \"{{ lookup('vars', 'se' ~ 'ed') }}\"\n", "tasks/main.yml": line("seed")},
		"include_role own": {"defaults/main.yml": "code: ZZS1\n", "tasks/inner.yml": line("code"),
			"tasks/main.yml": "- no_log: true\n  include_role: {name: role, tasks_from: inner}\n"},
	} {
		t.Run(name, func(t *testing.T) {
			// include_role names the role by its directory.
			in := map[string]string{}
			for k, v := range files {
				in["role/"+k] = v
			}
			dir := filepath.Join(writeRole(t, in), "role")
			res, err := ConvertRole(dir)
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
		})
	}
	web := map[string]string{"roles/web/defaults/main.yml": "seed: a\n",
		"roles/web/tasks/main.yml": "- name: register\n  no_log: true\n  command: \"register {{ code }}\"\n"}
	for name, tc := range map[string]struct{ site, inv string }{
		"play no_log": {site: "- hosts: all\n  vars: {code: ZZS1}\n  tasks:\n    - name: r\n      no_log: true\n      command: \"register {{ code }}\"\n" +
			"    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ code }}\"}\n"},
		"play dynamic include": {site: "- hosts: all\n  vars: {code: ZZS1, x: a}\n  tasks:\n    - include_tasks: \"{{ x }}.yml\"\n      no_log: true\n" +
			"    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ code }}\"}\n"},
		// The include could read any play var, which the role call passes.
		"play dynamic include, role": {site: "- hosts: all\n  vars: {seed: ZZS1, x: a}\n  tasks:\n    - include_tasks: \"{{ x }}.yml\"\n      no_log: true\n  roles: [web]\n"},
		"vars_files alternatives": {site: "- hosts: all\n  vars: {base: ZZS1}\n  vars_files:\n    - [nope.yml, v.yml]\n  tasks:\n" +
			"    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ base }}\"}\n"},
		"inventory anchor": {inv: "all:\n  hosts: {h1: {}}\n  vars: {base: &a ZZS1, db_password: *a}\n",
			site: "- hosts: all\n  tasks:\n    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ base }}\"}\n"},
		"inventory Jinja": {inv: "all:\n  hosts: {h1: {}}\n  vars: {base: ZZS1, db_password: \"{{ base }}\"}\n",
			site: "- hosts: all\n  tasks:\n    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ base }}\"}\n"},
		"parameter echo":    {site: "- hosts: all\n  roles:\n    - {role: web, code: ZZS1}\n"},
		"role to role vars": {site: "- hosts: all\n  roles: [outer]\n"},
		"role to role meta": {site: "- hosts: all\n  roles: [outer2]\n"},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{"site.yml": tc.site, "v.yml": "db_password: \"{{ base }}\"\n",
				"roles/outer/defaults/main.yml": "seed: ZZS1\n", "roles/outer/tasks/main.yml": "- include_role: {name: web}\n  vars: {db_password: \"{{ seed }}\"}\n",
				"roles/outer2/defaults/main.yml": "seed: ZZS1\n", "roles/outer2/meta/main.yml": "dependencies:\n  - {role: web, db_password: \"{{ seed }}\"}\n",
				"roles/outer2/tasks/main.yml": line("seed")}
			for k, v := range web {
				files[k] = v
			}
			dir := writeRole(t, files)
			opts := Options{Roles: true}
			if tc.inv != "" {
				writeFile(t, filepath.Join(dir, "hosts.yml"), tc.inv)
				inv, err := ReadInventory(filepath.Join(dir, "hosts.yml"))
				if err != nil {
					t.Fatal(err)
				}
				opts.Inventory = inv
			}
			res, err := ConvertWith(filepath.Join(dir, "site.yml"), opts)
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
		})
	}
}
