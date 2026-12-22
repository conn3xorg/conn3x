// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"path/filepath"
	"strings"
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
	cmdc := "- name: c\n  command: \"register {{ code }}\"\n"
	// A no_log task renders a template that reads conn, built from base_x.
	tmpl := func(task, at string, more ...string) map[string]string {
		f := map[string]string{"defaults/main.yml": "base_x: ZZS1\nconn: \"{{ base_x }}\"\n", at: "{{ conn }}\n",
			"tasks/main.yml": "- name: t\n  no_log: true\n  " + task + "\n" + line("base_x")}
		for i := 0; i+1 < len(more); i += 2 {
			f[more[i]] = more[i+1]
		}
		return f
	}
	tf := func(from, at string) map[string]string {
		return map[string]string{"defaults/main.yml": "code: ZZS1\nw: inner\n", at: cmdc,
			"tasks/main.yml": "- no_log: true\n  include_role: {name: role, tasks_from: " + from + "}\n" + line("x")}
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
		// From the scan of #2208.
		"handlers include beside": {"defaults/main.yml": "code: ZZS1\n", "handlers/main.yml": "- name: h\n  include_tasks: h2.yml\n  no_log: true\n",
			"handlers/h2.yml": cmdc, "tasks/h2.yml": line("other"), "tasks/main.yml": line("x")},
		"legacy include nested": {"defaults/main.yml": "code: ZZS1\n", "tasks/main.yml": "- include_tasks: sub/a.yml\n",
			"tasks/sub/a.yml": "- include: b.yml\n  no_log: true\n", "tasks/sub/b.yml": cmdc, "tasks/b.yml": line("other")},
		"import nested": {"defaults/main.yml": "code: ZZS1\n", "tasks/main.yml": "- import_tasks: sub/a.yml\n  no_log: true\n",
			"tasks/sub/a.yml": "- import_tasks: b.yml\n", "tasks/sub/b.yml": line("other"), "tasks/b.yml": cmdc},
		"template dynamic src":  tmpl("template: {src: \"{{ which }}.j2\", dest: /etc/x}", "templates/t.j2"),
		"template missing":      tmpl("template: {src: gone.j2, dest: /etc/x}", "templates/t.j2"),
		"template loop":         tmpl("template: {src: \"{{ item }}\", dest: /etc/x}\n  loop: [t.j2]", "templates/t.j2"),
		"template include":      tmpl("template: {src: i.j2, dest: /etc/x}", "templates/t.j2", "templates/i.j2", "{% include 't.j2' %}\n"),
		"template extends":      tmpl("template: {src: i.j2, dest: /etc/x}", "templates/t.j2", "templates/i.j2", "{% extends 't.j2' %}\n"),
		"template lookup":       tmpl("copy: {content: \"{{ lookup('template', 't.j2') }}\", dest: /etc/x}", "templates/t.j2"),
		"win_template":          tmpl("win_template: {src: t.j2, dest: 'C:\\x'}", "templates/t.j2"),
		"template action":       tmpl("action: template src=t.j2 dest=/etc/x", "templates/t.j2"),
		"template src prefixed": tmpl("template: {src: templates/t.j2, dest: /etc/x}", "templates/t.j2"),
		"template in role root": tmpl("template: {src: t.j2, dest: /etc/x}", "t.j2"),
		"template too big":      tmpl("template: {src: t.j2, dest: /etc/x}", "templates/t.j2", "templates/t.j2", strings.Repeat("#", 11<<20)+"{{ conn }}\n"),
		// A copy it could read elsewhere doesn't make the big one readable.
		"template too big, copy": tmpl("template: {src: t.j2, dest: /etc/x}", "templates/t.j2", "templates/t.j2", strings.Repeat("#", 11<<20)+"{{ conn }}\n", "t.j2", "plain\n"),
		"tasks_from yaml":        tf("inner", "tasks/inner.yaml"),
		"tasks_from with .yml":   tf("inner.yml", "tasks/inner.yml"),
		"tasks_from dynamic":     tf("\"{{ w }}\"", "tasks/inner.yml"),
		"include_role main":      {"defaults/main.yml": "code: ZZS1\n", "tasks/main.yml": cmdc, "tasks/other.yml": "- no_log: true\n  include_role: {name: other}\n"},
		"set_fact free form":     {"defaults/main.yml": "seed: ZZS1\n", "tasks/main.yml": "- name: s\n  set_fact: db_password={{ seed }}\n" + line("seed")},
		"set_fact free literal":  {"tasks/main.yml": "- name: s\n  set_fact: db_password=ZZS1hunter\n" + line("db_password")},
		"set_fact action":        {"defaults/main.yml": "seed: ZZS1\n", "tasks/main.yml": "- name: s\n  action: {module: set_fact, db_password: \"{{ seed }}\"}\n" + line("seed")},
		"set_fact legacy":        {"defaults/main.yml": "seed: ZZS1\n", "tasks/main.yml": "- name: s\n  ansible.legacy.set_fact: {db_password: \"{{ seed }}\"}\n" + line("seed")},
		"set_fact args":          {"defaults/main.yml": "seed: ZZS1\n", "tasks/main.yml": "- name: s\n  set_fact:\n  args: {db_password: \"{{ seed }}\"}\n" + line("seed")},
		"set_fact no_log list":   {"tasks/main.yml": "- name: s\n  set_fact: {l: [ZZS1]}\n- name: r\n  no_log: true\n  command: \"x {{ item }}\"\n  loop: \"{{ l }}\"\n"},
		"set_fact no_log":        {"tasks/main.yml": "- name: s\n  set_fact: {code: ZZS1}\n" + reg("{{ code }}") + line("code")},
		"balanced braces":        {"defaults/main.yml": "seed: ZZS1\ndb_password: \"{{ '}}' ~ seed ~ '{{' }}\"\n", "tasks/main.yml": line("seed")},
		"no_log balanced":        {"defaults/main.yml": "seed: ZZS1\n", "tasks/main.yml": reg("{{ '}}' ~ seed ~ '{{' }}") + line("seed")},
		"debug fqcn free form":   {"defaults/main.yml": "code: ZZS1\n", "tasks/main.yml": "- name: d\n  no_log: true\n  ansible.builtin.debug: var=code\n" + line("code")},
		"meta main.yaml":         {"defaults/main.yml": "seed: ZZS1\n", "meta/main.yaml": "dependencies:\n  - {role: web, db_password: \"{{ seed }}\"}\n", "tasks/main.yml": line("seed")},
		"vars subdir":            {"vars/sub/x.yml": "seed: ZZS1\ndb_password: \"{{ seed }}\"\n", "tasks/main.yml": "- include_vars: sub/x.yml\n" + line("seed")},
		"vars json":              {"vars/x.json": "{\"seed\": \"ZZS1\", \"db_password\": \"{{ seed }}\"}\n", "tasks/main.yml": "- include_vars: x.json\n" + line("seed")},
		"include_vars outside":   {"defaults/main.yml": "seed: ZZS1\n", "files/b.yml": "db_password: \"{{ seed }}\"\n", "tasks/main.yml": "- include_vars: ../files/b.yml\n" + line("seed")},
		"vars vaulted":           {"defaults/main.yml": "seed: ZZS1\n", "vars/b.yml": "$ANSIBLE_VAULT;1.1;AES256\n6162\n", "tasks/main.yml": "- include_vars: b.yml\n" + line("seed")},
		"vars broken":            {"defaults/main.yml": "seed: ZZS1\n", "vars/b.yml": "db_password: \"{{ seed }}\"\nx: [unclosed\n", "tasks/main.yml": "- include_vars: b.yml\n" + line("seed")},
		// From the rescan of #2208.
		"vars sub main":        {"vars/sub/main.yml": "seed: ZZS1\ndb_password: \"{{ seed }}\"\n", "tasks/main.yml": "- include_vars: sub/main.yml\n" + line("seed")},
		"vars main.extra":      {"vars/main.extra.yml": "seed: ZZS1\ndb_password: \"{{ seed }}\"\n", "tasks/main.yml": "- include_vars: main.extra.yml\n" + line("seed")},
		"vars family json":     {"defaults/main.yml": "seed: ZZS1\n", "vars/Debian.json": "{\"db_password\": \"{{ seed }}\"}\n", "tasks/main.yml": "- include_vars: \"{{ ansible_os_family }}.json\"\n" + line("seed")},
		"set_fact free no_log": {"tasks/main.yml": "- name: s\n  set_fact: code=ZZS1 other=1\n  when: x\n" + reg("{{ code }}")},
		"include_role own": {"defaults/main.yml": "code: ZZS1\n", "tasks/inner.yml": line("code"),
			"tasks/main.yml": "- no_log: true\n  include_role: {name: role, tasks_from: inner}\n"},
	} {
		t.Run(name, func(t *testing.T) { roleLeaks(t, files) })
	}
	for name, tc := range map[string]playCase{
		"play template": {site: "- hosts: all\n  vars: {base: ZZS1}\n  tasks:\n    - name: t\n      no_log: true\n      template: {src: t.j2, dest: /etc/x}\n" +
			"    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ base }}\"}\n", files: map[string]string{"templates/t.j2": "{{ base }}\n"}},
		"play include named tasks": {site: "- hosts: all\n  vars: {seed: ZZS1}\n  tasks:\n    - include_tasks: tasks\n      no_log: true\n  roles: [web]\n",
			files: map[string]string{"tasks": "- name: c\n  command: \"x {{ seed }}\"\n"}},
		"vars_files vaulted": {site: "- hosts: all\n  vars: {base: ZZS1}\n  vars_files:\n    - [vault.yml, nope.yml]\n  tasks:\n    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ base }}\"}\n",
			files: map[string]string{"vault.yml": "$ANSIBLE_VAULT;1.1;AES256\n6162\n"}},
		"block echo":           {site: "- hosts: all\n  tasks:\n    - block:\n        - include_role: {name: web}\n          vars: {code: ZZS1}\n      rescue:\n        - {name: r, file: {path: /tmp/x, state: absent}}\n      when: x\n"},
		"play set_fact no_log": {site: "- hosts: all\n  tasks:\n    - set_fact: {code: ZZS1}\n      when: x is weird\n    - name: r\n      no_log: true\n      command: \"x {{ code }}\"\n"},
		"play include set_fact": {site: "- hosts: all\n  vars: {base: ZZS1}\n  tasks:\n    - include_tasks: inc.yml\n    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ base }}\"}\n",
			files: map[string]string{"inc.yml": "- set_fact: {db_password: \"{{ base }}\"}\n"}},
		"call when echo":        {site: "- hosts: all\n  roles:\n    - {role: web, code: ZZS1, when: \"foo is weird\"}\n"},
		"call environment echo": {site: "- hosts: all\n  roles:\n    - {role: web, code: ZZS1, environment: {A: b}}\n"},
		"include_role echo":     {site: "- hosts: all\n  tasks:\n    - include_role: {name: web}\n      vars: {code: ZZS1}\n      environment: {A: b}\n"},
		"play set_fact": {site: "- hosts: all\n  vars: {code: ZZS1}\n  tasks:\n    - set_fact: {db_password: \"{{ code }}\"}\n" +
			"    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ code }}\"}\n"},
		"play task vars": {site: "- hosts: all\n  vars: {code: ZZS1}\n  tasks:\n    - name: d\n      file: {path: /tmp/x, state: absent}\n      vars: {db_password: \"{{ code }}\"}\n" +
			"    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ code }}\"}\n"},
		"two unknown parameters":  {site: "- hosts: all\n  roles:\n    - {role: web, c1: ZZS1, c2: ZZS2}\n"},
		"unknown in vars":         {site: "- hosts: all\n  roles:\n    - role: web\n      c1: ZZS1\n      vars: {c2: ZZS2}\n"},
		"include_role unknown":    {site: "- hosts: all\n  tasks:\n    - include_role: {name: web}\n      vars: {c1: ZZS1, c2: ZZS2}\n"},
		"known list with unknown": {site: "- hosts: all\n  roles:\n    - {role: web, seed: [ZZS1], c1: q}\n"},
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
		t.Run(name, func(t *testing.T) { playLeaks(t, tc) })
	}
}

// roleLeaks converts the role files make up, in a directory named role,
// and fails t if the secret ZZS reaches the result.
func roleLeaks(t *testing.T, files map[string]string) {
	t.Helper()
	// include_role names the role by its directory.
	in := map[string]string{}
	for k, v := range files {
		in["role/"+k] = v
	}
	res, err := ConvertRole(filepath.Join(writeRole(t, in), "role"))
	if err != nil {
		t.Fatal(err)
	}
	leaks(t, res, "ZZS")
}

// playCase is a playbook, an inventory if not empty, and more files.
type playCase struct {
	site, inv string
	files     map[string]string
}

// playLeaks converts the playbook beside roles web, outer and outer2, and
// fails t if the secret ZZS reaches the result. web's no_log task reads
// code; outer and outer2 pass their secret to web.
func playLeaks(t *testing.T, tc playCase) {
	t.Helper()
	files := map[string]string{"site.yml": tc.site, "v.yml": "db_password: \"{{ base }}\"\n",
		"roles/web/defaults/main.yml": "seed: a\n", "roles/web/tasks/main.yml": "- name: register\n  no_log: true\n  command: \"register {{ code }}\"\n",
		"roles/outer/defaults/main.yml": "seed: ZZS1\n", "roles/outer/tasks/main.yml": "- include_role: {name: web}\n  vars: {db_password: \"{{ seed }}\"}\n",
		"roles/outer2/defaults/main.yml": "seed: ZZS1\n", "roles/outer2/meta/main.yml": "dependencies:\n  - {role: web, db_password: \"{{ seed }}\"}\n",
		"roles/outer2/tasks/main.yml": "- name: l\n  lineinfile: {path: /etc/x, line: \"pw={{ seed }}\"}\n"}
	for k, v := range tc.files {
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
}

// A role under a directory named main.something still ties its vars files
// (#2200).
func TestSecretPathsMainDir(t *testing.T) {
	dir := filepath.Join(writeRole(t, map[string]string{"main.d/role/vars/extra.yml": "seed: ZZS1\ndb_password: \"{{ seed }}\"\n",
		"main.d/role/tasks/main.yml": "- include_vars: extra.yml\n- name: l\n  lineinfile: {path: /etc/x, line: \"pw={{ seed }}\"}\n"}), "main.d", "role")
	res, err := ConvertRole(dir)
	if err != nil {
		t.Fatal(err)
	}
	leaks(t, res, "ZZS")
}

// A file under vars/ that isn't a vars file doesn't withhold the role's
// defaults (#2200), but for one with no extension that doesn't parse as
// YAML, which trips the no_log gate.
func TestVarsOtherFiles(t *testing.T) {
	for _, f := range []string{"README.md", "README", "notes.txt", "t.j2", "blob.bin"} {
		t.Run(f, func(t *testing.T) {
			res, err := ConvertRole(writeRole(t, map[string]string{"defaults/main.yml": "flag: \"on\"\n", "vars/" + f: "# not vars\n\x00\xff",
				"tasks/main.yml": "- name: l\n  file: {path: \"/opt/{{ flag }}\", state: directory}\n"}))
			if err != nil {
				t.Fatal(err)
			}
			// A file with no extension is read as YAML by the no_log gate,
			// and one that doesn't parse withholds every default (#2220
			// rescan 16).
			if kept := strings.Contains(string(res.Files["README.md"]), "`flag` | `\"on\"`"); kept != (f != "README") {
				t.Errorf("flag kept its default: %v:\n%s", kept, res.Files["README.md"])
			}
		})
	}
}
