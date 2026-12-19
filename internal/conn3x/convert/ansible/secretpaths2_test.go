// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"
)

// secretLine is a task that writes v's value into the role's circuit.
func secretLine(v string) string {
	return "- name: l\n  lineinfile: {path: /etc/x, line: \"pw={{ " + v + " }}\"}\n"
}

// A secret reached through a variable name built at run time, by any use
// of vars or hostvars but a literal subscript, or a vars lookup whose name
// isn't a literal, ties every name (#2220).
func TestSecretPathsBuiltNames(t *testing.T) {
	dyn := func(expr string) map[string]string {
		return map[string]string{"defaults/main.yml": "seed: ZZS1\ndb_password: \"" + expr + "\"\n", "tasks/main.yml": secretLine("seed")}
	}
	for name, files := range map[string]map[string]string{
		"vars lookup fqcn":    dyn("{{ lookup('ansible.builtin.vars', 'se' ~ 'ed') }}"),
		"hostvars built":      dyn("{{ hostvars[inventory_hostname]['se' ~ 'ed'] }}"),
		"hostvars whole":      dyn("{{ (hostvars[inventory_hostname] | dict2items)[0].value }}"),
		"vars get":            dyn("{{ vars.get('se' ~ 'ed') }}"),
		"vars filter":         dyn("{{ vars | dict2items | map(attribute='value') | join }}"),
		"set vars":            dyn("{% set v = vars %}{{ v['se' ~ 'ed'] }}"),
		"adjacent literals":   dyn("{{ lookup('vars', 'se' 'ed') }}"),
		"subscript adjacent":  dyn("{{ vars['se' 'ed'] }}"),
		"lookup join":         dyn("{{ lookup('vars', ['se', 'ed'] | join) }}"),
		"lookup replace":      dyn("{{ lookup('vars', 'sXed' | replace('X', 'e')) }}"),
		"lookup literal then": dyn("{{ lookup('vars', 'x', w) }}"),
		"legacy vars":         dyn("{{ lookup('ansible.legacy.vars', 'se' ~ 'ed') }}"),
		"vars method ref":     dyn("{% set f = vars.get %}{{ f('se' ~ 'ed') }}"),
		"lookup plugin var":   dyn("{% set l = 'vars' %}{{ lookup(l, 'se' ~ 'ed') }}"),
		"hostvars method":     dyn("{{ hostvars[inventory_hostname].items() | list }}"),
		"hostvars no_log": {"defaults/main.yml": "seed: ZZS1\nw: seed\n", "tasks/main.yml": "- name: r\n  no_log: true\n" +
			"  community.general.redhat_subscription: {activationkey: \"{{ hostvars[inventory_hostname][w] }}\", org_id: '1'}\n" + secretLine("seed")},
	} {
		t.Run(name, func(t *testing.T) { roleLeaks(t, files) })
	}
}

// A literal subscript or field of vars or hostvars, or a vars lookup of
// literal names, reads just those names.
func TestBuiltNameLiteral(t *testing.T) {
	for p, want := range map[string]bool{
		"{{ vars['seed'] }}":                            false,
		"{{ vars.seed | upper }}":                       false,
		"{{ hostvars[inventory_hostname]['seed'] }}":    false,
		"{{ hostvars['h1'].seed }}":                     false,
		"{{ lookup('vars', 'a', 'b', default='') }}":    false,
		"{{ lookup(\"ansible.builtin.vars\", \"a\") }}": false,
		"{{ my_vars[x] ~ role_vars }}":                  false,
		"{{ item.vars }}":                               false,
		"{{ vars.get('a') }}":                           true,
		"{{ vars.items() }}":                            true,
		"{{ vars[x] }}":                                 true,
		"{{ hostvars[h] }}":                             true,
		"{{ hostvars[groups['db'][0]]['a'] }}":          true,
		"{{ lookup('template', 't.j2') }}":              true,
		"{{ query('ansible.builtin.vars', *names) }}":   true,
		"{% for k in vars %}{{ k }}{% endfor %}":        true,
		"{{ lookup('vars', 'a' + b) }}":                 true,
		"{{ lookup('my.ns.vars', b) }}":                 true,
		"{{ vars.keys }}":                               true,
		"{{ vars.__class__ }}":                          true,
		"{{ lookup(name, 'x') }}":                       true,
		"{{ lookup('ansible.legacy.vars', 'a') }}":      false,
		"{{ hostvars[h].seed }}":                        false,
	} {
		if got := builtName(p); got != want {
			t.Errorf("builtName(%q) = %v, want %v", p, got, want)
		}
	}
}

// An inventory value that differs by host ties as a shared one does
// (#2220).
func TestSecretPathsInventoryHosts(t *testing.T) {
	site := "- hosts: all\n  tasks:\n    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ base }}\"}\n"
	for name, inv := range map[string]string{
		"Jinja":          "all:\n  hosts:\n    h1: {base: ZZS1, db_password: \"{{ base }}\"}\n    h2: {base: ZZS1, db_password: \"x{{ base }}\"}\n",
		"anchor":         "all:\n  hosts:\n    h1: {base: &a ZZS1, db_password: *a}\n    h2: {base: ZZS1, db_password: y}\n",
		"login password": "all:\n  hosts:\n    h1: {base: ZZS1, ansible_password: \"{{ base }}\"}\n",
		"login shared":   "all:\n  hosts:\n    h1: {base: ZZS1, ansible_password: \"{{ base }}\"}\n    h2: {base: ZZS1, ansible_password: \"{{ base }}\"}\n",
	} {
		t.Run(name, func(t *testing.T) { playLeaks(t, playCase{site: site, inv: inv}) })
	}
}

// A play's role calls reach its vars: what a call passes, a name the role
// reads under no_log, and anything a role run under no_log reads (#2220).
func TestSecretPathsPlayRoles(t *testing.T) {
	pt := func(v string) string {
		return "    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ " + v + " }}\"}\n"
	}
	pl := func(v string) string { return "  tasks:\n" + pt(v) }
	plain := map[string]string{"roles/plain/tasks/main.yml": "- name: c\n  command: \"x {{ base }}\"\n"}
	for name, tc := range map[string]playCase{
		"call parameter":   {site: "- hosts: all\n  vars: {base: ZZS1}\n  roles:\n    - {role: web, db_password: \"{{ base }}\"}\n" + pl("base")},
		"call anchor":      {site: "- hosts: all\n  vars: {base: &a ZZS1}\n  roles:\n    - {role: web, db_password: *a}\n" + pl("base")},
		"call vars":        {site: "- hosts: all\n  vars: {base: ZZS1}\n  roles:\n    - role: web\n      vars: {db_password: \"{{ base }}\"}\n" + pl("base")},
		"call alias entry": {site: "- hosts: all\n  vars: {base: ZZS1, r: &r {role: web, db_password: \"{{ base }}\"}}\n  roles:\n    - *r\n" + pl("base")},
		"role reads":       {site: "- hosts: all\n  vars: {code: ZZS1}\n  roles: [web]\n" + pl("code")},
		"dependency reads": {site: "- hosts: all\n  vars: {code: ZZS1}\n  roles: [dep]\n" + pl("code"),
			files: map[string]string{"roles/dep/meta/main.yml": "dependencies: [web]\n", "roles/dep/tasks/main.yml": ""}},
		"include_role reads": {site: "- hosts: all\n  vars: {code: ZZS1}\n  tasks:\n    - include_role: {name: web}\n" + pt("code")},
		"include_role vars":  {site: "- hosts: all\n  vars: {base: ZZS1}\n  tasks:\n    - include_role: {name: web}\n      vars: {db_password: \"{{ base }}\"}\n" + pt("base")},
		"include_role no_log": {site: "- hosts: all\n  vars: {base: ZZS1}\n  tasks:\n    - include_role: {name: plain}\n      no_log: true\n" + pt("base"),
			files: plain},
		"entry no_log": {site: "- hosts: all\n  vars: {base: ZZS1}\n  roles:\n    - {role: plain, no_log: true}\n" + pl("base"), files: plain},
		"Jinja role":   {site: "- hosts: all\n  vars: {base: ZZS1, r: web}\n  tasks:\n    - include_role: {name: \"{{ r }}\"}\n" + pt("base")},
		// A key that's Jinja isn't quoted in a review reason.
		"call key Jinja":         {site: "- hosts: all\n  roles:\n    - role: web\n      \"{{ 'ZZS1' }}\": 1\n"},
		"include_role key Jinja": {site: "- hosts: all\n  tasks:\n    - include_role: {name: web}\n      vars: {\"{{ 'ZZS1' }}\": 1}\n"},
		"include_role arg Jinja": {site: "- hosts: all\n  tasks:\n    - include_role: {name: web, \"{{ 'ZZS1' }}\": 1}\n"},
		"play key Jinja":         {site: "- hosts: all\n  \"{{ 'ZZS1' }}\": 1\n  tasks:\n" + pt("x")},
	} {
		t.Run(name, func(t *testing.T) { playLeaks(t, tc) })
	}
}

// A parameter a role passes another role, by meta/ or include_role, is a
// secret when the callee could read it under no_log, which the converter
// can't see from the caller, so what it reads is withheld (#2220).
func TestSecretPathsRoleParameters(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"meta": {"defaults/main.yml": "seed: ZZS1\n", "meta/main.yml": "dependencies:\n  - {role: web, code: \"{{ seed }}\"}\n", "tasks/main.yml": secretLine("seed")},
		"meta vars": {"defaults/main.yml": "seed: ZZS1\n", "meta/main.yml": "dependencies:\n  - role: web\n    vars: {code: \"{{ seed }}\"}\n",
			"tasks/main.yml": secretLine("seed")},
		"include_role": {"defaults/main.yml": "seed: ZZS1\n", "tasks/main.yml": "- include_role: {name: web}\n  vars: {code: \"{{ seed }}\"}\n" + secretLine("seed")},
		"include_role no_log": {"defaults/main.yml": "seed: ZZS1\n",
			"tasks/main.yml": "- include_role: {name: web}\n  no_log: true\n" + secretLine("seed")},
	} {
		t.Run(name, func(t *testing.T) { roleLeaks(t, files) })
	}
	outer := func(tasks, meta string) map[string]string {
		f := map[string]string{"roles/o/defaults/main.yml": "seed: ZZS1\n", "roles/o/tasks/main.yml": tasks + secretLine("seed")}
		if meta != "" {
			f["roles/o/meta/main.yml"] = meta
		}
		return f
	}
	for name, files := range map[string]map[string]string{
		"meta":         outer("", "dependencies:\n  - {role: web, code: \"{{ seed }}\"}\n"),
		"include_role": outer("- include_role: {name: web}\n  vars: {code: \"{{ seed }}\"}\n", ""),
	} {
		t.Run("play "+name, func(t *testing.T) { playLeaks(t, playCase{site: "- hosts: all\n  roles: [o]\n", files: files}) })
	}
}

// An include_vars whose file name is Jinja is read for each file its loop
// or first_found names, or, when it can't tell which, withholds every
// name; a vars file without an extension is read too (#2220).
func TestSecretPathsIncludeVarsNames(t *testing.T) {
	iv := func(task string) map[string]string {
		return map[string]string{"defaults/main.yml": "seed: ZZS1\nl: ../files/b.yml\n", "files/b.yml": "db_password: \"{{ seed }}\"\n",
			"tasks/main.yml": task + secretLine("seed")}
	}
	for name, files := range map[string]map[string]string{
		"loop outside":        iv("- include_vars: \"{{ item }}\"\n  loop: [../files/b.yml]\n"),
		"with_items outside":  iv("- include_vars: \"{{ item }}\"\n  with_items: [../files/b.yml]\n"),
		"first_found":         iv("- include_vars: \"{{ lookup('first_found', ['../files/b.yml']) }}\"\n"),
		"first_found params":  iv("- include_vars: \"{{ lookup('first_found', params) }}\"\n  vars:\n    params: {files: [b.yml], paths: [../files]}\n"),
		"first_found var":     iv("- include_vars: \"{{ lookup('first_found', l) }}\"\n"),
		"found paths":         iv("- include_vars: \"{{ item }}\"\n  with_first_found:\n    - files: [b.yml]\n      paths: [../files]\n"),
		"found Jinja path":    iv("- include_vars: \"{{ item }}\"\n  with_first_found:\n    - files: [\"{{ ansible_os_family }}.yml\"]\n      paths: [../files]\n"),
		"loop var":            iv("- include_vars: \"{{ item }}\"\n  loop: \"{{ [l] }}\"\n"),
		"var name":            iv("- include_vars: \"{{ l }}\"\n"),
		"Jinja outside":       iv("- include_vars: \"../files/{{ ansible_os_family }}.yml\"\n"),
		"first_found missing": iv("- include_vars: \"{{ lookup('first_found', ['a.yml', 'gone.yml']) }}\"\n"),
		"fileglob outside":    iv("- include_vars: \"{{ item }}\"\n  with_fileglob: [\"../files/*.yml\"]\n"),
		"no extension": {"defaults/main.yml": "seed: ZZS1\n", "vars/Debian": "db_password: \"{{ seed }}\"\n",
			"tasks/main.yml": "- include_vars: \"{{ ansible_os_family }}\"\n" + secretLine("seed")},
		"no extension vaulted": {"defaults/main.yml": "seed: ZZS1\n", "vars/Debian": "$ANSIBLE_VAULT;1.1;AES256\n6162\n",
			"tasks/main.yml": "- include_vars: \"{{ ansible_os_family }}\"\n" + secretLine("seed")},
	} {
		t.Run(name, func(t *testing.T) { roleLeaks(t, files) })
	}
}

// The family pattern, a with_first_found of names under vars/, keeps a
// role's plain defaults.
func TestIncludeVarsFamilyKeepsDefaults(t *testing.T) {
	for name, task := range map[string]string{
		"family":      "- include_vars: \"{{ ansible_os_family }}.yml\"\n",
		"first_found": "- include_vars: \"{{ item }}\"\n  with_first_found:\n    - \"{{ ansible_distribution }}.yml\"\n    - \"{{ ansible_os_family }}.yml\"\n    - default.yml\n",
		"paths":       "- include_vars: \"{{ item }}\"\n  with_first_found:\n    - files: [\"{{ ansible_os_family }}.yml\", default.yml]\n      paths: [\"{{ role_path }}/vars\"]\n",
		"lookup":      "- include_vars: \"{{ lookup('first_found', ['Debian.yml', 'default.yml']) }}\"\n",
	} {
		t.Run(name, func(t *testing.T) {
			res, err := ConvertRole(writeRole(t, map[string]string{"defaults/main.yml": "flag: \"on\"\n", "vars/Debian.yml": "x: 1\n", "vars/default.yml": "x: 2\n",
				"tasks/main.yml": task + "- name: l\n  lineinfile: {path: /etc/x, line: \"{{ flag }}\"}\n"}))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(res.Files["README.md"]), "`flag` | `\"on\"`") {
				t.Errorf("flag lost its default:\n%s", res.Files["README.md"])
			}
		})
	}
}

// A play's include_tasks or import_tasks file the scan can't read could
// set any play var from one, so every play var is withheld (#2220).
func TestSecretPathsPlayIncludes(t *testing.T) {
	sf := "- set_fact: {db_password: \"{{ code }}\"}\n"
	site := func(task string) string {
		return "- hosts: all\n  vars: {code: ZZS1, x: a}\n  tasks:\n    - " + task + "\n    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ code }}\"}\n"
	}
	for name, tc := range map[string]playCase{
		"nested":        {site: site("include_tasks: sub/a.yml"), files: map[string]string{"sub/a.yml": "- include_tasks: b.yml\n", "sub/b.yml": sf}},
		"nested legacy": {site: site("import_tasks: sub/a.yml"), files: map[string]string{"sub/a.yml": "- include: b.yml\n", "sub/b.yml": sf}},
		"Jinja":         {site: site("include_tasks: \"{{ x }}.yml\""), files: map[string]string{"a.yml": sf}},
		"big":           {site: site("include_tasks: a.yml"), files: map[string]string{"a.yml": sf + "#" + strings.Repeat("x", 11<<20) + "\n"}},
		"broken":        {site: site("import_tasks: a.yml"), files: map[string]string{"a.yml": sf + "x: [unclosed\n"}},
		"missing":       {site: site("include_tasks: gone.yml")},
		"outside":       {site: site("include_tasks: ../a.yml")},
		"absolute":      {site: site("include_tasks: /etc/a.yml")},
	} {
		t.Run(name, func(t *testing.T) { playLeaks(t, tc) })
	}
}

// include_vars dir: reads every vars file under a literal directory in
// the role, and withholds every name for one with Jinja or out of it
// (#2220).
func TestSecretPathsIncludeVarsDir(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"in role": {"defaults/main.yml": "seed: ZZS1\n", "files/v/b.yml": "db_password: \"{{ seed }}\"\n",
			"tasks/main.yml": "- include_vars: {dir: files/v}\n" + secretLine("seed")},
		"in vars": {"defaults/main.yml": "seed: ZZS1\n", "vars/v/b": "db_password: \"{{ seed }}\"\n",
			"tasks/main.yml": "- include_vars: {dir: v}\n" + secretLine("seed")},
		"outside": {"defaults/main.yml": "seed: ZZS1\n", "tasks/main.yml": "- include_vars: {dir: ../../elsewhere}\n" + secretLine("seed")},
		"Jinja":   {"defaults/main.yml": "seed: ZZS1\nd: v\n", "tasks/main.yml": "- include_vars: {dir: \"{{ d }}\"}\n" + secretLine("seed")},
	} {
		t.Run(name, func(t *testing.T) { roleLeaks(t, files) })
	}
	// A literal one in the role keeps a plain default that nothing ties.
	res, err := ConvertRole(writeRole(t, map[string]string{"defaults/main.yml": "flag: \"on\"\n", "files/v/b.yml": "x: 1\n",
		"tasks/main.yml": "- include_vars: {dir: files/v}\n- name: l\n  lineinfile: {path: /etc/x, line: \"{{ flag }}\"}\n"}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.Files["README.md"]), "`flag` | `\"on\"`") {
		t.Errorf("flag lost its default:\n%s", res.Files["README.md"])
	}
}

// One rule for include_vars: a file is trusted only once its name
// resolves to a literal, relative path to a regular file that's there and
// parses; anything else withholds every name, but for the family pattern,
// which the walk of every place Ansible looks covers (#2220 scan).
func TestSecretPathsIncludeVarsRule(t *testing.T) {
	b := "db_password: \"{{ seed }}\"\n"
	iv := func(task string, extra ...string) map[string]string {
		m := map[string]string{"defaults/main.yml": "seed: ZZS1\n", "tasks/main.yml": task + secretLine("seed")}
		for i := 0; i+1 < len(extra); i += 2 {
			m[extra[i]] = extra[i+1]
		}
		return m
	}
	for name, files := range map[string]map[string]string{
		"item suffix":        iv("- include_vars: \"{{ item }}.yml\"\n  loop: [../files/b]\n", "files/b.yml", b),
		"item prefix":        iv("- include_vars: \"vars/{{ item }}\"\n  loop: [../files/b.yml]\n", "files/b.yml", b),
		"item in file key":   iv("- include_vars: {file: \"{{ item }}.yml\"}\n  loop: [../files/b]\n", "files/b.yml", b),
		"item filter":        iv("- include_vars: \"{{ item | basename }}\"\n  loop: [../files/b.yml]\n", "files/b.yml", b),
		"item kv":            iv("- include_vars: \"file={{ item }}\"\n  loop: [../files/b.yml]\n", "files/b.yml", b),
		"loop_var":           iv("- include_vars: \"{{ f }}.yml\"\n  loop: [../files/b]\n  loop_control: {loop_var: f}\n", "files/b.yml", b),
		"family at root":     iv("- include_vars: \"{{ ansible_os_family }}.yml\"\n", "Debian.yml", b),
		"family in tasks":    iv("- include_vars: \"{{ ansible_os_family }}.yml\"\n", "tasks/vars/Debian.yml", b),
		"family upper ext":   iv("- include_vars: \"{{ ansible_os_family }}.YML\"\n", "vars/Debian.YML", b),
		"family nested":      iv("- include_vars: \"{{ ansible_os_family }}/main.yml\"\n", "vars/Debian/main.yml", b),
		"role_path root":     iv("- include_vars: \"{{ role_path }}/b.yml\"\n", "b.yml", b),
		"fileglob bare":      iv("- include_vars: \"{{ item }}\"\n  with_fileglob: [\"*.yml\"]\n", "files/b.yml", b),
		"fileglob ?":         iv("- include_vars: \"{{ item }}\"\n  with_fileglob: [\"b.y?l\"]\n", "files/b.yml", b),
		"lookup in files":    iv("- include_vars: \"{{ lookup('first_found', ['b.yml']) }}\"\n", "files/b.yml", b),
		"lookup dict":        iv("- include_vars: \"{{ lookup('first_found', {'files': ['b.yml'], 'paths': ['../files']}) }}\"\n", "files/b.yml", b),
		"first_found comma":  iv("- include_vars: \"{{ item }}\"\n  with_first_found: [\"../files/b.yml,a.yml\"]\n", "files/b.yml", b),
		"first_found ;":      iv("- include_vars: \"{{ item }}\"\n  with_first_found: [\"a.yml;../files/b.yml\"]\n", "files/b.yml", b),
		"found files string": iv("- include_vars: \"{{ item }}\"\n  with_first_found:\n    - files: \"zz.yml,b.yml\"\n      paths: \"../files\"\n", "files/b.yml", b),
		"first_found tasks":  iv("- include_vars: \"{{ item }}\"\n  with_first_found: [b.yml]\n", "tasks/vars/b.yml", b),
		"item in vars sub":   iv("- include_vars: \"{{ item }}\"\n  loop: [sub/b.yml]\n", "vars/sub/b.yml", b),
		"extensions":         iv("- include_vars: {file: b.txt, extensions: [txt]}\n", "vars/b.txt", b),
		"dir extensions":     iv("- include_vars: {dir: v, extensions: [txt]}\n", "vars/v/b.txt", b),
		"literal txt":        iv("- include_vars: b.txt\n", "vars/b.txt", b),
		"literal missing":    iv("- include_vars: gone.yml\n"),
		"kv form":            iv("- include_vars: file=../files/b.yml\n", "files/b.yml", b),
		"action form":        iv("- action: include_vars ../files/b.yml\n", "files/b.yml", b),
		"name scoped":        iv("- include_vars: {file: b.yml, name: box}\n- set_fact: {db_password: \"{{ box.k }}\"}\n", "vars/b.yml", "k: \"{{ seed }}\"\n"),
	} {
		t.Run(name, func(t *testing.T) { roleLeaks(t, files) })
	}
	// The same files the rule trusts keep a plain default nothing ties.
	for name, task := range map[string]string{
		"action form": "- action: include_vars b.yml\n",
		"tasks/vars":  "- include_vars: \"{{ item }}\"\n  with_first_found: [b.yml]\n",
		"dir":         "- include_vars: {dir: v}\n",
		"many":        "- include_vars: \"{{ item }}\"\n  loop: [b.yml, b.yml, b.yml]\n",
	} {
		t.Run("keeps "+name, func(t *testing.T) {
			res, err := ConvertRole(writeRole(t, map[string]string{"defaults/main.yml": "flag: \"on\"\n", "vars/b.yml": "x: 1\n", "vars/v/c.yml": "y: 1\n",
				"tasks/main.yml": task + "- name: l\n  lineinfile: {path: /etc/x, line: \"{{ flag }}\"}\n"}))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(res.Files["README.md"]), "`flag` | `\"on\"`") {
				t.Errorf("flag lost its default:\n%s", res.Files["README.md"])
			}
		})
	}
}

// What a play's roles read reaches the play's vars however the role is
// found or reads it: a role another role runs, one under roles/sub/ or
// roles_path, a secret default, vars or set_fact built from a play var,
// and the play's own include_vars. A role it can't find withholds every
// play var (#2220 scan).
func TestSecretPathsPlayRolesFound(t *testing.T) {
	pt := func(v string) string {
		return "    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ " + v + " }}\"}\n"
	}
	pl := func(v string) string { return "  tasks:\n" + pt(v) }
	nl := "- name: register\n  no_log: true\n  command: \"register {{ x }}\"\n"
	reg := "- name: register\n  no_log: true\n  command: \"register {{ code }}\"\n"
	h := "- hosts: all\n  vars: {code: ZZS1}\n"
	for name, tc := range map[string]playCase{
		"nested include_role": {site: h + "  roles: [mid]\n" + pl("code"), files: map[string]string{"roles/mid/tasks/main.yml": "- include_role: {name: web}\n"}},
		"nested import_role":  {site: h + "  roles: [mid]\n" + pl("code"), files: map[string]string{"roles/mid/tasks/main.yml": "- import_role: {name: web}\n"}},
		"nested Jinja role":   {site: h + "  roles: [mid]\n" + pl("code"), files: map[string]string{"roles/mid/tasks/main.yml": "- include_role: {name: \"{{ r }}\"}\n"}},
		"missing role":        {site: h + "  roles: [gone]\n" + pl("code")},
		"missing dependency": {site: h + "  roles: [d]\n" + pl("code"),
			files: map[string]string{"roles/d/meta/main.yml": "dependencies: [gone]\n", "roles/d/tasks/main.yml": ""}},
		"roles sub":  {site: h + "  roles: [sub/w3]\n" + pl("code"), files: map[string]string{"roles/sub/w3/tasks/main.yml": reg}},
		"roles_path": {site: h + "  roles: [w4]\n" + pl("code"), files: map[string]string{"ansible.cfg": "[defaults]\nroles_path = galaxy\n", "galaxy/w4/tasks/main.yml": reg}},
		"secret default": {site: h + "  roles: [r]\n" + pl("code"),
			files: map[string]string{"roles/r/defaults/main.yml": "db_password: \"{{ code }}\"\n", "roles/r/tasks/main.yml": "- name: c\n  command: \"true\"\n"}},
		"no_log via default": {site: h + "  roles: [r]\n" + pl("code"),
			files: map[string]string{"roles/r/defaults/main.yml": "x: \"{{ code }}\"\n", "roles/r/tasks/main.yml": nl}},
		"no_log via vars": {site: h + "  roles: [r]\n" + pl("code"),
			files: map[string]string{"roles/r/vars/main.yml": "x: \"{{ code }}\"\n", "roles/r/tasks/main.yml": nl}},
		"set_fact secret": {site: h + "  roles: [r]\n" + pl("code"),
			files: map[string]string{"roles/r/tasks/main.yml": "- set_fact: {db_password: \"{{ code }}\"}\n"}},
		"play include_vars":         {site: h + "  tasks:\n    - include_vars: v.yml\n" + pt("code"), files: map[string]string{"v.yml": "db_password: \"{{ code }}\"\n"}},
		"play include_vars vars/":   {site: h + "  tasks:\n    - include_vars: w.yml\n" + pt("code"), files: map[string]string{"vars/w.yml": "db_password: \"{{ code }}\"\n"}},
		"play include_vars missing": {site: h + "  tasks:\n    - include_vars: gone.yml\n    - set_fact: {db_password: x}\n" + pt("code")},
		"play include_vars Jinja":   {site: h + "  tasks:\n    - include_vars: \"{{ f }}\"\n" + pt("code")},
		"role handler no_log": {site: h + "  roles: [r]\n" + pl("code"),
			files: map[string]string{"roles/r/tasks/main.yml": "", "roles/r/handlers/main.yml": reg}},
		"include_tasks in tasks/": {site: h + "  tasks:\n    - include_tasks: a.yml\n" + pt("code"),
			files: map[string]string{"tasks/a.yml": "- set_fact: {db_password: \"{{ code }}\"}\n"}},
	} {
		t.Run(name, func(t *testing.T) { playLeaks(t, tc) })
	}
}
