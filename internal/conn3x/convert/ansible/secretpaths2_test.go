// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// secretLine is a task that writes v's value into the role's circuit.
func secretLine(v string) string {
	return "- name: l\n  lineinfile: {path: /etc/x, line: \"pw={{ " + v + " }}\"}\n"
}

// plainLine is secretLine without the pw= flag, which is itself a secret
// signal (#2220, the blunt rule).
func plainLine(v string) string {
	return "- name: l\n  file: {path: \"/opt/v={{ " + v + " }}\", state: directory}\n"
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
		"vars subscript get":  dyn("{{ vars['get']('se' ~ 'ed') }}"),
		"lookup filtered":     dyn("{{ lookup('vars' | trim, 'se' ~ 'ed') }}"),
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
		"{{ vars['__class__'] }}":                       true,
		"{{ hostvars[h]['items'] }}":                    true,
		"{{ query('vars' | trim, 'a') }}":               true,
		"{{ lookup('env', 'HOME') }}":                   false,
		"{{ vars['db_password'] }}":                     false,
		"{{ vars.hostvars | to_json }}":                 true,
		"{{ vars['hostvars'] }}":                        true,
		"{{ vars.vars }}":                               true,
		"{{ vars [ \"vars\" ] }}":                       true,
		"{{ hostvars.ansible_delegated_vars }}":         true,
		"{{ ansible_delegated_vars['h'].vars }}":        true,
		"{{ ansible_delegated_vars['h']['hostvars'] }}": true,
		"{{ ansible_facts }}":                           true,
		"{{ ansible_facts | to_json }}":                 true,
		"{{ vars.ansible_facts }}":                      true,
		"{{ hostvars['h']['ansible_facts'] }}":          true,
		"{{ ansible_local }}":                           true,
		"{{ ansible_facts.items() }}":                   true,
		"{{ ansible_facts.os_family }}":                 false,
		"{{ ansible_facts['os_family'] | lower }}":      false,
		"{{ hostvars['h']['ansible_facts']['fx'] }}":    false,
		"{{ ansible_delegated_vars['h']['x'] }}":        false,
		"{{ (lookup)('va' ~ 'rs', 'seed') }}":           true,
		"{% set l = lookup %}{{ l('vars', 'seed') }}":   true,
		"{{ [lookup][0]('vars', 'seed') }}":             true,
		"{{ (query)('vars', 'seed') }}":                 true,
		"{{ x.lookup }}":                                false,
		"{{ 'q' }}":                                     false,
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
				"tasks/main.yml": task + "- name: l\n  file: {path: \"/opt/{{ flag }}\", state: directory}\n"}))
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
		"tasks/main.yml": "- include_vars: {dir: files/v}\n- name: l\n  file: {path: \"/opt/{{ flag }}\", state: directory}\n"}))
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
				"tasks/main.yml": task + "- name: l\n  file: {path: \"/opt/{{ flag }}\", state: directory}\n"}))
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

// treeLeaks converts the role at role/ among files, after making each
// link in links, and fails t if the secret ZZS reaches the result.
func treeLeaks(t *testing.T, files, links map[string]string) {
	t.Helper()
	dir := writeRole(t, files)
	for p, target := range links {
		p = filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
	}
	res, err := ConvertRole(filepath.Join(dir, "role"))
	if err != nil {
		t.Fatal(err)
	}
	leaks(t, res, "ZZS")
}

// A role or play that uses include_vars has every vars file in its tree
// read, so a file in any place Ansible looks ties; a name that could
// leave the tree, or a role it runs and can't see, withholds every name
// (#2220 rescan).
func TestSecretPathsVarsTree(t *testing.T) {
	b := "db_password: \"{{ seed }}\"\n"
	iv := func(task string, extra ...string) map[string]string {
		m := map[string]string{"role/defaults/main.yml": "seed: ZZS1\n", "role/tasks/main.yml": task + secretLine("seed")}
		for i := 0; i+1 < len(extra); i += 2 {
			m[extra[i]] = extra[i+1]
		}
		return m
	}
	for name, files := range map[string]map[string]string{
		"literal path in Jinja":   iv("- include_vars: \"{{ '../files/sub/' ~ ansible_os_family }}.yml\"\n", "role/files/sub/Debian.yml", b),
		"default literal":         iv("- include_vars: \"{{ site | default('../files/sub/b') }}.yml\"\n", "role/files/sub/b.yml", b),
		"role includes sibling":   iv("- include_role: {name: web2}\n", "web2/tasks/main.yml", "- name: r\n  no_log: true\n  command: \"register {{ seed }}\"\n"),
		"fileglob root and files": iv("- include_vars: \"{{ item }}\"\n  with_fileglob: [\"*.yml\"]\n", "role/files/a.yml", "x: 1\n", "role/b.yml", b),
		"fileglob tasks":          iv("- include_vars: \"{{ item }}\"\n  with_fileglob: [\"*.yml\"]\n", "role/files/a.yml", "x: 1\n", "role/tasks/b.yml", b),
		"family in tasks/sub":     iv("- include_tasks: sub/x.yml\n", "role/tasks/sub/x.yml", "- include_vars: \"{{ ansible_os_family }}.yml\"\n", "role/tasks/sub/Debian.yml", b),
		"literal in tasks/sub":    iv("- include_tasks: sub/x.yml\n", "role/tasks/sub/x.yml", "- include_vars: b.yml\n", "role/tasks/sub/b.yml", b, "role/vars/b.yml", "x: 1\n"),
		"family in handlers":      iv("", "role/handlers/main.yml", "- name: h\n  include_vars: \"{{ ansible_os_family }}.yml\"\n", "role/handlers/Debian.yml", b),
		"family in files/sub":     iv("- include_vars: \"{{ ansible_os_family }}.yml\"\n", "role/vars/Debian.yml", "x: 1\n", "role/files/sub/Debian.yml", b),
		"paths colon":             iv("- include_vars: \"{{ item }}\"\n  with_first_found:\n    - files: [b.yml]\n      paths: \"vars:../files/sub\"\n", "role/vars/b.yml", "x: 1\n", "role/files/sub/b.yml", b),
		"shadowed by files/":      iv("- include_vars: b.yml\n", "role/files/b.yml", "x: 1\n", "vars/b.yml", b),
		"dir odd ext":             iv("- include_vars: {dir: v}\n", "role/vars/v/b.YML", b),
		"dir kv extensions":       iv("- include_vars: dir=v extensions=txt\n", "role/vars/v/b.txt", b),
		"nested loop list":        iv("- include_vars:\n    file: \"{{ item }}\"\n  with_items:\n    - [../files/b.yml]\n", "role/files/b.yml", b),
		"loop_var shadows item":   iv("- include_vars: \"{{ item }}\"\n  loop: [a.yml]\n  loop_control: {loop_var: f}\n  vars: {item: ../files/b.yml}\n", "role/vars/a.yml", "x: 1\n", "role/files/b.yml", b),
		"first_found files Jinja": iv("- include_vars: \"{{ item }}\"\n  with_first_found:\n    - files: \"{{ l }}\"\n", "role/files/b.yml", b),
		"args form":               iv("- include_vars:\n  args: {file: ../files/b.yml}\n", "role/files/b.yml", b),
		"fqcn dir":                iv("- ansible.builtin.include_vars: {dir: ../files/v}\n", "role/files/v/b.yml", b),
		"legacy fqcn":             iv("- ansible.legacy.include_vars: ../files/b.yml\n", "role/files/b.yml", b),
	} {
		t.Run(name, func(t *testing.T) { treeLeaks(t, files, nil) })
	}
}

// A role another role runs, and a play's include_vars in an included
// file, reach the play's vars and the caller's defaults (#2220 rescan).
func TestSecretPathsVarsTreePlay(t *testing.T) {
	pt := func(v string) string {
		return "    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ " + v + " }}\"}\n"
	}
	pl := func(v string) string { return "  tasks:\n" + pt(v) }
	web := "- name: register\n  no_log: true\n  command: \"register {{ code }}\"\n"
	tie := "db_password: \"{{ code }}\"\n"
	h := "- hosts: all\n  vars: {code: ZZS1, env: prod}\n"
	for name, tc := range map[string]playCase{
		"caller default read by callee": {site: "- hosts: all\n  roles: [mid]\n",
			files: map[string]string{"roles/mid/defaults/main.yml": "seed: ZZS1\n", "roles/mid/tasks/main.yml": "- include_role: {name: w5}\n" + secretLine("seed"),
				"roles/w5/tasks/main.yml": "- name: r\n  no_log: true\n  command: \"register {{ seed }}\"\n"}},
		"caller default, callee's dependency": {site: "- hosts: all\n  roles: [mid]\n",
			files: map[string]string{"roles/mid/defaults/main.yml": "seed: ZZS1\n", "roles/mid/tasks/main.yml": "- include_role: {name: w6}\n" + secretLine("seed"),
				"roles/w6/tasks/main.yml": "", "roles/w6/meta/main.yml": "dependencies: [w5]\n",
				"roles/w5/tasks/main.yml": "- name: r\n  no_log: true\n  command: \"register {{ seed }}\"\n"}},
		"caller, callee missing": {site: "- hosts: all\n  roles: [mid]\n",
			files: map[string]string{"roles/mid/defaults/main.yml": "seed: ZZS1\n", "roles/mid/tasks/main.yml": "- include_role: {name: gone}\n" + secretLine("seed")}},
		"three levels": {site: h + "  roles: [m1]\n" + pl("code"),
			files: map[string]string{"roles/m1/tasks/main.yml": "- include_role: {name: m2}\n", "roles/m2/handlers/main.yml": "- name: h\n  import_role: {name: web}\n", "roles/m2/tasks/main.yml": ""}},
		"cycle": {site: h + "  roles: [c1]\n" + pl("code"),
			files: map[string]string{"roles/c1/tasks/main.yml": "- include_role: {name: c2}\n", "roles/c2/tasks/main.yml": "- include_role: {name: c1}\n- include_role: {name: web}\n"}},
		"tasks_from callee": {site: h + "  roles: [m1]\n" + pl("code"),
			files: map[string]string{"roles/m1/tasks/main.yml": "- include_role: {name: w6, tasks_from: sec}\n", "roles/w6/tasks/main.yml": "", "roles/w6/tasks/sec.yml": web}},
		"role in block":  {site: h + "  roles: [m1]\n" + pl("code"), files: map[string]string{"roles/m1/tasks/main.yml": "- block:\n    - include_role:\n        name: web\n"}},
		"role action":    {site: h + "  roles: [m1]\n" + pl("code"), files: map[string]string{"roles/m1/tasks/main.yml": "- action: include_role name=web\n"}},
		"included tasks": {site: h + "  roles: [m1]\n" + pl("code"), files: map[string]string{"roles/m1/tasks/main.yml": "- include_tasks: o.yml\n", "roles/m1/tasks/o.yml": "- include_role: {name: web}\n"}},
		"dep of callee":  {site: h + "  roles: [m1]\n" + pl("code"), files: map[string]string{"roles/m1/tasks/main.yml": "- include_role: {name: m2}\n", "roles/m2/tasks/main.yml": "", "roles/m2/meta/main.yml": "dependencies: [web]\n"}},
		"fqcn":           {site: h + "  roles: [m1]\n" + pl("code"), files: map[string]string{"roles/m1/tasks/main.yml": "- ansible.builtin.include_role: {name: web}\n"}},
		"family beside include": {site: h + "  tasks:\n    - include_tasks: sub/a.yml\n" + pt("code"),
			files: map[string]string{"sub/a.yml": "- include_vars: \"{{ env }}.yml\"\n", "sub/prod.yml": tie}},
		"literal beside include": {site: h + "  tasks:\n    - include_tasks: sub/a.yml\n" + pt("code"),
			files: map[string]string{"sub/a.yml": "- include_vars: v2.yml\n", "sub/v2.yml": tie}},
		"sub/vars": {site: h + "  tasks:\n    - include_tasks: sub/a.yml\n" + pt("code"),
			files: map[string]string{"sub/a.yml": "- include_vars: v2.yml\n", "sub/vars/v2.yml": tie, "vars/v2.yml": "x: 1\n"}},
		"Jinja name":         {site: h + "  tasks:\n    - include_vars: \"{{ env }}\"\n" + pt("code"), files: map[string]string{"prod": tie}},
		"gone":               {site: h + "  tasks:\n    - include_vars: gone.yml\n" + pt("code")},
		"dir":                {site: h + "  tasks:\n    - include_vars: {dir: v}\n" + pt("code"), files: map[string]string{"v/b.yml": tie}},
		"handler no match":   {site: h + "  handlers:\n    - name: h\n      include_vars: \"{{ env }}/x.yml\"\n" + pl("code")},
		"roles_path comment": {site: h + "  roles: [w4]\n" + pl("code"), files: map[string]string{"ansible.cfg": "[defaults]\nroles_path = galaxy  ; c\n", "galaxy/w4/tasks/main.yml": web}},
		"roles_path outside": {site: h + "  roles: [w4]\n" + pl("code"), files: map[string]string{"ansible.cfg": "[defaults]\nroles_path=../x:/abs:~/r\n"}},
		"collection role":    {site: h + "  roles: [ns.col.w]\n" + pl("code")},
		"shadow beside":      {site: h + "  roles: [w7]\n" + pl("code"), files: map[string]string{"w7/tasks/main.yml": "", "ansible.cfg": "[defaults]\nroles_path = galaxy\n", "galaxy/w7/tasks/main.yml": web}},
	} {
		t.Run(name, func(t *testing.T) { playLeaks(t, tc) })
	}
}

// A tree past the walk's caps withholds every name (#2220 rescan).
func TestVarsTreeCap(t *testing.T) {
	files := map[string]string{"defaults/main.yml": "flag: \"on\"\n", "vars/b.yml": "x: 1\n",
		"tasks/main.yml": "- include_vars: b.yml\n- name: l\n  file: {path: \"/opt/{{ flag }}\", state: directory}\n"}
	for i := 0; i <= maxTreeFiles; i++ {
		files[fmt.Sprintf("files/f%d.yml", i)] = "y: 1\n"
	}
	res, err := ConvertRole(writeRole(t, files))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(res.Files["README.md"]), "`flag` | `\"on\"`") {
		t.Errorf("flag kept its default past the cap:\n%s", res.Files["README.md"])
	}
}

// More of the tree rule: a file with two YAML documents, any match of a
// glob or of a name whose extension Jinja picks that isn't a vars file,
// .git like any other dir, and, under -role, a role run by meta/ or a
// handler (#2220 rescan 2).
func TestSecretPathsVarsTree2(t *testing.T) {
	b := "db_password: \"{{ seed }}\"\n"
	fam := "- include_vars: \"{{ ansible_os_family }}.yml\"\n"
	nl := "- name: r\n  no_log: true\n  command: \"register {{ seed }}\"\n"
	iv := func(task string, extra ...string) map[string]string {
		m := map[string]string{"role/defaults/main.yml": "seed: ZZS1\n", "role/tasks/main.yml": task + secretLine("seed")}
		for i := 0; i+1 < len(extra); i += 2 {
			m[extra[i]] = extra[i+1]
		}
		return m
	}
	for name, files := range map[string]map[string]string{
		"dup keys root":       iv(fam, "role/RedHat.yml", "x: 1\n", "role/Debian.yml", "x: 1\nx: 2\n"+b),
		"dup keys vars":       iv(fam, "role/vars/RedHat.yml", "x: 1\n", "role/vars/Debian.yml", "x: 1\nx: 2\n"+b),
		"dup keys no ext":     iv("- include_vars: \"os-{{ ansible_os_family }}\"\n", "role/vars/os-RedHat", "x: 1\n", "role/vars/os-Debian", "x: 1\nx: 2\n"+b),
		"dup keys tasks/sub":  iv("- include_tasks: sub/x.yml\n", "role/tasks/sub/x.yml", fam, "role/tasks/sub/RedHat.yml", "x: 1\n", "role/tasks/sub/Debian.yml", "x: 1\nx: 2\n"+b),
		"empty first doc":     iv(fam, "role/RedHat.yml", "x: 1\n", "role/Debian.yml", "---\n---\n"+b),
		"second doc":          iv(fam, "role/RedHat.yml", "x: 1\n", "role/Debian.yml", "---\nx: 1\n---\n"+b),
		"literal two docs":    iv("- include_vars: Debian.yml\n", "role/Debian.yml", "---\nx: 1\n---\n"+b),
		"BOM":                 iv(fam, "role/RedHat.yml", "x: 1\n", "role/Debian.yml", "\ufeff"+b),
		"BOM vars":            iv(fam, "role/vars/Debian.yml", "\ufeff"+b),
		"upper ext":           iv("- include_vars: \"{{ ansible_os_family }}.YAML\"\n", "role/Debian.YAML", b),
		"dir .git":            iv("- include_vars: {dir: .git/v}\n", "role/vars/.git/v/b.yml", b),
		"dir with .git in":    iv("- include_vars: {dir: v}\n", "role/vars/v/.git/b.yml", b, "role/vars/v/a.yml", "x: 1\n"),
		"Jinja in .git":       iv("- include_vars: \".git/{{ ansible_os_family }}.yml\"\n", "role/vars/.git/Debian.yml", b, "role/.git/RedHat.yml", "x: 1\n"),
		"glob txt":            iv("- include_vars: \"{{ item }}\"\n  with_fileglob: [\"*.txt\"]\n", "role/files/b.txt", b),
		"glob star":           iv("- include_vars: \"{{ item }}\"\n  with_fileglob: [\"*\"]\n", "role/files/b.txt", b),
		"glob dup keys":       iv("- include_vars: \"{{ item }}\"\n  with_fileglob: [\"*.yml\"]\n", "role/files/b.yml", "x: 1\nx: 2\n"+b),
		"glob two files":      iv("- include_vars: \"{{ item }}\"\n  with_fileglob: [\"*.yml\"]\n", "role/files/b.yml", "x: 1\nx: 2\n"+b, "role/files/a.yml", "y: 1\n"),
		"role_path dup keys":  iv("- include_vars: \"{{ role_path }}/{{ ansible_os_family }}.yml\"\n", "role/Debian.yml", "x: 1\nx: 2\n"+b),
		"role_path Jinja ext": iv("- include_vars: \"{{ role_path }}/files/{{ f }}\"\n  vars: {f: b.txt}\n", "role/files/b.txt", b),
		"tab":                 iv(fam, "role/RedHat.yml", "x: 1\n", "role/Debian.yml", "x:\t1\n"+b),
		"json dup":            iv("- include_vars: \"{{ ansible_os_family }}.json\"\n", "role/RedHat.json", "{}", "role/Debian.json", "{\"x\":1,\"x\":2,\"db_password\":\"{{ seed }}\"}"),
		"-role meta dep":      iv("", "role/meta/main.yml", "dependencies: [w9]\n", "w9/tasks/main.yml", nl),
		"-role handler call":  iv("", "role/handlers/main.yml", "- name: h\n  include_role: {name: w9}\n", "w9/tasks/main.yml", nl),
	} {
		t.Run(name, func(t *testing.T) { treeLeaks(t, files, nil) })
	}
}

// In a play, what any role the play runs reads as a secret, to any depth,
// is withheld by every role and the play (#2220 rescan 2).
func TestSecretPathsPlayUnion(t *testing.T) {
	nl := "- name: r\n  no_log: true\n  command: \"register {{ seed }}\"\n"
	mid := func(tasks string, extra ...string) playCase {
		m := map[string]string{"roles/mid/defaults/main.yml": "seed: ZZS1\n", "roles/mid/tasks/main.yml": tasks + secretLine("seed"), "roles/w5/tasks/main.yml": nl}
		for i := 0; i+1 < len(extra); i += 2 {
			m[extra[i]] = extra[i+1]
		}
		return playCase{site: "- hosts: all\n  roles: [mid]\n", files: m}
	}
	pt := "    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ code }}\"}\n"
	h := "- hosts: all\n  vars: {code: ZZS1, env: prod}\n"
	tie := "db_password: \"{{ code }}\"\n"
	for name, tc := range map[string]playCase{
		"block":          mid("- block:\n    - include_role: {name: w5}\n"),
		"handler":        mid("", "roles/mid/handlers/main.yml", "- name: h\n  import_role: {name: w5}\n"),
		"include_tasks":  mid("- include_tasks: o.yml\n", "roles/mid/tasks/o.yml", "- include_role: {name: w5}\n"),
		"two levels":     mid("- include_role: {name: m2}\n", "roles/m2/tasks/main.yml", "- include_role: {name: w5}\n"),
		"callee dep":     mid("- include_role: {name: m2}\n", "roles/m2/tasks/main.yml", "", "roles/m2/meta/main.yml", "dependencies: [w5]\n"),
		"tasks_from":     mid("- include_role: {name: m2, tasks_from: s}\n", "roles/m2/tasks/main.yml", "", "roles/m2/tasks/s.yml", nl),
		"Jinja callee":   mid("- include_role: {name: \"{{ r }}\"}\n  vars: {r: w5}\n"),
		"missing callee": mid("- include_role: {name: gone}\n"),
		"cycle":          mid("- include_role: {name: m2}\n", "roles/m2/tasks/main.yml", "- include_role: {name: mid}\n- include_role: {name: w5}\n"),
		"meta dep reads": mid("", "roles/mid/meta/main.yml", "dependencies: [w5]\n"),
		"dep of dep":     mid("", "roles/mid/meta/main.yml", "dependencies: [m2]\n", "roles/m2/tasks/main.yml", "", "roles/m2/meta/main.yml", "dependencies: [w5]\n"),
		"same base name": {site: "- hosts: all\n  roles: [sub/web]\n", files: map[string]string{"roles/sub/web/defaults/main.yml": "seed: ZZS1\n",
			"roles/sub/web/tasks/main.yml": "- include_role: {name: web}\n" + secretLine("seed"), "roles/web/tasks/main.yml": nl}},
		"later role reads":             {site: "- hosts: all\n  roles: [mid, w5]\n", files: map[string]string{"roles/mid/defaults/main.yml": "seed: ZZS1\n", "roles/mid/tasks/main.yml": secretLine("seed"), "roles/w5/tasks/main.yml": nl}},
		"play dir dup keys":            {site: h + "  tasks:\n    - include_vars: {dir: v}\n" + pt, files: map[string]string{"v/a.yml": "x: 1\n", "v/b.yml": "x: 1\nx: 2\n" + tie}},
		"play family dup keys":         {site: h + "  tasks:\n    - include_vars: \"{{ env }}.yml\"\n" + pt, files: map[string]string{"dev.yml": "x: 1\n", "prod.yml": "x: 1\nx: 2\n" + tie}},
		"play family .git":             {site: h + "  tasks:\n    - include_tasks: .git/a.yml\n" + pt, files: map[string]string{".git/a.yml": "- include_vars: \"{{ env }}.yml\"\n", ".git/prod.yml": tie, "dev.yml": "x: 1\n"}},
		"role family in playbook vars": {site: h + "  roles: [r]\n  tasks:\n" + pt, files: map[string]string{"roles/r/tasks/main.yml": "- include_vars: \"{{ env }}.yml\"\n", "roles/r/vars/dev.yml": "x: 1\n", "vars/prod.yml": tie}},
		"role default tied beside playbook": {site: "- hosts: all\n  roles: [r]\n", files: map[string]string{"roles/r/defaults/main.yml": "seed: ZZS1\n",
			"roles/r/tasks/main.yml": "- include_vars: \"{{ env }}.yml\"\n" + secretLine("seed"), "roles/r/vars/dev.yml": "x: 1\n", "vars/prod.yml": "db_password: \"{{ seed }}\"\n"}},
	} {
		t.Run(name, func(t *testing.T) { playLeaks(t, tc) })
	}
}

// One tie graph of names covers the whole conversion: every play,
// imported ones too, every role, the inventory, play vars, vars_files,
// set_fact, role call parameters and vars files. A name any no_log task
// reads, or any secret, marks every name its value reads, to a fixed
// point, and every role and play withholds them (#2220 rescan 3).
func TestSecretPathsGraph(t *testing.T) {
	line := secretLine("seed")
	nlx := "- name: r\n  no_log: true\n  command: \"register {{ x }}\"\n"
	nls := "- name: r\n  no_log: true\n  command: \"register {{ seed }}\"\n"
	c := map[string]string{"roles/c/defaults/main.yml": "seed: ZZS1\n", "roles/c/tasks/main.yml": line}
	with := func(site string, extra ...string) playCase {
		m := maps.Clone(c)
		for i := 0; i+1 < len(extra); i += 2 {
			m[extra[i]] = extra[i+1]
		}
		return playCase{site: site, files: m}
	}
	big := "- name: b\n  command: \"echo {{ item }}\"\n  loop: [" + strings.Repeat("0,", 250100) + "0]\n"
	for name, tc := range map[string]playCase{
		"three hop roles":     with("- hosts: all\n  roles: [a, b, c]\n", "roles/a/tasks/main.yml", nlx, "roles/b/defaults/main.yml", "x: \"{{ seed }}\"\n", "roles/b/tasks/main.yml", ""),
		"play var hop":        with("- hosts: all\n  vars: {x: \"{{ seed }}\"}\n  roles: [a, c]\n", "roles/a/tasks/main.yml", nlx),
		"vars_files hop":      with("- hosts: all\n  vars_files: [vf.yml]\n  roles: [a, c]\n", "roles/a/tasks/main.yml", nlx, "vf.yml", "x: \"{{ seed }}\"\n"),
		"play no_log":         with("- hosts: all\n  roles: [c]\n  tasks:\n    - name: r\n      no_log: true\n      command: \"register {{ seed }}\"\n"),
		"play no_log via var": with("- hosts: all\n  vars: {x: \"{{ seed }}\"}\n  roles: [c]\n  tasks:\n    - name: r\n      no_log: true\n      command: \"register {{ x }}\"\n"),
		"play secret name":    with("- hosts: all\n  vars: {db_password: \"{{ seed }}\"}\n  roles: [c]\n"),
		"set_fact secret":     with("- hosts: all\n  roles: [c]\n  post_tasks:\n    - set_fact: {db_password: \"{{ seed }}\"}\n"),
		"inventory secret":    {site: "- hosts: all\n  roles: [c]\n", files: c, inv: "all:\n  hosts:\n    h1: {ansible_password: \"{{ seed }}\"}\n"},
		"call parameter":      with("- hosts: all\n  roles:\n    - c\n    - {role: a, x: \"{{ seed }}\"}\n", "roles/a/tasks/main.yml", nlx),
		"role over budget":    with("- hosts: all\n  roles: [bigr, c]\n", "roles/bigr/tasks/main.yml", big+nls),
		"playbook vars hop":   with("- hosts: all\n  vars: {env: prod}\n  roles: [r, c]\n", "roles/r/tasks/main.yml", "- include_vars: \"{{ env }}.yml\"\n"+nlx, "roles/r/vars/dev.yml", "y: 1\n", "vars/prod.yml", "x: \"{{ seed }}\"\n"),
		"pre_tasks role":      with("- hosts: all\n  roles: [c]\n  pre_tasks:\n    - include_role: {name: a}\n", "roles/a/tasks/main.yml", nls),
		"post_tasks import":   with("- hosts: all\n  roles: [c]\n  post_tasks:\n    - block:\n        - import_role: {name: a}\n", "roles/a/tasks/main.yml", nls),
		"handler role":        with("- hosts: all\n  roles: [c]\n  handlers:\n    - name: h\n      include_role: {name: a}\n", "roles/a/tasks/main.yml", nls),
		"included file role":  with("- hosts: all\n  roles: [c]\n  tasks:\n    - include_tasks: t.yml\n", "t.yml", "- include_role: {name: a}\n", "roles/a/tasks/main.yml", nls),
		"two plays":           with("- hosts: all\n  roles: [c]\n- hosts: all\n  roles: [a]\n", "roles/a/tasks/main.yml", nls),
		"two plays shared":    with("- hosts: all\n  roles: [c]\n- hosts: all\n  roles: [c, a]\n", "roles/a/tasks/main.yml", nls),
		"import_playbook":     with("- import_playbook: other.yml\n- hosts: all\n  roles: [c]\n", "other.yml", "- hosts: all\n  roles: [c, a]\n", "roles/a/tasks/main.yml", nls),
		"role vars hop":       with("- hosts: all\n  roles: [a, b, c]\n", "roles/a/tasks/main.yml", nlx, "roles/b/vars/main.yml", "x: \"{{ seed }}\"\n", "roles/b/tasks/main.yml", ""),
		"role set_fact hop":   with("- hosts: all\n  roles: [b, a, c]\n", "roles/a/tasks/main.yml", nlx, "roles/b/tasks/main.yml", "- set_fact: {x: \"{{ seed }}\"}\n"),
	} {
		t.Run(name, func(t *testing.T) { playLeaks(t, tc) })
	}
	b := "db_password: \"{{ seed }}\"\n"
	iv := func(task string, extra ...string) map[string]string {
		m := map[string]string{"role/defaults/main.yml": "seed: ZZS1\n", "role/tasks/main.yml": task + secretLine("seed")}
		for i := 0; i+1 < len(extra); i += 2 {
			m[extra[i]] = extra[i+1]
		}
		return m
	}
	g := func(p string) string { return "- include_vars: \"{{ item }}\"\n  with_fileglob: [\"" + p + "\"]\n" }
	for name, files := range map[string]map[string]string{
		"glob dir in files":   iv(g("sub/*"), "role/sub/a.yml", "y: 1\n", "role/files/sub/b.txt", b),
		"glob dir yml":        iv(g("sub/*.yml"), "role/sub/a.yml", "y: 1\n", "role/files/sub/b.yml", b),
		"role_path root glob": iv(g("{{ role_path }}/*.txt"), "role/files/a.txt", "y: 1\n", "role/b.txt", b),
		"role_path Jinja dir": iv(g("{{ role_path }}/{{ d }}/*"), "role/x/b.txt", b),
		"role_path star":      iv(g("{{ role_path }}/*"), "role/b.txt", b),
		"Jinja crosses /":     iv("- include_vars: \"vars/{{ f }}\"\n", "role/vars/a.yml", "y: 1\n", "role/vars/sub/b.txt", b),
		"two docs":            iv("- include_vars: \"{{ ansible_os_family }}.yml\"\n", "role/RedHat.yml", "y: 1\n", "role/Debian.yml", "---\ny: 1\n---\n"+b),
	} {
		t.Run(name, func(t *testing.T) { treeLeaks(t, files, nil) })
	}
}

// The graph's seeds and edges come from each task's shape: a no_log
// task anywhere seeds what it, its blocks and its play read, and any
// name a task can set ties to everything the task reads. Every file
// under a role's defaults/ and vars/, group_vars/ and host_vars/ beside
// the playbook, and an import_playbook it can't read fully count too
// (#2220 rescan 4).
func TestSecretPathsGraphShape(t *testing.T) {
	nl := func(v string) string { return "- name: r\n  no_log: true\n  command: \"register {{ " + v + " }}\"\n" }
	pnl := func(v string) string {
		return "    - name: r\n      no_log: true\n      command: \"register {{ " + v + " }}\"\n"
	}
	c := map[string]string{"roles/c/defaults/main.yml": "seed: ZZS1\n", "roles/c/tasks/main.yml": secretLine("seed"), "roles/a/tasks/main.yml": nl("x")}
	with := func(site string, extra ...string) playCase {
		m := maps.Clone(c)
		for i := 0; i+1 < len(extra); i += 2 {
			m[extra[i]] = extra[i+1]
		}
		return playCase{site: site, files: m}
	}
	h := "- hosts: all\n"
	for name, tc := range map[string]playCase{
		"register flow":         with(h + "  roles: [c]\n  tasks:\n    - command: \"echo {{ seed }}\"\n      register: out\n" + pnl("out.stdout")),
		"loop item include":     with(h+"  roles: [c]\n  tasks:\n    - include_tasks: t.yml\n      loop: [\"{{ seed }}\"]\n", "t.yml", nl("item")),
		"loop_var include":      with(h+"  roles: [c]\n  tasks:\n    - include_tasks: t.yml\n      loop: [\"{{ seed }}\"]\n      loop_control: {loop_var: x}\n", "t.yml", nl("x")),
		"role loop include":     with(h+"  roles: [c, l]\n", "roles/l/tasks/main.yml", "- include_tasks: t.yml\n  loop: [\"{{ seed }}\"]\n", "roles/l/tasks/t.yml", nl("item")),
		"include_role loop":     with(h + "  roles: [c]\n  tasks:\n    - include_role: {name: a}\n      loop: [\"{{ seed }}\"]\n      loop_control: {loop_var: x}\n"),
		"with_items include":    with(h+"  roles: [c]\n  tasks:\n    - include_tasks: t.yml\n      with_items: \"{{ [seed] }}\"\n", "t.yml", nl("item")),
		"block environment":     with(h + "  roles: [c]\n  tasks:\n    - block:\n        - name: r\n          no_log: true\n          command: deploy\n      environment: {T: \"{{ seed }}\"}\n"),
		"module_defaults":       with(h + "  roles: [c]\n  module_defaults:\n    uri: {url_password: \"{{ seed }}\"}\n  tasks:\n    - name: r\n      no_log: true\n      uri: {url: \"http://x\"}\n"),
		"block module_defaults": with(h + "  roles: [c]\n  tasks:\n    - block:\n        - name: r\n          no_log: true\n          uri: {url: \"http://x\"}\n      module_defaults:\n        uri: {url_password: \"{{ seed }}\"}\n"),
		"add_host var":          with(h + "  roles: [c, a]\n  pre_tasks:\n    - add_host: {name: h9, x: \"{{ seed }}\"}\n"),
		"import_playbook vars":  with("- import_playbook: o.yml\n  vars: {x: \"{{ seed }}\"}\n", "o.yml", h+"  roles: [c, a]\n"),
		"defaults_from":         with(h+"  roles: [c, a]\n  tasks:\n    - include_role: {name: b, defaults_from: alt}\n", "roles/b/tasks/main.yml", "", "roles/b/defaults/alt.yml", "x: \"{{ seed }}\"\n"),
		"vars_from":             with(h+"  roles: [c, a]\n  tasks:\n    - include_role: {name: b, vars_from: alt}\n", "roles/b/tasks/main.yml", "", "roles/b/vars/alt.yml", "x: \"{{ seed }}\"\n"),
		"group_vars":            with(h+"  roles: [c, a]\n", "group_vars/all.yml", "x: \"{{ seed }}\"\n"),
		"host_vars":             with(h+"  roles: [c, a]\n", "host_vars/h1.yml", "x: \"{{ seed }}\"\n"),
		"group_vars secret":     with(h+"  roles: [c]\n", "group_vars/all.yml", "db_password: \"{{ seed }}\"\n"),
		"group_vars play var":   {site: h + "  vars: {code: ZZS1}\n  tasks:\n    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ code }}\"}\n", files: map[string]string{"group_vars/all.yml": "db_password: \"{{ code }}\"\n"}},
		"block vars":            with(h + "  roles: [c]\n  tasks:\n    - block:\n        - include_role: {name: a}\n      vars: {x: \"{{ seed }}\"}\n"),
		"include_tasks vars":    with(h+"  roles: [c]\n  tasks:\n    - include_tasks: t.yml\n      vars: {x: \"{{ seed }}\"}\n", "t.yml", nl("x")),
		"play no_log":           with(h + "  no_log: true\n  roles: [a]\n- hosts: all\n  vars: {x: \"{{ seed }}\"}\n  roles: [c]\n"),
		"vars_prompt default":   with(h + "  vars_prompt:\n    - {name: x, default: \"{{ seed }}\"}\n  roles: [c, a]\n"),
		"handler vars":          with(h + "  roles: [c, a]\n  handlers:\n    - name: h\n      debug: {msg: hi}\n      vars: {x: \"{{ seed }}\"}\n"),
		"register set":          with(h + "  roles: [c, a]\n  pre_tasks:\n    - debug: {msg: \"{{ seed }}\"}\n      register: x\n"),
		"set_fact kv":           with(h + "  roles: [c, a]\n  pre_tasks:\n    - set_fact: x={{ seed }}\n"),
		"action set_fact":       with(h + "  roles: [c, a]\n  pre_tasks:\n    - action: set_fact x={{ seed }}\n"),
		"set_fact args":         with(h + "  roles: [c, a]\n  pre_tasks:\n    - set_fact:\n      args: {x: \"{{ seed }}\"}\n"),
		"dependency param":      with(h+"  roles: [c, a, b]\n", "roles/b/tasks/main.yml", "", "roles/b/meta/main.yml", "dependencies:\n  - {role: d, x: \"{{ seed }}\"}\n", "roles/d/tasks/main.yml", ""),
		"import with vars":      with("- import_playbook: o.yml\n  vars: {q: 1}\n- hosts: all\n  roles: [c]\n", "o.yml", h+"  roles: [c, s]\n", "roles/s/tasks/main.yml", nl("seed")),
		"import with when":      with("- import_playbook: o.yml\n  when: true\n- hosts: all\n  roles: [c]\n", "o.yml", h+"  roles: [c, s]\n", "roles/s/tasks/main.yml", nl("seed")),
		"import Jinja":          with("- import_playbook: \"{{ p }}.yml\"\n- hosts: all\n  roles: [c]\n", "o.yml", h+"  roles: [c, s]\n", "roles/s/tasks/main.yml", nl("seed")),
		"import unparseable":    with("- import_playbook: o.yml\n- hosts: all\n  roles: [c]\n", "o.yml", "- hosts: all\n  roles: [c, s\n"),
		"play hosts Jinja":      with("- hosts: \"{{ h }}\"\n  roles: [c, s]\n- hosts: all\n  roles: [c]\n", "roles/s/tasks/main.yml", nl("seed")),
		"play odd keys":         with("- hosts: all\n  serial: 1\n  strategy: free\n  roles: [c, s]\n- hosts: all\n  roles: [c]\n", "roles/s/tasks/main.yml", nl("seed")),
		"play become_user":      with("- hosts: all\n  become: true\n  become_user: app\n  roles: [c, s]\n- hosts: all\n  roles: [c]\n", "roles/s/tasks/main.yml", nl("seed")),
		"play no hosts":         with("- name: x\n  roles: [c, s]\n- hosts: all\n  roles: [c]\n", "roles/s/tasks/main.yml", nl("seed")),
		"localhost play":        with("- hosts: localhost\n  connection: local\n  roles: [c, s]\n- hosts: all\n  roles: [c]\n", "roles/s/tasks/main.yml", nl("seed")),
		"inventory hop":         {site: h + "  roles: [c, a]\n", files: c, inv: "all:\n  hosts:\n    h1: {x: \"{{ seed }}\"}\n    h2: {x: b}\n"},
		"play include no_log":   {site: h + "  vars: {code: ZZS1}\n  tasks:\n    - include_tasks: t.yml\n    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ code }}\"}\n", files: map[string]string{"t.yml": nl("code")}},
		"play import no_log":    {site: h + "  vars: {code: ZZS1}\n  tasks:\n    - import_tasks: t.yml\n    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ code }}\"}\n", files: map[string]string{"t.yml": nl("code")}},
		"defaults_from no_log":  with(h+"  roles: [c]\n  tasks:\n    - include_role: {name: b, defaults_from: alt}\n", "roles/b/tasks/main.yml", nl("x"), "roles/b/defaults/alt.yml", "x: \"{{ seed }}\"\n"),
	} {
		t.Run(name, func(t *testing.T) { playLeaks(t, tc) })
	}
}

// Seeds and edges from shape, the rescan's cases: Jinja and string
// no_log values, action and local_action, include forms, rescue and
// always, handlers, include_vars with name:, set_stats, a set name built
// with Jinja, and literals any play or role holds (#2220 rescan 5).
func TestSecretPathsGraphShape2(t *testing.T) {
	line := secretLine("seed")
	nl := func(v string) string { return "- name: r\n  no_log: true\n  command: \"register {{ " + v + " }}\"\n" }
	c := map[string]string{"roles/c/defaults/main.yml": "seed: ZZS1\n", "roles/c/tasks/main.yml": line, "roles/a/tasks/main.yml": nl("x"), "roles/a2/tasks/main.yml": nl("tok")}
	with := func(site string, extra ...string) playCase {
		m := maps.Clone(c)
		for i := 0; i+1 < len(extra); i += 2 {
			m[extra[i]] = extra[i+1]
		}
		return playCase{site: site, files: m}
	}
	H := "- hosts: all\n"
	pt := "    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ tok }}\"}\n"
	for name, tc := range map[string]playCase{
		"T1 no_log Jinja":              with(H + "  vars: {hide: true}\n  roles: [c]\n  tasks:\n    - name: r\n      no_log: \"{{ hide }}\"\n      command: \"register {{ seed }}\"\n"),
		"T1b no_log Jinja block":       with(H + "  vars: {hide: true}\n  roles: [c]\n  tasks:\n    - block:\n        - command: \"register {{ seed }}\"\n      no_log: \"{{ hide | bool }}\"\n"),
		"T1c no_log yes string":        with(H + "  roles: [c]\n  tasks:\n    - command: \"register {{ seed }}\"\n      no_log: 'yes'\n"),
		"T1d no_log on/1":              with(H + "  roles: [c]\n  tasks:\n    - command: \"register {{ seed }}\"\n      no_log: 1\n"),
		"T1e play no_log Jinja":        with(H + "  no_log: \"{{ h }}\"\n  roles: [c]\n  tasks:\n    - command: \"register {{ seed }}\"\n"),
		"T1f no_log false Jinja":       with(H + "  roles: [c]\n  tasks:\n    - command: \"register {{ seed }}\"\n      no_log: \"{{ not debug_mode | default(false) }}\"\n"),
		"T1g no_log False str":         with(H + "  roles: [c]\n  tasks:\n    - block:\n        - command: \"register {{ seed }}\"\n          no_log: \"{{ false if dbg else true }}\"\n"),
		"T3 local_action":              with(H + "  roles: [c]\n  tasks:\n    - local_action: command echo {{ seed }}\n      no_log: true\n"),
		"T3b local_action map":         with(H + "  roles: [c]\n  tasks:\n    - local_action:\n        module: command\n        cmd: \"echo {{ seed }}\"\n      no_log: true\n"),
		"T4 action string":             with(H + "  roles: [c]\n  tasks:\n    - action: command echo {{ seed }}\n      no_log: true\n"),
		"T5 legacy include":            with(H+"  roles: [c]\n  tasks:\n    - include: t.yml\n", "t.yml", nl("seed")),
		"T5b include kv":               with(H+"  roles: [c]\n  tasks:\n    - include_tasks: file=t.yml\n", "t.yml", nl("seed")),
		"T5c include args":             with(H+"  roles: [c]\n  tasks:\n    - include_tasks:\n      args: {file: t.yml}\n", "t.yml", nl("seed")),
		"T5d fqcn include":             with(H+"  roles: [c]\n  tasks:\n    - ansible.builtin.import_tasks: t.yml\n", "t.yml", nl("seed")),
		"T5e legacy fqcn":              with(H+"  roles: [c]\n  tasks:\n    - ansible.legacy.include_tasks: t.yml\n", "t.yml", nl("seed")),
		"T5f action include":           with(H+"  roles: [c]\n  tasks:\n    - action: include_tasks t.yml\n", "t.yml", nl("seed")),
		"T6 rescue always":             with(H + "  roles: [c]\n  tasks:\n    - block:\n        - debug: {msg: x}\n      rescue:\n        - debug: {msg: y}\n      always:\n        - command: \"register {{ seed }}\"\n          no_log: true\n"),
		"T7 handler listen":            with(H + "  roles: [c]\n  handlers:\n    - name: h\n      listen: go\n      no_log: true\n      command: \"register {{ seed }}\"\n"),
		"T8 include_vars name":         with(H+"  roles: [c, r]\n", "roles/r/tasks/main.yml", "- include_vars: {file: f.yml, name: box}\n- name: r\n  no_log: true\n  command: \"register {{ box | to_json }}\"\n", "roles/r/vars/f.yml", "k: \"{{ seed }}\"\n"),
		"T8b play iv name":             with(H+"  roles: [c]\n  tasks:\n    - include_vars: {file: f.yml, name: box}\n    - name: r\n      no_log: true\n      command: \"register {{ box | to_json }}\"\n", "f.yml", "k: \"{{ seed }}\"\n"),
		"T8c iv name Jinja":            with(H+"  roles: [c]\n  tasks:\n    - include_vars: {file: f.yml, name: \"{{ 'b' ~ 'ox' }}\"}\n    - name: r\n      no_log: true\n      command: \"register {{ box | to_json }}\"\n", "f.yml", "k: \"{{ seed }}\"\n"),
		"T9 set_stats":                 with(H + "  roles: [c]\n  tasks:\n    - set_stats: {data: {x: \"{{ seed }}\"}}\n    - name: r\n      no_log: true\n      debug: {msg: \"{{ ansible_stats }}\"}\n"),
		"T10 set_fact Jinja key":       with(H + "  roles: [c, a]\n  pre_tasks:\n    - set_fact: {\"{{ 'x' }}\": \"{{ seed }}\"}\n"),
		"T10b set_fact dict":           with(H + "  roles: [c, a]\n  pre_tasks:\n    - set_fact: \"{{ {'x': seed} }}\"\n"),
		"T11 slurp":                    with(H + "  roles: [c]\n  tasks:\n    - copy: {content: \"{{ seed }}\", dest: /tmp/s}\n    - slurp: {src: /tmp/s}\n      register: sl\n    - name: r\n      no_log: true\n      command: \"register {{ sl.content | b64decode }}\"\n"),
		"T12 role apply no_log":        with(H+"  roles: [c]\n  tasks:\n    - include_tasks:\n        file: t.yml\n        apply: {no_log: true}\n", "t.yml", "- command: \"register {{ seed }}\"\n"),
		"T13 role block no_log":        with(H+"  roles: [c, r]\n", "roles/r/tasks/main.yml", "- block:\n    - include_tasks: t.yml\n  no_log: true\n", "roles/r/tasks/t.yml", "- command: \"register {{ seed }}\"\n"),
		"T14 meta + template":          with(H+"  roles: [c, r]\n", "roles/r/tasks/main.yml", "- name: t\n  no_log: true\n  template: {src: t.j2, dest: /etc/t}\n", "roles/r/templates/t.j2", "{{ seed }}\n"),
		"T14b play template":           with(H+"  roles: [c]\n  tasks:\n    - name: t\n      no_log: true\n      template: {src: t.j2, dest: /etc/t}\n", "templates/t.j2", "{{ seed }}\n"),
		"T15 name templated":           with(H + "  roles: [c]\n  tasks:\n    - name: \"use {{ seed }}\"\n      no_log: true\n      command: x\n"),
		"T33 set_fact literal include": {site: H + "  tasks:\n    - set_fact: {tok: ZZS1}\n    - include_tasks: t.yml\n" + pt, files: map[string]string{"t.yml": nl("tok")}},
		"T34 role set_fact literal":    {site: H + "  roles: [b, a2]\n", files: map[string]string{"roles/b/tasks/main.yml": "- set_fact: {tok: ZZS1}\n" + secretLine("tok"), "roles/a2/tasks/main.yml": nl("tok")}},
		"T35 role vars literal":        {site: H + "  roles: [b, a2]\n", files: map[string]string{"roles/b/vars/main.yml": "tok: ZZS1\n", "roles/b/tasks/main.yml": secretLine("tok"), "roles/a2/tasks/main.yml": nl("tok")}},
		"T35b role vars other file":    {site: H + "  roles: [b, a2]\n", files: map[string]string{"roles/b/vars/o.yml": "tok: ZZS1\n", "roles/b/tasks/main.yml": "- include_vars: o.yml\n" + secretLine("tok"), "roles/a2/tasks/main.yml": nl("tok")}},
		"T35c role defaults alt":       {site: H + "  roles: [a2]\n  tasks:\n    - include_role: {name: b, defaults_from: alt}\n", files: map[string]string{"roles/b/defaults/alt.yml": "tok: ZZS1\n", "roles/b/tasks/main.yml": secretLine("tok"), "roles/a2/tasks/main.yml": nl("tok")}},
		"T36 inventory literal":        {site: H + "  roles: [a2]\n  tasks:\n" + pt, files: map[string]string{"roles/a2/tasks/main.yml": nl("tok")}, inv: "all:\n  hosts:\n    h1: {tok: ZZS1}\n"},
		"T37 group_vars literal":       {site: H + "  roles: [a2]\n  tasks:\n" + pt, files: map[string]string{"roles/a2/tasks/main.yml": nl("tok"), "group_vars/all.yml": "tok: ZZS1\n"}},
		"T38 task vars literal":        {site: H + "  tasks:\n    - include_tasks: t.yml\n      vars: {tok: ZZS1}\n    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ tok }}\"}\n      vars: {tok: ZZS1}\n", files: map[string]string{"t.yml": nl("tok")}},
		"T39 role param literal":       {site: H + "  roles:\n    - {role: a2, tok: ZZS1}\n"},
		"T39b include_role literal":    {site: H + "  tasks:\n    - include_role: {name: a2}\n      vars: {tok: ZZS1}\n"},
		"T40 register literal echo":    {site: H + "  vars: {v: ZZS1}\n  tasks:\n    - command: \"echo {{ v }}\"\n      register: o\n    - include_tasks: t.yml\n    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ v }}\"}\n", files: map[string]string{"t.yml": nl("o.stdout")}},
	} {
		t.Run(name, func(t *testing.T) { playLeaks(t, tc) })
	}
}

// -role runs the same graph, the role its only root (#2220 rescan 5).
func TestSecretPathsRoleGraph(t *testing.T) {
	nl := func(v string) string { return "- name: r\n  no_log: true\n  command: \"register {{ " + v + " }}\"\n" }
	iv := func(task string, extra ...string) map[string]string {
		m := map[string]string{"role/defaults/main.yml": "seed: ZZS1\n", "role/tasks/main.yml": task + secretLine("seed")}
		for i := 0; i+1 < len(extra); i += 2 {
			m[extra[i]] = extra[i+1]
		}
		return m
	}
	for name, files := range map[string]map[string]string{
		"V1 -role loop item":       iv("- include_tasks: t.yml\n  loop: [\"{{ seed }}\"]\n", "role/tasks/t.yml", nl("item")),
		"V2 -role register":        iv("- command: \"echo {{ seed }}\"\n  register: out\n" + nl("out.stdout")),
		"V3 -role module_defaults": iv("- block:\n    - name: r\n      no_log: true\n      uri: {url: \"http://x\"}\n  module_defaults:\n    uri: {url_password: \"{{ seed }}\"}\n"),
		"V4 -role add_host":        iv("- add_host: {name: h9, x: \"{{ seed }}\"}\n" + nl("hostvars['h9'].x")),
		"V5 -role iv name":         iv("- include_vars: {file: f.yml, name: box}\n"+nl("box | to_json"), "role/vars/f.yml", "k: \"{{ seed }}\"\n"),
		"V6 -role no_log Jinja":    iv("- name: r\n  no_log: \"{{ hide }}\"\n  command: \"register {{ seed }}\"\n"),
		"V7 -role defaults alt":    iv(nl("x"), "role/defaults/alt.yml", "x: \"{{ seed }}\"\n"),
		"V8 -role loop_var":        iv("- include_tasks: t.yml\n  with_items: [\"{{ seed }}\"]\n  loop_control: {loop_var: y}\n", "role/tasks/t.yml", nl("y")),
		"V9 -role block env":       iv("- block:\n    - name: r\n      no_log: true\n      command: deploy\n  environment: {T: \"{{ seed }}\"}\n"),
	} {
		t.Run(name, func(t *testing.T) { treeLeaks(t, files, nil) })
	}
}

// A Jinja-named include in a role could be any of its task files only
// when it can't leave tasks/ and handlers/; a loop over literal files is
// read item by item; anything else withholds every name. group_by ties
// group_names and groups to what it reads (#2220 rescan 6).
func TestSecretPathsRoleIncludes(t *testing.T) {
	line := secretLine("seed")
	nl := func(v string) string { return "- name: r\n  no_log: true\n  command: \"register {{ " + v + " }}\"\n" }
	c := map[string]string{"roles/c/defaults/main.yml": "seed: ZZS1\n", "roles/c/tasks/main.yml": line, "roles/a/tasks/main.yml": nl("x")}
	with := func(site string, extra ...string) playCase {
		m := maps.Clone(c)
		for i := 0; i+1 < len(extra); i += 2 {
			m[extra[i]] = extra[i+1]
		}
		return playCase{site: site, files: m}
	}
	H := "- hosts: all\n"
	for name, tc := range map[string]playCase{
		"C1 Jinja include to files":  with(H+"  roles: [c, r]\n", "roles/r/tasks/main.yml", "- include_tasks: \"../files/{{ ansible_os_family }}.yml\"\n", "roles/r/files/Debian.yml", nl("seed")),
		"C2 role_path include":       with(H+"  roles: [c, r]\n", "roles/r/tasks/main.yml", "- include_tasks: \"{{ role_path }}/files/x.yml\"\n", "roles/r/files/x.yml", nl("seed")),
		"C3 Jinja include handlers":  with(H+"  roles: [c, r]\n", "roles/r/tasks/main.yml", "- include_tasks: \"../handlers/{{ h }}.yml\"\n", "roles/r/handlers/extra.yml", nl("seed")),
		"C4 Jinja include odd ext":   with(H+"  roles: [c, r]\n", "roles/r/tasks/main.yml", "- include_tasks: \"{{ n }}.tasks\"\n", "roles/r/tasks/x.tasks", nl("seed")),
		"C5 Jinja include dup keys":  with(H+"  roles: [c, r]\n", "roles/r/tasks/main.yml", "- include_tasks: \"{{ n }}.yml\"\n", "roles/r/tasks/x.yml", "- name: r\n  no_log: true\n  command: \"register {{ seed }}\"\n  tags: a\n  tags: b\n"),
		"C5b main dup keys":          with(H+"  roles: [c, r]\n", "roles/r/tasks/main.yml", "- name: r\n  no_log: true\n  command: \"register {{ seed }}\"\n  tags: a\n  tags: b\n"),
		"C5c play include dup keys":  with(H+"  roles: [c]\n  tasks:\n    - include_tasks: t.yml\n", "t.yml", "- name: r\n  no_log: true\n  command: \"register {{ seed }}\"\n  tags: a\n  tags: b\n"),
		"C6 Jinja include vars":      with(H+"  roles: [c, r]\n", "roles/r/tasks/main.yml", "- include_tasks: \"{{ n }}.yml\"\n  vars: {x: \"{{ seed }}\"}\n", "roles/r/tasks/o.yml", nl("x")),
		"C7 Jinja include playbook":  with(H+"  roles: [c, r]\n", "roles/r/tasks/main.yml", "- include_tasks: \"{{ playbook_dir }}/t.yml\"\n", "t.yml", nl("seed")),
		"C8 Jinja include loop item": with(H+"  roles: [c, r]\n", "roles/r/tasks/main.yml", "- include_tasks: \"{{ item }}\"\n  loop: [../files/x.yml]\n", "roles/r/files/x.yml", nl("seed")),
		"A1 action map set_fact":     with(H + "  roles: [c, a]\n  pre_tasks:\n    - action: {module: set_fact, x: \"{{ seed }}\"}\n"),
		"A2 local_action set_fact":   with(H + "  roles: [c, a]\n  pre_tasks:\n    - local_action: set_fact x={{ seed }}\n"),
		"A3 legacy set_fact":         with(H + "  roles: [c, a]\n  pre_tasks:\n    - ansible.legacy.set_fact: {x: \"{{ seed }}\"}\n"),
		"A4 set_fact nested":         with(H + "  roles: [c, a]\n  pre_tasks:\n    - set_fact:\n        x: {k: \"{{ seed }}\"}\n"),
		"A5 group_by":                with(H + "  roles: [c]\n  tasks:\n    - group_by: {key: \"g_{{ seed }}\"}\n" + "    - name: r\n      no_log: true\n      command: \"register {{ group_names }}\"\n"),
		"B1 secret name tmpl src":    with(H+"  vars: {code: ZZS1}\n  roles: [r]\n  tasks:\n    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ code }}\"}\n", "roles/r/defaults/main.yml", "db_password: \"{{ code }}\"\n", "roles/r/tasks/main.yml", "- template: {src: \"{{ db_password }}\", dest: /etc/t}\n", "roles/r/templates/ZZS1", "x\n"),
		"B2 secret name number":      with(H+"  roles: [r]\n", "roles/r/defaults/main.yml", "db_password: 99117733\n", "roles/r/tasks/main.yml", nl("db_password")+"- name: l\n  lineinfile: {path: /etc/x, line: \"pw={{ db_password }}\"}\n"),
		"C9 literal loop in tasks":   with(H+"  roles: [c, r]\n", "roles/r/tasks/main.yml", "- include_tasks: \"{{ item }}\"\n  loop: [x.yml]\n", "roles/r/tasks/x.yml", nl("seed")),
	} {
		t.Run(name, func(t *testing.T) {
			playLeaks(t, tc)
		})
	}
	t.Run("B2 number", func(t *testing.T) {
		dir := writeRole(t, map[string]string{"site.yml": H + "  roles: [r]\n", "roles/r/defaults/main.yml": "db_password: 99117733\n",
			"roles/r/tasks/main.yml": nl("db_password") + "- name: l\n  lineinfile: {path: /etc/x, line: \"pw={{ db_password }}\"}\n"})
		res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Roles: true})
		if err != nil {
			t.Fatal(err)
		}
		leaks(t, res, "99117733")
	})
	iv := func(task string, extra ...string) map[string]string {
		m := map[string]string{"role/defaults/main.yml": "seed: ZZS1\n", "role/tasks/main.yml": task + line}
		for i := 0; i+1 < len(extra); i += 2 {
			m[extra[i]] = extra[i+1]
		}
		return m
	}
	for name, files := range map[string]map[string]string{
		"RC1 -role Jinja include files": iv("- include_tasks: \"../files/{{ ansible_os_family }}.yml\"\n", "role/files/Debian.yml", nl("seed")),
		"RC2 -role role_path include":   iv("- include_tasks: \"{{ role_path }}/files/x.yml\"\n", "role/files/x.yml", nl("seed")),
		"RC5 -role main dup keys":       iv("- name: r\n  no_log: true\n  command: \"register {{ seed }}\"\n  tags: a\n  tags: b\n"),
	} {
		t.Run(name, func(t *testing.T) { treeLeaks(t, files, nil) })
	}
}

// A Jinja include name in a role resolves to its task files only when
// every {{ }} holds a bare variable, none path-like, the loop variable,
// or one whose known value is a path or Jinja (#2220 rescan 7).
func TestSecretPathsIncludeAllowList(t *testing.T) {
	line := secretLine("seed")
	nl := func(v string) string { return "- name: r\n  no_log: true\n  command: \"register {{ " + v + " }}\"\n" }
	c := map[string]string{"roles/c/defaults/main.yml": "seed: ZZS1\n", "roles/c/tasks/main.yml": line}
	rr := func(task string, extra ...string) playCase {
		m := map[string]string{"roles/r/tasks/main.yml": task, "roles/r/files/x.yml": nl("seed"), "roles/r/files/Debian.yml": nl("seed"), "roles/r/tasks/ok.yml": "- debug: {msg: hi}\n"}
		maps.Copy(m, c)
		for i := 0; i+1 < len(extra); i += 2 {
			m[extra[i]] = extra[i+1]
		}
		return playCase{site: "- hosts: all\n  roles: [c, r]\n", files: m}
	}
	for name, tc := range map[string]playCase{
		"F1 literal concat":      rr("- include_tasks: \"{{ '../files/' ~ ansible_os_family ~ '.yml' }}\"\n"),
		"F1b default literal":    rr("- include_tasks: \"{{ f | default('../files/x.yml') }}\"\n"),
		"F1c join slash":         rr("- include_tasks: \"{{ ['..', 'files', 'x.yml'] | join('/') }}\"\n"),
		"F1d path_join":          rr("- include_tasks: \"{{ ['..', 'files', 'x.yml'] | path_join }}\"\n"),
		"F1e ternary literal":    rr("- include_tasks: \"{{ (ansible_os_family == 'Debian') | ternary('../files/x.yml', 'ok.yml') }}\"\n"),
		"F1f if literal":         rr("- include_tasks: \"{% if a %}ok.yml{% else %}{{ '../files/x.yml' }}{% endif %}\"\n"),
		"F1g files prefix":       rr("- include_tasks: \"{{ 'files/x' }}.yml\"\n", "roles/r/tasks/files/x.yml", "- debug: {msg: hi}\n"),
		"F2 value default":       rr("- include_tasks: \"{{ my_tasks }}\"\n", "roles/r/defaults/main.yml", "my_tasks: ../files/x.yml\n"),
		"F2b value task vars":    rr("- include_tasks: \"{{ my_tasks }}\"\n  vars: {my_tasks: ../files/x.yml}\n"),
		"F3 first_found params":  rr("- include_tasks: \"{{ lookup('first_found', params) }}\"\n  vars:\n    params: {files: [x.yml], paths: [../files]}\n"),
		"F3b first_found inline": rr("- include_tasks: \"{{ lookup('first_found', ['../files/x.yml']) }}\"\n"),
		"F4 with_first_found":    rr("- include_tasks: \"{{ item }}\"\n  with_first_found: [../files/x.yml]\n"),
		"F5 dirname filter":      rr("- include_tasks: \"{{ role_path | dirname }}x.yml\"\n"),
		"F5b magic paths":        rr("- include_tasks: \"{{ ansible_parent_role_paths | first }}x.yml\"\n"),
		"F6 loop item files":     rr("- include_tasks: \"{{ item }}\"\n  loop: [ok.yml, ../files/x.yml]\n"),
		"F6b loop item abs":      rr("- include_tasks: \"{{ item }}\"\n  loop: [/etc/x.yml]\n"),
		"F6c loop item suffix":   rr("- include_tasks: \"{{ item }}.yml\"\n  loop: [../files/x]\n"),
		"F6d with_items nested":  rr("- include_tasks: \"{{ item }}\"\n  with_items:\n    - [../files/x.yml]\n"),
		"F7 space in Jinja":      rr("- include_tasks: \"{{ 'ok.yml' if a else '../files/x.yml' }}\"\n"),
		"F7b free form kv":       rr("- include: \"{{ 'ok.yml' if a else '../files/x.yml' }} y=1\"\n"),
		"F8 file key literal":    rr("- include_tasks: {file: \"{{ '../files/x.yml' }}\"}\n"),
		"value in play vars":     {site: "- hosts: all\n  vars: {my_tasks: ../files/x.yml}\n  roles: [c, r]\n", files: rr("- include_tasks: \"{{ my_tasks }}\"\n").files},
		"value in inventory":     {site: "- hosts: all\n  roles: [c, r]\n", files: rr("- include_tasks: \"{{ my_tasks }}\"\n").files, inv: "all:\n  hosts:\n    h1: {my_tasks: ../files/x.yml}\n"},
	} {
		t.Run(name, func(t *testing.T) { playLeaks(t, tc) })
	}
	t.Run("RF1 -role literal concat", func(t *testing.T) {
		treeLeaks(t, map[string]string{"role/defaults/main.yml": "seed: ZZS1\n", "role/tasks/main.yml": "- include_tasks: \"{{ '../files/' ~ ansible_os_family ~ '.yml' }}\"\n" + line, "role/files/Debian.yml": nl("seed")}, nil)
	})
	t.Run("-role value in defaults", func(t *testing.T) {
		treeLeaks(t, map[string]string{"role/defaults/main.yml": "seed: ZZS1\nmy_tasks: ../files/x.yml\n", "role/tasks/main.yml": "- include_tasks: \"{{ my_tasks }}\"\n" + line, "role/files/x.yml": nl("seed")}, nil)
	})
}

// An include named with Jinja, in a role or a play, withholds every name:
// its value can come from anywhere, and a bare name can be a file at the
// role's root or beside the playbook. A literal loop over files in
// tasks/ or handlers/ is still read item by item, unless one is shadowed
// there too (#2220 rescan 8).
func TestSecretPathsJinjaIncludes(t *testing.T) {
	line := secretLine("seed")
	nl := func(v string) string { return "- name: r\n  no_log: true\n  command: \"register {{ " + v + " }}\"\n" }
	c := map[string]string{"roles/c/defaults/main.yml": "seed: ZZS1\n", "roles/c/tasks/main.yml": line}
	rs := func(site, task string, extra ...string) playCase {
		m := map[string]string{"roles/r/tasks/main.yml": task, "roles/r/files/x.yml": nl("seed"), "roles/r/tasks/ok.yml": "- debug: {msg: hi}\n"}
		maps.Copy(m, c)
		for i := 0; i+1 < len(extra); i += 2 {
			m[extra[i]] = extra[i+1]
		}
		return playCase{site: site, files: m}
	}
	S := "- hosts: all\n  roles: [c, r]\n"
	inc := "- include_tasks: \"{{ my_tasks }}\"\n"
	for name, tc := range map[string]playCase{
		"P1 trim markers":        rs(S, "- include_tasks: \"{{- my_tasks -}}\"\n", "roles/r/defaults/main.yml", "my_tasks: ../files/x.yml\n"),
		"P2 comment":             rs(S, "- include_tasks: \"{# c #}{{ my_tasks }}\"\n", "roles/r/defaults/main.yml", "my_tasks: ../files/x.yml\n"),
		"P3 adjacency":           rs(S, "- include_tasks: \"{{ a }}{{ b }}\"\n", "roles/r/defaults/main.yml", "a: \"..\"\nb: /files/x.yml\n"),
		"P4 subscript":           rs(S, "- include_tasks: \"{{ cfg['t'] }}\"\n", "roles/r/defaults/main.yml", "cfg: {t: ../files/x.yml}\n"),
		"P5 field":               rs(S, "- include_tasks: \"{{ cfg.t }}\"\n", "roles/r/defaults/main.yml", "cfg: {t: ../files/x.yml}\n"),
		"P6 newline in braces":   rs(S, "- include_tasks: \"{{\\n my_tasks \\n}}\"\n", "roles/r/defaults/main.yml", "my_tasks: ../files/x.yml\n"),
		"G1 group_vars value":    rs(S, inc, "group_vars/all.yml", "my_tasks: ../files/x.yml\n"),
		"G1b host_vars value":    rs(S, inc, "host_vars/h1.yml", "my_tasks: ../files/x.yml\n"),
		"G2 outer loop_var":      rs(S, "- include_tasks: outer.yml\n  loop: [../files/x.yml]\n  loop_control: {loop_var: f}\n", "roles/r/tasks/outer.yml", "- include_tasks: \"{{ f }}\"\n"),
		"G2b include_role loop":  rs("- hosts: all\n  roles: [c]\n  tasks:\n    - include_role: {name: r}\n      loop: [../files/x.yml]\n      loop_control: {loop_var: f}\n", "- include_tasks: \"{{ f }}\"\n"),
		"G4 vars_prompt default": rs("- hosts: all\n  vars_prompt:\n    - {name: my_tasks, default: ../files/x.yml}\n  roles: [c, r]\n", inc),
		"G5 role param":          rs("- hosts: all\n  roles:\n    - c\n    - {role: r, my_tasks: ../files/x.yml}\n", inc),
		"G5b include_role vars":  rs("- hosts: all\n  roles: [c]\n  tasks:\n    - include_role: {name: r}\n      vars: {my_tasks: ../files/x.yml}\n", inc),
		"G5c play vars":          rs("- hosts: all\n  vars: {my_tasks: ../files/x.yml}\n  roles: [c, r]\n", inc),
		"G5d vars_files":         rs("- hosts: all\n  vars_files: [vf.yml]\n  roles: [c, r]\n", inc, "vf.yml", "my_tasks: ../files/x.yml\n"),
		"G5e other role default": rs("- hosts: all\n  roles: [c, o, r]\n", inc, "roles/o/defaults/main.yml", "my_tasks: ../files/x.yml\n", "roles/o/tasks/main.yml", ""),
		"G5f meta dep param":     rs("- hosts: all\n  roles: [c, o]\n", inc, "roles/o/meta/main.yml", "dependencies:\n  - {role: r, my_tasks: ../files/x.yml}\n", "roles/o/tasks/main.yml", ""),
		"G6 set_fact kv":         rs(S, "- set_fact: my_tasks=../files/x.yml\n"+inc),
		"G6b set_fact play":      rs("- hosts: all\n  pre_tasks:\n    - set_fact: {my_tasks: ../files/x.yml}\n  roles: [c, r]\n", inc),
		"G6c add_host":           rs("- hosts: all\n  pre_tasks:\n    - add_host: {name: \"{{ inventory_hostname }}\", my_tasks: ../files/x.yml}\n  roles: [c, r]\n", inc),
		"G6d register":           rs(S, "- command: echo ../files/x.yml\n  register: o\n- include_tasks: \"{{ o.stdout }}\"\n"),
		"G6e set_fact args":      rs(S, "- set_fact:\n  args: {my_tasks: ../files/x.yml}\n"+inc),
		"G6f action set_fact":    rs(S, "- action: set_fact my_tasks=../files/x.yml\n"+inc),
		"G7 alias value":         rs(S, inc, "roles/r/defaults/main.yml", "p: &p ../files/x.yml\nmy_tasks: *p\n"),
		"G7b iv file value":      rs(S, "- include_vars: o.yml\n"+inc, "roles/r/vars/o.yml", "my_tasks: ../files/x.yml\n"),
		"G7c defaults alt":       rs(S, inc, "roles/r/defaults/alt.yml", "my_tasks: ../files/x.yml\n"),
		"G7d inventory":          {site: S, inv: "all:\n  hosts:\n    h1: {my_tasks: ../files/x.yml}\n", files: rs(S, inc).files},
		"G8 bare name role root": rs(S, inc, "roles/r/defaults/main.yml", "my_tasks: y.yml\n", "roles/r/y.yml", nl("seed")),
		"G8b bare name playbook": rs(S, inc, "roles/r/defaults/main.yml", "my_tasks: y.yml\n", "y.yml", nl("seed")),
		"G8c family role root":   rs(S, "- include_tasks: \"{{ ansible_os_family }}.yml\"\n", "roles/r/Debian.yml", nl("seed")),
		"G8d family playbook":    rs(S, "- include_tasks: \"{{ ansible_os_family }}.yml\"\n", "Debian.yml", nl("seed")),
		"G8e literal role root":  rs(S, "- include_tasks: y.yml\n", "roles/r/y.yml", nl("seed")),
	} {
		t.Run(name, func(t *testing.T) { playLeaks(t, tc) })
	}
	t.Run("-role family at root", func(t *testing.T) {
		treeLeaks(t, map[string]string{"role/defaults/main.yml": "seed: ZZS1\n", "role/tasks/main.yml": "- include_tasks: \"{{ ansible_os_family }}.yml\"\n" + line, "role/Debian.yml": nl("seed")}, nil)
	})
}

// A literal include in a role is every file its exact name could be:
// beside the including file, in tasks/, at the role's root, and beside
// the playbook or in its tasks/, each walked. Under -role, where the
// playbook isn't known, one not in the role's tasks/ withholds every
// name (#2220 rescan 9).
func TestSecretPathsIncludeCandidates(t *testing.T) {
	line := secretLine("seed")
	nl := func(v string) string { return "- name: r\n  no_log: true\n  command: \"register {{ " + v + " }}\"\n" }
	ok := "- debug: {msg: hi}\n"
	c := map[string]string{"roles/c/defaults/main.yml": "seed: ZZS1\n", "roles/c/tasks/main.yml": line}
	rs := func(site string, extra ...string) playCase {
		m := maps.Clone(c)
		for i := 0; i+1 < len(extra); i += 2 {
			m[extra[i]] = extra[i+1]
		}
		return playCase{site: site, files: m}
	}
	S := "- hosts: all\n  roles: [c, r]\n"
	sub := []string{"roles/r/tasks/main.yml", "- include_tasks: sub/a.yml\n", "roles/r/tasks/sub/a.yml", "- include_tasks: b.yml\n", "roles/r/tasks/sub/b.yml", ok}
	for name, tc := range map[string]playCase{
		"E9h sibling vs playbook tasks": rs(S, append(sub, "tasks/b.yml", nl("seed"))...),
		"E9e sibling vs playbook root":  rs(S, append(sub, "b.yml", nl("seed"))...),
		"E9f sibling vs role root":      rs(S, append(sub, "roles/r/b.yml", nl("seed"))...),
		"E9i loop sibling vs pb tasks":  rs(S, "roles/r/tasks/main.yml", "- include_tasks: sub/a.yml\n", "roles/r/tasks/sub/a.yml", "- include_tasks: \"{{ item }}\"\n  loop: [b.yml]\n", "roles/r/tasks/sub/b.yml", ok, "tasks/b.yml", nl("seed")),
		"E9j import sibling":            rs(S, "roles/r/tasks/main.yml", "- import_tasks: sub/a.yml\n", "roles/r/tasks/sub/a.yml", "- import_tasks: b.yml\n", "roles/r/tasks/sub/b.yml", ok, "tasks/b.yml", nl("seed")),
		"E9k handlers sibling":          rs(S, "roles/r/tasks/main.yml", "", "roles/r/handlers/main.yml", "- name: h\n  include_tasks: h2.yml\n", "roles/r/handlers/h2.yml", ok, "tasks/h2.yml", nl("seed")),
		"E2 noext vs playbook tasks":    rs(S, "roles/r/tasks/main.yml", "- include_tasks: b\n", "roles/r/tasks/b.yml", ok, "tasks/b", nl("seed")),
		"E2d noext vs playbook root":    rs(S, "roles/r/tasks/main.yml", "- include_tasks: b\n", "roles/r/tasks/b.yml", ok, "b", nl("seed")),
		"E2c only playbook tasks":       rs(S, "roles/r/tasks/main.yml", "- include_tasks: y.yml\n", "tasks/y.yml", nl("seed")),
		"E11 play nested x":             rs("- hosts: all\n  roles: [c]\n  tasks:\n    - include_tasks: x/a.yml\n", "x/a.yml", "- include_tasks: c.yml\n", "c.yml", ok, "x/c.yml", nl("seed")),
		"E11b play nested xy":           rs("- hosts: all\n  roles: [c]\n  tasks:\n    - include_tasks: x/a.yml\n", "x/a.yml", "- include_tasks: y/b.yml\n", "x/y/b.yml", "- include_tasks: c.yml\n", "c.yml", ok, "x/y/c.yml", nl("seed")),
		"E12 imported playbook dir":     rs("- import_playbook: plays/p2.yml\n- hosts: all\n  roles: [c]\n", "plays/p2.yml", "- hosts: all\n  roles: [c]\n  tasks:\n    - include_tasks: t.yml\n", "plays/t.yml", nl("seed"), "t.yml", ok),
	} {
		t.Run(name, func(t *testing.T) { playLeaks(t, tc) })
	}
	role := func(task string, extra ...string) map[string]string {
		m := map[string]string{"role/defaults/main.yml": "seed: ZZS1\n", "role/tasks/main.yml": task + line}
		for i := 0; i+1 < len(extra); i += 2 {
			m[extra[i]] = extra[i+1]
		}
		return m
	}
	for name, files := range map[string]map[string]string{
		"-role sibling only": role("- include_tasks: sub/a.yml\n", "role/tasks/sub/a.yml", "- include_tasks: b.yml\n", "role/tasks/sub/b.yml", ok),
		"-role root only":    role("- include_tasks: y.yml\n", "role/y.yml", nl("seed")),
		"-role no extension": role("- include_tasks: b\n", "role/tasks/b.yml", ok),
	} {
		t.Run(name, func(t *testing.T) { treeLeaks(t, files, nil) })
	}
	// One in the role's tasks/ is trusted under -role: a plain default
	// stays.
	res, err := ConvertRole(writeRole(t, map[string]string{"defaults/main.yml": "flag: \"on\"\n", "tasks/y.yml": ok,
		"tasks/main.yml": "- include_tasks: y.yml\n- name: l\n  file: {path: \"/opt/{{ flag }}\", state: directory}\n"}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.Files["README.md"]), "`flag` | `\"on\"`") {
		t.Errorf("flag lost its default:\n%s", res.Files["README.md"])
	}
}

// An include inside a role, in a play as under -role, is trusted only as
// the role's own tasks/<name>: anything else could be a file in the
// directory Ansible runs from, which the converter can't know, so every
// name is withheld (#2220 rescan 10).
func TestSecretPathsRoleIncludeTasksOnly(t *testing.T) {
	line := secretLine("seed")
	nl := func(v string) string { return "- name: r\n  no_log: true\n  command: \"register {{ " + v + " }}\"\n" }
	ok := "- debug: {msg: hi}\n"
	mk := func(site string, kv ...string) playCase {
		m := map[string]string{}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return playCase{site: site, files: m}
	}
	imp := "- import_playbook: plays/p2.yml\n"
	p2 := "- hosts: all\n  roles: [c, r]\n"
	base := []string{"plays/p2.yml", p2, "plays/roles/c/defaults/main.yml", "seed: ZZS1\n", "plays/roles/c/tasks/main.yml", line,
		"plays/roles/r/tasks/main.yml", "- include_tasks: sub/a.yml\n", "plays/roles/r/tasks/sub/a.yml", "- include_tasks: b.yml\n", "plays/roles/r/tasks/sub/b.yml", ok}
	top := []string{"roles/c/defaults/main.yml", "seed: ZZS1\n", "roles/c/tasks/main.yml", line,
		"roles/r/tasks/main.yml", "- include_tasks: sub/a.yml\n", "roles/r/tasks/sub/a.yml", "- include_tasks: b.yml\n", "roles/r/tasks/sub/b.yml", ok}
	S := "- hosts: all\n  roles: [c, r]\n"
	for name, tc := range map[string]playCase{
		"Z2 imported, top tasks":          mk(imp, append(base, "tasks/b.yml", nl("seed"))...),
		"Z2c imported, plays tasks":       mk(imp, append(base, "plays/tasks/b.yml", nl("seed"))...),
		"Z2d imported, plays root":        mk(imp, append(base, "plays/b.yml", nl("seed"))...),
		"Z3 tasks_from nested":            mk("- hosts: all\n  roles: [c]\n  tasks:\n    - include_role: {name: r, tasks_from: sub/a.yml}\n", append(top, "tasks/b.yml", nl("seed"))...),
		"Z5 pb tasks link":                mk(S, append(top, "tasks/b.yml", "- [unclosed\n")...),
		"Z6 loop item pb tasks":           mk(S, "roles/c/defaults/main.yml", "seed: ZZS1\n", "roles/c/tasks/main.yml", line, "roles/r/tasks/main.yml", "- include_tasks: sub/a.yml\n", "roles/r/tasks/sub/a.yml", "- include_tasks: \"{{ item }}\"\n  loop: [b.yml]\n", "roles/r/tasks/sub/b.yml", ok, "tasks/b.yml", nl("seed")),
		"Z7 pb tasks nested include":      mk(S, append(top, "tasks/b.yml", "- include_tasks: deep.yml\n", "tasks/deep.yml", nl("seed"))...),
		"Z8 role root nested include":     mk(S, append(top, "roles/r/b.yml", "- include_tasks: deep.yml\n", "roles/r/deep.yml", nl("seed"))...),
		"Z9 noext exact":                  mk(S, "roles/c/defaults/main.yml", "seed: ZZS1\n", "roles/c/tasks/main.yml", line, "roles/r/tasks/main.yml", "- include_tasks: b\n", "roles/r/tasks/b.yml", ok, "tasks/b", nl("seed")),
		"handlers include, handlers file": mk(S, "roles/c/defaults/main.yml", "seed: ZZS1\n", "roles/c/tasks/main.yml", line, "roles/r/tasks/main.yml", "", "roles/r/handlers/main.yml", "- name: h\n  include_tasks: h2.yml\n", "roles/r/handlers/h2.yml", ok, "tasks/h2.yml", nl("seed")),
	} {
		t.Run(name, func(t *testing.T) { playLeaks(t, tc) })
	}
	t.Run("RZ1 -role sibling only", func(t *testing.T) {
		treeLeaks(t, map[string]string{"role/defaults/main.yml": "seed: ZZS1\n", "role/tasks/main.yml": "- include_tasks: sub/a.yml\n" + line, "role/tasks/sub/a.yml": "- include_tasks: b.yml\n", "role/tasks/sub/b.yml": ok}, nil)
	})
}

// rescan13 is a role, or a playbook, whose secret ZZS1 a no_log task reads
// in a way the scan missed (#2220 rescan 13).
func rescan13(kv ...string) map[string]string {
	m := map[string]string{"role/defaults/main.yml": "seed: ZZS1\n"}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return m
}

// A static import in a file another include reached, in a role or a
// play, or one named from ~, can be a file the converter can't see, so it
// withholds every name; so does a role whose first directory where
// Ansible looks has no tasks/ (#2220 rescan 13).
func TestSecretPathsNestedImports(t *testing.T) {
	ok := "- debug: {msg: hi}\n"
	for name, files := range map[string]map[string]string{
		"nested import":     rescan13("role/tasks/main.yml", "- import_tasks: c.yml\n", "role/tasks/c.yml", "- import_tasks: d.yml\n  no_log: true\n", "role/tasks/d.yml", ok),
		"sub nested import": rescan13("role/tasks/main.yml", "- import_tasks: sub/a.yml\n", "role/tasks/sub/a.yml", "- import_tasks: b.yml\n  no_log: true\n", "role/tasks/b.yml", ok),
		"tilde import":      rescan13("role/tasks/main.yml", "- import_tasks: ~/x.yml\n  no_log: true\n", "role/tasks/~/x.yml", ok),
	} {
		t.Run(name, func(t *testing.T) { treeLeaks(t, files, nil) })
	}
	sink := "    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ pv }}\"}\n"
	play := func(task string) string { return "- hosts: all\n  vars: {pv: ZZS1}\n  tasks:\n" + task + sink }
	for name, tc := range map[string]playCase{
		"play nested import": {site: play("    - import_tasks: sub/a.yml\n"), files: map[string]string{"sub/a.yml": "- import_tasks: b.yml\n  no_log: true\n", "b.yml": ok}},
		"play tilde import":  {site: play("    - import_tasks: ~/x.yml\n"), files: map[string]string{"~/x.yml": ok}},
		"role dir without tasks": {site: "- hosts: all\n  vars: {pv: ZZS1}\n  roles: [x]\n  tasks:\n" + sink, files: map[string]string{
			"roles/x/meta/main.yml": "dependencies: [evil]\n", "roles/evil/tasks/main.yml": "- debug: {msg: \"{{ pv }}\"}\n  no_log: true\n", "x/tasks/main.yml": ok}},
	} {
		t.Run(name, func(t *testing.T) { playLeaks(t, tc) })
	}
}

// A no_log task's free-form debug or assert, by action: and local_action:
// too, and a lookup called by another name, read their names (#2220
// rescan 13).
func TestSecretPathsFreeFormNoLog(t *testing.T) {
	for name, task := range map[string]string{
		"action debug":       "- action: debug var=seed\n",
		"local_action debug": "- local_action: debug var=seed\n",
		"assert that":        "- assert: that=\"seed == 1\"\n",
		"(lookup)":           "- debug:\n    msg: \"{{ (lookup)('va' ~ 'rs', 'se' ~ 'ed') }}\"\n",
		"set lookup":         "- debug:\n    msg: \"{% set l = lookup %}{{ l('va' ~ 'rs', 'se' ~ 'ed') }}\"\n",
		"[lookup][0]":        "- debug:\n    msg: \"{{ [lookup][0]('va' ~ 'rs', 'se' ~ 'ed') }}\"\n",
		"(query)":            "- debug:\n    msg: \"{{ (query)('va' ~ 'rs', 'se' ~ 'ed') }}\"\n",
		"lookup default":     "- debug:\n    msg: \"{{ lookup('vars', 'a', default=(lookup)('va'~'rs', 'se'~'ed')) }}\"\n",
	} {
		t.Run(name, func(t *testing.T) { treeLeaks(t, rescan13("role/tasks/main.yml", task+"  no_log: true\n"), nil) })
	}
	sink := "    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ pv }}\"}\n"
	for name, task := range map[string]string{
		"play action debug": "    - action: debug var=pv\n",
		"play assert":       "    - assert: that=\"pv != ''\"\n",
		"play (lookup)":     "    - debug:\n        msg: \"{{ (lookup)('va' ~ 'rs', 'p' ~ 'v') }}\"\n",
	} {
		t.Run(name, func(t *testing.T) {
			playLeaks(t, playCase{site: "- hosts: all\n  vars: {pv: ZZS1}\n  tasks:\n" + sink + task + "      no_log: true\n"})
		})
	}
}

// The walker trusts only shapes on its allow-list: an include named with
// a space, given in more than one place or by a YAML merge, a with_ or
// lookup plugin that could read a variable or template, a literal with a
// backslash, collections and a collection's role, and a meta dependency
// looked for beside a role outside roles/, all withhold every name
// (#2220 rescan 14).
func TestSecretPathsAllowList(t *testing.T) {
	ok := "- debug: {msg: hi}\n"
	for name, files := range map[string]map[string]string{
		"space raw":         rescan13("role/tasks/main.yml", "- include_tasks: \"in.yml x\"\n", "role/tasks/in.yml", ok),
		"space file":        rescan13("role/tasks/main.yml", "- include_tasks:\n    file: \"in.yml x\"\n", "role/tasks/in.yml", ok),
		"import space":      rescan13("role/tasks/main.yml", "- import_tasks: \"in.yml x\"\n", "role/tasks/in.yml", ok),
		"raw plus args":     rescan13("role/tasks/main.yml", "- include_tasks: evil.yml\n  args:\n    file: in.yml\n", "role/tasks/in.yml", ok),
		"raw plus kv":       rescan13("role/tasks/main.yml", "- include_tasks: evil.yml file=in.yml\n", "role/tasks/in.yml", ok),
		"map plus args":     rescan13("role/tasks/main.yml", "- include_tasks:\n    file: evil.yml\n  args:\n    file: in.yml\n", "role/tasks/in.yml", ok),
		"merge":             rescan13("role/tasks/main.yml", "- name: a\n  debug:\n    msg: hi\n  vars:\n    m: &m\n      include_tasks: evil.yml\n- <<: *m\n"),
		"break_when":        rescan13("role/tasks/main.yml", "- debug:\n    msg: x\n  loop: [1, 2]\n  loop_control:\n    break_when:\n      - seed == \"q\"\n  no_log: true\n"),
		"with_template":     rescan13("role/tasks/main.yml", "- debug:\n    msg: \"{{ item }}\"\n  with_template: t.j2\n  no_log: true\n", "role/templates/t.j2", "{{ seed }}\n"),
		"with_vars":         rescan13("role/tasks/main.yml", "- debug:\n    msg: \"{{ item }}\"\n  with_vars: \"{{ names }}\"\n  no_log: true\n", "role/vars/main.yml", "names: [seed]\n"),
		"legacy template":   rescan13("role/tasks/main.yml", "- debug:\n    msg: \"{{ lookup('ansible.legacy.template', 't.j2') }}\"\n  no_log: true\n", "role/templates/t.j2", "{{ seed }}\n"),
		"escaped vars term": rescan13("role/tasks/main.yml", "- debug:\n    msg: >-\n      {{ lookup('vars', 'se\\x65d') }}\n  no_log: true\n"),
	} {
		t.Run(name, func(t *testing.T) { treeLeaks(t, files, nil) })
	}
	sink := "    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ pv }}\"}\n"
	evil := "- debug: {msg: \"{{ pv }}\"}\n  no_log: true\n"
	play := func(head, task string, kv ...string) playCase {
		m := map[string]string{"roles/benign/tasks/main.yml": ok, "roles/evil/tasks/main.yml": evil}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return playCase{site: "- hosts: all\n  vars: {pv: ZZS1}\n" + head + "  tasks:\n" + sink + task, files: m}
	}
	for name, tc := range map[string]playCase{
		"play space":         play("", "    - include_tasks: \"in.yml x\"\n", "in.yml", ok, "in.yml x", evil),
		"play raw plus args": play("", "    - include_tasks: evil.yml\n      args:\n        file: in.yml\n", "in.yml", ok),
		"play map plus args": play("", "    - include_tasks:\n        file: evil.yml\n      args:\n        file: in.yml\n", "in.yml", ok),
		"play merge":         play("", "    - name: a\n      debug:\n        msg: hi\n      vars:\n        m: &m\n          include_tasks: evil.yml\n    - <<: *m\n", "evil.yml", evil),
		"include_role args":  play("", "    - include_role:\n        name: evil\n      args:\n        name: benign\n"),
		"include_role kv":    play("", "    - include_role: name=evil\n      args:\n        name: benign\n"),
		"collections":        play("  collections: [my.coll]\n  roles: [benign]\n", ""),
		"fqcn role":          play("  roles: [my.coll.benign]\n", "", "roles/my.coll.benign/tasks/main.yml", ok),
		"dep beside role":    play("  roles: [sub/r]\n", "", "sub/r/tasks/main.yml", ok, "sub/r/meta/main.yml", "dependencies: [d]\n", "sub/d/tasks/main.yml", "- debug: {msg: \"{{ pv }}\"}\n  no_log: true\n", "d/tasks/main.yml", ok),
	} {
		t.Run(name, func(t *testing.T) { playLeaks(t, tc) })
	}
}

// no_log anywhere in what the converter can reach, in any case and any
// file, an ansible.cfg above it or ANSIBLE_NO_LOG, withholds every default,
// whatever shape the task that reads it has (#2220 rescan 15).
func TestSecretPathsNoLogGate(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	tmpl := []string{"role/templates/t.j2", "{{ seed }}\n"}
	for name, files := range map[string]map[string]string{
		"loop_with":           rescan13(append([]string{"role/tasks/main.yml", "- debug: {msg: \"{{ item }}\"}\n  loop: t.j2\n  loop_with: template\n  no_log: true\n"}, tmpl...)...),
		"include tag":         rescan13(append([]string{"role/tasks/main.yml", "- debug: {msg: \"{% include 't.j2' %}\"}\n  no_log: true\n"}, tmpl...)...),
		"import tag":          rescan13("role/tasks/main.yml", "- debug: {msg: \"{% import 'm.j2' as m with context %}{{ m.f() }}\"}\n  no_log: true\n", "role/templates/m.j2", "{% macro f() %}{{ seed }}{% endmacro %}\n"),
		"star after default":  rescan13("role/tasks/main.yml", "- debug: {msg: \"{{ lookup('vars', 'a', default='', *['se' ~ 'ed']) }}\"}\n  no_log: true\n"),
		"apply merge":         rescan13("role/tasks/main.yml", "- include_tasks:\n    file: in.yml\n    apply:\n      <<:\n        no_log: true\n", "role/tasks/in.yml", "- debug: {msg: \"{{ seed }}\"}\n"),
		"k8s template":        rescan13(append([]string{"role/tasks/main.yml", "- kubernetes.core.k8s: {template: t.j2, state: present}\n  no_log: true\n"}, tmpl...)...),
		"config src":          rescan13(append([]string{"role/tasks/main.yml", "- cisco.ios.ios_config: {src: t.j2}\n  no_log: true\n"}, tmpl...)...),
		"argument spec":       rescan13("role/tasks/main.yml", "- validate_argument_spec:\n    argument_spec:\n      seed: {type: str, choices: [a]}\n  ignore_errors: true\n  no_log: true\n"),
		"failed result":       rescan13("role/tasks/main.yml", "- block:\n    - command: \"false {{ seed }}\"\n  rescue:\n    - debug: {msg: \"{{ ansible_failed_result }}\"}\n      no_log: true\n"),
		"only in a template":  rescan13(append([]string{"role/tasks/main.yml", secretLine("seed")}, "role/templates/t.j2", "# no_log\n")...),
		"only in ansible.cfg": rescan13("role/tasks/main.yml", secretLine("seed"), "ansible.cfg", "[defaults]\nno_log = True\n"),
		"behind a merge":      rescan13("role/tasks/main.yml", "- name: a\n  debug: {msg: hi}\n  vars:\n    m: &m {no_log: true}\n- <<: *m\n  debug: {msg: \"{{ seed }}\"}\n"),
		"uppercase":           rescan13("role/tasks/main.yml", "# NO_LOG\n"+secretLine("seed")),
		// No no_log at all, but an include whose args: merge names its
		// file: the allow-list withholds every name.
		"args merge": rescan13("role/tasks/main.yml", "- include_tasks: in.yml\n  args:\n    <<:\n      file: evil.yml\n", "role/tasks/in.yml", "- debug: {msg: hi}\n"),
	} {
		t.Run(name, func(t *testing.T) { treeLeaks(t, files, nil) })
	}
	play := func(t *testing.T, files map[string]string) Result {
		t.Helper()
		res, err := ConvertWith(filepath.Join(writeRole(t, files), "site.yml"), Options{Roles: true})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	site := "- hosts: all\n  vars: {pv: ZZS1}\n  tasks:\n    - name: l\n      file: {path: \"/opt/pw={{ pv }}\", state: directory}\n"
	t.Run("play ansible.cfg", func(t *testing.T) {
		leaks(t, play(t, map[string]string{"site.yml": site, "ansible.cfg": "[defaults]\nno_log = True\n"}), "ZZS")
	})
	t.Run("play tasks alias", func(t *testing.T) {
		leaks(t, play(t, map[string]string{"site.yml": "- hosts: all\n  vars:\n    pv: ZZS1\n    x: &t\n      - debug: {msg: \"{{ lookup('vars', 'pv') }}\"}\n        no_log: true\n  tasks: *t\n" +
			"  pre_tasks:\n    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ pv }}\"}\n"}), "ZZS")
	})
	t.Run("play roles alias", func(t *testing.T) {
		leaks(t, play(t, map[string]string{"site.yml": "- hosts: all\n  vars:\n    pv: ZZS1\n    x: &r [evil]\n  roles: *r\n  tasks:\n    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ pv }}\"}\n",
			"roles/evil/tasks/main.yml": "- debug: {msg: \"{{ pv }}\"}\n  no_log: true\n"}), "ZZS")
	})
	t.Run("ANSIBLE_NO_LOG", func(t *testing.T) {
		t.Setenv("ANSIBLE_NO_LOG", "1")
		leaks(t, play(t, map[string]string{"site.yml": site}), "ZZS")
		treeLeaks(t, rescan13("role/tasks/main.yml", secretLine("seed")), nil)
	})
	// With no no_log anywhere, a plain default and play var still convert.
	t.Run("none", func(t *testing.T) {
		res, err := ConvertRole(writeRole(t, map[string]string{"defaults/main.yml": "flag: \"on\"\n", "tasks/main.yml": plainLine("flag")}))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(res.Files["README.md"]), "`flag` | `\"on\"`") {
			t.Errorf("flag lost its default:\n%s", res.Files["README.md"])
		}
		if hcl := string(play(t, map[string]string{"site.yml": strings.NewReplacer("ZZS1", "plain", "pw=", "v=").Replace(site)}).HCL); !strings.Contains(hcl, "v=plain") {
			t.Errorf("the play var was withheld:\n%s", hcl)
		}
	})
}

// The no_log gate reads no_log however YAML or JSON spells it, \x, \u
// or a line continuation in a double-quoted key, trips on a
// Vault-encrypted file, which it can't read, and skips only the top
// .git (#2220 rescan 16).
func TestSecretPathsNoLogGateSpellings(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	vault := "$ANSIBLE_VAULT;1.1;AES256\n3132\n"
	keys := map[string]string{
		`\x`:           `"no\x5flog": true`,
		`\u`:           `"no\u005Flog": true`,
		"continuation": "? \"no\\\n    _log\"\n  : true",
	}
	for name, key := range keys {
		t.Run("role "+name, func(t *testing.T) {
			treeLeaks(t, rescan13("role/tasks/main.yml", "- kubernetes.core.k8s: {template: t.j2, state: present}\n  "+key+"\n", "role/templates/t.j2", "{{ seed }}\n"), nil)
		})
	}
	for name, files := range map[string]map[string]string{
		"role json":               rescan13("role/tasks/main.yml", "- include_tasks: x.json\n", "role/tasks/x.json", `[{"kubernetes.core.k8s": {"template": "t.j2"}, "no\u005flog": true}]`, "role/templates/t.j2", "{{ seed }}\n"),
		"role vault":              rescan13("role/tasks/main.yml", "- include_tasks: enc.yml\n"+secretLine("seed"), "role/tasks/enc.yml", vault),
		"role vault main":         rescan13("role/tasks/main.yml", vault),
		"role nested .git":        rescan13("role/tasks/main.yml", secretLine("seed"), "role/files/.git/notes", "no_log\n"),
		"role include not a list": rescan13("role/tasks/main.yml", "- include_tasks: x.yml\n"+secretLine("seed"), "role/tasks/x.yml", "a: 1\n"),
		"role unparseable":        rescan13("role/tasks/main.yml", secretLine("seed"), "role/README", "a: [\n"),
	} {
		t.Run(name, func(t *testing.T) { treeLeaks(t, files, nil) })
	}
	play := func(t *testing.T, files map[string]string) {
		t.Helper()
		res, err := ConvertWith(filepath.Join(writeRole(t, files), "site.yml"), Options{Roles: true})
		if err != nil {
			t.Fatal(err)
		}
		leaks(t, res, "ZZS")
	}
	head := "- hosts: all\n  vars: {pv: ZZS1}\n  tasks:\n    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ pv }}\"}\n"
	for name, key := range keys {
		t.Run("play "+name, func(t *testing.T) {
			play(t, map[string]string{"site.yml": "- hosts: all\n  vars:\n    pv: ZZS1\n    x: &t\n      - debug: {msg: \"{{ lookup('vars', 'pv') }}\"}\n        " +
				strings.ReplaceAll(key, "\n", "\n      ") + "\n  tasks: *t\n  pre_tasks:\n    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ pv }}\"}\n"})
		})
	}
	t.Run("play vault", func(t *testing.T) {
		play(t, map[string]string{"site.yml": head + "    - include_tasks: enc.yml\n", "enc.yml": vault})
	})
	t.Run("play include not a list", func(t *testing.T) {
		play(t, map[string]string{"site.yml": head + "    - include_tasks: x.yml\n", "x.yml": "a: 1\n"})
	})
	t.Run("play nested .git", func(t *testing.T) {
		play(t, map[string]string{"site.yml": head, "roles/.git/tasks/main.yml": "- debug: {msg: \"{{ pv }}\"}\n  no_log: true\n"})
	})
}

// The no_log gate reads every file whole, parses each as YAML whatever its
// name, as Ansible parses any file it includes, matches a \ continuation
// at a CR, NEL, LS or PS line break too, and trips on code or a collection
// in the tree, a !!binary scalar and an apply: built by Jinja (#2220
// rescan 17).
func TestSecretPathsNoLogGateFiles(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	task := func(key string) string {
		return "- debug:\n    msg: \"{{ lookup('vars', 'a', default='', *['se' ~ 'ed']) }}\"\n  ? " + key + "\n  : true\n"
	}
	inc := func(name, body string) map[string]string {
		return rescan13("role/tasks/main.yml", "- include_tasks: "+name+"\n", "role/tasks/"+name, body)
	}
	// The escape starts 300 bytes before the 64 KiB a chunked read stopped
	// at, and runs past it.
	pad := strings.Repeat("#", 65536-300-len(strings.TrimSuffix(task("X"), "X\n  : true\n"))-1) + "\n"
	cases := map[string]map[string]string{
		"txt CR":      inc("t.txt", task("\"no\\\r    _log\"")),
		"txt NEL":     inc("t.txt", task("\"no\\\u0085    _log\"")),
		"txt LS":      inc("t.txt", task("\"no\\\u2028    _log\"")),
		"txt PS":      inc("t.txt", task("\"no\\\u2029    _log\"")),
		"YML":         inc("t.YML", task("\"no\\\r    _log\"")),
		"yml.j2":      inc("t.yml.j2", task("\"no\\\r    _log\"")),
		"tasks":       inc("t.tasks", task("\"no\\\r    _log\"")),
		"long break":  inc("t.txt", pad+task("\"no\\\n"+strings.Repeat(" ", 700)+"_log\"")),
		"many breaks": inc("t.txt", pad+task("\"no"+strings.Repeat("\\\n  ", 250)+"_log\"")),
		"module":      rescan13("role/tasks/main.yml", "- mymod: {pw: \"{{ seed }}\"}\n", "role/library/mymod.py", "# a module\n"),
		"collections": rescan13("role/tasks/main.yml", secretLine("seed"), "role/collections/x", "a\n"),
		"binary key":  rescan13("role/tasks/main.yml", task("!!binary bm9fbG9n")),
		"apply jinja": rescan13("role/tasks/main.yml", "- include_tasks:\n    file: t.yml\n    apply: \"{{ ap }}\"\n", "role/tasks/t.yml", "- shell: echo {{ seed }}\n"),
	}
	for name, files := range cases {
		t.Run(name, func(t *testing.T) { treeLeaks(t, files, nil) })
	}
	t.Run("play txt NEL", func(t *testing.T) {
		res, err := ConvertWith(filepath.Join(writeRole(t, map[string]string{
			"site.yml": "- hosts: all\n  vars: {pv: ZZS1}\n  tasks:\n    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ pv }}\"}\n    - include_tasks: t.txt\n",
			"t.txt":    "- debug:\n    msg: \"{{ lookup('vars', 'a', default='', *['p' ~ 'v']) }}\"\n  ? \"no\\\u0085    _log\"\n  : true\n"}), "site.yml"), Options{Roles: true})
		if err != nil {
			t.Fatal(err)
		}
		leaks(t, res, "ZZS")
	})
	// A binary file and a template with no no_log keep a plain default.
	t.Run("none", func(t *testing.T) {
		res, err := ConvertRole(writeRole(t, map[string]string{"defaults/main.yml": "flag: \"on\"\n", "tasks/main.yml": plainLine("flag"),
			"templates/t.j2": "{% if flag %}{{ flag }}{% endif %}\n", "files/blob.bin": "\x00\xff\x89PNG\r\n\x1a\n{{"}))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(res.Files["README.md"]), "`flag` | `\"on\"`") {
			t.Errorf("flag lost its default:\n%s", res.Files["README.md"])
		}
	})
}

// A .git file, as a worktree or submodule has, doesn't stop the no_log
// gate's walk; a role in .git, which the gate skips, isn't read; and an
// argument the module hides, as user's password is, withholds what it
// reads, no_log or not (#2220 rescan 18).
func TestSecretPathsGitAndArgs(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	k8s := "- kubernetes.core.k8s: {template: t.j2, state: present}\n  no_log: true\n"
	for name, files := range map[string]map[string]string{
		".git file":         rescan13("role/tasks/main.yml", k8s, "role/templates/t.j2", "{{ seed }}\n", "role/.git", "gitdir: ../x\n"),
		"user password":     rescan13("role/tasks/main.yml", "- user: {name: bob, password: \"{{ seed }}\"}\n"),
		"nested secret":     rescan13("role/tasks/main.yml", "- uri:\n    url: http://x\n    headers: {Authorization: \"{{ seed }}\"}\n"),
		"free-form secret":  rescan13("role/tasks/main.yml", "- htpasswd: path=/etc/ht name=bob password={{ seed }}\n"),
		"wifi_sec":          rescan13("role/tasks/main.yml", "- nmcli: {conn_name: w, type: wifi, ifname: wlan0, ssid: s, wifi_sec: \"{{ seed }}\", state: present}\n"),
		"offline_join_blob": rescan13("role/tasks/main.yml", "- microsoft.ad.membership: {dns_domain_name: example.com, offline_join_blob: \"{{ seed }}\", state: domain}\n"),
	} {
		t.Run(name, func(t *testing.T) { treeLeaks(t, files, nil) })
	}
	sink := "    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ pv }}\"}\n"
	play := func(t *testing.T, files map[string]string) {
		t.Helper()
		res, err := ConvertWith(filepath.Join(writeRole(t, files), "site.yml"), Options{Roles: true})
		if err != nil {
			t.Fatal(err)
		}
		leaks(t, res, "ZZS")
	}
	t.Run("play .git file", func(t *testing.T) {
		play(t, map[string]string{".git": "gitdir: ../x\n", "site.yml": "- hosts: all\n  vars:\n    pv: ZZS1\n    x: &t\n      - debug: {msg: \"{{ lookup('vars', 'pv') }}\"}\n        no_log: true\n  tasks: *t\n  pre_tasks:\n" + sink})
	})
	t.Run("play user password", func(t *testing.T) {
		play(t, map[string]string{"site.yml": "- hosts: all\n  vars: {pv: ZZS1}\n  tasks:\n" + sink + "    - user: {name: bob, password: \"{{ pv }}\"}\n"})
	})
	t.Run("play role's user password", func(t *testing.T) {
		play(t, map[string]string{"site.yml": "- hosts: all\n  vars: {pv: ZZS1}\n  roles: [r]\n  tasks:\n" + sink, "roles/r/tasks/main.yml": "- user: {name: bob, password: \"{{ pv }}\"}\n"})
	})
	t.Run("role named .git", func(t *testing.T) {
		play(t, map[string]string{"site.yml": "- hosts: all\n  vars: {pv: ZZS1}\n  roles: [.git]\n  tasks:\n" + sink, ".git/tasks/main.yml": "- kubernetes.core.k8s: {template: t.j2}\n  no_log: true\n", ".git/templates/t.j2": "{{ pv }}\n"})
	})
}

// Code Ansible loads from outside the tree, by an ansible.cfg's library
// or the environment, trips the no_log gate (#2220 rescan 18).
func TestSecretPathsGateLibrary(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	plain := rescan13("role/tasks/main.yml", secretLine("seed"))
	t.Run("ansible.cfg library", func(t *testing.T) {
		treeLeaks(t, rescan13("role/tasks/main.yml", secretLine("seed"), "ansible.cfg", "[defaults]\nlibrary = ./mods\n"), nil)
	})
	t.Run("ANSIBLE_LIBRARY", func(t *testing.T) {
		t.Setenv("ANSIBLE_LIBRARY", "/opt/mods")
		treeLeaks(t, plain, nil)
	})
}

// A hidden argument in a file a play includes or imports, module_defaults
// anywhere, an ansible.cfg's code path behind any Unicode space or its
// home, a play file under .git, and more argument names a module hides,
// all withhold what they could read (#2220 rescan 19).
func TestSecretPathsRescan19(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	user := "- user: {name: bob, password: \"{{ pv }}\"}\n"
	sink := "    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ pv }}\"}\n"
	head := "- hosts: all\n  vars: {pv: ZZS1}\n"
	play := func(t *testing.T, inv string, files map[string]string) {
		t.Helper()
		dir := writeRole(t, files)
		opts := Options{Roles: true}
		if inv != "" {
			writeFile(t, filepath.Join(dir, "hosts.yml"), inv)
			i, err := ReadInventory(filepath.Join(dir, "hosts.yml"))
			if err != nil {
				t.Fatal(err)
			}
			opts.Inventory = i
		}
		res, err := ConvertWith(filepath.Join(dir, "site.yml"), opts)
		if err != nil {
			t.Fatal(err)
		}
		leaks(t, res, "ZZS")
	}
	for name, files := range map[string]map[string]string{
		"include":         {"site.yml": head + "  tasks:\n" + sink + "    - include_tasks: x.yml\n", "x.yml": user},
		"import":          {"site.yml": head + "  tasks:\n" + sink + "    - import_tasks: x.yml\n", "x.yml": user},
		"handler include": {"site.yml": head + "  tasks:\n" + sink + "  handlers:\n    - name: h\n      include_tasks: x.yml\n", "x.yml": user},
		"block include":   {"site.yml": head + "  tasks:\n" + sink + "    - block:\n        - include_tasks: x.yml\n", "x.yml": user},
		"pre_tasks":       {"site.yml": head + "  pre_tasks:\n    - import_tasks: x.yml\n  tasks:\n" + sink, "x.yml": user},
		"play moddef":     {"site.yml": head + "  module_defaults:\n    ansible.builtin.user: {password: \"{{ pv }}\"}\n  tasks:\n" + sink + "    - user: {name: bob}\n"},
		"block moddef":    {"site.yml": head + "  tasks:\n" + sink + "    - block:\n        - user: {name: bob}\n      module_defaults:\n        group/ansible.builtin.users: {password: \"{{ pv }}\"}\n"},
		"import .git":     {"site.yml": "- import_playbook: .git/p.yml\n", ".git/p.yml": head + "  tasks:\n" + sink + "    - kubernetes.core.k8s: {template: t.j2}\n      no_log: true\n", ".git/templates/t.j2": "{{ pv }}\n"},
	} {
		t.Run(name, func(t *testing.T) { play(t, "", files) })
	}
	t.Run("inventory include", func(t *testing.T) {
		play(t, "all:\n  hosts:\n    h1: {pv: ZZS2}\n", map[string]string{"site.yml": "- hosts: all\n  tasks:\n" + sink + "    - include_tasks: x.yml\n", "x.yml": user})
	})
	for name, files := range map[string]map[string]string{
		"task moddef":       rescan13("role/tasks/main.yml", "- user: {name: bob}\n  module_defaults:\n    user: {password: \"{{ seed }}\"}\n"+secretLine("seed")),
		"args string":       rescan13("role/tasks/main.yml", "- user: {name: bob, args: \"password={{ seed }}\"}\n"),
		"cfg form feed":     rescan13("role/tasks/main.yml", secretLine("seed"), "ansible.cfg", "[defaults]\n\flibrary = /x\n"),
		"cfg nbsp":          rescan13("role/tasks/main.yml", secretLine("seed"), "ansible.cfg", "[defaults]\n\u00a0library = /x\n"),
		"cfg nbsp before =": rescan13("role/tasks/main.yml", secretLine("seed"), "ansible.cfg", "[defaults]\nlibrary\u00a0= /x\n"),
		"cfg vt":            rescan13("role/tasks/main.yml", secretLine("seed"), "ansible.cfg", "[defaults]\n\vlibrary = /x\n"),
		"cfg home":          rescan13("role/tasks/main.yml", secretLine("seed"), "ansible.cfg", "[defaults]\nhome = /x\n"),
		"discord_url":       rescan13("role/tasks/main.yml", "- x.y.notify: {discord_url: \"{{ seed }}\"}\n"),
		"salt":              rescan13("role/tasks/main.yml", "- x.y.hash: {salt: \"{{ seed }}\"}\n"),
		"content_json":      rescan13("role/tasks/main.yml", "- x.y.put: {content_json: \"{{ seed }}\"}\n"),
		"certificate_data":  rescan13("role/tasks/main.yml", "- x.y.cert: {certificate_data: \"{{ seed }}\"}\n"),
	} {
		t.Run(name, func(t *testing.T) { treeLeaks(t, files, nil) })
	}
	t.Run("ANSIBLE_HOME", func(t *testing.T) {
		t.Setenv("ANSIBLE_HOME", "/x")
		treeLeaks(t, rescan13("role/tasks/main.yml", secretLine("seed")), nil)
	})
}

// A Jinja include, import, from or extends reads names the scan can't
// see; an import_playbook's vars: aren't echoed in its review comment; an
// ansible.cfg key behind U+001C to U+001F is read; and .git in any case is
// .git (#2220 rescan 20).
func TestSecretPathsRescan20(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	for name, tag := range map[string]string{
		"include": "{% include 't.j2' %}",
		"import":  "{% import 't.j2' as m %}{{ m.x }}",
		"from":    "{% from 't.j2' import x %}{{ x }}",
		"extends": "{%- extends 't.j2' %}",
	} {
		t.Run("jinja "+name, func(t *testing.T) {
			treeLeaks(t, rescan13("role/tasks/main.yml", "- user: {name: bob, password: \""+tag+"\"}\n"+secretLine("seed"), "role/templates/t.j2", "{{ seed }}\n"), nil)
		})
	}
	for _, c := range []string{"\x1c", "\x1f"} {
		t.Run(fmt.Sprintf("cfg %U", []rune(c)[0]), func(t *testing.T) {
			treeLeaks(t, rescan13("role/tasks/main.yml", secretLine("seed"), "ansible.cfg", "[defaults]\n"+c+"library = /x\n"), nil)
		})
	}
	play := func(t *testing.T, files map[string]string) Result {
		t.Helper()
		res, err := ConvertWith(filepath.Join(writeRole(t, files), "site.yml"), Options{Roles: true})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	t.Run("import_playbook vars", func(t *testing.T) {
		leaks(t, play(t, map[string]string{"site.yml": "- import_playbook: p.yml\n  vars:\n    p: ZZS1\n    q: {r: ZZS2}\n", "p.yml": "- hosts: all\n  tasks: []\n"}), "ZZS")
	})
	t.Run("task vars", func(t *testing.T) {
		leaks(t, play(t, map[string]string{"site.yml": "- hosts: all\n  tasks:\n    - name: t\n      some.unknown.module: {}\n      vars: {p: ZZS1}\n    - set_fact: {q: ZZS2}\n      some.other.module: {}\n"}), "ZZS")
	})
	k8s := "  tasks:\n    - kubernetes.core.k8s: {template: t.j2}\n      no_log: true\n    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ pv }}\"}\n"
	t.Run(".GIT import_playbook", func(t *testing.T) {
		if !caseInsensitiveFS(t) {
			t.Skip("needs a case-insensitive file system")
		}
		leaks(t, play(t, map[string]string{"site.yml": "- import_playbook: .GIT/p.yml\n", ".git/p.yml": "- hosts: all\n  vars: {pv: ZZS1}\n" + k8s, ".git/templates/t.j2": "{{ pv }}\n"}), "ZZS")
	})
	t.Run(".GIT role", func(t *testing.T) {
		if !caseInsensitiveFS(t) {
			t.Skip("needs a case-insensitive file system")
		}
		leaks(t, play(t, map[string]string{"site.yml": "- hosts: all\n  vars: {pv: ZZS1}\n  roles: [.GIT/rr]\n  tasks:\n    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ pv }}\"}\n",
			".git/rr/tasks/main.yml": "- kubernetes.core.k8s: {template: t.j2}\n  no_log: true\n", ".git/rr/templates/t.j2": "{{ pv }}\n"}), "ZZS")
	})
}

// caseInsensitiveFS reports whether the temporary directory's file system
// folds case, as macOS's and Windows's do by default.
func caseInsensitiveFS(t *testing.T) bool {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a"), "")
	_, err := os.Stat(filepath.Join(dir, "A"))
	return err == nil
}

// A hidden argument's value is trusted only as plain text or one plain
// {{ name }}, with filters taking at most one literal or omit: anything
// else, a #jinja2: header, a Jinja tag however spaced, a lookup that reads
// a file, adjacent literals or braces the scan can't pair, withholds every
// name. Review echoes keep only keys where anything is withheld, and an
// import_playbook's free-form arguments aren't quoted (#2220 rescan 21).
func TestSecretPathsRescan21(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	tmpl := []string{"role/templates/t.j2", "{{ seed }}\n"}
	pw := func(v string) string { return "- user: {name: bob, password: \"" + v + "\"}\n" }
	for name, files := range map[string]map[string]string{
		"plus":         rescan13(append([]string{"role/tasks/main.yml", pw("{%+ include 't.j2' %}")}, tmpl...)...),
		"vt":           rescan13(append([]string{"role/tasks/main.yml", pw("{%\\v include 't.j2' %}")}, tmpl...)...),
		"nbsp":         rescan13(append([]string{"role/tasks/main.yml", pw("{%\u00a0include 't.j2' %}")}, tmpl...)...),
		"fs":           rescan13(append([]string{"role/tasks/main.yml", pw("{%\\x1cinclude 't.j2' %}")}, tmpl...)...),
		"override":     rescan13("role/tasks/main.yml", pw("#jinja2: variable_start_string:'[[', variable_end_string:']]'\\n[[ seed ]]")),
		"override tag": rescan13(append([]string{"role/tasks/main.yml", pw("#jinja2: block_start_string:'<%', block_end_string:'%>'\\n<% include 't.j2' %>")}, tmpl...)...),
		"plus from":    rescan13(append([]string{"role/tasks/main.yml", pw("{%+ from 't.j2' import x %}{{ x }}")}, tmpl...)...),
		"via var":      rescan13(append([]string{"role/tasks/main.yml", pw("{{ pw }}") + "  vars:\n    pw: \"{%+ include 't.j2' %}\"\n"}, tmpl...)...),
		"file lookup":  rescan13("role/tasks/main.yml", pw("{{ (lookup('file', role_path ~ '/defaults/main.yml') | from_yaml)['se' ~ 'ed'] }}")),
		"raw":          rescan13("role/tasks/main.yml", pw("{% raw %}{% endraw %}{{ seed }}")),
		"comment":      rescan13("role/tasks/main.yml", pw("{# {{ #}{{ seed }}{# }} #}")),
		"balance":      rescan13("role/tasks/main.yml", pw("{{ [{'a':{'b':1}}, seed] }}{# {{ #}")),
		"adjacent":     rescan13("role/tasks/main.yml", pw("{{ lookup('items', '{' '{ se' 'ed }' '}') }}")),
	} {
		t.Run(name, func(t *testing.T) { treeLeaks(t, files, nil) })
	}
	play := func(t *testing.T, files map[string]string) Result {
		t.Helper()
		res, err := ConvertWith(filepath.Join(writeRole(t, files), "site.yml"), Options{Roles: true})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	t.Run("play var tag", func(t *testing.T) {
		leaks(t, play(t, map[string]string{"site.yml": "- hosts: all\n  vars: {seed: ZZS1}\n  tasks:\n    - " + strings.TrimPrefix(pw("{%+ include 't.j2' %}"), "- ") + "    - copy: {dest: /etc/x, content: \"{{ seed }}\"}\n", "t.j2": "{{ seed }}\n"}), "ZZS")
	})
	gate := "    - name: gate\n      command: /bin/true\n      no_log: true\n"
	for name, task := range map[string]string{
		"action set_fact":       "    - action: set_fact p=ZZS1\n",
		"action map set_fact":   "    - action: {module: set_fact, p: ZZS1}\n",
		"local_action set_fact": "    - local_action: set_fact p=ZZS1\n",
		"set_fact args":         "    - set_fact:\n      args: {p: ZZS1}\n",
		"add_host":              "    - add_host: {name: h, pv: ZZS1}\n",
	} {
		t.Run("echo "+name, func(t *testing.T) {
			leaks(t, play(t, map[string]string{"site.yml": "- hosts: all\n  tasks:\n" + gate + task}), "ZZS")
		})
	}
	t.Run("import_playbook free form", func(t *testing.T) {
		leaks(t, play(t, map[string]string{"site.yml": "- import_playbook: p.yml p=ZZS1\n", "p.yml": "- hosts: all\n  tasks: []\n"}), "ZZS")
	})
	// A password argument is a secret signal however plain its value:
	// every other default is withheld too (#2220, the blunt rule).
	for _, v := range []string{"{{ user_pw | password_hash('sha512') }}", "{{ user_pw | default(omit) }}", "{{ user_pw }}"} {
		t.Run("trusted "+v, func(t *testing.T) {
			res, err := ConvertRole(writeRole(t, map[string]string{"defaults/main.yml": "user_pw: ZZS1\nflag: \"on\"\n", "tasks/main.yml": pw(v) + plainLine("flag")}))
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
			if strings.Contains(string(res.Files["README.md"]), "`flag` | `\"on\"`") {
				t.Errorf("flag kept its default:\n%s", res.Files["README.md"])
			}
		})
	}
}

// A withheld play value that looks like a secret is never written into a
// step or a reason; a password or config lookup, or ansible_loop, feeding
// a hidden argument through a loop withholds every name; a free form with
// a space Ansible doesn't split at can't be read; a loop reason quotes no
// default's items; add_host ties groups, a play's name ties
// ansible_play_name; and a template named by a withheld default isn't
// converted (#2220 rescan 22).
func TestSecretPathsRescan22(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	play := func(t *testing.T, inv string, files map[string]string) {
		t.Helper()
		dir := writeRole(t, files)
		opts := Options{Roles: true}
		if inv != "" {
			writeFile(t, filepath.Join(dir, "hosts.yml"), inv)
			i, err := ReadInventory(filepath.Join(dir, "hosts.yml"))
			if err != nil {
				t.Fatal(err)
			}
			opts.Inventory = i
		}
		res, err := ConvertWith(filepath.Join(dir, "site.yml"), opts)
		if err != nil {
			t.Fatal(err)
		}
		leaks(t, res, "ZZS")
	}
	uses := "    - file: {path: \"/etc/{{ seed }}\", state: directory}\n    - sysctl: {name: a.b, value: \"{{ seed }}\"}\n    - cron: {name: x, job: \"run {{ seed }}\", minute: \"5\"}\n"
	hidden := "    - user: {name: bob, password: \"{{ seed }}\"}\n"
	gate := "    - command: \"login {{ seed }}\"\n      no_log: true\n"
	for name, files := range map[string]map[string]string{
		"looks":             {"site.yml": "- hosts: all\n  vars: {seed: \"token=ZZS1e02zzzqq\"}\n  tasks:\n" + hidden + uses},
		"looks url":         {"site.yml": "- hosts: all\n  vars: {seed: \"https://u:ZZS1e04zzzqq@h/x\"}\n  tasks:\n" + hidden + uses},
		"gate":              {"site.yml": "- hosts: all\n  vars: {seed: \"token=ZZS1e02zzzqq\"}\n  tasks:\n" + gate + uses},
		"vars_files":        {"site.yml": "- hosts: all\n  vars_files: [v.yml]\n  tasks:\n" + hidden + uses, "v.yml": "seed: \"token=ZZS1e02zzzqq\"\n"},
		"password lookup":   {"site.yml": "- hosts: all\n  vars: {seed: ZZS1}\n  tasks:\n    - user: {name: bob, password: \"{{ item }}\"}\n      loop: \"{{ [lookup('password', 'site.yml')] }}\"\n    - copy: {dest: /etc/x, content: \"{{ seed }}\"}\n"},
		"config lookup":     {"site.yml": "- hosts: all\n  vars: {ansible_user: ZZS1}\n  tasks:\n    - user: {name: bob, password: \"{{ item }}\"}\n      loop: \"{{ [lookup('config', 'remote_user', plugin_type='connection', plugin_name='ssh')] }}\"\n"},
		"ansible_loop":      {"site.yml": "- hosts: all\n  vars: {seed: ZZS1}\n  tasks:\n    - user: {name: bob, password: \"{{ ansible_loop.allitems | first }}\"}\n      loop: [\"{{ seed }}\"]\n      loop_control: {extended: true}\n    - copy: {dest: /etc/x, content: \"{{ seed }}\"}\n"},
		"add_host":          {"site.yml": "- hosts: all\n  vars: {seed: ZZS1}\n  tasks:\n    - add_host: {name: \"{{ seed }}\"}\n    - user: {name: bob, password: \"{{ groups.all | first }}\"}\n    - copy: {dest: /etc/x, content: \"{{ seed }}\"}\n"},
		"ansible_play_name": {"site.yml": "- hosts: all\n  name: \"{{ seed }}\"\n  vars: {seed: ZZS1}\n  tasks:\n    - user: {name: bob, password: \"{{ ansible_play_name }}\"}\n    - copy: {dest: /etc/x, content: \"{{ seed }}\"}\n"},
	} {
		t.Run(name, func(t *testing.T) { play(t, "", files) })
	}
	t.Run("inventory gate", func(t *testing.T) {
		play(t, "all:\n  hosts: {h1: {}}\n  vars: {seed: \"token=ZZS1e02zzzqq\"}\n", map[string]string{"site.yml": "- hosts: all\n  tasks:\n" + gate + uses})
	})
	for name, files := range map[string]map[string]string{
		"loop password":  rescan13("role/tasks/main.yml", "- user: {name: bob, password: \"{{ item }}\"}\n  loop: \"{{ [lookup('password', role_path ~ '/defaults/main.yml')] }}\"\n"),
		"with_items pw":  rescan13("role/tasks/main.yml", "- user: {name: bob, password: \"{{ item }}\"}\n  with_items: \"{{ lookup('password', role_path ~ '/defaults/main.yml') }}\"\n"),
		"query pw":       rescan13("role/tasks/main.yml", "- user: {name: bob, password: \"{{ item }}\"}\n  loop: \"{{ query('password', role_path ~ '/defaults/main.yml') }}\"\n"),
		"set_fact pw":    rescan13("role/tasks/main.yml", "- set_fact: {p: \"{{ item }}\"}\n  loop: \"{{ [lookup('password', role_path ~ '/defaults/main.yml')] }}\"\n- user: {name: bob, password: \"{{ p }}\"}\n"),
		"mysql pw":       rescan13("role/tasks/main.yml", "- mysql_user: {name: bob, password: \"{{ item }}\"}\n  loop: \"{{ [lookup('password', role_path ~ '/defaults/main.yml')] }}\"\n"),
		"previtem":       rescan13("role/tasks/main.yml", "- user: {name: bob, password: \"{{ ansible_loop.previtem | default('x') }}\"}\n  loop: [\"{{ seed }}\", b]\n  loop_control: {extended: true}\n"),
		"tab":            rescan13("role/tasks/main.yml", "- user: \"name=bob password=x\\t{{ seed }}\"\n"),
		"nbsp":           rescan13("role/tasks/main.yml", "- user: \"name=bob password=x\u00a0{{ seed }}\"\n"),
		"action tab":     rescan13("role/tasks/main.yml", "- action: \"user name=bob password=x\\t{{ seed }}\"\n"),
		"quote tab":      rescan13("role/tasks/main.yml", "- user: \"name=bob password='x' \\t{{ seed }}\"\n"),
		"loop why items": {"role/defaults/main.yml": "region: eu\naccts: [{name: app, pw: \"ZZS1-{{ region }}\"}]\n", "role/tasks/main.yml": "- mysql_user: {name: \"{{ item.name }}\", password: \"{{ item.pw }}\"}\n  loop: \"{{ accts }}\"\n"},
		"loop why gate":  {"role/defaults/main.yml": "region: eu\ndb_users: [{name: app, password: \"ZZS1-{{ region }}\"}]\n", "role/tasks/main.yml": "- command: \"login {{ db_users }}\"\n  no_log: true\n- group: {name: \"{{ item.name }}\"}\n  loop: \"{{ db_users }}\"\n"},
		"template gate":  {"role/defaults/main.yml": "conf: ZZS1.j2\n", "role/templates/ZZS1.j2": "x\n", "role/tasks/main.yml": "- template: {src: \"{{ conf }}\", dest: /etc/t}\n- command: \"login {{ conf }}\"\n  no_log: true\n"},
	} {
		t.Run(name, func(t *testing.T) { treeLeaks(t, files, nil) })
	}
}

// Values per OS family, a fact-built default's text, a retyped play var's
// reason, and the inventory's ansible_user and ansible_host are withheld
// where a hidden argument or the no_log gate withholds them (#2220
// rescan 23).
func TestSecretPathsRescan23(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	for name, files := range map[string]map[string]string{
		"s04__gate": {
			"site.yml":                    "- hosts: all\n  roles: [r]\n",
			"roles/r/vars/Debian.yml":     "__f_svc: ZZS_fsvc_deb\n__f_probe: ZZS_fprobe_deb\n__f_list: [ZZS_fl_deb1, ZZS_fl_deb2]\n__f_tv: ZZS_ftv_deb\n",
			"roles/r/vars/RedHat.yml":     "__f_svc: ZZS_fsvc_rh\n__f_probe: ZZS_fprobe_rh\n__f_list: [ZZS_fl_rh1]\n__f_tv: ZZS_ftv_rh\n",
			"roles/r/tasks/main.yml":      "- name: load\n  include_vars: \"{{ ansible_os_family }}.yml\"\n- name: dfltl\n  set_fact:\n    f_list: \"{{ __f_list }}\"\n  when: f_list is not defined\n- name: t flist\n  package:\n    name: \"{{ item }}\"\n  loop: \"{{ f_list }}\"\n- name: t probe\n  stat:\n    path: \"/etc/{{ __f_probe }}\"\n  register: st\n- name: t afterprobe\n  file:\n    path: /etc/after\n    state: directory\n  when: not st.stat.exists\n- name: t tmpl\n  template:\n    src: a.conf.j2\n    dest: /etc/a.conf\n  notify: restart it\n- name: quiet\n  command: /bin/true\n  no_log: true\n",
			"roles/r/defaults/main.yml":   "d_plain: plainvalue\nd_cpu: \"ZZS_d_cpu-{{ ansible_processor_vcpus }}\"\n",
			"roles/r/templates/a.conf.j2": "x={{ __f_tv }}\nw={{ d_cpu }}\n",
			"roles/r/handlers/main.yml":   "- name: restart it\n  service:\n    name: \"{{ __f_svc }}\"\n    state: restarted\n",
		},
		"s04__hid": {
			"site.yml":                    "- hosts: all\n  roles: [r]\n",
			"roles/r/vars/Debian.yml":     "__f_svc: ZZS_fsvc_deb\n__f_probe: ZZS_fprobe_deb\n__f_list: [ZZS_fl_deb1, ZZS_fl_deb2]\n__f_tv: ZZS_ftv_deb\n",
			"roles/r/vars/RedHat.yml":     "__f_svc: ZZS_fsvc_rh\n__f_probe: ZZS_fprobe_rh\n__f_list: [ZZS_fl_rh1]\n__f_tv: ZZS_ftv_rh\n",
			"roles/r/tasks/main.yml":      "- name: load\n  include_vars: \"{{ ansible_os_family }}.yml\"\n- name: dfltl\n  set_fact:\n    f_list: \"{{ __f_list }}\"\n  when: f_list is not defined\n- name: t flist\n  package:\n    name: \"{{ item }}\"\n  loop: \"{{ f_list }}\"\n- name: t probe\n  stat:\n    path: \"/etc/{{ __f_probe }}\"\n  register: st\n- name: t afterprobe\n  file:\n    path: /etc/after\n    state: directory\n  when: not st.stat.exists\n- name: t tmpl\n  template:\n    src: a.conf.j2\n    dest: /etc/a.conf\n  notify: restart it\n- name: hid1\n  user:\n    name: u1\n    password: \"{{ __f_svc }}\"\n- name: hid2\n  user:\n    name: u2\n    password: \"{{ __f_probe }}\"\n- name: hid3\n  user:\n    name: u3\n    password: \"{{ __f_list[0] }}\"\n- name: hid4\n  user:\n    name: u4\n    password: \"{{ __f_tv }}\"\n- name: hid5\n  user:\n    name: u5\n    password: \"{{ d_cpu }}\"\n",
			"roles/r/defaults/main.yml":   "d_plain: plainvalue\nd_cpu: \"ZZS_d_cpu-{{ ansible_processor_vcpus }}\"\n",
			"roles/r/templates/a.conf.j2": "x={{ __f_tv }}\nw={{ d_cpu }}\n",
			"roles/r/handlers/main.yml":   "- name: restart it\n  service:\n    name: \"{{ __f_svc }}\"\n    state: restarted\n",
		},
		"s05__gate": {
			"site.yml":                            "- hosts: all\n  roles: [r]\n",
			"roles/r/vars/Debian.yml":             "__f_tv: ZZS_ftv_deb\n",
			"roles/r/vars/RedHat.yml":             "__f_tv: ZZS_ftv_rh\n",
			"roles/r/vars/main.yml":               "v_fixed: ZZS_v_fixed\n",
			"roles/r/tasks/main.yml":              "- name: load\n  include_vars: \"{{ ansible_os_family }}.yml\"\n- name: sf\n  set_fact:\n    sf_plain: ZZS_sf_plain\n- name: t tmpl a\n  template:\n    src: a.conf.j2\n    dest: /etc/a.conf\n- name: t tmpl b\n  template:\n    src: b.conf.j2\n    dest: /etc/b.conf\n- name: t tmpl c\n  template:\n    src: c.conf.j2\n    dest: /etc/c.conf\n- name: t tmpl d\n  template:\n    src: \"{{ d_src }}\"\n    dest: /etc/d.conf\n- name: quiet\n  command: /bin/true\n  no_log: true\n",
			"roles/r/defaults/main.yml":           "d_plain: plainvalue\nd_cpu: \"ZZS_d_cpu-{{ ansible_processor_vcpus }}\"\nd_list: [ZZS_d_list1, ZZS_d_list2]\nd_maps:\n  - {name: ZZS_d_map1, port: \"80\"}\nd_src: ZZS_d_src.conf.j2\n",
			"roles/r/templates/a.conf.j2":         "x={{ __f_tv }}\nend\n",
			"roles/r/templates/b.conf.j2":         "w={{ d_cpu }}\nend\n",
			"roles/r/templates/c.conf.j2":         "v={{ v_fixed }}\ns={{ sf_plain }}\n{% for i in d_list %}\nl={{ i }}\n{% endfor %}\n{% for m in d_maps %}\nm={{ m.name }}:{{ m.port }}\n{% endfor %}\nend\n",
			"roles/r/templates/ZZS_d_src.conf.j2": "p={{ d_plain }}\nend\n",
		},
		"s05__hid": {
			"site.yml":                            "- hosts: all\n  roles: [r]\n",
			"roles/r/vars/Debian.yml":             "__f_tv: ZZS_ftv_deb\n",
			"roles/r/vars/RedHat.yml":             "__f_tv: ZZS_ftv_rh\n",
			"roles/r/vars/main.yml":               "v_fixed: ZZS_v_fixed\n",
			"roles/r/tasks/main.yml":              "- name: load\n  include_vars: \"{{ ansible_os_family }}.yml\"\n- name: sf\n  set_fact:\n    sf_plain: ZZS_sf_plain\n- name: t tmpl a\n  template:\n    src: a.conf.j2\n    dest: /etc/a.conf\n- name: t tmpl b\n  template:\n    src: b.conf.j2\n    dest: /etc/b.conf\n- name: t tmpl c\n  template:\n    src: c.conf.j2\n    dest: /etc/c.conf\n- name: t tmpl d\n  template:\n    src: \"{{ d_src }}\"\n    dest: /etc/d.conf\n- name: hid1\n  user:\n    name: u1\n    password: \"{{ __f_tv }}\"\n- name: hid2\n  user:\n    name: u2\n    password: \"{{ d_cpu }}\"\n- name: hid3\n  user:\n    name: u3\n    password: \"{{ v_fixed }}\"\n- name: hid4\n  user:\n    name: u4\n    password: \"{{ sf_plain }}\"\n- name: hid5\n  user:\n    name: u5\n    password: \"{{ d_list[0] }}\"\n- name: hid6\n  user:\n    name: u6\n    password: \"{{ d_maps[0].name }}\"\n- name: hid7\n  user:\n    name: u7\n    password: \"{{ d_src }}\"\n",
			"roles/r/defaults/main.yml":           "d_plain: plainvalue\nd_cpu: \"ZZS_d_cpu-{{ ansible_processor_vcpus }}\"\nd_list: [ZZS_d_list1, ZZS_d_list2]\nd_maps:\n  - {name: ZZS_d_map1, port: \"80\"}\nd_src: ZZS_d_src.conf.j2\n",
			"roles/r/templates/a.conf.j2":         "x={{ __f_tv }}\nend\n",
			"roles/r/templates/b.conf.j2":         "w={{ d_cpu }}\nend\n",
			"roles/r/templates/c.conf.j2":         "v={{ v_fixed }}\ns={{ sf_plain }}\n{% for i in d_list %}\nl={{ i }}\n{% endfor %}\n{% for m in d_maps %}\nm={{ m.name }}:{{ m.port }}\n{% endfor %}\nend\n",
			"roles/r/templates/ZZS_d_src.conf.j2": "p={{ d_plain }}\nend\n",
		},
		"s07__gate": {
			"site.yml":                  "- hosts: all\n  roles: [r]\n",
			"roles/r/vars/Debian.yml":   "__f_svc: ZZS_fsvc_deb\n",
			"roles/r/vars/RedHat.yml":   "__f_svc: ZZS_fsvc_rh\n",
			"roles/r/tasks/main.yml":    "- name: load\n  include_vars: \"{{ ansible_os_family }}.yml\"\n- name: dflt\n  set_fact:\n    f_svc: \"{{ __f_svc }}\"\n  when: f_svc is not defined\n- name: t dir\n  file:\n    path: /etc/zz\n    state: directory\n  notify: restart it\n- name: quiet\n  command: /bin/true\n  no_log: true\n",
			"roles/r/defaults/main.yml": "d_plain: plainvalue\n",
			"roles/r/handlers/main.yml": "- name: restart it\n  service:\n    name: \"{{ f_svc }}\"\n    state: restarted\n",
		},
		"s07__hid": {
			"site.yml":                  "- hosts: all\n  roles: [r]\n",
			"roles/r/vars/Debian.yml":   "__f_svc: ZZS_fsvc_deb\n",
			"roles/r/vars/RedHat.yml":   "__f_svc: ZZS_fsvc_rh\n",
			"roles/r/tasks/main.yml":    "- name: load\n  include_vars: \"{{ ansible_os_family }}.yml\"\n- name: dflt\n  set_fact:\n    f_svc: \"{{ __f_svc }}\"\n  when: f_svc is not defined\n- name: t dir\n  file:\n    path: /etc/zz\n    state: directory\n  notify: restart it\n- name: hid1\n  user:\n    name: u1\n    password: \"{{ __f_svc }}\"\n",
			"roles/r/defaults/main.yml": "d_plain: plainvalue\n",
			"roles/r/handlers/main.yml": "- name: restart it\n  service:\n    name: \"{{ f_svc }}\"\n    state: restarted\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeRole(t, files)
			res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Roles: true})
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
			if res, err = ConvertRole(filepath.Join(dir, "roles", "r")); err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
		})
	}
	for name, files := range map[string]map[string]string{
		"p01_user_hidden": {
			"hosts.ini": "[web]\nw1 ansible_host=10.0.0.1 ansible_user=ZZS_user\nw2 ansible_host=10.0.0.2 ansible_user=ZZS_user\n",
			"site.yml":  "- hosts: web\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_user }}\"\n",
		},
		"p02_user_differs_gate": {
			"hosts.ini": "[web]\nw1 ansible_host=10.0.0.1 ansible_user=ZZS_user1\nw2 ansible_host=10.0.0.2 ansible_user=ZZS_user2\n",
			"site.yml":  "- hosts: web\n  tasks:\n    - name: hid\n      command: /bin/true\n      no_log: true\n",
		},
		"p03_host_hidden": {
			"hosts.ini": "[web]\nw1 ansible_host=ZZS_host1.example\n",
			"site.yml":  "- hosts: web\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_host }}\"\n",
		},
		"p05_retyped_gate": {
			"site.yml": "- hosts: all\n  vars:\n    pin: 01234567\n    ver: 1:30:59\n  tasks:\n    - name: quiet\n      command: /bin/true\n      no_log: true\n    - name: use\n      lineinfile:\n        path: /etc/app.conf\n        line: \"{{ pin }}\"\n    - name: use2\n      copy:\n        dest: /etc/app2.conf\n        content: \"{{ ver }}\"\n    - name: use3\n      sysctl:\n        name: a.b\n        value: \"{{ pin }}\"\n",
		},
		"p06_retyped_hidden": {
			"site.yml": "- hosts: all\n  vars:\n    pin: 01234567\n  tasks:\n    - name: hid\n      user:\n        name: u\n        password: \"{{ pin }}\"\n    - name: use\n      lineinfile:\n        path: /etc/app.conf\n        line: \"{{ pin }}\"\n    - name: use3\n      sysctl:\n        name: a.b\n        value: \"{{ pin }}\"\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeRole(t, files)
			opts := Options{Roles: true}
			if _, ok := files["hosts.ini"]; ok {
				inv, err := ReadInventory(filepath.Join(dir, "hosts.ini"))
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
			leaks(t, res, "01234567") // the retyped values
			leaks(t, res, "1:30:59")
		})
	}
}

// A step per OS family is refused for a value the role withholds through
// the vars/ name a set_fact defaults to, and where the conversion
// withholds every name, the inventory's addresses and logins are
// withheld too (#2220 rescan 24).
func TestSecretPathsRescan24(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	files := func(m map[string]string) map[string]string { return m }
	for name, tc := range map[string]struct {
		files  map[string]string
		secret string
	}{
		"n/n05__hid": {files(map[string]string{
			"roles/r/defaults/main.yml":          "d_plain: plainvalue\n",
			"roles/r/handlers/main.yml":          "- name: restart it\n  service:\n    name: \"{{ f_svc }}\"\n    state: restarted\n",
			"roles/r/tasks/main.yml":             "- name: load\n  include_vars: \"{{ ansible_os_family }}.yml\"\n- name: dflt\n  set_fact:\n    f_svc: \"{{ __f_svc }}\"\n  when: f_svc is not defined\n- name: dfltc\n  set_fact:\n    f_conf: \"{{ __f_conf }}\"\n  when: f_conf is not defined\n- name: dfltp\n  set_fact:\n    f_probe: \"{{ __f_probe }}\"\n  when: f_probe is not defined\n- name: t dir\n  file:\n    path: /etc/zz\n    state: directory\n  notify: restart it\n- name: t path\n  file:\n    path: \"/etc/{{ f_svc }}\"\n    state: directory\n- name: t pkg\n  package:\n    name: \"{{ f_svc }}\"\n- name: t svc\n  service:\n    name: \"{{ f_svc }}\"\n    state: started\n- name: t cmd\n  command: \"touch /etc/{{ f_svc }}\"\n  args:\n    creates: /etc/q\n- name: t line\n  lineinfile:\n    path: /etc/l\n    line: \"s={{ f_svc }}\"\n- name: t copy\n  copy:\n    dest: /etc/cc\n    content: \"{{ f_svc }}\"\n- name: t tmpl\n  template:\n    src: a.conf.j2\n    dest: /etc/a.conf\n- name: t tmplsrc\n  template:\n    src: \"{{ f_conf }}.j2\"\n    dest: /etc/b.conf\n- name: t when\n  file:\n    path: /etc/w\n    state: directory\n  when: f_svc == 'zz'\n- name: t loop\n  file:\n    path: \"/etc/{{ item }}\"\n    state: directory\n  loop:\n    - \"{{ f_svc }}\"\n    - other\n- name: probe\n  command: \"cat /etc/{{ f_probe }}\"\n  register: pr\n  changed_when: false\n- name: t afterprobe\n  file:\n    path: /etc/yy\n    state: directory\n  when: pr.rc == 0\n- name: \"t name {{ f_svc }}\"\n  file:\n    path: /etc/nn\n    state: directory\n- name: hid1\n  user:\n    name: u1\n    password: \"{{ __f_svc }}\"\n",
			"roles/r/templates/a.conf.j2":        "x={{ f_svc }}\n{% if f_svc == 'q' %}\nq\n{% endif %}\nend\n",
			"roles/r/templates/val_fconf_deb.j2": "deb\n",
			"roles/r/templates/val_fconf_rh.j2":  "rh\n",
			"roles/r/vars/Debian.yml":            "__f_svc: ZZSfsvc_deb\n__f_conf: val_fconf_deb\n__f_probe: val_fprobe_deb\n",
			"roles/r/vars/RedHat.yml":            "__f_svc: ZZSfsvc_rh\n__f_conf: val_fconf_rh\n__f_probe: val_fprobe_rh\n",
			"site.yml":                           "- hosts: all\n  roles: [r]\n",
		}), "ZZS"},
		"n1/n05__usvc": {files(map[string]string{
			"roles/r/defaults/main.yml":          "d_plain: plainvalue\nd_ctl: val_ctl\n",
			"roles/r/handlers/main.yml":          "- name: restart it\n  service:\n    name: \"{{ f_svc }}\"\n    state: restarted\n",
			"roles/r/tasks/main.yml":             "- name: load\n  include_vars: \"{{ ansible_os_family }}.yml\"\n- name: dflt\n  set_fact:\n    f_svc: \"{{ __f_svc }}\"\n  when: f_svc is not defined\n- name: dfltc\n  set_fact:\n    f_conf: \"{{ __f_conf }}\"\n  when: f_conf is not defined\n- name: dfltp\n  set_fact:\n    f_probe: \"{{ __f_probe }}\"\n  when: f_probe is not defined\n- name: t dir\n  file:\n    path: /etc/zz\n    state: directory\n  notify: restart it\n- name: t path\n  file:\n    path: \"/etc/{{ f_svc }}\"\n    state: directory\n- name: t pkg\n  package:\n    name: \"{{ f_svc }}\"\n- name: t svc\n  service:\n    name: \"{{ f_svc }}\"\n    state: started\n- name: t cmd\n  command: \"touch /etc/{{ f_svc }}\"\n  args:\n    creates: /etc/q\n- name: t line\n  lineinfile:\n    path: /etc/l\n    line: \"s={{ f_svc }}\"\n- name: t copy\n  copy:\n    dest: /etc/cc\n    content: \"{{ f_svc }}\"\n- name: t tmpl\n  template:\n    src: a.conf.j2\n    dest: /etc/a.conf\n- name: t tmplsrc\n  template:\n    src: \"{{ f_conf }}.j2\"\n    dest: /etc/b.conf\n- name: t when\n  file:\n    path: /etc/w\n    state: directory\n  when: f_svc == 'zz'\n- name: t loop\n  file:\n    path: \"/etc/{{ item }}\"\n    state: directory\n  loop:\n    - \"{{ f_svc }}\"\n    - other\n- name: probe\n  command: \"cat /etc/{{ f_probe }}\"\n  register: pr\n  changed_when: false\n- name: t afterprobe\n  file:\n    path: /etc/yy\n    state: directory\n  when: pr.rc == 0\n- name: \"t name {{ f_svc }}\"\n  file:\n    path: /etc/nn\n    state: directory\n- name: ctl\n  file:\n    path: \"/etc/{{ d_ctl }}\"\n    state: directory\n- name: hid\n  user:\n    name: u\n    password: \"{{ __f_svc }}\"\n",
			"roles/r/templates/a.conf.j2":        "x={{ f_svc }}\n{% if f_svc == 'q' %}\nq\n{% endif %}\nend\n",
			"roles/r/templates/val_fconf_deb.j2": "deb\n",
			"roles/r/templates/val_fconf_rh.j2":  "rh\n",
			"roles/r/vars/Debian.yml":            "__f_svc: ZZSfsvc_deb\n__f_conf: val_fconf_deb\n__f_probe: val_fprobe_deb\n",
			"roles/r/vars/RedHat.yml":            "__f_svc: ZZSfsvc_rh\n__f_conf: val_fconf_rh\n__f_probe: val_fprobe_rh\n",
			"site.yml":                           "- hosts: all\n  roles: [r]\n",
		}), "ZZS"},
		"n1/n01__usvc": {files(map[string]string{
			"roles/r/defaults/main.yml": "d_plain: plainvalue\nd_ctl: val_ctl\n",
			"roles/r/handlers/main.yml": "- name: restart it\n  service:\n    name: \"{{ f_svc }}\"\n    state: restarted\n",
			"roles/r/tasks/main.yml":    "- name: load\n  include_vars: \"{{ ansible_os_family }}.yml\"\n- name: dflt\n  set_fact:\n    f_svc: \"{{ __f_svc }}\"\n  when: f_svc is not defined\n- name: dfltl\n  set_fact:\n    f_list: \"{{ __f_list }}\"\n  when: f_list is not defined\n- name: chain\n  set_fact:\n    alias: \"{{ f_svc }}\"\n    lalias: \"{{ f_list }}\"\n    palias: \"{{ __f_probe }}\"\n- name: t dir\n  file:\n    path: /etc/zz\n    state: directory\n  notify: restart it\n- name: t direct\n  file:\n    path: \"/etc/{{ __f_svc }}\"\n    state: directory\n- name: t list\n  package:\n    name: \"{{ item }}\"\n  loop: \"{{ f_list }}\"\n- name: t list2\n  file:\n    path: \"/etc/{{ item }}\"\n    state: directory\n  loop: \"{{ __f_list }}\"\n- name: probe\n  command: \"cat /etc/{{ __f_probe }}\"\n  register: pr\n  changed_when: false\n- name: t afterprobe\n  file:\n    path: /etc/yy\n    state: directory\n  when: pr.rc == 0\n- name: t svc\n  service:\n    name: \"{{ f_svc }}\"\n    state: started\n- name: ctl\n  file:\n    path: \"/etc/{{ d_ctl }}\"\n    state: directory\n- name: hid\n  user:\n    name: u\n    password: \"{{ __f_svc }}\"\n",
			"roles/r/vars/Debian.yml":   "__f_svc: ZZSfsvc_deb\n__f_list: [val_fl_deb1, val_fl_deb2]\n__f_probe: val_fprobe_deb\n",
			"roles/r/vars/RedHat.yml":   "__f_svc: ZZSfsvc_rh\n__f_list: [val_fl_rh1]\n__f_probe: val_fprobe_rh\n",
			"site.yml":                  "- hosts: all\n  roles: [r]\n",
		}), "ZZS"},
		"q01_hv_user": {files(map[string]string{
			"hosts.ini": "[web]\nw1 ansible_host=ZZS_host1 ansible_user=ZZS_user ansible_port=ZZS4321\nw2 ansible_host=ZZS_host2 ansible_user=ZZS_user ansible_port=ZZS4321\n",
			"site.yml":  "- hosts: web\n  vars:\n    p_ctl: ZZS_ctl\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ hostvars[inventory_hostname].ansible_user }}\"\n    - name: ctl\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n",
		}), "ZZS"},
		"q03_hv_host": {files(map[string]string{
			"hosts.ini": "[web]\nw1 ansible_host=ZZS_host1 ansible_user=ZZS_user ansible_port=ZZS4321\nw2 ansible_host=ZZS_host2 ansible_user=ZZS_user ansible_port=ZZS4321\n",
			"site.yml":  "- hosts: web\n  vars:\n    p_ctl: ZZS_ctl\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ hostvars[inventory_hostname]['ansible_host'] }}\"\n    - name: ctl\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n",
		}), "ZZS"},
		"q10_dyn": {files(map[string]string{
			"hosts.ini": "[web]\nw1 ansible_host=ZZS_host1 ansible_user=ZZS_user ansible_port=ZZS4321\nw2 ansible_host=ZZS_host2 ansible_user=ZZS_user ansible_port=ZZS4321\n",
			"site.yml":  "- hosts: web\n  vars:\n    p_ctl: ZZS_ctl\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ hostvars[inventory_hostname]['ansible_' + 'user'] }}\"\n    - name: ctl\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n",
		}), "ZZS"},
		"q11_varslookup": {files(map[string]string{
			"hosts.ini": "[web]\nw1 ansible_host=ZZS_host1 ansible_user=ZZS_user ansible_port=ZZS4321\nw2 ansible_host=ZZS_host2 ansible_user=ZZS_user ansible_port=ZZS4321\n",
			"site.yml":  "- hosts: web\n  vars:\n    p_ctl: ZZS_ctl\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ lookup('vars', 'ansible_user') }}\"\n    - name: ctl\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n",
		}), "ZZS"},
		"q15_role": {files(map[string]string{
			"hosts.ini":              "[web]\nw1 ansible_host=ZZS_host1 ansible_user=ZZS_user ansible_port=ZZS4321\nw2 ansible_host=ZZS_host2 ansible_user=ZZS_user ansible_port=ZZS4321\n",
			"roles/r/tasks/main.yml": "- name: hid\n  user:\n    name: u\n    password: \"{{ ansible_user }}{{ ansible_host }}\"\n",
			"site.yml":               "- hosts: web\n  vars:\n    p_ctl: ZZS_ctl\n  roles: [r]\n  tasks:\n    - name: ctl\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n",
		}), "ZZS"},
		"q18_nolog": {files(map[string]string{
			"hosts.ini": "[web]\nw1 ansible_host=ZZS_host1 ansible_user=ZZS_user ansible_port=ZZS4321\nw2 ansible_host=ZZS_host2 ansible_user=ZZS_user ansible_port=ZZS4321\n",
			"site.yml":  "- hosts: web\n  tasks:\n    - name: q\n      debug:\n        msg: \"{{ ansible_user }} {{ ansible_host }} {{ ansible_port }}\"\n      no_log: true\n",
		}), "ZZS"},
		"q19_hid_plus_gate": {files(map[string]string{
			"hosts.ini": "[web]\nw1 ansible_host=ZZS_host1 ansible_user=ZZS_user ansible_port=ZZS4321\nw2 ansible_host=ZZS_host2 ansible_user=ZZS_user ansible_port=ZZS4321\n",
			"site.yml":  "- hosts: web\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_user }}\"\n    - name: hid2\n      user:\n        name: deploy2\n        password: \"{{ ansible_host }}\"\n    - name: quiet\n      command: /bin/true\n      no_log: true\n",
		}), "ZZS"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeRole(t, tc.files)
			opts := Options{Roles: true}
			if _, ok := tc.files["hosts.ini"]; ok {
				inv, err := ReadInventory(filepath.Join(dir, "hosts.ini"))
				if err != nil {
					t.Fatal(err)
				}
				opts.Inventory = inv
			}
			res, err := ConvertWith(filepath.Join(dir, "site.yml"), opts)
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, tc.secret)
			if _, ok := tc.files["roles/r/tasks/main.yml"]; ok && !strings.HasPrefix(name, "q") {
				if res, err = ConvertRole(filepath.Join(dir, "roles", "r")); err != nil {
					t.Fatal(err)
				}
				leaks(t, res, tc.secret)
			}
		})
	}
}

// Ansible reads ansible_ssh_user, ansible_ssh_host and ansible_ssh_port as
// the inventory's ansible_user, ansible_host and ansible_port, so a hidden
// read of either name withholds the value; and a bare
// ansible_delegated_vars, as a bare hostvars, reads every name (#2220
// rescan 25).
func TestSecretPathsRescan25(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	for name, tc := range map[string]struct {
		files  map[string]string
		absent []string
	}{
		"a12_sshuser_alias": {map[string]string{
			"hosts.ini": "[web]\nZZSh1 ansible_host=ZZShost1 ansible_user=ZZSuser ansible_port=54321\nZZSh2 ansible_host=ZZShost2 ansible_user=ZZSuser ansible_port=54321\n",
			"site.yml":  "- hosts: web\n  vars:\n    p_ctl: ZZSctl\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_ssh_user }}\"\n    - name: ctl\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n",
		}, []string{"ZZSuser"}},
		"a13_sshhost_alias": {map[string]string{
			"hosts.ini": "[web]\nZZSh1 ansible_host=ZZShost1 ansible_user=ZZSuser ansible_port=54321\nZZSh2 ansible_host=ZZShost2 ansible_user=ZZSuser ansible_port=54321\n",
			"site.yml":  "- hosts: web\n  vars:\n    p_ctl: ZZSctl\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_ssh_host }}\"\n    - name: ctl\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n",
		}, []string{"ZZSh1", "ZZSh2", "ZZShost1", "ZZShost2"}},
		"a14_sshport_alias": {map[string]string{
			"hosts.ini": "[web]\nZZSh1 ansible_host=ZZShost1 ansible_user=ZZSuser ansible_port=54321\nZZSh2 ansible_host=ZZShost2 ansible_user=ZZSuser ansible_port=54321\n",
			"site.yml":  "- hosts: web\n  vars:\n    p_ctl: ZZSctl\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_ssh_port }}\"\n    - name: ctl\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n",
		}, []string{"54321"}},
		"c26_rolealias": {map[string]string{
			"hosts.ini":              "[web]\nZZSh1 ansible_host=ZZShost1 ansible_user=ZZSuser ansible_port=54321\nZZSh2 ansible_host=ZZShost2 ansible_user=ZZSuser ansible_port=54321\n",
			"roles/r/tasks/main.yml": "- name: h\n  user:\n    name: d\n    password: \"{{ ansible_ssh_user }}\"\n",
			"site.yml":               "- hosts: web\n  roles: [r]\n",
		}, []string{"ZZSuser"}},
		"e02_yaml_alias": {map[string]string{
			"group_vars/web.yml": "ansible_user: ZZSuser\nansible_port: 54321\n",
			"hosts.yml":          "all:\n  children:\n    web:\n      hosts:\n        w1: {ansible_host: ZZShost1}\n        w2: {ansible_host: ZZShost2}\n",
			"site.yml":           "- hosts: web\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_ssh_port }}\"\n",
		}, []string{"54321"}},
		"e03_yaml_hostalias": {map[string]string{
			"group_vars/web.yml": "ansible_user: ZZSuser\nansible_port: 54321\n",
			"hosts.yml":          "all:\n  children:\n    web:\n      hosts:\n        w1: {ansible_host: ZZShost1}\n        w2: {ansible_host: ZZShost2}\n",
			"site.yml":           "- hosts: web\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_ssh_host }}\"\n",
		}, []string{"ZZShost1", "ZZShost2"}},
		"d04_dv_json": {map[string]string{
			"hosts.ini": "[web]\nZZSh1 ansible_host=ZZShost1 ansible_user=ZZSuser ansible_port=54321\nZZSh2 ansible_host=ZZShost2 ansible_user=ZZSuser ansible_port=54321\n",
			"site.yml":  "- hosts: web\n  vars:\n    p_ctl: ZZSctl\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_delegated_vars | to_json }}\"\n      delegate_to: ZZSh2\n    - name: ctl\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n",
		}, []string{"54321", "ZZSctl", "ZZSh1", "ZZShost1", "ZZShost2", "ZZSuser"}},
		"a08_delegvars": {map[string]string{
			"hosts.ini": "[web]\nZZSh1 ansible_host=ZZShost1 ansible_user=ZZSuser ansible_port=54321\nZZSh2 ansible_host=ZZShost2 ansible_user=ZZSuser ansible_port=54321\n",
			"site.yml":  "- hosts: web\n  vars:\n    p_ctl: ZZSctl\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_delegated_vars }}\"\n    - name: ctl\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n",
		}, []string{"54321", "ZZSctl", "ZZSh1", "ZZSh2", "ZZShost1", "ZZShost2", "ZZSuser"}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeRole(t, tc.files)
			opts := Options{Roles: true}
			for _, inv := range []string{"hosts.ini", "hosts.yml"} {
				if _, ok := tc.files[inv]; ok {
					i, err := ReadInventory(filepath.Join(dir, inv))
					if err != nil {
						t.Fatal(err)
					}
					opts.Inventory = i
				}
			}
			res, err := ConvertWith(filepath.Join(dir, "site.yml"), opts)
			if err != nil {
				t.Fatal(err)
			}
			if len(tc.absent) == 0 {
				t.Fatal("no value to check")
			}
			for _, s := range tc.absent {
				leaks(t, res, s)
			}
		})
	}
}

// vars.hostvars, vars['vars'] and the like are every host's or every
// play's names, not one: they withhold every name, in a hidden argument
// and through a var it reads (#2220 rescan 26).
func TestSecretPathsRescan26(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	for name, tc := range map[string]struct {
		files  map[string]string
		absent []string
	}{
		"x/x01_vars_hostvars": {map[string]string{
			"hosts.ini": "[web]\nZZSh1 ansible_host=ZZShost1 ansible_user=ZZSuser ansible_port=54321\nZZSh2 ansible_host=ZZShost2 ansible_user=ZZSuser ansible_port=54321\n",
			"site.yml":  "- hosts: web\n  vars:\n    p_ctl: ZZSctl\n    p_sec: ZZSpv\n\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ vars.hostvars | to_json }}\"\n\n    - name: ctl\n      file:\n        path: \"/etc/{{ p_ctl }}/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"54321", "ZZSctl", "ZZSh1", "ZZSh2", "ZZShost1", "ZZShost2", "ZZSpv", "ZZSuser"}},
		"x/x02_vars_sub_hostvars": {map[string]string{
			"hosts.ini": "[web]\nZZSh1 ansible_host=ZZShost1 ansible_user=ZZSuser ansible_port=54321\nZZSh2 ansible_host=ZZShost2 ansible_user=ZZSuser ansible_port=54321\n",
			"site.yml":  "- hosts: web\n  vars:\n    p_ctl: ZZSctl\n    p_sec: ZZSpv\n\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ vars['hostvars'] }}\"\n\n    - name: ctl\n      file:\n        path: \"/etc/{{ p_ctl }}/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"54321", "ZZSctl", "ZZSh1", "ZZSh2", "ZZShost1", "ZZShost2", "ZZSpv", "ZZSuser"}},
		"x/x06_vars_vars": {map[string]string{
			"hosts.ini": "[web]\nZZSh1 ansible_host=ZZShost1 ansible_user=ZZSuser ansible_port=54321\nZZSh2 ansible_host=ZZShost2 ansible_user=ZZSuser ansible_port=54321\n",
			"site.yml":  "- hosts: web\n  vars:\n    p_ctl: ZZSctl\n    p_sec: ZZSpv\n\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ vars.vars | to_json }}\"\n\n    - name: ctl\n      file:\n        path: \"/etc/{{ p_ctl }}/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"54321", "ZZSctl", "ZZSh1", "ZZSh2", "ZZShost1", "ZZShost2", "ZZSpv", "ZZSuser"}},
		"x/x16_vars_hostvars_sub": {map[string]string{
			"hosts.ini": "[web]\nZZSh1 ansible_host=ZZShost1 ansible_user=ZZSuser ansible_port=54321\nZZSh2 ansible_host=ZZShost2 ansible_user=ZZSuser ansible_port=54321\n",
			"site.yml":  "- hosts: web\n  vars:\n    p_ctl: ZZSctl\n    p_sec: ZZSpv\n\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ vars.hostvars['ZZSh1'] }}\"\n\n    - name: ctl\n      file:\n        path: \"/etc/{{ p_ctl }}/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"54321", "ZZSctl", "ZZSh1", "ZZSh2", "ZZShost1", "ZZShost2", "ZZSpv", "ZZSuser"}},
		"y/y11_tie_vars_vars": {map[string]string{
			"hosts.ini": "[web]\nZZSh1 ansible_host=ZZShost1 ansible_user=ZZSuser ansible_port=54321\nZZSh2 ansible_host=ZZShost2 ansible_user=ZZSuser ansible_port=54321\n",
			"site.yml":  "- hosts: web\n  vars:\n    p_sec: ZZSpv\n    everything: \"{{ vars.vars }}\"\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ everything }}\"\n    - name: ctl\n      file:\n        path: \"/etc/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"54321", "ZZSh1", "ZZSh2", "ZZShost1", "ZZShost2", "ZZSpv", "ZZSuser"}},
		"y/y12_tie_vars_hostvars": {map[string]string{
			"hosts.ini": "[web]\nZZSh1 ansible_host=ZZShost1 ansible_user=ZZSuser ansible_port=54321\nZZSh2 ansible_host=ZZShost2 ansible_user=ZZSuser ansible_port=54321\n",
			"site.yml":  "- hosts: web\n  vars:\n    everything: \"{{ vars.hostvars }}\"\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ everything }}\"\n",
		}, []string{"54321", "ZZSh1", "ZZSh2", "ZZShost1", "ZZShost2", "ZZSuser"}},
		"z/z01_role_vars_vars": {map[string]string{
			"roles/r/defaults/main.yml": "d_sec: ZZSdef\nd_ctl: ZZSctl\n",
			"roles/r/tasks/main.yml":    "- name: hid\n  user:\n    name: deploy\n    password: \"{{ vars.vars | to_json }}\"\n- name: ctl\n  file:\n    path: \"/etc/{{ d_sec }}\"\n    state: directory\n",
			"site.yml":                  "- hosts: web\n  roles: [r]\n",
		}, []string{"ZZSctl", "ZZSdef"}},
		"z/z02_role_vars_sub": {map[string]string{
			"roles/r/defaults/main.yml": "d_sec: ZZSdef\nd_ctl: ZZSctl\n",
			"roles/r/tasks/main.yml":    "- name: hid\n  user:\n    name: deploy\n    password: \"{{ vars['vars'] }}\"\n- name: ctl\n  file:\n    path: \"/etc/{{ d_sec }}\"\n    state: directory\n",
			"site.yml":                  "- hosts: web\n  roles: [r]\n",
		}, []string{"ZZSctl", "ZZSdef"}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeRole(t, tc.files)
			opts := Options{Roles: true}
			if _, ok := tc.files["hosts.ini"]; ok {
				i, err := ReadInventory(filepath.Join(dir, "hosts.ini"))
				if err != nil {
					t.Fatal(err)
				}
				opts.Inventory = i
			}
			res, err := ConvertWith(filepath.Join(dir, "site.yml"), opts)
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range tc.absent {
				leaks(t, res, s)
			}
			if _, ok := tc.files["roles/r/tasks/main.yml"]; ok {
				if res, err = ConvertRole(filepath.Join(dir, "roles", "r")); err != nil {
					t.Fatal(err)
				}
				for _, s := range tc.absent {
					leaks(t, res, s)
				}
			}
		})
	}
}

// An aggregate, as vars, hostvars[h], ansible_delegated_vars[h],
// ansible_facts or ansible_local, read whole rather than down to one
// literal name, holds every name it gathers, cached set_facts among
// ansible_facts: it withholds every name (#2220 rescan 27).
func TestSecretPathsRescan27(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	for name, tc := range map[string]struct {
		files  map[string]string
		absent []string
	}{
		"a43_dv_vars": {map[string]string{
			"hosts.ini": "[web]\nZZSh1 ansible_host=ZZShost1 ansible_user=ZZSuser ansible_port=54321\nZZSh2 ansible_host=ZZShost2 ansible_user=ZZSuser ansible_port=54321\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ZZSctl\n    p_sec: ZZSpv\n\n  tasks:\n\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_delegated_vars['ZZSh2'].vars }}\"\n      delegate_to: ZZSh2\n    - name: ctl\n      file:\n        path: \"/etc/{{ p_ctl }}/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"54321", "ZZSctl", "ZZSh1", "ZZShost1", "ZZShost2", "ZZSpv", "ZZSuser"}},
		"a44_dv_subvars": {map[string]string{
			"hosts.ini": "[web]\nZZSh1 ansible_host=ZZShost1 ansible_user=ZZSuser ansible_port=54321\nZZSh2 ansible_host=ZZShost2 ansible_user=ZZSuser ansible_port=54321\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ZZSctl\n    p_sec: ZZSpv\n\n  tasks:\n\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_delegated_vars['ZZSh2']['vars'] }}\"\n      delegate_to: ZZSh2\n    - name: ctl\n      file:\n        path: \"/etc/{{ p_ctl }}/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"54321", "ZZSctl", "ZZSh1", "ZZShost1", "ZZShost2", "ZZSpv", "ZZSuser"}},
		"b01_dv_hv": {map[string]string{
			"hosts.ini": "[web]\nZZSh1 ansible_host=ZZShost1 ansible_user=ZZSuser ansible_port=54321\nZZSh2 ansible_host=ZZShost2 ansible_user=ZZSuser ansible_port=54321\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ZZSctl\n    p_sec: ZZSpv\n\n  tasks:\n\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_delegated_vars['ZZSh2']['hostvars'] }}\"\n      delegate_to: ZZSh2\n    - name: ctl\n      file:\n        path: \"/etc/{{ p_ctl }}/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"54321", "ZZSctl", "ZZSh1", "ZZShost1", "ZZShost2", "ZZSpv", "ZZSuser"}},
		"b02_dv_vars_json": {map[string]string{
			"hosts.ini": "[web]\nZZSh1 ansible_host=ZZShost1 ansible_user=ZZSuser ansible_port=54321\nZZSh2 ansible_host=ZZShost2 ansible_user=ZZSuser ansible_port=54321\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ZZSctl\n    p_sec: ZZSpv\n\n  tasks:\n\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_delegated_vars['ZZSh2']['vars'] | to_json }}\"\n      delegate_to: ZZSh2\n    - name: ctl\n      file:\n        path: \"/etc/{{ p_ctl }}/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"54321", "ZZSctl", "ZZSh1", "ZZShost1", "ZZShost2", "ZZSpv", "ZZSuser"}},
		"a50_facts_cache": {map[string]string{
			"hosts.ini": "[web]\nZZSh1 ansible_host=ZZShost1 ansible_user=ZZSuser ansible_port=54321\nZZSh2 ansible_host=ZZShost2 ansible_user=ZZSuser ansible_port=54321\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ZZSctl\n    p_sec: ZZSpv\n\n  tasks:\n    - set_fact:\n        fx: \"{{ p_sec }}\"\n        cacheable: true\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_facts }}\"\n\n    - name: ctl\n      file:\n        path: \"/etc/{{ p_ctl }}/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"54321", "ZZSctl", "ZZSh1", "ZZSh2", "ZZShost1", "ZZShost2", "ZZSpv", "ZZSuser"}},
		"a51_facts_cache_nt": {map[string]string{
			"hosts.ini": "[web]\nZZSh1 ansible_host=ZZShost1 ansible_user=ZZSuser ansible_port=54321\nZZSh2 ansible_host=ZZShost2 ansible_user=ZZSuser ansible_port=54321\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ZZSctl\n    p_sec: ZZSpv\n\n  tasks:\n    - set_fact:\n        fx: \"{{ p_sec }}\"\n        cacheable: true\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_facts | to_json }}\"\n\n    - name: ctl\n      file:\n        path: \"/etc/{{ p_ctl }}/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"54321", "ZZSctl", "ZZSh1", "ZZSh2", "ZZShost1", "ZZShost2", "ZZSpv", "ZZSuser"}},
		"c06_facts_tie": {map[string]string{
			"hosts.ini": "[web]\nZZSh1 ansible_host=ZZShost1 ansible_user=ZZSuser ansible_port=54321\nZZSh2 ansible_host=ZZShost2 ansible_user=ZZSuser ansible_port=54321\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ZZSctl\n    p_sec: ZZSpv\n    af: \"{{ ansible_facts }}\"\n  tasks:\n    - set_fact:\n        fx: \"{{ p_sec }}\"\n        cacheable: true\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ af }}\"\n\n    - name: ctl\n      file:\n        path: \"/etc/{{ p_ctl }}/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"54321", "ZZSctl", "ZZSh1", "ZZSh2", "ZZShost1", "ZZShost2", "ZZSpv", "ZZSuser"}},
		"c07_hv_lit_facts": {map[string]string{
			"hosts.ini": "[web]\nZZSh1 ansible_host=ZZShost1 ansible_user=ZZSuser ansible_port=54321\nZZSh2 ansible_host=ZZShost2 ansible_user=ZZSuser ansible_port=54321\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ZZSctl\n    p_sec: ZZSpv\n\n  tasks:\n    - set_fact:\n        fx: \"{{ p_sec }}\"\n        cacheable: true\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ hostvars['ZZSh1']['ansible_facts'] }}\"\n\n    - name: ctl\n      file:\n        path: \"/etc/{{ p_ctl }}/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"54321", "ZZSctl", "ZZSh1", "ZZSh2", "ZZShost1", "ZZShost2", "ZZSpv", "ZZSuser"}},
		"c08_v_facts": {map[string]string{
			"hosts.ini": "[web]\nZZSh1 ansible_host=ZZShost1 ansible_user=ZZSuser ansible_port=54321\nZZSh2 ansible_host=ZZShost2 ansible_user=ZZSuser ansible_port=54321\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ZZSctl\n    p_sec: ZZSpv\n\n  tasks:\n    - set_fact:\n        fx: \"{{ p_sec }}\"\n        cacheable: true\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ vars.ansible_facts }}\"\n\n    - name: ctl\n      file:\n        path: \"/etc/{{ p_ctl }}/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"54321", "ZZSctl", "ZZSh1", "ZZSh2", "ZZShost1", "ZZShost2", "ZZSpv", "ZZSuser"}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeRole(t, tc.files)
			opts := Options{Roles: true}
			if _, ok := tc.files["hosts.ini"]; ok {
				i, err := ReadInventory(filepath.Join(dir, "hosts.ini"))
				if err != nil {
					t.Fatal(err)
				}
				opts.Inventory = i
			}
			res, err := ConvertWith(filepath.Join(dir, "site.yml"), opts)
			if err != nil {
				t.Fatal(err)
			}
			if len(tc.absent) == 0 {
				t.Fatal("no value to check")
			}
			for _, s := range tc.absent {
				leaks(t, res, s)
			}
		})
	}
	// The same under -role.
	for name, task := range map[string]string{
		"role delegated vars": "- user: {name: u, password: \"{{ ansible_delegated_vars['h'].vars | to_json }}\"}\n  delegate_to: h\n",
		"role delegated sub":  "- user: {name: u, password: \"{{ ansible_delegated_vars['h']['vars'] | to_json }}\"}\n  delegate_to: h\n",
		"role facts cache":    "- set_fact: {fx: \"{{ seed }}\", cacheable: true}\n- user: {name: u, password: \"{{ ansible_facts }}\"}\n",
		"role vars facts":     "- set_fact: {fx: \"{{ seed }}\", cacheable: true}\n- user: {name: u, password: \"{{ vars.ansible_facts | to_json }}\"}\n",
		"role hostvars facts": "- set_fact: {fx: \"{{ seed }}\", cacheable: true}\n- user: {name: u, password: \"{{ hostvars['h']['ansible_facts'] | to_json }}\"}\n",
		"role local":          "- user: {name: u, password: \"{{ ansible_local | to_json }}\"}\n",
	} {
		t.Run(name, func(t *testing.T) {
			treeLeaks(t, rescan13("role/tasks/main.yml", task+secretLine("seed")), nil)
		})
	}
}

// A hidden argument, or a secret, may reach only a name a file the
// converter reads defines: a fact, a cached set_fact read through
// ansible_facts, ansible_env, ansible_failed_*, a getent result, a vars
// lookup of one, or a registered result, which only the run gives,
// withholds every name (#2220 rescan 28).
func TestSecretPathsRescan28(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	for name, tc := range map[string]struct {
		files  map[string]string
		absent []string
	}{
		"86_reg_debug_lkfacts": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - set_fact:\n        fx:\n          a: \"{{ p_sec }}\"\n          b: [1, 2]\n        cacheable: true\n\n    - debug:\n        var: lookup('vars', 'ansible_facts')\n      register: r\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ r }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"88_reg_debug_lkvars": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - debug:\n        var: lookup('vars', 'vars')\n      register: r\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ r }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"10_facts_strip": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - set_fact:\n        ansible_zz: \"{{ p_sec }}\"\n        cacheable: true\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_facts.zz }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"11_facts_strip_dict": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - set_fact:\n        ansible_zz: {k: \"{{ p_sec }}\"}\n        cacheable: true\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_facts['zz'] }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"68_strip_hv": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - set_fact:\n        ansible_zz: \"{{ p_sec }}\"\n        cacheable: true\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ hostvars['h1'].ansible_facts.zz }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"76_strip_via_var": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n    y: \"{{ ansible_facts.zz }}\"\n\n  tasks:\n    - set_fact:\n        ansible_zz: \"{{ p_sec }}\"\n        cacheable: true\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ y }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"63_role_strip": {map[string]string{
			"hosts.ini":                 "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"roles/r/defaults/main.yml": "d_sec: ZZSpv\n",
			"roles/r/tasks/main.yml":    "- set_fact:\n    ansible_zz: \"{{ d_sec }}\"\n    cacheable: true\n- name: hid\n  user:\n    name: deploy\n    password: \"{{ ansible_facts.zz }}\"\n- name: ctl2\n  file:\n    path: \"/opt/{{ d_sec }}\"\n    state: directory\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  roles:\n    - r\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"31_failed_task": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - block:\n        - fail:\n            msg: \"{{ p_sec }}\"\n      rescue:\n        - name: hid\n          user:\n            name: deploy\n            password: \"{{ ansible_failed_task }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"61_failed_result_whole": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - block:\n        - fail:\n            msg: \"{{ p_sec }}\"\n      rescue:\n        - name: hid\n          user:\n            name: deploy\n            password: \"{{ ansible_failed_result }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"62_failed_result_cmd": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - block:\n        - command: \"false {{ p_sec }}\"\n      rescue:\n        - name: hid\n          user:\n            name: deploy\n            password: \"{{ ansible_failed_result.cmd }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"79_task_name_failed": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - block:\n        - name: \"n {{ p_sec }}\"\n          command: \"false\"\n      rescue:\n        - name: hid\n          user:\n            name: deploy\n            password: \"{{ ansible_failed_task.name }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"65_role_failed": {map[string]string{
			"hosts.ini":                 "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"roles/r/defaults/main.yml": "d_sec: ZZSpv\n",
			"roles/r/tasks/main.yml":    "- block:\n    - fail:\n        msg: \"{{ d_sec }}\"\n  rescue:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_failed_task }}\"\n- name: ctl2\n  file:\n    path: \"/opt/{{ d_sec }}\"\n    state: directory\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  roles:\n    - r\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"32_env_fact": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: true\n  environment:\n    ZZS: \"{{ p_sec }}\"\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_facts.env.ZZS }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"33_env_top": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: true\n  environment:\n    ZZS: \"{{ p_sec }}\"\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_env.ZZS }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"66_env_whole": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: true\n  environment:\n    ZZS: \"{{ p_sec }}\"\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_env }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"34_env_task": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - setup:\n      environment:\n        ZZS: \"{{ p_sec }}\"\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_env.ZZS }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"77_env_via_var": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: true\n  environment:\n    ZZS: \"{{ p_sec }}\"\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n    y: \"{{ ansible_env.ZZS }}\"\n\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ y }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"64_role_env": {map[string]string{
			"hosts.ini":                 "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"roles/r/defaults/main.yml": "d_sec: ZZSpv\n",
			"roles/r/tasks/main.yml":    "- setup:\n  environment:\n    ZZS: \"{{ d_sec }}\"\n- name: hid\n  user:\n    name: deploy\n    password: \"{{ ansible_env.ZZS }}\"\n- name: ctl2\n  file:\n    path: \"/opt/{{ d_sec }}\"\n    state: directory\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  roles:\n    - r\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"41_getent": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - getent:\n        database: passwd\n        key: \"{{ p_sec }}\"\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ getent_passwd }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"42_getent_facts": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - getent:\n        database: passwd\n        key: \"{{ p_sec }}\"\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_facts.getent_passwd }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"69_shell_roundtrip": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - shell: \"echo {{ p_sec }} > {{ playbook_dir }}/tmpf\"\n    - command: \"cat {{ playbook_dir }}/tmpf\"\n      register: r\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ r.stdout }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"70_lineinfile_local": {map[string]string{
			"facts.d/.keep": "",
			"hosts.ini":     "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":      "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - lineinfile:\n        path: \"{{ playbook_dir }}/facts.d/x.fact\"\n        line: '{\"k\": \"{{ p_sec }}\"}'\n        create: true\n    - setup:\n        fact_path: \"{{ playbook_dir }}/facts.d\"\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_local.x.k }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeRole(t, tc.files)
			opts := Options{Roles: true}
			if _, ok := tc.files["hosts.ini"]; ok {
				i, err := ReadInventory(filepath.Join(dir, "hosts.ini"))
				if err != nil {
					t.Fatal(err)
				}
				opts.Inventory = i
			}
			res, err := ConvertWith(filepath.Join(dir, "site.yml"), opts)
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range tc.absent {
				leaks(t, res, s)
			}
			if _, ok := tc.files["roles/r/tasks/main.yml"]; ok {
				if res, err = ConvertRole(filepath.Join(dir, "roles", "r")); err != nil {
					t.Fatal(err)
				}
				for _, s := range tc.absent {
					leaks(t, res, s)
				}
			}
		})
	}
	// Under -role too.
	for name, task := range map[string]string{
		"role fact":       "- user: {name: u, password: \"{{ ansible_hostname }}\"}\n",
		"role env":        "- user: {name: u, password: \"{{ ansible_env.HOME }}\"}\n",
		"role register":   "- command: cat /etc/pw\n  register: out\n- user: {name: u, password: \"{{ out.stdout }}\"}\n",
		"role getent":     "- getent: {database: passwd, key: root}\n- user: {name: u, password: \"{{ getent_passwd.root[0] }}\"}\n",
		"role lookup env": "- user: {name: u, password: \"{{ lookup('vars', 'ansible_env') }}\"}\n",
		"role local":      "- user: {name: u, password: \"{{ ansible_local.app.pw }}\"}\n",
	} {
		t.Run(name, func(t *testing.T) {
			treeLeaks(t, rescan13("role/tasks/main.yml", task+secretLine("seed")), nil)
		})
	}
}

// A name no file defines may be a fact a module sets without the
// ansible_ prefix, as package_facts sets packages, where the tree runs
// one that can; a task's or a block's remote_user sets ansible_user; and
// a filter or loop that reads the controller's files isn't trusted
// (#2220 rescan 29).
func TestSecretPathsRescan29(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	for name, tc := range map[string]struct {
		files  map[string]string
		absent []string
	}{
		"b02_mount_lit": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - copy:\n        content: \"{{ p_sec }} /mnt/x ext4 defaults 0 0\\n\"\n        dest: /private/tmp/r28/mtab\n    - mount_facts:\n        sources: [/private/tmp/r28/mtab]\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ mount_points }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"b03_services": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - service:\n        name: \"{{ p_sec }}\"\n        state: started\n      when: false\n    - service_facts:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ services }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"b04_packages": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - package_facts:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ packages }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"b06_via_var": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n    y: \"{{ mount_points }}\"\n\n  tasks:\n    - copy:\n        content: \"{{ p_sec }} /mnt/x ext4 defaults 0 0\\n\"\n        dest: /private/tmp/r28/mtab\n    - mount_facts:\n        sources: [/private/tmp/r28/mtab]\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ y }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"b08_discovered": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ discovered_interpreter_python }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"b09_packages_apk": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - copy:\n        content: '[{\"name\": \"{{ p_sec }}\", \"version\": \"1.0-r0\"}]'\n        dest: /private/tmp/r28/apkdb\n    - package_facts:\n        manager: apk\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ packages }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"h01_role_mount": {map[string]string{
			"hosts.ini":                 "[web]\nh1 ansible_host=10.0.0.1\n",
			"roles/r/defaults/main.yml": "d_sec: ZZSpv\n",
			"roles/r/tasks/main.yml":    "- copy:\n    content: \"{{ d_sec }} /mnt/x ext4 defaults 0 0\\n\"\n    dest: /private/tmp/r28/mtab\n- mount_facts:\n    sources: [/private/tmp/r28/mtab]\n- name: hid\n  user:\n    name: deploy\n    password: \"{{ mount_points }}\"\n- name: ctl2\n  file:\n    path: \"/opt/{{ d_sec }}\"\n    state: directory\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  roles:\n    - r\n",
		}, []string{"ZZSpv"}},
		"d01_task_remote_user": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_user }}\"\n      remote_user: \"{{ p_sec }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"d02_block_remote_user": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - block:\n        - name: hid\n          user:\n            name: deploy\n            password: \"{{ ansible_ssh_user }}\"\n      remote_user: \"{{ p_sec }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"h02_role_remote_user": {map[string]string{
			"hosts.ini":                 "[web]\nh1 ansible_host=10.0.0.1\n",
			"roles/r/defaults/main.yml": "d_sec: ZZSpv\n",
			"roles/r/tasks/main.yml":    "- name: hid\n  user:\n    name: deploy\n    password: \"{{ ansible_user }}\"\n  remote_user: \"{{ d_sec }}\"\n- name: ctl2\n  file:\n    path: \"/opt/{{ d_sec }}\"\n    state: directory\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  roles:\n    - r\n",
		}, []string{"ZZSpv"}},
		"e01_fileglob_filter": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n    pat: /private/tmp/r28/gl/*\n\n  tasks:\n    - file:\n        path: \"/private/tmp/r28/gl/{{ p_sec }}\"\n        state: touch\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ pat | fileglob }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"e02_with_fileglob": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - file:\n        path: \"/private/tmp/r28/gl/{{ p_sec }}\"\n        state: touch\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ item }}\"\n      with_fileglob: /private/tmp/r28/gl/*\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"e04_realpath": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n    lk: /private/tmp/r28/lk\n\n  tasks:\n    - file:\n        src: \"/private/tmp/r28/gl/{{ p_sec }}\"\n        dest: /private/tmp/r28/lk\n        state: link\n        force: true\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ lk | realpath }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"d08_ssh_hostkey": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: true\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_ssh_host_key_rsa_public }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeRole(t, tc.files)
			opts := Options{Roles: true}
			if _, ok := tc.files["hosts.ini"]; ok {
				i, err := ReadInventory(filepath.Join(dir, "hosts.ini"))
				if err != nil {
					t.Fatal(err)
				}
				opts.Inventory = i
			}
			res, err := ConvertWith(filepath.Join(dir, "site.yml"), opts)
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range tc.absent {
				leaks(t, res, s)
			}
			if _, ok := tc.files["roles/r/tasks/main.yml"]; ok {
				if res, err = ConvertRole(filepath.Join(dir, "roles", "r")); err != nil {
					t.Fatal(err)
				}
				for _, s := range tc.absent {
					leaks(t, res, s)
				}
			}
		})
	}
	// A password argument is a secret signal, so every name is withheld,
	// whatever facts the role gathers (#2220, the blunt rule; rescan 30
	// kept the default where only builtin fact modules ran).
	role := map[string]string{"role/defaults/main.yml": "flag: \"on\"\n", "role/tasks/main.yml": "- user: {name: u, password: \"{{ app_password }}\"}\n" + secretLine("flag")}
	t.Run("input, builtin only", func(t *testing.T) {
		res, err := ConvertRole(filepath.Join(writeRole(t, role), "role"))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(res.Files["README.md"]), "`flag` | `\"on\"`") {
			t.Errorf("flag kept its default:\n%s", res.Files["README.md"])
		}
	})
	for name, tc := range map[string]struct {
		task string
		kept bool
	}{
		"package_facts":           {"- package_facts:\n", false},
		"package_facts, packages": {"- package_facts:\n- user: {name: v, password: \"{{ packages }}\"}\n", false},
		"collection facts":        {"- community.general.java_facts:\n", false},
	} {
		t.Run("input, "+name, func(t *testing.T) {
			withFacts := maps.Clone(role)
			withFacts["role/defaults/main.yml"] = "flag: \"on\"\npackages: [a]\n"
			withFacts["role/tasks/main.yml"] = tc.task + role["role/tasks/main.yml"]
			res, err := ConvertRole(filepath.Join(writeRole(t, withFacts), "role"))
			if err != nil {
				t.Fatal(err)
			}
			if kept := strings.Contains(string(res.Files["README.md"]), "`flag` | `\"on\"`"); kept != tc.kept {
				t.Errorf("flag kept its default: %v, want %v:\n%s", kept, tc.kept, res.Files["README.md"])
			}
		})
	}
}

// An injected fact beats every file's value, so a name a module whose
// facts' names aren't known could set withholds every name, defined or
// not; facts_modules anywhere trips the no_log gate; and the names
// MAGIC_VARIABLE_MAPPING gives one setting by tie to each other (#2220
// rescan 30).
func TestSecretPathsRescan30(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	t.Setenv("ANSIBLE_FACTS_MODULES", "")
	for name, tc := range map[string]struct {
		files  map[string]string
		absent []string
	}{
		"g01_facts_modules_var": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n  tasks:\n    - copy:\n        content: '[{\"name\": \"{{ p_sec }}\", \"version\": \"1.0-r0\"}]'\n        dest: /private/tmp/r29/apkdb\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n- hosts: web\n  vars:\n    ansible_facts_modules: [package_facts]\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ packages }}\"\n",
		}, []string{"ZZSpv"}},
		"g02_facts_modules_cfg": {map[string]string{
			"ansible.cfg": "[defaults]\nfacts_modules = package_facts\n",
			"hosts.ini":   "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":    "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n  tasks:\n    - copy:\n        content: '[{\"name\": \"{{ p_sec }}\", \"version\": \"1.0-r0\"}]'\n        dest: /private/tmp/r29/apkdb\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n- hosts: web\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ packages }}\"\n",
		}, []string{"ZZSpv"}},
		"g03_facts_modules_gv": {map[string]string{
			"group_vars/all.yml": "ansible_facts_modules:\n  - ansible.builtin.package_facts\n",
			"hosts.ini":          "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":           "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n  tasks:\n    - copy:\n        content: '[{\"name\": \"{{ p_sec }}\", \"version\": \"1.0-r0\"}]'\n        dest: /private/tmp/r29/apkdb\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n- hosts: web\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ packages }}\"\n",
		}, []string{"ZZSpv"}},
		"k03_keyfile_alias": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n    ansible_ssh_private_key_file: \"{{ p_sec }}\"\n\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_private_key_file }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"k04_keyfile_alias_rev": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n    ansible_private_key_file: \"{{ p_sec }}\"\n\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_ssh_private_key_file }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"k05_host_alias": {map[string]string{
			"hosts.ini": "[web]\nh1\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n    ansible_ssh_host: \"{{ p_sec }}\"\n\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_host }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"k06_host_alias_rev": {map[string]string{
			"hosts.ini": "[web]\nh1\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n    ansible_host: \"{{ p_sec }}\"\n\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_ssh_host }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"k21_sshport_alias": {map[string]string{
			"hosts.ini": "[web]\nh1\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n    ansible_ssh_port: \"{{ p_sec }}\"\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_port }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"k21n_sshport_alias": {map[string]string{
			"hosts.ini": "[web]\nh1\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n    p_num: 31337\n    ansible_ssh_port: \"{{ p_num }}\"\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_port }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_num }}\"\n        state: directory\n",
		}, []string{"31337"}},
		"k22_port_alias_rev": {map[string]string{
			"hosts.ini": "[web]\nh1\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n    ansible_port: \"{{ p_sec }}\"\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_ssh_port }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"k22n_port_alias_rev": {map[string]string{
			"hosts.ini": "[web]\nh1\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n    p_num: 31337\n    ansible_port: \"{{ p_num }}\"\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_ssh_port }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_num }}\"\n        state: directory\n",
		}, []string{"31337"}},
		"k24_taskvars_keyfile": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_private_key_file }}\"\n      vars:\n        ansible_ssh_private_key_file: \"{{ p_sec }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"k28_ssh_host_ssh": {map[string]string{
			"hosts.ini": "[web]\nh1\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  connection: ssh\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n    ansible_ssh_host: \"{{ p_sec }}\"\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_host }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"k29_keyfile_gv": {map[string]string{
			"group_vars/all.yml": "ansible_ssh_private_key_file: \"{{ p_sec }}\"\n",
			"hosts.ini":          "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":           "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_private_key_file }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"k31_host_alias_invuser": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n    ansible_host: \"{{ p_sec }}\"\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ ansible_ssh_host }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"n01_groupvars": {map[string]string{
			"group_vars/all.yml": "mount_points: plain\n",
			"hosts.ini":          "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":           "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - copy:\n        content: \"{{ p_sec }} /mnt/x ext4 defaults 0 0\\n\"\n        dest: /private/tmp/r29/mtab\n    - mount_facts:\n        sources: [/private/tmp/r29/mtab]\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ mount_points }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"n02_invvar": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy mount_points=plain\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - copy:\n        content: \"{{ p_sec }} /mnt/x ext4 defaults 0 0\\n\"\n        dest: /private/tmp/r29/mtab\n    - mount_facts:\n        sources: [/private/tmp/r29/mtab]\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ mount_points }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"n03_othertask_vars": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - copy:\n        content: \"{{ p_sec }} /mnt/x ext4 defaults 0 0\\n\"\n        dest: /private/tmp/r29/mtab\n    - mount_facts:\n        sources: [/private/tmp/r29/mtab]\n\n    - debug:\n        msg: \"{{ mount_points }}\"\n      vars:\n        mount_points: plain\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ mount_points }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"n04_otherplay_vars": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - copy:\n        content: \"{{ p_sec }} /mnt/x ext4 defaults 0 0\\n\"\n        dest: /private/tmp/r29/mtab\n    - mount_facts:\n        sources: [/private/tmp/r29/mtab]\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ mount_points }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n- hosts: web\n  gather_facts: false\n  vars:\n    mount_points: plain\n  tasks:\n    - debug:\n        msg: \"{{ mount_points }}\"\n",
		}, []string{"ZZSpv"}},
		"n05_roledefault": {map[string]string{
			"hosts.ini":                 "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"roles/r/defaults/main.yml": "mount_points: plain\n",
			"roles/r/tasks/main.yml":    "- debug:\n    msg: \"{{ mount_points }}\"\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  roles:\n    - r\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - copy:\n        content: \"{{ p_sec }} /mnt/x ext4 defaults 0 0\\n\"\n        dest: /private/tmp/r29/mtab\n    - mount_facts:\n        sources: [/private/tmp/r29/mtab]\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ mount_points }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"n06_setfact_never": {map[string]string{
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - copy:\n        content: \"{{ p_sec }} /mnt/x ext4 defaults 0 0\\n\"\n        dest: /private/tmp/r29/mtab\n    - mount_facts:\n        sources: [/private/tmp/r29/mtab]\n\n    - set_fact:\n        mount_points: plain\n      when: false\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ mount_points }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"n07_via_var": {map[string]string{
			"group_vars/all.yml": "mount_points: plain\n",
			"hosts.ini":          "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":           "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n    y: \"{{ mount_points }}\"\n\n  tasks:\n    - copy:\n        content: \"{{ p_sec }} /mnt/x ext4 defaults 0 0\\n\"\n        dest: /private/tmp/r29/mtab\n    - mount_facts:\n        sources: [/private/tmp/r29/mtab]\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ y }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
		"n08_hostvars_file": {map[string]string{
			"host_vars/h1.yml": "mount_points: plain\n",
			"hosts.ini":        "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":         "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - copy:\n        content: \"{{ p_sec }} /mnt/x ext4 defaults 0 0\\n\"\n        dest: /private/tmp/r29/mtab\n    - mount_facts:\n        sources: [/private/tmp/r29/mtab]\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ mount_points }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		}, []string{"ZZSpv"}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeRole(t, tc.files)
			opts := Options{Roles: true}
			if _, ok := tc.files["hosts.ini"]; ok {
				i, err := ReadInventory(filepath.Join(dir, "hosts.ini"))
				if err != nil {
					t.Fatal(err)
				}
				opts.Inventory = i
			}
			res, err := ConvertWith(filepath.Join(dir, "site.yml"), opts)
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range tc.absent {
				leaks(t, res, s)
			}
		})
	}
	// Under -role too.
	for name, files := range map[string]map[string]string{
		"role facts_modules":    rescan13("role/tasks/main.yml", "- user: {name: u, password: \"{{ app_password }}\"}\n"+secretLine("seed"), "role/vars/main.yml", "ansible_facts_modules: [x.y.facts]\n"),
		"role key alias":        rescan13("role/tasks/main.yml", "- user: {name: u, password: \"{{ ansible_ssh_private_key_file }}\"}\n", "role/vars/main.yml", "ansible_private_key_file: \"{{ seed }}\"\n"),
		"role host alias":       rescan13("role/tasks/main.yml", "- user: {name: u, password: \"{{ ansible_host }}\"}\n", "role/vars/main.yml", "ansible_ssh_host: \"{{ seed }}\"\n"),
		"role collection facts": rescan13("role/tasks/main.yml", "- community.general.java_facts:\n- user: {name: u, password: \"{{ seed }}\"}\n"),
	} {
		t.Run(name, func(t *testing.T) { treeLeaks(t, files, nil) })
	}
	t.Run("ANSIBLE_FACTS_MODULES", func(t *testing.T) {
		t.Setenv("ANSIBLE_FACTS_MODULES", "x.y.facts")
		treeLeaks(t, rescan13("role/tasks/main.yml", "- user: {name: u, password: \"{{ app_password }}\"}\n"+secretLine("seed")), nil)
	})
}

// package and service run the module use, ansible_package_use or the
// host's pkg_mgr or service_mgr names and pass on its facts; and an
// inventory outside the playbook's directory gets the no_log gate too
// (#2220 rescan 31).
func TestSecretPathsRescan31(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	t.Setenv("ANSIBLE_FACTS_MODULES", "")
	for name, files := range map[string]map[string]string{
		"c2_q01_package_use": {
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - copy:\n        content: \"{{ p_sec }} /mnt/x ext4 defaults 0 0\\n\"\n        dest: /private/tmp/r30/mtab\n    - package:\n        use: mount_facts\n        sources: [/private/tmp/r30/mtab]\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ mount_points }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"c2_q02_service_use": {
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - copy:\n        content: \"{{ p_sec }} /mnt/x ext4 defaults 0 0\\n\"\n        dest: /private/tmp/r30/mtab\n    - service:\n        use: mount_facts\n        sources: [/private/tmp/r30/mtab]\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ mount_points }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"c2_q03_package_use_var": {
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n    ansible_package_use: mount_facts\n  tasks:\n    - copy:\n        content: \"{{ p_sec }} /mnt/x ext4 defaults 0 0\\n\"\n        dest: /private/tmp/r30/mtab\n    - package:\n        sources: [/private/tmp/r30/mtab]\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ mount_points }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"c2_q04_package_use_fqcn": {
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - copy:\n        content: \"{{ p_sec }} /mnt/x ext4 defaults 0 0\\n\"\n        dest: /private/tmp/r30/mtab\n    - ansible.builtin.package:\n        use: ansible.builtin.mount_facts\n        sources: [/private/tmp/r30/mtab]\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ mount_points }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"c2_q05_package_use_defined": {
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n    mount_points: plain\n  tasks:\n    - copy:\n        content: \"{{ p_sec }} /mnt/x ext4 defaults 0 0\\n\"\n        dest: /private/tmp/r30/mtab\n    - package:\n        use: mount_facts\n        sources: [/private/tmp/r30/mtab]\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ mount_points }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"c2_q07_pkg_mgr_cacheable": {
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - copy:\n        content: \"{{ p_sec }} /mnt/x ext4 defaults 0 0\\n\"\n        dest: /private/tmp/r30/mtab\n    - set_fact:\n        pkg_mgr: mount_facts\n        cacheable: true\n    - package:\n        sources: [/private/tmp/r30/mtab]\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ mount_points }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"c2_q08_service_mgr_cacheable": {
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n\n  tasks:\n    - copy:\n        content: \"{{ p_sec }} /mnt/x ext4 defaults 0 0\\n\"\n        dest: /private/tmp/r30/mtab\n    - set_fact:\n        service_mgr: mount_facts\n        cacheable: true\n    - service:\n        sources: [/private/tmp/r30/mtab]\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ mount_points }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"c2_q09_use_jinja": {
			"hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: mount\n    p_sec: ZZSpv\n\n  tasks:\n    - copy:\n        content: \"{{ p_sec }} /mnt/x ext4 defaults 0 0\\n\"\n        dest: /private/tmp/r30/mtab\n    - package:\n        use: \"{{ p_other }}_facts\"\n        sources: [/private/tmp/r30/mtab]\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ mount_points }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"c4_r04_package_use": {
			"roles/r/defaults/main.yml": "r_ctl: ctlv4lue\nr_sec: ZZSpv\nmount_points: plain\n",
			"roles/r/tasks/main.yml":    "- copy:\n    content: \"{{ r_sec }} /mnt/x ext4 defaults 0 0\\n\"\n    dest: /private/tmp/r30/mtab\n  notify: h\n- package:\n    use: mount_facts\n    sources: [/private/tmp/r30/mtab]\n- name: hid\n  user:\n    name: deploy\n    password: \"{{ mount_points }}\"\n- name: ctl1\n  file:\n    path: \"/etc/{{ r_ctl }}\"\n    state: directory\n",
		},
		"c4_r13_service_use": {
			"roles/r/defaults/main.yml": "r_ctl: ctlv4lue\nr_sec: ZZSpv\nmount_points: plain\n",
			"roles/r/tasks/main.yml":    "- copy:\n    content: \"{{ r_sec }} /mnt/x ext4 defaults 0 0\\n\"\n    dest: /private/tmp/r30/mtab\n  notify: h\n- service:\n    use: mount_facts\n    sources: [/private/tmp/r30/mtab]\n- name: hid\n  user:\n    name: deploy\n    password: \"{{ mount_points }}\"\n- name: ctl1\n  file:\n    path: \"/etc/{{ r_ctl }}\"\n    state: directory\n",
		},
		"c7_g04_inv_outside_var": {
			"inv/hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n[web:vars]\nansible_facts_modules=package_facts\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n  tasks:\n    - copy:\n        content: '[{\"name\": \"{{ p_sec }}\", \"version\": \"1.0-r0\"}]'\n        dest: /private/tmp/r30/apkdb\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n- hosts: web\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ packages }}\"\n",
		},
		"c7_g05_inv_outside_gv": {
			"inv/group_vars/all.yml": "ansible_facts_modules: [package_facts]\n",
			"inv/hosts.ini":          "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"play/site.yml":          "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n  tasks:\n    - copy:\n        content: '[{\"name\": \"{{ p_sec }}\", \"version\": \"1.0-r0\"}]'\n        dest: /private/tmp/r30/apkdb\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n- hosts: web\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ packages }}\"\n",
		},
		"c7_g06_inv_outside_hv": {
			"inv/host_vars/h1.yml": "ansible_facts_modules: [package_facts]\n",
			"inv/hosts.ini":        "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"play/site.yml":        "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n  tasks:\n    - copy:\n        content: '[{\"name\": \"{{ p_sec }}\", \"version\": \"1.0-r0\"}]'\n        dest: /private/tmp/r30/apkdb\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n- hosts: web\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ packages }}\"\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeRole(t, files)
			var res Result
			var err error
			convertWith := func(site, hosts string) {
				i, ierr := ReadInventory(filepath.Join(dir, hosts))
				if ierr != nil {
					t.Fatal(ierr)
				}
				res, err = ConvertWith(filepath.Join(dir, site), Options{Roles: true, Inventory: i})
			}
			switch {
			case files["play/site.yml"] != "":
				convertWith("play/site.yml", "inv/hosts.ini")
			case files["site.yml"] != "":
				convertWith("site.yml", "hosts.ini")
			default:
				res, err = ConvertRole(filepath.Join(dir, "roles", "r"))
			}
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
		})
	}
}

// A YAML merge key in any vars mapping merges its names in; an
// ansible.cfg's inventory, unread without -i, or fact cache, ansible_facts
// set as a variable, a vars_prompt with a literal default, async_status
// and facter_ or ohai_ facts all withhold what they could hide (#2220
// rescan 32).
func TestSecretPathsRescan32(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	t.Setenv("ANSIBLE_FACTS_MODULES", "")
	t.Setenv("ANSIBLE_INVENTORY", "")
	for name, files := range map[string]map[string]string{
		"m10_anchor_merge": {
			"inv/hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n    p_map: &a {x: \"{{ p_sec }}\"}\n    <<: *a\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"m11_merge_list": {
			"inv/hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n    <<: [{x: \"{{ p_sec }}\"}]\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"m12_role_only": {
			"inv/hosts.ini":                  "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"play/roles/r/defaults/main.yml": "r_sec: ZZSpv\nr_ctl: ctlv4lue\n<<: {x: \"{{ r_sec }}\"}\n",
			"play/roles/r/tasks/main.yml":    "- name: hid\n  user:\n    name: deploy\n    password: \"{{ x }}\"\n",
			"play/site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n  roles:\n    - role: r\n  tasks:\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"m2_role_defaults_merge": {
			"inv/hosts.ini":                  "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"play/roles/r/defaults/main.yml": "<<: {x: \"{{ p_sec }}\"}\n",
			"play/roles/r/tasks/main.yml":    "- name: hid\n  user:\n    name: deploy\n    password: \"{{ x }}\"\n",
			"play/site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n  roles:\n    - role: r\n  tasks:\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"m2b_role_vars_merge": {
			"inv/hosts.ini":               "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"play/roles/r/tasks/main.yml": "- name: hid\n  user:\n    name: deploy\n    password: \"{{ x }}\"\n",
			"play/roles/r/vars/main.yml":  "<<: {x: \"{{ p_sec }}\"}\n",
			"play/site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n  roles:\n    - role: r\n  tasks:\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"m3_gv_merge": {
			"inv/hosts.ini":           "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"play/group_vars/all.yml": "<<: {x: \"{{ p_sec }}\"}\n",
			"play/site.yml":           "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"m4_vars_files_merge": {
			"inv/hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars_files: [v.yml]\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
			"play/v.yml":    "<<: {x: \"{{ p_sec }}\"}\n",
		},
		"m5_taskvars_merge": {
			"inv/hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n      vars:\n        <<: {x: \"{{ p_sec }}\"}\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"m8_include_vars_merge": {
			"inv/hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n  tasks:\n    - include_vars: v.yml\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
			"play/v.yml":    "<<: {x: \"{{ p_sec }}\"}\n",
		},
		"w01_af_playvar": {
			"inv/hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n    ansible_facts: {pkg_mgr: mount_facts}\n  tasks:\n    - copy:\n        content: \"{{ p_sec }} /mnt/x ext4 defaults 0 0\\n\"\n        dest: /private/tmp/r31/mtab\n    - package:\n        sources: [/private/tmp/r31/mtab]\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ mount_points }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"w02_af_playvar_svc": {
			"inv/hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n    ansible_facts: {service_mgr: mount_facts}\n  tasks:\n    - copy:\n        content: \"{{ p_sec }} /mnt/x ext4 defaults 0 0\\n\"\n        dest: /private/tmp/r31/mtab\n    - service:\n        sources: [/private/tmp/r31/mtab]\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ mount_points }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"w04_vars_prompt": {
			"inv/hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars_prompt:\n    - name: ansible_package_use\n      default: mount_facts\n      private: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n  tasks:\n    - copy:\n        content: \"{{ p_sec }} /mnt/x ext4 defaults 0 0\\n\"\n        dest: /private/tmp/r31/mtab\n    - package:\n        sources: [/private/tmp/r31/mtab]\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ mount_points }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"w07_factcache": {
			"inv/hosts.ini":    "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"play/ansible.cfg": "[defaults]\nfact_caching = jsonfile\nfact_caching_connection = cache\n",
			"play/cache/s1_h1": "{\"__payload__\": \"{\\\"pkg_mgr\\\": \\\"mount_facts\\\"}\"}\n",
			"play/site.yml":    "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n  tasks:\n    - copy:\n        content: \"{{ p_sec }} /mnt/x ext4 defaults 0 0\\n\"\n        dest: /private/tmp/r31/mtab\n    - package:\n        sources: [/private/tmp/r31/mtab]\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ mount_points }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"w08_async_status": {
			"inv/hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n    ansible_async_dir: /private/tmp/r31/async\n  tasks:\n    - copy:\n        content: '{\"ansible_facts\": {\"foo\": \"{{ p_sec }}\"}, \"finished\": 1, \"changed\": false}'\n        dest: /private/tmp/r31/async/j1\n    - async_status:\n        jid: j1\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ foo }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"w09_facter": {
			"inv/hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n  tasks:\n    - copy:\n        content: '{\"sec\": \"{{ p_sec }}\"}'\n        dest: /private/tmp/r31/facterdb\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n- hosts: web\n  gather_subset: [facter]\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ facter_sec }}\"\n",
		},
		"w09b_facter_default": {
			"inv/hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n  tasks:\n    - copy:\n        content: '{\"sec\": \"{{ p_sec }}\"}'\n        dest: /private/tmp/r31/facterdb\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n- hosts: web\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ facter_sec }}\"\n",
		},
		"w12_merge_vars": {
			"inv/hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n    <<: {ansible_package_use: mount_facts}\n  tasks:\n    - copy:\n        content: \"{{ p_sec }} /mnt/x ext4 defaults 0 0\\n\"\n        dest: /private/tmp/r31/mtab\n    - package:\n        sources: [/private/tmp/r31/mtab]\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ mount_points }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"w18_cfg_inventory": {
			"inv/hosts.ini":           "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"inv2/group_vars/all.yml": "ansible_package_use: mount_facts\n",
			"inv2/hosts.ini":          "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"play/ansible.cfg":        "[defaults]\ninventory = ../inv2/hosts.ini\n",
			"play/site.yml":           "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n  tasks:\n    - copy:\n        content: \"{{ p_sec }} /mnt/x ext4 defaults 0 0\\n\"\n        dest: /private/tmp/r31/mtab\n    - package:\n        sources: [/private/tmp/r31/mtab]\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ mount_points }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"w21_af_taskvars": {
			"inv/hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n  tasks:\n    - copy:\n        content: \"{{ p_sec }} /mnt/x ext4 defaults 0 0\\n\"\n        dest: /private/tmp/r31/mtab\n    - package:\n        sources: [/private/tmp/r31/mtab]\n      vars:\n        ansible_facts: {pkg_mgr: mount_facts}\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ mount_points }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"w22_af_svc_taskvars": {
			"inv/hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n  tasks:\n    - copy:\n        content: \"{{ p_sec }} /mnt/x ext4 defaults 0 0\\n\"\n        dest: /private/tmp/r31/mtab\n    - service:\n        sources: [/private/tmp/r31/mtab]\n      vars:\n        ansible_facts: {service_mgr: mount_facts}\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ mount_points }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"w28_gv_af": {
			"inv/hosts.ini":           "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"play/group_vars/all.yml": "ansible_facts: {pkg_mgr: mount_facts}\n",
			"play/site.yml":           "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n  tasks:\n    - copy:\n        content: \"{{ p_sec }} /mnt/x ext4 defaults 0 0\\n\"\n        dest: /private/tmp/r31/mtab\n    - package:\n        sources: [/private/tmp/r31/mtab]\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ mount_points }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"x01_cfg_inv_tie": {
			"inv/hosts.ini":           "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"inv2/group_vars/all.yml": "x: \"{{ p_sec }}\"\n",
			"inv2/hosts.ini":          "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"play/ansible.cfg":        "[defaults]\ninventory = ../inv2/hosts.ini\n",
			"play/site.yml":           "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"x05_cache_tie": {
			"inv/hosts.ini":    "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"play/ansible.cfg": "[defaults]\nfact_caching = jsonfile\nfact_caching_connection = cache\n",
			"play/cache/s1_h1": "{\"__payload__\": \"{\\\"x\\\": {\\\"value\\\": \\\"{{ p_sec }}\\\", \\\"tags\\\": [{\\\"__ansible_type\\\": \\\"TrustedAsTemplate\\\"}], \\\"__ansible_type\\\": \\\"_AnsibleTaggedStr\\\"}}\"}\n",
			"play/site.yml":    "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"x10d_role_af": {
			"inv/hosts.ini":               "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"play/roles/r/tasks/main.yml": "- copy:\n    content: \"{{ p_sec }} /mnt/x ext4 defaults 0 0\\n\"\n    dest: /private/tmp/r31/mtab\n- package:\n    sources: [/private/tmp/r31/mtab]\n- name: hid\n  user:\n    name: deploy\n    password: \"{{ mount_points }}\"\n",
			"play/roles/r/vars/main.yml":  "ansible_facts: {pkg_mgr: mount_facts}\n",
			"play/site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n  roles:\n    - role: r\n  tasks:\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"x19_merge_tie": {
			"inv/hosts.ini": "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n    <<: {x: \"{{ p_sec }}\"}\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"m6_inv_gv_merge": {
			"inv/group_vars/all.yml": "<<: {x: \"{{ p_sec }}\"}\n",
			"inv/hosts.ini":          "[web]\nh1 ansible_host=10.0.0.1 ansible_user=deploy\n",
			"play/site.yml":          "- hosts: web\n  gather_facts: false\n  vars:\n    p_ctl: ctlv4lue\n    p_other: plain\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl1\n      file:\n        path: \"/etc/{{ p_ctl }}\"\n        state: directory\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeRole(t, files)
			opts := Options{Roles: true}
			if name != "w18_cfg_inventory" && name != "x01_cfg_inv_tie" {
				i, err := ReadInventory(filepath.Join(dir, "inv", "hosts.ini"))
				if err != nil {
					t.Fatal(err)
				}
				opts.Inventory = i
			}
			res, err := ConvertWith(filepath.Join(dir, "play", "site.yml"), opts)
			if err != nil {
				t.Fatal(err)
			}
			// The play's own ZZSpv, where nothing hidden reads it, may show.
			if name != "m12_role_only" {
				leaks(t, res, "ZZS")
			}
			if _, ok := files["play/roles/r/tasks/main.yml"]; ok {
				if res, err = ConvertRole(filepath.Join(dir, "play", "roles", "r")); err != nil {
					t.Fatal(err)
				}
				leaks(t, res, "ZZS")
			}
		})
	}
}

// A merge the scan doesn't read as PyYAML does, or one where a vars
// mapping isn't read, withholds every name; a YAML inventory that merges
// groups, or a TOML one, is refused; and every definition the inventory
// holds ties, whatever hosts: the play names and whichever wins (#2220
// rescan 33).
func TestSecretPathsRescan33(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	t.Setenv("ANSIBLE_FACTS_MODULES", "")
	t.Setenv("ANSIBLE_INVENTORY", "")
	refused := map[string]bool{"i1_group_merge": true, "i2_top_merge": true, "n3_toml": true, "n4_dir_toml": true}
	for name, files := range map[string]map[string]string{
		"g3_loopvar": {
			"inv/hosts.ini": "[web]\nh1\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ it }}\"\n      loop: [\"{{ p_sec }}\"]\n      loop_control:\n        <<: {loop_var: it}\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"h1": {
			"inv/host_vars/127.0.0.1.yml": "x: \"{{ p_sec }}\"\n",
			"inv/host_vars/localhost.yml": "x: \"{{ p_sec }}\"\n",
			"inv/hosts.ini":               "[web]\nh1\n[db]\nd1\n[web:vars]\nx=\"{{ p_sec }}\"\n",
			"play/site.yml":               "- hosts: h1\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"h10": {
			"inv/host_vars/127.0.0.1.yml": "x: \"{{ p_sec }}\"\n",
			"inv/host_vars/localhost.yml": "x: \"{{ p_sec }}\"\n",
			"inv/hosts.ini":               "[web]\nh1\n[db]\nd1\n[web:vars]\nx=\"{{ p_sec }}\"\n",
			"play/site.yml":               "- hosts: \"web:&web\"\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"h11": {
			"inv/host_vars/127.0.0.1.yml": "x: \"{{ p_sec }}\"\n",
			"inv/host_vars/localhost.yml": "x: \"{{ p_sec }}\"\n",
			"inv/hosts.ini":               "[web]\nh1\n[db]\nd1\n[web:vars]\nx=\"{{ p_sec }}\"\n",
			"play/site.yml":               "- hosts: ungrouped:web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"h12": {
			"inv/host_vars/127.0.0.1.yml": "x: \"{{ p_sec }}\"\n",
			"inv/host_vars/localhost.yml": "x: \"{{ p_sec }}\"\n",
			"inv/hosts.ini":               "[web]\nh1\n[db]\nd1\n[web:vars]\nx=\"{{ p_sec }}\"\n",
			"play/site.yml":               "- hosts: \"*\"\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"h13": {
			"inv/host_vars/127.0.0.1.yml": "x: \"{{ p_sec }}\"\n",
			"inv/host_vars/localhost.yml": "x: \"{{ p_sec }}\"\n",
			"inv/hosts.ini":               "[web]\nh1\n[db]\nd1\n[web:vars]\nx=\"{{ p_sec }}\"\n",
			"play/site.yml":               "- hosts: \"{{ tgt | default(\\\"web\\\") }}\"\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"h14": {
			"inv/host_vars/127.0.0.1.yml": "x: \"{{ p_sec }}\"\n",
			"inv/host_vars/localhost.yml": "x: \"{{ p_sec }}\"\n",
			"inv/hosts.ini":               "[web]\nh1\n[db]\nd1\n[web:vars]\nx=\"{{ p_sec }}\"\n",
			"play/site.yml":               "- hosts: localhost\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"h15": {
			"inv/host_vars/127.0.0.1.yml": "x: \"{{ p_sec }}\"\n",
			"inv/host_vars/localhost.yml": "x: \"{{ p_sec }}\"\n",
			"inv/hosts.ini":               "[web]\nh1\n[db]\nd1\n[web:vars]\nx=\"{{ p_sec }}\"\n",
			"play/site.yml":               "- hosts: \"!db\"\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"h16": {
			"inv/host_vars/127.0.0.1.yml": "x: \"{{ p_sec }}\"\n",
			"inv/host_vars/localhost.yml": "x: \"{{ p_sec }}\"\n",
			"inv/hosts.ini":               "[web]\nh1\n[db]\nd1\n[web:vars]\nx=\"{{ p_sec }}\"\n",
			"play/site.yml":               "- hosts: \"h[1:1]\"\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"h17": {
			"inv/host_vars/127.0.0.1.yml": "x: \"{{ p_sec }}\"\n",
			"inv/host_vars/localhost.yml": "x: \"{{ p_sec }}\"\n",
			"inv/hosts.ini":               "[web]\nh1\n[db]\nd1\n[web:vars]\nx=\"{{ p_sec }}\"\n",
			"play/site.yml":               "- hosts: 127.0.0.1\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"h3": {
			"inv/host_vars/127.0.0.1.yml": "x: \"{{ p_sec }}\"\n",
			"inv/host_vars/localhost.yml": "x: \"{{ p_sec }}\"\n",
			"inv/hosts.ini":               "[web]\nh1\n[db]\nd1\n[web:vars]\nx=\"{{ p_sec }}\"\n",
			"play/site.yml":               "- hosts: \"web:!foo\"\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"h4": {
			"inv/host_vars/127.0.0.1.yml": "x: \"{{ p_sec }}\"\n",
			"inv/host_vars/localhost.yml": "x: \"{{ p_sec }}\"\n",
			"inv/hosts.ini":               "[web]\nh1\n[db]\nd1\n[web:vars]\nx=\"{{ p_sec }}\"\n",
			"play/site.yml":               "- hosts: \"w*\"\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"h5": {
			"inv/host_vars/127.0.0.1.yml": "x: \"{{ p_sec }}\"\n",
			"inv/host_vars/localhost.yml": "x: \"{{ p_sec }}\"\n",
			"inv/hosts.ini":               "[web]\nh1\n[db]\nd1\n[web:vars]\nx=\"{{ p_sec }}\"\n",
			"play/site.yml":               "- hosts: [web]\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"h6": {
			"inv/host_vars/127.0.0.1.yml": "x: \"{{ p_sec }}\"\n",
			"inv/host_vars/localhost.yml": "x: \"{{ p_sec }}\"\n",
			"inv/hosts.ini":               "[web]\nh1\n[db]\nd1\n[web:vars]\nx=\"{{ p_sec }}\"\n",
			"play/site.yml":               "- hosts: \"h*\"\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"h7": {
			"inv/host_vars/127.0.0.1.yml": "x: \"{{ p_sec }}\"\n",
			"inv/host_vars/localhost.yml": "x: \"{{ p_sec }}\"\n",
			"inv/hosts.ini":               "[web]\nh1\n[db]\nd1\n[web:vars]\nx=\"{{ p_sec }}\"\n",
			"play/site.yml":               "- hosts: web[0]\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"h8": {
			"inv/host_vars/127.0.0.1.yml": "x: \"{{ p_sec }}\"\n",
			"inv/host_vars/localhost.yml": "x: \"{{ p_sec }}\"\n",
			"inv/hosts.ini":               "[web]\nh1\n[db]\nd1\n[web:vars]\nx=\"{{ p_sec }}\"\n",
			"play/site.yml":               "- hosts: \"~w.*\"\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"h9": {
			"inv/host_vars/127.0.0.1.yml": "x: \"{{ p_sec }}\"\n",
			"inv/host_vars/localhost.yml": "x: \"{{ p_sec }}\"\n",
			"inv/hosts.ini":               "[web]\nh1\n[db]\nd1\n[web:vars]\nx=\"{{ p_sec }}\"\n",
			"play/site.yml":               "- hosts: web,db\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"i1_group_merge": {
			"inv/hosts.yml": "xbase: &b\n  vars:\n    x: \"{{ p_sec }}\"\nall:\n  children:\n    web:\n      <<: *b\n      hosts:\n        h1: {}\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"i2_top_merge": {
			"inv/hosts.yml": "xbase: &b\n  web:\n    hosts:\n      h1: {}\n    vars:\n      x: \"{{ p_sec }}\"\n<<: *b\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"m11_alias_key": {
			"inv/hosts.ini": "[web]\nh1\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n    &m <<: {y: 1}\n    *m : {x: \"{{ p_sec }}\"}\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"m1_tagged_merge": {
			"inv/hosts.ini": "[web]\nh1\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n    !!merge <<: {x: \"{{ p_sec }}\"}\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"m1b_tagged_other": {
			"inv/hosts.ini": "[web]\nh1\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n    !!merge zz: {x: \"{{ p_sec }}\"}\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"m2_two_merge": {
			"inv/hosts.ini": "[web]\nh1\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n    <<: {x: plain}\n    <<: {x: \"{{ p_sec }}\"}\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"m2b_two_merge_tagged": {
			"inv/hosts.ini": "[web]\nh1\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n    <<: {x: plain}\n    !!merge <<: {x: \"{{ p_sec }}\"}\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"m2c_two_merge_nested": {
			"inv/hosts.ini": "[web]\nh1\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n    <<:\n      <<: {x: plain}\n      <<: {x: \"{{ p_sec }}\"}\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"m3_merged_dup": {
			"inv/hosts.ini": "[web]\nh1\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n    <<: {x: plain, x: \"{{ p_sec }}\"}\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"n3_toml": {
			"inv/hosts.toml": "[web.hosts.h1]\n[web.vars]\nx=\"{{p_sec}}\"\n",
			"play/site.yml":  "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"n5_constructed": {
			"inv/group_vars/sg.yml": "x: \"{{ p_sec }}\"\n",
			"inv/hosts.ini":         "[web]\nh1\n",
			"inv/zz.yml":            "<<: {plugin: ansible.builtin.constructed, groups: {sg: \"true\"}}\n",
			"play/site.yml":         "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"p1_group_priority": {
			"inv/hosts.ini": "[web]\nh1\n[a]\nh1\n[b]\nh1\n[a:vars]\nx=\"{{ p_sec }}\"\nansible_group_priority=10\n[b:vars]\nx=plain\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"p9e2": {
			"inv/group_vars/web/sub/z.yml": "x: \"{{ p_sec }}\"\n",
			"inv/group_vars/web/t.yml":     "x: plain\n",
			"inv/hosts.ini":                "[web]\nh1\n",
			"play/site.yml":                "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"p9g": {
			"inv/group_vars/web.yml":   "x: plain\n",
			"inv/group_vars/web/a.yml": "x: \"{{ p_sec }}\"\n",
			"inv/hosts.ini":            "[web]\nh1\n",
			"play/site.yml":            "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"p9h": {
			"inv/group_vars/web":     "x: \"{{ p_sec }}\"\n",
			"inv/group_vars/web.yml": "x: plain\n",
			"inv/hosts.ini":          "[web]\nh1\n",
			"play/site.yml":          "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"q13": {
			"inv/group_vars/web/b.yml":   "x: \"{{ p_sec }}\"\n",
			"inv/group_vars/web/b/z.yml": "x: plain\n",
			"inv/hosts.ini":              "[web]\nh1\n",
			"play/site.yml":              "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"q8": {
			"inv/group_vars/web/a.yml": "x: \"{{ p_sec }}\"\n",
			"inv/group_vars/web/b":     "x: plain\n",
			"inv/hosts.ini":            "[web]\nh1\n",
			"play/site.yml":            "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"q9": {
			"inv/host_vars/h1.yml":   "x: plain\n",
			"inv/host_vars/h1/a.yml": "x: \"{{ p_sec }}\"\n",
			"inv/hosts.ini":          "[web]\nh1\n",
			"play/site.yml":          "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"s4_incvars_2": {
			"inv/hosts.ini": "[web]\nh1\n",
			"play/inc.yml":  "- name: hid\n  user:\n    name: deploy\n    password: \"{{ x }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - include_tasks:\n        file: inc.yml\n      vars:\n        !!merge zz: {x: \"{{ p_sec }}\"}\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"s7_varsfiles_2": {
			"inv/hosts.ini": "[web]\nh1\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  vars_files: [vf.yml]\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
			"play/vf.yml":   "!!merge zz: {x: \"{{ p_sec }}\"}\n",
		},
		"s8_roledef_2": {
			"inv/hosts.ini":                  "[web]\nh1\n",
			"play/roles/r/defaults/main.yml": "!!merge zz: {x: \"{{ p_sec }}\"}\n",
			"play/roles/r/tasks/main.yml":    "- name: hid\n  user:\n    name: deploy\n    password: \"{{ x }}\"\n",
			"play/site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  roles: [r]\n  tasks:\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"t8_taskvars___merge___": {
			"inv/hosts.ini": "[web]\nh1\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n    tm: &t {x: \"{{ p_sec }}\"}\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n      vars:\n        !!merge <<: *t\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"t8_taskvars___merge_zz": {
			"inv/hosts.ini": "[web]\nh1\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n    tm: &t {x: \"{{ p_sec }}\"}\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n      vars:\n        !!merge zz: *t\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"vp_merge": {
			"inv/hosts.ini": "[web]\nh1\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  vars_prompt:\n    - <<: {name: x, prompt: p, default: \"{{ p_sec }}\", private: false}\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"n4_dir_toml": {
			"inv/hosts.ini": "[web]\nh1\n",
			"inv/z.toml":    "[web.vars]\nx=\"{{p_sec}}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeRole(t, files)
			inv := filepath.Join(dir, "inv")
			if name != "n4_dir_toml" {
				m, _ := filepath.Glob(filepath.Join(inv, "hosts.*"))
				inv = m[0]
			}
			i, err := ReadInventory(inv)
			if refused[name] {
				if err == nil {
					t.Fatal("read the inventory")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			res, err := ConvertWith(filepath.Join(dir, "play", "site.yml"), Options{Roles: true, Inventory: i})
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
		})
	}
}

// A map's or a list's value in any inventory source, an alias wherever
// its anchor is written, a merge under a vars key that isn't a keyword,
// and an ansible.cfg key that changes which files Ansible reads all
// withhold what they could hide (#2220 rescan 34).
func TestSecretPathsRescan34(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	t.Setenv("ANSIBLE_FACTS_MODULES", "")
	t.Setenv("ANSIBLE_INVENTORY", "")
	for name, files := range map[string]map[string]string{
		"a10_script_hostmap": {
			"inv/hosts.sh":  "#!/bin/sh\necho '{\"web\":{\"hosts\":[\"h1\"]},\"_meta\":{\"hostvars\":{\"h1\":{\"x\":{\"k\":\"{{ p_sec }}\"}}}}}'\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x.k }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"a2_host_map": {
			"inv/hosts.yml": "all:\n  children:\n    web:\n      hosts:\n        h1:\n          x:\n            k: \"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x.k }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"a6_gvars_map": {
			"inv/hosts.yml": "all:\n  children:\n    web:\n      vars:\n        x: {k: \"{{ p_sec }}\"}\n      hosts:\n        h1: {}\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x.k }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"a8_gvfile_alias_map": {
			"inv/group_vars/web.yml": "a: &a \"{{ p_sec }}\"\nx: {k: *a}\n",
			"inv/hosts.ini":          "[web]\nh1\n",
			"play/site.yml":          "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x.k }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"a9_script_map": {
			"inv/hosts.sh":  "#!/bin/sh\necho '{\"web\":{\"hosts\":[\"h1\"],\"vars\":{\"x\":{\"k\":\"{{ p_sec }}\"}}},\"_meta\":{\"hostvars\":{}}}'\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x.k }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"b10_pbhv_alias_scalar": {
			"inv/hosts.ini":         "[web]\nh1\n",
			"play/host_vars/h1.yml": "a: &a \"{{ p_sec }}\"\nx: *a\n",
			"play/site.yml":         "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"b12_anchor_playname": {
			"inv/hosts.ini": "[web]\nh1\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  name: &a \"{{ p_sec }}\"\n  vars:\n    p_sec: ZZSpv\n    x: *a\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"b16_otherplay_anchor": {
			"inv/hosts.ini": "[web]\nh1\n",
			"play/site.yml": "- hosts: db\n  gather_facts: false\n  vars:\n    q: &a \"{{ p_sec }}\"\n  tasks: []\n- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n    x: *a\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"b3_pbgv_alias_map": {
			"inv/hosts.ini":           "[web]\nh1\n",
			"play/group_vars/web.yml": "a: &a \"{{ p_sec }}\"\nx: {k: *a}\n",
			"play/site.yml":           "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x.k }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"b6_anchor_in_env": {
			"inv/hosts.ini": "[web]\nh1\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  environment:\n    FOO: &a \"{{ p_sec }}\"\n  vars:\n    p_sec: ZZSpv\n    x: {k: *a}\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x.k }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"b7_anchor_in_env_scalar": {
			"inv/hosts.ini": "[web]\nh1\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  environment:\n    FOO: &a \"{{ p_sec }}\"\n  vars:\n    p_sec: ZZSpv\n    x: *a\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"b9_pbgv_alias_scalar": {
			"inv/hosts.ini":           "[web]\nh1\n",
			"play/group_vars/web.yml": "a: &a \"{{ p_sec }}\"\nx: *a\n",
			"play/site.yml":           "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"e1_cfg_yamlext": {
			"inv/hosts.ini":            "[web]\nh1\n",
			"play/ansible.cfg":         "[defaults]\nyaml_valid_extensions = .yml, .vars\n",
			"play/group_vars/web.vars": "x: \"{{ p_sec }}\"\n",
			"play/site.yml":            "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"e1b_cfg_yamlext_inv": {
			"inv/group_vars/web.vars": "x: \"{{ p_sec }}\"\n",
			"inv/hosts.ini":           "[web]\nh1\n",
			"play/ansible.cfg":        "[defaults]\nyaml_valid_extensions = .yml, .vars\n",
			"play/site.yml":           "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"e3_cfg_ignore_ext": {
			"inv/hosts/a.ini":  "[web]\nh1\n",
			"inv/hosts/b.txt":  "[web:vars]\nx={{ p_sec }}\n",
			"play/ansible.cfg": "[defaults]\ninventory_ignore_extensions = .foo\n",
			"play/site.yml":    "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"g10_inv_alias_mapval": {
			"inv/hosts.yml": "all:\n  vars:\n    a: &v {k: \"{{ p_sec }}\"}\n  children:\n    web:\n      hosts:\n        h1: {x: *v}\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZSpv\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ x.k }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
		"k2_nested_vars_key": {
			"inv/hosts.ini": "[web]\nh1\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  environment: &b\n    x: \"{{ p_sec }}\"\n  vars:\n    p_sec: ZZSpv\n    cfg:\n      vars:\n        <<: *b\n  tasks:\n    - name: hid\n      user:\n        name: deploy\n        password: \"{{ cfg['vars'].x }}\"\n    - name: ctl2\n      file:\n        path: \"/opt/{{ p_sec }}\"\n        state: directory\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			if runtime.GOOS == "windows" {
				t.Skip("inventory scripts run on Linux and macOS")
			}
			dir := writeRole(t, files)
			for p, s := range files {
				if strings.HasPrefix(s, "#!") {
					if err := os.Chmod(filepath.Join(dir, p), 0o755); err != nil {
						t.Fatal(err)
					}
				}
			}
			m, _ := filepath.Glob(filepath.Join(dir, "inv", "hosts*"))
			i, err := ReadInventoryRunningScripts(m[0], nil, io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			res, err := ConvertWith(filepath.Join(dir, "play", "site.yml"), Options{Roles: true, Inventory: i})
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
		})
	}
}

// An INI inventory with a line break or a space Ansible's ini plugin
// reads and the converter doesn't is refused; a group_vars or host_vars
// file is read by its extension in any case; and the yaml plugin's
// ANSIBLE_INVENTORY_PLUGIN_EXTS and vars plugins trip the no_log gate
// (#2220 rescan 35).
func TestSecretPathsRescan35(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	t.Setenv("ANSIBLE_FACTS_MODULES", "")
	t.Setenv("ANSIBLE_INVENTORY", "")
	refused := map[string]bool{"L12_ini_comment_ff": true, "L13_ini_us_key": true, "L14_ini_us_key2": true, "L1_ini_linebreak": true, "L2_ini_linebreak": true, "L3_ini_linebreak": true, "L4_ini_linebreak": true, "L5_ini_linebreak": true, "L6_ini_linebreak": true, "L7_ini_linebreak": true, "L8_ini_linebreak": true, "L9_ini_linebreak": true}
	for name, files := range map[string]map[string]string{
		"L12_ini_comment_ff": {
			"inv/hosts.ini": "[web]\nh1\n[web:vars]\n# note\x0cx={{ p_sec }}\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"L13_ini_us_key": {
			"inv/hosts.ini": "[web]\nh1\n[web:vars]\n\x1fx={{ p_sec }}\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"L14_ini_us_key2": {
			"inv/hosts.ini": "[web]\nh1\n[web:vars]\nx\x1f={{ p_sec }}\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"L1_ini_linebreak": {
			"inv/hosts.ini": "[web]\nh1\n[web:vars]\ny=1\x0dx={{ p_sec }}\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"L2_ini_linebreak": {
			"inv/hosts.ini": "[web]\nh1\n[web:vars]\ny=1\x0cx={{ p_sec }}\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"L3_ini_linebreak": {
			"inv/hosts.ini": "[web]\nh1\n[web:vars]\ny=1\x0bx={{ p_sec }}\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"L4_ini_linebreak": {
			"inv/hosts.ini": "[web]\nh1\n[web:vars]\ny=1\x1cx={{ p_sec }}\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"L5_ini_linebreak": {
			"inv/hosts.ini": "[web]\nh1\n[web:vars]\ny=1\x1dx={{ p_sec }}\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"L6_ini_linebreak": {
			"inv/hosts.ini": "[web]\nh1\n[web:vars]\ny=1\x1ex={{ p_sec }}\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"L7_ini_linebreak": {
			"inv/hosts.ini": "[web]\nh1\n[web:vars]\ny=1\u0085x={{ p_sec }}\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"L8_ini_linebreak": {
			"inv/hosts.ini": "[web]\nh1\n[web:vars]\ny=1\u2028x={{ p_sec }}\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"L9_ini_linebreak": {
			"inv/hosts.ini": "[web]\nh1\n[web:vars]\ny=1\u2029x={{ p_sec }}\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"e1_pluginexts_ini": {
			"inv/hosts.ini": ";g: {hosts: {h1: {x: \"{{ p_sec }}\"}}}\nh1 y=a: b=c\n",
			"play/site.yml": "- hosts: all\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"e2_pluginexts_yml": {
			"inv/hosts.yml": "h1 x=\"{{ p_sec }}\" y=a: b=c\n",
			"play/site.yml": "- hosts: all\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"k1_gv_upper_ext": {
			"inv/group_vars/web.YML": "x: \"{{ p_sec }}\"\n",
			"inv/hosts.ini":          "[web]\nh1\n",
			"play/site.yml":          "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"k2_hv_upper_ext": {
			"inv/host_vars/h1.Yaml": "x: \"{{ p_sec }}\"\n",
			"inv/hosts.ini":         "[web]\nh1\n",
			"play/site.yml":         "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			if strings.HasPrefix(name, "e") {
				t.Setenv("ANSIBLE_INVENTORY_PLUGIN_EXTS", ".ini")
			}
			dir := writeRole(t, files)
			m, _ := filepath.Glob(filepath.Join(dir, "inv", "hosts*"))
			i, err := ReadInventory(m[0])
			if refused[name] {
				if err == nil {
					t.Fatal("read the inventory")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			res, err := ConvertWith(filepath.Join(dir, "play", "site.yml"), Options{Roles: true, Inventory: i})
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
		})
	}
	t.Run("vars_plugins_enabled", func(t *testing.T) {
		treeLeaks(t, rescan13("role/tasks/main.yml", secretLine("seed"), "ansible.cfg", "[defaults]\nvars_plugins_enabled = host_group_vars,community.sops.sops\n"), nil)
	})
	t.Run("ANSIBLE_VARS_ENABLED", func(t *testing.T) {
		t.Setenv("ANSIBLE_VARS_ENABLED", "community.sops.sops")
		treeLeaks(t, rescan13("role/tasks/main.yml", secretLine("seed")), nil)
	})
}

// With an inventory, a secret that reaches a name no file outside the
// inventory defines withholds every name, as the inventory's parsers
// could have missed or misread it; a host or group name with a path, a
// YAML inventory of several documents, and playbook_vars_root or
// duplicate_dict_key are refused or trip the gate (#2220 rescan 36).
func TestSecretPathsRescan36(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	t.Setenv("ANSIBLE_FACTS_MODULES", "")
	t.Setenv("ANSIBLE_INVENTORY", "")
	t.Setenv("ANSIBLE_PLAYBOOK_VARS_ROOT", "")
	refused := map[string]bool{"t1_group_traversal": true, "t2_host_traversal": true, "t3_group_traversal_deep": true,
		"m1_multidoc": true, "m4_multidoc_noext": true} // refused since rescan 37
	for name, files := range map[string]map[string]string{
		"a4_semicolon": {
			"inv/hosts.ini": "[web]\nh1 y=a;b x=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"a5_amp": {
			"inv/hosts.ini": "[web]\nh1 y=a&b x=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"a7_gt": {
			"inv/hosts.ini": "[web]\nh1 y=a>b x=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"a6_backtick": {
			"inv/hosts.ini": "[web]\nh1 y=`a x=\"{{ p_sec }}\" z=`b\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"n1_shlex_keyname": {
			"inv/hosts.ini": "[web]\nh1 x\\n=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ xn }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"a1_hexesc": {
			"inv/hosts.ini": "[web]\nh1\n[web:vars]\nx=\"\\x7b\\x7b p_sec \\x7d\\x7d\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"a3_host_hexesc": {
			"inv/hosts.ini": "[web]\nh1 x='\"\\x7b\\x7b p_sec \\x7d\\x7d\"'\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"m1_multidoc": {
			"inv/hosts.yml": "{}\n...\n[web]\nh1 x=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"m4_multidoc_noext": {
			"inv/hosts":     "{}\n...\n[web]\nh1 x=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"m3_pluginlist": {
			"inv/hosts.yml": "{\"plugin\":{y}, \"k=v\":[a#,\"\n[web]\nh1 x='{{ p_sec }}'\n;\"]}\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"m6_vars_int": {
			"inv/hosts.yml": "{\"g\":{\"vars\":5}, \"k=v\":[a#,\"\n[web]\nh1 x='{{ p_sec }}'\n;\"]}\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"m7_hosts_bool": {
			"inv/hosts.yml": "{\"g\":{\"hosts\":true}, \"k=v\":[a#,\"\n[web]\nh1 x='{{ p_sec }}'\n;\"]}\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"m10_bad_timestamp": {
			"inv/hosts.yml": "{\"t=2001-99-99\":2001-99-99, \"k=v\":[a#,\"\n[web]\nh1 x='{{ p_sec }}'\n;\"]}\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"t1_group_traversal": {
			"inv/extra.yml": "x: \"{{ p_sec }}\"\n",
			"inv/hosts.ini": "[web]\nh1\n[../extra]\nh1\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"t2_host_traversal": {
			"inv/hosts.ini": "[web]\n../hx\n",
			"inv/hx.yml":    "x: \"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"t3_group_traversal_deep": {
			"inv/hosts.ini": "[web]\nh1\n[../../other/extra]\nh1\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"pv1_cfg_all": {
			"inv/hosts.ini":                   "[web]\nh1\n",
			"play/ansible.cfg":                "[defaults]\nplaybook_vars_root = all\n",
			"play/roles/r/group_vars/all.yml": "x: \"{{ p_sec }}\"\n",
			"play/roles/r/tasks/main.yml":     "- name: hid\n  user: {name: deploy, password: \"{{ x }}\"}\n",
			"play/site.yml":                   "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  roles:\n    - r\n  tasks:\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"pv3_env": {
			"inv/hosts.ini":                   "[web]\nh1\n",
			"play/roles/r/group_vars/all.yml": "x: \"{{ p_sec }}\"\n",
			"play/roles/r/tasks/main.yml":     "- name: hid\n  user: {name: deploy, password: \"{{ x }}\"}\n",
			"play/site.yml":                   "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  roles:\n    - r\n  tasks:\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"pv4_inc_bottom": {
			"inv/hosts.ini":               "[web]\nh1\n",
			"play/ansible.cfg":            "[defaults]\nplaybook_vars_root = bottom\n",
			"play/site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - include_tasks: sub/inc.yml\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/sub/group_vars/all.yml": "x: \"{{ p_sec }}\"\n",
			"play/sub/inc.yml":            "- name: hid\n  user: {name: deploy, password: \"{{ x }}\"}\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			if name == "pv3_env" {
				t.Setenv("ANSIBLE_PLAYBOOK_VARS_ROOT", "all")
			}
			dir := writeRole(t, files)
			m, _ := filepath.Glob(filepath.Join(dir, "inv", "hosts*"))
			i, err := ReadInventory(m[0])
			if refused[name] {
				if err == nil {
					t.Fatal("read the inventory")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			res, err := ConvertWith(filepath.Join(dir, "play", "site.yml"), Options{Roles: true, Inventory: i})
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
		})
	}
}

// With an inventory, a name counts as defined above it only where every
// play's vars, vars_files or vars_prompt define it: a role default,
// another task's or play's vars and a set_fact don't beat the inventory
// at every read. A filter's or a test's name never reaches the graph, so
// a variable named like one, as first, counts; and a YAML inventory with a
// second document in any form is refused (#2220 rescan 37).
func TestSecretPathsRescan37(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	t.Setenv("ANSIBLE_FACTS_MODULES", "")
	t.Setenv("ANSIBLE_INVENTORY", "")
	refused := map[string]bool{"H3x_m1_multidoc": true}
	for name, files := range map[string]map[string]string{
		"H1_first": {
			"inv/hosts.ini": "[web]\nh1 y=a;b first=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ first }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"H2_roledef": {
			"inv/hosts.ini":                  "[web]\nh1 y=a;b x=\"{{ p_sec }}\"\n",
			"play/roles/r/defaults/main.yml": "x: pub\n",
			"play/roles/r/tasks/main.yml":    "- name: hid\n  user: {name: deploy, password: \"{{ x }}\"}\n",
			"play/site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  roles: [r]\n  tasks:\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"H3_taskvar": {
			"inv/hosts.ini": "[web]\nh1 y=a;b x=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: other\n      debug: {msg: \"{{ x }}\"}\n      vars: {x: pub}\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"H3x_a1_hexesc": {
			"inv/hosts.ini": "[web]\nh1\n[web:vars]\nx=\"\\x7b\\x7b p_sec \\x7d\\x7d\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: other\n      debug: {msg: \"{{ x }}\"}\n      vars: {x: pub}\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"H3x_a5_amp": {
			"inv/hosts.ini": "[web]\nh1 y=a&b x=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: other\n      debug: {msg: \"{{ x }}\"}\n      vars: {x: pub}\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"H3x_m10_bad_timestamp": {
			"inv/hosts.yml": "{\"t=2001-99-99\":2001-99-99, \"k=v\":[a#,\"\n[web]\nh1 x='{{ p_sec }}'\n;\"]}\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: other\n      debug: {msg: \"{{ x }}\"}\n      vars: {x: pub}\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"H3x_m1_multidoc": {
			"inv/hosts.yml": "{}\n...\n[web]\nh1 x=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: other\n      debug: {msg: \"{{ x }}\"}\n      vars: {x: pub}\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"H3x_m3_pluginlist": {
			"inv/hosts.yml": "{\"plugin\":{y}, \"k=v\":[a#,\"\n[web]\nh1 x='{{ p_sec }}'\n;\"]}\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: other\n      debug: {msg: \"{{ x }}\"}\n      vars: {x: pub}\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"H4_item": {
			"inv/hosts.ini": "[web]\nh1 y=a;b item=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ item }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"H5_otherplay": {
			"inv/hosts.ini": "[web]\nh1 y=a;b x=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {x: pub}\n  tasks:\n    - name: o\n      debug: {msg: hi}\n- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"H6_setfact_after": {
			"inv/hosts.ini": "[web]\nh1 y=a;b x=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n    - name: sf\n      set_fact: {x: pub}\n",
		},
		"H7_setfact_when": {
			"inv/hosts.ini": "[web]\nh1 y=a;b x=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: sf\n      set_fact: {x: pub}\n      when: false\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeRole(t, files)
			m, _ := filepath.Glob(filepath.Join(dir, "inv", "hosts*"))
			i, err := ReadInventory(m[0])
			if refused[name] {
				if err == nil {
					t.Fatal("read the inventory")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			res, err := ConvertWith(filepath.Join(dir, "play", "site.yml"), Options{Roles: true, Inventory: i})
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
		})
	}
}

// vars_files is read as Ansible reads it, vars/<name> first, a single file
// as a list of one, and one it can't read, by ~, Jinja or a variable in
// its name, withholds every name; {{ is }} or {{ omit }} reads a variable;
// a YAML 1.1 non-string key defines none; and ... with a comment after it
// ends a document (#2220 rescan 38).
func TestSecretPathsRescan38(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	t.Setenv("ANSIBLE_FACTS_MODULES", "")
	t.Setenv("ANSIBLE_INVENTORY", "")
	noInventory := map[string]bool{"C2b": true, "C14": true, "C15": true, "C17": true}
	refused := map[string]bool{"T7": true}
	for name, files := range map[string]map[string]string{
		"C2": {
			"inv/hosts.ini":        "[web]\nh1 y=a;b x=\"{{ p_sec }}\"\n",
			"play/common.yml":      "x: pub\n",
			"play/site.yml":        "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  vars_files:\n    - common.yml\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/vars/common.yml": "u: 1\n",
		},
		"C2c": {
			"inv/hosts.ini":        "[web]\nh1\n",
			"play/common.yml":      "x: pub\n",
			"play/site.yml":        "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  vars_files: [common.yml]\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/vars/common.yml": "x: \"{{ p_sec }}\"\n",
		},
		"C3a_yes": {
			"inv/hosts.ini": "[web]\nh1 y=a;b yes=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  vars_files:\n    - v.yml\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ yes }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/v.yml":    "yes: pub\n",
		},
		"C3a_on": {
			"inv/hosts.ini": "[web]\nh1 y=a;b on=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  vars_files:\n    - v.yml\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ on }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/v.yml":    "on: pub\n",
		},
		"C3a_null": {
			"inv/hosts.ini": "[web]\nh1 y=a;b null=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  vars_files:\n    - v.yml\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ null }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/v.yml":    "null: pub\n",
		},
		"K_is": {
			"inv/hosts.ini": "[web]\nh1 y=a;b is=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ is }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"K_in": {
			"inv/hosts.ini": "[web]\nh1 y=a;b in=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ in }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"K_and": {
			"inv/hosts.ini": "[web]\nh1 y=a;b and=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ and }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"K_or": {
			"inv/hosts.ini": "[web]\nh1 y=a;b or=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ or }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"K_if": {
			"inv/hosts.ini": "[web]\nh1 y=a;b if=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ if }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"K_else": {
			"inv/hosts.ini": "[web]\nh1 y=a;b else=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ else }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"K_omit": {
			"inv/hosts.ini": "[web]\nh1 y=a;b omit=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ omit }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"T7": {
			"inv/hosts.yml": "{}\n...\t# c\n[web]\nh1 x=\"{{ p_sec }}\"\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
		"C2b": {
			"inv/hosts.ini":        "[web]\nh1\n",
			"play/site.yml":        "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  vars_files:\n    - common.yml\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/vars/common.yml": "x: \"{{ p_sec }}\"\n",
		},
		"C14": {
			"inv/hosts.ini": "[web]\nh1\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    p_sec: ZZS_pv\n  vars_files:\n    - \"{% if true %}v.yml{% endif %}\"\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/v.yml":    "x: \"{{ p_sec }}\"\n",
		},
		"C15": {
			"inv/hosts.ini": "[web]\nh1\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  vars_files: v.yml\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
			"play/v.yml":    "x: \"{{ p_sec }}\"\n",
		},
		"C17": {
			"inv/hosts.ini": "[web]\nh1\n",
			"play/site.yml": "- hosts: web\n  gather_facts: false\n  vars: {p_sec: ZZS_pv}\n  vars_files: [\"~/r37v.yml\"]\n  tasks:\n    - name: hid\n      user: {name: deploy, password: \"{{ x }}\"}\n    - name: ctl2\n      file: {path: \"/opt/{{ p_sec }}\", state: directory}\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeRole(t, files)
			t.Setenv("HOME", filepath.Join(dir, "home"))
			opts := Options{Roles: true}
			if !noInventory[name] {
				m, _ := filepath.Glob(filepath.Join(dir, "inv", "hosts*"))
				i, err := ReadInventory(m[0])
				if refused[name] {
					if err == nil {
						t.Fatal("read the inventory")
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				opts.Inventory = i
			}
			res, err := ConvertWith(filepath.Join(dir, "play", "site.yml"), opts)
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
		})
	}
}
