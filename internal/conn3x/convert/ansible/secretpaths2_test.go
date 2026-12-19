// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import "testing"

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
