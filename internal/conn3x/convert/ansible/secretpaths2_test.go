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
