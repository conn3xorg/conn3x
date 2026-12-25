// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"
)

const fileglobUse = "- package: {name: \"{{ web_pkg }}\"}\n"

// fileglobRole is a role whose vars come in with_fileglob, as
// geerlingguy.php-versions loads them.
func fileglobRole(terms string, extra map[string]string) map[string]string {
	files := map[string]string{
		"defaults/main.yml": "php_version: '8.3'\n",
		"vars/Debian.yml":   "web_pkg: apache2\n",
		"vars/RedHat.yml":   "web_pkg: httpd\n",
		"tasks/main.yml":    "- include_vars: \"{{ item }}\"\n  with_fileglob:\n" + terms + fileglobUse,
	}
	for k, v := range extra {
		files[k] = v
	}
	return files
}

// An include_vars with_fileglob over the role's vars/ loads the host's
// family file, as with_first_found with skip does. A pattern built from a
// variable the caller sets, as php_version, could reach outside the role,
// which withholds every name (#2262).
func TestWithFileglobVars(t *testing.T) {
	const fam = "    - \"{{ role_path }}/vars/{{ ansible_facts.os_family }}.yml\"\n"
	const terms = fam + "    - \"{{ role_path }}/vars/{{ ansible_facts.os_family }}-php{{ php_version }}.yml\"\n"
	res, err := ConvertRole(writeRole(t, fileglobRole(fam, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if hcl := string(res.Files["main.circuit.hcl"]); len(res.Review) != 0 || !strings.Contains(hcl, `{ debian = "apache2", redhat = "httpd" }`) {
		t.Errorf("review %+v\n%s", res.Review, hcl)
	}
	res, err = ConvertRole(writeRole(t, fileglobRole(terms, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if hcl := string(res.Files["main.circuit.hcl"]); strings.Contains(hcl, `"apache2"`) {
		t.Errorf("php_version's pattern kept the family's values:\n%s", hcl)
	}

	for name, c := range map[string]struct {
		terms string
		extra map[string]string
		want  string
	}{
		"a file the default can reach": {terms, map[string]string{"vars/Debian-php8.3.yml": "web_pkg: x\n"},
			"loads files with_fileglob matches with php_version, and which of the role's vars files that loads turns on the value the caller sets"},
		"outside vars": {"    - \"{{ role_path }}/files/{{ ansible_facts.os_family }}.yml\"\n", nil,
			"and the converter follows it only under {{ role_path }}/vars/"},
		"a glob": {"    - \"{{ role_path }}/vars/*.yml\"\n", nil,
			"and the converter follows it only over plain file names"},
		"two files": {"    - \"{{ role_path }}/vars/{{ ansible_facts.os_family }}.yml\"\n    - \"{{ role_path }}/vars/{{ ansible_facts.distribution }}.yml\"\n", nil,
			"loads every vars file its 2 with_fileglob patterns match"},
		"no default": {"    - \"{{ role_path }}/vars/{{ ansible_facts.os_family }}-{{ flavour }}.yml\"\n    - \"{{ role_path }}/vars/{{ ansible_facts.os_family }}.yml\"\n", nil,
			"with {{ flavour }}, which neither a host fact nor a role default fills in"},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := ConvertRole(writeRole(t, fileglobRole(c.terms, c.extra)))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(reasons(res), c.want) {
				t.Errorf("want %q, got %+v", c.want, res.Review)
			}
		})
	}
}

// with_items over a list default with default([]) is a loop over the
// list: the role always defines it.
func TestWithItemsDefaulted(t *testing.T) {
	res, err := ConvertRole(writeRole(t, map[string]string{
		"defaults/main.yml": "svc: [a, b]\n",
		"tasks/main.yml":    "- service: {name: \"{{ item }}\", state: started}\n  with_items: \"{{ svc | default([]) }}\"\n",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if hcl := string(res.Files["main.circuit.hcl"]); len(res.Review) != 0 || !strings.Contains(hcl, "for_each") || !strings.Contains(hcl, "var.svc") {
		t.Errorf("review %+v\n%s", res.Review, hcl)
	}
}

// Every with_ form the converter can't keep exact says why.
func TestWithLoopReasons(t *testing.T) {
	// How it translates, not what the structural rule withholds (#2220).
	noFreeTextRule(t)
	probe := "- command: list\n  register: found\n  changed_when: false\n"
	for name, c := range map[string]struct {
		files map[string]string
		want  string
	}{
		"register": {map[string]string{"tasks/main.yml": probe + "- file: {path: \"{{ item }}\", state: absent}\n  with_items: \"{{ found.stdout_lines | default([]) }}\"\n"},
			"loops over found.stdout_lines | default([]), which tasks/main.yml line 1 registers on the host as the play runs"},
		"inventory": {map[string]string{"tasks/main.yml": "- file: {path: \"/srv/{{ item }}\", state: directory}\n  with_items: \"{{ groups['all'] }}\"\n"},
			"loops over groups['all'], the play's inventory"},
		"filters": {map[string]string{"defaults/main.yml": "exports: []\n", "tasks/main.yml": "- file: {path: \"{{ item }}\", state: directory}\n  with_items: \"{{ exports | map('split') | map('first') | unique }}\"\n"},
			"loops over exports through map('split'), map('first') and unique"},
		"maps with jinja": {map[string]string{"defaults/main.yml": "home: /srv\nopts:\n  - {name: a, value: \"{{ home }}\"}\n", "tasks/main.yml": "- lineinfile: {path: /etc/x, line: \"{{ item.name }}={{ item.value }}\"}\n  with_items: \"{{ opts }}\"\n"},
			"loops over opts, a role default whose items are maps with Jinja in them, and the converter"},
		"vars list": {map[string]string{"vars/Debian.yml": "ports:\n  - {line: a}\n", "tasks/main.yml": "- lineinfile: {path: /etc/x, line: \"{{ item.line }}\"}\n  with_items: \"{{ ports }}\"\n"},
			"loops over ports, a list from vars/Debian.yml, and the converter loops over a list from vars/ only when its items are plain values"},
		"unknown": {map[string]string{"tasks/main.yml": "- file: {path: \"{{ item }}\", state: directory}\n  with_items: \"{{ dirs }}\"\n"},
			"uses a loop over a variable"},
		// default([]) is a no-op only for a list the role always defines.
		"default over an unset name": {map[string]string{"tasks/main.yml": "- package: {name: \"{{ item }}\"}\n  with_items: \"{{ extra_pkgs | default([]) }}\"\n"},
			"loops over extra_pkgs through default([])"},
		"subelements register": {map[string]string{"tasks/main.yml": "- find: {paths: /etc}\n  register: confs\n- file: {path: \"{{ item.1.path }}\", state: absent}\n  with_subelements:\n    - \"{{ confs.results }}\"\n    - files\n"},
			"loops over confs.results, which tasks/main.yml line 1 registers"},
		"subelements": {map[string]string{"defaults/main.yml": "users: []\n", "tasks/main.yml": "- file: {path: \"{{ item.1 }}\", state: directory}\n  with_subelements:\n    - \"{{ users }}\"\n    - dirs\n"},
			"uses with_subelements, which pairs each item with each entry of its dirs"},
		"dict unread facts": {map[string]string{"tasks/main.yml": "- set_fact: \"{{ item.key }}={{ lookup('vars', item.value) }}\"\n  with_dict:\n    php_a: __php_a\n    php_b: __php_b\n"},
			"sets php_a and php_b, named by item.key, which nothing in the role reads"},
		"dict read facts": {map[string]string{"tasks/main.yml": "- set_fact: \"{{ item.key }}={{ item.value }}\"\n  with_dict:\n    php_a: x\n- debug: {msg: \"{{ php_a }}\"}\n"},
			"sets facts named by item.key, and the converter reads a fact's name only where it's written in the task"},
		"dict": {map[string]string{"tasks/main.yml": "- file: {path: \"/srv/{{ item.key }}\", state: directory}\n  with_dict: {a: b}\n"},
			"uses with_dict, whose items are item.key and item.value"},
		"first_found not a fact": {map[string]string{"defaults/main.yml": "db: mysql\n", "vars/Debian.yml": "x: y\n", "tasks/main.yml": "- include_vars: \"{{ item }}\"\n  with_first_found:\n    - files: [\"vars/{{ ansible_facts.distribution }}-{{ db }}.yml\"]\n      skip: true\n"},
			"loads the first vars file it finds of names built from db, which isn't a host fact"},
		"first_found elsewhere": {map[string]string{"tasks/main.yml": "- template: {src: \"{{ item }}\", dest: /etc/x}\n  with_first_found: [a.j2, b.j2]\n"},
			"uses with_first_found on a template task; the converter follows it only on include_vars"},
		"fileglob elsewhere": {map[string]string{"tasks/main.yml": "- copy: {src: \"{{ item }}\", dest: /etc/x/}\n  with_fileglob: [\"files/*.conf\"]\n"},
			"uses with_fileglob on a copy task"},
		"another lookup": {map[string]string{"tasks/main.yml": "- file: {path: \"/srv/{{ item }}\", state: directory}\n  with_sequence: count=3\n"},
			"uses with_sequence, Ansible's sequence lookup, which the converter doesn't translate"},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := ConvertRole(writeRole(t, c.files))
			if err != nil {
				t.Fatal(err)
			}
			if got := reasons(res); !strings.Contains(got, c.want) || strings.Contains(got, "a loop, which the converter") {
				t.Errorf("want %q, got %+v", c.want, res.Review)
			}
		})
	}
}
