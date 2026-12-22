// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"
)

// The role in testdata/role/defined converts the same each time.
func TestRoleDefinedGolden(t *testing.T) {
	res := goldenRole(t, "defined")
	// The marker's line reads it, free text the structural rule withholds
	// (#2220), so the set_fact defaulting it and that line stay for
	// review.
	if len(res.Review) != 2 || res.Converted != 4 {
		t.Errorf("converted %d, review %+v", res.Converted, res.Review)
	}
}

// A when that tests whether a name is defined reads as Ansible does inside
// the role: a role default always is, a name nothing in the role sets is
// only when the caller sets it, and a name the role sets as it runs stays
// for review. The default and bool filters read through the same rules.
func TestRoleDefinedWhen(t *testing.T) {
	task := func(when string) string {
		return "- name: T\n  lineinfile: {path: /etc/t, line: x, create: true}\n  when: " + when + "\n"
	}
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  []string // in main.circuit.hcl and variables.tf
		not   []string
		why   string // the one review reason, "" for none
	}{
		{
			name:  "a default is always defined",
			files: map[string]string{"defaults/main.yml": "home: ''\n", "tasks/main.yml": task(`home is defined and home != ""`)},
			want:  []string{`when = var.home != ""`},
		},
		{
			name:  "a default is never undefined, so the task never runs",
			files: map[string]string{"defaults/main.yml": "home: /opt\n", "tasks/main.yml": task("home is not defined")},
			want:  []string{"tests whether home is defined, and inside the role it always is", "and converts to nothing"},
			not:   []string{`step "t"`},
		},
		{
			// It registers its skipped result, which a later task may read,
			// so it isn't dropped.
			name:  "a never-running task that registers stays",
			files: map[string]string{"defaults/main.yml": "home: /opt\n", "tasks/main.yml": "- name: T\n  command: /bin/true\n  register: out\n  when: home is not defined\n"},
			why:   "home",
		},
		{
			name:  "a default is defined, alone",
			files: map[string]string{"defaults/main.yml": "home: /opt\n", "tasks/main.yml": task("home is defined")},
			want:  []string{`step "t"`},
			not:   []string{"when = false", "converts to nothing"},
		},
		{
			// Precedence: the caller's value beats a role default, but
			// none undefines it, so is undefined reads false too.
			name:  "undefined, or not, of a default",
			files: map[string]string{"defaults/main.yml": "home: /opt\nflag: true\n", "tasks/main.yml": task("flag and home is not undefined")},
			want:  []string{"when = var.flag\n"},
		},
		{
			name:  "vars/main.yml always loads",
			files: map[string]string{"vars/main.yml": "pkg: x\n", "defaults/main.yml": "on: true\n", "tasks/main.yml": task("pkg is undefined")},
			want:  []string{"tests whether pkg is defined, and inside the role it always is"},
		},
		{
			name:  "nothing in the role sets it: the caller's, null by default",
			files: map[string]string{"tasks/main.yml": task("site is defined") + "- name: U\n  lineinfile: {path: /etc/u, line: x, create: true}\n  when: not (site is defined)\n"},
			want:  []string{"when = var.site != null", "when = !(var.site != null)", "variable \"site\" {\n  type        = any\n  default     = null\n"},
		},
		{
			// A when is free text, so the name it tests is withheld, and
			// whether the set_fact ran can't be told (#2220, the structural
			// rule).
			name: "a set_fact defaulting the name, alone, stays for review",
			files: map[string]string{"tasks/main.yml": `- set_fact: {exe: php}
  when: exe is not defined
- name: Use
  file: {path: "/opt/{{ exe }}", state: directory}
`},
			why: `path reads "exe"`,
		},
		{
			name: "a set_fact defaulting it twice stays",
			files: map[string]string{"tasks/main.yml": `- set_fact: {conf: a.ini}
  when: conf is not defined and ansible_facts.distribution_version == "16.04"
- set_fact: {conf: b.ini}
  when: conf is not defined
- name: Use
  lineinfile: {path: /etc/conf, line: "{{ conf }}", create: true}
`},
			why: "the role sets conf as it runs",
		},
		{
			name: "a set_fact defaulting the name over a default never runs",
			files: map[string]string{"defaults/main.yml": "exe: php8\n", "tasks/main.yml": `- set_fact: {exe: php}
  when: exe is not defined
- name: Use
  lineinfile: {path: /etc/exe, line: "{{ exe }}", create: true}
`},
			want: []string{`line   = var.exe`, "and converts to nothing"},
			not:  []string{"local.exe"},
		},
		{
			name:  "registered",
			files: map[string]string{"tasks/main.yml": "- command: /bin/true\n  register: out\n  changed_when: false\n" + task("out is defined")},
			why:   "tests whether out is defined, and the role sets out as it runs (tasks/main.yml line 1, register)",
		},
		{
			name:  "set by a task's vars",
			files: map[string]string{"tasks/main.yml": "- name: V\n  lineinfile: {path: /etc/v, line: x, create: true}\n  vars: {mode_x: a}\n" + task("mode_x is defined")},
			why:   "the role sets mode_x as it runs (tasks/main.yml line 1, vars)",
		},
		{
			name:  "a vars file some hosts load",
			files: map[string]string{"vars/Debian.yml": "pkgs: [a]\n", "tasks/main.yml": task("pkgs is defined")},
			why:   "vars/Debian.yml sets pkgs, so whether it's defined turns on the vars file each host loads",
		},
		{
			name:  "a fact",
			files: map[string]string{"tasks/main.yml": task("ansible_local is defined")},
			why:   "ansible_local is a name Ansible sets itself",
		},
		{
			name:  "a dependency's defaults",
			files: map[string]string{"meta/main.yml": "dependencies: [other]\n", "tasks/main.yml": task("site is defined")},
			why:   "the role has dependencies in meta/main.yml",
		},
		{
			name:  "a default that's a template",
			files: map[string]string{"defaults/main.yml": "a: x\nb: \"{{ a }}\"\n", "tasks/main.yml": task("b is defined")},
			why:   "b's role default is a template",
		},
		{
			name:  "the default filter on a default reads the default",
			files: map[string]string{"defaults/main.yml": "log: ''\nflag: false\n", "tasks/main.yml": task("log | default('') | length > 0") + "- name: U\n  lineinfile: {path: /etc/u, line: x, create: true}\n  when: flag | default(true)\n"},
			want:  []string{"when = length(var.log) > 0", "when = var.flag\n"},
		},
		{
			name:  "the default filter on a caller's name",
			files: map[string]string{"tasks/main.yml": task("url | default(false)")},
			why:   "reads url through the default filter, and url has no role default, and the caller's value could be of any type",
		},
		{
			name:  "the default filter with boolean true reads falsy values too",
			files: map[string]string{"defaults/main.yml": "log: ''\n", "tasks/main.yml": task("log | default('x', true) == 'x'")},
			why:   "uses when, which the converter can't translate yet",
		},
		{
			// to_bool: yes, on, true or 1 in any case is true.
			name:  "a text default through bool",
			files: map[string]string{"defaults/main.yml": "opcache: \"1\"\nn: 1\n", "tasks/main.yml": task("opcache | bool") + "- name: U\n  lineinfile: {path: /etc/u, line: x, create: true}\n  when: not (n | bool)\n"},
			want:  []string{`when = contains(["1", "on", "true", "yes"], lower(var.opcache))`, "when = var.n != 1"},
		},
		{
			name:  "a text default alone isn't true or false",
			files: map[string]string{"defaults/main.yml": "version: ''\nver: ''\n", "tasks/main.yml": task("ver | default(false)")},
			why:   "reads ver, whose role default is text, as true or false: ansible-core 2.16 to 2.18",
		},
		{
			name:  "a list default alone",
			files: map[string]string{"defaults/main.yml": "users: [a]\n", "tasks/main.yml": task("users")},
			why:   "reads users, whose role default is a list",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := ConvertRole(writeRole(t, tc.files))
			if err != nil {
				t.Fatal(err)
			}
			out := string(res.Files["main.circuit.hcl"]) + string(res.Files["variables.tf"])
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("missing %s in\n%s", w, out)
				}
			}
			for _, w := range tc.not {
				if strings.Contains(out, w) {
					t.Errorf("has %s in\n%s", w, out)
				}
			}
			switch {
			case tc.why == "" && len(res.Review) > 0:
				t.Errorf("review:\n%s", reasons(res))
			case tc.why != "" && !strings.Contains(reasons(res), tc.why):
				t.Errorf("review is\n%s\nwant %q", reasons(res), tc.why)
			}
		})
	}
}
