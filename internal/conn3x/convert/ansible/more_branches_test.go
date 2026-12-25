// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConvertTLSMore(t *testing.T) {
	for task, wants := range map[string][]string{
		"community.crypto.openssl_privatekey: {path: /k, size: 2048}":                                                              {"bits = 2048"},
		"community.crypto.openssl_csr: {path: /c, privatekey_path: /k, common_name: w, subject_alt_name: ['IP:10.0.0.1']}":         {`ip_addresses = ["10.0.0.1"]`},
		"community.crypto.openssl_csr: {path: /c, privatekey_path: /k, common_name: w, use_common_name_for_san: no, mode: '0644'}": {`mode        = "0644"`},
	} {
		res := convertString(t, "- hosts: all\n  tasks:\n    - "+task+"\n")
		hcl := string(res.HCL)
		if res.Converted != 1 || len(res.Review) != 0 {
			t.Errorf("%s: converted %d, review %+v", task, res.Converted, res.Review)
			continue
		}
		for _, want := range wants {
			if !strings.Contains(hcl, want) {
				t.Errorf("%s: output lacks %q:\n%s", task, want, hcl)
			}
		}
		if strings.Contains(task, "IP:") || strings.Contains(task, "use_common_name_for_san") {
			if strings.Contains(hcl, "dns_names") {
				t.Errorf("%s: asked for DNS names:\n%s", task, hcl)
			}
		}
	}
	for task, reason := range map[string]string{
		"community.crypto.openssl_privatekey: {path: /k, size: big}":                   "sets size big",
		"community.crypto.openssl_privatekey: {path: /k, type: ECC, curve: secp521r1}": "uses an ECC curve other than secp256r1 or secp384r1",
	} {
		res := convertString(t, "- hosts: all\n  tasks:\n    - "+task+"\n")
		if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, reason) {
			t.Errorf("%s: converted %d, review %+v, want %q", task, res.Converted, res.Review, reason)
		}
	}
}

// debug's note says what it printed, without copying it.
func TestDebugNotes(t *testing.T) {
	for task, want := range map[string]string{
		"debug: 'msg={{ x }}'":     "It printed a templated message",
		"debug: 'msg=hello'":       "Its message isn't copied here",
		"debug: { var: x }":        "It printed the variable x",
		"debug: { var: 'x.y[0]' }": "It printed an expression",
	} {
		res := convertString(t, "- hosts: all\n  tasks:\n    - "+task+"\n")
		notes := ""
		for _, n := range res.Notes {
			notes += n.Reason
		}
		if len(res.Review) != 0 || !strings.Contains(string(res.HCL)+notes, want) {
			t.Errorf("%s: review %+v, notes %q:\n%s", task, res.Review, notes, res.HCL)
		}
	}
}

// Each way PyYAML writes true or false makes a role default a bool.
func TestRoleBoolDefaultSpellings(t *testing.T) {
	for _, c := range []struct{ word, want string }{
		{"Yes", "true"}, {"YES", "true"}, {"True", "true"}, {"TRUE", "true"}, {"on", "true"}, {"On", "true"}, {"ON", "true"},
		{"no", "false"}, {"NO", "false"}, {"False", "false"}, {"FALSE", "false"}, {"off", "false"}, {"Off", "false"}, {"OFF", "false"},
	} {
		res, err := ConvertRole(writeRole(t, map[string]string{
			"defaults/main.yml": "flag: " + c.word + "\n",
			"tasks/main.yml":    "- name: Web\n  package: { name: nginx }\n  when: flag | bool\n",
		}))
		if err != nil {
			t.Fatal(err)
		}
		if vars := string(res.Files["variables.tf"]); !strings.Contains(vars, "type        = bool\n  default     = "+c.want) || res.Converted != 1 {
			t.Errorf("flag: %s: converted %d, review %+v\n%s", c.word, res.Converted, res.Review, vars)
		}
	}
}

// A role call's become converts when it's a plain true or false, written
// any way Ansible reads it.
func TestConvertPlayRolesBecomeWords(t *testing.T) {
	for _, word := range []string{"true", "yes", "on", "false", "no", "off"} {
		for _, play := range []string{
			"- hosts: all\n  roles:\n    - role: web\n      become: '" + word + "'\n",
			"- hosts: all\n  tasks:\n    - include_role:\n        name: web\n      become: '" + word + "'\n",
		} {
			res := convertPlay(t, play)
			if !strings.Contains(string(res.HCL), "module \"web\"") || len(res.Review) != 0 {
				t.Errorf("%s: review %+v\n%s", play, res.Review, res.HCL)
			}
		}
	}
}

func TestConvertPlayRolesRefusesMore(t *testing.T) {
	for play, want := range map[string]string{
		"- hosts: all\n  roles:\n    - role: web\n      tags: [never]\n":                           neverReason,
		"- hosts: all\n  tags: never\n  roles:\n    - web\n":                                       neverReason,
		"- hosts: all\n  roles:\n    - role: ''\n":                                                 "runs a role without naming it",
		"- hosts: all\n  roles:\n    - '{{ r }}'\n":                                                "names its role with a Jinja expression",
		"- hosts: all\n  tasks:\n    - include_role:\n        name: web\n      tags: [never]\n":    neverReason,
		"- hosts: all\n  tasks:\n    - include_role:\n        name: web\n        tasks_from: ''\n": "sets tasks_from to something other than a file name",
		"- hosts: all\n  tasks:\n    - include_role:\n        name: web\n      when: x\n":          "sets when on include_role",
		"- hosts: all\n  tasks:\n    - include_role:\n        name: web\n      register: r\n":      "sets register on include_role",
	} {
		res := convertPlay(t, play)
		if strings.Contains(string(res.HCL), "module ") || len(res.Review) == 0 || !strings.Contains(reasons(res), want) {
			t.Errorf("%s: review %+v\n%s", play, res.Review, res.HCL)
		}
	}
	// A role named by its path, beside the playbook, is found there.
	res := convertPlay(t, "- hosts: all\n  roles:\n    - roles/web\n")
	if !strings.Contains(string(res.HCL), "module ") || len(res.Review) != 0 {
		t.Errorf("by path: review %+v\n%s", res.Review, res.HCL)
	}
}

// A probe the converter can't carry to a data source stays, saying why.
func TestRoleProbeRefusalsMore(t *testing.T) {
	for extra, want := range map[string]string{
		"  register: php\n  with_items: [a]":      "sets with_items on a probe",
		"  register: php\n  failed_when: maybe":   "uses a failed_when other than false",
		"  register: php\n  failed_when: true":    "uses a failed_when other than false",
		"  register: php\n  ignore_errors: false": "sets ignore_errors to something other than true",
		"  register: '{{ r }}'":                   `registers "{{ r }}"`,
		"  register: php\n  args: { stdin: x }":   "sets args on a probe",
	} {
		res, err := ConvertRole(writeRole(t, map[string]string{
			"tasks/main.yml": "- name: Which php\n  command: which php\n  changed_when: false\n" + extra + "\n",
		}))
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, want) {
			t.Errorf("%s: review %+v, want %q", extra, res.Review, want)
		}
	}
	res, err := ConvertRole(writeRole(t, map[string]string{
		"tasks/main.yml": "- name: Which php\n  command: { cmd: which php, stdin: x }\n  changed_when: false\n  register: php\n",
	}))
	if err != nil || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, "sets stdin, which the converter can't translate yet") {
		t.Errorf("unused argument: %v, review %+v", err, res.Review)
	}
}

// A role task's when built with and, or, not and parentheses becomes the
// same expression; a part the converter can't read leaves it for review.
func TestRoleWhenCombined(t *testing.T) {
	for when, want := range map[string]string{
		"(a | bool) and not (b | bool)":             "when = (var.a) && (!(var.b))",
		"a | bool or ansible_os_family == 'Debian'": `when = (var.a) || (local.os_family[each.key] == "debian")`,
		"((a | bool))":                               "when = var.a",
		"(a | bool) or (b | bool) and a | bool":      "when = (var.a) || ((var.b) && (var.a))",
		"a | bool and ansible_os_family != 'RedHat'": `local.os_family[each.key] != "redhat"`,
	} {
		res, err := ConvertRole(writeRole(t, map[string]string{
			"defaults/main.yml": "a: true\nb: false\n",
			"tasks/main.yml":    "- name: Web\n  package: { name: nginx }\n  when: \"" + when + "\"\n",
		}))
		if err != nil {
			t.Fatal(err)
		}
		if hcl := string(res.Files["main.circuit.hcl"]); res.Converted != 1 || !strings.Contains(hcl, want) {
			t.Errorf("%s: converted %d, review %+v\n%s", when, res.Converted, res.Review, hcl)
		}
	}
	for _, when := range []string{"(a | bool) and c", "not c", "a | bool or ansible_os_family == 'Plan9'", "(a | bool) and (b"} {
		res, err := ConvertRole(writeRole(t, map[string]string{
			"defaults/main.yml": "a: true\nb: false\n",
			"tasks/main.yml":    "- name: Web\n  package: { name: nginx }\n  when: \"" + when + "\"\n",
		}))
		if err != nil {
			t.Fatal(err)
		}
		if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, "uses when") {
			t.Errorf("%s: converted %d, review %+v", when, res.Converted, res.Review)
		}
	}
}

// Which set_fact tasks are the caller-or-family pattern, and what a task
// using such a variable can do with it.
func TestRoleFamilyDefaultsMore(t *testing.T) {
	include := "- name: Vars\n  include_vars: \"{{ ansible_os_family }}.yml\"\n"
	vars := map[string]string{"vars/Debian.yml": "__u: www-data\n__g: www\n", "vars/RedHat.yml": "__u: nginx\n__g: nginx\n"}
	role := func(tasks string) Result {
		t.Helper()
		files := map[string]string{"tasks/main.yml": include + tasks}
		for k, v := range vars {
			files[k] = v
		}
		res, err := ConvertRole(writeRole(t, files))
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	// A when written as a one-item list is the same pattern.
	res := role("- set_fact: {u: '{{ __u }}'}\n  when: [u is not defined]\n- name: D\n  file: {path: /srv, state: directory, owner: '{{ u }}'}\n")
	if hcl := string(res.Files["main.circuit.hcl"]); len(res.Review) != 0 || !strings.Contains(hcl, `owner = var.u != null ? var.u : { debian = "www-data", redhat = "nginx" }[local.os_family[each.key]]`) {
		t.Errorf("one-item when: review %+v\n%s", res.Review, hcl)
	}

	// Anything else stays a set_fact, for review with the reason.
	for name, tc := range map[string]struct{ tasks, why string }{
		"two facts":       {"- set_fact: {u: '{{ __u }}', g: '{{ __g }}'}\n  when: u is not defined\n", "sets g, which nothing in the role reads"},
		"not a bare ref":  {"- set_fact: {u: '{{ __u | upper }}'}\n  when: u is not defined\n- name: D\n  file: {path: /srv, state: directory, owner: '{{ u }}'}\n", "builds u with the upper filter"},
		"another when":    {"- set_fact: {u: '{{ __u }}'}\n  when: u is defined\n- name: D\n  file: {path: /srv, state: directory, owner: '{{ u }}'}\n", `builds u from "__u", a value from the role's vars files, and the converter keeps one only where the set_fact's when is u is not defined`},
		"one family only": {"- set_fact: {u: '{{ __x }}'}\n  when: u is not defined\n- name: D\n  file: {path: /srv, state: directory, owner: '{{ u }}'}\n", "tests whether u is defined"},   // u reads __x, which nothing binds, so the rule withholds it (#2220 rescan 56)
		"a list value":    {"- set_fact: {u: ['{{ __u }}']}\n  when: u is not defined\n- name: D\n  file: {path: /srv, state: directory, owner: '{{ u }}'}\n", "tests whether u is defined"}, // a list where owner takes one string is free text, so u is withheld (#2220 rescan 57)
	} {
		res := role(tc.tasks)
		// One the rule withholds, as u from an unbound __x is, may come
		// first (#2220 rescan 56).
		found := false
		for _, r := range res.Review {
			found = found || r.Line == 3 && strings.Contains(r.Reason, tc.why)
		}
		if !found {
			t.Errorf("%s: review %+v", name, res.Review)
		}
	}

	both := "- set_fact: {u: '{{ __u }}'}\n  when: u is not defined\n- set_fact: {g: '{{ __g }}'}\n  when: g is not defined\n"
	// A line is free text, so the per-family values it reads are withheld
	// (#2220, the structural rule).
	if res := role(both + "- name: C\n  lineinfile: {path: /etc/a, line: '{{ u }}:{{ g }}', create: true}\n"); !strings.Contains(reasons(res), "a secret the role sets for each OS family") || strings.Contains(shown(res), "www-data") {
		t.Errorf("two caller values: review %+v", res.Review)
	}
}

// The caller-or-family default where its when has more conditions, its
// value starts with a digit, or a vars file no host loads sets it; and why
// the rest stay.
func TestRoleFamilySetFactForms(t *testing.T) {
	// It tests a translation; under the rule only a name bound itself to
	// a literal list of plain values goes into a list argument, so these
	// family and built lists would be withheld (#2220 rescan 60).
	noFreeTextRule(t)
	fam := "- include_vars: \"{{ ansible_facts.os_family }}.yml\"\n"
	sets := "- set_fact: {u: '{{ __u }}'}\n  when: u is not defined\n- name: D\n  file: {path: /srv, state: directory, owner: '{{ u }}'}\n" +
		"- set_fact: {p: '{{ __p }}'}\n  when: p is not defined\n- name: P\n  package: {name: '{{ p }}'}\n"
	role := func(files map[string]string) Result {
		t.Helper()
		all := map[string]string{"defaults/main.yml": "build: true\nflavour: x\n", "vars/Debian.yml": "__u: 20-www.conf\n__p: [a, b]\n", "vars/RedHat.yml": "__u: nginx\n__p: [c]\n"}
		for k, v := range files {
			all[k] = v
		}
		res, err := ConvertRole(writeRole(t, all))
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	// An include's when reaches each task in its file, readers too.
	res := role(map[string]string{"tasks/main.yml": fam + "- include_tasks: src.yml\n  when: build | bool\n", "tasks/src.yml": sets})
	hcl := string(res.Files["main.circuit.hcl"])
	for _, want := range []string{
		`owner = var.u != null ? var.u : { debian = "20-www.conf", redhat = "nginx" }[local.os_family[each.key]]`,
		`for_each = var.p != null ? var.p : { "debian" = ["a", "b"], "redhat" = ["c"] }[local.os_family[each.key]]`,
		"defaults p to __p from vars/<family>.yml",
	} {
		if len(res.Review) != 0 || !strings.Contains(hcl, want) {
			t.Errorf("include when: want %s\nreview %+v\n%s", want, res.Review, hcl)
		}
	}

	// vars/Ubuntu.yml sets __u, but neither include could load it. The
	// second include's {{ flavour }} could hold ../ and load a file outside
	// the role, so every name is withheld, u too (#2262).
	dead := map[string]string{
		"tasks/main.yml":  fam + "- include_vars: \"{{ ansible_facts.distribution }}-{{ flavour }}.yml\"\n" + sets[:strings.Index(sets, "- set_fact: {p")],
		"vars/RedHat.yml": "other: x\n",
		"vars/Ubuntu.yml": "__u: www\n",
		// A file the second include's name matches: one that matches
		// none could be found outside the role, which withholds every
		// name (#2220).
		"vars/Other-x.yml": "other: y\n",
	}
	res = role(dead)
	hcl = string(res.Files["main.circuit.hcl"])
	if strings.Contains(hcl, "20-www.conf") || !strings.Contains(reasons(res), `refers to "u", a secret`) {
		t.Errorf("dead vars file: review %+v\n%s", res.Review, hcl)
	}

	for name, tc := range map[string]struct {
		files map[string]string
		why   string
	}{
		"a reader without the when": {map[string]string{"tasks/main.yml": fam + "- include_tasks: src.yml\n  when: build | bool\n- name: D\n  file: {path: /srv, state: directory, owner: '{{ u }}'}\n", "tasks/src.yml": sets}, "the converter keeps one only where the set_fact's when is u is not defined"},
		"a template reads it":       {map[string]string{"tasks/main.yml": fam + "- include_tasks: src.yml\n  when: build | bool\n", "tasks/src.yml": sets, "templates/a.j2": "{{ u }}\n"}, "the converter keeps one only where"},
		"Jinja in the vars file":    {map[string]string{"tasks/main.yml": fam + sets, "vars/Debian.yml": "__u: \"{{ flavour }}-www\"\n__p: [a]\n", "vars/RedHat.yml": "__u: \"{{ flavour }}\"\n__p: [c]\n"}, `which vars/Debian.yml sets to a Jinja expression, and the converter carries a vars/ value over only as plain text or a list of it`},
		"a list of maps":            {map[string]string{"tasks/main.yml": fam + sets, "vars/Debian.yml": "__u: www\n__p: [{a: b}]\n", "vars/RedHat.yml": "__u: www\n__p: [{c: d}]\n"}, `name reads "p" after a set_fact of it that stays for review`}, // a list of maps into a list argument is free text (#2220 rescan 59)
		"true or false":             {map[string]string{"tasks/main.yml": fam + sets, "vars/Debian.yml": "__u: true\n__p: [a]\n", "vars/RedHat.yml": "__u: false\n__p: [c]\n"}, "sets to true, false or empty"},
		"a number or a date":        {map[string]string{"tasks/main.yml": fam + sets, "vars/Debian.yml": "__u: 1e3\n__p: [a]\n", "vars/RedHat.yml": "__u: 2026-11-30\n__p: [c]\n"}, "sets to a value YAML could read as a number or a date"},
		"an include could load it":  {map[string]string{"tasks/main.yml": fam + "- include_vars: \"{{ flavour }}.yml\"\n" + sets, "vars/RedHat.yml": "__p: [c]\n", "vars/Ubuntu.yml": "__u: www\n"}, `"p", a list the role sets for each OS family that the converter withholds`}, // {{ flavour }} withholds every name (#2262)
	} {
		if why := reasons(role(tc.files)); !strings.Contains(why, tc.why) {
			t.Errorf("%s: want %q in\n%s", name, tc.why, why)
		}
	}

	// Debian's vars file sets u as Jinja: the step stops the plan there
	// unless the caller sets u, and says why, not that Ansible would stop.
	res = role(map[string]string{"tasks/main.yml": fam + sets, "vars/Debian.yml": "__u: \"{{ flavour }}\"\n__p: [a]\n"})
	hcl = string(res.Files["main.circuit.hcl"])
	if !strings.Contains(hcl, `var.u != null || contains(["redhat"], local.os_family[each.key])`) || !strings.Contains(hcl, "sets __u to a value the converter can't carry over") || strings.Contains(hcl, "Ansible would stop here too") {
		t.Errorf("unreadable entry: review %+v\n%s", res.Review, hcl)
	}

	// A role default makes u always defined, so the set_fact never runs
	// and the default is the value, unless the caller sets one.
	res = role(map[string]string{"tasks/main.yml": fam + sets, "defaults/main.yml": "u: www\n"})
	hcl = string(res.Files["main.circuit.hcl"])
	if strings.Contains(reasons(res), "builds u") || !strings.Contains(hcl, "owner = var.u") {
		t.Errorf("role default: review %+v\n%s", res.Review, hcl)
	}
}

// testdata/role/famfact with no famfact_dirs list for Red Hat: Ansible
// skips the include where famfact_enabled is false, so nothing reads it,
// but a step's loop reads its items on every host before its when skips
// any. The list default stays for review.
func TestRoleFamilySetFactListGap(t *testing.T) {
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(filepath.Join("testdata", "role", "famfact"))); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "vars", "RedHat.yml"), []byte("__famfact_file: 50-famfact.conf\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := ConvertRole(dir)
	if err != nil {
		t.Fatal(err)
	}
	why := reasons(res)
	if !strings.Contains(why, `builds famfact_dirs from "__famfact_dirs", a list some hosts' vars files don't set, under a when with more conditions`) || strings.Contains(string(res.Files["main.circuit.hcl"]), "for_each = var.famfact_dirs") {
		t.Errorf("review:\n%s\n%s", why, res.Files["main.circuit.hcl"])
	}
	// The file default, read by a line, free text, is withheld (#2220, the
	// structural rule).
	if strings.Contains(string(res.Files["main.circuit.hcl"]), `"20-famfact.conf"`) {
		t.Errorf("famfact_file:\n%s", res.Files["main.circuit.hcl"])
	}
}

// The forms of a per-family include_vars and include_tasks.
func TestRoleFamilyIncludesMore(t *testing.T) {
	use := "- name: P\n  package: {name: '{{ pkg }}'}\n"
	fam := map[string]string{"vars/Debian.yml": "pkg: cron\n", "vars/RedHat.yml": "pkg: cronie\n"}
	role := func(files map[string]string) Result {
		t.Helper()
		for k, v := range fam {
			if _, ok := files[k]; !ok {
				files[k] = v
			}
		}
		res, err := ConvertRole(writeRole(t, files))
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	res := role(map[string]string{"tasks/main.yml": "- include_vars: { file: '{{ ansible_os_family }}.yml' }\n" + use})
	if hcl := string(res.Files["main.circuit.hcl"]); len(res.Review) != 0 || !strings.Contains(hcl, `{ debian = "cron", redhat = "cronie" }`) {
		t.Errorf("include_vars with file: review %+v\n%s", res.Review, hcl)
	}
	// with_first_found reads item; any other name isn't the pattern.
	res = role(map[string]string{"tasks/main.yml": "- include_vars: '{{ f }}'\n  with_first_found: ['{{ ansible_os_family }}.yml']\n" + use})
	if !strings.Contains(reasons(res), "include_vars") {
		t.Errorf("first_found without item: review %+v", res.Review)
	}

	for name, c := range map[string]struct {
		files map[string]string
		want  string
	}{
		"no family meets": {map[string]string{"tasks/main.yml": "- include_tasks: arch.yml\n  when: ansible_os_family == 'Archlinux'\n"},
			"includes arch.yml with a when no Debian or Red Hat family host meets"},
		"missing file": {map[string]string{"tasks/main.yml": "- include_tasks: gone.yml\n  when: ansible_os_family == 'Debian'\n"},
			"imports gone.yml, which wasn't found"},
		"one family missing": {map[string]string{"tasks/main.yml": "- include_tasks: 'setup-{{ ansible_os_family }}.yml'\n", "tasks/setup-Debian.yml": "- package: {name: a}\n"},
			"includes a file per family, and for RedHat hosts it imports setup-RedHat.yml, which wasn't found"},
		"a loop": {map[string]string{"tasks/main.yml": "- include_tasks: 'setup-{{ ansible_os_family }}.yml'\n  loop: [a]\n"},
			"uses include_tasks"},
	} {
		if got := reasons(role(c.files)); !strings.Contains(got, c.want) {
			t.Errorf("%s: review %q, want %q", name, got, c.want)
		}
	}

	// A family include's when lands on each task it inlines; one it can't
	// inline keeps its own reason.
	res = role(map[string]string{
		"tasks/main.yml": "- include_tasks: deb.yml\n  when: [ansible_os_family == 'Debian']\n",
		"tasks/deb.yml":  "- package: {name: a}\n- command: 'true'\n",
	})
	if hcl := string(res.Files["main.circuit.hcl"]); res.Converted != 1 || !strings.Contains(hcl, `when = local.os_family[each.key] == "debian"`) || !strings.Contains(reasons(res), "runs on every play") {
		t.Errorf("converted %d, review %+v\n%s", res.Converted, res.Review, hcl)
	}
}
