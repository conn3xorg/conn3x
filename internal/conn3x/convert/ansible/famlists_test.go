// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"
)

const familyListInclude = `- include_vars: "{{ item }}"
  with_first_found:
    - files:
        - "vars/{{ ansible_facts.os_family }}-{{ ansible_facts.distribution_major_version }}.yml"
        - "vars/{{ ansible_facts.os_family }}.yml"
      skip: true
- name: Define app_packages.
  set_fact:
    app_packages: "{{ __app_packages | list }}"
  when: app_packages is not defined
- name: Install.
  package:
    name: "{{ app_packages }}"
`

// A list per OS from vars/ becomes a step per item, from the caller's list
// or the one the host's vars file sets, and a host whose file sets none
// stops at plan. The note above the steps names the list the variable
// defaults to.
func TestFamilyListDefault(t *testing.T) {
	// It tests a translation; under the rule only a name bound itself to
	// a literal list of plain values goes into a list argument, so these
	// family and built lists would be withheld (#2220 rescan 60).
	noFreeTextRule(t)
	dir := writeRole(t, map[string]string{
		"vars/Debian.yml":   "__app_packages:\n  - app\n  - app-doc\n",
		"vars/RedHat-9.yml": "__app_packages:\n  - app-rh\n",
		"tasks/main.yml":    familyListInclude,
	})
	res, err := ConvertRole(dir)
	if err != nil {
		t.Fatal(err)
	}
	main := strings.Join(strings.Fields(string(res.Files["main.circuit.hcl"])), " ")
	if len(res.Review) != 0 {
		t.Fatalf("review %+v\n%s", res.Review, main)
	}
	for _, want := range []string{
		`for_each = var.app_packages != null ? var.app_packages : { "debian/Debian.yml" = ["app", "app-doc"], "redhat/RedHat-9.yml" = ["app-rh"] }[local.vars_file[each.key]]`,
		`name = item.value`,
		`precondition { condition = var.app_packages != null || contains(["debian/Debian.yml", "redhat/RedHat-9.yml"], local.vars_file[each.key])`,
		`defaults app_packages to __app_packages from vars/<family>.yml`,
	} {
		if !strings.Contains(main, want) {
			t.Errorf("no %s in:\n%s", want, main)
		}
	}
	vars := strings.Join(strings.Fields(string(res.Files["variables.tf"])), " ")
	if !strings.Contains(vars, `variable "app_packages" { type = list(string) default = null`) {
		t.Errorf("no list variable:\n%s", vars)
	}
}

// When a file only an include_vars the converter can't follow loads sets
// the list, a missing entry may not be a missing value, so the default
// stays for review.
func TestFamilyListDefaultUnfollowedInclude(t *testing.T) {
	dir := writeRole(t, map[string]string{
		"vars/Debian.yml":   "__app_packages:\n  - app\n",
		"vars/RedHat-9.yml": "__app_packages:\n  - app-rh\n",
		"vars/Rocky.yml":    "__app_packages:\n  - app-rocky\n",
		"tasks/main.yml": strings.Replace(familyListInclude, "- name: Define app_packages.",
			"- include_vars: \"{{ lookup('env', 'APP_VARS') }}\"\n- name: Define app_packages.", 1),
	})
	res, err := ConvertRole(dir)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(res.Files["main.circuit.hcl"]), "precondition") {
		t.Errorf("a gap trusted despite an include the converter doesn't follow:\n%s", res.Files["main.circuit.hcl"])
	}
}

// apt: "name={{ app_packages }}" text reads as the mapping form does:
// Ansible's parse_kv gives name the same "{{ app_packages }}", which
// templates to the list, so the step loops over it too.
func TestFamilyListDefaultKeyValue(t *testing.T) {
	// It tests a translation; under the rule only a name bound itself to
	// a literal list of plain values goes into a list argument, so these
	// family and built lists would be withheld (#2220 rescan 60).
	noFreeTextRule(t)
	dir := writeRole(t, map[string]string{
		"vars/Debian.yml": "__app_packages:\n  - app\n  - app-doc\n",
		// No versioned candidate: one that matches no file in the role
		// could be found outside it, which withholds every name (#2220).
		"tasks/main.yml": strings.Replace(strings.Replace(familyListInclude, "  package:\n    name: \"{{ app_packages }}\"\n",
			"  apt: \"name={{ app_packages }} state=present\"\n", 1), "        - \"vars/{{ ansible_facts.os_family }}-{{ ansible_facts.distribution_major_version }}.yml\"\n", "", 1),
	})
	res, err := ConvertRole(dir)
	if err != nil {
		t.Fatal(err)
	}
	main := strings.Join(strings.Fields(string(res.Files["main.circuit.hcl"])), " ")
	if len(res.Review) != 0 {
		t.Fatalf("review %+v\n%s", res.Review, main)
	}
	for _, want := range []string{
		`for_each = var.app_packages != null ? var.app_packages : { "debian" = ["app", "app-doc"] }[local.os_family[each.key]]`,
		`name = item.value`,
	} {
		if !strings.Contains(main, want) {
			t.Errorf("no %s in:\n%s", want, main)
		}
	}
}

// A word without = is passed on as _raw_params, so the line isn't read as
// the list loop.
func TestFamilyListDefaultKeyValueRaw(t *testing.T) {
	dir := writeRole(t, map[string]string{
		"vars/Debian.yml": "__app_packages:\n  - app\n",
		"tasks/main.yml": strings.Replace(familyListInclude, "  package:\n    name: \"{{ app_packages }}\"\n",
			"  apt: \"name={{ app_packages }} extra\"\n", 1),
	})
	res, err := ConvertRole(dir)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(res.Files["main.circuit.hcl"]), "for_each = var.app_packages") {
		t.Errorf("loops over a line with a bare word:\n%s", res.Files["main.circuit.hcl"])
	}
}
