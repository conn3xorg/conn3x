// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"
)

// geerlingguy.ntp's pattern: per-release vars files picked with
// with_first_found, a set_fact default from them, and a template whose src
// is built from a vars value. The names the template reads get each vars
// file's value, as an argument's would.
const firstFoundTemplate = `- include_vars: "{{ item }}"
  with_first_found:
    - "{{ ansible_facts.distribution + '-' + ansible_facts['distribution_version'] }}.yml"
    - "{{ ansible_facts.os_family + '-' + ansible_facts['distribution_major_version'] }}.yml"
    - "{{ ansible_facts.os_family }}.yml"
- name: Set app_drift.
  set_fact:
    app_drift: "{{ __app_drift }}"
  when: app_drift is not defined
- name: Configure.
  template:
    src: "{{ __app_config | basename }}.j2"
    dest: "{{ __app_config }}"
`

func TestFirstFoundTemplateSrcNames(t *testing.T) {
	dir := writeRole(t, map[string]string{
		"vars/Debian.yml":        "__app_config: /etc/app/app.conf\n__app_drift: /var/lib/app/drift\n",
		"vars/Ubuntu-24.04.yml":  "__app_config: /etc/app/app.conf\n__app_drift: /var/lib/app/ubuntu.drift\n",
		"vars/RedHat.yml":        "__app_config: /etc/app.conf\n__app_drift: /var/lib/app/rh.drift\n",
		"templates/app.conf.j2":  "driftfile {{ app_drift }}\n",
		"tasks/main.yml":         firstFoundTemplate,
		"templates/other.txt.j2": "unused {{ nothing }}\n",
	})
	res, err := ConvertRole(dir)
	if err != nil {
		t.Fatal(err)
	}
	main := strings.Join(strings.Fields(string(res.Files["main.circuit.hcl"])), " ")
	if len(res.Review) != 0 {
		t.Fatalf("review %+v\n%s", res.Review, main)
	}
	want := `app_drift = var.app_drift != null ? var.app_drift : { "debian/Debian.yml" = "/var/lib/app/drift", "debian/Ubuntu-24.04.yml" = "/var/lib/app/ubuntu.drift", "redhat/RedHat.yml" = "/var/lib/app/rh.drift" }[local.vars_file[each.key]]`
	if !strings.Contains(main, want) {
		t.Errorf("no %s in:\n%s", want, main)
	}
	if got := string(res.Files["templates/app.conf.tftpl"]); got != "driftfile ${app_drift}\n" {
		t.Errorf("template %q", got)
	}
}

// geerlingguy.mysql's pattern: a second include_vars by a name built from
// a value the caller can set loads a file that sets mysql_datadir, so a
// template that reads it says which include and why.
func TestUnfollowedIncludeTemplateReason(t *testing.T) {
	dir := writeRole(t, map[string]string{
		"defaults/main.yml":          "app_datadir: /var/lib/app\n",
		"vars/Debian.yml":            "__app_daemon: app\n",
		"vars/RedHat.yml":            "__app_daemon: app\n",
		"vars/Ubuntu-26-mariadb.yml": "app_datadir: /var/lib/mariadb\n",
		"templates/app.conf.j2":      "datadir = {{ app_datadir }}\n",
		"tasks/main.yml": `- include_vars: "{{ item }}"
  with_first_found:
    - files:
        - "vars/{{ ansible_facts.os_family }}.yml"
      skip: true
- set_fact:
    app_daemon: "{{ __app_daemon }}"
  when: app_daemon is not defined
- include_vars: "{{ item }}"
  with_first_found:
    - files:
        - "vars/{{ ansible_facts.distribution }}-{{ ansible_facts.distribution_major_version }}-{{ app_daemon }}.yml"
      skip: true
- name: Configure.
  template:
    src: app.conf.j2
    dest: /etc/app.conf
`,
	})
	res, err := ConvertRole(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := `refers to "app_datadir" (templates/app.conf.j2 line 1), which is set in vars/Ubuntu-26-mariadb.yml; the include_vars at tasks/main.yml line 9 loads that file by a name built from app_daemon, not a host fact`
	for _, r := range res.Review {
		if strings.Contains(r.Reason, want) {
			return
		}
	}
	t.Errorf("no %q in %+v", want, res.Review)
}
