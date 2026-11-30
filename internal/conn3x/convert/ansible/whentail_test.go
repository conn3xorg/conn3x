// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"
)

// The role in testdata/role/whentail, which the e2e test applies, converts
// in full, and the same each time.
func TestRoleWhenTailGolden(t *testing.T) {
	res := goldenRole(t, "whentail")
	if len(res.Review) != 0 || res.Converted != 5 {
		t.Errorf("converted %d, review %+v", res.Converted, res.Review)
	}
}

// The when forms the geerlingguy roles left with no reason: each converts
// only where Ansible's meaning is kept, and each that stays says why.
func TestRoleWhenTail(t *testing.T) {
	task := func(when string) string {
		return "- name: T\n  copy: {dest: /etc/t, content: x}\n  when: " + when + "\n"
	}
	probe := "- name: P\n  command: /usr/local/go/bin/go version\n  ignore_errors: true\n  changed_when: false\n  register: out\n"
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  []string // in main.circuit.hcl and variables.tf
		why   string   // the one review reason, "" for none
	}{
		{
			// platform.system(): every host a role's circuit runs on is Linux.
			name:  "the system is Linux",
			files: map[string]string{"tasks/main.yml": task(`ansible_facts.system == "Linux"`)},
			want:  []string{"when = true\n"},
		},
		{
			name:  "the system is something else",
			files: map[string]string{"tasks/main.yml": task(`ansible_system != "Linux"`)},
			why:   "reads the host fact system, which is Linux on every host a role's circuit runs on; only == \"Linux\" converts, as true",
		},
		{
			// to_bool takes 1 as true, 0 as false, and any other number as
			// false with a deprecation warning.
			name:  "a list's length through bool",
			files: map[string]string{"defaults/main.yml": "files: []\n", "tasks/main.yml": task("files | length | bool")},
			want:  []string{"when = length(var.files) == 1\n"},
		},
		{
			name:  "a text's length against 0",
			files: map[string]string{"defaults/main.yml": "master: ''\n", "tasks/main.yml": task("master | length >= 1")},
			want:  []string{"when = length(var.master) >= 1\n"},
		},
		{
			// Python counts code points, and HCL characters after NFC.
			name:  "a text's length against another number",
			files: map[string]string{"defaults/main.yml": "master: ''\n", "tasks/main.yml": task("master | length > 2")},
			why:   "counts the characters of master, a text default: Python counts its code points",
		},
		{
			name:  "a text's length through bool",
			files: map[string]string{"defaults/main.yml": "master: ''\n", "tasks/main.yml": task("master | length | bool")},
			why:   "counts the characters of master, a text default",
		},
		{
			// Python's in on two strings, against the stripped stdout.
			name:  "a text default in a probe's stdout",
			files: map[string]string{"defaults/main.yml": "go_version: '1.17.3'\n", "tasks/main.yml": probe + task("out is failed or go_version not in out.stdout")},
			want:  []string{"when = (data.conn3x_command.out[each.key].exit_code != 0) || (!nonsensitive(strcontains(chomp(data.conn3x_command.out[each.key].stdout), var.go_version)))\n", `!can(regex("[^\\x00-\\x7f]", var.go_version))`},
		},
		{
			// HCL compares after NFC, Python doesn't, so only ASCII matches alike.
			name:  "a non-ASCII text default in a probe's stdout",
			files: map[string]string{"defaults/main.yml": "go_version: 'café'\n", "tasks/main.yml": probe + task("go_version in out.stdout")},
			why:   "looks for go_version in out.stdout, and its value isn't ASCII",
		},
		{
			// 5 in a string raises in Python.
			name:  "a number default in a probe's stdout",
			files: map[string]string{"defaults/main.yml": "n: 5\n", "tasks/main.yml": probe + task("n in out.stdout")},
			why:   "reads out, and the converter reads a probe's result only as out.rc compared with a number",
		},
		{
			// The reason is the part that stays, not the probe read before it.
			name:  "a probe read that converts, and a part that doesn't",
			files: map[string]string{"tasks/main.yml": probe + task("out.rc == 0 and ansible_facts.pkg_mgr == 'dnf'")},
			why:   "reads the host fact pkg_mgr",
		},
		{
			name: "a probe with failed_when false never fails",
			files: map[string]string{"tasks/main.yml": "- name: P\n  command: which go\n  changed_when: false\n  failed_when: false\n  register: out\n" +
				task("out is failed")},
			why: "tests whether out failed, and its probe sets failed_when: false, so Ansible never marks it failed; test out.rc",
		},
		{
			name:  "a stat probe that stays",
			files: map[string]string{"defaults/main.yml": "dir: /etc/x\nfile: \"{{ dir }}/y\"\n", "tasks/main.yml": "- name: S\n  stat: {path: \"{{ file }}\"}\n  register: st\n" + task("not st.stat.exists")},
			why:   "reads st, the result of the probe at tasks/main.yml line 1, which stays for review, so it isn't known here",
		},
		{
			name: "a stat probe in each family's file that stays",
			files: map[string]string{
				"tasks/main.yml":         "- include_tasks: setup-{{ ansible_os_family }}.yml\n",
				"tasks/setup-Debian.yml": "- name: S\n  stat: {path: \"/tmp/{{ ver }}\"}\n  register: st\n" + task("ver is defined and st.stat.exists"),
				"tasks/setup-RedHat.yml": "- name: S\n  stat: {path: \"/tmp/{{ ver }}\"}\n  register: st\n" + task("ver is defined and st.stat.exists"),
			},
			why: "reads st, the result of the probes at tasks/setup-",
		},
		{
			name:  "a register of a task that isn't a probe",
			files: map[string]string{"tasks/main.yml": "- name: R\n  command: /bin/true\n  register: res\n" + task("res.Is_Slave is defined and res.Is_Slave")},
			why:   "reads res, which tasks/main.yml line 1 registers, and the converter reads a registered result in a when only from a probe: a stat, or a command with changed_when: false",
		},
		{
			name:  "a set_fact that stays",
			files: map[string]string{"tasks/main.yml": "- name: R\n  command: /bin/true\n  register: res\n- set_fact:\n    ver: \"{{ res.stdout.split()[2] }}\"\n" + task("ver.split('.')[1] == '2'")},
			why:   "reads ver after a set_fact of it that stays for review, so its value here isn't known",
		},
		{
			name:  "a map default the circuit doesn't keep",
			files: map[string]string{"defaults/main.yml": "opts: {a: {b: c}}\n", "tasks/main.yml": task("opts.keys() | length > 0")},
			why:   "reads the role default opts; it is a list, a map or an alias",
		},
		{
			name:  "a template default the circuit doesn't keep",
			files: map[string]string{"defaults/main.yml": "path: /opt\ncmd: \"./configure --prefix={{ path | upper }}\"\n", "tasks/main.yml": task(`"'--enable-fpm' in cmd"`)},
			why:   "reads the role default cmd; it is a Jinja expression",
		},
		{
			name:  "the package manager",
			files: map[string]string{"tasks/main.yml": task("ansible_facts.pkg_mgr == 'dnf'")},
			why:   "reads the host fact pkg_mgr, which ansible-core works out on a Red Hat family host from /run/ostree-booted and whether /usr/bin/dnf or /usr/bin/microdnf leads to /usr/bin/dnf5",
		},
		{
			name:  "the virtualization type, bare",
			files: map[string]string{"tasks/main.yml": task(`not ansible_virtualization_type == "docker"`)},
			why:   "reads the host fact virtualization_type, which ansible-core works out from markers",
		},
		{
			name:  "service facts",
			files: map[string]string{"tasks/main.yml": task(`'"ntp.service" in ansible_facts.services'`)},
			why:   "reads the host fact services, which service_facts gathers on the host as the play runs",
		},
		{
			name:  "a getent fact",
			files: map[string]string{"tasks/main.yml": task(`'"x" in ansible_facts.getent_group["docker"][2]'`)},
			why:   "reads the host fact getent_group, which a getent task sets as the play runs",
		},
		{
			name:  "the distribution version",
			files: map[string]string{"tasks/main.yml": task("ansible_facts['distribution_version'] | int >= 8")},
			why:   "reads the host fact distribution_version, which on Debian Ansible reads with the point release",
		},
		{
			name:  "the major version as text",
			files: map[string]string{"tasks/main.yml": task(`ansible_facts.distribution_major_version == "NA"`)},
			why:   "reads the host fact distribution_major_version, and the converter reads it only through | int, compared with a number",
		},
		{
			name:  "a distribution in a list",
			files: map[string]string{"tasks/main.yml": task("ansible_facts.distribution in ['Rocky', 'AlmaLinux']")},
			why:   "reads the host fact distribution, and the converter reads it only compared with == or != to a name it knows",
		},
		{
			name:  "another fact",
			files: map[string]string{"tasks/main.yml": task("ansible_facts.selinux.status == 'enabled'")},
			why:   "reads the host fact selinux, which conn3x_host has no exact match for",
		},
		{
			name:  "a loop item's field",
			files: map[string]string{"defaults/main.yml": "vhosts: [a]\n", "tasks/main.yml": task("item.state|default('present') != 'absent'") + "  with_items: \"{{ vhosts }}\"\n"},
			why:   "reads item.state, a field of each loop item: a step's when can test it item by item, but an item it turns false for on a later run leaves the step's for_each, and Conn3x removes that instance, as its module's on_remove says, and runs the handlers the step notifies, where Ansible skips the item and leaves the host as it is",
		},
		{
			name:  "part of a text default",
			files: map[string]string{"defaults/main.yml": "solr_version: '9.11.0'\nes: '7.x'\n", "tasks/main.yml": task("solr_version.split('.')[0]|int >= 5") + task("es[0] | int < 7")},
			why:   "reads part of solr_version, a text default, by index or Python's split",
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
			got := reasons(res)
			switch {
			case tc.why == "" && len(res.Review) > 0:
				t.Errorf("review:\n%s", got)
			case tc.why != "" && !strings.Contains(got, tc.why):
				t.Errorf("review is\n%s\nwant %q", got, tc.why)
			}
			if strings.Contains(got, "uses when, which") {
				t.Errorf("a generic when reason:\n%s", got)
			}
		})
	}
}
