// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"maps"
	"path/filepath"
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
	// A template's src and body are free text, so the per-OS values they
	// read are withheld, and the template, named by one, stays for review
	// (#2220, the structural rule).
	if len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, `refers to "__app_config"`) || strings.Contains(shown(res), "/var/lib/app") {
		t.Fatalf("review %+v\n%s", res.Review, shown(res))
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

// Ansible's first_found skips a candidate no file has, so a versioned
// name under {{ role_path }}/ that the role has no file for keeps the
// role's defaults. Under -role a bare name still withholds them: Ansible
// looks for it beside the playbook too, which the converter can't see.
// So does one built from a variable the caller sets, or one that matches
// a file the scan can't take as a vars file (#2275).
func TestFirstFoundMissingCandidate(t *testing.T) {
	ff := func(first string) string {
		return "- include_vars: \"{{ item }}\"\n  with_first_found:\n    - \"" + first + "\"\n    - \"{{ ansible_os_family }}.yml\"\n" + plainLine("flag")
	}
	versioned := ff("{{ ansible_os_family }}-{{ ansible_distribution_major_version }}.yml")
	for name, tc := range map[string]struct {
		files map[string]string
		keeps bool
	}{
		"missing":       {map[string]string{"tasks/main.yml": versioned}, false},
		"lookup":        {map[string]string{"tasks/main.yml": "- include_vars: \"{{ lookup('first_found', ['{{ ansible_os_family }}-x.yml', 'Debian.yml']) }}\"\n" + plainLine("flag")}, false},
		"role_path":     {map[string]string{"tasks/main.yml": ff("{{ role_path }}/vars/{{ ansible_os_family }}-{{ ansible_distribution_major_version }}.yml")}, true},
		"present":       {map[string]string{"tasks/main.yml": versioned, "vars/Debian-12.yml": "x: 3\n"}, true},
		"user variable": {map[string]string{"tasks/main.yml": ff("{{ site }}.yml")}, false},
		"not a mapping": {map[string]string{"tasks/main.yml": versioned, "vars/Debian-12.yml": "- x\n"}, false},
		"vault":         {map[string]string{"tasks/main.yml": versioned, "vars/Debian-12.yml": "$ANSIBLE_VAULT;1.1;AES256\n6162\n"}, false},
		"other file":    {map[string]string{"tasks/main.yml": versioned, "templates/Debian-12.yml": "plain text\n"}, false},
		"loop":          {map[string]string{"tasks/main.yml": "- include_vars: \"{{ item }}\"\n  loop: [\"{{ ansible_os_family }}-x.yml\", Debian.yml]\n" + plainLine("flag")}, false},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{"defaults/main.yml": "flag: \"on\"\nsite: s\n", "vars/Debian.yml": "x: 1\n"}
			maps.Copy(files, tc.files)
			res, err := ConvertRole(writeRole(t, files))
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Contains(string(res.Files["README.md"]), "`flag` | `\"on\"`"); got != tc.keeps {
				t.Errorf("keeps flag's default: %v, want %v\n%s", got, tc.keeps, res.Files["README.md"])
			}
		})
	}
}

// A candidate the role doesn't have can be in the playbook's vars/, where
// Ansible looks last. Under -role the converter can't see it, so the
// secret it builds stays out by withholding every name; converted as a
// playbook, the play's scan ties every vars file there (#2275).
func TestFirstFoundMissingCandidatePlaybookVars(t *testing.T) {
	dir := writeRole(t, map[string]string{
		"site.yml":                  "- hosts: all\n  roles: [a]\n",
		"vars/Debian-12.yml":        "db_password: \"{{ seed }}\"\n",
		"roles/a/defaults/main.yml": "seed: ZZS1\n",
		"roles/a/vars/Debian.yml":   "x: 1\n",
		"roles/a/tasks/main.yml": "- include_vars: \"{{ item }}\"\n  with_first_found:\n    - \"{{ ansible_os_family }}-{{ ansible_distribution_major_version }}.yml\"\n" +
			"    - \"{{ ansible_os_family }}.yml\"\n" + plainLine("seed"),
	})
	res, err := ConvertRole(filepath.Join(dir, "roles", "a"))
	if err != nil {
		t.Fatal(err)
	}
	leaks(t, res, "ZZS")
	res, err = ConvertWith(filepath.Join(dir, "site.yml"), Options{Roles: true})
	if err != nil {
		t.Fatal(err)
	}
	leaks(t, res, "ZZS")
}
