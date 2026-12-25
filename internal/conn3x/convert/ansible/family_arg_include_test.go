// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"
)

// A task argument that reads a per-family value stays for review when an
// include_vars the converter doesn't follow, such as one with a templated
// file name, could set the same name: Ansible's load would win over the
// vars file. A name no such include could set still converts.
func TestFamilyArgUnfollowedIncludeSetsName(t *testing.T) {
	const tasks = "- name: Load OS vars\n  include_vars: \"{{ ansible_os_family }}.yml\"\n" +
		"- name: Load site vars\n  include_vars: \"{{ site }}.yml\"\n" +
		"- name: Install\n  package: {name: \"{{ web_pkg }}\"}\n"
	base := map[string]string{
		"defaults/main.yml": "",
		"vars/main.yml":     "",
		"vars/Debian.yml":   "web_pkg: apache2\n",
		"vars/RedHat.yml":   "web_pkg: httpd\n",
	}

	t.Run("site file could set it", func(t *testing.T) {
		files := map[string]string{"vars/custom.yml": "web_pkg: nginx\n", "tasks/main.yml": tasks}
		for k, v := range base {
			files[k] = v
		}
		res, err := ConvertRole(writeRole(t, files))
		if err != nil {
			t.Fatal(err)
		}
		main := string(res.Files["main.circuit.hcl"])
		refused := false
		for _, r := range res.Review {
			if r.Task != "Install" || !strings.Contains(r.Reason, "tasks/main.yml:3") {
				continue
			}
			if !strings.Contains(r.Reason, "isn't known until the play runs") {
				t.Errorf("Install reason %q, want it to say the value isn't known until the play runs", r.Reason)
			}
			if strings.Contains(r.Reason, "Debian hosts") || strings.Contains(r.Reason, "Red Hat hosts") {
				t.Errorf("Install reason %q names one OS family", r.Reason)
			}
			refused = true
		}
		if !refused || strings.Contains(main, `"apache2"`) {
			t.Errorf("review %+v, want Install refused for the include_vars at tasks/main.yml:3:\n%s", res.Review, main)
		}
	})

	t.Run("no include could set it", func(t *testing.T) {
		res, err := ConvertRole(writeRole(t, map[string]string{"tasks/main.yml": tasks, "defaults/main.yml": "", "vars/main.yml": "", "vars/Debian.yml": base["vars/Debian.yml"], "vars/RedHat.yml": base["vars/RedHat.yml"]}))
		if err != nil {
			t.Fatal(err)
		}
		// {{ site }} could hold ../ and load a file outside the role, so
		// the include withholds every name, web_pkg too (#2262).
		if main := string(res.Files["main.circuit.hcl"]); strings.Contains(main, `"apache2"`) || !strings.Contains(reasons(res), `refers to "web_pkg", a secret`) {
			t.Errorf("review %+v, want Install withheld:\n%s", res.Review, main)
		}
	})
}

func TestFamilyArgLiteralIncludeOnlyBlocksChangedValue(t *testing.T) {
	const tasks = `- name: Load OS vars
  include_vars: "{{ ansible_os_family }}.yml"
- name: Load literal override
  include_vars: custom.yml
  when: site_condition
- name: Install
  package: {name: "{{ web_pkg }}"}
`
	base := map[string]string{
		"defaults/main.yml": "",
		"vars/main.yml":     "",
		"vars/Debian.yml":   "web_pkg: shared\n",
		"vars/RedHat.yml":   "web_pkg: shared\n",
		"tasks/main.yml":    tasks,
	}

	t.Run("same value is safe", func(t *testing.T) {
		files := map[string]string{}
		for k, v := range base {
			files[k] = v
		}
		files["vars/custom.yml"] = "web_pkg: shared\n"
		res, err := ConvertRole(writeRole(t, files))
		if err != nil {
			t.Fatal(err)
		}
		for _, review := range res.Review {
			if review.Task == "Install" {
				t.Errorf("review %+v, want Install converted when the include preserves the value", res.Review)
			}
		}
		if !strings.Contains(string(res.Files["main.circuit.hcl"]), "shared") {
			t.Errorf("review %+v, want package name to convert:\n%s", res.Review, res.Files["main.circuit.hcl"])
		}
	})

	t.Run("different value is refused", func(t *testing.T) {
		files := map[string]string{}
		for k, v := range base {
			files[k] = v
		}
		files["vars/Debian.yml"] = "web_pkg: apache2\n"
		files["vars/RedHat.yml"] = "web_pkg: httpd\n"
		files["vars/custom.yml"] = "web_pkg: nginx\n"
		res, err := ConvertRole(writeRole(t, files))
		if err != nil {
			t.Fatal(err)
		}
		refused := false
		for _, review := range res.Review {
			if review.Task != "Install" || !strings.Contains(review.Reason, "tasks/main.yml:3") {
				continue
			}
			if !strings.Contains(review.Reason, "isn't known until the play runs") {
				t.Errorf("Install reason %q, want it to say the value isn't known until the play runs", review.Reason)
			}
			if strings.Contains(review.Reason, "Debian hosts") || strings.Contains(review.Reason, "Red Hat hosts") {
				t.Errorf("Install reason %q names one OS family", review.Reason)
			}
			refused = true
		}
		if !refused {
			t.Errorf("review %+v, want Install refused for custom.yml", res.Review)
		}
	})

	t.Run("known condition limits the applicable distributions", func(t *testing.T) {
		files := map[string]string{}
		for k, v := range base {
			files[k] = v
		}
		files["tasks/main.yml"] = strings.Replace(tasks,
			"  when: site_condition\n", "  when:\n    - ansible_facts.distribution == 'Amazon'\n    - ansible_facts.distribution_major_version == 'NA'\n  tags: always\n", 1)
		files["vars/Debian.yml"] = "web_pkg: apache2\n"
		files["vars/RedHat.yml"] = "web_pkg: httpd\n"
		files["vars/AmazonLinux.yml"] = "web_pkg: httpd\n"
		// The override must be there: a missing include_vars file
		// withholds every name (#2220).
		files["vars/custom.yml"] = ""
		res, err := ConvertRole(writeRole(t, files))
		if err != nil {
			t.Fatal(err)
		}
		for _, review := range res.Review {
			if review.Task == "Install" {
				t.Errorf("review %+v, want unsupported Amazon condition to leave Debian and Red Hat values unchanged", res.Review)
			}
		}
	})
}

func TestHandlerChecksIncludesAfterNotifyingTask(t *testing.T) {
	files := map[string]string{
		"defaults/main.yml": "",
		"vars/main.yml":     "",
		"vars/Debian.yml":   "web_service: apache2\n",
		"vars/RedHat.yml":   "web_service: httpd\n",
		"tasks/main.yml": `- name: Load OS vars
  include_vars: "{{ ansible_os_family }}.yml"
- name: Run check
  copy: {dest: /tmp/checked, content: ready}
  notify: Restart web
- name: Load runtime vars
  include_vars: "{{ selected }}.yml"
`,
		"handlers/main.yml": `- name: Restart web
  service: {name: "{{ web_service }}", state: restarted}
`,
	}
	res, err := ConvertRole(writeRole(t, files))
	if err != nil {
		t.Fatal(err)
	}
	for _, review := range res.Review {
		if review.Task != "Restart web" || !strings.Contains(review.Reason, "tasks/main.yml:6") {
			continue
		}
		if !strings.Contains(review.Reason, "isn't known until the play runs") {
			t.Errorf("handler reason %q, want it to say the value isn't known until the play runs", review.Reason)
		}
		if strings.Contains(review.Reason, "Debian hosts") || strings.Contains(review.Reason, "Red Hat hosts") {
			t.Errorf("handler reason %q names one OS family", review.Reason)
		}
		return
	}
	t.Errorf("review %+v, want handler refused for the later include_vars", res.Review)
}

// A template that reads a per-family value stays for review when an
// include_vars the converter doesn't follow could set it, and the reason
// names that include with its file and line, as a task argument's does.
func TestFamilyTemplateUnfollowedIncludeNamesInclude(t *testing.T) {
	files := map[string]string{
		"defaults/main.yml":     "",
		"vars/main.yml":         "",
		"vars/Debian.yml":       "web_port: \"80\"\n",
		"vars/RedHat.yml":       "web_port: \"8080\"\n",
		"vars/custom.yml":       "web_port: \"81\"\n",
		"templates/web.conf.j2": "Listen {{ web_port }}\n",
		"tasks/main.yml": "- name: Load OS vars\n  include_vars: \"{{ ansible_os_family }}.yml\"\n" +
			"- name: Load site vars\n  include_vars: \"{{ site }}.yml\"\n" +
			"- name: Configure\n  template: {src: web.conf.j2, dest: /etc/web.conf, mode: \"0644\"}\n",
	}
	res, err := ConvertRole(writeRole(t, files))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range res.Review {
		if r.Task != "Configure" {
			continue
		}
		const want = `renders a template that reads "web_port", which an include_vars the converter doesn't follow (tasks/main.yml:3) can also set, so its value isn't known until the play runs`
		if !strings.Contains(r.Reason, want) {
			t.Errorf("Configure reason %q, want it to contain %q", r.Reason, want)
		}
		return
	}
	t.Errorf("review %+v, want Configure refused for the include_vars at tasks/main.yml:3", res.Review)
}
