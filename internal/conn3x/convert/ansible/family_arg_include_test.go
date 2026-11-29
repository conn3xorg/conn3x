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
			refused = refused || (r.Task == "Install" && strings.Contains(r.Reason, "tasks/main.yml:3"))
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
		if len(res.Review) != 1 || !strings.Contains(string(res.Files["main.circuit.hcl"]), `{ debian = "apache2", redhat = "httpd" }[local.os_family[each.key]]`) {
			t.Errorf("review %+v, want Install converted per family:\n%s", res.Review, res.Files["main.circuit.hcl"])
		}
	})
}
