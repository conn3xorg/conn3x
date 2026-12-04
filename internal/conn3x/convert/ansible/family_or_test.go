// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"
)

// An include_tasks behind os_family == 'A' or os_family == 'B' is followed
// as os_family in ['A', 'B'] is, as geerlingguy.nginx writes its RedHat
// check, where Rocky and AlmaLinux, which are never os_family values, are
// passed over as in [...] passes them over.
func TestConvertFamilyOrWhen(t *testing.T) {
	for when, want := range map[string]string{
		"ansible_facts.os_family == 'RedHat' or ansible_facts.os_family == 'Rocky' or ansible_facts.os_family == 'AlmaLinux'": `local.os_family[each.key] == "redhat"`,
		"ansible_os_family == 'Debian' or ansible_os_family == 'RedHat'":                                                      `step "pkg"`,
	} {
		res, err := ConvertRole(writeRole(t, map[string]string{
			"tasks/main.yml":  "- include_tasks: setup.yml\n  when: " + when + "\n",
			"tasks/setup.yml": "- name: pkg\n  package: {name: nginx, state: present}\n",
		}))
		if err != nil {
			t.Fatal(err)
		}
		hcl := string(res.Files["main.circuit.hcl"])
		if res.Converted != 1 || len(res.Review) != 0 || !strings.Contains(hcl, want) {
			t.Errorf("%s: converted %d, review %+v:\n%s", when, res.Converted, res.Review, hcl)
		}
	}
	// Other or-chains are the general when reader's, which writes them as ||.
	for when, want := range map[string]string{
		"ansible_facts.os_family == 'RedHat' or ansible_facts.os_family != 'Debian'":    `(local.os_family[each.key] == "redhat") || (local.os_family[each.key] != "debian")`,
		"ansible_facts.os_family == 'RedHat' or ansible_facts.distribution == 'Ubuntu'": `(local.os_family[each.key] == "redhat") || (try(`,
	} {
		res, err := ConvertRole(writeRole(t, map[string]string{
			"tasks/main.yml":  "- include_tasks: setup.yml\n  when: " + when + "\n",
			"tasks/setup.yml": "- name: pkg\n  package: {name: nginx, state: present}\n",
		}))
		if err != nil {
			t.Fatal(err)
		}
		if hcl := string(res.Files["main.circuit.hcl"]); res.Converted != 1 || !strings.Contains(hcl, want) {
			t.Errorf("%s: converted %d, review %+v:\n%s", when, res.Converted, res.Review, hcl)
		}
	}
}
