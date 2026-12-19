// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"
)

func TestConvertSELinuxMode(t *testing.T) {
	for task, want := range map[string][]string{
		"ansible.posix.selinux: { state: enforcing }":                    {"selinux_mode {", `mode = "enforcing"`},
		"ansible.posix.selinux: { state: permissive, policy: targeted }": {`mode = "permissive"`, "policy dropped"},
	} {
		res := convertString(t, "- hosts: all\n  become: true\n  tasks:\n    - "+task+"\n")
		if res.Converted != 1 || len(res.Review) != 0 {
			t.Errorf("%s: converted %d, review %v", task, res.Converted, res.Review)
		}
		for _, w := range want {
			if !strings.Contains(string(res.HCL), w) {
				t.Errorf("%s: missing %s:\n%s", task, w, res.HCL)
			}
		}
	}
	for task, reason := range map[string]string{
		"selinux: { state: disabled }": "no Conn3x equivalent",
		"selinux: { state: enforcing, policy: targeted, update_kernel_param: true }": "boot parameters",
		"selinux: { state: enforcing, configfile: /etc/selinux/alt }":                "config file",
	} {
		res := convertString(t, "- hosts: all\n  tasks:\n    - "+task+"\n")
		if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, reason) {
			t.Errorf("%s: %+v", task, res.Review)
		}
	}
}

func TestConvertSELinuxPermissiveKeepsUnsupportedFieldsForReview(t *testing.T) {
	res := convertString(t, "- hosts: all\n  tasks:\n    - community.general.selinux_permissive: { name: httpd_t, permissive: true, state: present }\n")
	if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, "state") || !strings.Contains(string(res.HCL), "TODO(convert)") {
		t.Fatalf("conversion = %s; converted %d; review %+v", res.HCL, res.Converted, res.Review)
	}
}

func TestConvertSELinuxPermissiveRequiresDomainAndPermissive(t *testing.T) {
	for task, reason := range map[string]string{
		"community.general.selinux_permissive: { permissive: true }": "domain or name",
		"community.general.selinux_permissive: { domain: httpd_t }":  "requires permissive",
	} {
		res := convertString(t, "- hosts: all\n  tasks:\n    - "+task+"\n")
		if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, reason) {
			t.Errorf("%s: converted %d, review %+v", task, res.Converted, res.Review)
		}
	}
}

func TestConvertSELinuxPermissiveReviewsConflictingAlias(t *testing.T) {
	res := convertString(t, "- hosts: all\n  tasks:\n    - community.general.selinux_permissive: { domain: a_t, name: b_t, permissive: true }\n")
	if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, "different values") {
		t.Fatalf("conversion = %s; converted %d; review %+v", res.HCL, res.Converted, res.Review)
	}
}
