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
	for _, task := range []string{
		"community.general.selinux_permissive: { domain: a_t, name: b_t, permissive: true }",
		"community.general.selinux_permissive: { domain: '', name: httpd_t, permissive: true }",
	} {
		res := convertString(t, "- hosts: all\n  tasks:\n    - "+task+"\n")
		if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, "different values") {
			t.Errorf("%s: conversion = %s; converted %d; review %+v", task, res.HCL, res.Converted, res.Review)
		}
	}
}

func TestConvertSELinuxPermissiveReviewsFalse(t *testing.T) {
	res := convertString(t, "- hosts: all\n  tasks:\n    - community.general.selinux_permissive: { domain: httpd_t, permissive: false }\n")
	if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, `on_remove = "delete"`) {
		t.Fatalf("conversion = %s; converted %d; review %+v", res.HCL, res.Converted, res.Review)
	}
}

func TestConvertSELinuxPermissiveReviewsInvalidDomain(t *testing.T) {
	for _, task := range []string{
		"community.general.selinux_permissive: { domain: my_permissive_t, permissive: true }",
		"community.general.selinux_permissive: { name: permissive_httpd_t, permissive: true }",
	} {
		res := convertString(t, "- hosts: all\n  tasks:\n    - "+task+"\n")
		if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, "Conn3x's selinux_permissive step refuses") {
			t.Errorf("%s: conversion = %s; converted %d; review %+v", task, res.HCL, res.Converted, res.Review)
		}
	}
}

func TestConvertSELinuxPermissiveOmitsPermissiveAttribute(t *testing.T) {
	res := convertString(t, "- hosts: all\n  tasks:\n    - community.general.selinux_permissive: { domain: httpd_t, permissive: true }\n")
	if res.Converted != 1 || len(res.Review) != 0 {
		t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
	}
	hcl := string(res.HCL)
	if !strings.Contains(hcl, "selinux_permissive {") || !strings.Contains(hcl, `domain = "httpd_t"`) || strings.Contains(hcl, "permissive =") {
		t.Fatalf("unexpected HCL:\n%s", hcl)
	}
}

// no_reload and store aren't mapped, so they go to review; a converted
// step says it does nothing on a host where SELinux is off.
func TestConvertSELinuxPermissiveReviewsReloadAndStore(t *testing.T) {
	for _, arg := range []string{"no_reload: true", "store: targeted"} {
		res := convertString(t, "- hosts: all\n  tasks:\n    - community.general.selinux_permissive: { domain: httpd_t, permissive: true, "+arg+" }\n")
		key, _, _ := strings.Cut(arg, ":")
		if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, key) {
			t.Errorf("%s: converted %d, review %+v", arg, res.Converted, res.Review)
		}
	}
	res := convertString(t, "- hosts: all\n  tasks:\n    - community.general.selinux_permissive: { domain: httpd_t, permissive: true }\n")
	if res.Converted != 1 || !strings.Contains(string(res.HCL), "where SELinux is off this step does nothing") {
		t.Errorf("no note:\n%s", res.HCL)
	}
}
