// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"
)

func TestConvertWinAuditPolicy(t *testing.T) {
	for task, want := range map[string][]string{
		`ansible.windows.win_audit_policy_system: {subcategory: Logon, audit_type: [success, failure]}`: {
			"windows_audit_policy {", `subcategory = "Logon"`, "success     = true", "failure     = true",
		},
		// A comma-separated string is a list, and what's left out is turned off.
		`win_audit_policy_system: {subcategory: File System, audit_type: "failure"}`: {`subcategory = "File System"`, "success     = false", "failure     = true"},
		`win_audit_policy_system: {subcategory: File System, audit_type: none}`:      {"success     = false", "failure     = false"},
		`win_audit_policy_system: {subcategory: Logon, audit_type: "success, none"}`: {"success     = true", "failure     = false"},
	} {
		res := convertString(t, "- hosts: all\n  tasks:\n    - "+task+"\n")
		hcl := string(res.HCL)
		if res.Converted != 1 {
			t.Errorf("%s: converted %d, review %+v:\n%s", task, res.Converted, res.Review, hcl)
			continue
		}
		for _, w := range want {
			if !strings.Contains(hcl, w) {
				t.Errorf("%s: no %q in:\n%s", task, w, hcl)
			}
		}
	}
	for task, reason := range map[string]string{
		`win_audit_policy_system: {category: Logon/Logoff, audit_type: success}`: "sets every subcategory in category Logon/Logoff",
		`win_audit_policy_system: {audit_type: success}`:                         "has no subcategory",
		`win_audit_policy_system: {subcategory: Logon, audit_type: [all]}`:       `audit_type "all"`,
		`win_audit_policy_system: {subcategory: Logon}`:                          "has no audit_type",
	} {
		res := convertString(t, "- hosts: all\n  tasks:\n    - "+task+"\n")
		if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, reason) {
			t.Errorf("%s: converted %d, review %+v", task, res.Converted, res.Review)
		}
	}
}
