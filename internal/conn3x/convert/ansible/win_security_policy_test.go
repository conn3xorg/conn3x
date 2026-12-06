// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"
)

func TestConvertWinSecurityPolicy(t *testing.T) {
	for task, want := range map[string][]string{
		`community.windows.win_security_policy: {section: System Access, key: MinimumPasswordLength, value: 14}`: {
			"windows_security_policy {", `section = "System Access"`, `key     = "MinimumPasswordLength"`, `value   = "14"`,
		},
		`win_security_policy: {section: System Access, key: NewGuestName, value: Guest Account}`: {`value   = "Guest Account"`},
		`win_security_policy: {section: Registry Values, key: 'MACHINE\System\CurrentControlSet\Control\Lsa\LimitBlankPasswordUse', value: '4,1'}`: {
			`key     = "MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\LimitBlankPasswordUse"`, `value   = "4,1"`,
		},
	} {
		res := convertString(t, "- hosts: all\n  tasks:\n    - "+task+"\n")
		hcl := string(res.HCL)
		if res.Converted != 1 {
			t.Errorf("%s: converted %d:\n%s", task, res.Converted, hcl)
			continue
		}
		for _, w := range want {
			if !strings.Contains(hcl, w) {
				t.Errorf("%s: no %q in:\n%s", task, w, hcl)
			}
		}
	}
	for task, reason := range map[string]string{
		`win_security_policy: {section: Privilege Rights, key: SeDebugPrivilege, value: '*S-1-5-32-544'}`: "use windows_user_right",
		`win_security_policy: {section: System Access, key: NewGuestName, value: ''}`:                     "empty value",
		`win_security_policy: {section: System Access, value: 1}`:                                         "has no key",
	} {
		res := convertString(t, "- hosts: all\n  tasks:\n    - "+task+"\n")
		if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, reason) {
			t.Errorf("%s: converted %d, review %+v", task, res.Converted, res.Review)
		}
	}
}
