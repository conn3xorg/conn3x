// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"
)

func TestConvertWinPagefile(t *testing.T) {
	for task, want := range map[string][]string{
		`community.windows.win_pagefile: {drive: d, initial_size: 4096, maximum_size: 8192, state: present}`: {
			"windows_pagefile {", `drive        = "D"`, "initial_size = 4096", "maximum_size = 8192",
		},
		`win_pagefile: {drive: C, initial_size: 2048, maximum_size: 2048, remove_all: true, automatic: false, state: present}`: {
			"automatic_managed = false", "remove_others     = true",
		},
		// Ansible ignores the sizes when system_managed.
		`win_pagefile: {drive: C, system_managed: true, initial_size: 1, maximum_size: 1, state: present}`:                    {"system_managed = true"},
		`win_pagefile: {drive: C, initial_size: 1024, maximum_size: 1024, override: false, test_path: false, state: present}`: {"TODO(convert): override: false"},
		// remove_all and automatic run with the default state, query.
		`win_pagefile: {automatic: true}`: {"automatic_managed = true"},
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
		if strings.Contains(task, "system_managed") && strings.Contains(hcl, "initial_size") {
			t.Errorf("%s: sizes kept beside system_managed:\n%s", task, hcl)
		}
	}
	for task, reason := range map[string]string{
		`win_pagefile: {}`:                                                                "only reads the page file settings",
		`win_pagefile: {drive: C}`:                                                        "only reads the page file settings",
		`win_pagefile: {remove_all: true, automatic: true}`:                               "removes every page file setting",
		`win_pagefile: {drive: C, state: absent}`:                                         "windows_pagefile has no absent",
		`win_pagefile: {drive: C, state: present}`:                                        "sets neither system_managed nor both",
		`win_pagefile: {drive: C, initial_size: 1, state: present}`:                       "sets neither system_managed nor both",
		`win_pagefile: {drive: CD, system_managed: true, state: present}`:                 `drive "CD" isn't a drive letter`,
		`win_pagefile: {drive: C, system_managed: true, automatic: true, state: present}`: "needs automatic management off",
		`win_pagefile: {drive: C, initial_size: big, maximum_size: 1, state: present}`:    "not a whole number",
	} {
		res := convertString(t, "- hosts: all\n  tasks:\n    - "+task+"\n")
		if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, reason) {
			t.Errorf("%s: converted %d, review %+v", task, res.Converted, res.Review)
		}
	}
}
