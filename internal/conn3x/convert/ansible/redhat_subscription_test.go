// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"
)

func TestConvertRedhatSubscription(t *testing.T) {
	for name, c := range map[string]struct {
		task string
		want []string
	}{
		"key": {
			"community.general.redhat_subscription: {state: present, activationkey: '{{ ak }}', org_id: 1234567}",
			[]string{"rhel_subscription {", `org_id = "1234567"`, "activation_key_wo from an ephemeral variable"},
		},
		"password": {
			"redhat_subscription: {username: admin, password: '{{ pw }}'}",
			[]string{`username = "admin"`, "password_wo from an ephemeral variable"},
		},
	} {
		res := convertString(t, "- hosts: all\n  tasks:\n    - name: rhsm\n      "+c.task+"\n")
		hcl := string(res.HCL)
		if res.Converted != 1 {
			t.Errorf("%s: converted %d, review %+v", name, res.Converted, res.Review)
		}
		for _, w := range c.want {
			if !strings.Contains(hcl, w) {
				t.Errorf("%s: want %s in:\n%s", name, w, hcl)
			}
		}
		if strings.Contains(hcl, "hunter2") {
			t.Errorf("%s: the secret reached the output:\n%s", name, hcl)
		}
	}
	for task, reason := range map[string]string{
		"{state: absent}": `state "absent"`,
		"{activationkey: '{{ pw }}', org_id: 1, password: '{{ pw }}', username: u}": "both activationkey and password",
		"{activationkey: '{{ pw }}'}":                               "without org_id",
		"{activationkey: '{{ pw }}', org_id: 1, username: u}":       "username only with a password",
		"{password: '{{ pw }}'}":                                    "password without username",
		"{org_id: 1}":                                               "neither activationkey nor password",
		"{activationkey: '{{ pw }}', org_id: 1, pool_ids: [abc]}":   "pool_ids",
		"{activationkey: '{{ pw }}', org_id: 1, release: '9.4'}":    "release",
		"{activationkey: '{{ pw }}', org_id: 1, auto_attach: true}": "auto_attach",
	} {
		res := convertString(t, "- hosts: all\n  tasks:\n    - name: rhsm\n      redhat_subscription: "+task+"\n")
		if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, reason) {
			t.Errorf("%s: converted %d, review %+v", task, res.Converted, res.Review)
		}
		if strings.Contains(string(res.HCL), "hunter2") || len(res.Review) == 1 && strings.Contains(res.Review[0].Reason, "hunter2") {
			t.Errorf("%s: the secret reached the output:\n%s", task, res.HCL)
		}
	}
	res := convertString(t, "- hosts: all\n  tasks:\n    - name: rhsm\n      redhat_subscription: activationkey={{ ak }} org_id=1\n")
	if res.Converted != 0 || strings.Contains(string(res.HCL), "hunter2") {
		t.Errorf("key=value text:\n%s", res.HCL)
	}
}
