// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"
)

// A task that goes to review is echoed into the circuit with its secret
// arguments left out: redhat_subscription's activationkey reached the
// circuit's comments before.
func TestReviewEchoHidesSecretNames(t *testing.T) {
	for _, task := range []string{
		"community.general.redhat_subscription: {state: present, activationkey: SEKRETvalue1, org_id: '1'}",
		"redhat_subscription: state=present activationkey=SEKRETvalue1 org_id=1",
		"community.general.foo: {activation_key: SEKRETvalue1}",
		"community.general.foo: {license_key: SEKRETvalue1}",
		"community.general.foo: {licensekey: SEKRETvalue1}",
		"community.general.foo: {auth_key: SEKRETvalue1}",
		"community.general.foo: {wifi_psk: SEKRETvalue1}",
	} {
		res := convertString(t, "- hosts: all\n  tasks:\n    - name: t\n      "+task+"\n")
		if strings.Contains(shown(res), "SEKRET") {
			t.Errorf("%s:\n%s", task, shown(res))
		}
	}
}
