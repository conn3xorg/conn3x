// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"
)

// A service task that restarts or reloads on every run stays for review,
// and its reason says where a restart belongs in Conn3x instead.
func TestServiceStateRestartedReason(t *testing.T) {
	res := convertString(t, `- hosts: web
  tasks:
    - name: Restart nginx
      ansible.builtin.service:
        name: nginx
        state: restarted
    - name: Reload nginx
      ansible.builtin.systemd_service:
        name: nginx
        state: reloaded
`)
	if res.Converted != 0 || len(res.Review) != 2 {
		t.Fatalf("converted %d, review %+v\n%s", res.Converted, res.Review, res.HCL)
	}
	for _, r := range res.Review {
		if !strings.Contains(r.Reason, "handler") || !strings.Contains(r.Reason, "service_action") {
			t.Errorf("reason %q does not name a handler and service_action", r.Reason)
		}
	}
}
