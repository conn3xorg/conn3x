// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"
)

// meta: flush_handlers runs handlers before the tasks below it, and a Conn3x
// handler runs after every step, so it stays for review saying so; other
// meta actions keep the generic reason.
func TestFlushHandlersReview(t *testing.T) {
	for _, tc := range []struct{ meta, want string }{
		{"meta: flush_handlers", "a Conn3x handler runs once, after every step"},
		{"ansible.builtin.meta: flush_handlers", "a Conn3x handler runs once, after every step"},
		{"meta: reset_connection", "uses the meta module, which has no Conn3x equivalent yet"},
	} {
		res := convertString(t, "- hosts: all\n  tasks:\n    - copy: {dest: /etc/a, content: x, mode: '0644'}\n      notify: h\n    - "+tc.meta+"\n  handlers:\n    - name: h\n      service: {name: app, state: restarted}\n")
		if len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, tc.want) {
			t.Errorf("%s: review %+v", tc.meta, res.Review)
		}
	}
}
