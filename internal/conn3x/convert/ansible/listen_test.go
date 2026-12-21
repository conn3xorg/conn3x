// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"
)

// A notify reaches the handler of that name and every handler that listens
// on it, as ansible-core's search_handlers_by_notification finds them.
func TestNotifyListenTopic(t *testing.T) {
	for name, tc := range map[string]struct {
		handlers, want string
		review         bool
	}{
		// geerlingguy.postfix: the handler's name differs from the topic only in case.
		"one listener": {handlers: "- name: Restart postfix\n  service: {name: postfix, state: restarted}\n  listen: restart postfix\n",
			want: "notify = [handler.restart_postfix]"},
		"two listeners, in file order": {handlers: "- name: restart a\n  service: {name: a, state: restarted}\n  listen: [restart web]\n- name: restart b\n  service: {name: b, state: restarted}\n  listen: restart web\n",
			want: "notify = [handler.restart_a, handler.restart_b]"},
		"a name and a listener": {handlers: "- name: restart web\n  service: {name: a, state: restarted}\n- name: restart b\n  service: {name: b, state: restarted}\n  listen: restart web\n",
			want: "notify = [handler.restart_web, handler.restart_b]"},
		"a listener that stays": {handlers: "- name: restart a\n  service: {name: a, state: restarted}\n  listen: restart web\n- name: odd\n  shell: \"{{ lookup('pipe', 'x') }}\"\n  listen: restart web\n",
			review: true},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := ConvertRole(writeRole(t, map[string]string{
				"tasks/main.yml":    "- name: conf\n  lineinfile: {path: /etc/web.conf, line: \"x\", create: true}\n  notify: restart web\n",
				"handlers/main.yml": strings.ReplaceAll(tc.handlers, "restart postfix", "restart web"),
			}))
			if err != nil {
				t.Fatal(err)
			}
			out := string(res.Files["main.circuit.hcl"])
			stayed := strings.Contains(out, `notifies "restart web", which could not be converted`)
			if stayed != tc.review || (!tc.review && !strings.Contains(out, tc.want)) {
				t.Errorf("review %v, want %v; want %q in:\n%s", stayed, tc.review, tc.want, out)
			}
		})
	}
}
