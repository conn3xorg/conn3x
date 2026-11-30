// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"
)

// Ansible runs the handlers notified in pre_tasks at the end of pre_tasks,
// and those notified in roles and tasks at the end of tasks, before the next
// section; a Conn3x handler runs after every step in the circuit. A notifier
// with a step from a later section after it stays for review.
func TestSectionFlushReview(t *testing.T) {
	const (
		notify  = "    - copy: {dest: /etc/a, content: x, mode: '0644'}\n      notify: h\n"
		step    = "    - copy: {dest: /etc/b, content: y, mode: '0644'}\n"
		debug   = "    - debug: {msg: hi}\n"
		handler = "  handlers:\n    - name: h\n      service: {name: app, state: restarted}\n"
	)
	for _, tc := range []struct{ name, play, want string }{
		{"pre_tasks then tasks", "  pre_tasks:\n" + notify + "  tasks:\n" + step, "Ansible runs that handler at the end of pre_tasks"},
		{"pre_tasks alone", "  pre_tasks:\n" + notify + step, ""},
		{"pre_tasks then only a debug", "  pre_tasks:\n" + notify + "  tasks:\n" + debug, ""},
		{"tasks then post_tasks", "  tasks:\n" + notify + "  post_tasks:\n" + step, "at the end of the roles and tasks"},
		{"post_tasks", "  pre_tasks:\n" + step + "  post_tasks:\n" + notify, ""},
		{"pre_tasks and tasks both notify", "  pre_tasks:\n" + notify + "  tasks:\n" + notify, "at the end of pre_tasks"},
	} {
		res := convertString(t, "- hosts: all\n"+tc.play+handler)
		switch {
		case tc.want == "" && len(res.Review) != 0:
			t.Errorf("%s: review %+v", tc.name, res.Review)
		case tc.want != "" && (len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, tc.want)):
			t.Errorf("%s: review %+v", tc.name, res.Review)
		}
	}
}

// With -out, a role call splits the play into circuits that each wait for
// the one before, handlers included, so a pre_tasks handler before a role
// runs in Ansible's place; sections in one circuit still stay for review.
func TestSectionFlushRoleCalls(t *testing.T) {
	const (
		notify  = "    - copy: {dest: /etc/a, content: x, mode: '0644'}\n      notify: h\n"
		step    = "    - copy: {dest: /etc/b, content: y, mode: '0644'}\n"
		handler = "  handlers:\n    - name: h\n      service: {name: app, state: restarted}\n"
	)
	for _, tc := range []struct{ name, play, want string }{
		{"pre_tasks, a role, tasks", "  pre_tasks:\n" + notify + "  roles:\n    - web\n  tasks:\n" + step, ""},
		{"pre_tasks then tasks", "  pre_tasks:\n" + notify + "  tasks:\n" + step, "at the end of pre_tasks"},
		{"a role, tasks then post_tasks", "  roles:\n    - web\n  tasks:\n" + notify + "  post_tasks:\n" + step, "at the end of the roles and tasks"},
	} {
		res := convertPlay(t, "- hosts: all\n"+tc.play+handler)
		switch {
		case tc.want == "" && len(res.Review) != 0:
			t.Errorf("%s: review %+v", tc.name, res.Review)
		case tc.want != "" && (len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, tc.want)):
			t.Errorf("%s: review %+v", tc.name, res.Review)
		}
	}
}
