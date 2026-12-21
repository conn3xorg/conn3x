// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"
)

// Ansible runs the handlers notified in pre_tasks at the end of pre_tasks,
// and those notified in roles and tasks at the end of tasks, before the next
// section. A section with a notifier and a step from a later section after
// it ends in a flush.
func TestSectionFlush(t *testing.T) {
	const (
		notify  = "    - lineinfile: {path: /etc/a, line: x, mode: '0644', create: true}\n      notify: h\n"
		step    = "    - lineinfile: {path: /etc/b, line: y, mode: '0644', create: true}\n"
		debug   = "    - debug: {msg: hi}\n"
		handler = "  handlers:\n    - name: h\n      service: {name: app, state: restarted}\n"
	)
	for _, tc := range []struct{ name, play, want string }{
		{"pre_tasks then tasks", "  pre_tasks:\n" + notify + "  tasks:\n" + step, "pre_tasks_end"},
		{"pre_tasks alone", "  pre_tasks:\n" + notify + step, ""},
		{"pre_tasks then only a debug", "  pre_tasks:\n" + notify + "  tasks:\n" + debug, ""},
		{"tasks then post_tasks", "  tasks:\n" + notify + "  post_tasks:\n" + step, "tasks_end"},
		{"post_tasks", "  pre_tasks:\n" + step + "  post_tasks:\n" + notify, ""},
		{"pre_tasks and tasks both notify", "  pre_tasks:\n" + notify + "  tasks:\n" + notify + "  post_tasks:\n" + step, "pre_tasks_end,tasks_end"},
		{"after a meta flush", "  pre_tasks:\n" + notify + "    - meta: flush_handlers\n  tasks:\n" + step, "flush"},
	} {
		res := convertString(t, "- hosts: all\n"+tc.play+handler)
		var flushes []string
		for _, line := range strings.Split(string(res.HCL), "\n") {
			if f, ok := strings.CutPrefix(strings.TrimSpace(line), "flush \""); ok {
				flushes = append(flushes, strings.TrimSuffix(f, "\" {"))
			}
		}
		if got := strings.Join(flushes, ","); got != tc.want || len(res.Review) != 0 {
			t.Errorf("%s: flushes %q, want %q; review %+v\n%s", tc.name, got, tc.want, res.Review, res.HCL)
		}
		loads(t, res)
	}
}

// With -out, a role call splits the play into circuits that each wait for
// the one before, handlers included, and sections in one circuit still
// flush between them. The next circuit waits for a flush's run, since the
// handler has none at the end.
func TestSectionFlushRoleCalls(t *testing.T) {
	const (
		notify  = "    - lineinfile: {path: /etc/a, line: x, mode: '0644', create: true}\n      notify: h\n"
		step    = "    - lineinfile: {path: /etc/b, line: y, mode: '0644', create: true}\n"
		handler = "  handlers:\n    - name: h\n      service: {name: app, state: restarted}\n"
	)
	for _, tc := range []struct{ name, play, want string }{
		{"pre_tasks, a role, tasks", "  pre_tasks:\n" + notify + "  roles:\n    - web\n  tasks:\n" + step, ""},
		{"pre_tasks then tasks", "  pre_tasks:\n" + notify + "  tasks:\n" + step, "flush \"pre_tasks_end\""},
		{"a role, tasks then post_tasks", "  roles:\n    - web\n  tasks:\n" + notify + "  post_tasks:\n" + step, "flush \"tasks_end\""},
		{"a flush before a role", "  pre_tasks:\n" + notify + "    - meta: flush_handlers\n  roles:\n    - web\n", "conn3x_service_action.all__h__flush]"},
	} {
		res := convertPlay(t, "- hosts: all\n"+tc.play+handler)
		all := string(res.HCL)
		for _, f := range res.Files {
			all += string(f)
		}
		if len(res.Review) != 0 || tc.want != "" && !strings.Contains(all, tc.want) || tc.want == "" && strings.Contains(string(res.HCL), "flush \"") {
			t.Errorf("%s: want %q, review %+v\n%s", tc.name, tc.want, res.Review, all)
		}
	}
}
