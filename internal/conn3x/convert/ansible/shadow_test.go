// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A role call is refused where Ansible would run another handler than the
// circuits would: a play handler of the same name, or one listening, shadows
// a roles list entry's, and an import_role's or include_role's shadows the
// play's. Each case was run on ansible-core 2.22.0 (#1588).
func TestConvertPlayRolesHandlerShadowing(t *testing.T) {
	const (
		touch    = "- name: Touch\n  lineinfile: {path: /tmp/t, line: x, mode: '0644', create: true}\n"
		roleH    = "- name: restart x\n  command: echo role\n"
		playH    = "  handlers:\n    - name: restart x\n      command: echo play\n"
		fileTask = "- name: Play touch\n  lineinfile: {path: /tmp/p, line: x, mode: '0644', create: true}\n  notify: restart x\n"
		playTask = "    - name: Play touch\n      lineinfile: {path: /tmp/p, line: x, mode: '0644', create: true}\n      notify: restart x\n"
	)
	for _, tc := range []struct {
		name, tasks, handlers, play, want string
		extra                             map[string]string
	}{
		// Ansible runs the play's handler: refused.
		{"role notifies", touch + "  notify: restart x\n", roleH, "- hosts: all\n  roles: [r]\n" + playH,
			`whose tasks notify "restart x", a handler the play defines too: Ansible runs the play's "restart x"`, nil},
		// Ansible runs the role's: refused.
		{"play notifies after import_role", touch, roleH, "- hosts: all\n  tasks:\n    - import_role: {name: r}\n" + playTask + playH,
			`with import_role, and the play notifies "restart x", a handler the role defines too: Ansible runs the role's "restart x"`, nil},
		{"play notifies after include_role", touch, roleH, "- hosts: all\n  tasks:\n    - include_role: {name: r}\n" + playTask + playH,
			`with include_role, and the play notifies "restart x"`, nil},
		// A listener runs as well as the handler the name finds.
		{"play listens", touch + "  notify: restart x\n", roleH, "- hosts: all\n  tasks:\n    - import_role: {name: r}\n  handlers:\n    - name: play h\n      listen: restart x\n      command: echo play\n",
			`whose tasks notify "restart x", which a handler of the play listens for`, nil},
		{"role listens", touch, "- name: role h\n  listen: restart x\n  command: echo role\n", "- hosts: all\n  roles: [r]\n  tasks:\n" + playTask + playH,
			`and the play notifies "restart x", which a handler of the role listens for`, nil},
		// Each runs the handler Ansible runs: converted.
		{"play notifies past roles list", touch, roleH, "- hosts: all\n  roles: [r]\n  tasks:\n" + playTask + playH, "", nil},
		{"role notifies from import_role", touch + "  notify: restart x\n", roleH, "- hosts: all\n  tasks:\n    - import_role: {name: r}\n" + playH, "", nil},
		{"names differ by case", touch + "  notify: restart x\n", roleH, "- hosts: all\n  roles: [r]\n  handlers:\n    - name: Restart X\n      command: echo play\n", "", nil},
		// A notify in a file the play imports or includes counts the same.
		{"play imports a notifier", touch, roleH, "- hosts: all\n  tasks:\n    - import_role: {name: r}\n    - block:\n        - import_tasks: more.yml\n" + playH,
			`with import_role, and the play notifies "restart x"`, map[string]string{"more.yml": "- import_tasks: deeper.yml\n", "deeper.yml": fileTask}},
		{"play includes a notifier", touch, roleH, "- hosts: all\n  tasks:\n    - include_role: {name: r}\n    - include_tasks: more.yml\n      when: x is defined\n" + playH,
			`with include_role, and the play notifies "restart x"`, map[string]string{"more.yml": fileTask}},
		// One it can't read may notify anything.
		{"play includes an unread file", touch, roleH, "- hosts: all\n  tasks:\n    - include_role: {name: r}\n    - include_tasks: \"{{ f }}.yml\"\n" + playH,
			`and the play includes tasks at p.yml line 4 that can't be read before the run, so they may notify "restart x"`, nil},
		{"unread file, role listens", touch, "- name: role h\n  listen: restart x\n  command: echo role\n", "- hosts: all\n  roles: [r]\n  tasks:\n    - import_tasks: missing.yml\n" + playH,
			`may notify "restart x", which a handler of the role listens for`, nil},
		{"unread file, nothing to shadow", touch + "  notify: restart x\n", roleH, "- hosts: all\n  roles: [r]\n  tasks:\n    - include_tasks: \"{{ f }}.yml\"\n", "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			files := map[string]string{"roles/r/tasks/main.yml": tc.tasks, "roles/r/handlers/main.yml": tc.handlers, "p.yml": tc.play}
			maps.Copy(files, tc.extra)
			for p, s := range files {
				if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, p), []byte(s), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			res, err := ConvertWith(filepath.Join(dir, "p.yml"), Options{Roles: true})
			if err != nil {
				t.Fatal(err)
			}
			// The role call is reviewed first; an include_tasks the play
			// can't convert is reviewed too.
			hcl, why := string(res.HCL), ""
			if len(res.Review) > 0 && strings.HasPrefix(res.Review[0].Reason, "runs the role r") {
				why = res.Review[0].Reason
			}
			if tc.want == "" {
				if why != "" || !strings.Contains(hcl, `module "r"`) {
					t.Errorf("review %+v\n%s", res.Review, hcl)
				}
				return
			}
			if strings.Contains(hcl, `module "r"`) || !strings.Contains(why, tc.want) {
				t.Errorf("review %+v\n%s", res.Review, hcl)
			}
		})
	}
}
