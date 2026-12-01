// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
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
		touch    = "- name: Touch\n  copy: {dest: /tmp/t, content: x, mode: '0644'}\n"
		roleH    = "- name: restart x\n  command: echo role\n"
		playH    = "  handlers:\n    - name: restart x\n      command: echo play\n"
		playTask = "    - name: Play touch\n      copy: {dest: /tmp/p, content: x, mode: '0644'}\n      notify: restart x\n"
	)
	for _, tc := range []struct {
		name, tasks, handlers, play, want string
	}{
		// Ansible runs the play's handler: refused.
		{"role notifies", touch + "  notify: restart x\n", roleH, "- hosts: all\n  roles: [r]\n" + playH,
			`whose tasks notify "restart x", a handler the play defines too: Ansible runs the play's "restart x"`},
		// Ansible runs the role's: refused.
		{"play notifies after import_role", touch, roleH, "- hosts: all\n  tasks:\n    - import_role: {name: r}\n" + playTask + playH,
			`with import_role, and the play notifies "restart x", a handler the role defines too: Ansible runs the role's "restart x"`},
		{"play notifies after include_role", touch, roleH, "- hosts: all\n  tasks:\n    - include_role: {name: r}\n" + playTask + playH,
			`with include_role, and the play notifies "restart x"`},
		// A listener runs as well as the handler the name finds.
		{"play listens", touch + "  notify: restart x\n", roleH, "- hosts: all\n  tasks:\n    - import_role: {name: r}\n  handlers:\n    - name: play h\n      listen: restart x\n      command: echo play\n",
			`whose tasks notify "restart x", which a handler of the play listens for`},
		{"role listens", touch, "- name: role h\n  listen: restart x\n  command: echo role\n", "- hosts: all\n  roles: [r]\n  tasks:\n" + playTask + playH,
			`and the play notifies "restart x", which a handler of the role listens for`},
		// Each runs the handler Ansible runs: converted.
		{"play notifies past roles list", touch, roleH, "- hosts: all\n  roles: [r]\n  tasks:\n" + playTask + playH, ""},
		{"role notifies from import_role", touch + "  notify: restart x\n", roleH, "- hosts: all\n  tasks:\n    - import_role: {name: r}\n" + playH, ""},
		{"names differ by case", touch + "  notify: restart x\n", roleH, "- hosts: all\n  roles: [r]\n  handlers:\n    - name: Restart X\n      command: echo play\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for p, s := range map[string]string{"roles/r/tasks/main.yml": tc.tasks, "roles/r/handlers/main.yml": tc.handlers, "p.yml": tc.play} {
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
			hcl := string(res.HCL)
			if tc.want == "" {
				if len(res.Review) != 0 || !strings.Contains(hcl, `module "r"`) {
					t.Errorf("review %+v\n%s", res.Review, hcl)
				}
				return
			}
			if strings.Contains(hcl, `module "r"`) || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, tc.want) {
				t.Errorf("review %+v\n%s", res.Review, hcl)
			}
		})
	}
}
