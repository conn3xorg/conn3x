// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"
)

// A task's become_user converts where the step ends the same: on a command
// or shell task with become on, as the step's user; where become is plainly
// off, it's root, or the step doesn't depend on its user, as nothing. Any
// other task stays for review with what's missing.
func TestConvertTaskBecomeUser(t *testing.T) {
	const cmd = "    - command: {cmd: make install, creates: /x}\n"
	for _, tc := range []struct {
		name, play, task string
		want             string // in the HCL when it converts
		reason           string // in the review reason otherwise
	}{
		{"command under the play's become", "  become: true\n", cmd + "      become_user: app\n", `user    = "app"`, ""},
		{"shell with its own become", "  become: true\n", "    - shell: {cmd: make, creates: /x}\n      become: true\n      become_user: app\n", `user    = "app"`, ""},
		{"templated user", "  become: true\n  vars: {owner: app}\n", cmd + "      become_user: '{{ owner }}'\n", `user    = "app"`, ""},
		{"root is who become runs as", "  become: true\n", cmd + "      become_user: root\n", `command = "exec make install"`, ""},
		{"become off does nothing", "", cmd + "      become: false\n      become_user: app\n", `command = "exec make install"`, ""},
		{"a step any user ends the same", "  become: true\n", "    - package: {name: tree}\n      become_user: app\n", `name = "tree"`, ""},
		{"postgres steps run as postgres", "  become: true\n", "    - postgresql_db: {name: shop}\n      become_user: postgres\n", `name = "shop"`, ""},

		{"no become anywhere", "", cmd + "      become_user: app\n", "", "only if become is on elsewhere"},
		{"become differs from the play", "", cmd + "      become: true\n      become_user: app\n", "", "sets become differently from its play"},
		{"a file step has no user", "  become: true\n", "    - file: {path: /srv/app, state: directory}\n      become_user: app\n", "", "only a command step can run as another user"},
		{"known_hosts reads the play's user", "  become: true\n", "    - known_hosts: {name: gh.example, key: 'gh.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl'}\n      become_user: app\n", "", "only a command step can run as another user"},
		{"postgres steps can't run as another", "  become: true\n", "    - postgresql_db: {name: app}\n      become_user: dba\n", "", "always run psql as postgres"},
	} {
		res := convertString(t, "- hosts: all\n"+tc.play+"  tasks:\n"+tc.task)
		hcl := string(res.HCL)
		if tc.reason == "" {
			if res.Converted != 1 || !strings.Contains(hcl, tc.want) {
				t.Errorf("%s: converted %d, review %+v:\n%s", tc.name, res.Converted, res.Review, hcl)
			}
			if tc.want != `user    = "app"` && strings.Contains(hcl, `"app"`) {
				t.Errorf("%s: set a user:\n%s", tc.name, hcl)
			}
			continue
		}
		if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, tc.reason) {
			t.Errorf("%s: converted %d, review %+v, want %q", tc.name, res.Converted, res.Review, tc.reason)
		}
	}
}

// In a role, a command's become: true is only what switches to the user,
// so it converts with a note that switching needs root; without become on
// the task, the play that runs the role decides, so it stays for review.
func TestConvertRoleTaskBecomeUser(t *testing.T) {
	res, err := ConvertRole(writeRole(t, map[string]string{
		"defaults/main.yml": "app_user: app\n",
		"tasks/main.yml": `- name: Build as app
  command: make install creates=/opt/app/bin/app
  become: true
  become_user: "{{ app_user }}"
- name: Maybe as app
  command: make install creates=/opt/app/bin/app2
  become_user: app
- name: As root
  command: make install creates=/opt/app/bin/app3
  become: true
  become_user: app
  vars: {x: y}
`,
	}))
	if err != nil {
		t.Fatal(err)
	}
	hcl := string(res.Files["main.circuit.hcl"])
	if res.Converted != 1 || !strings.Contains(hcl, "user    = var.app_user") || len(res.Notes) != 1 || !strings.Contains(res.Notes[0].Reason, "ssh_become") {
		t.Errorf("converted %d, notes %+v:\n%s", res.Converted, res.Notes, hcl)
	}
	if len(res.Review) != 2 || !strings.Contains(res.Review[0].Reason, "the play that runs the role turns become on") || !strings.Contains(res.Review[1].Reason, "uses vars") {
		t.Errorf("review %+v", res.Review)
	}
}
