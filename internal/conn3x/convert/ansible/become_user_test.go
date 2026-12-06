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
		{"pip with become from elsewhere", "", "    - pip: {name: six, virtualenv: /opt/v}\n      become_user: app\n", "", "only if become is on elsewhere"},
		{"gem with become from elsewhere", "", "    - gem: {name: rake}\n      become_user: app\n", "", "only if become is on elsewhere"},
		{"become differs from the play", "", cmd + "      become: true\n      become_user: app\n", "", "sets become differently from its play"},
		{"a file step has no user", "  become: true\n", "    - file: {path: /srv/app, state: directory}\n      become_user: app\n", "", "only command, pip, gem, git and npm steps can run as another user"},
		{"known_hosts reads the play's user", "  become: true\n", "    - known_hosts: {name: gh.example, key: 'gh.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl'}\n      become_user: app\n", "", "only command, pip, gem, git and npm steps can run as another user"},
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

func TestConvertPipAndGemTaskBecomeUser(t *testing.T) {
	res := convertString(t, `- hosts: web
  become: true
  tasks:
    - name: venv pkg
      ansible.builtin.pip: {name: requests, virtualenv: /home/app/venv}
      become_user: app
    - name: user gem
      community.general.gem: {name: rake, user_install: true}
      become_user: app
`)
	if res.Converted != 2 || len(res.Review) != 0 {
		t.Fatalf("converted %d, review %+v:\n%s", res.Converted, res.Review, res.HCL)
	}
	hcl := strings.Join(strings.Fields(string(res.HCL)), " ")
	for _, want := range []string{
		`name = "requests"`, `venv = "/home/app/venv"`, `user = "app"`,
		`name = "rake"`, `user_install = true`,
	} {
		if !strings.Contains(hcl, want) {
			t.Errorf("output lacks %q:\n%s", want, res.HCL)
		}
	}
	if strings.Count(hcl, `user = "app"`) != 2 {
		t.Errorf("both package steps should run as app:\n%s", res.HCL)
	}
}

func TestGemBecomeUserRequiresUserInstall(t *testing.T) {
	res := convertString(t, "- hosts: web\n  become: true\n  tasks:\n    - gem: {name: rake, user_install: false}\n      become_user: app\n")
	const want = "can't be a gem step: user only applies with user_install = true; a system-wide install runs as the connecting user"
	if res.Converted != 0 || len(res.Review) != 1 || res.Review[0].Reason != want {
		t.Fatalf("converted %d, review %+v, want %q", res.Converted, res.Review, want)
	}
}

func TestConvertPipAndGemBecomeUserRootOrOff(t *testing.T) {
	for _, tc := range []struct {
		name, play, become, user, task string
	}{
		{"pip as root", "  become: true\n", "true", "root", "pip: {name: six, virtualenv: /opt/v}"},
		{"gem as root", "  become: true\n", "true", "root", "gem: {name: rake}"},
		{"pip with become off", "", "false", "app", "pip: {name: six, virtualenv: /opt/v}"},
		{"gem with become off", "", "false", "app", "gem: {name: rake}"},
	} {
		res := convertString(t, "- hosts: web\n"+tc.play+"  tasks:\n    - "+tc.task+"\n      become: "+tc.become+"\n      become_user: "+tc.user+"\n")
		hcl := strings.Join(strings.Fields(string(res.HCL)), " ")
		if res.Converted != 1 || len(res.Review) != 0 {
			t.Errorf("%s: converted %d, review %+v:\n%s", tc.name, res.Converted, res.Review, hcl)
			continue
		}
		if strings.Contains(hcl, `user = "app"`) || strings.Contains(hcl, `user = "root"`) {
			t.Errorf("%s: set a user:\n%s", tc.name, hcl)
		}
	}
}

func TestOtherTaskBecomeUserReasonNamesSupportedSteps(t *testing.T) {
	res := convertString(t, "- hosts: web\n  become: true\n  tasks:\n    - unarchive: {src: /tmp/a.tgz, dest: /srv/a, remote_src: true}\n      become_user: app\n")
	if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, "only command, pip, gem, git and npm steps can run as another user") {
		t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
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

// A git task with become_user converts with the step's user, so the
// checkout is the user's (#1853).
func TestConvertGitTaskBecomeUser(t *testing.T) {
	res := convertString(t, "- hosts: web\n  become: true\n  tasks:\n    - name: checkout\n      ansible.builtin.git: {repo: \"https://example.com/app.git\", dest: /srv/app, version: main}\n      become_user: deploy\n")
	hcl := strings.Join(strings.Fields(string(res.HCL)), " ")
	if res.Converted != 1 || len(res.Review) != 0 || !strings.Contains(hcl, `user = "deploy"`) || !strings.Contains(hcl, `dest = "/srv/app"`) {
		t.Fatalf("converted %d, review %+v:\n%s", res.Converted, res.Review, res.HCL)
	}
}

// An npm task with become_user converts with the step's user (#1853).
func TestConvertNpmTaskBecomeUser(t *testing.T) {
	res := convertString(t, "- hosts: web\n  become: true\n  tasks:\n    - community.general.npm: {name: pm2, path: /srv/app}\n      become_user: deploy\n")
	hcl := strings.Join(strings.Fields(string(res.HCL)), " ")
	if res.Converted != 1 || len(res.Review) != 0 || !strings.Contains(hcl, `user = "deploy"`) || !strings.Contains(hcl, `path = "/srv/app"`) {
		t.Fatalf("converted %d, review %+v:\n%s", res.Converted, res.Review, res.HCL)
	}
}
