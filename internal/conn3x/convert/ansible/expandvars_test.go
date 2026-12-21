// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"
)

// Ansible runs a type='path' argument through expandvars on the host, so a
// $ in a file, copy, template, lineinfile or blockinfile path means an
// environment variable there. Conn3x writes the path as it is, so a role
// default in such a path is held to having no $, and a $ written in the
// path stays for review.
func TestRolePathExpandVars(t *testing.T) {
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  []string
		why   string
	}{
		{
			name: "a default in a path can't hold a $",
			files: map[string]string{
				"defaults/main.yml": "app_dir: /opt/app\n",
				"tasks/main.yml":    "- name: T\n  file: {path: \"{{ app_dir }}/run\", state: directory}\n",
			},
			want: []string{`!strcontains(var.app_dir, "$")`, `!strcontains(var.app_dir, "\u0000")`},
		},
		{
			name: "nor can the role's own value",
			files: map[string]string{
				"defaults/main.yml": "app_dir: /opt/$APP\n",
				"tasks/main.yml":    "- name: T\n  lineinfile: {path: \"{{ app_dir }}/app.conf\", line: x}\n",
			},
			why: "Conn3x and Ansible read differently",
		},
		{
			name: "a $ written in the path stays",
			files: map[string]string{
				"tasks/main.yml": "- name: T\n  copy: {dest: \"/etc/${APP}.conf\", src: x}\n", "files/x": "x\n",
			},
			why: "dest has a $ in it, which Ansible expands from the environment on the host",
		},
		{
			name: "a $ in content isn't a path",
			files: map[string]string{
				"tasks/main.yml": "- name: T\n  lineinfile: {path: /etc/app.conf, line: \"PATH=$PATH\", create: true}\n",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := ConvertRole(writeRole(t, tc.files))
			if err != nil {
				t.Fatal(err)
			}
			out := string(res.Files["main.circuit.hcl"]) + string(res.Files["variables.tf"])
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("missing %s in\n%s", w, out)
				}
			}
			switch {
			case tc.why == "" && len(res.Review) > 0:
				t.Errorf("review:\n%s", reasons(res))
			case tc.why != "" && !strings.Contains(reasons(res), tc.why):
				t.Errorf("review is\n%s\nwant %q", reasons(res), tc.why)
			}
		})
	}
}
