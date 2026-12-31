// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build unix

package ansible

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// The converter looks for a role's main files, its entry files and the
// role itself through the repo's root, so a link out of the repo is never
// followed, and the output is the same whatever is outside (#2547).
func TestRoleLooksFollowNoLinkOut(t *testing.T) {
	const task = "- name: Make the directory.\n  file:\n    path: /tmp/a\n    state: directory\n    mode: \"0755\"\n"
	for name, tc := range map[string]struct {
		files   map[string]string
		link    string
		outside map[string]string
		want    string
	}{
		"vars/ linked out": {map[string]string{"site.yml": "- hosts: all\n  roles: [a]\n", "roles/a/tasks/main.yml": task},
			"roles/a/vars", map[string]string{"main.yml": "x: 2\n"}, "can't be read"},
		"vars_from in a linked vars/": {map[string]string{"site.yml": "- hosts: all\n  tasks:\n    - include_role:\n        name: a\n        vars_from: x\n", "roles/a/tasks/main.yml": task},
			"roles/a/vars", map[string]string{"x.yml": "x: 2\n"}, "can't be read"},
		"roles_path through a link": {map[string]string{"ansible.cfg": "[defaults]\nroles_path = vendor/r\n", "site.yml": "- hosts: all\n  roles: [ext]\n"},
			"vendor", map[string]string{"r/ext/tasks/main.yml": task}, "outside the playbook's directory"},
	} {
		t.Run(name, func(t *testing.T) {
			var got []string
			for _, with := range []bool{true, false} {
				dir, out := writeRole(t, tc.files), t.TempDir()
				for f, src := range tc.outside {
					if !with {
						continue
					}
					p := filepath.Join(out, filepath.FromSlash(f))
					if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.Symlink(out, filepath.Join(dir, filepath.FromSlash(tc.link))); err != nil {
					t.Skip(err)
				}
				res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Roles: true})
				if err != nil {
					t.Fatal(err)
				}
				for _, f := range res.Files {
					if strings.Contains(string(f), "x = 2") {
						t.Errorf("read the file outside: %s", f)
					}
				}
				var review []string
				for _, i := range res.Review {
					review = append(review, fmt.Sprintf("%s %s %s", i.Task, i.File, strings.ReplaceAll(i.Reason, out, "OUT")))
				}
				got = append(got, strings.Join(review, "\n"))
				if !strings.Contains(got[len(got)-1], tc.want) {
					t.Errorf("outside=%v: review %q, want %q", with, got[len(got)-1], tc.want)
				}
			}
			if !reflect.DeepEqual(got[0], got[1]) {
				t.Errorf("the output depends on what's outside:\nwith:    %s\nwithout: %s", got[0], got[1])
			}
		})
	}
}
