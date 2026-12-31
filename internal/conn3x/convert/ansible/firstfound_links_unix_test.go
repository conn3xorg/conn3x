// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build unix

package ansible

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// linkOut writes files under a new directory with a link at link to a
// second one, outside it, which holds a role r/ext, and sentinel when it
// isn't "". It returns the first.
func linkOut(t *testing.T, files map[string]string, link, sentinel string) string {
	t.Helper()
	dir, out := writeRole(t, files), t.TempDir()
	if err := os.MkdirAll(filepath.Join(out, "r", "ext", "tasks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if sentinel != "" {
		p := filepath.Join(out, filepath.FromSlash(sentinel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x: 2\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(out, filepath.Join(dir, filepath.FromSlash(link))); err != nil {
		t.Skip(err)
	}
	return dir
}

// first_found's search looks through no link out of the repo: not one in
// a middle component of roles_path, not one a pattern globs through, not
// the role's own vars/. Each is a place the file may be, so the include
// goes to review, whether a file is there outside or not (#2545).
func TestFirstFileFollowsNoLinkOut(t *testing.T) {
	const (
		major   = "{{ ansible_os_family }}-{{ ansible_distribution_major_version }}.yml"
		version = "{{ ansible_distribution }}-{{ ansible_distribution_version }}.yml"
	)
	for name, tc := range map[string]struct {
		files          map[string]string
		template       string
		link, sentinel string
	}{
		"roles_path through a link":     {map[string]string{"ansible.cfg": "[defaults]\nroles_path = vendor/r\n", "roles/a/tasks/main.yml": "", "roles/a/vars/Debian.yml": ""}, major, "vendor", "r/ext/vars/Debian-12.yml"},
		"pattern through a linked vars": {map[string]string{"roles/a/tasks/main.yml": "", "roles/b/tasks/main.yml": ""}, version, "roles/b/vars", "Debian-12.5.yml"},
		"the role's linked vars":        {map[string]string{"roles/a/tasks/main.yml": ""}, major, "roles/a/vars", "Debian-12.yml"},
	} {
		for _, with := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/sentinel=%v", name, with), func(t *testing.T) {
				sentinel := ""
				if with {
					sentinel = tc.sentinel
				}
				dir := linkOut(t, tc.files, tc.link, sentinel)
				play, err := os.OpenRoot(dir)
				if err != nil {
					t.Fatal(err)
				}
				defer play.Close()
				pc := &converter{dir: dir, root: play, rootDir: dir}
				roleDir := filepath.Join(dir, "roles", "a")
				role, err := play.OpenRoot("roles/a")
				if err != nil {
					t.Fatal(err)
				}
				defer role.Close()
				outer := pc.outerPlaces()
				for _, d := range outer.dirs {
					if filepath.Base(d) == "ext" {
						t.Errorf("first_found's places list %s, found outside the repo", d)
					}
				}
				c := &converter{dir: roleDir, root: role, rootDir: roleDir, outer: outer}
				segs, ok := nameTemplate(tc.template)
				if !ok {
					t.Fatal("template")
				}
				if file, ok := c.firstFile([][]namePart{segs}, "tasks", "Debian", "Debian", "12"); file != "" || ok {
					t.Errorf("firstFile = %q, %v, want review", file, ok)
				}
			})
		}
	}
}
