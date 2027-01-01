// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"os"
	"testing"
)

// A first_found pattern of more than one part, as a version with no minor
// release gives, matches each part in its listing in any case: a match
// only in another case may be the file on a case-insensitive disk, so the
// include goes to review, on any disk (#2551).
func TestFirstFileMultiPartPatternCase(t *testing.T) {
	const tmpl = "os/{{ ansible_distribution }}-{{ ansible_distribution_version }}.yml"
	for name, tc := range map[string]struct {
		file string
		ok   bool
	}{
		"exact, in vars/":               {"vars/os/Debian-12.5.yml", false},
		"the file in another case":      {"vars/os/debian-12.5.yml", false},
		"the directory in another case": {"vars/OS/Debian-12.5.yml", false},
		"elsewhere, the file's case":    {"os/debian-12.5.yml", false},
		"elsewhere, the directory's":    {"OS/Debian-12.5.yml", false},
		"not there":                     {"vars/os/Debian-11.5.yml", true},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeRole(t, map[string]string{"tasks/main.yml": "", tc.file: "x: 2\n"})
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			c := &converter{dir: dir, root: root, rootDir: dir}
			segs, ok := nameTemplate(tmpl)
			if !ok {
				t.Fatal("template")
			}
			if file, ok := c.firstFile([][]namePart{segs}, "tasks", "Debian", "Debian", "12"); file != "" || ok != tc.ok {
				t.Errorf("firstFile = %q, %v, want \"\", %v", file, ok, tc.ok)
			}
		})
	}
}

// exactlyNamed takes each directory of a name of more than one part only
// in its own case, as it takes the file, so what import_tasks, vars_files
// and include_vars find doesn't depend on the disk (#2551).
func TestExactlyNamedDirCase(t *testing.T) {
	dir := writeRole(t, map[string]string{"tasks/sub/x.yml": "", "vars/os/Debian.yml": ""})
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	c := &converter{dir: dir, root: root, rootDir: dir}
	for name, want := range map[string]bool{
		"tasks/sub/x.yml":    true,
		"tasks/Sub/x.yml":    false,
		"Tasks/sub/x.yml":    false,
		"tasks/sub/X.yml":    false,
		"vars/os/Debian.yml": true,
		"vars/OS/Debian.yml": false,
	} {
		if got := c.exactlyNamed(c.path(name)); got != want {
			t.Errorf("exactlyNamed(%s) = %v, want %v", name, got, want)
		}
	}
}
