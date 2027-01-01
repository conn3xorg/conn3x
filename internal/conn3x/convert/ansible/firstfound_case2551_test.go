// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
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

// exactlyNamed matches each part of a name, the directories too, in its
// parent's listing: exact, folded when a part is there only in another
// case, or neither. The answer comes from the listing, so it's the same
// on any disk (#2551).
func TestExactlyNamedDirCase(t *testing.T) {
	dir := writeRole(t, map[string]string{"tasks/sub/x.yml": "", "vars/os/Debian.yml": ""})
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	c := &converter{dir: dir, root: root, rootDir: dir}
	for name, want := range map[string][2]bool{
		"tasks/sub/x.yml":    {true, false},
		"tasks/Sub/x.yml":    {false, true},
		"Tasks/sub/x.yml":    {false, true},
		"tasks/sub/X.yml":    {false, true},
		"vars/os/Debian.yml": {true, false},
		"vars/OS/Debian.yml": {false, true},
		"vars/os/Ubuntu.yml": {false, false},
		"vars/nope/x.yml":    {false, false},
	} {
		if exact, folded := c.exactlyNamed(c.path(name)); exact != want[0] || folded != want[1] {
			t.Errorf("exactlyNamed(%s) = %v, %v, want %v, %v", name, exact, folded, want[0], want[1])
		}
	}
}

// A vars_files entry or import_tasks name there only in another case goes
// to review: Ansible on a case-insensitive disk would read that file, so
// the converter neither reads it nor falls back to another (#2551).
// import_tasks keeps its "wasn't found", which the records hold.
func TestCaseOnlyNameToReview(t *testing.T) {
	const copyV = "    - copy: {dest: /a, content: \"{{ v }}\", mode: '0644'}\n"
	for name, tc := range map[string]struct {
		files map[string]string
		role  bool
	}{
		"vars_files, the file in another case": {map[string]string{"x.yml": "v: topval\n", "vars/X.yml": "v: canary\n",
			"site.yml": "- hosts: all\n  vars_files: [x.yml]\n  tasks:\n" + copyV}, false},
		"vars_files, the directory in another case": {map[string]string{"os/x.yml": "v: topval\n", "vars/OS/x.yml": "v: canary\n",
			"site.yml": "- hosts: all\n  vars_files: [os/x.yml]\n  tasks:\n" + copyV}, false},
		"import_tasks, the directory in another case": {map[string]string{"tasks/sub/x.yml": "- copy: {dest: /canary, content: x, mode: '0644'}\n",
			"tasks/main.yml": "- import_tasks: Sub/x.yml\n"}, true},
		"import_tasks, another case beside, exact in tasks/": {map[string]string{"tasks/sub/X.yml": "- copy: {dest: /a, content: x, mode: '0644'}\n",
			"tasks/x.yml": "- copy: {dest: /canary, content: x, mode: '0644'}\n", "tasks/main.yml": "- import_tasks: sub/a.yml\n",
			"tasks/sub/a.yml": "- import_tasks: x.yml\n"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeRole(t, tc.files)
			var res Result
			var err error
			if tc.role {
				res, err = ConvertRole(dir)
			} else {
				res, err = ConvertWith(filepath.Join(dir, "site.yml"), Options{})
			}
			if err != nil {
				t.Fatal(err)
			}
			s := string(res.HCL) + fmt.Sprint(res.Review)
			if strings.Contains(s, "canary") || strings.Contains(s, "topval") {
				t.Errorf("read a file:\n%s", s)
			}
			if !strings.Contains(s, "only in another case") && !strings.Contains(s, "wasn't found") {
				t.Errorf("not sent to review for the case:\n%s", s)
			}
		})
	}
}
