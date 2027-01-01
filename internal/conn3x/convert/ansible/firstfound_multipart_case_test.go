// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"os"
	"testing"
)

// A first_found name of more than one part, such as os/Debian-12.yml,
// matches each part as a single name does: a part there only in another
// case may be the way to the file on a case-insensitive disk, so the
// include goes to review, and is never read as the file, on any disk
// (#2549).
func TestFirstFileMultiPartCase(t *testing.T) {
	const tmpl = "os/{{ ansible_distribution }}-{{ ansible_distribution_major_version }}.yml"
	for name, tc := range map[string]struct {
		file, want string
		ok         bool
	}{
		"exact, in vars/":               {"vars/os/Debian-12.yml", "os/Debian-12.yml", true},
		"the file in another case":      {"vars/os/debian-12.yml", "", false},
		"the directory in another case": {"vars/OS/Debian-12.yml", "", false},
		"elsewhere, the file's case":    {"os/debian-12.yml", "", false},
		"elsewhere, the directory's":    {"OS/Debian-12.yml", "", false},
		"not there":                     {"vars/os/Debian-11.yml", "", true},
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
			if file, ok := c.firstFile([][]namePart{segs}, "tasks", "Debian", "Debian", "12"); file != tc.want || ok != tc.ok {
				t.Errorf("firstFile = %q, %v, want %q, %v", file, ok, tc.want, tc.ok)
			}
		})
	}
}
