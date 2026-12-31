// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"os"
	"testing"
)

// A first_found candidate that's only there in another case, such as
// Debian-12.yml beside debian-12.yml, may be the file Ansible loads on a
// case-insensitive disk, so the include goes to review on any disk, rather
// than reading as missing and keeping defaults the file overrides (#2547).
func TestFirstFileOtherCaseGoesToReview(t *testing.T) {
	const (
		major   = "{{ ansible_distribution }}-{{ ansible_distribution_major_version }}.yml"
		version = "{{ ansible_distribution }}-{{ ansible_distribution_version }}.yml"
	)
	for name, tc := range map[string]struct{ file, template string }{
		"in vars/":            {"vars/debian-12.yml", major},
		"in the role's dir":   {"debian-12.yml", major},
		"a pattern in vars/":  {"vars/debian-12.5.yml", version},
		"a pattern elsewhere": {"debian-12.5.yml", version},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeRole(t, map[string]string{"tasks/main.yml": "", tc.file: "x: 2\n"})
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			c := &converter{dir: dir, root: root, rootDir: dir}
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
