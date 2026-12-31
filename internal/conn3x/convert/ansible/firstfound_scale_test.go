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

// bigPlay writes a play that runs n roles, every one in ff of them
// loading its vars with first_found, and returns the playbook.
func bigPlay(tb testing.TB, n, ff int) string {
	tb.Helper()
	dir := tb.TempDir()
	write := func(name, src string) {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			tb.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			tb.Fatal(err)
		}
	}
	var play strings.Builder
	play.WriteString("- hosts: all\n  roles:\n")
	for i := range n {
		r := fmt.Sprintf("r%d", i)
		fmt.Fprintf(&play, "    - %s\n", r)
		tasks := "- name: Make the directory.\n  file:\n    path: /tmp/" + r + "\n    state: directory\n    mode: \"0755\"\n"
		if i%(n/ff) == 0 {
			tasks = "- name: Load the family's values.\n  include_vars: \"{{ item }}\"\n  with_first_found:\n" +
				"    - \"{{ ansible_distribution }}-{{ ansible_distribution_version }}.yml\"\n" +
				"    - \"{{ ansible_distribution }}-{{ ansible_distribution_major_version }}.yml\"\n" +
				"    - \"{{ ansible_os_family }}.yml\"\n" +
				"    - default.yml\n" + tasks
			write("roles/"+r+"/vars/Debian.yml", r+"_dir: /tmp/"+r+"\n")
			write("roles/"+r+"/vars/RedHat.yml", r+"_dir: /tmp/"+r+"\n")
		}
		write("roles/"+r+"/tasks/main.yml", tasks)
	}
	write("site.yml", play.String())
	return filepath.Join(dir, "site.yml")
}

// first_found's lookups list each place once per play, however many roles
// look there (#2547): looks grow with the places, not with the places
// times the names each first_found tries.
func TestFirstFoundLooksScale(t *testing.T) {
	looks := func(n, ff int) int {
		lookCount.Store(0)
		if _, err := ConvertWith(bigPlay(t, n, ff), Options{Roles: true}); err != nil {
			t.Fatal(err)
		}
		return int(lookCount.Load())
	}
	small, big := looks(25, 5), looks(100, 20)
	// Four times the roles, four times the first_found includes: a cost
	// per place is about four times, one per place per include sixteen.
	if big > 6*small {
		t.Errorf("looks went from %d at 25 roles to %d at 100, more than O(places)", small, big)
	}
}

// BenchmarkFirstFoundBigPlay is the play from #2547: 600 roles, 40 of them
// loading their vars with first_found.
func BenchmarkFirstFoundBigPlay(b *testing.B) {
	p := bigPlay(b, 600, 40)
	for b.Loop() {
		if _, err := ConvertWith(p, Options{Roles: true}); err != nil {
			b.Fatal(err)
		}
	}
}
