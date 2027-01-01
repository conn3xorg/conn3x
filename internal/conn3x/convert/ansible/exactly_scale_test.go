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

// copyRole writes a role with n copy tasks, each naming one of files
// files under files/, below depth directories there, and returns it.
func copyRole(tb testing.TB, n, files, depth int) string {
	tb.Helper()
	dir := tb.TempDir()
	sub := filepath.Join(append([]string{dir, "files"}, strings.Split(strings.Repeat("d/", depth), "/")...)...)
	if err := os.MkdirAll(sub, 0o755); err != nil {
		tb.Fatal(err)
	}
	for i := range files {
		if err := os.WriteFile(filepath.Join(sub, fmt.Sprintf("f%d.txt", i)), []byte("x\n"), 0o644); err != nil {
			tb.Fatal(err)
		}
	}
	var tasks strings.Builder
	for i := range n {
		fmt.Fprintf(&tasks, "- copy: {src: %sf%d.txt, dest: /srv/f%d.txt, mode: '0644'}\n", strings.Repeat("d/", depth), i%files, i)
	}
	if err := os.MkdirAll(filepath.Join(dir, "tasks"), 0o755); err != nil {
		tb.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tasks", "main.yml"), []byte(tasks.String()), 0o644); err != nil {
		tb.Fatal(err)
	}
	return dir
}

// exactlyNamed lists each directory once per conversion, however many
// copy tasks look through it (#2553): deeper sources cost a few more
// looks in all, not a few more per task.
func TestExactlyNamedLooksScale(t *testing.T) {
	const n = 200
	looks := func(depth int) int {
		dir := copyRole(t, n, 10, depth)
		lookCount.Store(0)
		if _, err := ConvertRole(dir); err != nil {
			t.Fatal(err)
		}
		return int(lookCount.Load())
	}
	shallow, deep := looks(1), looks(9)
	// Eight more directories: a listing each per conversion is a few
	// dozen looks more, one per task per directory is 1,600.
	if deep-shallow > n {
		t.Errorf("looks went from %d to %d with eight more directories, more than O(dirs)", shallow, deep)
	}
}

// BenchmarkExactlyNamedCopies is the role from #2553: 600 copy tasks and
// 3,000 files in files/.
func BenchmarkExactlyNamedCopies(b *testing.B) {
	dir := copyRole(b, 600, 3000, 0)
	for b.Loop() {
		if _, err := ConvertRole(dir); err != nil {
			b.Fatal(err)
		}
	}
}
