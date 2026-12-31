// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestOuterDirsFollowNoLink keeps a role directory that's a link out of
// the playbook's directory from the places first_found is looked for, so
// nothing outside the repo is looked at.
func TestOuterDirsFollowNoLink(t *testing.T) {
	dir, out := t.TempDir(), t.TempDir()
	for _, p := range []string{filepath.Join(dir, "roles", "in", "tasks"), filepath.Join(out, "tasks"), filepath.Join(out, "vars")} {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(out, filepath.Join(dir, "roles", "ext")); err != nil {
		t.Skip(err)
	}
	got := (&converter{dir: dir}).outerDirs()
	for _, p := range got {
		if strings.Contains(p, "ext") {
			t.Errorf("outerDirs includes the link %s: %v", p, got)
		}
	}
	if !slices.Contains(got, filepath.Join(dir, "roles", "in")) {
		t.Errorf("outerDirs left out roles/in: %v", got)
	}
}
