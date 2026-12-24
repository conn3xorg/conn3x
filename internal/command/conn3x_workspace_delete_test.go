// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package command

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/opentofu/opentofu/internal/backend/local"
	"github.com/opentofu/opentofu/internal/command/workdir"
	"github.com/opentofu/opentofu/internal/encryption"
	"github.com/opentofu/opentofu/internal/states"
	"github.com/opentofu/opentofu/internal/states/statefile"
)

// A leftover state copy with a higher serial in a workspace stops
// workspace delete, -force included: -force forgets the resources the
// state shows, but the copy may hold resources a stopped run created that
// the state never recorded. The error names the copy with its rm line,
// and once the copy is removed the delete goes ahead (#2359).
func TestConn3xWorkspaceDelete_leftoverCopy(t *testing.T) {
	td := t.TempDir()
	t.Chdir(td)
	dir := filepath.Join(local.DefaultWorkspaceDir, "test")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name string, serial uint64) {
		t.Helper()
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := statefile.Write(statefile.New(states.NewState(), "L", serial), f, encryption.StateEncryptionDisabled()); err != nil {
			t.Fatal(err)
		}
	}
	write("terraform.tfstate", 1)
	copyName := ".terraform.tfstate.0123456789abcdef0123456789abcdef.tmp"
	write(copyName, 5)
	copyAbs, err := filepath.Abs(filepath.Join(dir, copyName))
	if err != nil {
		t.Fatal(err)
	}

	view, done := testView(t)
	meta := Meta{WorkingDir: workdir.NewDir("."), View: view}
	code := RunCommander(t, WorkspaceDeleteCommander(false), meta, []string{"-force", "test"})
	out := done(t)
	if code == 0 {
		t.Fatalf("workspace delete -force went ahead beside a newer copy:\n%s", out.All())
	}
	for _, want := range []string{copyAbs, "(serial 5)", "rm " + copyAbs} {
		if !strings.Contains(out.Stderr(), want) {
			t.Fatalf("error lacks %q:\n%s", want, out.Stderr())
		}
	}
	if _, err := os.Stat(copyAbs); err != nil {
		t.Fatalf("the copy is gone after a refused delete: %s", err)
	}

	if err := os.Remove(copyAbs); err != nil {
		t.Fatal(err)
	}
	view, done = testView(t)
	meta.View = view
	code = RunCommander(t, WorkspaceDeleteCommander(false), meta, []string{"-force", "test"})
	if out := done(t); code != 0 {
		t.Fatalf("delete failed after rm: %s", out.Stderr())
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("workspace still exists: %v", err)
	}
}
