// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build !windows

package statemgr

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/opentofu/opentofu/internal/encryption"
	"github.com/opentofu/opentofu/internal/states/statefile"
)

func conn3xRefused(t *testing.T, path, want string) {
	t.Helper()
	warns := conn3xWarnings(t)
	if got := conn3xMarker(t, conn3xRead(t, path)); got != "<nil>" {
		t.Fatalf("recovered %q, want the sidecar refused", got)
	}
	conn3xWarnedKept(t, *warns, want)
}

func conn3xEmptyState(t *testing.T) string {
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestConn3xFilesystem_hardLinkSidecarRefused(t *testing.T) {
	path := conn3xEmptyState(t)
	target := filepath.Join(filepath.Dir(path), "elsewhere")
	conn3xWriteFile(t, target, "L", 2, "linked")
	if err := os.Link(target, conn3xSidecarPath(t, path)); err != nil {
		t.Fatal(err)
	}
	conn3xRefused(t, path, "links")
}

func TestConn3xFilesystem_foreignOwnerSidecarRefused(t *testing.T) {
	path := conn3xEmptyState(t)
	conn3xWriteFile(t, conn3xSidecarPath(t, path), "L", 2, "sidecar")
	old := conn3xOwner
	conn3xOwner = func(fi os.FileInfo) (uint32, bool) {
		uid, ok := old(fi)
		if strings.HasSuffix(fi.Name(), ".tmp") {
			uid++
		}
		return uid, ok
	}
	t.Cleanup(func() { conn3xOwner = old })
	conn3xRefused(t, path, "owned by uid")
}

func TestConn3xFilesystem_groupWritableSidecarRefused(t *testing.T) {
	path := conn3xEmptyState(t)
	side := conn3xSidecarPath(t, path)
	conn3xWriteFile(t, side, "L", 2, "sidecar")
	if err := os.Chmod(side, 0o620); err != nil {
		t.Fatal(err)
	}
	conn3xRefused(t, path, "writable")
}

// A backup that exists but fails the trust checks stops recovery; it
// doesn't drop to the one-sidecar rule with no lineage check.
func TestConn3xFilesystem_untrustedBackupFailsClosed(t *testing.T) {
	path := conn3xEmptyState(t)
	conn3xWriteFile(t, path+".backup", "mine", 1, "backup")
	if err := os.Chmod(path+".backup", 0o664); err != nil {
		t.Fatal(err)
	}
	conn3xWriteFile(t, conn3xSidecarPath(t, path), "theirs", 2, "sidecar")
	conn3xRefused(t, path, "backup")
}

// Root under sudo, on a state owned by a user, recovers its own sidecar.
func TestConn3xFilesystem_ownSidecarOnOthersState(t *testing.T) {
	path := conn3xEmptyState(t)
	conn3xWriteFile(t, conn3xSidecarPath(t, path), "L", 2, "sidecar")
	old := conn3xOwner
	conn3xOwner = func(fi os.FileInfo) (uint32, bool) {
		uid, ok := old(fi)
		if fi.Name() == "terraform.tfstate" {
			uid++ // the state belongs to someone else; the sidecar is ours
		}
		return uid, ok
	}
	t.Cleanup(func() { conn3xOwner = old })
	conn3xWarnings(t)
	if got := conn3xMarker(t, conn3xRead(t, path)); got != "sidecar" {
		t.Fatalf("read %q, want our own sidecar recovered", got)
	}
}

// A sidecar owned by the state's owner is accepted even when that isn't us.
func TestConn3xFilesystem_stateOwnersSidecar(t *testing.T) {
	path := conn3xEmptyState(t)
	conn3xWriteFile(t, conn3xSidecarPath(t, path), "L", 2, "sidecar")
	old := conn3xOwner
	conn3xOwner = func(fi os.FileInfo) (uint32, bool) {
		uid, ok := old(fi)
		return uid + 1, ok // the state and the sidecar both belong to someone else
	}
	t.Cleanup(func() { conn3xOwner = old })
	conn3xWarnings(t)
	if got := conn3xMarker(t, conn3xRead(t, path)); got != "sidecar" {
		t.Fatalf("read %q, want the state owner's sidecar recovered", got)
	}
}

// A genuine copy refused because the backup can't be trusted survives
// the next full write.
func TestConn3xFilesystem_refusedGenuineCopySurvivesWrite(t *testing.T) {
	path := conn3xEmptyState(t)
	conn3xWriteFile(t, path+".backup", "L", 1, "backup")
	if err := os.Chmod(path+".backup", 0o664); err != nil {
		t.Fatal(err)
	}
	side := conn3xSidecarPath(t, path)
	conn3xWriteFile(t, side, "L", 2, "genuine")
	conn3xWarnings(t)
	if err := conn3xPersist(t, path, "next"); err != nil {
		t.Fatal(err)
	}
	if left := conn3xSidecars(t, path); len(left) != 1 || left[0] != side {
		t.Fatalf("want the genuine copy kept, got %v", left)
	}
}

// A same-lineage copy that fails the trust checks isn't vouched for, so a
// write leaves it alone.
func TestConn3xFilesystem_untrustedCopyKeptByWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	conn3xWriteFile(t, path, "L", 1, "current")
	side := conn3xSidecarPath(t, path)
	conn3xWriteFile(t, side, "L", 3, "untrusted")
	if err := os.Chmod(side, 0o620); err != nil {
		t.Fatal(err)
	}
	// Of a higher serial, but not trusted: it never stops a read (#2353).
	if err := conn3xLockedReadErr(t, path); err != nil {
		t.Fatalf("locked read stopped on an untrusted copy: %s", err)
	}
	if err := conn3xPersist(t, path, "next"); err != nil {
		t.Fatal(err)
	}
	if left := conn3xSidecars(t, path); len(left) != 1 || left[0] != side {
		t.Fatalf("want the untrusted copy kept, got %v", left)
	}
}

// persistState returns nil without writing when it can't open the state
// file; a forced push must not sweep then, since nothing replaced the
// copies.
func TestConn3xFilesystem_unwrittenForcedPushSweepsNothing(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root opens a read-only file for writing")
	}
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	conn3xWriteFile(t, path, "A", 5, "file")
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
	side := conn3xSidecarPath(t, path)
	conn3xWriteFile(t, side, "B", 9, "kept")
	ls := NewFilesystem(path, encryption.StateEncryptionDisabled())
	if err := ls.WriteStateForMigration(statefile.New(conn3xState("pushed"), "B", 2), true); err != nil {
		t.Fatal(err)
	}
	if left := conn3xSidecars(t, path); len(left) != 1 || left[0] != side {
		t.Fatalf("want the copy kept when nothing was written, got %v", left)
	}
}
