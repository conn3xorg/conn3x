// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build !windows

package statemgr

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func conn3xRefused(t *testing.T, path, want string) {
	t.Helper()
	warns := conn3xWarnings(t)
	if got := conn3xMarker(t, conn3xRead(t, path)); got != "<nil>" {
		t.Fatalf("recovered %q, want the sidecar refused", got)
	}
	if len(*warns) != 1 || !strings.Contains((*warns)[0], want) {
		t.Fatalf("want a warning containing %q, got %q", want, *warns)
	}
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
