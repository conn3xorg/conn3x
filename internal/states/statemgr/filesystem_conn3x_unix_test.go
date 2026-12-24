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
