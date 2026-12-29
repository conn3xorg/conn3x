// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build unix

package puppet

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// A FIFO where a class's manifest goes doesn't hold the converter, and the
// error names it.
func TestConvertClassFIFO(t *testing.T) {
	dir := t.TempDir()
	m := filepath.Join(dir, "modules", "a", "manifests")
	if err := os.MkdirAll(m, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(m, "init.pp"), 0o600); err != nil {
		t.Skipf("can't make a FIFO here: %v", err)
	}
	_, err := ConvertClass(dir, "a")
	if err == nil || !strings.Contains(err.Error(), "modules/a/manifests/init.pp") {
		t.Errorf("got %v", err)
	}
}
