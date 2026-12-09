// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build !windows

package ansible

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A script that runs past the timeout is ended with what it started.
func TestReadInventoryScriptTimeoutKillsTree(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pid")
	path := writeScript(t, "sleep 30 &\necho $! > "+pidFile+"\nwait\n")
	old := scriptTimeout
	scriptTimeout = 300 * time.Millisecond
	t.Cleanup(func() { scriptTimeout = old })
	if _, err := ReadInventoryRunningScripts(path, nil, nil); err == nil || !strings.Contains(err.Error(), "didn't finish") {
		t.Fatalf("err = %v", err)
	}
	b, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(3 * time.Second); syscall.Kill(pid, 0) == nil; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatal("the script's child outlived the timeout")
		}
	}
}
