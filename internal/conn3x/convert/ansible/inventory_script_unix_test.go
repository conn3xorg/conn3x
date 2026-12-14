// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build !windows

package ansible

import (
	"errors"
	"io/fs"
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
	// The shell's pid first, which is its process group's id, then the
	// child's, so a kill at any point leaves something to check.
	path := writeScript(t, "echo $$ > "+pidFile+"\nsleep 30 &\necho $! >> "+pidFile+"\nwait\n")
	old := scriptTimeout
	// Long enough for a loaded machine to start the shell and write both,
	// which 300ms wasn't.
	scriptTimeout = 2 * time.Second
	t.Cleanup(func() { scriptTimeout = old })
	if _, err := ReadInventoryRunningScripts(path, nil, nil); err == nil || !strings.Contains(err.Error(), "didn't finish") {
		t.Fatalf("err = %v", err)
	}
	b, err := os.ReadFile(pidFile)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	lines := strings.Fields(string(b))
	if len(lines) == 0 {
		// Ended before the shell wrote anything, so it started nothing.
		t.Skip("the script was ended before it started")
	}
	pid, err := strconv.Atoi(lines[len(lines)-1])
	if err != nil {
		t.Fatal(err)
	}
	what := "the script's child"
	if len(lines) == 1 {
		// Ended between starting sleep and writing its pid: check the
		// shell's whole group, which sleep is in.
		pid, what = -pid, "a process in the script's group"
	}
	for deadline := time.Now().Add(3 * time.Second); syscall.Kill(pid, 0) == nil; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatal(what + " outlived the timeout")
		}
	}
}
