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
	path := writeScript(t, "sleep 30 &\necho $! > "+pidFile+"\nwait\n")
	old := scriptTimeout
	// Long enough for a loaded machine to start the shell and write the pid,
	// which 300ms wasn't: the script was killed first, with no pid file.
	scriptTimeout = 2 * time.Second
	t.Cleanup(func() { scriptTimeout = old })
	if _, err := ReadInventoryRunningScripts(path, nil, nil); err == nil || !strings.Contains(err.Error(), "didn't finish") {
		t.Fatalf("err = %v", err)
	}
	b, err := os.ReadFile(pidFile)
	if errors.Is(err, fs.ErrNotExist) {
		// The timeout came before the shell got as far as starting sleep, so
		// there's no child to check; it happens on a heavily loaded machine.
		t.Skip("the script was ended before it started its child")
	}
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
