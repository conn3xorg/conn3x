// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package pkg

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

// updates fails apt-get update with stderr for its first fails runs.
type updates struct {
	fails  int
	stderr string
	runs   int
}

func (u *updates) Run(_ context.Context, cmd string, _ []byte) (ssh.Result, error) {
	if !strings.Contains(cmd, "apt-get") || !strings.Contains(cmd, " update") {
		return ssh.Result{}, nil
	}
	u.runs++
	if u.runs <= u.fails {
		return ssh.Result{ExitCode: 100, Stderr: []byte(u.stderr)}, nil
	}
	return ssh.Result{}, nil
}

// A fetch that fails, as a mirror's 403 or 520 does, is tried again up to
// Ansible's five times; anything else fails at once.
func TestUpdateListsRetries(t *testing.T) {
	defer func(w, j time.Duration) { updateMaxWait, updateJitter = w, j }(updateMaxWait, updateJitter)
	updateMaxWait, updateJitter = 0, 0
	const fetch = "E: Failed to fetch http://archive.ubuntu.com/ubuntu/dists/noble/InRelease  520  <none>\n"

	u := &updates{fails: 2, stderr: fetch}
	if err := UpdateLists(ctx, u); err != nil || u.runs != 3 {
		t.Errorf("two failed fetches, then a good one: %v after %d runs", err, u.runs)
	}
	u = &updates{fails: 99, stderr: fetch}
	if err := UpdateLists(ctx, u); err == nil || u.runs != updateTries || !strings.Contains(err.Error(), "failed 5 times") || !strings.Contains(err.Error(), "520") {
		t.Errorf("a fetch that never works: %v after %d runs", err, u.runs)
	}
	u = &updates{fails: 99, stderr: "E: Malformed entry 3 in list file /etc/apt/sources.list.d/x.list\n"}
	if err := UpdateLists(ctx, u); err == nil || u.runs != 1 {
		t.Errorf("a broken sources file is tried again: %v after %d runs", err, u.runs)
	}
}

// The waits are Ansible's: 1, 2, 4 and 8 seconds, never past the cap.
func TestUpdateListsWaits(t *testing.T) {
	defer func(w, j time.Duration) { updateMaxWait, updateJitter = w, j }(updateMaxWait, updateJitter)
	updateMaxWait, updateJitter = 3*time.Millisecond, 0
	start := time.Now()
	u := &updates{fails: 99, stderr: "E: Failed to fetch x  403  Forbidden\n"}
	_ = UpdateLists(ctx, u)
	// Every wait is capped at 3ms, so four of them take well under a second.
	if d := time.Since(start); d > time.Second {
		t.Errorf("waits ignored the cap: %v", d)
	}
}

// hung answers apt-get update the way a host does when timeout stopped
// it, for its first stops runs, or never answers at all when block is set.
type hung struct {
	stops int
	block bool
	runs  int
	cmd   string
}

func (h *hung) Run(ctx context.Context, cmd string, _ []byte) (ssh.Result, error) {
	h.runs++
	h.cmd = cmd
	if h.block {
		<-ctx.Done()
		return ssh.Result{}, ctx.Err()
	}
	if h.runs <= h.stops {
		return ssh.Result{ExitCode: 124, Stderr: []byte("Reading package lists...\nE: apt-get update was still running after 600 s, so Conn3x stopped it\n")}, nil
	}
	return ssh.Result{}, nil
}

// An update that hangs on the host is stopped there and tried again like
// a failed fetch, and one whose session never answers is cut off by the
// try's own deadline (#2394).
func TestUpdateListsHung(t *testing.T) {
	defer func(w, j, l, g, lw time.Duration) {
		updateMaxWait, updateJitter, updateLimit, updateGrace, lockWait = w, j, l, g, lw
	}(updateMaxWait, updateJitter, updateLimit, updateGrace, lockWait)
	updateMaxWait, updateJitter = 0, 0

	h := &hung{stops: 2}
	if err := UpdateLists(ctx, h); err != nil || h.runs != 3 {
		t.Errorf("two stopped updates, then a good one: %v after %d runs", err, h.runs)
	}
	if !strings.Contains(h.cmd, "timeout -k 10 600 apt-get -q -o DPkg::Lock::Timeout=300 update") {
		t.Errorf("update isn't bounded on the host: %s", h.cmd)
	}
	h = &hung{stops: 99}
	if err := UpdateLists(ctx, h); err == nil || h.runs != updateTries || !strings.Contains(err.Error(), "still running after 600 s") {
		t.Errorf("an update that always hangs: %v after %d runs", err, h.runs)
	}

	updateLimit, updateGrace, lockWait = 0, 20*time.Millisecond, 0
	h = &hung{block: true}
	start := time.Now()
	err := UpdateLists(ctx, h)
	if err == nil || h.runs != updateTries || !strings.Contains(err.Error(), "didn't come back from the host") {
		t.Errorf("a session that never answers: %v after %d runs", err, h.runs)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("the deadline didn't cut the tries off: %v", d)
	}

	// The caller's own cancellation isn't a hang, and isn't tried again.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	h = &hung{block: true}
	if err := UpdateLists(cctx, h); !errors.Is(err, context.Canceled) || h.runs != 1 {
		t.Errorf("a cancelled run: %v after %d runs", err, h.runs)
	}
}

// On a host with timeout, an update still running at the limit is stopped
// and says so; it needs coreutils' timeout, so it's skipped without it.
func TestUpdateCommandStops(t *testing.T) {
	if _, err := exec.LookPath("timeout"); err != nil {
		t.Skip("no timeout here")
	}
	defer func(l time.Duration) { updateLimit = l }(updateLimit)
	updateLimit = time.Second
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "apt-get"), []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", updateCommand())
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 124 || !strings.Contains(string(out), "E: apt-get update was still running after 1 s, so Conn3x stopped it") {
		t.Errorf("a hung update: %v, %q", err, out)
	}
}
