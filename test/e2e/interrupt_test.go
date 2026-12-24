// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"bytes"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// lockedBuffer collects a command's output while the test reads it.
type lockedBuffer struct {
	sync.Mutex
	b bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) { l.Lock(); defer l.Unlock(); return l.b.Write(p) }
func (l *lockedBuffer) String() string              { l.Lock(); defer l.Unlock(); return l.b.String() }

// interruptApply starts an apply, sends it interrupts SIGINTs 3 s after
// the slow step starts, and returns its output and how long after the
// step started it exited.
func interruptApply(t *testing.T, w *workdir, interrupts int) (string, time.Duration) {
	t.Helper()
	cmd := exec.Command(conn3xBin, "apply", "-auto-approve", "-no-color")
	cmd.Dir = w.dir
	cmd.Env = append(os.Environ(), "TF_IN_AUTOMATION=1", "CHECKPOINT_DISABLE=1", "TF_CLI_CONFIG_FILE=")
	var out lockedBuffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	defer func() { _ = cmd.Process.Kill() }()
	deadline := time.Now().Add(2 * time.Minute)
	for !strings.Contains(out.String(), "slow") || !strings.Contains(out.String(), "Creating...") {
		if time.Now().After(deadline) {
			t.Fatalf("the slow step never started:\n%s", out.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	started := time.Now()
	time.Sleep(3 * time.Second)
	for range interrupts {
		_ = cmd.Process.Signal(syscall.SIGINT)
		time.Sleep(200 * time.Millisecond)
	}
	select {
	case <-exited:
	case <-time.After(time.Minute):
		t.Fatalf("apply still running a minute after the interrupt:\n%s", out.String())
	}
	return out.String(), time.Since(started)
}

// One interrupt lets the step running finish, starts no other, and the
// state records the finished step; the next plan adds only the other
// (#2338).
func TestInterruptOnceFinishesRunningStep(t *testing.T) {
	h := startHost(t, "rocky10")
	w := newWorkdir(t, "interrupt")
	w.writeAs("main.circuit.hcl", commandVars{h.port, h.keyFile, h.knownHosts})
	w.mustConn3x("init", "-no-color")
	out, took := interruptApply(t, w, 1)
	if took < 9*time.Second {
		t.Fatalf("apply exited %s after the step started, before it could finish:\n%s", took, out)
	}
	h.exec("", "test", "-f", "/var/tmp/conn3x-slow")
	if got := h.exec("", "sh", "-c", "test -e /var/tmp/conn3x-after && echo started || true"); got != "" {
		t.Fatalf("the next step started after the interrupt:\n%s", out)
	}
	state, err := os.ReadFile(filepath.Join(w.dir, "terraform.tfstate"))
	if err != nil || !strings.Contains(string(state), "sleep 10") || strings.Contains(string(state), "conn3x-after") {
		t.Fatalf("state doesn't hold just the finished step (%v):\n%s", err, state)
	}
	if plan := w.mustConn3x("plan", "-no-color"); !strings.Contains(plan, "1 to add") {
		t.Fatalf("plan after the interrupt doesn't add just the step not started:\n%s", plan)
	}
}

// Two interrupts kill the step running, as one did before #2338.
func TestInterruptTwiceKillsRunningStep(t *testing.T) {
	h := startHost(t, "rocky10")
	w := newWorkdir(t, "interrupt")
	w.writeAs("main.circuit.hcl", commandVars{h.port, h.keyFile, h.knownHosts})
	w.mustConn3x("init", "-no-color")
	out, took := interruptApply(t, w, 2)
	if took > 9*time.Second {
		t.Fatalf("apply exited %s after the step started: it wasn't killed:\n%s", took, out)
	}
	time.Sleep(10 * time.Second) // past when the step would have finished
	if got := h.exec("", "sh", "-c", "test -e /var/tmp/conn3x-slow && echo finished || true"); got != "" {
		t.Fatalf("the step finished after two interrupts:\n%s", out)
	}
}

// One interrupt ends a step still waiting to connect at once: it hasn't
// changed the host, so there's nothing to let finish (#2338).
func TestInterruptOnceEndsConnectWait(t *testing.T) {
	h := startHost(t, "rocky10")
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
	l.Close()
	w := newWorkdir(t, "interrupt-connect")
	w.writeAs("main.circuit.hcl", commandVars{closed, h.keyFile, h.knownHosts})
	w.mustConn3x("init", "-no-color")
	out, took := interruptApply(t, w, 1)
	if took > 5*time.Second { // 3 s before the interrupt, then under 2 s
		t.Fatalf("apply exited %s after the step started, still waiting to connect:\n%s", took, out)
	}
	if state, err := os.ReadFile(filepath.Join(w.dir, "terraform.tfstate")); err == nil && strings.Contains(string(state), "conn3x_command") {
		t.Fatalf("the step that never connected is in the state:\n%s", state)
	}
}
