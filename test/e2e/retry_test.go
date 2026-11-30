// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"regexp"
	"strings"
	"testing"
	"time"
)

type retryVars struct {
	Port, KeyFile, KnownHosts string
	Broken                    bool
	Attempts                  int
	Timeout                   string
}

// A step with retry tries again after a failure: one that fails twice
// converges on its third try, and one that never succeeds fails after its
// attempts, waiting its delay between them.
func TestStepRetry(t *testing.T) {
	h := startHost(t, "rocky10")
	w := newWorkdir(t, "retry")
	vars := retryVars{Port: h.port, KeyFile: h.keyFile, KnownHosts: h.knownHosts, Attempts: 3}
	tries := func(name string) string {
		return strings.TrimSpace(h.exec("", "sh", "-c", "cat /var/tmp/"+name+".tries 2>/dev/null | wc -l"))
	}

	w.writeAs("main.circuit.hcl", vars)
	w.mustConn3x("init", "-no-color")
	out := w.mustConn3x("plan", "-no-color")
	for _, want := range []string{`retry_attempts += 3`, `retry_delay += "1s"`} {
		if !regexp.MustCompile(want).MatchString(out) {
			t.Fatalf("plan doesn't show %s:\n%s", want, out)
		}
	}
	out = w.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := tries("flaky"); got != "3" {
		t.Fatalf("flaky ran %s times, want 3:\n%s", got, out)
	}
	if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
		t.Fatalf("plan after the flaky step converged isn't clean:\n%s", out)
	}

	// Changing retry is an in-place update that changes nothing on the host.
	vars.Attempts = 5
	w.writeAs("main.circuit.hcl", vars)
	if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "will be updated in-place") || !strings.Contains(out, "1 to change") {
		t.Fatalf("a new retry isn't one in-place update:\n%s", out)
	}
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := tries("flaky"); got != "3" {
		t.Fatalf("changing retry ran the command again (%s tries)", got)
	}
	if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
		t.Fatalf("plan after changing retry isn't clean:\n%s", out)
	}

	vars.Broken = true
	w.writeAs("main.circuit.hcl", vars)
	start := time.Now()
	out, code := w.conn3x("apply", "-auto-approve", "-no-color")
	took := time.Since(start)
	t.Logf("three failing tries, 2s apart, took %s", took)
	if code == 0 {
		t.Fatalf("apply with a step that always fails succeeded:\n%s", out)
	}
	if got := tries("broken"); got != "3" {
		t.Fatalf("broken ran %s times, want 3:\n%s", got, out)
	}
	if !strings.Contains(out, "failed 3 times") {
		t.Fatalf("the failure doesn't say how many tries failed:\n%s", out)
	}
	if took < 4*time.Second {
		t.Fatalf("three tries 2s apart took %s", took)
	}
	if got := tries("flaky"); got != "3" {
		t.Fatalf("flaky ran again (%s tries) though it had converged", got)
	}

	// A host that can't be reached isn't retried, as Ansible's until
	// doesn't retry one. broken is created again, since its failed create
	// left nothing: three tries 2s apart, each waiting 8s to connect,
	// would take 28s on top of the refresh's 10s.
	vars.Timeout = "8s"
	w.writeAs("main.circuit.hcl", vars)
	h.exec("", "systemctl", "stop", "sshd")
	start = time.Now()
	out, code = w.conn3x("apply", "-auto-approve", "-no-color")
	took = time.Since(start)
	t.Logf("an apply with sshd stopped took %s", took)
	if code == 0 || strings.Contains(out, "failed every try") || took > 30*time.Second {
		t.Fatalf("with sshd stopped: exit %d after %s, want one failed try:\n%s", code, took, out)
	}
}
