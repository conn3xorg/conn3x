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
}

// A step with retry tries again after a failure: one that fails twice
// converges on its third try, and one that never succeeds fails after its
// attempts, waiting its delay between them.
func TestStepRetry(t *testing.T) {
	h := startHost(t, "rocky10")
	w := newWorkdir(t, "retry")
	vars := retryVars{Port: h.port, KeyFile: h.keyFile, KnownHosts: h.knownHosts}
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
}
