// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"strings"
	"testing"
)

type handlerVars struct{ Port, KeyFile, KnownHosts, Greeting string }

func TestHandlerRunsOnlyOnChange(t *testing.T) {
	h := startHost(t, "rocky10")
	w := newWorkdir(t, "handler")
	invocation := func() string {
		return strings.TrimSpace(h.exec("", "systemctl", "show", "-p", "InvocationID", "--value", "conn3x-demo"))
	}

	w.writeAs("main.circuit.hcl", handlerVars{h.port, h.keyFile, h.knownHosts, "hello"})
	w.mustConn3x("init", "-no-color")
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	first := invocation()
	if first == "" {
		t.Fatal("service is not running after the first apply")
	}

	// Nothing changed: no restart.
	if out := w.mustConn3x("apply", "-auto-approve", "-no-color"); !strings.Contains(out, "0 added, 0 changed, 0 destroyed") {
		t.Fatalf("second apply changed something:\n%s", out)
	}
	if got := invocation(); got != first {
		t.Fatal("the handler restarted the service although nothing changed")
	}

	// The notifying step changes: the handler restarts the service.
	w.writeAs("main.circuit.hcl", handlerVars{h.port, h.keyFile, h.knownHosts, "goodbye"})
	out := w.mustConn3x("plan", "-no-color")
	if !strings.Contains(out, `conn3x_service_action.app__restart["box"] will be updated in-place`) {
		t.Fatalf("plan does not show the handler running:\n%s", out)
	}
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	second := invocation()
	if second == first || second == "" {
		t.Fatalf("service was not restarted (invocation %q -> %q)", first, second)
	}
	// The restart isn't drift to a refresh-only plan (#1602).
	if out, code := w.conn3x("plan", "-refresh-only", "-detailed-exitcode", "-no-color"); code != 0 {
		t.Fatalf("refresh-only plan after the handler ran exited %d:\n%s", code, out)
	}

	// Someone edits the config by hand. Putting it back is a change on the
	// host too, so the service restarts with the right config.
	h.exec("", "sh", "-c", "echo 'greeting = hacked' > /etc/conn3x-demo.conf")
	if out, code := w.conn3x("plan", "-refresh-only", "-detailed-exitcode", "-no-color"); code != 2 {
		t.Fatalf("refresh-only plan after a hand edit exited %d, want 2:\n%s", code, out)
	}
	out = w.mustConn3x("plan", "-no-color")
	if !strings.Contains(out, `conn3x_service_action.app__restart["box"] will be updated in-place`) || !runsFromFalse.MatchString(out) {
		t.Fatalf("putting back a hand edit doesn't run the handler:\n%s", out)
	}
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := invocation(); got == second || got == "" {
		t.Fatalf("service was not restarted after the hand edit was put back (invocation %q -> %q)", second, got)
	}
	if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
		t.Fatalf("plan after putting it back:\n%s", out)
	}
}
