// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"regexp"
	"strings"
	"testing"
)

type commandHandlerVars struct {
	Port, KeyFile, KnownHosts, Rev string
	Items                          []string
}

// A handler with a command block runs once per host when a step that
// notifies it changed something, and not otherwise: not on a plan with no
// changes, and not when an item leaves the step with on_remove = "forget"
// (#1577). Handlers run in the order written, so a failing check stops the
// one after it. A run that fails fails the apply with the command's output,
// and runs again on the next apply. Neither drift nor a refresh-only plan
// counts a handler that ran (#1596, #1602).
func TestCommandHandler(t *testing.T) {
	h := startHost(t, "rocky10")
	w := newWorkdir(t, "command_handler")
	runs := func() int {
		return strings.Count(h.exec("", "sh", "-c", "cat /var/log/conn3x-reexport 2>/dev/null || true"), "ran exportfs")
	}
	updated := `conn3x_command_action.app__reexport["box"] will be updated in-place`
	noChanges := func(when string) {
		t.Helper()
		if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
			t.Fatalf("plan %s:\n%s", when, out)
		}
	}
	vars := commandHandlerVars{h.port, h.keyFile, h.knownHosts, "1", []string{"a", "b"}}
	w.writeAs("main.circuit.hcl", vars)
	w.mustConn3x("init", "-no-color")
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := runs(); got != 1 {
		t.Fatalf("runs after the first apply = %d, want 1", got)
	}
	noChanges("after the first apply")
	if got := runs(); got != 1 {
		t.Fatalf("a plan with no changes ran the handler: runs = %d", got)
	}

	// Both files change: the handler runs once on the host, not per file.
	vars.Rev = "2"
	w.writeAs("main.circuit.hcl", vars)
	// The first apply ran the handler and state says runs = true, but the
	// plan still shows this run starting from false.
	if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, updated) || !runsFromFalse.MatchString(out) {
		t.Fatalf("changing the files:\n%s", out)
	}
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := runs(); got != 2 {
		t.Fatalf("runs after changing the files = %d, want 2", got)
	}
	// The apply ran the handler, and the refresh sets its runs back to
	// false. That isn't drift (#1596).
	if out, code := w.conn3x("drift", "-no-color"); code != 0 {
		t.Fatalf("drift after a handler ran exited %d:\n%s", code, out)
	}
	// Nor is it to a refresh-only plan (#1602).
	if out, code := w.conn3x("plan", "-refresh-only", "-detailed-exitcode", "-no-color"); code != 0 {
		t.Fatalf("refresh-only plan after a handler ran exited %d:\n%s", code, out)
	}
	noChanges("after changing the files")

	// b leaves with on_remove = "forget", which leaves the host alone. The
	// handler records its new triggers in place and runs nothing.
	vars.Items = []string{"a"}
	w.writeAs("main.circuit.hcl", vars)
	out := w.mustConn3x("plan", "-no-color")
	if !strings.Contains(out, `conn3x_file.app__exports["box/b"] will be destroyed`) || strings.Contains(out, "must be replaced") {
		t.Fatalf("forgetting b:\n%s", out)
	}
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := runs(); got != 2 {
		t.Fatalf("forgetting b ran the handler: runs = %d", got)
	}
	noChanges("after forgetting b")

	// Handlers run in the order written: a failed check stops the
	// reexport after it, which runs once the check passes.
	h.exec("", "touch", "/etc/conn3x-bad")
	vars.Rev = "2b"
	w.writeAs("main.circuit.hcl", vars)
	if out, code := w.conn3x("apply", "-auto-approve", "-no-color"); code == 0 || !strings.Contains(out, "bad exports") {
		t.Fatalf("a failing check didn't fail the apply (exit %d):\n%s", code, out)
	}
	if got := runs(); got != 2 {
		t.Fatalf("the reexport ran after its check failed: runs = %d", got)
	}
	h.exec("", "rm", "/etc/conn3x-bad")
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := runs(); got != 3 {
		t.Fatalf("runs once the check passed = %d, want 3", got)
	}
	noChanges("after the check passed")

	// A failed run fails the apply with its output and keeps the triggers it
	// last ran for, so it runs again next time.
	h.exec("", "touch", "/etc/conn3x-fail")
	vars.Rev = "3"
	w.writeAs("main.circuit.hcl", vars)
	out, code := w.conn3x("apply", "-auto-approve", "-no-color")
	if code == 0 || !strings.Contains(out, "command failed with exit status 1") {
		t.Fatalf("a failing handler didn't fail the apply (exit %d):\n%s", code, out)
	}
	if got := runs(); got != 4 {
		t.Fatalf("runs after the failed apply = %d, want 4", got)
	}
	h.exec("", "rm", "/etc/conn3x-fail")
	if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, updated) {
		t.Fatalf("plan after the failure:\n%s", out)
	}
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := runs(); got != 5 {
		t.Fatalf("runs after the retry apply = %d, want 5", got)
	}
	noChanges("after the handler succeeded")

	// A hand edit is still drift to a refresh-only plan.
	h.exec("", "sh", "-c", "echo '/srv/x *(rw)' >> /etc/exports.d/a.exports")
	if out, code := w.conn3x("plan", "-refresh-only", "-detailed-exitcode", "-no-color"); code != 2 {
		t.Fatalf("refresh-only plan after a hand edit exited %d, want 2:\n%s", code, out)
	}
}

// runsFromFalse matches a handler's plan line for a run.
var runsFromFalse = regexp.MustCompile(`~ runs\s+= false -> `)
