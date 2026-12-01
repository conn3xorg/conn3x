// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"strings"
	"testing"
)

type handlerPairVars struct{ Port, KeyFile, KnownHosts, S1, A, B string }

type handlerAddedVars struct {
	Port, KeyFile, KnownHosts, Greeting string
	Handlers                            bool
}

// Adding handlers, and a notify to them, to a circuit already applied runs
// nothing while the notifier is unchanged, as in Ansible; they run once it
// changes (#1579). On a circuit's first apply the notifier is created, so
// they run, even where the host already had the file. Another handler's
// replace, or a rename, in the same apply doesn't let a new one run.
func TestHandlerAddedRunsOnlyAfterAChange(t *testing.T) {
	h := startHost(t, "rocky10")
	cmdRuns := func() int {
		return strings.Count(h.exec("", "sh", "-c", "cat /var/log/zz-cmd 2>/dev/null || true"), "ran")
	}
	invocation := func() string {
		return strings.TrimSpace(h.exec("", "systemctl", "show", "-p", "InvocationID", "--value", "conn3x-demo"))
	}

	w := newWorkdir(t, "handler_added")
	vars := handlerAddedVars{h.port, h.keyFile, h.knownHosts, "hello", false}
	w.writeAs("main.circuit.hcl", vars)
	w.mustConn3x("init", "-no-color")
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	first := invocation()
	if first == "" {
		t.Fatal("service is not running after the first apply")
	}

	// Foothills's repro: the handlers and the notify are new, the file isn't.
	vars.Handlers = true
	w.writeAs("main.circuit.hcl", vars)
	if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, `conn3x_command_action.app__cmd["box"] will be created`) {
		t.Fatalf("adding the handlers:\n%s", out)
	}
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := cmdRuns(); got != 0 {
		t.Fatalf("adding a command handler ran it: runs = %d", got)
	}
	if got := invocation(); got != first {
		t.Fatalf("adding a service handler restarted the service (invocation %q -> %q)", first, got)
	}
	if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
		t.Fatalf("plan after adding the handlers:\n%s", out)
	}

	// The file changes: each handler runs once.
	vars.Greeting = "goodbye"
	w.writeAs("main.circuit.hcl", vars)
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := cmdRuns(); got != 1 {
		t.Fatalf("runs after changing the file = %d, want 1", got)
	}
	second := invocation()
	if second == first || second == "" {
		t.Fatalf("service was not restarted (invocation %q -> %q)", first, second)
	}

	// A brand-new circuit's first apply creates the notifier, so the
	// handlers run, though the host already has that file.
	fresh := newWorkdir(t, "handler_added")
	fresh.writeAs("main.circuit.hcl", vars)
	fresh.mustConn3x("init", "-no-color")
	fresh.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := cmdRuns(); got != 2 {
		t.Fatalf("runs after a new circuit's first apply = %d, want 2", got)
	}
	if got := invocation(); got == second || got == "" {
		t.Fatalf("a new circuit's first apply didn't restart the service (invocation %q -> %q)", second, got)
	}

	// Foothills's pair: a's replace in the same apply doesn't let b, new
	// on an unchanged step, through. Each handler logs its own name.
	pairLog := func() string {
		return strings.Join(strings.Fields(h.exec("", "sh", "-c", "cat /var/log/zz-pair 2>/dev/null || true")), " ")
	}
	pair := newWorkdir(t, "handler_pair")
	pv := handlerPairVars{h.port, h.keyFile, h.knownHosts, "1", "a", ""}
	pair.writeAs("main.circuit.hcl", pv)
	pair.mustConn3x("init", "-no-color")
	pair.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := pairLog(); got != "a" {
		t.Fatalf("pair log after the first apply = %q, want \"a\"", got)
	}
	pv.S1, pv.B = "2", "b"
	pair.writeAs("main.circuit.hcl", pv)
	pair.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := pairLog(); got != "a a" {
		t.Fatalf("pair log after a's replace with b added = %q, want \"a a\"", got)
	}
	pv.S1 = "3"
	pair.writeAs("main.circuit.hcl", pv)
	pair.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := pairLog(); got != "a a a" {
		t.Fatalf("pair log after s1 changed again = %q, want \"a a a\"", got)
	}

	// A rename removes a and adds c, with s1 unchanged: nothing runs.
	pv.A = "c"
	pair.writeAs("main.circuit.hcl", pv)
	pair.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := pairLog(); got != "a a a" {
		t.Fatalf("pair log after renaming a to c = %q, want \"a a a\"", got)
	}

	// -replace asks for a run: the handler runs once, and b doesn't.
	pair.mustConn3x("apply", "-auto-approve", "-no-color", `-replace=conn3x_command_action.app__c["box"]`)
	if got := pairLog(); got != "a a a c" {
		t.Fatalf("pair log after -replace of c = %q, want \"a a a c\"", got)
	}
}
