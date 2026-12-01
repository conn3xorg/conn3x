// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"strings"
	"testing"
)

type handlerPlanRunsVars struct {
	Port, KeyFile, KnownHosts, S1, S2 string
	Items                             []string
	Flush                             bool
}

// planBlock is the plan's entry for one resource, from its "# addr" line
// to the blank line after its closing brace.
func planBlock(out, addr string) string {
	i := strings.Index(out, "# "+addr+" ")
	if i < 0 {
		return ""
	}
	rest := out[i:]
	if j := strings.Index(rest, "\n\n"); j >= 0 {
		rest = rest[:j]
	}
	return rest
}

// The plan says whether a handler runs (#1581): its runs is false -> true
// for a run it already knows, (known after apply) while a notifier is
// changing, and no change at all when nothing that fires changed.
func TestHandlerPlanRuns(t *testing.T) {
	h := startHost(t, "rocky10")
	w := newWorkdir(t, "handler_plan_runs")
	const end = `conn3x_command_action.app__h["box"]`
	runs := func() int {
		return strings.Count(h.exec("", "sh", "-c", "cat /var/log/conn3x-h 2>/dev/null || true"), "ran")
	}
	vars := handlerPlanRunsVars{h.port, h.keyFile, h.knownHosts, "a", "b", []string{"x", "y"}, false}
	w.writeAs("main.circuit.hcl", vars)
	w.mustConn3x("init", "-no-color")
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if runs() != 1 {
		t.Fatalf("first apply: h ran %d times, want 1", runs())
	}
	if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
		t.Fatalf("plan with nothing changed:\n%s", out)
	}

	plan := func(when string) string {
		t.Helper()
		w.writeAs("main.circuit.hcl", vars)
		return w.mustConn3x("plan", "-no-color")
	}
	apply := func(when string, want int) {
		t.Helper()
		w.mustConn3x("apply", "-auto-approve", "-no-color")
		if got := runs(); got != want {
			t.Fatalf("%s: h ran %d times in all, want %d", when, got, want)
		}
		if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
			t.Fatalf("plan after %s:\n%s", when, out)
		}
	}
	runsLine := func(block string) string {
		for _, l := range strings.Split(block, "\n") {
			if f := strings.Fields(l); len(f) > 2 && f[1] == "runs" {
				return strings.Join(f, " ")
			}
		}
		return ""
	}

	// A notifier changes: whether it changes the host is the apply's to say.
	vars.S2 = "b2"
	out := plan("s2 changed")
	if got := runsLine(planBlock(out, end)); got != "~ runs = false -> (known after apply)" {
		t.Fatalf("s2 changed: runs line %q in:\n%s", got, out)
	}
	apply("s2 changed", 2)

	// A forgotten item leaves: the handler records it and shows no run.
	vars.Items = []string{"x"}
	out = plan("y forgotten")
	block := planBlock(out, end)
	if !strings.Contains(block, "will be updated in-place") || runsLine(block) != "" || strings.Contains(block, "~ revision") {
		t.Fatalf("y forgotten: handler entry:\n%s\nin:\n%s", block, out)
	}
	apply("y forgotten", 2)

	// s1 moves behind a flush: the run at the end records it and runs
	// nothing; the flush's new run is a create, which the apply decides.
	vars.Flush = true
	out = plan("a flush added")
	if block := planBlock(out, end); runsLine(block) != "" {
		t.Fatalf("a flush added: handler entry:\n%s\nin:\n%s", block, out)
	}
	apply("a flush added", 2)

	// The run at the end fails: the next plan knows it runs.
	h.exec("", "touch", "/etc/conn3x-fail")
	vars.S2 = "b3"
	w.writeAs("main.circuit.hcl", vars)
	if out, code := w.conn3x("apply", "-auto-approve", "-no-color"); code == 0 {
		t.Fatalf("a failing handler didn't fail the apply:\n%s", out)
	}
	h.exec("", "rm", "/etc/conn3x-fail")
	out = plan("the handler failed")
	if got := runsLine(planBlock(out, end)); got != "~ runs = false -> true" {
		t.Fatalf("after a failed run: runs line %q in:\n%s", got, out)
	}
	apply("the retry", 3)
}
