// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"strings"
	"testing"
)

type flushHandlerVars struct {
	Port, KeyFile, KnownHosts, Conf, Site string
}

// A flush runs a handler notified above it there, before the steps below
// it, and the same handler again at the end when a step below notifies it
// (#1574). A plan with no changes runs nothing, a change above the flush
// runs only the flush's run, and a failed run there stops the steps below
// it on the host until it succeeds.
func TestFlushHandler(t *testing.T) {
	t.Run("added to an applied circuit", flushAddedToApplied)
	h := startHost(t, "rocky10")
	w := newWorkdir(t, "flush_handler")
	lines := func(path string) []string {
		out := strings.TrimSpace(h.exec("", "sh", "-c", "cat "+path+" 2>/dev/null || true"))
		if out == "" {
			return nil
		}
		ls := strings.Split(out, "\n")
		for i := range ls {
			ls[i] = strings.TrimSpace(ls[i])
		}
		return ls
	}
	runs := func() []string { return lines("/var/log/conn3x-flush") }
	seen := func() []string { return lines("/var/log/conn3x-flush-seen") }
	expect := func(when string, wantRuns, wantSeen []string) {
		t.Helper()
		if got := runs(); strings.Join(got, "|") != strings.Join(wantRuns, "|") {
			t.Fatalf("%s: reloads %q, want %q", when, got, wantRuns)
		}
		if got := seen(); strings.Join(got, "|") != strings.Join(wantSeen, "|") {
			t.Fatalf("%s: the step below the flush saw %q, want %q", when, got, wantSeen)
		}
	}
	noChanges := func(when string) {
		t.Helper()
		if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
			t.Fatalf("plan %s:\n%s", when, out)
		}
	}
	vars := flushHandlerVars{h.port, h.keyFile, h.knownHosts, "c1", "s1"}
	w.writeAs("main.circuit.hcl", vars)
	w.mustConn3x("init", "-no-color")

	// Both notifiers change: the reload runs at the flush, before site
	// exists and before read, then again at the end.
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	expect("first apply", []string{"reload c1", "reload c1 s1"}, []string{"reload c1"})
	noChanges("after the first apply")
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	expect("an apply with no changes", []string{"reload c1", "reload c1 s1"}, []string{"reload c1"})

	// conf alone: the flush's run, and read sees it.
	vars.Conf = "c2"
	w.writeAs("main.circuit.hcl", vars)
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	expect("conf changed", []string{"reload c1", "reload c1 s1", "reload c2 s1"}, []string{"reload c1", "reload c2 s1"})
	noChanges("after conf changed")

	// site alone: the run at the end.
	vars.Site = "s2"
	w.writeAs("main.circuit.hcl", vars)
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	expect("site changed", []string{"reload c1", "reload c1 s1", "reload c2 s1", "reload c2 s2"}, []string{"reload c1", "reload c2 s1"})
	noChanges("after site changed")

	// The flush's run fails: read and site wait, and the run at the end
	// doesn't happen. The next apply runs them all.
	h.exec("", "touch", "/etc/conn3x-fail")
	vars.Conf, vars.Site = "c3", "s3"
	w.writeAs("main.circuit.hcl", vars)
	if out, code := w.conn3x("apply", "-auto-approve", "-no-color"); code == 0 || !strings.Contains(out, "command failed with exit status 1") {
		t.Fatalf("a failing flush didn't fail the apply (exit %d):\n%s", code, out)
	}
	before := []string{"reload c1", "reload c1 s1", "reload c2 s1", "reload c2 s2", "reload c3 s2"}
	expect("the flush failed", before, []string{"reload c1", "reload c2 s1"})
	if got := lines("/etc/conn3x-flush.site"); len(got) != 1 || got[0] != "s2" {
		t.Fatalf("site changed after the flush failed: %q", got)
	}
	h.exec("", "rm", "/etc/conn3x-fail")
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	expect("the retry", append(before, "reload c3 s2", "reload c3 s3"), []string{"reload c1", "reload c2 s1", "reload c3 s2"})
	noChanges("after the retry")
}

type flushNotifyVars struct {
	Port, KeyFile, KnownHosts, S1, S2 string
	Flush, NotifyS2                   bool
}

// Adding a flush, or adding or removing a notify, runs a handler only when
// a notifier changed the host, as in Ansible: the handler's triggers are
// keyed by notifier, so a notifier that moves to the flush, leaves or
// arrives unchanged fires nothing.
func flushAddedToApplied(t *testing.T) {
	h := startHost(t, "rocky10")
	w := newWorkdir(t, "flush_notify")
	runs := func() int {
		return strings.Count(h.exec("", "sh", "-c", "cat /var/log/conn3x-h 2>/dev/null || true"), "ran")
	}
	vars := flushNotifyVars{h.port, h.keyFile, h.knownHosts, "a", "b", false, true}
	w.writeAs("main.circuit.hcl", vars)
	w.mustConn3x("init", "-no-color")
	for _, step := range []struct {
		name   string
		change func()
		want   int
	}{
		{"first apply, no flush", func() {}, 1},
		{"a flush added, nothing else", func() { vars.Flush = true }, 1},
		{"s1 changed: once, at the flush", func() { vars.S1 = "a2" }, 2},
		{"both changed: twice", func() { vars.S1, vars.S2 = "a3", "b3" }, 4},
		// Without the flush, s1 reports to the run at the end again, which
		// then still exists for the notify cases below.
		{"the flush removed", func() { vars.Flush = false }, 4},
		{"s2's notify removed, s2 unchanged", func() { vars.NotifyS2 = false }, 4},
		{"s2's notify added back, s2 unchanged", func() { vars.NotifyS2 = true }, 4},
		{"s2's notify removed again", func() { vars.NotifyS2 = false }, 4},
		{"s2's notify added with s2 changed", func() { vars.NotifyS2, vars.S2 = true, "b4" }, 5},
	} {
		step.change()
		w.writeAs("main.circuit.hcl", vars)
		w.mustConn3x("apply", "-auto-approve", "-no-color")
		if got := runs(); got != step.want {
			t.Fatalf("%s: h ran %d times in all, want %d", step.name, got, step.want)
		}
		if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
			t.Fatalf("plan after %s:\n%s", step.name, out)
		}
	}
}
