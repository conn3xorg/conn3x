// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A role's whens that test whether a name is defined read as they do in
// Ansible: with the site unset, only the step for an undefined site runs
// and the empty label writes nothing; once the caller sets the site and
// label, the site step runs and the label is the caller's. The task
// testing the role default undefined never runs.
func TestConvertRoleDefined(t *testing.T) {
	_, here, _, _ := runtime.Caller(0)
	role := filepath.Join(filepath.Dir(here), "..", "..", "internal", "conn3x", "convert", "ansible", "testdata", "role", "defined")
	h := startHost(t, "rocky10")
	w := newWorkdir(t, "convert_defined")
	if out, _ := w.conn3x("convert", "ansible", "-role", role, "-out", "circuit-defined"); !strings.Contains(out, "Converted 4 tasks. 2 things need you") {
		t.Fatalf("convert:\n%s", out)
	}
	type vars struct {
		Port, Key, KnownHosts string
		Set                   bool
	}
	// The marker's line reads it, free text, so convert withholds it and
	// its set_fact and line stay for review; the label, read in a line
	// too, the caller sets, "" by the role's default (#2220).
	check := "for p in site nosite label never marker; do test -f /etc/defined-$p && echo $p; done; true"

	w.write(vars{h.port, h.keyFile, h.knownHosts, false})
	w.mustConn3x("init", "-no-color")
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := h.exec("", "sh", "-c", check); got != "nosite\n" {
		t.Fatalf("unset: host has %q, want only nosite", got)
	}
	if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
		t.Fatalf("plan after apply:\n%s", out)
	}

	w.write(vars{h.port, h.keyFile, h.knownHosts, true})
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := h.exec("", "sh", "-c", check+"; cat /etc/defined-label"); got != "site\nnosite\nlabel\nhi\n" {
		t.Fatalf("set: host has %q, want the site and label steps run", got)
	}
	if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
		t.Fatalf("plan after apply:\n%s", out)
	}
}
