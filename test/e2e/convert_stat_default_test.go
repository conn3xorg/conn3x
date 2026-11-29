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

// A stat probe on a role default tests the caller's value as one literal
// path, at plan time and in a circuit probe after a change, however the
// value is written: a ' and ; in it run nothing, and a $, which stat would
// expand, stops the plan.
func TestConvertRoleStatDefaultPath(t *testing.T) {
	_, here, _, _ := runtime.Caller(0)
	role := filepath.Join(filepath.Dir(here), "..", "..", "internal", "conn3x", "convert", "ansible", "testdata", "role", "stat_default")
	h := startHost(t, "rocky10")
	w := newWorkdir(t, "convert_stat_default")
	if out, code := w.conn3x("convert", "ansible", "-role", role, "-out", "circuit-stat-default"); code != 0 || !strings.Contains(out, "Converted all 6 tasks.") {
		t.Fatalf("convert exited %d:\n%s", code, out)
	}
	type vars struct{ Port, Key, KnownHosts, Path string }
	path := "/tmp/x'; touch /tmp/pwned; '"
	w.write(vars{h.port, h.keyFile, h.knownHosts, path})
	w.mustConn3x("init", "-no-color")
	check := "for p in /tmp/pwned /tmp/stat-default-early-seen /tmp/stat-default-early-missing /tmp/stat-default-late-seen; do test -e $p && echo $p; done; true"

	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := h.exec("", "sh", "-c", check); got != "/tmp/stat-default-early-missing\n" {
		t.Fatalf("host after apply has %q; want only the step for a missing path", got)
	}

	// The literal path appears, so both probes find it.
	h.exec("", "mkdir", "-p", filepath.Dir(path))
	h.exec("", "touch", path)
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := h.exec("", "sh", "-c", check); got != "/tmp/stat-default-early-seen\n/tmp/stat-default-early-missing\n/tmp/stat-default-late-seen\n" {
		t.Fatalf("host after the path appeared has %q; want the steps for a found path and no /tmp/pwned", got)
	}

	w.write(vars{h.port, h.keyFile, h.knownHosts, "/tmp/$(touch /tmp/pwned)"})
	if out, code := w.conn3x("plan", "-no-color"); code == 0 || !strings.Contains(out, "must be a path without a $") {
		t.Fatalf("plan with a $ in the path exited %d:\n%s", code, out)
	}
	if got := h.exec("", "sh", "-c", check); strings.Contains(got, "/tmp/pwned") {
		t.Fatalf("host has /tmp/pwned: %q", got)
	}
}
