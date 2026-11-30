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

// A role task that reads whether a package task changed, where that task
// has a when, runs as a command triggered by the package step's revision,
// under the same when: it runs on the apply that installs the package and
// not on the next, and again only when the package is put back after it
// was removed by hand. The plan is empty after each.
func TestConvertRoleChangedReader(t *testing.T) {
	_, here, _, _ := runtime.Caller(0)
	role := filepath.Join(filepath.Dir(here), "..", "..", "internal", "conn3x", "convert", "ansible", "testdata", "role", "changed_reader")
	h := startHost(t, "rocky10")
	w := newWorkdir(t, "convert_changed_reader")
	if out, code := w.conn3x("convert", "ansible", "-role", role, "-out", "circuit-changed-reader"); code != 0 || !strings.Contains(out, "Converted all 2 tasks.") {
		t.Fatalf("convert exited %d:\n%s", code, out)
	}
	w.write(struct{ Port, Key, KnownHosts string }{h.port, h.keyFile, h.knownHosts})
	w.mustConn3x("init", "-no-color")
	runs := func() int {
		return strings.Count(h.exec("", "sh", "-c", "cat /var/log/reader.installs 2>/dev/null || true"), "\n")
	}
	clean := func(when string) {
		t.Helper()
		if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
			t.Fatalf("plan %s:\n%s", when, out)
		}
	}

	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if n := runs(); n != 1 {
		t.Fatalf("after the install the reader ran %d times; want 1", n)
	}
	clean("after the install")
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if n := runs(); n != 1 {
		t.Fatalf("an apply that changed nothing ran the reader: %d runs; want 1", n)
	}
	clean("after an apply that changed nothing")

	h.exec("", "dnf", "-y", "-q", "remove", "tree")
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if n := runs(); n != 2 {
		t.Fatalf("after the reinstall the reader ran %d times; want 2", n)
	}
	clean("after the reinstall")
}
