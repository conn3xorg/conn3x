// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"strings"
	"testing"
)

// rollback puts a line or file step's backup back over a file nobody
// touched since the apply, with its mode and owner, refuses a file changed
// since the apply until -force, and says the circuit still asks for the
// new content.
func TestRollback(t *testing.T) {
	h := startHost(t, "rocky10")
	const (
		line  = `conn3x_line.rollback__conf["box"]`
		whole = `conn3x_file.rollback__whole["box"]`
	)
	files := map[string]struct{ path, before, mode string }{
		line:  {"/etc/rollback.conf", "a=1\n", "640"},
		whole: {"/etc/rollback-file.conf", "old\n", "600"},
	}
	for _, f := range files {
		h.exec(f.before, "sh", "-c", "cat > "+f.path+" && chown nobody:nobody "+f.path+" && chmod "+f.mode+" "+f.path)
	}
	w := newWorkdir(t, "rollback")
	w.writeAs("main.circuit.hcl", circuitVars{Port: h.port, KeyFile: h.keyFile, KnownHosts: h.knownHosts})
	w.mustConn3x("init", "-no-color")
	w.mustConn3x("apply", "-auto-approve", "-no-color")

	restored := func(addr string) {
		t.Helper()
		f := files[addr]
		if got := h.exec("", "cat", f.path); got != f.before {
			t.Errorf("%s: after rollback the file is %q, want %q", addr, got, f.before)
		}
		if got := h.exec("", "stat", "-c", "%a %U:%G", f.path); got != f.mode+" nobody:nobody\n" {
			t.Errorf("%s: after rollback the file is %q", addr, got)
		}
	}

	// Untouched since the apply, both go back without -force.
	for _, addr := range []string{line, whole} {
		out := w.mustConn3x("rollback", addr)
		if !strings.Contains(out, "the next conn3x apply writes it again") {
			t.Errorf("%s: rollback didn't say the circuit still asks for the change:\n%s", addr, out)
		}
		restored(addr)
	}

	// Applied again, then edited by hand: refused until -force.
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	for _, addr := range []string{line, whole} {
		h.exec("", "sh", "-c", "echo hand=edit >> "+files[addr].path)
		if out, code := w.conn3x("rollback", addr); code != 1 || !strings.Contains(out, "rollback -force") {
			t.Fatalf("%s: rollback of a file changed since the apply exited %d:\n%s", addr, code, out)
		}
		w.mustConn3x("rollback", "-force", addr)
		restored(addr)
	}
}
