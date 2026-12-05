// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"strings"
	"testing"
)

// rollback puts a line step's backup back over the file, with its mode and
// owner, refuses a file changed since the apply until -force, and says the
// circuit still asks for the new content.
func TestRollback(t *testing.T) {
	h := startHost(t, "rocky10")
	h.exec("", "sh", "-c", "printf 'a=1\\n' > /etc/rollback.conf && chown nobody:nobody /etc/rollback.conf && chmod 640 /etc/rollback.conf")
	w := newWorkdir(t, "rollback")
	w.writeAs("main.circuit.hcl", circuitVars{Port: h.port, KeyFile: h.keyFile, KnownHosts: h.knownHosts})
	w.mustConn3x("init", "-no-color")
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	const addr = `conn3x_line.rollback__conf["box"]`

	h.exec("", "sh", "-c", "echo hand=edit >> /etc/rollback.conf")
	if out, code := w.conn3x("rollback", addr); code != 1 || !strings.Contains(out, "rollback -force") {
		t.Fatalf("rollback of a file changed since the apply exited %d:\n%s", code, out)
	}

	out := w.mustConn3x("rollback", "-force", addr)
	if !strings.Contains(out, "the next conn3x apply writes it again") {
		t.Errorf("rollback didn't say the circuit still asks for the change:\n%s", out)
	}
	if got := h.exec("", "cat", "/etc/rollback.conf"); got != "a=1\n" {
		t.Errorf("after rollback the file is %q", got)
	}
	if got := h.exec("", "stat", "-c", "%a %U:%G", "/etc/rollback.conf"); got != "640 nobody:nobody\n" {
		t.Errorf("after rollback the file is %q", got)
	}
}
