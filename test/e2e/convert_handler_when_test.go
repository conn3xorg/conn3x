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

// The geerlingguy.solr handler shape: a service restart with sleep and a
// when on a boolean role default. The handler whose default is true
// restarts its unit, the one whose default is false leaves its unit
// alone, and the daemon-reload=true handler has nothing to run.
func TestConvertRoleHandlerWhen(t *testing.T) {
	_, here, _, _ := runtime.Caller(0)
	role := filepath.Join(filepath.Dir(here), "..", "..", "internal", "conn3x", "convert", "ansible", "testdata", "role", "handlerwhen")
	h := startHost(t, "rocky10")

	w := newWorkdir(t, "convert_handler_when")
	out, _ := w.conn3x("convert", "ansible", "-role", role, "-out", "circuit-handlerwhen")
	if !strings.Contains(out, "Converted all 2 tasks.") {
		t.Fatalf("convert:\n%s", out)
	}
	w.writeAs("main.tf", struct{ Port, Key, KnownHosts string }{h.port, h.keyFile, h.knownHosts})
	w.mustConn3x("init", "-no-color")
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	state := func(unit string) string {
		return strings.TrimSpace(h.exec("", "sh", "-c", "systemctl is-active "+unit+" || true"))
	}
	if got := state("hw-on"); got != "active" {
		t.Errorf("hw-on is %q, want active: its handler's when is true", got)
	}
	if got := state("hw-off"); got != "inactive" {
		t.Errorf("hw-off is %q, want inactive: its handler's when is false", got)
	}
	if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
		t.Fatalf("plan after apply:\n%s", out)
	}
}
