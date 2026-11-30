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

// A role's command probe after a task that changes the host, with no
// failed_when, stops the run where it exits non-zero, as Ansible stops the
// play: the step after it doesn't run. The plan doesn't run it while the
// step before it has a change pending, so it doesn't fail on a host that
// step hasn't changed yet.
func TestConvertRoleLateProbeStops(t *testing.T) {
	_, here, _, _ := runtime.Caller(0)
	role := filepath.Join(filepath.Dir(here), "..", "..", "internal", "conn3x", "convert", "ansible", "testdata", "role", "probe_late_stop")
	h := startHost(t, "rocky10")
	w := newWorkdir(t, "convert_probe_late_stop")
	if out, code := w.conn3x("convert", "ansible", "-role", role, "-out", "circuit-probe-late-stop"); code != 0 || !strings.Contains(out, "Converted all 3 tasks.") {
		t.Fatalf("convert exited %d:\n%s", code, out)
	}
	type vars struct{ Port, Key, KnownHosts, Conf string }
	const stopped = "where Ansible would have stopped the play"
	read := func(p string) string { return h.exec("", "sh", "-c", "cat "+p+" 2>/dev/null || echo missing") }

	// The config the probe rejects: the plan waits for the apply to read
	// it, and the apply stops at the probe.
	w.write(vars{h.port, h.keyFile, h.knownHosts, "bad"})
	w.mustConn3x("init", "-no-color")
	if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, `data.conn3x_command.probe_late_stop__conf_ok["box"] will be read during apply`) {
		t.Fatalf("the probe after the config step doesn't wait for the apply:\n%s", out)
	}
	if out, code := w.conn3x("apply", "-auto-approve", "-no-color"); code == 0 || !strings.Contains(out, stopped) {
		t.Fatalf("apply exited %d, want a stop at the probe:\n%s", code, out)
	}
	if got := read("/etc/late-stop.conf"); got != "bad\n" {
		t.Fatalf("the step before the probe wrote %q", got)
	}
	if got := read("/etc/late-stop.after"); got != "missing\n" {
		t.Fatalf("the step after the failed probe ran: %q", got)
	}
	// Nothing before the probe is pending now, so it reads at plan and
	// stops there, as the play would.
	if out, code := w.conn3x("plan", "-no-color"); code == 0 || !strings.Contains(out, stopped) {
		t.Fatalf("plan on the rejected config exited %d:\n%s", code, out)
	}

	// A config the probe accepts: the apply runs to the end.
	w.write(vars{h.port, h.keyFile, h.knownHosts, "ok"})
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := read("/etc/late-stop.after"); got != "after\n" {
		t.Fatalf("the step after the probe wrote %q", got)
	}
	if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
		t.Fatalf("plan after apply:\n%s", out)
	}
}
