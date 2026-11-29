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
// Ansible: with nothing set, only the steps for an undefined site run, the
// marker takes the set_fact's default and the empty label writes nothing;
// once the caller sets the site, marker and label, the site step runs and
// the marker and label are the caller's. The task testing the role default
// undefined never runs.
func TestConvertRoleDefined(t *testing.T) {
	_, here, _, _ := runtime.Caller(0)
	role := filepath.Join(filepath.Dir(here), "..", "..", "internal", "conn3x", "convert", "ansible", "testdata", "role", "defined")
	h := startHost(t, "rocky10")
	w := newWorkdir(t, "convert_defined")
	if out, _ := w.conn3x("convert", "ansible", "-role", role, "-out", "circuit-defined"); !strings.Contains(out, "Converted all 6 tasks.") {
		t.Fatalf("convert:\n%s", out)
	}
	type vars struct {
		Port, Key, KnownHosts string
		Set                   bool
	}
	check := "for p in site nosite label never; do test -f /etc/defined-$p && echo $p; done; cat /etc/defined-marker"

	w.write(vars{h.port, h.keyFile, h.knownHosts, false})
	w.mustConn3x("init", "-no-color")
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := h.exec("", "sh", "-c", check); got != "nosite\nunset\n" {
		t.Fatalf("unset: host has %q, want only nosite and the set_fact's marker", got)
	}
	if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
		t.Fatalf("plan after apply:\n%s", out)
	}

	w.write(vars{h.port, h.keyFile, h.knownHosts, true})
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := h.exec("", "sh", "-c", check+"; cat /etc/defined-label"); got != "site\nnosite\nlabel\ncaller\nhi\n" {
		t.Fatalf("set: host has %q, want the site and label steps run, and the caller's marker", got)
	}
	if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
		t.Fatalf("plan after apply:\n%s", out)
	}
}
