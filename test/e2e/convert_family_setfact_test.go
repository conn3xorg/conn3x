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

// geerlingguy's "x: {{ __x }} when x is not defined", under an include's
// when: each family gets its vars file's value and list, a caller's value
// wins on both, and a second plan has nothing to do.
func TestConvertRoleFamilySetFact(t *testing.T) {
	_, here, _, _ := runtime.Caller(0)
	role := filepath.Join(filepath.Dir(here), "..", "..", "internal", "conn3x", "convert", "ansible", "testdata", "role", "famfact")
	rh, deb := startHost(t, "rocky10"), startHost(t, "debian13")
	known := shareKey(t, rh, deb)

	w := newWorkdir(t, "convert_family_setfact")
	if out, code := w.conn3x("convert", "ansible", "-role", role, "-out", "circuit-famfact"); code != 0 || !strings.Contains(out, "Converted all 5 tasks.") {
		t.Fatalf("convert exited %d:\n%s", code, out)
	}
	vars := struct {
		RHPort, DebPort, Key, KnownHosts string
		Caller                           bool
	}{rh.port, deb.port, rh.keyFile, known, false}
	state := func(h *host) string {
		return h.exec("", "sh", "-c", "cat /etc/famfact.conf; echo; ls -d /srv/famfact-* | sort")
	}
	apply := func(rhWant, debWant string) {
		t.Helper()
		w.writeAs("main.tf", vars)
		w.mustConn3x("apply", "-auto-approve", "-no-color")
		if got := state(rh); got != rhWant {
			t.Errorf("rocky has %q, want %q", got, rhWant)
		}
		if got := state(deb); got != debWant {
			t.Errorf("debian has %q, want %q", got, debWant)
		}
		if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
			t.Fatalf("plan after apply:\n%s", out)
		}
	}

	w.writeAs("main.tf", vars)
	w.mustConn3x("init", "-no-color")
	apply("50-famfact.conf\n/srv/famfact-rh\n", "20-famfact.conf\n/srv/famfact-deb-a\n/srv/famfact-deb-b\n")

	vars.Caller = true
	apply("99-caller.conf\n/srv/famfact-caller\n/srv/famfact-rh\n", "99-caller.conf\n/srv/famfact-caller\n/srv/famfact-deb-a\n/srv/famfact-deb-b\n")
}
