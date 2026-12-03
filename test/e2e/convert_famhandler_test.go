// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// A handler restarting the service a set_fact defaults to the family's
// vars/ value restarts each host's own family's unit, then, once the caller
// sets the variable and the notifying step changes again, the caller's, as
// ansible-core 2.22.0 did in famhandler.ansible.json.
func TestConvertRoleHandlerFamilyDefault(t *testing.T) {
	_, here, _, _ := runtime.Caller(0)
	roles := filepath.Join(filepath.Dir(here), "..", "..", "internal", "conn3x", "convert", "ansible", "testdata", "role")
	b, err := os.ReadFile(filepath.Join(roles, "famhandler.ansible.json"))
	if err != nil {
		t.Fatal(err)
	}
	var golden struct {
		Cases map[string]struct{ Restarted []string }
	}
	if err := json.Unmarshal(b, &golden); err != nil {
		t.Fatal(err)
	}
	rh, deb := startHost(t, "rocky10"), startHost(t, "debian13")
	known := shareKey(t, rh, deb)

	w := newWorkdir(t, "convert_famhandler")
	if out, code := w.conn3x("convert", "ansible", "-role", filepath.Join(roles, "famhandler"), "-out", "circuit-famhandler"); code != 0 || !strings.Contains(out, "Converted all 4 tasks.") {
		t.Fatalf("convert exited %d:\n%s", code, out)
	}
	vars := struct{ RHPort, DebPort, Key, KnownHosts, Daemon string }{rh.port, deb.port, rh.keyFile, known, ""}
	active := func(h *host) string {
		return strings.TrimSpace(h.exec("", "sh", "-c", "for u in fh-caller fh-deb fh-rh; do systemctl is-active -q $u && echo $u; done; true"))
	}
	apply := func(c string) {
		t.Helper()
		w.writeAs("main.tf", vars)
		w.mustConn3x("apply", "-auto-approve", "-no-color")
		for h, family := range map[*host]string{rh: "RedHat", deb: "Debian"} {
			// A unit restarted before stays active.
			units := slices.Clone(golden.Cases[family+"/unset"].Restarted)
			if c == "caller" {
				units = append(units, golden.Cases[family+"/caller"].Restarted...)
			}
			slices.Sort(units)
			if got, want := active(h), strings.Join(units, "\n"); got != want {
				t.Errorf("%s/%s: active units %q, want %q", family, c, got, want)
			}
		}
		if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
			t.Fatalf("plan after apply:\n%s", out)
		}
	}

	w.writeAs("main.tf", vars)
	w.mustConn3x("init", "-no-color")
	apply("unset")

	// The step changes again only when its file does.
	for _, h := range []*host{rh, deb} {
		h.exec("", "rm", "/etc/systemd/system/famhandler.conf")
	}
	vars.Daemon = "fh-caller"
	apply("caller")
}
