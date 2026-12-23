// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A probe that reads a path from vars/<family>.yml, a stat before any
// change, tests each host's own family's path: on
// a Rocky Linux 10 host and a Debian 13 host together, each is left the
// files ansible-core 2.22.0 left for its family, kept in
// testdata/role/probefam.ansible.json, and the next plan is clean.
func TestConvertRoleProbeFamilyValue(t *testing.T) {
	_, here, _, _ := runtime.Caller(0)
	roles := filepath.Join(filepath.Dir(here), "..", "..", "internal", "conn3x", "convert", "ansible", "testdata", "role")
	b, err := os.ReadFile(filepath.Join(roles, "probefam.ansible.json"))
	if err != nil {
		t.Fatal(err)
	}
	var golden struct{ Families map[string][]string }
	if err := json.Unmarshal(b, &golden); err != nil {
		t.Fatal(err)
	}
	rh, deb := startHost(t, "rocky10"), startHost(t, "debian13")
	known := shareKey(t, rh, deb)

	w := newWorkdir(t, "convert_probefam")
	if out, code := w.conn3x("convert", "ansible", "-role", filepath.Join(roles, "probefam"), "-out", "circuit-probefam"); code != 3 || !strings.Contains(out, "Converted 5 tasks. 3 things need you") {
		t.Fatalf("convert exited %d:\n%s", code, out)
	}
	w.writeAs("main.tf", struct{ RHPort, DebPort, Key, KnownHosts string }{rh.port, deb.port, rh.keyFile, known})
	w.mustConn3x("init", "-no-color")
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	for h, family := range map[*host]string{rh: "RedHat", deb: "Debian"} {
		// The command reads its path in a command line, free text, so
		// convert withholds it, and it and the steps that read its result
		// stay for review (#2220): only the stat's files are compared.
		var stat []string
		for _, f := range golden.Families[family] {
			if strings.HasPrefix(f, "stat-") {
				stat = append(stat, f)
			}
		}
		want := strings.Join(stat, "\n") + "\n"
		if got := h.exec("", "sh", "-c", "ls /tmp/probefam"); got != want {
			t.Errorf("%s host has\n%sAnsible left\n%s", family, got, want)
		}
	}
	if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
		t.Fatalf("plan after apply:\n%s", out)
	}
}
