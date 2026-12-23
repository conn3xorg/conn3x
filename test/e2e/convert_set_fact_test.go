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

// A role's set_facts become locals the steps after them read per host: on
// a Rocky Linux 10 host and an Ubuntu host together, the step before the
// set_fact reads the role default on both, the one after it the set_fact's
// value where its when held. Each family's tool, written in a line, is
// withheld, so its file isn't written. The next plan is empty.
func TestConvertRoleSetFact(t *testing.T) {
	_, here, _, _ := runtime.Caller(0)
	role := filepath.Join(filepath.Dir(here), "..", "..", "internal", "conn3x", "convert", "ansible", "testdata", "role", "setfact")
	rh, deb := startHost(t, "rocky10"), startHost(t, "ubuntu2404")
	known := shareKey(t, rh, deb)

	w := newWorkdir(t, "convert_set_fact")
	out, _ := w.conn3x("convert", "ansible", "-role", role, "-out", "circuit-setfact")
	// The tool is written in a line, free text, so convert withholds it, and
	// its set_facts and lines stay for review (#2220).
	if !strings.Contains(out, "Converted 3 tasks. 4 things need you") {
		t.Fatalf("convert:\n%s", out)
	}
	w.writeAs("main.tf", struct{ RHPort, DebPort, Key, KnownHosts string }{rh.port, deb.port, rh.keyFile, known})
	w.mustConn3x("init", "-no-color")
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	check := "for p in /etc/setfact-default /etc/setfact-default-after /srv/setfact-redhat10-after; do test -d $p && echo $p; done; test -e /etc/setfact-tool && echo tool; true"
	if got := rh.exec("", "sh", "-c", check); got != "/etc/setfact-default\n/srv/setfact-redhat10-after\n" {
		t.Errorf("rocky has %q, want the default before the set_fact and its value after", got)
	}
	if got := deb.exec("", "sh", "-c", check); got != "/etc/setfact-default\n/etc/setfact-default-after\n" {
		t.Errorf("ubuntu has %q, want the default before and after the set_fact, whose when it fails", got)
	}
	if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
		t.Fatalf("plan after apply:\n%s", out)
	}
}
