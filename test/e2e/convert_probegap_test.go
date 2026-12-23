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

// A probe reading a value a set_fact defaults to from vars files only some
// releases have, as geerlingguy.mysql's do (#1690): on a Rocky Linux 10
// host and a Debian 13 host, each with its release's file, the stat's
// probe reads and each host is left the stat's files ansible-core 2.22.0
// left for it, kept in testdata/role/probegap.ansible.json. An Ubuntu
// 24.04 host loads none of the files, so Ansible stopped on it before
// changing anything: its apply stops at plan on the probe's
// precondition, naming the host, and leaves it untouched. With the
// caller's path set, it runs as Ansible did with it.
func TestConvertRoleProbeDefaultMissing(t *testing.T) {
	_, here, _, _ := runtime.Caller(0)
	roles := filepath.Join(filepath.Dir(here), "..", "..", "internal", "conn3x", "convert", "ansible", "testdata", "role")
	b, err := os.ReadFile(filepath.Join(roles, "probegap.ansible.json"))
	if err != nil {
		t.Fatal(err)
	}
	var golden struct {
		Cases map[string]struct {
			Vars   map[string]string
			Files  []string
			Failed *struct{ Task string }
		}
	}
	if err := json.Unmarshal(b, &golden); err != nil {
		t.Fatal(err)
	}
	rh, deb, ub := startHost(t, "rocky10"), startHost(t, "debian13"), startHost(t, "ubuntu2404")
	known := shareKey(t, rh, deb, ub)

	w := newWorkdir(t, "convert_probegap")
	// The program's probe reads probegap_bin in a command line, free text,
	// so convert withholds it, and it and the steps that read its result
	// stay for review (#2220): the stat's probe is what's checked.
	if out, code := w.conn3x("convert", "ansible", "-role", filepath.Join(roles, "probegap"), "-out", "circuit-probegap"); code != 3 || !strings.Contains(out, "Converted 7 tasks. 3 things need you") {
		t.Fatalf("convert exited %d:\n%s", code, out)
	}
	stat := func(files []string) string {
		var out []string
		for _, f := range files {
			if !strings.HasPrefix(f, "run-") {
				out = append(out, f)
			}
		}
		return strings.Join(out, "\n") + "\n"
	}
	type hosts struct {
		RHPort, DebPort, UbPort, Key, KnownHosts string
		Vars                                     map[string]string
	}
	w.writeAs("main.tf", hosts{RHPort: rh.port, DebPort: deb.port, Key: rh.keyFile, KnownHosts: known})
	w.mustConn3x("init", "-no-color")
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	for h, c := range map[*host]string{rh: "RedHat-10", deb: "Debian-13"} {
		if got, want := h.exec("", "sh", "-c", "ls /tmp/probegap"), stat(golden.Cases[c].Files); got != want {
			t.Errorf("%s host has\n%sAnsible left\n%s", c, got, want)
		}
	}
	if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
		t.Fatalf("plan after apply:\n%s", out)
	}

	if golden.Cases["Debian-24"].Failed == nil {
		t.Fatal("Ansible didn't stop on Debian 24")
	}
	w.writeAs("main.tf", hosts{RHPort: rh.port, DebPort: deb.port, UbPort: ub.port, Key: rh.keyFile, KnownHosts: known})
	out, code := w.conn3x("apply", "-auto-approve", "-no-color")
	if flat := strings.Join(strings.Fields(out), " "); code == 0 || !strings.Contains(flat, "ub loads none of the role's vars files that set probegap_path, so Ansible would stop here too. Set var.probegap_path for it.") {
		t.Fatalf("apply with the Ubuntu host exited %d:\n%s", code, out)
	}
	if got := ub.exec("", "sh", "-c", "test -e /tmp/probegap && echo made || echo none"); got != "none\n" {
		t.Errorf("the stopped host's directory: %s", got)
	}

	// With the caller's path set, the stat's probe runs as Ansible's did;
	// the program, withheld, isn't the circuit's to set.
	c := golden.Cases["Debian-24-caller"]
	w.writeAs("main.tf", hosts{UbPort: ub.port, Key: rh.keyFile, KnownHosts: known, Vars: map[string]string{"probegap_path": c.Vars["probegap_path"]}})
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if got, want := ub.exec("", "sh", "-c", "ls /tmp/probegap"), stat(c.Files); got != want {
		t.Errorf("Ubuntu host with the caller's path has\n%sAnsible left\n%s", got, want)
	}
}
