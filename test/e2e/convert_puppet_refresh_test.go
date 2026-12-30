// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// Three classes of the Puppet refresh fixture, converted, restart, skip
// and run on Rocky Linux 10 what OpenVox 9.5.0 did in
// refresh.openvox.json, with systemd units that log their starts and
// stops as puppet.gen.sh's init scripts do, the host changed before each
// apply as puppet.gen.sh changed its own. The one difference is the
// converter's note: an apply that starts a service and changes what
// notifies it restarts it once more, where Puppet doesn't.
func TestConvertPuppetRefresh(t *testing.T) {
	_, here, _, _ := runtime.Caller(0)
	td := filepath.Join(filepath.Dir(here), "..", "..", "internal", "conn3x", "convert", "puppet", "testdata")
	b, err := os.ReadFile(filepath.Join(td, "refresh.openvox.json"))
	if err != nil {
		t.Fatal(err)
	}
	var ov map[string][]struct {
		Name, Before string
		Log          []string
	}
	if err := json.Unmarshal(b, &ov); err != nil {
		t.Fatal(err)
	}
	// The applies the note owns up to, with the restart they add after
	// the start.
	extra := map[string]bool{"basic/first": true, "basic/stopped": true}

	h := startHost(t, "rocky10")
	const dir = "/srv/conn3x-fixture"
	for _, n := range []string{"a", "b", "c"} {
		h.exec(`[Service]
ExecStartPre=/bin/sh -c 'echo "%N start" >> `+dir+`/log'
ExecStart=/bin/sleep infinity
ExecStopPost=/bin/sh -c 'echo "%N stop" >> `+dir+`/log'
`, "sh", "-c", "cat > /etc/systemd/system/"+n+".service")
	}
	h.exec("", "systemctl", "daemon-reload")
	for _, class := range []string{"basic", "stopped", "execs"} {
		runs := ov["refresh::"+class]
		if len(runs) == 0 {
			t.Fatalf("refresh.openvox.json has no runs of refresh::%s", class)
		}
		// Each class starts, as puppet.gen.sh's did, from no fixture
		// directory and its services stopped.
		h.exec("", "sh", "-c", "systemctl stop a b c; rm -rf "+dir+" && mkdir "+dir)
		w := newWorkdir(t, "convert_puppet_refresh")
		if out, code := w.conn3x("convert", "puppet", "-class", "refresh::"+class, "-out", "refresh.tf", filepath.Join(td, "refresh")); code != 0 {
			t.Fatalf("convert exited %d:\n%s", code, out)
		}
		tf, err := os.ReadFile(filepath.Join(w.dir, "refresh.tf"))
		if err != nil {
			t.Fatal(err)
		}
		// The test host listens on a mapped port with its own known_hosts.
		patched := strings.Replace(string(tf), "private_key_file = var.ssh_private_key_file",
			fmt.Sprintf("private_key_file = var.ssh_private_key_file\n    port = %s\n    known_hosts_file = %q", h.port, h.knownHosts), 1)
		if err := os.WriteFile(filepath.Join(w.dir, "refresh.tf"), []byte(patched), 0o644); err != nil {
			t.Fatal(err)
		}
		w.writeAs("terraform.tfvars", struct{ Class, Key string }{"refresh_" + class, h.keyFile})
		w.mustConn3x("init", "-no-color")
		for _, run := range runs {
			var before []string
			for _, cmd := range strings.Split(run.Before, ",") {
				ws := strings.Split(cmd, "_")
				for _, a := range ws[1:] {
					switch ws[0] {
					case "drift":
						before = append(before, "echo drifted > "+a)
					case "up":
						before = append(before, "systemctl start "+a)
					case "down":
						before = append(before, "systemctl stop "+a)
					case "touch", "rm":
						before = append(before, ws[0]+" "+a)
					}
				}
			}
			h.exec("", "sh", "-c", "cd "+dir+" && true "+strings.Join(append([]string{""}, before...), " && ")+" && : > log")
			want := run.Log
			if extra[class+"/"+run.Name] {
				want = slices.Insert(slices.Clone(want), 1, "a stop", "a start")
			}
			w.mustConn3x("apply", "-auto-approve", "-no-color")
			var got []string
			if out := strings.TrimSpace(h.exec("", "cat", dir+"/log")); out != "" {
				got = strings.Split(out, "\n")
			}
			if strings.Join(got, "|") != strings.Join(want, "|") {
				t.Fatalf("%s, %s: the units and commands logged %q, want %q", class, run.Name, got, want)
			}
			if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
				t.Fatalf("plan after %s, %s:\n%s", class, run.Name, out)
			}
		}
	}
}
