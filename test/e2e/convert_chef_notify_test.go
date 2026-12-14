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
	"strings"
	"testing"
)

// notify::default, converted, restarts, reloads and runs on Rocky Linux
// 10 what Cinc 19.4.46 did in notify.cinc.json, with three systemd units
// that log their starts, stops and reloads as chef.gen.sh's do. The
// circuit's first apply is on a host Chef already set up, and the host is
// changed before each apply after it as chef.gen.sh changed its own. Two
// differences are the converter's notes: that first apply acts as if
// every file changed, and when a resource fails, Chef still runs the
// restart a.conf queued, where Conn3x runs it on the next apply.
func TestConvertChefNotify(t *testing.T) {
	_, here, _, _ := runtime.Caller(0)
	td := filepath.Join(filepath.Dir(here), "..", "..", "internal", "conn3x", "convert", "chef", "testdata")
	b, err := os.ReadFile(filepath.Join(td, "notify.cinc.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rec struct {
		Applies []struct {
			Name string
			Run  struct {
				OK  bool
				Log []string
			}
		} `json:"notify::default"`
	}
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatal(err)
	}
	cinc := map[string][]string{}
	ok := map[string]bool{}
	for _, a := range rec.Applies {
		cinc[a.Name], ok[a.Name] = a.Run.Log, a.Run.OK
	}
	restartA := []string{"c3x-a stop", "c3x-a start"}
	if len(cinc["drift"]) == 0 || ok["halt"] || strings.Join(cinc["halt"], "|") != strings.Join(restartA, "|") || len(cinc["go"]) != 1 {
		t.Fatalf("notify.cinc.json isn't the record this test reads: %q", cinc)
	}

	h := startHost(t, "rocky10")
	w := newWorkdir(t, "convert_chef_notify")
	if out, code := w.conn3x("convert", "chef", "-recipe", "notify", "-out", "notify.tf", filepath.Join(td, "cookbooks", "notify")); code != 0 || !strings.Contains(out, "Converted all 8 resources.") {
		t.Fatalf("convert exited %d:\n%s", code, out)
	}
	tf, err := os.ReadFile(filepath.Join(w.dir, "notify.tf"))
	if err != nil {
		t.Fatal(err)
	}
	// The test host listens on a mapped port with its own known_hosts.
	patched := strings.Replace(string(tf), "private_key_file = var.ssh_private_key_file",
		fmt.Sprintf("private_key_file = var.ssh_private_key_file\n    port = %s\n    known_hosts_file = %q", h.port, h.knownHosts), 1)
	if err := os.WriteFile(filepath.Join(w.dir, "notify.tf"), []byte(patched), 0o644); err != nil {
		t.Fatal(err)
	}
	w.writeAs("terraform.tfvars", struct{ Key string }{h.keyFile})

	const dir = "/srv/c3x-notify"
	for _, n := range []string{"c3x-a", "c3x-b", "c3x-c"} {
		h.exec(`[Service]
ExecStartPre=/bin/sh -c 'echo "%N start" >> `+dir+`/log'
ExecStart=/bin/sleep infinity
ExecStopPost=/bin/sh -c 'echo "%N stop" >> `+dir+`/log'
ExecReload=/bin/sh -c 'echo "%N reload" >> `+dir+`/log'
`, "sh", "-c", "cat > /etc/systemd/system/"+n+".service")
	}
	// What Chef's first apply left.
	h.exec("", "sh", "-c", "systemctl daemon-reload && mkdir -p "+dir+" && cd "+dir+
		" && printf 'a\\n' > a.conf && printf 'b\\n' > b.conf && printf 'c\\n' > c.conf && touch made && systemctl start c3x-a c3x-b c3x-c")
	w.mustConn3x("init", "-no-color")

	for _, step := range []struct {
		name, change string
		want         []string
		fails        bool
	}{
		// Chef changed nothing here; the circuit's steps are all new.
		{"managed", "true", cinc["drift"], false},
		{"again", "true", cinc["again"], false},
		{"drift", "for f in a.conf b.conf c.conf; do echo drifted > $f; done", cinc["drift"], false},
		// The flush reloads c3x-b before after runs, as Chef does.
		{"immediate", "echo drifted > b.conf && rm made", cinc["immediate"], false},
		// The service step starts c3x-a, and the handler restarts it.
		{"stopped", "systemctl stop c3x-a && echo drifted > a.conf", cinc["stopped"], false},
		// after fails: Chef restarts c3x-a all the same, Conn3x on the
		// next apply.
		{"halt", "touch halt && rm made && echo drifted > a.conf", nil, true},
		{"go", "rm halt", append(append([]string{}, cinc["go"]...), restartA...), false},
	} {
		h.exec("", "sh", "-c", "cd "+dir+" && "+step.change+" && : > log")
		if out, code := w.conn3x("apply", "-auto-approve", "-no-color"); (code != 0) != step.fails {
			t.Fatalf("%s: apply exited %d:\n%s", step.name, code, out)
		}
		var got []string
		if out := strings.TrimSpace(h.exec("", "cat", dir+"/log")); out != "" {
			got = strings.Split(out, "\n")
		}
		if strings.Join(got, "|") != strings.Join(step.want, "|") {
			t.Fatalf("%s: the units and commands logged %q, want %q", step.name, got, step.want)
		}
		if step.fails {
			continue
		}
		if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
			t.Fatalf("plan after %s:\n%s", step.name, out)
		}
	}
}
