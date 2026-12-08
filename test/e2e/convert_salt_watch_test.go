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

// watch.written, converted, restarts, reloads and runs on Rocky Linux 10
// what Salt 3008.6 did in watch.salt.json, with three systemd units that log
// what changes their state as salt.gen.py's sysvinit services do. The
// circuit's first apply is on a host Salt already set up, and the host is
// changed before each apply after it as salt.gen.py changed its own. Two
// differences are the converter's notes: that first apply acts as if
// every file changed, and an apply that starts c3x-a while a.conf changed
// restarts it once more, where Salt skips mod_watch.
func TestConvertSaltWatch(t *testing.T) {
	_, here, _, _ := runtime.Caller(0)
	td := filepath.Join(filepath.Dir(here), "..", "..", "internal", "conn3x", "convert", "salt", "testdata")
	b, err := os.ReadFile(filepath.Join(td, "watch.salt.json"))
	if err != nil {
		t.Fatal(err)
	}
	var applies []struct {
		Name string
		Log  []string
	}
	if err := json.Unmarshal(b, &applies); err != nil {
		t.Fatal(err)
	}
	salt := map[string][]string{}
	for _, a := range applies {
		salt[a.Name] = a.Log
	}

	if len(salt["stopped"]) == 0 || salt["stopped"][0] != "c3x-a start" || len(salt["drift"]) == 0 {
		t.Fatalf("watch.salt.json isn't the record this test reads: %q", salt)
	}

	h := startHost(t, "rocky10")
	w := newWorkdir(t, "convert_salt_watch")
	if out, code := w.conn3x("convert", "salt", "-sls", "watch.written", "-out", "watch.tf", filepath.Join(td, "tree")); code != 0 || !strings.Contains(out, "Converted all 8 states.") {
		t.Fatalf("convert exited %d:\n%s", code, out)
	}
	tf, err := os.ReadFile(filepath.Join(w.dir, "watch.tf"))
	if err != nil {
		t.Fatal(err)
	}
	// The test host listens on a mapped port with its own known_hosts.
	patched := strings.Replace(string(tf), "private_key_file = var.ssh_private_key_file",
		fmt.Sprintf("private_key_file = var.ssh_private_key_file\n    port = %s\n    known_hosts_file = %q", h.port, h.knownHosts), 1)
	if err := os.WriteFile(filepath.Join(w.dir, "watch.tf"), []byte(patched), 0o644); err != nil {
		t.Fatal(err)
	}
	w.writeAs("terraform.tfvars", struct{ Key string }{h.keyFile})

	const dir = "/tmp/conn3x-salt-watch"
	for _, n := range []string{"c3x-a", "c3x-b", "c3x-c"} {
		h.exec(`[Service]
ExecStartPre=/bin/sh -c 'echo "%N start" >> `+dir+`/log'
ExecStart=/bin/sleep infinity
ExecStopPost=/bin/sh -c 'echo "%N stop" >> `+dir+`/log'
ExecReload=/bin/sh -c 'echo "%N reload" >> `+dir+`/log'
`, "sh", "-c", "cat > /etc/systemd/system/"+n+".service")
	}
	// What Salt's first apply left.
	h.exec("", "sh", "-c", "systemctl daemon-reload && mkdir -p "+dir+" && cd "+dir+
		" && printf 'a\\n' > a.conf && printf 'b\\n' > b.conf && printf 'c\\n' > c.conf && touch made && systemctl start c3x-a c3x-b c3x-c")
	sh := func(script string) { h.exec("", "sh", "-c", "cd "+dir+" && "+script) }
	drift := func(fs ...string) string {
		var out []string
		for _, f := range fs {
			out = append(out, "echo drifted > "+f)
		}
		return strings.Join(out, " && ")
	}
	w.mustConn3x("init", "-no-color")

	for _, step := range []struct {
		name, before string
		want         []string
	}{
		// Salt changed nothing here; the circuit's steps are all new.
		{"managed", "true", salt["drift"]},
		{"again", "true", salt["again"]},
		{"drift", drift("a.conf", "b.conf", "c.conf"), salt["drift"]},
		// The service step starts c3x-a, and the handler restarts it.
		{"stopped", "systemctl stop c3x-a && " + drift("a.conf"), slices.Insert(slices.Clone(salt["stopped"]), 1, "c3x-a stop", "c3x-a start")},
		{"skip", "touch skip && rm made", salt["skip"]},
		{"halt", "rm skip && touch halt", salt["halt"]},
		{"go", "rm halt", salt["go"]},
	} {
		sh(step.before + " && : > log")
		w.mustConn3x("apply", "-auto-approve", "-no-color")
		var got []string
		if out := strings.TrimSpace(h.exec("", "cat", dir+"/log")); out != "" {
			got = strings.Split(out, "\n")
		}
		if strings.Join(got, "|") != strings.Join(step.want, "|") {
			t.Fatalf("%s: the units and commands logged %q, want %q", step.name, got, step.want)
		}
		if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
			t.Fatalf("plan after %s:\n%s", step.name, out)
		}
	}
}
