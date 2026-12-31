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

// The classes of the Puppet branches fixture, converted without -facts,
// write on Rocky Linux 10 and Debian 13 the files OpenVox 9.5.0 wrote
// there in facts-*.openvox.json: each step's when, read from the host's
// conn3x_host facts, holds where Puppet took the branch.
func TestConvertPuppetFacts(t *testing.T) {
	_, here, _, _ := runtime.Caller(0)
	td := filepath.Join(filepath.Dir(here), "..", "..", "internal", "conn3x", "convert", "puppet", "testdata")
	const dir = "/srv/conn3x-fixture"
	for image, record := range map[string]string{"rocky10": "facts-rocky", "debian13": "facts-debian"} {
		h := startHost(t, image)
		if strings.TrimSpace(h.exec("", "uname", "-m")) == "aarch64" {
			record += "-arm64"
		}
		b, err := os.ReadFile(filepath.Join(td, record+".openvox.json"))
		if err != nil {
			t.Fatal(err)
		}
		var ov struct {
			Branches map[string]struct{ Files map[string]string }
		}
		if err := json.Unmarshal(b, &ov); err != nil {
			t.Fatal(err)
		}
		for class, want := range ov.Branches {
			if class == "branches::values" || class == "branches::autoreq" || strings.HasPrefix(class, "branches::order_") {
				// The one reads facts as values, which only -facts settles;
				// the others are ordered by host, which stays for review.
				continue
			}
			h.exec("", "sh", "-c", "rm -rf "+dir+" && mkdir "+dir)
			w := newWorkdir(t, "convert_puppet_facts")
			if out, code := w.conn3x("convert", "puppet", "-class", class, "-out", "branches.tf", filepath.Join(td, "branches")); code != 0 {
				t.Fatalf("convert %s exited %d:\n%s", class, code, out)
			}
			tf, err := os.ReadFile(filepath.Join(w.dir, "branches.tf"))
			if err != nil {
				t.Fatal(err)
			}
			// The circuit and the facts both log in to the test host, on
			// its mapped port with its own known_hosts.
			patched := strings.ReplaceAll(string(tf), "private_key_file = var.ssh_private_key_file",
				fmt.Sprintf("private_key_file = var.ssh_private_key_file\n    port = %s\n    known_hosts_file = %q", h.port, h.knownHosts))
			if err := os.WriteFile(filepath.Join(w.dir, "branches.tf"), []byte(patched), 0o644); err != nil {
				t.Fatal(err)
			}
			w.writeAs("terraform.tfvars", struct{ Class, Key string }{strings.ReplaceAll(class, "::", "_"), h.keyFile})
			w.mustConn3x("init", "-no-color")
			w.mustConn3x("apply", "-auto-approve", "-no-color")
			got := map[string]string{}
			for _, f := range strings.Fields(h.exec("", "sh", "-c", "cd "+dir+" && ls")) {
				got[f] = h.exec("", "cat", dir+"/"+f)
			}
			if fmt.Sprint(got) != fmt.Sprint(want.Files) {
				t.Errorf("%s %s: the circuit wrote %v, OpenVox wrote %v", image, class, got, want.Files)
			}
		}
	}
}
