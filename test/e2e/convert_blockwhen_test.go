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

// A block's when, on the family, the major version and role defaults, with
// a task's own when and a block inside, leaves on a Rocky Linux 10 host the
// files ansible-core 2.22.0 left for the same values, kept in
// testdata/role/blockwhen.ansible.json, for each case.
func TestConvertRoleBlockWhen(t *testing.T) {
	_, here, _, _ := runtime.Caller(0)
	roles := filepath.Join(filepath.Dir(here), "..", "..", "internal", "conn3x", "convert", "ansible", "testdata", "role")
	b, err := os.ReadFile(filepath.Join(roles, "blockwhen.ansible.json"))
	if err != nil {
		t.Fatal(err)
	}
	var golden struct {
		Cases map[string]struct {
			Vars  map[string]bool
			Files []string
		}
	}
	if err := json.Unmarshal(b, &golden); err != nil {
		t.Fatal(err)
	}
	h := startHost(t, "rocky10")
	type vars struct{ Port, Key, KnownHosts, Extra string }
	for _, name := range slices.Sorted(func(yield func(string) bool) {
		for k := range golden.Cases {
			if !yield(k) {
				return
			}
		}
	}) {
		c := golden.Cases[name]
		h.exec("", "rm", "-rf", "/tmp/blockwhen")
		w := newWorkdir(t, "convert_blockwhen")
		if out, _ := w.conn3x("convert", "ansible", "-role", filepath.Join(roles, "blockwhen"), "-out", "circuit-blockwhen"); !strings.Contains(out, "Converted all 7 tasks.") {
			t.Fatalf("convert:\n%s", out)
		}
		var extra strings.Builder
		for _, k := range slices.Sorted(func(yield func(string) bool) {
			for k := range c.Vars {
				if !yield(k) {
					return
				}
			}
		}) {
			fmt.Fprintf(&extra, "  %s = %t\n", k, c.Vars[k])
		}
		w.write(vars{h.port, h.keyFile, h.knownHosts, extra.String()})
		w.mustConn3x("init", "-no-color")
		w.mustConn3x("apply", "-auto-approve", "-no-color")
		want := strings.Join(c.Files, "\n") + "\n"
		if got := h.exec("", "sh", "-c", "ls /tmp/blockwhen"); got != want {
			t.Errorf("case %s: the host has\n%sAnsible left\n%s", name, got, want)
		}
		if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
			t.Fatalf("case %s: plan after apply:\n%s", name, out)
		}
	}
}
