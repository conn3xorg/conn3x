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

// geerlingguy.munin's set_fact, the caller's list if it set one, else the
// family's, leaves on a Rocky Linux 10 host the files ansible-core 2.22.0
// left for the RedHat family, kept in testdata/role/setfactdef.ansible.json:
// with the list unset, set, and set to an empty one.
func TestConvertRoleSetFactDefault(t *testing.T) {
	_, here, _, _ := runtime.Caller(0)
	roles := filepath.Join(filepath.Dir(here), "..", "..", "internal", "conn3x", "convert", "ansible", "testdata", "role")
	b, err := os.ReadFile(filepath.Join(roles, "setfactdef.ansible.json"))
	if err != nil {
		t.Fatal(err)
	}
	var golden struct {
		Cases map[string]struct {
			Family string
			Vars   map[string][]string
			Files  []string
		}
	}
	if err := json.Unmarshal(b, &golden); err != nil {
		t.Fatal(err)
	}
	h := startHost(t, "rocky10")
	type vars struct{ Port, Key, KnownHosts, Extra string }
	for _, name := range []string{"RedHat/unset", "RedHat/list", "RedHat/empty"} {
		c := golden.Cases[name]
		h.exec("", "rm", "-rf", "/tmp/setfactdef")
		w := newWorkdir(t, "convert_setfactdef")
		if out, _ := w.conn3x("convert", "ansible", "-role", filepath.Join(roles, "setfactdef"), "-out", "circuit-setfactdef"); !strings.Contains(out, "Converted all 4 tasks.") {
			t.Fatalf("convert:\n%s", out)
		}
		var extra strings.Builder
		for k, v := range c.Vars {
			raw, _ := json.Marshal(v)
			fmt.Fprintf(&extra, "  %s = %s\n", k, raw)
		}
		w.write(vars{h.port, h.keyFile, h.knownHosts, extra.String()})
		w.mustConn3x("init", "-no-color")
		w.mustConn3x("apply", "-auto-approve", "-no-color")
		got := strings.Fields(h.exec("", "sh", "-c", "ls /tmp/setfactdef"))
		if !slices.Equal(got, c.Files) && !(len(got) == 0 && len(c.Files) == 0) {
			t.Errorf("case %s: the host has %q, Ansible left %q", name, got, c.Files)
		}
		if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
			t.Fatalf("case %s: plan after apply:\n%s", name, out)
		}
	}
}
