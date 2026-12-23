// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// A join on a list default in a lineinfile line, as geerlingguy.security
// writes AllowUsers and AllowGroups, leaves on a Rocky Linux 10 host the
// files ansible-core 2.22.0 left for the same values, kept in
// testdata/role/join.ansible.json, for each case.
func TestConvertRoleJoin(t *testing.T) {
	_, here, _, _ := runtime.Caller(0)
	roles := filepath.Join(filepath.Dir(here), "..", "..", "internal", "conn3x", "convert", "ansible", "testdata", "role")
	b, err := os.ReadFile(filepath.Join(roles, "join.ansible.json"))
	if err != nil {
		t.Fatal(err)
	}
	var golden struct {
		Cases map[string]struct {
			Vars  map[string][]string
			Files map[string]string
		}
	}
	if err := json.Unmarshal(b, &golden); err != nil {
		t.Fatal(err)
	}
	h := startHost(t, "rocky10")
	type vars struct{ Port, Key, KnownHosts, Extra string }
	// A caller's text is data: ${ and %{ in it are escaped for HCL.
	hclText := strings.NewReplacer("${", "$${", "%{", "%%{")
	for _, name := range slices.Sorted(maps.Keys(golden.Cases)) {
		c := golden.Cases[name]
		h.exec("", "rm", "-rf", "/tmp/join")
		w := newWorkdir(t, "convert_join")
		if out, _ := w.conn3x("convert", "ansible", "-role", filepath.Join(roles, "join"), "-out", "circuit-join"); !strings.Contains(out, "Converted all 6 tasks.") {
			t.Fatalf("convert:\n%s", out)
		}
		var extra strings.Builder
		for _, k := range slices.Sorted(maps.Keys(c.Vars)) {
			v, _ := json.Marshal(c.Vars[k])
			fmt.Fprintf(&extra, "  %s = %s\n", k, hclText.Replace(string(v)))
		}
		set := map[string]bool{}
		for k := range c.Vars {
			set[k] = true
		}
		extra.WriteString(withheld(t, filepath.Join(roles, "join"), filepath.Join(w.dir, "circuit-join"), set))
		w.write(vars{h.port, h.keyFile, h.knownHosts, extra.String()})
		w.mustConn3x("init", "-no-color")
		w.mustConn3x("apply", "-auto-approve", "-no-color")
		if got, want := h.exec("", "ls", "/tmp/join"), strings.Join(slices.Sorted(maps.Keys(c.Files)), "\n")+"\n"; got != want {
			t.Errorf("case %s: the host has\n%sAnsible left\n%s", name, got, want)
		}
		for f, want := range c.Files {
			if got := h.exec("", "cat", "/tmp/join/"+f); got != want {
				t.Errorf("case %s, %s: the host has\n%q\nAnsible left\n%q", name, f, got, want)
			}
		}
		if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
			t.Fatalf("case %s: plan after apply:\n%s", name, out)
		}
	}
}
