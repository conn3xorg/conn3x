// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// sreadKeyOld is the key treeSignals built before #2409, with a += per
// check: quadratic in the checks. The new one must give the same key.
func sreadKeyOld(r argRead, mod, k string) string {
	key := mod + "\x00" + k
	for _, c := range r.checks {
		key += fmt.Sprintf("\x00%+v", c)
	}
	key += "\x00\x00" + strings.Join(r.seeds, "\x00")
	return key
}

func TestSreadKeyMatchesOld(t *testing.T) {
	names := []string{"", "a", "a.b", "a\x00b", "é", "{{ x }}", "a b"}
	var checks []nameCheck
	for i, n := range names {
		for m := range 16 {
			checks = append(checks, nameCheck{name: n + fmt.Sprint(i), listOK: m&1 != 0, rootOnly: m&2 != 0, exact: m&4 != 0})
			if m&8 != 0 {
				checks = append(checks, nameCheck{name: n})
			}
		}
	}
	seedSets := [][]string{nil, {}, {""}, {"a"}, {"a", "b"}, {"", ""}, {"a\x00", "b"}}
	mods := []string{"", "file", "ansible.builtin.file", "a\x00b"}
	keys := []string{"", "path", "owner\x00"}
	for _, mod := range mods {
		for _, k := range keys {
			for _, seeds := range seedSets {
				for n := 0; n <= len(checks); n += 7 {
					r := argRead{checks: checks[:n], seeds: seeds}
					if got, want := sreadKey(r, mod, k), sreadKeyOld(r, mod, k); got != want {
						t.Fatalf("sreadKey(%+v, %q, %q) = %q, want %q", r, mod, k, got, want)
					}
				}
			}
		}
	}
}

// A file task whose path reads 20,000 defaults: treeSignals builds each
// read's key in one buffer, not a copy a check (#2409: about 20 GB and
// most of the 6 s convert took).
func TestTreeSignalsManyRefs(t *testing.T) {
	if raceOn {
		t.Skip("timed; the race detector slows it")
	}
	dir := t.TempDir()
	var defaults, path strings.Builder
	for i := range 20000 {
		fmt.Fprintf(&defaults, "a%d: x%d\n", i, i)
		fmt.Fprintf(&path, "/{{ a%d }}", i)
	}
	files := map[string]string{
		"defaults/main.yml": defaults.String(),
		"tasks/main.yml":    "- file: {path: \"" + path.String() + "\", state: directory}\n",
	}
	for p, src := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, p), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	start := time.Now()
	treeSignals(root)
	took := time.Since(start)
	runtime.ReadMemStats(&after)
	if !slowInstrumented() && took > 3*time.Second {
		t.Errorf("20,000 references: treeSignals took %v", took)
	}
	if mb := (after.TotalAlloc - before.TotalAlloc) >> 20; !slowInstrumented() && mb > 1000 {
		t.Errorf("20,000 references: treeSignals allocated %d MB", mb)
	}
}
