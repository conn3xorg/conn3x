// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package convert

import (
	"math/rand"
	"strconv"
	"testing"
	"time"
)

// walk is the name trying each in turn gives, the way the converters
// named things before Names: base, base_2 and on, the first free or
// holding v and not skipped.
func walk(have map[string]int, base string, v int, skip func(string) bool) string {
	name := base
	for i := 2; ; i++ {
		h, ok := have[name]
		if (!ok || h == v) && (skip == nil || !skip(name)) {
			have[name] = v
			return name
		}
		name = base + "_" + strconv.Itoa(i)
	}
}

// Names gives the name walk does, for bases that are each other's
// suffixed names, values seen again, and names skipped for a while, as a
// loop's variable is.
func TestNamesMatchWalk(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	bases := []string{"a", "a_2", "a_3", "b", "unnamed", "a_02", "a_2_2"}
	for run := range 200 {
		var n Names[int]
		have := map[string]int{}
		skipped := map[string]bool{}
		skip := func(s string) bool { return skipped[s] }
		for step := range 300 {
			if rng.Intn(10) == 0 {
				name := suffixed(bases[rng.Intn(len(bases))], 1+rng.Intn(4))
				skipped[name] = !skipped[name]
			}
			base, v := bases[rng.Intn(len(bases))], rng.Intn(12)
			want := walk(have, base, v, skip)
			if got := n.Name(base, v, skip); got != want {
				t.Fatalf("run %d step %d: Name(%s, %d) = %s, want %s", run, step, base, v, got, want)
			}
		}
	}
}

// Forty thousand values by one base take well under a second.
func TestNamesFast(t *testing.T) {
	var n Names[int]
	start := time.Now()
	for i := range 40_000 {
		if got := n.Name("unnamed", i, func(s string) bool { return s == "for" }); got != suffixed("unnamed", i+1) {
			t.Fatalf("%d: %s", i, got)
		}
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("took %s", d)
	}
}
