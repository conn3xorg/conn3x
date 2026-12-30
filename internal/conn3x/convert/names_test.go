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
	bases := []string{"a", "a_2", "a_3", "b", "unnamed", "a_02", "a_2_2", "a_10", "a_1"}
	for i := range 40 {
		// One value under many bases, as a hash's keys each printed, or
		// the same test in an if on each line, give.
		bases = append(bases, "h_k"+strconv.Itoa(i))
	}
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

// One value under each of sixty thousand bases, as a template that
// prints every key of a 49,000-key hash whose values are all the same,
// or that tests one default in an if on each of 40,000 lines, names
// them, takes well under a second, with names refused or not.
func TestNamesOneValueFast(t *testing.T) {
	for _, skip := range []func(string) bool{nil, func(s string) bool { return s == "for" }} {
		var n Names[string]
		start := time.Now()
		for i := range 60_000 {
			base := "if_" + strconv.Itoa(i)
			if got := n.Name(base, "!var.flag", skip); got != base {
				t.Fatalf("%d: %s", i, got)
			}
			if got := n.Name(base, "!var.flag", skip); got != base {
				t.Fatalf("%d again: %s", i, got)
			}
		}
		if d := time.Since(start); d > time.Second {
			t.Errorf("took %s", d)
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

// Lines counts on from where it last counted, and from the start again
// for a place before that.
func TestLines(t *testing.T) {
	src := "a\nb\nc\nd\n"
	var l Lines
	for _, c := range []struct{ i, want int }{{0, 1}, {3, 2}, {6, 4}, {6, 4}, {2, 2}, {7, 4}, {8, 5}} {
		if got := l.At(src, c.i); got != c.want {
			t.Errorf("At(%d) = %d, want %d", c.i, got, c.want)
		}
	}
}
