// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// A file path that reads a set_fact chain, each link naming a default and
// every later link, holds thousands of references to the default. Each
// one filled in the whole path before it again to see whether the path is
// absolute, so the time grew with the square of the path (#2399: 16 links
// took 25 s, 18 over 120 s).
func TestPathRefPrefixLinear(t *testing.T) {
	const n = 16
	var tasks strings.Builder
	for i := n; i >= 1; i-- {
		fmt.Fprintf(&tasks, "- set_fact:\n    d%d: \"{{ base }}", i)
		for j := i + 1; j <= n; j++ {
			fmt.Fprintf(&tasks, "/{{ d%d }}", j)
		}
		tasks.WriteString("\"\n")
	}
	tasks.WriteString("- file: {path: \"/{{ d3 }}\", state: directory}\n")
	res, took := filledIn(t, map[string]string{"defaults/main.yml": "base: srv\n", "tasks/main.yml": tasks.String()})
	if !slowInstrumented() && took > 2*time.Second {
		t.Errorf("%d links: took %v", n, took)
	}
	if res.Converted != n-1 || len(res.Review) != 2 || !strings.Contains(res.Review[1].Reason, `path refers to "d11"`) {
		t.Errorf("%d converted, review %+v", res.Converted, res.Review)
	}
}

// filledAbs reads a prefix as filling in the known variables does.
func TestFilledAbs(t *testing.T) {
	in := &input{vars: map[string]string{"root": "/srv", "rel": "srv", "empty": ""}}
	for prefix, want := range map[string]bool{
		"/":                         true,
		"srv/":                      false,
		"{{ root }}/":               true,
		"{{rel}}/":                  false,
		"{{ empty }}/x/":            true,
		"{{ empty }}{{ empty }}x/":  false,
		"{{ empty }}{{ root }}":     true,
		"{{ empty }}":               false,
		"{{ other }}/":              false,
		"{{ empty }}{{ other }}/":   false,
		"{ {{ root }}":              false,
		"{{ root | lower }}/":       false,
		"{{ empty }}{{ root | x }}": false,
	} {
		// What pathRef did before: fill in the whole prefix.
		filled := jinja.ReplaceAllStringFunc(prefix, func(m string) string {
			if v, ok := in.vars[jinja.FindStringSubmatch(m)[1]]; ok {
				return v
			}
			return m
		})
		if got := in.filledAbs(prefix); got != want || got != strings.HasPrefix(filled, "/") {
			t.Errorf("filledAbs(%q) = %v, want %v", prefix, got, want)
		}
	}
}

// A path that a fact fills in to 10,000 references to a default no path
// can hold fails on the first; each later one quoted the whole path again
// in a reason fail drops, so the time grew with the square of them
// (#2402: 15 s).
func TestPathRefManyRefs(t *testing.T) {
	if raceOn {
		t.Skip("timing under the race detector")
	}
	var tasks strings.Builder
	tasks.WriteString("- set_fact:\n    d5: \"{{ base }}\"\n")
	for i := 4; i >= 1; i-- {
		fmt.Fprintf(&tasks, "- set_fact:\n    d%d: \"%s\"\n", i, strings.Repeat(fmt.Sprintf("/{{ d%d }}", i+1), 10))
	}
	tasks.WriteString("- file: {path: \"{{ d1 }}\", state: directory}\n")
	res, took := filledIn(t, map[string]string{"defaults/main.yml": "base: srv$x\n", "tasks/main.yml": tasks.String()})
	if !slowInstrumented() && took > 3*time.Second {
		t.Errorf("10,000 references: took %v", took)
	}
	if res.Converted != 5 || len(res.Review) != 1 || res.Review[0].Line != 11 {
		t.Errorf("%d converted, review %+v", res.Converted, res.Review)
	}
}
