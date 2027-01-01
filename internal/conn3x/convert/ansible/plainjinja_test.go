// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"
)

// plainJinjaOld is plainJinja as it was before #2405, which removed each
// part from the text with strings.Replace: quadratic in the parts. The new
// one must give the same answer for every input.
func plainJinjaOld(s string) bool {
	if !strings.ContainsAny(s, "{}") {
		return true
	}
	rest := s
	for _, p := range jinjaPart.FindAllString(s, -1) {
		if !plainExpr.MatchString(p) || varsSelf.MatchString(p) || aggregateRead(p) {
			return false
		}
		rest = strings.Replace(rest, p, "", 1)
	}
	return !strings.ContainsAny(rest, "{}")
}

var plainJinjaCases = []string{
	"", "x", "{", "}", "{}", "{{", "}}", "{{}}", "{{ }}", "{{a}}", "{{ a }}",
	"{{ a }}{{ b }}", "x{{ a }}y{{ b }}z", "{{ a }}}", "{{{ a }}", "{ {{ a }}",
	"{{ a }} }", "{{ a }}{", "}{{ a }}", "{{ a }}{{ a }}", "{{ a }}x{{ a }}",
	"{{ a }}{{ a }}{{ b }}{", "{{ a }}{{ {{ a }}", "{{ a }}{ {{ a }}}",
	"{{ a {{ b }} }}", "{{ a }}{{ b", "{{ a }}}}", "{{{{ a }}}}",
	"{% if a %}{{ a }}{% endif %}", "{{ a }}{% x %}", "{# c #}", "{{ a }}{# c #}",
	"{{ a | default(omit) }}", "{{ pw | password_hash('sha512') }}",
	"{{ a | lower }}/{{ b | upper }}", "{{ a | fileglob }}", "{{ a | default('{') }}",
	"{{ a['k'] }}", "{{ a.b.c }}", "{{ vars.vars }}", "{{ vars['x'] }}",
	"{{ hostvars }}", "{{ hostvars['h'].x }}", "{{ lookup('env', 'X') }}",
	"{{- a -}}", " {{ a }} ", "{{ a }}\n{{ b }}", "{{ a\n}}", "{{ é }}", "é{{ a }}é",
	"{{ a }}\xff", "\xff{\xfe}", "{{ a }}\xff{{ b }}", "{{ a }}{%", "{%{{ a }}%}",
	"{{ a }}{{ b }}" + strings.Repeat("{{ c }}", 50) + "}",
}

func TestPlainJinjaMatchesOld(t *testing.T) {
	for _, s := range plainJinjaCases {
		if got, want := plainJinja(s), plainJinjaOld(s); got != want {
			t.Errorf("plainJinja(%q) = %v, want %v", s, got, want)
		}
	}
	// Every string of up to five of these pieces, which random bytes
	// seldom build: plain parts, repeated, split and stray braces.
	pieces := []string{"{{ a }}", "{{ b }}", "{", "}", "{{", "}}", "{%", "%}", "x", "{{ a | lower }}", "{{ vars.vars }}", "\xff"}
	var walk func(s string, n int)
	walk = func(s string, n int) {
		if got, want := plainJinja(s), plainJinjaOld(s); got != want {
			t.Fatalf("plainJinja(%q) = %v, want %v", s, got, want)
		}
		if n < 5 {
			for _, p := range pieces {
				walk(s+p, n+1)
			}
		}
	}
	walk("", 0)
}

func FuzzPlainJinja(f *testing.F) {
	for _, s := range plainJinjaCases {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if got, want := plainJinja(s), plainJinjaOld(s); got != want {
			t.Errorf("plainJinja(%q) = %v, want %v", s, got, want)
		}
	})
}

// A path written out by hand with 20,000 references converts in bounded
// time: the secret scan reads its parts once, not the text once a part
// (#2405: 20,000 took 19 to 24 s).
func TestPlainJinjaManyRefs(t *testing.T) {
	refs := make([]string, 20000)
	for i := range refs {
		refs[i] = fmt.Sprintf("{{ a%d }}", i)
	}
	s := "/" + strings.Join(refs, "/")
	// A copy of the text once a part, as #2405 made, allocates gigabytes;
	// a linear read takes about 30 ms, the time a loose backstop.
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	start := time.Now()
	if !plainJinja(s) {
		t.Errorf("20,000 references: not plain")
	}
	took := time.Since(start)
	runtime.ReadMemStats(&after)
	if !slowInstrumented() && took > 2*time.Second {
		t.Errorf("20,000 references: took %v", took)
	}
	if mb := (after.TotalAlloc - before.TotalAlloc) >> 20; !slowInstrumented() && mb > 64 {
		t.Errorf("20,000 references: allocated %d MB", mb)
	}
	if _, took := filledIn(t, map[string]string{"tasks/main.yml": "- file: {path: \"" + s + "\", state: directory}\n"}); !slowInstrumented() && took > 20*time.Second {
		t.Errorf("20,000 references in a task: took %v", took)
	}
}
