// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package pp

import (
	"strings"
	"testing"
)

// FuzzRead checks what must hold for any file: Read returns, never
// panics, gives every statement, value and refusal a line in the file,
// gives every refusal a reason and the file's name, and lists in
// File.Refused every refusal it leaves in place. go test runs the seeds;
// go test -fuzz FuzzRead looks further.
func FuzzRead(f *testing.F) {
	for _, c := range readCases {
		f.Add(c.src)
	}
	f.Fuzz(func(t *testing.T, src string) {
		file := Read("f.pp", src)
		lines := strings.Count(src, "\n") + 1
		line := func(what string, n int) {
			if n < 1 || n > lines {
				t.Fatalf("%s on line %d of a %d-line file", what, n, lines)
			}
		}
		for _, r := range file.Refused {
			line("refusal", r.Line)
			if r.Why == "" || r.File != "f.pp" {
				t.Fatalf("refusal %+v", r)
			}
		}
		inPlace := 0
		var val func(Value)
		val = func(v Value) {
			line("value", v.Line)
			for _, vs := range [][]Value{v.Items, v.Keys, v.Path, v.Parts} {
				for _, it := range vs {
					val(it)
				}
			}
			if v.Of != nil {
				val(*v.Of)
			}
		}
		var walk func([]Stmt)
		walk = func(ss []Stmt) {
			for _, s := range ss {
				line("statement", s.Line)
				if s.Kind == Unknown {
					inPlace++
					if s.Why == "" {
						t.Fatalf("unknown statement with no reason on line %d", s.Line)
					}
				}
				inPlace += len(s.Refused)
				for _, b := range s.Bodies {
					inPlace += len(b.Refused)
					if s.Kind == Resource {
						val(b.Title)
					}
					for _, a := range b.Attrs {
						val(a.Value)
					}
				}
				for _, p := range s.Params {
					if p.Type != nil {
						val(*p.Type)
					}
					if p.Default != nil {
						val(*p.Default)
					}
				}
				for _, vs := range [][]Value{s.Args, s.Names} {
					for _, v := range vs {
						val(v)
					}
				}
				if s.Kind == Assign || s.Kind == Case || s.Kind == Ref {
					val(s.Value)
				}
				walk(s.Body)
				walk(s.Chain)
				for _, br := range s.Branches {
					if br.Cond != nil {
						val(*br.Cond)
					}
					for _, m := range br.Matches {
						val(m)
					}
					walk(br.Body)
				}
			}
		}
		walk(file.Stmts)
		if file.Stmts != nil && len(file.Refused) <= maxRefusals && inPlace != len(file.Refused) {
			t.Fatalf("%d refusals in place, %d listed", inPlace, len(file.Refused))
		}
	})
}
