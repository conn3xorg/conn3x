// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ruby

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fixtures are the cookbook and role .rb files under testdata. They're
// written by hand for these tests; none is copied from a published
// cookbook. ripper.rb is the oracle oracle_test.go runs, not a fixture.
func fixtures(t testing.TB) map[string]string {
	out := map[string]string{}
	err := filepath.WalkDir("testdata", func(path string, d os.DirEntry, err error) error {
		if err != nil || !strings.HasSuffix(path, ".rb") || filepath.Base(path) == "ripper.rb" {
			return err
		}
		b, err := os.ReadFile(path)
		out[filepath.ToSlash(path)] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestFixtures reads each fixture and checks what it refuses: nothing in
// the nginx cookbook and role but the block guard, and in users.rb the
// local variable that puts the whole recipe up for review.
func TestFixtures(t *testing.T) {
	want := map[string]string{
		"testdata/cookbooks/nginx/metadata.rb":           "",
		"testdata/cookbooks/nginx/attributes/default.rb": "",
		"testdata/cookbooks/nginx/recipes/default.rb":    "",
		"testdata/cookbooks/nginx/recipes/repo.rb":       "19 only_if: passes only_if a { } block, which is Ruby the converter doesn't run\n",
		"testdata/roles/web.rb":                          "",
		"testdata/cookbooks/app/recipes/users.rb":        "file 2: assigns the local variable users\n",
	}
	got := fixtures(t)
	if len(got) != len(want) {
		t.Fatalf("read %d fixtures, want %d", len(got), len(want))
	}
	for path, src := range got {
		f := Read(src)
		var b strings.Builder
		for _, r := range f.Refused {
			fmt.Fprintf(&b, "file %d: %s\n", r.Line, r.Why)
		}
		var walk func([]Stmt)
		walk = func(ss []Stmt) {
			for _, s := range ss {
				if s.Kind == Refused {
					fmt.Fprintf(&b, "%d %s: %s\n", s.Line, s.Name, s.Why)
				}
				walk(s.Body)
				for _, br := range s.Branches {
					walk(br.Body)
				}
			}
		}
		walk(f.Stmts)
		if b.String() != want[path] {
			t.Errorf("%s refused:\n%s\nwant:\n%s", path, b.String(), want[path])
		}
	}
}

// FuzzRead checks what must hold for any file: Read returns, never
// panics, gives every statement and refusal a line in the file, and
// gives every refusal a reason. go test runs the seeds; go test -fuzz
// FuzzRead looks further.
func FuzzRead(f *testing.F) {
	for _, c := range readCases {
		f.Add(c.src)
	}
	for _, src := range fixtures(f) {
		f.Add(src)
	}
	f.Fuzz(func(t *testing.T, src string) {
		file := Read(src)
		lines := strings.Count(src, "\n") + 1
		for _, r := range file.Refused {
			if r.Line < 1 || r.Line > lines || r.Why == "" {
				t.Fatalf("refusal %+v in a %d-line file", r, lines)
			}
		}
		var walk func([]Stmt)
		walk = func(ss []Stmt) {
			for _, s := range ss {
				if s.Line < 1 || s.Line > lines || s.Kind == Refused && s.Why == "" {
					t.Fatalf("statement %+v in a %d-line file", s, lines)
				}
				walk(s.Body)
				for _, br := range s.Branches {
					walk(br.Body)
				}
			}
		}
		walk(file.Stmts)
	})
}
