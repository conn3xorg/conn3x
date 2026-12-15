// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ruby

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// The reader must read a file exactly as Ruby does, or refuse it: never a
// call hidden, as Ruby reads it, in a string, a comment or past __END__,
// and never a value Ruby decodes differently. These tests hold it to both
// of Ruby's parsers. They need ruby on PATH (or CONN3X_RUBY naming it) and
// skip without it, unless CONN3X_RUBY_ORACLE is set, as it is in CI.

type oracle struct {
	mu  sync.Mutex
	in  io.Writer
	out *bufio.Reader
}

var (
	oracleOnce sync.Once
	theOracle  *oracle
	oracleErr  error
)

func rubyOracle(t testing.TB) *oracle {
	t.Helper()
	oracleOnce.Do(func() {
		ruby := os.Getenv("CONN3X_RUBY")
		if ruby == "" {
			ruby = "ruby"
		}
		path, err := exec.LookPath(ruby)
		if err != nil {
			oracleErr = err
			return
		}
		// Prism came with Ruby 3.3; an older Ruby can't be the oracle.
		if out, err := exec.Command(path, "-e", "require 'ripper'; require 'prism'; require 'json'").CombinedOutput(); err != nil {
			oracleErr = fmt.Errorf("%s has no Ripper or Prism: %v: %s", path, err, out)
			return
		}
		cmd := exec.Command(path, filepath.Join("testdata", "oracle.rb"))
		cmd.Stderr = os.Stderr
		in, err := cmd.StdinPipe()
		if err != nil {
			oracleErr = err
			return
		}
		out, err := cmd.StdoutPipe()
		if err != nil {
			oracleErr = err
			return
		}
		if oracleErr = cmd.Start(); oracleErr == nil {
			theOracle = &oracle{in: in, out: bufio.NewReader(out)}
		}
	})
	if oracleErr != nil {
		if os.Getenv("CONN3X_RUBY_ORACLE") != "" {
			t.Fatalf("CONN3X_RUBY_ORACLE is set, but Ruby can't run: %v", oracleErr)
		}
		t.Skipf("no Ruby to check against: %v", oracleErr)
	}
	return theOracle
}

// rubyView is what Ruby makes of a file: whether both its parsers parse
// it, whether they see the same statements, and Prism's tree of them.
type rubyView struct {
	Error         string // why oracle.rb couldn't answer
	Parsed, Agree bool
	Tree          json.RawMessage
	Ripper, Prism json.RawMessage
}

func (o *oracle) view(src string) (rubyView, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	var v rubyView
	if _, err := fmt.Fprintf(o.in, "%d\n%s", len(src), src); err != nil {
		return v, err
	}
	line, err := o.out.ReadString('\n')
	if err != nil {
		return v, err
	}
	if err := json.Unmarshal([]byte(line), &v); err != nil {
		return v, fmt.Errorf("oracle.rb said %q: %v", line, err)
	}
	return v, nil
}

// canonical re-encodes JSON with its object keys sorted, so two encodings
// of the same tree compare equal.
func canonical(raw []byte) string {
	var x any
	if err := json.Unmarshal(raw, &x); err != nil {
		return "invalid: " + err.Error()
	}
	b, _ := json.Marshal(x)
	return string(b)
}

// tree is the reader's File in the shape oracle.rb writes Prism's in.
func tree(ss []Stmt) []any {
	out := []any{}
	for _, s := range ss {
		switch s.Kind {
		case Call:
			c := map[string]any{"call": s.Name, "line": s.Line, "args": vals(s.Args)}
			if s.Block {
				c["body"] = tree(s.Body)
			}
			out = append(out, c)
		case Assign:
			out = append(out, map[string]any{"assign": s.Name, "node": s.Node, "line": s.Line, "path": vals(s.Path), "value": val(s.Value)})
		case If:
			c := map[string]any{"if": s.Line}
			var branches []any
			for _, br := range s.Branches {
				var test any = "else"
				switch cond := br.Cond; {
				case cond == nil:
				case cond.Subject != nil:
					c["case"] = val(*cond.Subject)
					test = map[string]any{"when": vals(cond.Values)}
				default:
					test = map[string]any{"func": cond.Func, "not": cond.Not, "args": vals(cond.Values)}
				}
				branches = append(branches, map[string]any{"test": test, "body": tree(br.Body)})
			}
			c["branches"] = branches
			out = append(out, c)
		case Each:
			out = append(out, map[string]any{"each": val(s.Args[0]), "var": s.Args[1].Str, "line": s.Line, "body": tree(s.Body)})
		}
	}
	return out
}

func vals(vs []Value) []any {
	out := []any{}
	for _, v := range vs {
		out = append(out, val(v))
	}
	return out
}

func val(v Value) any {
	switch v.Kind {
	case String:
		if v.Parts == nil {
			return map[string]any{"s": v.Str}
		}
		// Literal pieces joined and empty ones dropped, as oracle.rb has them.
		parts := []any{}
		lit := ""
		for _, p := range v.Parts {
			if p.Kind == String {
				lit += p.Str
				continue
			}
			if lit != "" {
				parts = append(parts, map[string]any{"s": lit})
				lit = ""
			}
			parts = append(parts, val(p))
		}
		if lit != "" {
			parts = append(parts, map[string]any{"s": lit})
		}
		return map[string]any{"i": parts}
	case Symbol:
		return map[string]any{"sym": v.Str}
	case Int:
		return map[string]any{"int": strconv.FormatInt(v.Int, 10)}
	case Bool:
		return map[string]any{"b": v.Bool}
	case Nil:
		return map[string]any{"nil": true}
	case Array:
		return map[string]any{"a": vals(v.Items)}
	case Hash:
		pairs := []any{}
		for i := range v.Keys {
			pairs = append(pairs, []any{val(v.Keys[i]), val(v.Items[i])})
		}
		return map[string]any{"h": pairs}
	case NodeRead:
		return map[string]any{"node": vals(v.Path), "dig": v.Dig}
	case DataBag:
		return map[string]any{"bag": vals(v.Items), "path": vals(v.Path)}
	case Local:
		return map[string]any{"local": v.Str}
	}
	return "unknown"
}

// checkRuby fails when the reader takes a file either of Ruby's parsers
// can't parse, or one they read differently from each other, or when what
// the reader reads isn't exactly what Prism does: every statement, in
// order, with its line, the blocks and branches it's in, and the values
// of its arguments as Ruby decodes them. A file the reader refuses is for
// review as a whole, so it isn't checked. It says whether the file was
// checked.
func checkRuby(t *testing.T, o *oracle, src string) bool {
	t.Helper()
	f := Read(src)
	if len(f.Refused) > 0 {
		return false
	}
	ruby, err := o.view(src)
	if err != nil {
		t.Fatal(err)
	}
	switch {
	case ruby.Error != "":
		t.Fatalf("the reader takes %q, which the oracle couldn't check: %s", src, ruby.Error)
	case !ruby.Parsed:
		t.Fatalf("the reader takes %q, which Ruby can't parse", src)
	case !ruby.Agree:
		t.Fatalf("the reader takes %q, which Ripper reads as %s and Prism as %s", src, ruby.Ripper, ruby.Prism)
	}
	mine, _ := json.Marshal(tree(f.Stmts))
	if got, want := canonical(mine), canonical(ruby.Tree); got != want {
		t.Errorf("the reader reads %q as\n%s\nand Ruby as\n%s", src, got, want)
	}
	return true
}

// wrapped are src as a property's value and as a block's body, so that
// fuzzed text lands where the reader takes it, not only where it refuses.
func wrapped(src string) []string {
	return []string{
		src,
		"package 'a' do\n  action " + src + "\nend\npackage 'b'\n",
		"package 'a' do\n" + src + "\nend\npackage 'b'\n",
	}
}

// corpus is every input the tests and fuzzing have: the table, the
// fixtures, and any corpus go test -fuzz has cached here.
func corpus(t testing.TB) []string {
	var out []string
	for _, c := range readCases {
		out = append(out, c.src)
	}
	for _, src := range fixtures(t) {
		out = append(out, src)
	}
	// The converter's fixture cookbooks, which Cinc runs, too.
	_ = filepath.WalkDir(filepath.Join("..", "testdata", "cookbooks"), func(p string, d os.DirEntry, err error) error {
		if err == nil && strings.HasSuffix(p, ".rb") {
			if b, err := os.ReadFile(p); err == nil {
				out = append(out, string(b))
			}
		}
		return nil
	})
	cache, err := exec.Command("go", "env", "GOCACHE").Output()
	if err != nil {
		return out
	}
	for _, target := range []string{"FuzzRead", "FuzzReadRuby"} {
		dir := filepath.Join(strings.TrimSpace(string(cache)), "fuzz", "github.com", "opentofu", "opentofu", "internal", "conn3x", "convert", "chef", "ruby", target)
		files, _ := os.ReadDir(dir)
		{
			for _, e := range files {
				b, err := os.ReadFile(filepath.Join(dir, e.Name()))
				if err != nil {
					continue
				}
				// go test fuzz v1, then string("...").
				_, arg, _ := strings.Cut(string(b), "\nstring(")
				if s, err := strconv.Unquote(strings.TrimSuffix(strings.TrimSpace(arg), ")")); err == nil {
					out = append(out, s)
				}
			}
		}
	}
	return out
}

// TestMatchesRuby checks every input in the corpus against Ruby, as it
// is and wrapped.
func TestMatchesRuby(t *testing.T) {
	o := rubyOracle(t)
	inputs := corpus(t)
	checked := 0
	for i, src := range inputs {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			for _, w := range wrapped(src) {
				if checkRuby(t, o, w) {
					checked++
				}
			}
		})
	}
	t.Logf("checked %d of %d files against Ruby; the reader refused the rest", checked, 3*len(inputs))
}

// FuzzReadRuby looks for a file the reader reads differently from Ruby,
// trying each input as it is and wrapped. go test -fuzz FuzzReadRuby runs
// it; it needs Ruby, as TestMatchesRuby does.
func FuzzReadRuby(f *testing.F) {
	for _, src := range corpus(f) {
		f.Add(src)
	}
	f.Fuzz(func(t *testing.T, src string) {
		o := rubyOracle(t)
		for _, w := range wrapped(src) {
			checkRuby(t, o, w)
		}
	})
}
