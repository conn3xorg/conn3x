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

// The reader must never read a call Ruby wouldn't run: one hidden, as Ruby
// reads it, in a string, a comment or past __END__. These tests hold it to
// Ruby's own parser. They need ruby on PATH (or CONN3X_RUBY naming it) and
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
		cmd := exec.Command(path, filepath.Join("testdata", "ripper.rb"))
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

type call struct {
	name string
	line int
}

// rubyView is what Ruby makes of a file: whether it parses, the calls
// its parser sees, and the names its lexer sees.
type rubyView struct {
	parsed       bool
	calls, names map[call]int
	last         int // the last line Prism's lexer reached
}

func (o *oracle) view(src string) (rubyView, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if _, err := fmt.Fprintf(o.in, "%d\n%s", len(src), src); err != nil {
		return rubyView{}, err
	}
	line, err := o.out.ReadString('\n')
	if err != nil {
		return rubyView{}, err
	}
	var got struct {
		Parsed       bool
		Calls, Names [][2]any
		Last         int
	}
	if err := json.Unmarshal([]byte(line), &got); err != nil {
		return rubyView{}, fmt.Errorf("ripper.rb said %q: %v", line, err)
	}
	count := func(cs [][2]any) map[call]int {
		m := map[call]int{}
		for _, c := range cs {
			name, _ := c[0].(string)
			n, _ := c[1].(float64)
			m[call{name, int(n)}]++
		}
		return m
	}
	return rubyView{got.Parsed, count(got.Calls), count(got.Names), got.Last}, nil
}

// readerCalls are the calls the reader says a file makes, as Ripper names
// them: each Call, the default or node an Assign starts with, an if's
// platform test, and the node a case is on.
func readerCalls(ss []Stmt, out map[call]int) {
	for _, s := range ss {
		switch s.Kind {
		case Call:
			out[call{s.Name, s.Line}]++
		case Assign:
			name := s.Name
			if s.Node {
				name = "node"
			}
			out[call{name, s.Line}]++
		case If:
			for _, br := range s.Branches {
				switch c := br.Cond; {
				case c == nil:
				case c.Subject != nil:
					if br.Cond == s.Branches[0].Cond {
						out[call{"node", c.Subject.Line}]++
					}
				default:
					out[call{c.Func, c.Line}]++
				}
			}
		}
		readerCalls(s.Body, out)
		for _, br := range s.Branches {
			readerCalls(br.Body, out)
		}
	}
}

// refusedIn is whether any statement in ss, at any depth, is Refused.
func refusedIn(ss []Stmt) bool {
	for _, s := range ss {
		if s.Kind == Refused || refusedIn(s.Body) {
			return true
		}
		for _, br := range s.Branches {
			if refusedIn(br.Body) {
				return true
			}
		}
	}
	return false
}

// checkRuby fails when the reader reads a call Ruby doesn't see, or takes
// a file whole that Ruby can't parse. A file the reader refuses whole is
// for review, so what it reads around the refusal isn't checked.
//
// A file the reader takes with a statement in a block refused may still
// be one Ruby can't parse, since the reader doesn't check Ruby it refuses.
// Chef can't load such a file. Each call the reader reads in it must at
// least be a name to Ruby's lexer, not text in a string or comment. Prism
// stops lexing at some errors; a call on a line after that can't be
// checked, and is logged.
func checkRuby(t *testing.T, o *oracle, src string) {
	t.Helper()
	f := Read(src)
	if len(f.Refused) > 0 {
		return
	}
	ruby, err := o.view(src)
	if err != nil {
		t.Fatal(err)
	}
	seen := ruby.calls
	if !ruby.parsed {
		if !refusedIn(f.Stmts) {
			t.Fatalf("the reader takes %q, which Ruby can't parse", src)
		}
		seen = ruby.names
	}
	mine := map[call]int{}
	readerCalls(f.Stmts, mine)
	for c, n := range mine {
		if !ruby.parsed && c.line > ruby.last {
			t.Logf("can't check %s at line %d in %q: Ruby can't parse it, and Prism's lexer stopped at line %d", c.name, c.line, src, ruby.last)
			continue
		}
		if seen[c] < n {
			t.Errorf("the reader reads %s at line %d in %q, which Ruby doesn't see there (Ruby sees %v)", c.name, c.line, src, seen)
		}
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

// TestMatchesRuby checks every input in the corpus against Ruby.
func TestMatchesRuby(t *testing.T) {
	o := rubyOracle(t)
	inputs := corpus(t)
	for i, src := range inputs {
		t.Run(strconv.Itoa(i), func(t *testing.T) { checkRuby(t, o, src) })
	}
	t.Logf("checked %d inputs against Ruby", len(inputs))
}

// FuzzReadRuby looks for a file the reader reads differently from Ruby.
// go test -fuzz FuzzReadRuby runs it; it needs Ruby, as TestMatchesRuby
// does.
func FuzzReadRuby(f *testing.F) {
	for _, src := range corpus(f) {
		f.Add(src)
	}
	f.Fuzz(func(t *testing.T, src string) {
		checkRuby(t, rubyOracle(t), src)
	})
}
