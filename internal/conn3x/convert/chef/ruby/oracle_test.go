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
		if out, err := exec.Command(path, "-e", "require 'ripper'; require 'json'").CombinedOutput(); err != nil {
			oracleErr = fmt.Errorf("%s has no Ripper: %v: %s", path, err, out)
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
	name        string
	line, depth int
}

// calls asks Ruby for the calls it sees in src; ok is false when Ruby
// can't parse it.
func (o *oracle) calls(src string) (map[call]int, bool, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if _, err := fmt.Fprintf(o.in, "%d\n%s", len(src), src); err != nil {
		return nil, false, err
	}
	line, err := o.out.ReadString('\n')
	if err != nil {
		return nil, false, err
	}
	var got struct {
		Parsed bool
		Calls  [][3]any
	}
	if err := json.Unmarshal([]byte(line), &got); err != nil {
		return nil, false, fmt.Errorf("ripper.rb said %q: %v", line, err)
	}
	m := map[call]int{}
	for _, c := range got.Calls {
		name, _ := c[0].(string)
		n, _ := c[1].(float64)
		d, _ := c[2].(float64)
		m[call{name, int(n), int(d)}]++
	}
	return m, got.Parsed, nil
}

// readerCalls are the calls the reader says a file makes, as Ripper names
// them, with the blocks around each: each Call, the default or node an
// Assign starts with, an if's platform test, and the node a case is on.
func readerCalls(ss []Stmt, depth int, out map[call]int) {
	for _, s := range ss {
		switch s.Kind {
		case Call:
			out[call{s.Name, s.Line, depth}]++
		case Assign:
			name := s.Name
			if s.Node {
				name = "node"
			}
			out[call{name, s.Line, depth}]++
		case If:
			for i, br := range s.Branches {
				switch c := br.Cond; {
				case c == nil:
				case c.Subject != nil:
					if i == 0 {
						out[call{"node", c.Subject.Line, depth}]++
					}
				default:
					out[call{c.Func, c.Line, depth}]++
				}
			}
		}
		readerCalls(s.Body, depth+1, out)
		for _, br := range s.Branches {
			readerCalls(br.Body, depth, out)
		}
	}
}

// checkRuby fails when the reader takes a file Ruby can't parse, or reads
// a call Ruby doesn't make at that line and block depth. A file the
// reader refuses is for review as a whole, so it isn't checked. It says
// whether the file was checked.
func checkRuby(t *testing.T, o *oracle, src string) bool {
	t.Helper()
	f := Read(src)
	if len(f.Refused) > 0 {
		return false
	}
	ruby, ok, err := o.calls(src)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatalf("the reader takes %q, which Ruby can't parse", src)
	}
	mine := map[call]int{}
	readerCalls(f.Stmts, 0, mine)
	for c, n := range mine {
		if ruby[c] < n {
			t.Errorf("the reader reads %s at line %d, depth %d, in %q, which Ruby doesn't make there (Ruby makes %v)", c.name, c.line, c.depth, src, ruby)
		}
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
