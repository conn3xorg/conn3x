// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package jinja

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// names is a Handler that takes any name: it prints a name as itself and
// tests one by its name.
type names struct{}

func (names) Print(expr string, _ int) (Node[struct{}], string) {
	return Node[struct{}]{Print: expr}, ""
}
func (names) If(test string, _ int) (string, string)   { return test, "" }
func (names) Elif(test string, _ int) (string, string) { return test, "" }
func (names) Else()                                    {}
func (names) EndIf()                                   {}
func (names) EndFor(int) string                        { return "" }
func (names) Fixed(string) (bool, bool)                { return false, false }
func (names) Drop(string)                              {}
func (names) For(head string, _ int) (*Node[struct{}], string) {
	m := ForHead.FindStringSubmatch(head)
	return &Node[struct{}]{LoopVar: m[1], List: m[2]}, ""
}

// render runs nodes as Jinja would with x true, y false, v "V" and xs
// ["a", "b"].
func render(nodes []Node[struct{}], vals map[string]string, b *strings.Builder) {
	for _, n := range nodes {
		switch {
		case n.Branches != nil:
			for _, c := range n.Branches {
				if c.Cond == "" || c.Cond == "x" {
					render(c.Body, vals, b)
					break
				}
			}
		case n.LoopVar != "":
			for _, it := range []string{"a", "b"} {
				vals[n.LoopVar] = it
				render(n.Body, vals, b)
			}
		case n.Print != "":
			b.WriteString(vals[n.Print])
		default:
			b.WriteString(n.Text)
		}
	}
}

// TestLexMatchesJinja parses each template in testdata/lex.jinja.json
// under each trim_blocks and lstrip_blocks setting and compares what it
// renders to with what Jinja 3.1.6 rendered (see lex.gen.py).
func TestLexMatchesJinja(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "lex.jinja.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Template string
		Rendered map[string]string
	}
	if err := json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	for i, c := range cases {
		for _, trim := range []bool{false, true} {
			for _, lstrip := range []bool{false, true} {
				key := map[bool]string{false: "False", true: "True"}
				want := c.Rendered[key[trim]+","+key[lstrip]]
				nodes, why := Parse("t", c.Template, Settings{TrimBlocks: trim, LstripBlocks: lstrip}, names{})
				if why != "" {
					t.Fatalf("template %d: %s", i, why)
				}
				var got strings.Builder
				render(nodes, map[string]string{"v": "V"}, &got)
				if got.String() != want {
					t.Errorf("template %d, trim_blocks %v, lstrip_blocks %v: got %q, Jinja rendered %q", i, trim, lstrip, got.String(), want)
				}
			}
		}
	}
}
