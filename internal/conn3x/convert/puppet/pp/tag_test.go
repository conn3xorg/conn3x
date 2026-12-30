// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package pp

import (
	"strings"
	"testing"
)

// Expr reads one expression and nothing after it; Params reads a
// parameter tag's list as a class's, each name once.
func TestTag(t *testing.T) {
	v, why := Expr("$a['k'] == 'x' and !$b")
	if why != "" || v.Kind != Op || v.Str != "and" || v.Items[0].Items[0].Str != "a" {
		t.Errorf("%+v, %s", v, why)
	}
	for src, want := range map[string]string{
		"$a $b":       "has $b after an expression",
		"upcase('x')": "calls upcase, a function the reader doesn't take",
		"'x":          "",
		"":            "has the end of the file where a value goes",
		"$a.each":     "calls the method each, which the reader doesn't take",
		strings.Repeat("[", 100) + strings.Repeat("]", 100): "nests deeper than 64",
	} {
		if _, why := Expr(src); why == "" || want != "" && why != want {
			t.Errorf("%q: %q; want %q", src, why, want)
		}
	}
	ps, why := Params(" String $a, Integer $b = 1, $c = \"${a}\", ")
	if why != "" || len(ps) != 3 || ps[0].Type.Str != "String" || ps[1].Default.Int != 1 || ps[2].Type != nil {
		t.Errorf("%+v, %s", ps, why)
	}
	if ps, why := Params(" "); why != "" || ps != nil {
		t.Errorf("%+v, %s", ps, why)
	}
	for src, want := range map[string]string{
		"$a, $a":                             "has the parameter $a twice",
		"$a $b":                              "expects ',' after a parameter, not $b",
		"String":                             "has the end of the file where a parameter goes",
		"$a = ":                              "$a's default has the end of the file where a value goes",
		"$a::b":                              "has the parameter $a::b, which isn't a plain name",
		"\"x":                                "",
		"$a = [[" + strings.Repeat("[", 100): "nests deeper than 64",
	} {
		if _, why := Params(src); why == "" || want != "" && why != want {
			t.Errorf("%q: %q; want %q", src, why, want)
		}
	}
}
