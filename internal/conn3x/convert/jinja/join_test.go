// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package jinja

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"

	"github.com/opentofu/opentofu/internal/lang/funcs"
)

// fixed is names with x true and y false on every host, so the branches
// Jinja doesn't take are left out and the text around them meets.
type fixed struct{ names }

func (fixed) Fixed(cond string) (bool, bool) { return cond == "x", cond == "x" || cond == "y" }

// templatefile renders tftpl as a template step does, with the values
// lex.gen.py gives Jinja.
func templatefile(t *testing.T, dir string, tftpl []byte) string {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "t.tftpl"), tftpl, 0o644); err != nil {
		t.Fatal(err)
	}
	vars := cty.ObjectVal(map[string]cty.Value{
		"x": cty.True, "y": cty.False, "v": cty.StringVal("V"), "b": cty.StringVal("{1 + 1}"), "d": cty.StringVal("$"), "c": cty.StringVal("{"),
		"xs": cty.ListVal([]cty.Value{cty.StringVal("a"), cty.StringVal("b")}),
	})
	got, err := funcs.MakeTemplateFileFunc(dir, func() map[string]function.Function { return nil }, nil).Call([]cty.Value{cty.StringVal("t.tftpl"), vars})
	if err != nil {
		t.Fatalf("templatefile of %q: %s", tftpl, err)
	}
	return got.AsString()
}

// TestTextJoinsMatchJinja writes each template in testdata/lex.jinja.json
// in templatefile syntax, with and without the branches the converter
// drops, and checks templatefile renders what Jinja 3.1.6 did: text is
// text, however the tags between its pieces put a $ or % against a {.
func TestTextJoinsMatchJinja(t *testing.T) {
	dir := t.TempDir()
	for i, c := range lexCases(t) {
		for key, s := range map[string]Settings{"False,False": {}, "False,True": {LstripBlocks: true}, "True,False": {TrimBlocks: true}, "True,True": {TrimBlocks: true, LstripBlocks: true}} {
			for _, h := range []Handler[struct{}]{names{}, fixed{}} {
				nodes, why := Parse("t", c.Template, s, h)
				if why != "" {
					t.Fatalf("template %d: %s", i, why)
				}
				tftpl := Write(nodes)
				if got := templatefile(t, dir, tftpl); got != c.Rendered[key] {
					t.Errorf("template %d, %+v, %T: %q renders %q, Jinja rendered %q", i, s, h, tftpl, got, c.Rendered[key])
				}
			}
		}
	}
}

// TestTextJoinsWrite checks the bytes written where text meets text: a $
// or % run that a { follows is an interpolation of its own, one inside a
// piece is doubled, and one nothing follows is left alone.
func TestTextJoinsWrite(t *testing.T) {
	for src, want := range map[string]string{
		"a ${# c #}{1 + 1} b":                                `a ${"$"}{1 + 1} b`,
		"c %{# c #}{ for i in [1, 2] }X%{# c #}{ endfor } d": `c ${"%"}{ for i in [1, 2] }X${"%"}{ endfor } d`,
		"$${# c #}{v} %%{# c #}{v}":                          `${"$$"}{v} ${"%%"}{v}`,
		"$%{# c #}{v} %${# c #}{v}":                          `${"$%"}{v} ${"%$"}{v}`,
		"${v}${# c #}{v}":                                    `$${v}${"$"}{v}`,
		"${% block k %}{v}{% endblock %}":                    `${"$"}{v}`,
		"% {#- c -#} {v}":                                    `${"%"}{v}`,
		"${% if y %}n{% endif %}{v}":                         "$%{ if y ~}\nn%{ endif ~}\n{v}",
		"${{ b }} {{ d }}{v}":                                `${"$"}${b} ${d}{v}`,
		"$%{% if x %}a{% endif %}":                           `${"$%"}%{ if x ~}` + "\na%{ endif }",
		"%${{ v }}":                                          `${"%$"}${v}`,
		"${a} %{b} $${c} %%{d} $%{e} %${f}":                  `$${a} %%{b} $$${c} %%%{d} $%%{e} %$${f}`,
		"${# c #}a %{# c #}b $":                              `$a %b $`,
		"a %":                                                `a %`,
	} {
		nodes, why := Parse("t", src, Settings{}, names{})
		if why != "" {
			t.Fatalf("%q: %s", src, why)
		}
		if got := string(Write(nodes)); got != want {
			t.Errorf("%q: wrote %q, want %q", src, got, want)
		}
	}
}

// TestTextPiecesRenderAsText writes every run of up to four pieces, each
// a $, a %, a {, a letter or a print of "{", split into text nodes every
// way, and checks templatefile renders the pieces and nothing else.
func TestTextPiecesRenderAsText(t *testing.T) {
	dir := t.TempDir()
	pieces := []string{"$", "%", "{", "a", ""}
	var walk func(seq []string)
	walk = func(seq []string) {
		for split := 0; split < 1<<max(len(seq)-1, 0) && len(seq) > 0; split++ {
			var nodes []Node[struct{}]
			want, joined := "", false
			for i, p := range seq {
				switch {
				case p == "":
					nodes, want, joined = append(nodes, Node[struct{}]{Print: "c"}), want+"{", false
					continue
				case joined && split>>(i-1)&1 == 0:
					nodes[len(nodes)-1].Text += p
				default:
					nodes = append(nodes, Node[struct{}]{Text: p})
				}
				want, joined = want+p, true
			}
			tftpl := Write(nodes)
			if got := templatefile(t, dir, tftpl); got != want {
				t.Fatalf("%q: %q renders %q, want %q", nodes, tftpl, got, want)
			}
		}
		for _, p := range pieces {
			if len(seq) < 4 {
				walk(append(seq[:len(seq):len(seq)], p))
			}
		}
	}
	walk(nil)
}
