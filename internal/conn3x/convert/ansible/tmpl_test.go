// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/ext/typeexpr"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/convert"
	"github.com/zclconf/go-cty/cty/function"
	"github.com/zclconf/go-cty/cty/function/stdlib"
	ctyjson "github.com/zclconf/go-cty/cty/json"

	"github.com/opentofu/opentofu/internal/lang/funcs"
)

// TestTemplateMatchesAnsible converts testdata/role/jinja, renders each
// template it writes with templatefile for each case in jinja.cases.json,
// and compares the bytes with what ansible-core's template action wrote
// for the same values, kept in jinja.ansible/<case>/ (see
// testdata/role/README.md for how they were made).
func TestTemplateMatchesAnsible(t *testing.T) {
	res := goldenRole(t, "jinja")
	if res.Converted != 8 || len(res.Review) != 0 {
		t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
	}
	dir := t.TempDir()
	for p, b := range res.Files {
		if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, p), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	defaults := map[string]cty.Value{}
	for _, b := range parseHCL(t, res.Files["variables.tf"]).Blocks {
		if a := b.Body.Attributes["default"]; b.Type == "variable" && a != nil {
			v, diags := a.Expr.Value(nil)
			typ, tdiags := typeexpr.TypeConstraint(b.Body.Attributes["type"].Expr)
			if diags = append(diags, tdiags...); diags.HasErrors() {
				t.Fatal(diags)
			}
			if v, err := convert.Convert(v, typ); err != nil {
				t.Fatal(err)
			} else {
				defaults[b.Labels[0]] = v
			}
		}
	}
	type step struct{ source, name string }
	steps := map[step]hcl.Expression{}
	for _, c := range parseHCL(t, res.Files["main.circuit.hcl"]).Blocks {
		for _, s := range c.Body.Blocks {
			for _, tb := range s.Body.Blocks {
				if tb.Type != "template" {
					continue
				}
				src, _ := tb.Body.Attributes["source"].Expr.(*hclsyntax.TemplateExpr)
				lit := src.Parts[len(src.Parts)-1].(*hclsyntax.LiteralValueExpr).Val.AsString()
				steps[step{strings.TrimPrefix(lit, "/"), s.Labels[0]}] = tb.Body.Attributes["vars"].Expr
			}
		}
	}
	var cases map[string]map[string]json.RawMessage
	b, err := os.ReadFile(filepath.Join("testdata", "role", "jinja.cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	fns := map[string]function.Function{"length": funcs.LengthFunc, "contains": stdlib.ContainsFunc, "lower": stdlib.LowerFunc}
	tmpl := funcs.MakeTemplateFileFunc(dir, func() map[string]function.Function { return nil })
	for name, set := range cases {
		vars := map[string]cty.Value{}
		for k, v := range defaults {
			vars[k] = v
		}
		for k, raw := range set {
			typ, err := ctyjson.ImpliedType(raw)
			if err != nil {
				t.Fatal(err)
			}
			v, err := ctyjson.Unmarshal(raw, typ)
			if err != nil {
				t.Fatal(err)
			}
			if vars[k], err = convert.Convert(v, defaults[k].Type()); err != nil {
				t.Fatalf("%s: %s: %s", name, k, err)
			}
		}
		ctx := &hcl.EvalContext{Variables: map[string]cty.Value{"var": cty.ObjectVal(vars)}, Functions: fns}
		for s, expr := range steps {
			args, diags := expr.Value(ctx)
			if diags.HasErrors() {
				t.Fatalf("%s %s: %s", name, s.name, diags)
			}
			got, err := tmpl.Call([]cty.Value{cty.StringVal(s.source), args})
			if err == nil {
				// A template of one interpolation is its value, which the
				// file's content takes as text.
				got, err = convert.Convert(got, cty.String)
			}
			if err != nil {
				t.Fatalf("%s %s: %s", name, s.name, err)
			}
			want, err := os.ReadFile(filepath.Join("testdata", "role", "jinja.ansible", name, strings.TrimSuffix(path.Base(s.source), ".tftpl")))
			if err != nil {
				t.Fatal(err)
			}
			if got.AsString() != string(want) {
				t.Errorf("case %s, %s: templatefile wrote\n%q\nAnsible wrote\n%q", name, s.source, got.AsString(), want)
			}
		}
	}
	if len(steps) != 7 {
		t.Fatalf("found %d template steps", len(steps))
	}
}

func parseHCL(t *testing.T, b []byte) *hclsyntax.Body {
	t.Helper()
	f, diags := hclsyntax.ParseConfig(b, "x.hcl", hcl.Pos{Line: 1, Column: 1})
	if diags.HasErrors() {
		t.Fatal(diags)
	}
	return f.Body.(*hclsyntax.Body)
}

// templateReason converts a role whose one task renders tmpl, with the
// defaults given, and returns why the task stays for review, or the
// template it writes.
func templateReason(t *testing.T, defaults, tmpl string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	for p, s := range map[string]string{
		"defaults/main.yml": "---\n" + defaults,
		"tasks/main.yml":    "---\n- name: Render\n  template:\n    src: t.j2\n    dest: /etc/t.conf\n    mode: \"0644\"\n",
		"templates/t.j2":    tmpl,
	} {
		if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, p), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res, err := ConvertRole(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) > 0 {
		return res.Review[0].Reason, ""
	}
	return "", string(res.Files["templates/t.tftpl"])
}

func TestTemplateRefuses(t *testing.T) {
	defaults := "name: web\nflag: true\nitems: [a, b]\nversion: \"1.2\"\n"
	for _, c := range []struct{ tmpl, want string }{
		{"{% set x = 1 %}\n", "uses {% set %} (templates/t.j2 line 1)"},
		{"a\n{% include 'b.j2' %}\n", "uses {% include %} (templates/t.j2 line 2)"},
		{"{% macro m() %}x{% endmacro %}\n", "uses {% macro %} (templates/t.j2 line 1)"},
		{"{% raw %}{{ x }}{% endraw %}\n", "uses {% raw %}"},
		{"{% for k, v in d.items() %}{% endfor %}\n", "uses {% for k, v in d.items() %} (templates/t.j2 line 1), which the converter can't translate yet; it takes only for x in a list default"},
		{"{% for i in items %}{{ loop.index }}{% endfor %}\n", "{{ loop.index }} (templates/t.j2 line 1)"},
		{"{% for i in items %}{% if i == 'a' %}x{% endif %}{% endfor %}\n", `tests "i == 'a'" in an if (templates/t.j2 line 1), which reads the loop's item`},
		{"{% for i in items %}x{% else %}y{% endfor %}\n", "uses {% else %}"},
		{"{% for name in items %}{% endfor %}\n", `loops with a variable named "name"`},
		{"{% for i in name %}{% endfor %}\n", `loops over "name" (templates/t.j2 line 1), which isn't a list default`},
		{"\n\n{% if version is version('1.0', '>=') %}x{% endif %}\n", `tests "version is version('1.0', '>=')" in an if (templates/t.j2 line 3)`},
		{"{% if name %}x{% elif other %}y{% endif %}\n", `tests "other" in an if`},
		{"{% if flag %}x\n", "has a {% if %} that doesn't end (templates/t.j2 line 1)"},
		{"{% endif %}\n", "uses {% endif %}"},
		{"{% if flag %}x{% else %}y{% else %}z{% endif %}\n", "uses {% else %}"},
		{"x {% if flag\n", "has a {% that doesn't close (templates/t.j2 line 1)"},
		{"{{ name | upper }}\n", "uses a Jinja expression other than {{ name }}, {{ name | upper }} (templates/t.j2 line 1)"},
		{"{{ flag }}\n", `prints "flag" (templates/t.j2 line 1), a true-or-false default`},
		{"{% if missing %}x{% endif %}\n", `tests "missing" in an if`},
		{"{% if flag %}{{ flag }}{% endif %}\n", `prints "flag" (templates/t.j2 line 1), a true-or-false default`},
		{"#jinja2: trim_blocks: False\n{% if flag %}x{% endif %}\n", "changes Jinja's settings"},
		{"a\n{% for i in items %}{{ i }}{% endfor %}\n", "ends in line breaks Ansible adds back"},
	} {
		got, out := templateReason(t, defaults, c.tmpl)
		if !strings.Contains(got, c.want) {
			t.Errorf("%q: reason %q, want %q (template %q)", c.tmpl, got, c.want, out)
		}
	}
}

func TestTemplateTranslates(t *testing.T) {
	defaults := "name: web\nflag: true\nport: 80\nitems: [a, b]\nmode: \"\"\n"
	for _, c := range []struct{ tmpl, want string }{
		// trim_blocks drops the line break after a tag, ~} the one written after it.
		{"{% if flag %}\nx\n{% endif %}\n", "%{ if flag ~}\nx\n%{ endif }"},
		{"{% if not flag %}\nx\n{% endif %}\n", "%{ if if_1 ~}\nx\n%{ endif }"},
		// Only one line break: the blank line after the tag stays.
		{"{% if flag %}\n\nx\n{% endif %}\n", "%{ if flag }\nx\n%{ endif }"},
		// Text with leading spaces keeps the directive on its line.
		{"{% for i in items %}\n  - {{ i }}\n{% endfor %}\nend\n", "%{ for i in items }  - ${i}\n%{ endfor ~}\nend\n"},
		{"{% if name %}a{% elif port %}b{% else %}c{% endif %}\n", "%{ if if_1 ~}\na%{ else ~}\n%{ if if_1_2 ~}\nb%{ else ~}\nc%{ endif ~}\n%{ endif }\n"},
		{"{# note #}\nx\n", "x\n"},
		{"a  {%- if flag -%}  \n b {%- endif %}\n", "a%{ if flag ~}\nb%{ endif }\n"},
		{"{{- name -}}  \n", "${name}\n"},
		{"$${{ name }}%{% if flag %}%{% endif %}\n", `${"$$"}${name}${"%"}%{ if flag ~}` + "\n" + `${"%"}%{ endif }` + "\n"},
		{"{% if mode == '' %}\nx\n{% endif %}\n", "%{ if if_1 ~}\nx\n%{ endif }"},
		{"{% if name is defined %}\nx\n{% endif %}\n", "%{ if if_1 ~}\nx\n%{ endif }"},
	} {
		got, out := templateReason(t, defaults, c.tmpl)
		if got != "" || out != c.want {
			t.Errorf("%q: reason %q, template\n%q\nwant\n%q", c.tmpl, got, out, c.want)
		}
	}
}
