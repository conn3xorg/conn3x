// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"encoding/json"
	"maps"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/ext/typeexpr"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/convert"
	"github.com/zclconf/go-cty/cty/function"
	"github.com/zclconf/go-cty/cty/function/stdlib"
	ctyjson "github.com/zclconf/go-cty/cty/json"

	"github.com/opentofu/opentofu/internal/lang/funcs"
	langmarks "github.com/opentofu/opentofu/internal/lang/marks"
)

// TestTemplateMatchesAnsible converts testdata/role/jinja, renders each
// template it writes with templatefile for each case in jinja.cases.json,
// and compares the bytes with what ansible-core's template action wrote
// for the same values, kept in jinja.ansible/<case>/ (see
// testdata/role/README.md for how they were made).
func TestTemplateMatchesAnsible(t *testing.T) {
	noFreeTextRule(t)
	res := goldenRole(t, "jinja")
	if res.Converted != 24 || len(res.Review) != 0 {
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
	defaults, types := map[string]cty.Value{}, map[string]cty.Type{}
	for _, b := range parseHCL(t, res.Files["variables.tf"]).Blocks {
		if a := b.Body.Attributes["default"]; b.Type == "variable" && a != nil {
			v, diags := a.Expr.Value(nil)
			// With optional attributes, which an item can leave out.
			typ, _, tdiags := typeexpr.TypeConstraintWithDefaults(b.Body.Attributes["type"].Expr)
			if diags = append(diags, tdiags...); diags.HasErrors() {
				t.Fatal(diags)
			}
			if v, err := convert.Convert(v, typ); err != nil {
				t.Fatal(err)
			} else {
				defaults[b.Labels[0]], types[b.Labels[0]] = v, typ
			}
		}
	}
	// A secret default has no default (#2177); pass the role's, as Ansible
	// uses it.
	defaults["jinja_secret"], types["jinja_secret"] = cty.StringVal("s3cret"), cty.String
	type step struct {
		name         string
		source, vars hcl.Expression
	}
	var steps []step
	for _, c := range parseHCL(t, res.Files["main.circuit.hcl"]).Blocks {
		for _, s := range c.Body.Blocks {
			for _, tb := range s.Body.Blocks {
				if tb.Type == "template" {
					steps = append(steps, step{s.Labels[0], tb.Body.Attributes["source"].Expr, tb.Body.Attributes["vars"].Expr})
				}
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
	fns := map[string]function.Function{"concat": stdlib.ConcatFunc, "tonumber": funcs.MakeToFunc(cty.Number), "length": funcs.LengthFunc, "contains": stdlib.ContainsFunc, "lower": stdlib.LowerFunc, "sha1": funcs.Sha1Func, "join": stdlib.JoinFunc, "split": stdlib.SplitFunc, "replace": funcs.ReplaceFunc, "chomp": stdlib.ChompFunc, "nonsensitive": funcs.NonsensitiveFunc}
	// The goldens set processor_vcpus to 6; the probe prints it, as stdout
	// is, sensitive.
	data := cty.ObjectVal(map[string]cty.Value{"conn3x_command": cty.ObjectVal(map[string]cty.Value{
		"ansible_processor_vcpus": cty.MapVal(map[string]cty.Value{"h": cty.ObjectVal(map[string]cty.Value{"stdout": cty.StringVal("6\n").Mark(langmarks.Sensitive)})}),
	})})
	tmpl := funcs.MakeTemplateFileFunc(dir, func() map[string]function.Function { return nil }, nil)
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
			if vars[k], err = convert.Convert(v, types[k]); err != nil {
				t.Fatalf("%s: %s: %s", name, k, err)
			}
		}
		// A default built from others is a local, from var only.
		locals := map[string]cty.Value{}
		for _, b := range parseHCL(t, res.Files["variables.tf"]).Blocks {
			for k, a := range b.Body.Attributes {
				if b.Type != "locals" {
					break
				}
				v, diags := a.Expr.Value(&hcl.EvalContext{Variables: map[string]cty.Value{"var": cty.ObjectVal(vars)}})
				if diags.HasErrors() {
					t.Fatalf("local.%s: %s", k, diags)
				}
				locals[k] = v
			}
		}
		for _, s := range steps {
			// family.j2 reads values per family, and managed-*.j2 is
			// picked by it: the goldens have both.
			for _, fam := range []string{"redhat", "debian"} {
				ctx := &hcl.EvalContext{Variables: map[string]cty.Value{
					"var":   cty.ObjectVal(vars),
					"local": cty.ObjectVal(withLocal(locals, "os_family", cty.MapVal(map[string]cty.Value{"h": cty.StringVal(fam)}))),
					"each":  cty.ObjectVal(map[string]cty.Value{"key": cty.StringVal("h")}),
					"path":  cty.ObjectVal(map[string]cty.Value{"module": cty.StringVal("")}),
					"data":  data,
				}, Functions: fns}
				src, diags := s.source.Value(ctx)
				if diags.HasErrors() {
					t.Fatalf("%s: %s", s.name, diags)
				}
				source, suffix := strings.TrimPrefix(src.AsString(), "/"), ""
				switch {
				case source == "templates/family.tftpl" && fam == "debian":
					suffix = ".debian"
				case fam == "debian" && !strings.HasSuffix(source, "-Debian.tftpl"):
					continue // the same file and values as on Red Hat
				}
				renderMatches(t, tmpl, ctx, s.vars, name, source, s.name, suffix)
			}
		}
	}
	if len(steps) != 20 {
		t.Fatalf("found %d template steps", len(steps))
	}
}

// withLocal is locals with k set to v.
func withLocal(locals map[string]cty.Value, k string, v cty.Value) map[string]cty.Value {
	m := maps.Clone(locals)
	m[k] = v
	return m
}

// renderMatches renders the template step's source with its vars and
// compares the bytes with Ansible's for the case.
func renderMatches(t *testing.T, tmpl function.Function, ctx *hcl.EvalContext, expr hcl.Expression, name, source, step, suffix string) {
	t.Helper()
	args, diags := expr.Value(ctx)
	if diags.HasErrors() {
		t.Fatalf("%s %s: %s", name, step, diags)
	}
	got, err := tmpl.Call([]cty.Value{cty.StringVal(source), args})
	if err == nil {
		// A template of one interpolation is its value, which the
		// file's content takes as text.
		got, err = convert.Convert(got, cty.String)
	}
	if err != nil {
		t.Fatalf("%s %s: %s", name, step, err)
	}
	want, err := os.ReadFile(filepath.Join("testdata", "role", "jinja.ansible", name, strings.TrimSuffix(path.Base(source), ".tftpl")+suffix))
	if err != nil {
		t.Fatal(err)
	}
	if got.AsString() != string(want) {
		t.Errorf("case %s, %s%s: templatefile wrote\n%q\nAnsible wrote\n%q", name, source, suffix, got.AsString(), want)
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
	defaults := "name: web\nflag: true\nitems: [a, b]\nversion: \"1.2\"\nnote: \"x\\n\"\nsites: [{name: a, port: 80}, {alias: b, port: 81}]\nups: []\nonitems: [{on: a}, {on: b}]\nquoted: [{\"on\": a}]\n"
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
		// PyYAML loads the key on as True, so Ansible has no i.on to read.
		{"{% for i in onitems %}{{ i.on }}\n{% endfor %}x\n", `loops over "onitems" (templates/t.j2 line 1), which isn't a list default`},
		{"\n\n{% if version is version('1.0', '>=') %}x{% endif %}\n", `tests "version is version('1.0', '>=')" in an if (templates/t.j2 line 3)`},
		{"{% if name %}x{% elif other %}y{% endif %}\n", `tests "other" in an if`},
		{"{% if flag %}x\n", "has a {% if %} that doesn't end (templates/t.j2 line 1)"},
		{"{% endif %}\n", "uses {% endif %}"},
		{"{% if flag %}x{% else %}y{% else %}z{% endif %}\n", "uses {% else %}"},
		{"x {% if flag\n", "has a {% that doesn't close (templates/t.j2 line 1)"},
		{"{{ name | upper }}\n", "uses a Jinja expression other than {{ name }}, {{ name | upper }} (templates/t.j2 line 1)"},
		{"{{ ansible_managed | comment('nope') }}\n", "uses a Jinja expression other than {{ name }}, {{ ansible_managed | comment('nope') }}"},
		{"{{ ansible_managed | comment('c', 'x') }}\n", "other than {{ name }}, {{ ansible_managed | comment('c', 'x') }}"},
		{"{{ ansible_managed | comment(decoration='a', 'c') }}\n", "other than {{ name }}"},
		{"{{ ansible_managed | comment(newline='') }}\n", "other than {{ name }}"},
		{"{{ ansible_managed | comment(prefix_count=2) }}\n", "other than {{ name }}"},
		{"{{ ansible_managed | upper }}\n", "other than {{ name }}"},
		{"{{ ansible_managed.x }}\n", "other than {{ name }}, {{ ansible_managed.x }}"},
		{"{% if missing %}x{% endif %}\n", `tests "missing" in an if`},
		{"#jinja2: trim_blocks: False\n{% if flag %}x{% endif %}\n", "changes Jinja's settings"},
		{"a\n{% for i in items %}{{ i }}{% endfor %}\n", "ends in line breaks Ansible adds back"},
		// Empty, name leaves a\n, which Ansible doesn't add to.
		{"a\n{{ name }}\n", "ends in line breaks Ansible adds back"},
		{"x={% for i in items %}{{ i }}{% endfor %}\n", "ends in line breaks Ansible adds back"},
		{"x={{ note }}\n", `prints "note" last (templates/t.j2), where how many line breaks`},
		{"{% for i in items %}{% block b %}{% endblock %}{% endfor %}\n", "uses {% block b %} (templates/t.j2 line 1) inside a for or twice"},
		{"{% block b %}{% endblock %}{% block b %}{% endblock %}\n", "inside a for or twice"},
		{"{% block b scoped %}{% endblock %}\n", "uses {% block %}"},
		{"{% block b %}{% endblock c %}\n", "uses {% endblock %}"},
		{"{% for i in items %}{{ i.x }}\n{% endfor %}", `reads i.x (templates/t.j2 line 1), where "items" isn't a list of maps`},
		{"{% for s in sites %}{{ s.name }}\n{% endfor %}", `reads s.name (templates/t.j2 line 1), which item 2 of "sites" doesn't have`},
		{"{% for s in sites %}{{ s.items }}\n{% endfor %}", "reads s.items (templates/t.j2 line 1), which Jinja finds as a method of the dict"},
		{"{% for s in sites %}{{ s.port | upper }}\n{% endfor %}", "uses a Jinja expression other than {{ name }}, {{ s.port | upper }}"},
		{"{% for s in sites %}{{ s.port | default(flag) }}\n{% endfor %}", "{{ s.port | default(flag) }}"},
		{"{% for s in sites %}{{ s }}{{ s.port }}\n{% endfor %}", `prints the item of a loop over "sites" (templates/t.j2 line 1) whole`},
		{"{% for s in sites %}{% if s.port %}x{% endif %}\n{% endfor %}", `tests "s.port" in an if (templates/t.j2 line 1), which reads the loop's item`},
		{"{% for s in sites %}{% if s.alias is defined and flag %}x{% endif %}\n{% endfor %}", "which reads the loop's item"},
		{"{% for s in sites %}x\n{% endfor %}", `loops over "sites" (templates/t.j2 line 1) without reading its items' fields`},
		{"{% for s in ups %}{{ s.port }}\n{% endfor %}{% for s in ups %}x\n{% endfor %}", `loops over "ups" as plain values (templates/t.j2 line 2), where another loop reads fields`},
		{"{{ name | lower }}\n", "{{ name | lower }}"},
		{"{{ flag | hash('sha1') }}\n", "{{ flag | hash('sha1') }}"},
		{"{{ name | hash('md5') }}\n", "{{ name | hash('md5') }}"},
		{"{{ flag | indent(2) }}\n", "{{ flag | indent(2) }}"},
		{"{{ name | indent('  ') }}\n", "{{ name | indent('  ') }}"},
		{"{{ name | indent(width=2, 4) }}\n", "{{ name | indent(width=2, 4) }}"},
		{"{{ name | indent(2, first=1) }}\n", "{{ name | indent(2, first=1) }}"},
		{"{{ name | indent(2, 3, 4, 5) }}\n", "{{ name | indent(2, 3, 4, 5) }}"},
		{"{% for s in sites %}{{ s.alias | indent(2) }}\n{% endfor %}", "{{ s.alias | indent(2) }}"},
	} {
		got, out := templateReason(t, defaults, c.tmpl)
		// Reasons leave a template's literals out (#2220 rescan 43).
		if !strings.Contains(got, redactedText(c.want)) {
			t.Errorf("%q: reason %q, want %q (template %q)", c.tmpl, got, c.want, out)
		}
	}
}

// TestTemplateNestedRefuses: a for over an item's field converts only
// where the field is a list everywhere, of what the loop reads.
func TestTemplateNestedRefuses(t *testing.T) {
	defaults := "pools: [{name: a, hosts: [x, w], members: [{addr: m}]}, {name: b, hosts: z, members: []}]\n" +
		"ups: [{name: a, hosts: [x], members: [{addr: m}, {port: \"1\"}]}]\n" +
		"none: []\nflag: true\n" +
		"cores: \"{{ ansible_facts.processor_cores }}\"\n"
	for _, c := range []struct{ tmpl, want string }{
		{"{% for p in pools %}{{ p.name }}{% for h in p.hosts %}{{ h }}{% endfor %}\n{% endfor %}", `loops over p.hosts (templates/t.j2 line 1), which an item of "pools" sets to something other than a list`},
		{"{% for p in ups %}{{ p.name }}{% for h in p.hosts %}{{ h.x }}{% endfor %}\n{% endfor %}", `reads h.x (templates/t.j2 line 1), where an item of p.hosts in "ups" isn't a map`},
		{"{% for p in ups %}{{ p.name }}{% for m in p.members %}{{ m.addr }}{% endfor %}\n{% endfor %}", `reads m.addr (templates/t.j2 line 1), which an item of p.members in "ups" doesn't have`},
		{"{% for p in ups %}{{ p.name }}{% for m in p.members %}{{ m }}{% endfor %}\n{% endfor %}", `has a value in it that is a list, a map or an alias`},
		{"{% for p in ups %}{{ p.hosts }}\n{% endfor %}", `reads p.hosts (templates/t.j2 line 1) as text, where an item of "ups" has a list there`},
		{"{% for p in ups %}{% if p.hosts %}x{% endif %}\n{% endfor %}", `tests "p.hosts" in an if`},
		{"{% for p in none %}{{ p.name }}{{ p.s }}{% for s in p.s %}{{ s }}{% endfor %}\n{% endfor %}", "reads p.s (templates/t.j2 line 1) both as text and as a list"},
		{"{% for p in none %}{{ p.name }}{% for s in p.s %}{{ s }}{% endfor %}{% for s in p.s %}{{ s.x }}{% endfor %}\n{% endfor %}", "loops over p.s (templates/t.j2 line 1) reading other fields from its items than another loop does"},
		{"{% for p in none %}{{ p.name }}{% for s in p.s %}{% for u in s.t %}{% endfor %}{% endfor %}\n{% endfor %}", "it takes a field only of the item of a loop over a list default"},
		{"{% for s in flag.x %}{% endfor %}\n", "it takes a field only of the item of a loop over a list default"},
		{"{% for p in none %}{{ p.name }}{% for s in p.items %}{% endfor %}\n{% endfor %}", "which Jinja finds as a method of the dict"},
		{"{{ cores }}\n", `refers to "cores" (templates/t.j2 line 1), which isn't a role variable`},
	} {
		got, out := templateReason(t, defaults, c.tmpl)
		// Reasons leave a template's literals out (#2220 rescan 43).
		if !strings.Contains(got, redactedText(c.want)) {
			t.Errorf("%q: reason %q, want %q (template %q)", c.tmpl, got, c.want, out)
		}
	}
	// A task loops over such a default only in a template.
	dir := t.TempDir()
	for p, s := range map[string]string{
		"defaults/main.yml": "---\nups: [{name: a, hosts: [x]}]\n",
		"tasks/main.yml":    "---\n- name: Each\n  file:\n    path: \"/srv/{{ item.name }}\"\n    state: directory\n  loop: \"{{ ups }}\"\n",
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
	if len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, `loops over "ups", whose items have lists in them`) {
		t.Errorf("review %+v", res.Review)
	}
}

func TestTemplateTranslates(t *testing.T) {
	defaults := "name: web\nflag: true\nport: 80\nitems: [a, b]\nmode: \"\"\nsites: [{port: 80}, {alias: b, port: 81}]\n"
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
		// A bool alone is its own value, which gets no line break back.
		{"{{ flag }}\n", `${flag ? "True" : "False"}`},
		{"{% if flag %}{{ flag }}{% endif %}\n", "%{ if flag ~}\n" + `${flag ? "True" : "False"}%{ endif }`},
		{"{{ flag | lower }}\n", "${flag}\n"},
		{"{{ name|hash(\"sha1\") }}\n", "${sha1_name}\n"},
		{"x={{ name }}\n", "x=${name}\n"},
		{"a\n{% block b %}\nx\n{% endblock b %}\n", "a\nx\n"},
		{"{% for s in sites %}\n{% if s.alias is defined %}{{ s.alias }}{% endif %} {{ s.port }}\n{% endfor %}", "%{ for s in sites ~}\n%{ if s.alias != null ~}\n${s.alias}%{ endif } ${s.port}\n%{ endfor }"},
		{"a {{ name|indent }}\n", "a ${indent_name_4}\n"},
		{"{{ ansible_managed | comment }}\n{{ name }} ${x}\n", "#\n# Ansible managed\n#\n${name} $${x}\n"},
		{"{{ ansible_managed }}", "Ansible managed"},
		{"a {{ name | indent(first=true, width=0) }}\n", "a ${indent_name_0_first}\n"},
	} {
		got, out := templateReason(t, defaults, c.tmpl)
		if got != "" || out != c.want {
			t.Errorf("%q: reason %q, template\n%q\nwant\n%q", c.tmpl, got, out, c.want)
		}
	}
}

// TestIndentSeparators checks the validation on a variable a template
// indents: Python's splitlines starts a line at each of these, which
// Jinja's indent then indents, and the step splits only at \n.
func TestIndentSeparators(t *testing.T) {
	noFreeTextRule(t)
	res := goldenRole(t, "jinja")
	var cond hcl.Expression
	for _, b := range parseHCL(t, res.Files["variables.tf"]).Blocks {
		if b.Type == "variable" && b.Labels[0] == "jinja_text" {
			cond = b.Body.Blocks[0].Body.Attributes["condition"].Expr
		}
	}
	if cond == nil {
		t.Fatal("no validation on jinja_text")
	}
	fns := map[string]function.Function{"concat": stdlib.ConcatFunc, "tonumber": funcs.MakeToFunc(cty.Number), "length": funcs.LengthFunc, "regexall": stdlib.RegexAllFunc}
	for v, ok := range map[string]bool{
		"a\nb\tc é": true, "": true,
		"a\rb": false, "a\r\nb": false, "a\vb": false, "a\fb": false, "a\x1cb": false, "a\x1db": false,
		"a\x1eb": false, "a\u0085b": false, "a\u2028b": false, "a\u2029b": false,
	} {
		ctx := &hcl.EvalContext{Variables: map[string]cty.Value{"var": cty.ObjectVal(map[string]cty.Value{"jinja_text": cty.StringVal(v)})}, Functions: fns}
		got, diags := cond.Value(ctx)
		if diags.HasErrors() {
			t.Fatal(diags)
		}
		if got.True() != ok {
			t.Errorf("%q: condition %v, want %v", v, got.True(), ok)
		}
	}
}

// convertFiles converts a role of files.
func convertFiles(t *testing.T, files map[string]string) Result {
	t.Helper()
	res, err := ConvertRole(writeRole(t, files))
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// TestTemplateManaged checks ansible_managed: ansible-core's default,
// with a note to change it where ansible.cfg does, unless the role sets
// it, which Ansible then leaves alone.
func TestTemplateManaged(t *testing.T) {
	task := "---\n- name: Render\n  template:\n    src: t.j2\n    dest: /etc/t.conf\n    mode: \"0644\"\n"
	res := convertFiles(t, map[string]string{"tasks/main.yml": task, "templates/t.j2": "{{ ansible_managed | comment }}\n"})
	if len(res.Review) != 0 || !strings.Contains(string(res.Files["main.circuit.hcl"]), `TODO(convert): Change the "Ansible managed" text`) {
		t.Fatalf("review %+v, circuit\n%s", res.Review, res.Files["main.circuit.hcl"])
	}
	res = convertFiles(t, map[string]string{"defaults/main.yml": "---\nansible_managed: mine\n", "tasks/main.yml": task, "templates/t.j2": "{{ ansible_managed | comment }}\n"})
	if len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, "{{ ansible_managed | comment }}") {
		t.Fatalf("review %+v", res.Review)
	}
}

// TestTemplateFamilySrc checks a src named by the host's family: one
// template per family the task runs on, and a refusal when one is missing.
func TestTemplateFamilySrc(t *testing.T) {
	for _, c := range []struct{ when, files, want string }{
		{"", "Debian RedHat", `source      = local.os_family[each.key] == "redhat" ? "${path.module}/templates/t-RedHat.tftpl" : { debian = "${path.module}/templates/t-Debian.tftpl" }[local.os_family[each.key]]`},
		{"ansible_facts.os_family == 'Debian'", "Debian", `source      = "${path.module}/templates/t-Debian.tftpl"`},
		{"", "Debian", "t-RedHat.j2 was not found in the role's templates/"},
		{"", "Debian RedHat Suse", "templates/t-RedHat.tftpl"},
	} {
		task := "---\n- name: Render\n  template:\n    src: \"t-{{ ansible_facts['os_family'] }}.j2\"\n    dest: /etc/t.conf\n    mode: \"0644\"\n"
		if c.when != "" {
			task += "  when: " + c.when + "\n"
		}
		files := map[string]string{"defaults/main.yml": "---\nname: web\n", "tasks/main.yml": task}
		for _, f := range strings.Fields(c.files) {
			files["templates/t-"+f+".j2"] = f + " {{ name }}\n"
		}
		res := convertFiles(t, files)
		got := string(res.Files["main.circuit.hcl"])
		if len(res.Review) > 0 {
			got = res.Review[0].Reason
		}
		// Reasons leave a template's literals out (#2220 rescan 43).
		if !strings.Contains(got, redactedText(c.want)) {
			t.Errorf("%q %q: got\n%s\nwant %q", c.when, c.files, got, c.want)
		}
		if c.files == "Debian RedHat" && string(res.Files["templates/t-RedHat.tftpl"]) != "RedHat ${name}\n" {
			t.Errorf("t-RedHat.tftpl is %q", res.Files["templates/t-RedHat.tftpl"])
		}
	}
}

// noFreeTextRule turns the structural rule off for a test of how a
// template's text translates, which needs the values it renders.
func noFreeTextRule(t *testing.T) {
	t.Helper()
	freeTextRule = false
	t.Cleanup(func() { freeTextRule = true })
}

// One test in an if on each of 40,000 lines is named in a few lookups,
// and its line found without counting from the start each time: the
// rest of the 1.2 MB template's conversion, its secret scans, take
// about two seconds of their own.
func TestTemplateManyIfsFast(t *testing.T) {
	start := time.Now()
	why, out := templateReason(t, "flag: true\n", strings.Repeat("{% if not flag %}\nx\n{% endif %}\n", 40_000))
	if why != "" || !strings.HasPrefix(out, "%{ if if_1 ~}") {
		t.Fatalf("%s %.40q", why, out)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("took %s", d)
	}
}
