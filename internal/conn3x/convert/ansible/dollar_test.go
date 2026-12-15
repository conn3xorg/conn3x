// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"
	"github.com/zclconf/go-cty/cty/function/stdlib"
	"gopkg.in/yaml.v3"

	"github.com/opentofu/opentofu/internal/lang/funcs"
)

// render evaluates an HCL expression with the values each test's facts
// and defaults have, as a run would.
func render(t *testing.T, src string) string {
	t.Helper()
	e, diags := hclsyntax.ParseExpression([]byte(src), "x.hcl", hcl.Pos{Line: 1, Column: 1})
	if diags.HasErrors() {
		t.Fatalf("%s: %s", src, diags)
	}
	str := func(m map[string]string) cty.Value {
		o := map[string]cty.Value{}
		for k, v := range m {
			o[k] = cty.StringVal(v)
		}
		return cty.ObjectVal(o)
	}
	ctx := &hcl.EvalContext{
		Variables: map[string]cty.Value{
			"var":   str(map[string]string{"price": "5", "suffix": "x", "other": "z"}),
			"local": cty.ObjectVal(map[string]cty.Value{"name": cty.StringVal("web"), "os_distribution": str(map[string]string{"h": "Ubuntu"}), "os_version": str(map[string]string{"h": "24.04"})}),
			"name":  cty.StringVal("h"),
			"each":  str(map[string]string{"key": "h"}),
			"data": cty.ObjectVal(map[string]cty.Value{"conn3x_command": cty.ObjectVal(map[string]cty.Value{
				"ansible_processor_vcpus": cty.ObjectVal(map[string]cty.Value{"h": str(map[string]string{"stdout": "4\n"})}),
			})}),
		},
		Functions: map[string]function.Function{"nonsensitive": funcs.NonsensitiveFunc, "chomp": stdlib.ChompFunc},
	}
	v, diags := e.Value(ctx)
	if diags.HasErrors() {
		t.Fatalf("%s: %s", src, diags)
	}
	return v.AsString()
}

// A literal $ right before a generated ${expr} would join it into HCL's
// $${ escape and write the expression's text, so it's written as ${"$"}.
// A $ or % anywhere else stays as it is.
func TestDollarBeforeInterpolation(t *testing.T) {
	p := refMark("var.price")
	for _, c := range []struct{ in, hcl, ansible string }{
		{"cost $" + p + "\n", `"cost ${"$"}${var.price}\n"`, "cost $5\n"},
		{"$$" + p, `"${"$$"}${var.price}"`, "$$5"},
		{"%$" + p, `"${"%$"}${var.price}"`, "%$5"},
		{"50%" + p, `"50%${var.price}"`, "50%5"},
		{"a $ b %% $$ " + p + " c$", `"a $ b %% $$ ${var.price} c$"`, "a $ b %% $$ 5 c$"},
		{"${x} " + p + " %{y}$", `"$${x} ${var.price} %%{y}$"`, "${x} 5 %{y}$"},
	} {
		got := markTemplate(c.in)
		if got != c.hcl {
			t.Errorf("markTemplate(%q) = %s, want %s", c.in, got, c.hcl)
		}
		if r := render(t, got); r != c.ansible {
			t.Errorf("%s renders %q, Ansible prints %q", got, r, c.ansible)
		}
	}

	r := &role{defaults: map[string]*roleDefault{"name": {value: "web"}}, computed: map[string]string{"name": `"web"`}}
	h, v, _, ok := r.textExpr("'$' + name ~ '$'", "k", "item")
	if want := `"${"$"}${local.name}$"`; !ok || h != want || render(t, h) != v || v != "$web$" {
		t.Errorf("textExpr: got %s %q %v, want %s rendering $web$", h, v, ok, want)
	}

	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(`k: "$${{ ansible_processor_vcpus }}$"`), &doc); err != nil {
		t.Fatal(err)
	}
	got, _ := factExpr(doc.Content[0].Content[1])
	if want := `"${"$$"}${nonsensitive(chomp(data.conn3x_command.ansible_processor_vcpus[each.key].stdout))}$"`; got != want || render(t, got) != "$$4$" {
		t.Errorf("factExpr: got %s, want %s rendering $$4$", got, want)
	}

	res, err := ConvertRole(writeRole(t, map[string]string{
		"tasks/main.yml": `- include_vars: "{{ item }}"
  with_first_found:
    - "{{ ansible_facts.distribution }}-${{ ansible_facts.distribution_version }}.yml"
    - default.yml
- package: {name: "{{ web_pkg }}"}
`,
		"vars/Ubuntu-$24.04.yml": "web_pkg: apache2\n",
		"vars/default.yml":       "web_pkg: other\n",
	}))
	if err != nil {
		t.Fatal(err)
	}
	main := string(res.Files["main.circuit.hcl"])
	m := regexp.MustCompile(`\[for f in \[(".*?")(?:, |\])`).FindStringSubmatch(main)
	if want := `"${local.os_distribution[name]}-${"$"}${local.os_version[name]}.yml"`; m == nil || m[1] != want || render(t, m[1]) != "Ubuntu-$24.04.yml" {
		t.Errorf("first_found: want %s rendering Ubuntu-$24.04.yml in\n%s", want, main)
	}
	if !strings.Contains(main, `vars_files = [`) {
		t.Errorf("first_found: no vars_files in\n%s", main)
	}
}

// The guard holds end to end: in a list default's items, where the $ is
// before {{ }} or a quoted '$' inside it, on both sides of an inline if;
// in a default built from a host fact a template prints; and in a
// first_found name with a quoted '$' inside the braces.
func TestDollarGuardEndToEnd(t *testing.T) {
	res, err := ConvertRole(writeRole(t, map[string]string{
		"defaults/main.yml": `suffix: x
other: z
names:
  - "${{ suffix }}"
  - "{{ '$' + other }}"
  - "{{ '%$' + suffix if suffix else '$' + other }}"
  - "{{ '$$' + suffix if not suffix else '$%$' + other }}"
cpus: "$${{ ansible_processor_vcpus }}"
`,
		"templates/s.j2": "{% for n in names %}\n{{ n }}\n{% endfor %}\nn={{ cpus }}\nend\n",
		"tasks/main.yml": "- template: {src: s.j2, dest: /etc/s}\n",
	}))
	if err != nil {
		t.Fatal(err)
	}
	var all string
	for _, f := range res.Files {
		all += string(f)
	}

	m := regexp.MustCompile(`(?s)names = var\.names != null \? var\.names : \[\n(.*?),\n\s*\]`).FindStringSubmatch(all)
	if m == nil {
		t.Fatalf("textExpr: no names local in\n%s", all)
	}
	var items []string
	for _, l := range strings.Split(m[1], ",\n") {
		items = append(items, strings.TrimSpace(l))
	}
	for i, c := range []struct{ hcl, ansible string }{
		{`"${"$"}${var.suffix}"`, "$x"},
		{`"${"$"}${var.other}"`, "$z"},
		{`var.suffix != "" ? "${"%$"}${var.suffix}" : "${"$"}${var.other}"`, "%$x"},
		{`var.suffix == "" ? "${"$$"}${var.suffix}" : "${"$%$"}${var.other}"`, "$%$z"},
	} {
		if i >= len(items) || items[i] != c.hcl {
			t.Errorf("textExpr: names[%d] want %s in\n%s", i, c.hcl, m[0])
			continue
		}
		if r := render(t, items[i]); r != c.ansible {
			t.Errorf("textExpr: %s renders %q, Ansible prints %q", items[i], r, c.ansible)
		}
	}
	if len(items) != 4 {
		t.Errorf("textExpr: want 4 names in\n%s", m[0])
	}

	f := regexp.MustCompile(`cpus\s+= var\.cpus != null \? var\.cpus : (".*")\n`).FindStringSubmatch(all)
	if want := `"${"$$"}${nonsensitive(chomp(data.conn3x_command.ansible_processor_vcpus[each.key].stdout))}"`; f == nil || f[1] != want || render(t, f[1]) != "$$4" {
		t.Errorf("factExpr: want cpus = %s rendering $$4 in\n%s", want, all)
	}

	res, err = ConvertRole(writeRole(t, map[string]string{
		"tasks/main.yml": `- include_vars: "{{ item }}"
  with_first_found:
    - "{{ '$' + ansible_distribution }}.yml"
    - default.yml
- package: {name: "{{ web_pkg }}"}
`,
		"vars/$Ubuntu.yml": "web_pkg: apache2\n",
		"vars/default.yml": "web_pkg: other\n",
	}))
	if err != nil {
		t.Fatal(err)
	}
	main := string(res.Files["main.circuit.hcl"])
	ff := regexp.MustCompile(`\[for f in \[(".*?")(?:, |\])`).FindStringSubmatch(main)
	if want := `"${"$"}${local.os_distribution[name]}.yml"`; ff == nil || ff[1] != want || render(t, ff[1]) != "$Ubuntu.yml" {
		t.Errorf("first_found: want %s rendering $Ubuntu.yml in\n%s", want, main)
	}
}
