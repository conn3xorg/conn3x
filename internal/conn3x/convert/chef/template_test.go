// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package chef

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"github.com/opentofu/opentofu/internal/lang/funcs"
)

// render is what each template step of res writes, by destination, with
// its mode, the .tftpl rendered with templatefile as Conn3x renders it.
func render(t *testing.T, res convert.Result) map[string][2]string {
	t.Helper()
	dir := t.TempDir()
	for p, b := range res.Files {
		if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, p), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	tmpl := funcs.MakeTemplateFileFunc(dir, func() map[string]function.Function { return nil }, nil)
	f, diags := hclsyntax.ParseConfig(res.HCL, "main.tf", hcl.InitialPos)
	if diags.HasErrors() {
		t.Fatal(diags)
	}
	ctx := &hcl.EvalContext{Variables: map[string]cty.Value{"path": cty.ObjectVal(map[string]cty.Value{"module": cty.StringVal(".")})}}
	val := func(b *hclsyntax.Body, k string, def cty.Value) cty.Value {
		a := b.Attributes[k]
		if a == nil {
			return def
		}
		v, diags := a.Expr.Value(ctx)
		if diags.HasErrors() {
			t.Fatal(diags)
		}
		return v
	}
	out := map[string][2]string{}
	for _, cb := range f.Body.(*hclsyntax.Body).Blocks {
		for _, sb := range cb.Body.Blocks {
			if sb.Type != "step" || sb.Body.Blocks[0].Type != "template" {
				continue
			}
			blk := sb.Body.Blocks[0].Body
			v, err := tmpl.Call([]cty.Value{val(blk, "source", cty.NilVal), val(blk, "vars", cty.EmptyObjectVal)})
			if err != nil {
				t.Fatalf("%s\n%s", err, res.HCL)
			}
			out[val(blk, "destination", cty.NilVal).AsString()] = [2]string{v.AsString(), val(blk, "mode", cty.StringVal("0644")).AsString()}
		}
	}
	return out
}

// TestTemplateMatchesCinc holds each template step of the templates
// cookbook, rendered with templatefile, to the bytes and mode Cinc left,
// as chef.gen.sh recorded them: Erubis's trimming around tags, Ruby's
// truthiness and to_s, ${ and %{ in text and in values, a node read the
// recipe sets below the template, a branch never run, and two resources
// rendering one source with other variables.
func TestTemplateMatchesCinc(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "templates.cinc.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cinc map[string]struct {
		OK    bool `json:"ok"`
		Files []struct {
			Path, Mode, Content string
		} `json:"files"`
	}
	if err := json.Unmarshal(b, &cinc); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(slices.Sorted(maps.Keys(cinc)), []string{"templates::default", "templates::platform"}) {
		t.Fatalf("templates.cinc.json has %v", slices.Sorted(maps.Keys(cinc)))
	}
	res, err := Convert(filepath.Join(cookbooks, "templates"), "templates::default", []string{cookbooks})
	if err != nil {
		t.Fatal(err)
	}
	rec := cinc["templates::default"]
	if len(res.Review) > 0 || res.Converted != 1+len(rec.Files) || !rec.OK {
		t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
	}
	got := render(t, res)
	for _, f := range rec.Files {
		if g := got[f.Path]; g != [2]string{f.Content, f.Mode} {
			t.Errorf("%s: the step writes, mode %s,\n%q\nCinc wrote, mode %s,\n%q", f.Path, g[1], g[0], f.Mode, f.Content)
		}
	}
	// Chef fails on platform_family? in a template, so it's left as Ruby
	// the converter doesn't translate.
	res, err = Convert(filepath.Join(cookbooks, "templates"), "templates::platform", []string{cookbooks})
	if err != nil {
		t.Fatal(err)
	}
	if cinc["templates::platform"].OK || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, notSubset) {
		t.Fatalf("Cinc ok %v, review %+v", cinc["templates::platform"].OK, res.Review)
	}
}

// Each reason a template stays for review, with what's left of the
// circuit holding no secret it reads.
func TestTemplateReview(t *testing.T) {
	const key = "-----BEGIN RSA PRIVATE KEY-----"
	for _, c := range []struct {
		name, props, erb string
		files            map[string]string
		why              string
	}{
		{"method", "variables(x: 'a')", "<%= @x.upcase %>", nil, notSubset + " (templates/default/t.erb line 1)"},
		{"interpolation", "variables(x: 'a')", `<%= "#{@x}" %>`, nil, notSubset},
		{"unset", "", "\n<%= @x %>", nil, "has a source that reads @x, which variables doesn't set (templates/default/t.erb line 2)"},
		{"list", "variables(x: ['a'])", "<%= @x %>", nil, notText},
		{"hash key", "variables(x: 'ab')", "<%= @x['a'] %>", nil, "reads a key of @x that isn't in a hash"},
		{"secret name", "variables(password: 'hunter2')", "<%= @password %>", nil, "reads @password, which looks like it holds a secret"},
		{"secret value", "variables(x: '" + key + "')", "<% if @x %>a<% end %>", nil, "reads @x, which looks like it holds a secret"},
		{"secret list", "variables(x: ['" + key + "'])", "<% @x.each do |i| %><%= i %><% end %>", nil, "reads @x, which looks like it holds a secret"},
		{"ohai", "", "<%= node['platform'] %>", nil, "reads node['platform'], which Ohai or chef-client sets"},
		{"unset node", "", "<%= node['a']['b'] %>", nil, "reads node['a']['b'], which no attribute file or recipe of the run sets (templates/default/t.erb line 1)"},
		{"escaped", "variables(x: 'a')", "<%== @x %>", nil, "has a source that uses <%==, which escapes HTML"},
		{"elsif alone", "", "<% elsif @x %>", nil, "has an elsif outside an if"},
		{"unless elsif", "variables(x: 1)", "<% unless @x %><% elsif @x %><% end %>", nil, "has an elsif outside an if"},
		{"end alone", "", "<% end %>", nil, "has Ruby in a <% %> tag other than"},
		{"no end", "variables(x: 1)", "<% if @x %>", nil, "has a source that has an if that doesn't end"},
		{"two statements", "variables(x: 1)", "<% if @x; end %>", nil, notSubset},
		{"loop test", "variables(x: [1])", "<% @x.each do |i| %><% if i %>a<% end %><% end %>", nil, "tests a loop's item"},
		{"loop of loop", "variables(x: [1])", "<% @x.each do |i| %><% i.each do |j| %><% end %><% end %>", nil, notSubset},
		{"hash", "variables(x: { 'a' => 1 })", "<% @x.each do |i| %><% end %>", nil, "walks something other than a list"},
		{"pairs", "variables(x: { 'a' => 1 })", "<% @x.each do |k, v| %><% end %>", nil, "has Ruby in a <% %> tag other than"},
		{"keyword", "variables(x: [1])", "<% @x.each do |null| %><% end %>", nil, "names a loop's item null"},
		{"carriage return", "", "a\r\n", nil, "has a source that has a carriage return"},
		{"byte order mark", "", "\uFEFFa\n", nil, "has a source that starts with a byte order mark"},
		// Ruby's node is the item here, not the node.
		{"node item", "variables(x: ['abc'])", "<% @x.each do |node| %><%= node['a'] %><% end %>", nil, "names a loop's item node"},
		{"node variable", "variables(node: 1)", "<%= @node %>", nil, "gives variables node at line 3, which Chef sets itself"},
		{"template_finder", "variables('template_finder' => 1)", "", nil, "gives variables template_finder at line 3"},
		{"variables", "variables 1", "", nil, "gives variables something other than a hash at line 3"},
		{"variable key", "variables('a b' => 1)", "", nil, "gives variables a key at line 3 that isn't one name, once"},
		{"sensitive", "sensitive 'yes'", "", nil, "gives sensitive something other than true or false at line 3"},
		{"local", "local true", "", nil, "sets local at line 3, which the converter doesn't convert yet"},
		{"helpers", "helpers({})", "", nil, "sets helpers at line 3"},
		{"atomic_update", "atomic_update false", "", nil, "sets atomic_update at line 3"},
		{"verify", "verify 'nginx -t -c %{path}'", "", nil, "sets verify at line 3"},
		{"cookbook", "cookbook 'b'", "", nil, "takes its source from another cookbook at line 3"},
		{"specific too", "", "a", map[string]string{"templates/ubuntu/t.erb": "b"}, "has the source t.erb in more than one place in templates/, default/t.erb, ubuntu/t.erb, where Chef picks one"},
		{"secret text", "", key + "\n", nil, "has the source templates/default/t.erb, which looks like it holds a secret"},
	} {
		t.Run(c.name, func(t *testing.T) {
			files := map[string]string{
				"recipes/default.rb":      "template '/etc/t' do\n  source 't.erb'\n  " + c.props + "\nend\n",
				"templates/default/t.erb": c.erb,
			}
			maps.Copy(files, c.files)
			res, err := cookbook(t, files)
			if err != nil {
				t.Fatal(err)
			}
			if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, c.why) {
				t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
			}
			for _, s := range []string{key, "hunter2"} {
				if strings.Contains(res.Review[0].Reason, s) || strings.Contains(string(res.HCL), s) || len(res.Files) > 0 {
					t.Fatalf("%q reached the circuit or the reason:\n%s\n%s", s, res.Review[0].Reason, res.HCL)
				}
			}
		})
	}
}

// A sensitive template renders to write_only, with Chef's 0644 set, as
// write_only's own default is 0600; vars name each value a tag prints,
// apart from a loop's item, and a template's own text that's a directive
// to templatefile is escaped.
func TestTemplateStep(t *testing.T) {
	res, err := cookbook(t, map[string]string{
		"recipes/default.rb":       "template '/etc/app.conf' do\n  source 'app.conf.erb'\n  sensitive true\n  variables(item: 'x', list: %w(a b))\nend\n",
		"templates/app.conf.erb":   "<%= @item %>${item}%{ if true }\n<% @list.each do |item| %><%= item %><%= @item %><% end %>",
		"attributes/default.rb":    "default['a'] = 1\n",
		"templates/other/unused.x": "",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"write_only = true", `mode       = "0644"`, `item   = "x"`, `item_2 = "x"`, `list   = ["a", "b"]`} {
		if !strings.Contains(string(res.HCL), want) {
			t.Errorf("no %s in\n%s", want, res.HCL)
		}
	}
	if got := render(t, res)["/etc/app.conf"][0]; got != "x${item}%{ if true }\naxbx" {
		t.Errorf("renders %q\n%s", got, res.Files)
	}
}

// Text an ERB tag splits can't come together as a templatefile directive
// (GHSA-474c-cggq-928f): each renders what Erubis writes, the $ or % and
// the { after the tag side by side, as text.
func TestTemplateSplitDirective(t *testing.T) {
	for src, want := range map[string]string{
		"$<%# c %>{1 + 1}":                       "${1 + 1}",
		"%<% if @t %>{ for x in [1] }<% end %>":  "%{ for x in [1] }",
		"$$<%# c %>{x}":                          "$${x}",
		"%%<% if @t %>{x}<% end %>":              "%%{x}",
		"a$<%= @v %>{b}%<% if @t %><% end %>{c}": "a$v{b}%{c}",
	} {
		res, err := cookbook(t, map[string]string{
			"recipes/default.rb":      "template '/etc/t' do\n  source 't.erb'\n  variables(t: true, v: 'v')\nend\n",
			"templates/default/t.erb": src,
		})
		if err != nil {
			t.Fatal(err)
		}
		if got := render(t, res)["/etc/t"][0]; got != want || len(res.Review) > 0 {
			t.Errorf("%q renders %q, review %+v; Erubis writes %q", src, got, res.Review, want)
		}
	}
}

// One source rendering empty for one resource and not for another gets a
// .tftpl for each, whichever comes first.
func TestTemplateEmptyTftpl(t *testing.T) {
	for _, first := range []string{"false", "true"} {
		second := map[string]string{"false": "true", "true": "false"}[first]
		res, err := cookbook(t, map[string]string{
			"recipes/default.rb":      "template '/etc/a' do\n  source 't.erb'\n  variables(f: " + first + ")\nend\ntemplate '/etc/b' do\n  source 't.erb'\n  variables(f: " + second + ")\nend\n",
			"templates/default/t.erb": "<% if @f %>x<% end %>",
		})
		if err != nil {
			t.Fatal(err)
		}
		got := render(t, res)
		want := map[string]string{"false": "", "true": "x"}
		if got["/etc/a"][0] != want[first] || got["/etc/b"][0] != want[second] || len(res.Files) != 2 {
			t.Errorf("f: %s first: renders %q, files %d", first, got, len(res.Files))
		}
	}
}

// Twelve thousand variables of one value, each printed, are named in a
// few lookups each.
func TestTemplateManyEqualValuesFast(t *testing.T) {
	var vars []string
	var tmpl strings.Builder
	for i := range 12_000 {
		vars = append(vars, fmt.Sprintf("x%d: 'v'", i))
		fmt.Fprintf(&tmpl, "<%%= @x%d %%>\n", i)
	}
	dir, _ := chefRepoOf(t, "template '/v' do\n  source 't.erb'\n  variables("+strings.Join(vars, ", ")+")\nend\n", map[string]string{"cookbooks/s/templates/t.erb": tmpl.String()}, nil)
	start := time.Now()
	res, err := ConvertRepo(dir, "recipe[s]", "", "", nil)
	if err != nil || len(res.Review) > 0 {
		t.Fatalf("%v, review %+v", err, res.Review[:min(1, len(res.Review))])
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("took %s", d)
	}
	if got := string(res.Files["templates/s/t.tftpl"]); !strings.HasPrefix(got, "${x0}\n${x1}\n") {
		t.Errorf("%.40q", got)
	}
}
