// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"github.com/opentofu/opentofu/internal/conn3x/convert/puppet/pp"
	"github.com/opentofu/opentofu/internal/lang/funcs"
)

// renderTemplates is what each template step of res writes on node, by its
// destination's base name, rendered with templatefile as Conn3x renders
// it, with the host data in hd; a step whose vars fail to evaluate, as a
// plan does, is in failed.
func renderTemplates(t *testing.T, res, hd convert.Result, node string) (map[string]string, map[string]bool) {
	t.Helper()
	dir := t.TempDir()
	for p, b := range hd.Files {
		res.Files[filepath.Join(hieraDir, p)] = b
	}
	for p, b := range res.Files {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tmpl := funcs.MakeTemplateFileFunc(dir, func() map[string]function.Function { return nil }, nil)
	f, diags := hclsyntax.ParseConfig(res.HCL, "main.tf", hcl.InitialPos)
	if diags.HasErrors() {
		t.Fatal(diags)
	}
	ctx := &hcl.EvalContext{
		Variables: map[string]cty.Value{
			"each": cty.ObjectVal(map[string]cty.Value{"key": cty.StringVal(node)}),
			"path": cty.ObjectVal(map[string]cty.Value{"module": cty.StringVal(dir)}),
		},
		Functions: map[string]function.Function{"provider::conn3x::hostdata": hostdataFunc, "lookup": funcs.LookupFunc},
	}
	out, failed := map[string]string{}, map[string]bool{}
	for _, cb := range f.Body.(*hclsyntax.Body).Blocks {
		for _, sb := range cb.Body.Blocks {
			if sb.Type != "step" || sb.Body.Blocks[0].Type != "template" {
				continue
			}
			attrs := sb.Body.Blocks[0].Body.Attributes
			dest, _ := attrs["destination"].Expr.Value(ctx)
			name := filepath.Base(dest.AsString())
			src, diags := attrs["source"].Expr.Value(ctx)
			vars := cty.EmptyObjectVal
			if a := attrs["vars"]; a != nil {
				var more hcl.Diagnostics
				vars, more = a.Expr.Value(ctx)
				diags = append(diags, more...)
			}
			if diags.HasErrors() {
				failed[name] = true
				continue
			}
			v, err := tmpl.Call([]cty.Value{src, vars})
			if err != nil {
				t.Fatalf("%s: %s", name, err)
			}
			out[name] = v.AsString()
		}
	}
	return out, failed
}

// TestTemplateMatchesOpenVox converts each class of the templates
// fixture, and its Hiera with -hiera, and checks that each template step
// renders, on each node, the bytes OpenVox wrote: every way a tag trims,
// loops, conditions on what Puppet takes as true, a parameter tag with
// defaults, what <%= %> prints, and a value Hiera sets on one node; and
// that where OpenVox refused the catalog, for a parameter missing, not
// declared or not of its type, a class's local variable, or an if with
// nothing in it, nothing converts. It also holds where a tag ends and
// how %%> is written, and parameters of each type the converter checks.
// templates.openvox.json is written by puppet.gen.sh templates; and the
// same for template() ERB files, with @x, scope[] and scope.lookupvar,
// Ruby's tests and trimming, in templates-erb.openvox.json, written by
// puppet.gen.sh templates_erb.
func TestTemplateMatchesOpenVox(t *testing.T) {
	want := map[string]struct {
		OK    bool              `json:"ok"`
		Files map[string]string `json:"files"`
	}{}
	for name, n := range map[string]int{"templates.openvox.json": 36, "templates-erb.openvox.json": 10} {
		b, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		before := len(want)
		if err := json.Unmarshal(b, &want); err != nil {
			t.Fatal(err)
		}
		if len(want)-before != n {
			t.Fatalf("OpenVox applied %d classes and nodes in %s", len(want)-before, name)
		}
	}
	repo := filepath.Join("testdata", "templates")
	hd, err := ConvertHiera(repo)
	if err != nil {
		t.Fatal(err)
	}
	reads := 0
	for run, w := range want {
		class, node, _ := strings.Cut(run, " ")
		res, err := ConvertClass(repo, class)
		if err != nil {
			t.Fatal(err)
		}
		// OpenVox takes these, in ways the converter doesn't follow.
		if why := map[string]string{
			"templates::empty_if_ws":  "has an if with nothing in it, and a template that ends in a tag or <%% after it",
			"templates::tail_comment": "ends in a comment or <%% after text, which OpenVox leaves out",
		}[class]; why != "" {
			if !w.OK || res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, why) {
				t.Errorf("%s: OpenVox succeeded %v, and %d steps convert, review %+v", run, w.OK, res.Converted, res.Review)
			}
			continue
		}
		if !w.OK {
			why := map[string]string{
				"templates::missing":       "renders templates/tag.epp without $name, which has no default, so Puppet refuses the catalog",
				"templates::extra":         "passes templates/tag.epp $colour, which its parameter tag doesn't declare, so Puppet refuses the catalog",
				"templates::scope":         "reads $local, which isn't set in templates/scope.epp",
				"templates::empty_if":      "renders templates/empty_if.epp, which has an if with nothing in it, which Puppet takes as having no effect (templates/templates/empty_if.epp line 1), so Puppet refuses the catalog",
				"templates::empty_if_trim": "renders templates/empty_if_trim.epp, which has an if with nothing in it, which Puppet takes as having no effect (templates/templates/empty_if_trim.epp line 1), so Puppet refuses the catalog",
				"templates::badtype":       "gives templates/types.epp's $i a value that isn't of its data type, Integer, so Puppet refuses the catalog",
				"templates::baddefault":    "gives templates/baddefault.epp's $v a value that isn't of its data type, Boolean, so Puppet refuses the catalog",
			}[class]
			if res.Converted != 0 || len(res.Review) != 1 || why == "" || !strings.Contains(res.Review[0].Reason, why) {
				t.Errorf("%s: OpenVox failed, and %d steps convert, review %+v", run, res.Converted, res.Review)
			}
			continue
		}
		if len(res.Review) > 0 || res.Converted != len(w.Files) {
			t.Fatalf("%s: converted %d, review %+v", run, res.Converted, res.Review)
		}
		if strings.Contains(string(res.HCL), "hostdata") {
			reads++
		}
		got, failed := renderTemplates(t, res, hd, node)
		for name, content := range w.Files {
			if failed[name] || got[name] != content {
				t.Errorf("%s %s: the step writes %q, failed %v; OpenVox wrote %q", run, name, got[name], failed[name], content)
			}
		}
	}
	// templates::host and templates::erb_vars, on both nodes.
	if reads != 4 {
		t.Errorf("%d runs read host data", reads)
	}
}

// Each reason an EPP template stays for review, with no secret it reads
// in what's left of the circuit.
func TestConvertClassTemplateReview(t *testing.T) {
	const key = "-----BEGIN RSA PRIVATE KEY-----"
	for _, c := range []struct {
		name, call, tmpl, why string
	}{
		{"computed path", "epp(\"a/${n}\")", "x", "renders a template whose path it computes"},
		{"no arguments", "epp()", "x", "calls epp with 0 arguments, which Puppet refuses"},
		{"not a hash", "epp('a/t.epp', ['x'])", "x", "passes epp parameters that aren't written as a hash"},
		{"key", "epp('a/t.epp', { $n => 1 })", "x", "passes epp a parameter whose name isn't plain text"},
		{"bad path", "epp('a/../t.epp')", "x", "isn't a plain path in a module's templates/"},
		{"no module", "epp('b/t.epp')", "x", "and b isn't a module on the modulepath"},
		{"no file", "epp('a/u.epp')", "x", "isn't a file the converter can read in the module's templates/ by that exact name"},
		{"inline", "inline_epp('<%= 1 %>')", "x", "calls inline_epp, a function the reader doesn't take"},
		{"param unsettled", "epp('a/t.epp', { 'v' => $nope })", "x", "passes epp $v, which reads $nope"},
		{"function", "epp('a/t.epp')", "<%= upcase('x') %>", "has Puppet in a tag the reader doesn't take: calls upcase, a function the reader doesn't take (templates/a/t.epp line 1)"},
		{"method", "epp('a/t.epp')", "<%= 'x'.upcase %>", "calls the method upcase"},
		{"facts", "epp('a/t.epp')", "<%= $facts['os']['family'] %>", "reads $facts, which comes from the host"},
		{"top scope", "epp('a/t.epp')", "<%= $::fqdn %>", "reads the top-scope $::fqdn"},
		{"unset", "epp('a/t.epp')", "\n<%= $x %>", "reads $x, which isn't set in a/t.epp; it may be a fact or set in site.pp, which convert puppet -class doesn't read (templates/a/t.epp line 2)"},
		{"assignment", "epp('a/t.epp')", "<% $x = 1 %>", "has Puppet in a <% %> tag other than"},
		{"list", "epp('a/t.epp', { 'v' => [1] })", "<%= $v %>", eppText},
		{"float", "epp('a/t.epp', { 'v' => 1.5 })", "<%= $v %>", eppText},
		{"hash each", "epp('a/t.epp', { 'v' => { 'k' => 1 } })", "<% $v.each |$i| { %><% } %>", "walks something other than a list"},
		{"hash list item", "epp('a/t.epp', { 'v' => [[1]] })", "<% $v.each |$i| { %><% } %>", "walks a list with an item that isn't text"},
		{"item test", "epp('a/t.epp', { 'v' => ['x'] })", "<% $v.each |$i| { %><% if $i { %>y<% } %><% } %>", "tests a loop's item other than printing it whole"},
		{"item index", "epp('a/t.epp', { 'v' => ['x'] })", "<% $v.each |$i| { %><%= $i[0] %><% } %>", "prints a loop's item other than printing it whole"},
		{"item keyword", "epp('a/t.epp', { 'v' => ['x'] })", "<% $v.each |$for| { %><% } %>", "names a loop's item $for, which templatefile reads"},
		{"param default", "epp('a/t.epp')", "<%- | $v = $nope | -%>", "has $v's default, which reads $nope"},
		{"param tag", "epp('a/t.epp')", "<%- | $v $w | -%>", "has a parameter tag the reader doesn't take: expects ',' after a parameter"},
		{"secret text", "epp('a/t.epp')", key + "\n", "looks like it holds a secret, such as a private key"},
		{"secret split", "epp('a/t.epp')", "-----BEGIN RSA <%# c %>PRIVATE KEY-----\nMIIEow\n", "looks like it holds a secret, such as a private key"},
		{"secret name", "epp('a/t.epp', { 'password' => 'hunter2' })", "<%= $password %>", "prints a value that holds a secret"},
		{"secret list", "epp('a/t.epp', { 'v' => ['" + key + "'] })", "<% $v.each |$i| { %><% } %>", "walks a list that holds a secret"},
		{"not NFC", "epp('a/t.epp', { 'v' => \"e\u0301\" })", "<%= $v %>", "prints text that isn't in Unicode NFC"},
		{"control", "epp('a/t.epp', { 'v' => \"a\\u0001\" })", "<%= $v %>", "prints a control character"},
		{"list NFC", "epp('a/t.epp', { 'v' => [\"e\u0301\"] })", "<% $v.each |$i| { %><% } %>", "walks a list with text that isn't in Unicode NFC"},
		{"not closed", "epp('a/t.epp')", "<% if true { %>", "has an if that doesn't end"},
		{"self", "epp('a/t.epp')", "<%- | $v = epp('a/t.epp') | -%>", "renders a/t.epp inside itself, which Puppet never finishes"},
		{"self in a tag", "epp('a/t.epp')", "<%= epp('a/t.epp') %>", "renders a/t.epp inside itself"},
		{"sized type", "epp('a/t.epp', { 'v' => 'x' })", "<%- | String[1] $v | -%>", "declares $v with a data type the converter doesn't check"},
		{"other type", "epp('a/t.epp', { 'v' => 'x' })", "<%- | Variant[String] $v | -%>", "declares $v with a data type the converter doesn't check"},
		{"secret item", "epp('a/t.epp', { 'l' => ['hunter2'] })", "<% $l.each |$password| { %><%= $password %><% } %>", "names a loop's item $password, which looks like it holds a secret"},
		{"regex", "epp('a/t.epp')", "<%= 'a' =~ /%>/ %>", "has a tag with a / or an @"},
	} {
		t.Run(c.name, func(t *testing.T) {
			files := map[string]string{"modules/a/manifests/init.pp": "class a {\n  file { '/srv/t': content => " + c.call + " }\n}\n", "modules/a/templates/t.epp": c.tmpl}
			res, err := convertRepo(t, files)
			if err != nil {
				t.Fatal(err)
			}
			if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, c.why) {
				t.Fatalf("converted %d, review %+v; want %s", res.Converted, res.Review, c.why)
			}
			if strings.Contains(string(res.HCL)+res.Review[0].Reason, "BEGIN RSA") || strings.Contains(res.Review[0].Reason, "hunter2") {
				t.Errorf("shows a secret:\n%s", res.HCL)
			}
		})
	}
}

// What a template renders converts only as the whole of a file's
// content; what Hiera sets per host goes into one only as a whole
// variable it prints.
func TestConvertClassTemplateWhole(t *testing.T) {
	for _, c := range []struct{ name, class, tmpl, why string }{
		{"attribute", "file { '/srv/t': ensure => file, content => 'x', mode => epp('a/t.epp') }", "x", "sets mode to what a template renders"},
		{"interpolated", "$x = epp('a/t.epp')\n  file { '/srv/t': content => \"${x}!\" }", "x", "reads $x, which a template renders"},
		{"in a test", "if epp('a/t.epp') == 'x' { file { '/srv/t': content => 'x' } }", "x", "renders a template where the converter reads one only as the whole of a file's content"},
		{"printed", "$x = epp('a/t.epp')\n  file { '/srv/t': content => epp('a/u.epp', { 'v' => $x }) }", "x", "prints what another template renders"},
		{"host tested", "file { '/srv/t': content => epp('a/u.epp', { 'v' => $p }) }", "", "reads $v, which Hiera sets per host as a::p"},
		{"host indexed", "file { '/srv/t': content => epp('a/w.epp', { 'v' => $p }) }", "", "reads $v, which Hiera sets per host as a::p"},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, err := convertRepo(t, map[string]string{
				"hiera.yaml": lookupHiera, "data/nodes/web1.yaml": "a::p: web1\n",
				"modules/a/manifests/init.pp": "class a ($p = 'd') {\n  " + c.class + "\n}\n",
				"modules/a/templates/t.epp":   c.tmpl,
				"modules/a/templates/u.epp":   map[string]string{"printed": "<%= $v %>"}[c.name] + map[string]string{"host tested": "<% if $v { %>y<% } %>"}[c.name],
				"modules/a/templates/w.epp":   "<%= $v[0] %>",
			})
			if err != nil {
				t.Fatal(err)
			}
			if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, c.why) {
				t.Fatalf("converted %d, review %+v; want %s", res.Converted, res.Review, c.why)
			}
		})
	}
}

// A template step takes the file's owner, group, mode and validate_cmd,
// and the notes a file step does; the same template rendered with other
// parameters is a second .tftpl, and with the same ones, the same.
func TestConvertClassTemplateStep(t *testing.T) {
	res, err := convertRepo(t, map[string]string{
		"modules/a/manifests/init.pp": "class a {\n" +
			"  file { '/srv/a/x': content => epp('a/t.epp', { 'v' => true }), owner => 'app', group => 'app', mode => '0600', validate_cmd => '/bin/check %' }\n" +
			"  file { '/srv/a/y': content => epp('a/t.epp', { 'v' => false }) }\n" +
			"  file { '/srv/a/z': content => epp('a/t.epp', { 'v' => true }) }\n" +
			"  file { '/srv/a/e': content => epp('a/e.epp') }\n}\n",
		"modules/a/templates/t.epp": "<%- | Boolean $v | -%>\n<% if $v { -%>\non\n<% } else { -%>\noff\n<% } -%>\n",
		"modules/a/templates/e.epp": "",
	})
	if err != nil || res.Converted != 4 || len(res.Review) != 0 {
		t.Fatalf("%v, converted %d, review %+v", err, res.Converted, res.Review)
	}
	for name, want := range map[string]string{"templates/a/t.tftpl": "on\n", "templates/a/t_2.tftpl": "off\n", "templates/a/e.tftpl": ""} {
		if got, ok := res.Files[name]; !ok || string(got) != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	hcl := strings.Join(strings.Fields(string(res.HCL)), " ")
	for _, want := range []string{
		`destination = "/srv/a/x" source = "${path.module}/templates/a/t.tftpl" owner = "app" group = "app" mode = "0600" validate = "/bin/check %s"`,
		`source = "${path.module}/templates/a/t_2.tftpl"`, parentNote,
	} {
		if !strings.Contains(hcl, want) {
			t.Errorf("no %s in\n%s", want, hcl)
		}
	}
	if strings.Count(hcl, "templates/a/t.tftpl") != 2 || strings.Contains(hcl, "vars") {
		t.Errorf("%s", hcl)
	}
}

// A value Hiera sets per host, printed whole, is a var that reads host
// data, with a note on the step, and the circuit names the conn3x provider.
func TestConvertClassTemplateHost(t *testing.T) {
	res, err := convertRepo(t, map[string]string{
		"hiera.yaml": lookupHiera, "data/nodes/web1.yaml": "a::p: web1\n",
		"modules/a/manifests/init.pp": "class a ($p = 'd') {\n  file { '/srv/t': content => epp('a/t.epp', { 'v' => $p }) }\n}\n",
		"modules/a/templates/t.epp":   "[<%= $v %>] <%= $a::p %>\n",
	})
	if err != nil || res.Converted != 1 || len(res.Review) != 0 {
		t.Fatalf("%v, converted %d, review %+v", err, res.Converted, res.Review)
	}
	hcl := strings.Join(strings.Fields(string(res.HCL)), " ")
	for _, want := range []string{`a_p = lookup(provider::conn3x::hostdata(`, `v = lookup(provider::conn3x::hostdata(`, "renders v from a::p in the host data", `source = "terraform.io/builtin/conn3x"`} {
		if !strings.Contains(hcl, want) {
			t.Errorf("no %s in\n%s", want, hcl)
		}
	}
	if string(res.Files["templates/a/t.tftpl"]) != "[${v}] ${a_p}\n" {
		t.Errorf("%q", res.Files["templates/a/t.tftpl"])
	}
}

// A template that renders itself, through a default or another
// template, or templates nested past maxEppDepth, stay for review, well
// before the stack overflows, which took the converter 49 seconds before
// it had a cap.
func TestConvertClassTemplateRecursion(t *testing.T) {
	chain := map[string]string{}
	for i := 1; i <= maxEppDepth+1; i++ {
		chain["modules/a/templates/c"+strconv.Itoa(i)+".epp"] = "<%- | $v = epp('a/c" + strconv.Itoa(i+1) + ".epp') | -%>"
	}
	chain["modules/a/templates/c"+strconv.Itoa(maxEppDepth+2)+".epp"] = "x"
	for _, c := range []struct {
		name  string
		files map[string]string
		why   string
	}{
		{"mutual", map[string]string{"modules/a/templates/t.epp": "<%- | $v = epp('a/u.epp') | -%>", "modules/a/templates/u.epp": "<%- | $v = epp('a/t.epp') | -%>"},
			"renders a/t.epp inside itself, which Puppet never finishes"},
		{"deep", chain, "renders templates inside templates more than 8 deep"},
	} {
		t.Run(c.name, func(t *testing.T) {
			call := map[string]string{"mutual": "a/t.epp", "deep": "a/c1.epp"}[c.name]
			c.files["modules/a/manifests/init.pp"] = "class a {\n  file { '/srv/t': content => epp('" + call + "') }\n}\n"
			start := time.Now()
			res, err := convertRepo(t, c.files)
			if err != nil {
				t.Fatal(err)
			}
			if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, c.why) {
				t.Fatalf("converted %d, review %+v; want %s", res.Converted, res.Review, c.why)
			}
			backstop(t, start)
		})
	}
}

// backstop fails t when the conversion since start took more than 30
// seconds, far past the second or so the linear cost takes and far
// short of the minutes the quadratic cost each test guards against
// would; under -race or -cover, which slow code unevenly, it doesn't.
func backstop(t *testing.T, start time.Time) {
	t.Helper()
	if d := time.Since(start); d > 30*time.Second && !slowInstrumented() {
		t.Errorf("took %s", d)
	}
}

// Defaults that each render templates in turn multiply: eight templates
// of ten such defaults would render ten million. Each render costs work,
// so past maxEppWork the file stays for review, quickly; a class of 2,040
// files from small templates converts.
func TestConvertClassTemplateRenders(t *testing.T) {
	files := map[string]string{"modules/a/manifests/init.pp": "class a {\n  file { '/srv/t': content => epp('a/t0.epp') }\n}\n", "modules/a/templates/t7.epp": ""}
	for i := 0; i < 7; i++ {
		var ps []string
		for j := 0; j < 10; j++ {
			ps = append(ps, "$p"+strconv.Itoa(j)+" = epp('a/t"+strconv.Itoa(i+1)+".epp')")
		}
		files["modules/a/templates/t"+strconv.Itoa(i)+".epp"] = "<%- | " + strings.Join(ps, ", ") + ", $z = 1 | -%>"
	}
	start := time.Now()
	res, err := convertRepo(t, files)
	if err != nil {
		t.Fatal(err)
	}
	if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, "renders templates that take more than 16 MB of work in the class") {
		t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
	}
	// Without the budget, this ran for six minutes.
	backstop(t, start)
	var b strings.Builder
	b.WriteString("class a {\n")
	for i := range 2040 {
		fmt.Fprintf(&b, "  file { '/srv/a/f%d': content => epp('a/t.epp', { 'n' => 'f%d' }), mode => '0644' }\n", i, i)
	}
	b.WriteString("}\n")
	res, err = convertRepo(t, map[string]string{"modules/a/manifests/init.pp": b.String(), "modules/a/templates/t.epp": "<%- | String $n | -%>\nname=<%= $n %>\n"})
	if err != nil || res.Converted != 2040 || len(res.Review) != 0 {
		t.Fatalf("%v, converted %d, review %+v", err, res.Converted, res.Review[:min(1, len(res.Review))])
	}
}

// A value is walked, printed or tested once however many tags read it,
// and what that takes is charged to the class's work: a megabyte of
// list or text in tens of thousands of tags, which uncached took several
// milliseconds a tag, is quick, and many such values in many templates
// go to review.
func TestConvertClassTemplateWork(t *testing.T) {
	items := make([]string, 99_000)
	for i := range items {
		items[i] = "  - item" + strconv.Itoa(i)
	}
	long := strings.Repeat("x", 1<<20)
	for _, c := range []struct {
		name, call, tmpl, why string
		renders               int
	}{
		{"walked", "epp('a/t.epp', { 'l' => $l })", strings.Repeat("<% $l.each |$i| { %><% } %>\n", 30_000), "", 1},
		{"printed", "epp('a/t.epp', { 's' => $s })", strings.Repeat("<%= $s %>", 30_000), "", 1},
		{"tested", "epp('a/t.epp', { 's' => $s })", strings.Repeat("<% if $s == 'x' { %>y<% } %>", 30_000), "", 1},
		{"literal walked", "epp('a/t.epp', { 's' => $s })", strings.Repeat("<% [$s, $s, $s, $s].each |$i| { %><% } %>", 4000), "", 1},
		{"in many templates", "epp('a/t.epp', { 's' => $s })", "<%= $s %>", "renders templates that take more than 16 MB of work", 40},
		// lookup() is charged as a variable is, in epp()'s parameters,
		// in a default and in a tag, however its code is spaced.
		{"lookup passed", "epp('a/t0.epp')", "", "renders templates that take more than 16 MB of work", 1},
		{"lookup in tags", "epp('a/t.epp')", lookupTags(), "renders templates that take more than 16 MB of work", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			var b strings.Builder
			b.WriteString("class a ($l = [], $s = '') {\n")
			for i := range c.renders {
				fmt.Fprintf(&b, "  file { '/srv/t%d': content => %s, mode => '0644' }\n", i, c.call)
			}
			b.WriteString("}\n")
			start := time.Now()
			res, err := convertRepo(t, map[string]string{
				"hiera.yaml":                  "version: 5\nhierarchy:\n  - name: c\n    path: common.yaml\n",
				"data/common.yaml":            "a::l:\n" + strings.Join(items, "\n") + "\na::s: " + long + "\n",
				"modules/a/manifests/init.pp": b.String(), "modules/a/templates/t.epp": c.tmpl,
				"modules/a/templates/t0.epp": "<%- | " + lookupDefaults() + " | -%>",
				"modules/a/templates/t1.epp": "<%- | $l, $s | -%>x",
			})
			if err != nil {
				t.Fatal(err)
			}
			backstop(t, start)
			if c.why == "" && (res.Converted != 1 || len(res.Review) != 0) {
				t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
			}
			if c.why != "" && (len(res.Review) == 0 || !strings.Contains(res.Review[len(res.Review)-1].Reason, c.why)) {
				t.Fatalf("converted %d, review %d", res.Converted, len(res.Review))
			}
		})
	}
}

// lookupTags is 10,648 tags that print one lookup(), each spaced apart
// from the others, so no two are the same code.
func lookupTags() string {
	var b strings.Builder
	for i := range 22 * 22 * 22 {
		sp := func(n int) string { return strings.Repeat(" ", n) }
		b.WriteString("<%= lookup(" + sp(i%22) + "'a::s'" + sp(i/22%22) + "," + sp(i/484) + "String) %>")
	}
	return b.String()
}

// lookupDefaults is 2,000 defaults that each pass a template lookup()s.
func lookupDefaults() string {
	var ps []string
	for i := range 2000 {
		ps = append(ps, "$q"+strconv.Itoa(i)+" = epp('a/t1.epp', { 'l' => lookup('a::l'), 's' => lookup('a::s') })")
	}
	return strings.Join(ps, ", ")
}

// 74,000 printed values whose code slugs alike are named unnamed,
// unnamed_2 and on, without each trying every name before it, which took
// 50 seconds for 40,000 and would take minutes here.
func TestConvertClassTemplateNames(t *testing.T) {
	const punct = "!#$&()*+,-./:;<=?@^_`~"
	var b strings.Builder
	for i := range 74_000 {
		s := []byte{punct[i%22], punct[i/22%22], punct[i/484%22], punct[i/10648%22]}
		b.WriteString("<%= '" + strings.ReplaceAll(string(s), `\`, `\\`) + "' %>\n")
	}
	start := time.Now()
	res, err := convertRepo(t, map[string]string{
		"modules/a/manifests/init.pp": "class a {\n  file { '/srv/t': content => epp('a/t.epp'), mode => '0644' }\n}\n",
		"modules/a/templates/t.epp":   b.String(),
	})
	if err != nil || res.Converted != 1 || len(res.Review) != 0 {
		t.Fatalf("%v, converted %d, review %+v", err, res.Converted, res.Review)
	}
	backstop(t, start)
	tftpl := string(res.Files["templates/a/t.tftpl"])
	if !strings.HasPrefix(tftpl, "${unnamed}\n${unnamed_2}\n") || !strings.HasSuffix(tftpl, "${unnamed_74000}\n") {
		t.Errorf("%.40q ... %q", tftpl, tftpl[len(tftpl)-40:])
	}
}

// indexKey reads a key of a hash with many as index does: the first key
// that's the same text, or number by value, before any key it doesn't
// compare, else undef.
func TestIndexKeyMatchesIndex(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	val := func() pp.Value {
		switch n := rng.Intn(20); {
		case n == 0:
			return pp.Value{Kind: pp.Bool, Bool: true}
		case n < 8:
			i := int64(rng.Intn(80))
			return pp.Value{Kind: pp.Int, Int: i, Str: map[bool]string{true: "0" + strconv.FormatInt(i, 8), false: strconv.FormatInt(i, 10)}[rng.Intn(2) == 0]}
		}
		return pp.Value{Kind: pp.String, Str: "k" + strconv.Itoa(rng.Intn(80))}
	}
	for run := range 300 {
		c := &catalog{}
		h := pp.Value{Kind: pp.Hash}
		for i := range 64 + rng.Intn(40) {
			h.Keys = append(h.Keys, val())
			h.Items = append(h.Items, pp.Value{Kind: pp.Int, Int: int64(i)})
		}
		if run%3 != 0 {
			// Most hashes compare every key.
			for i := range h.Keys {
				if h.Keys[i].Kind == pp.Bool {
					h.Keys[i] = pp.Value{Kind: pp.String, Str: "b"}
				}
			}
		}
		for range 50 {
			k := val()
			if k.Kind == pp.Bool {
				continue
			}
			want, wantWhy := index(h, k)
			got, why := c.indexKey(h, k)
			if why != wantWhy || got.Kind != want.Kind || got.Int != want.Int {
				t.Fatalf("run %d, %+v: %+v %q, want %+v %q", run, k, got, why, want, wantWhy)
			}
		}
	}
}

// Printing each of 52,802 keys of a 49,000-key hash, all the same value,
// reads each key about once, not the whole hash for each: the keys once
// to map them, then one read a tag.
func TestConvertClassTemplateHashKeys(t *testing.T) {
	var y, tm strings.Builder
	y.WriteString("a::h:\n")
	for i := range 49_000 {
		y.WriteString("  k" + strconv.Itoa(i) + ": x\n")
	}
	for i := range 52_802 {
		tm.WriteString("<%= $h['k" + strconv.Itoa(i%49_000) + "'] %>\n")
	}
	reads := 0
	keyReads = func(n int) { reads += n }
	defer func() { keyReads = nil }()
	res, err := convertRepo(t, map[string]string{
		"hiera.yaml": "version: 5\nhierarchy:\n  - name: c\n    path: common.yaml\n", "data/common.yaml": y.String(),
		"modules/a/manifests/init.pp": "class a ($h = {}) {\n  file { '/srv/t': content => epp('a/t.epp', { 'h' => $h }), mode => '0644' }\n}\n",
		"modules/a/templates/t.epp":   tm.String(),
	})
	if err != nil || res.Converted != 1 || len(res.Review) != 0 {
		t.Fatalf("%v, converted %d, review %+v", err, res.Converted, res.Review)
	}
	if reads > 49_000+52_802 {
		t.Errorf("read %d keys", reads)
	}
}

// A template's tags may run code that declares a class only when they do
// more than read, print and test variables and walk lists; one the
// readers refuse counts as one that may.
func TestTagsRun(t *testing.T) {
	for _, c := range []struct {
		src  string
		ruby bool
		runs bool
	}{
		{"<%= @l.join(',') %>\n", true, false},
		{"u<%= @nope %>", true, false},
		{"<%= scope['a::b'] %><%= scope.lookupvar('x').upcase %>", true, false},
		{"<% if @a == 'x' && !@b.empty? -%>y<% else %>n<% end %>", true, false},
		{"<% @l.sort.each do |i| -%><%= i.strip %>, <%= i + ', ' + i.upcase %><% if i == 'a' || !i.empty? %>x<% end %><% end %>", true, false},
		{"<%= @l.include?('x') && @h.keys.first.to_s.length != 2 %><%= @l[0] + scope['l'][1] %><%= (nil) %>", true, false},
		{"<%= 'x' if @a %>", true, true},
		{"<%= @l.size==1 %>", true, true},
		{"<%= 1.to_s %>", true, true},
		{"<%= @a\n %><%= @b\n+ @c %>", true, true},
		{"<%= ?' + scope.call_function(\"include\", [\"b\"]).to_s + ?' %>", true, true},
		{"<%= /'/ == scope.call_function(\"include\", [\"b\"]) || /'/ %>", true, true},
		{"<%= ?\" + scope.call_function('include', ['b']).to_s + ?\" %>", true, true},
		{"<%= <<'E' %>", true, true},
		{"<% @l.each do |eval| %><%= eval('scope.call_function(\"include\", [\"b\"])') %><% end %>", true, true},
		{"<% @l.each do |eval| %><%= eval 'x' %><%= eval +'x' %><% end %>", true, true},
		{"<% @l.each do |eval| %><%= eval +'x' %><% end %>", true, true},
		// The list is read before its item is a local: a call.
		{"<% clear_environment.each do |clear_environment| %><% end %>t", true, true},
		{"<% fork.to_s.each do |fork| %><% end %>", true, true},
		{"<% @l.each do |i| %><% i.each do |j| %><%= j %><% end %><% end %>", true, false},
		{"<% @l.each do |eval| %><%= eval ('x') %><% end %>", true, true},
		{"<% @l.each do |instance_eval| %><%= 'x'::instance_eval('scope') %><% end %>", true, true},
		{"<% @l.each do |i| %><%= @x.i %><% end %>", true, true},
		{"<%= [C, C].max(&:'instance_eval') %>", true, true},
		{"<%= @l.sort(&:\"instance_eval\") %>", true, true},
		{"<%= @l.delete('x') %>", true, true},
		{"<%= @l.sort! %>", true, true},
		{"<%= @l.uniq! %>", true, true},
		{"<%= @l << 'MUT' %>", true, true},
		{"<% scope['newvar'] = 'y' %>", true, true},
		{"<%= scope['newvar'] = 'y' %>", true, true},
		{"<%= @x += 'y' %>", true, true},
		{"<%= @x ||= 'y' %>", true, true},
		{"<%= @x === 'y' %>", true, true},
		{"<%= 'a\\'b' %>", true, true},
		{"<%= \"a#@x\" %>", true, true},
		{"<%= 'é' %>", true, true},
		{"<%= @x; @y %>", true, true},
		{"<%= @x & @y %>", true, true},
		{"<%# scope.call_function('include', ['x']) %>", true, false},
		{"<%= scope.call_function('include', ['x']) %>", true, true},
		{"<% scope.call_function('include', ['x']) %>", true, true},
		{"<%= scope.function_include(['x']) %>", true, true},
		{"<%= scope ['x'] %>", true, true},
		{"<%= include('x') %>", true, true},
		{"<%= i %>", true, true},
		{"<%= @l.send(:eval, 'x') %>", true, true},
		{"<%= @l.map(&:to_s) %>", true, true},
		{"<%= @l.each { |i| i } %>", true, true},
		{"<%= Kernel.eval('x') %>", true, true},
		{"<%= `id` %>", true, true},
		{"<%= \"#{x}\" %>", true, true},
		{"<%= $stdout %>", true, true},
		{"<% x = 1 %>", true, true},
		{"<% @l.each do |i| %><% end %><%= i %>", true, true},
		{"a\r\n", true, true},
		{"<% if $a { %>x<% } else { %><%= $b %><% } %>", false, false},
		{"<%- | $a = 'x', Array $l = [] | -%><% $l.each |$i| { %><%= $i %><% } %>", false, false},
		{"<%= $defaults::tmpl_ls::l %>", false, false},
		{"<% include x %>", false, true},
		{"<%= $l.join(',') %>", false, true},
		{"<%= epp('m/x.epp') %>", false, true},
		{"<%- | $a = template('m/x.erb') | -%>", false, true},
	} {
		if got := tagsRun(c.src, c.ruby); got != c.runs {
			t.Errorf("tagsRun(%q, %v) = %v, want %v", c.src, c.ruby, got, c.runs)
		}
	}
}
