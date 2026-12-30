// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package salt

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"
	"github.com/zclconf/go-cty/cty/function/stdlib"

	"github.com/opentofu/opentofu/internal/conn3x/modules/facts"
	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
	"github.com/opentofu/opentofu/internal/lang/funcs"
)

// saltRun is what salt.gen.py jinja recorded on one host.
type saltRun struct {
	OSRelease map[string]string `json:"os_release"`
	Grains    map[string]any
	Ran       []string
	Files     map[string]string
}

// osRelease answers the facts script with a host's recorded os-release,
// so the facts are the ones conn3x_host reads there.
type osRelease map[string]string

func (r osRelease) Run(context.Context, string, []byte) (ssh.Result, error) {
	out := fmt.Sprintf("id=%s\nversion=%s\ncodename=%s\nservice_manager=systemd\nlike=%s\narch=x86_64\ncpus=1\nmemory_kb=1048576\nipv4=\n",
		r["ID"], r["VERSION_ID"], r["VERSION_CODENAME"], r["ID_LIKE"])
	return ssh.Result{Stdout: []byte(out)}, nil
}

// recordedFacts are the conn3x_host facts of the host salt.gen.py jinja
// wrote file on.
func recordedFacts(t *testing.T, file string) facts.Facts {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", file))
	if err != nil {
		t.Fatal(err)
	}
	var run saltRun
	if err := json.Unmarshal(b, &run); err != nil {
		t.Fatal(err)
	}
	f, err := facts.Gather(context.Background(), osRelease(run.OSRelease))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// holds evaluates a step's when for the host whose facts are f.
func holds(t *testing.T, when string, f facts.Facts) bool {
	t.Helper()
	e, diags := hclsyntax.ParseExpression([]byte(when), "when", hcl.InitialPos)
	if diags.HasErrors() {
		t.Fatal(diags)
	}
	v, diags := e.Value(hostContext(f))
	if diags.HasErrors() {
		t.Fatal(diags)
	}
	return v.True()
}

// hostContext evaluates a circuit's expressions for one host, h, whose
// conn3x_host facts are f.
func hostContext(f facts.Facts) *hcl.EvalContext {
	host := cty.ObjectVal(map[string]cty.Value{
		"os_family": cty.StringVal(f.Family), "os_id": cty.StringVal(f.ID),
		"os_version": cty.StringVal(f.Version), "os_codename": cty.StringVal(f.Codename),
	})
	return &hcl.EvalContext{
		Variables: map[string]cty.Value{
			"data": cty.ObjectVal(map[string]cty.Value{"conn3x_host": cty.ObjectVal(map[string]cty.Value{
				"facts": cty.MapVal(map[string]cty.Value{"h": host}),
			})}),
			"each": cty.ObjectVal(map[string]cty.Value{"key": cty.StringVal("h")}),
			"path": cty.ObjectVal(map[string]cty.Value{"module": cty.StringVal("")}),
		},
		Functions: map[string]function.Function{"split": stdlib.SplitFunc, "tonumber": funcs.MakeToFunc(cty.Number)},
	}
}

// On each host salt.gen.py jinja ran on, Debian and Rocky Linux, the steps
// jinja.written converts to whose when holds for that host's conn3x_host
// facts are the states Salt ran, in Salt's order; each file step writes
// what Salt wrote, and the template step renders, with templatefile, the
// bytes Salt rendered.
func TestJinjaMatchesSalt(t *testing.T) {
	res, err := Convert(fixtures, "jinja.written")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) > 0 || res.Converted != 8 {
		t.Fatalf("converted %d, review %v", res.Converted, res.Review)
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
	tmpl := funcs.MakeTemplateFileFunc(dir, func() map[string]function.Function { return nil }, nil)
	f, diags := hclsyntax.ParseConfig(res.HCL, "jinja.tf", hcl.InitialPos)
	if diags.HasErrors() {
		t.Fatal(diags)
	}
	var facts1 bool
	for _, b := range f.Body.(*hclsyntax.Body).Blocks {
		facts1 = facts1 || b.Type == "data" && slices.Equal(b.Labels, []string{"conn3x_host", "facts"})
	}
	if !facts1 {
		t.Fatalf("no conn3x_host data source:\n%s", res.HCL)
	}
	for _, file := range []string{"jinja.salt.json", "jinja-rpm.salt.json"} {
		b, err := os.ReadFile(filepath.Join("testdata", file))
		if err != nil {
			t.Fatal(err)
		}
		var want saltRun
		if err := json.Unmarshal(b, &want); err != nil {
			t.Fatal(err)
		}
		ctx := hostContext(recordedFacts(t, file))
		val := func(e hcl.Expression) cty.Value {
			v, diags := e.Value(ctx)
			if diags.HasErrors() {
				t.Fatalf("%s: %s", file, diags)
			}
			return v
		}
		var ran []string
		for _, c := range f.Body.(*hclsyntax.Body).Blocks {
			for _, st := range c.Body.Blocks {
				if st.Type != "step" {
					continue
				}
				if w := st.Body.Attributes["when"]; w != nil && val(w.Expr).False() {
					continue
				}
				ran = append(ran, st.Labels[0])
				blk := st.Body.Blocks[0]
				dest, wrote := "", ""
				switch blk.Type {
				case "file":
					dest, wrote = val(blk.Body.Attributes["path"].Expr).AsString(), val(blk.Body.Attributes["content"].Expr).AsString()
				case "template":
					dest = val(blk.Body.Attributes["destination"].Expr).AsString()
					out, err := tmpl.Call([]cty.Value{cty.StringVal(strings.TrimPrefix(val(blk.Body.Attributes["source"].Expr).AsString(), "/")), val(blk.Body.Attributes["vars"].Expr)})
					if err != nil {
						t.Fatalf("%s: %s", file, err)
					}
					wrote = out.AsString()
				default:
					continue
				}
				if got := want.Files[path.Base(dest)]; got != wrote {
					t.Errorf("%s: %s writes\n%q\nSalt wrote\n%q", file, dest, wrote, got)
				}
			}
		}
		var salt []string
		for _, id := range want.Ran {
			salt = append(salt, strings.ReplaceAll(id, "-", "_"))
		}
		if !slices.Equal(ran, salt) {
			t.Errorf("%s: the steps that run are %q, Salt ran %q", file, ran, salt)
		}
	}
}

// Salt's os_family, from salt/grains/core.py in 3008.6, on each family
// conn3x_host reads: a test of it holds on that family's hosts only, and a
// print gives Salt's spelling, or fails the plan on a family it doesn't.
func TestGrainsOSFamily(t *testing.T) {
	expr, diags := hclsyntax.ParseExpression([]byte(grainsOSFamily), "print", hcl.InitialPos)
	if diags.HasErrors() {
		t.Fatal(diags)
	}
	for family, salt := range map[string]string{"redhat": "RedHat", "debian": "Debian", "suse": "Suse", "alpine": "Alpine", "arch": "Arch"} {
		f := facts.Facts{Family: family}
		if v, diags := expr.Value(hostContext(f)); diags.HasErrors() || v.AsString() != salt {
			t.Errorf("%s prints %#v, %v; Salt's %s", family, v, diags, salt)
		}
		for other := range families {
			if got := holds(t, grainCond("grains['os_family'] == '"+other+"'"), f); got != (other == salt) {
				t.Errorf("os_family == %q on %s: %v", other, family, got)
			}
		}
	}
	if v, diags := expr.Value(hostContext(facts.Facts{Family: "windows"})); !diags.HasErrors() {
		t.Errorf("windows prints %#v", v)
	}
}

// Jinja the converter can't show renders the same leaves the whole SLS, or
// the state, for review, with the reason.
func TestConvertJinjaReview(t *testing.T) {
	const state = "x:\n  pkg.installed: []\n"
	const rh = "{% if grains['os_family'] == 'RedHat' %}\n"
	for name, tc := range map[string]struct {
		files     map[string]string
		converted int
		review    map[string]string
	}{
		"set": {map[string]string{"a.sls": "{% set p = 'git' %}\n" + state}, 0, map[string]string{
			"SLS a": "uses Jinja other than {% if %} on a grain around whole states: {% set p = 'git' %} (line 1), so none of its states are converted"}},
		"print": {map[string]string{"a.sls": "x:\n  pkg.installed:\n    - name: {{ grains['os'] }}\n"}, 0, map[string]string{
			"SLS a": "uses Jinja other than {% if %} on a grain around whole states: {{ grains['os'] }} (line 3)"}},
		"comment": {map[string]string{"a.sls": "{# note #}\n" + state}, 0, map[string]string{"SLS a": "{# note #} (line 1)"}},
		"pillar": {map[string]string{"a.sls": "{% if pillar['web'] %}\n" + state + "{% endif %}\n"}, 0, map[string]string{
			"SLS a": "tests pillar['web'] in an {% if %} (line 1), which the converter can't translate"}},
		"other family": {map[string]string{"a.sls": "{% if grains['os_family'] == 'Gentoo' %}\n" + state + "{% endif %}\n"}, 0, map[string]string{
			"SLS a": "tests grains['os_family'] == 'Gentoo' in an {% if %} (line 1)"}},
		"release as text": {map[string]string{"a.sls": "{% if grains['osmajorrelease'] == '10' %}\n" + state + "{% endif %}\n"}, 0, map[string]string{
			"SLS a": "tests grains['osmajorrelease'] == '10' in an {% if %} (line 1)"}},
		"unknown os": {map[string]string{"a.sls": "{% if grains['os'] == 'Gentoo' %}\n" + state + "{% endif %}\n"}, 0, map[string]string{
			"SLS a": "tests grains['os'] == 'Gentoo'"}},
		"inside a state": {map[string]string{"a.sls": "x:\n  pkg.installed:\n" + rh + "    - name: git\n{% endif %}\n"}, 0, map[string]string{
			"SLS a": "has {% if %} (line 3) inside a state, where the converter takes an if only around whole states"}},
		"whitespace control": {map[string]string{"a.sls": "{%- if grains['os'] == 'Rocky' %}\n" + state + "{% endif %}\n"}, 0, map[string]string{
			"SLS a": "has a Jinja tag with text beside it, or whitespace control, on line 1"}},
		"two on a line": {map[string]string{"a.sls": rh + state + "{% endif %}{% if grains['os'] == 'Rocky' %}\ny:\n  pkg.installed: []\n{% endif %}\n"}, 0, map[string]string{
			"SLS a": "has a Jinja tag with text beside it, or whitespace control, on line 4"}},
		"open": {map[string]string{"a.sls": rh + state}, 0, map[string]string{"SLS a": "has a {% if %} that doesn't end (line 1)"}},
		"include": {map[string]string{"a.sls": rh + "include:\n  - b\n{% endif %}\n" + state, "b.sls": "y:\n  pkg.installed: []\n"}, 0, map[string]string{
			"SLS a": "has include inside a Jinja if (line 2), which the converter takes only around states"}},
		"same ID": {map[string]string{"a.sls": rh + state + "{% else %}\n" + state + "{% endif %}\n"}, 0, map[string]string{
			"SLS a": "has the ID x in more than one branch of a Jinja if, which the converter can't write as one step yet"}},
		"header": {map[string]string{"a.sls": "#jinja2: {\"trim_blocks\": true}\n" + rh + state + "{% endif %}\n"}, 0, map[string]string{
			"SLS a": "changes Jinja's settings in a #jinja2: line"}},
		"requires across": {map[string]string{"a.sls": rh + state + "{% endif %}\ny:\n  pkg.installed:\n    - require:\n      - pkg: x\n"}, 1, map[string]string{
			"y (pkg.installed)": "names pkg: x in require, and a Jinja if leaves one of the two out on some minions, where Salt fails the state"}},
		"require_in across": {map[string]string{"a.sls": rh + state + "{% endif %}\ny:\n  pkg.installed:\n    - require_in:\n      - pkg: x\n"}, 1, map[string]string{
			"y (pkg.installed)": "names pkg: x in require_in, and a Jinja if leaves one of the two out on some minions"}},
		"requires within": {map[string]string{"a.sls": "y:\n  pkg.installed: []\n" + rh + "x:\n  pkg.installed:\n    - require:\n      - pkg: y\n{% endif %}\n"}, 2, nil},
		"extended": {map[string]string{"a.sls": rh + state + "{% endif %}\nextend:\n  x:\n    pkg:\n      - name: git\n    service.running: []\n"}, 0, map[string]string{
			"x (pkg.installed)":   "is in a Jinja if, and a.sls extends it, which Salt refuses on a minion the if leaves it out of",
			"x (service.running)": "is in a Jinja if, and a.sls extends it"}},
		"prereq": {map[string]string{"a.sls": rh + "x:\n  pkg.installed:\n    - prereq:\n      - pkg: y\ny:\n  pkg.installed: []\n{% endif %}\n"}, 1, map[string]string{
			"x (pkg.installed)": "is in a Jinja if, and a prereq block has no when"}},
		"template from http": {map[string]string{"a.sls": "x:\n  file.managed:\n    - name: /etc/x\n    - source: https://example.com/x\n    - source_hash: " + strings.Repeat("a", 64) + "\n    - template: jinja\n"}, 0, map[string]string{
			"x (file.managed)": "renders https://example.com/x with Jinja; only a salt:// source in the state tree converts as a template"}},
		"template contents": {map[string]string{"a.sls": "x:\n  file.managed:\n    - name: /etc/x\n    - contents: a\n    - template: jinja\n"}, 0, map[string]string{
			"x (file.managed)": "renders its contents with Jinja; only a salt:// source in the state tree converts as a template"}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for f, src := range tc.files {
				if err := os.WriteFile(filepath.Join(dir, f), []byte(src), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			res, err := Convert(dir, "a")
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]string{}
			for _, r := range res.Review {
				got[r.Task] = r.Reason
			}
			for task, want := range tc.review {
				if !strings.Contains(got[task], want) {
					t.Errorf("%s: reason %q, want %q", task, got[task], want)
				}
			}
			if len(got) != len(tc.review) || res.Converted != tc.converted {
				t.Errorf("converted %d, review %q", res.Converted, got)
			}
		})
	}
}

// A template file.managed renders from salt:// takes a context or defaults
// value, grains['os_family'] and an if on a grain; anything else stays
// for review.
func TestTemplateJinjaReview(t *testing.T) {
	for name, tc := range map[string]struct{ tmpl, args, want string }{
		"pillar":       {"{{ pillar['a'] }}", "", "a template that prints pillar ({{ pillar['a'] }}), which converts only from top.sls with -roster and -pillar (t.j2 line 1)"},
		"salt call":    {"{{ salt['cmd.run']('id') }}", "", "a template that calls a Salt function (salt['cmd.run']('id'), t.j2 line 1), which the converter can't run"},
		"other grain":  {"{{ grains['os'] }}", "", "a template that prints the grain os (t.j2 line 1), which conn3x_host has no exact match for"},
		"not set":      {"{{ name }}", "", "a template that refers to \"name\" (t.j2 line 1), which neither context nor defaults sets"},
		"filter":       {"{{ who | upper }}", "    - context: {who: a}\n", "a template that uses a Jinja expression other than a context or defaults value, or grains['os_family'], {{ who | upper }} (t.j2 line 1)"},
		"not text":     {"{{ n }}", "    - context: {n: 3}\n", "a template that prints \"n\" (t.j2 line 1), which context or defaults sets to something other than text, which Jinja prints the Python way"},
		"keyword":      {"{{ for }}", "    - context: {for: a}\n", "a template that prints \"for\" (t.j2 line 1), a name templatefile reads as a keyword"},
		"not NFC":      {"{{ who }}", "    - context: {who: \"e\u0301\"}\n", "a template that prints \"who\" (t.j2 line 1), whose value has text that isn't in Unicode NFC"},
		"for":          {"{% for i in xs %}{% endfor %}", "    - context: {xs: a}\n", "a template that uses {% for %} (t.j2 line 1), which the converter doesn't translate in a Salt template yet"},
		"test":         {"{% if who %}a{% endif %}", "    - context: {who: a}\n", "a template that tests \"who\" in an if (t.j2 line 1), which the converter can't translate"},
		"context list": {"a", "    - context: [a]\n", "sets context to something other than a mapping of names to values"},
		"header":       {"#jinja2: {}\na", "", "renders salt://t.j2, which changes Jinja's settings in a #jinja2: line"},
		"crlf":         {"a\r\n", "", "renders salt://t.j2, which has Windows line endings, which Jinja writes as \\n"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			files := map[string]string{
				"t.j2":  tc.tmpl,
				"a.sls": "x:\n  file.managed:\n    - name: /etc/x\n    - source: salt://t.j2\n    - template: jinja\n    - mode: '0644'\n" + tc.args,
			}
			for f, src := range files {
				if err := os.WriteFile(filepath.Join(dir, f), []byte(src), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			res, err := Convert(dir, "a")
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, tc.want) {
				t.Errorf("review %+v, want %q", res.Review, tc.want)
			}
		})
	}
}

// One grains test in an if on each of 18,000 lines is named in a few
// lookups, and its line found without counting from the start each time.
func TestTemplateManyIfsFast(t *testing.T) {
	dir := t.TempDir()
	for f, src := range map[string]string{
		"t.j2":  strings.Repeat("{% if grains['os_family'] == 'Debian' %}\nx\n{% endif %}\n", 18_000),
		"a.sls": "x:\n  file.managed:\n    - name: /etc/x\n    - source: salt://t.j2\n    - template: jinja\n    - mode: '0644'\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now()
	res, err := Convert(dir, "a")
	if err != nil || len(res.Review) != 0 || res.Converted != 1 {
		t.Fatalf("%v, converted %d, review %+v", err, res.Converted, res.Review)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("took %s", d)
	}
}
