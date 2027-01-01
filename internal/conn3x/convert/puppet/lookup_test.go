// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"github.com/opentofu/opentofu/internal/conn3x/hostdata"
	"github.com/opentofu/opentofu/internal/lang/funcs"
)

// hostdataFunc is provider::conn3x::hostdata, read with the package the
// provider reads it with, for vars of text.
var hostdataFunc = function.New(&function.Spec{
	Params: []function.Parameter{{Name: "dir", Type: cty.String}, {Name: "vars", Type: cty.DynamicPseudoType}},
	Type:   function.StaticReturnType(cty.DynamicPseudoType),
	Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
		vars := map[string][]string{}
		for k, v := range args[1].AsValueMap() {
			vars[k] = []string{v.AsString()}
		}
		res, err := hostdata.Load(args[0].AsString(), vars)
		if err != nil {
			return cty.NilVal, err
		}
		values := cty.EmptyObjectVal
		if len(res.Values) > 0 {
			values = cty.ObjectVal(res.Values)
		}
		return cty.ObjectVal(map[string]cty.Value{"values": values}), nil
	},
})

// TestLookupMatchesOpenVox converts each class of the lookup fixture, and
// its Hiera with -hiera, and checks that each file step gives each node
// the content OpenVox wrote there, from Hiera, a default or class { }: a
// value set in common.yaml, per node, in the module's data, to ~, typed,
// by a dotted key, or not at all; and that where OpenVox failed to
// compile the catalog, a step fails the plan, or the converter refuses
// the class, as it does lookup() with undef and no default, and an
// assignment, a parameter default or an array value after a fact of a
// lookup() Puppet fails on that nothing reads, of a value or a default
// of another data type or none; one the converter doesn't read, which
// Puppet compiles, still converts. An unread lookup() only some hosts'
// levels set, with no default, fails the class too, as no step fails.
// lookup.openvox.json is written by puppet.gen.sh lookup.
func TestLookupMatchesOpenVox(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "lookup.openvox.json"))
	if err != nil {
		t.Fatal(err)
	}
	var want map[string]struct {
		OK    bool              `json:"ok"`
		Files map[string]string `json:"files"`
	}
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	if len(want) != 57 {
		t.Fatalf("OpenVox applied %d classes and nodes", len(want))
	}
	repo := filepath.Join("testdata", "lookup")
	hd, err := ConvertHiera(repo)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for p, b := range hd.Files {
		full := filepath.Join(dir, hieraDir, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	reads := 0
	for run, w := range want {
		class, node, _ := strings.Cut(run, " ")
		res, err := ConvertClass(repo, class)
		if err != nil {
			t.Fatal(err)
		}
		// lookup() takes undef for the data type or the merge only with a
		// default, so OpenVox refuses these classes, and the converter too.
		if name, ok := strings.CutPrefix(class, "lookup::undef_"); ok {
			if w.OK || len(res.Review) != 1 || res.Review[0].Task != "File[/srv/conn3x-fixture/undef_"+name+"]" ||
				!strings.Contains(res.Review[0].Reason, "undef as the data type or the merge and no default") {
				t.Errorf("%s: OpenVox succeeded %v, review %v", run, w.OK, res.Review)
			}
			continue
		}
		// Puppet evaluates every assignment and parameter default, read or
		// not, and every value of an array; app1 is the one node whose
		// levels don't set lookup::node.
		if name, ok := strings.CutPrefix(class, "lookup::unread_"); ok {
			why := map[string]string{"undef": "assigns $v a value that calls lookup with undef as the data type or the merge and no default",
				"unset":   "assigns $v a value that looks up lookup::nowhere with no default",
				"typed":   "assigns $v a value that looks up lookup::shared as an Integer, and its value is text",
				"param":   "defaults $q to a value that looks up lookup::nowhere with no default",
				"float":   "assigns $v a value that looks up lookup::port as a Float, and its value is an Integer",
				"nil":     "assigns $v a value that looks up lookup::undef_p as an Integer, and its value is undef",
				"default": "assigns $v a value that looks up lookup::nowhere as an Integer, and its default is text",
				"fact":    "assigns $v a value that looks up lookup::nowhere with no default",
				"host":    "assigns $v a value that looks up lookup::node with no default, which only some hosts' Hiera levels set"}[name]
			switch {
			case why == "":
				if !w.OK || w.Files["unread_"+name] != "k" || len(res.Review) != 0 || !strings.Contains(string(res.HCL), `content = "k"`) {
					t.Errorf("%s: OpenVox succeeded %v, review %v", run, w.OK, res.Review)
				}
			case w.OK != (name == "host" && node != "app1") || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, why):
				t.Errorf("%s: OpenVox succeeded %v, review %v", run, w.OK, res.Review)
			}
			continue
		}
		// Dotted keys Puppet reads apart from text: a part of digits, which
		// it takes as a number even with a leading : or + or too big for an
		// int, and one with a space, which it strips.
		reviewed := map[string]bool{}
		for _, r := range res.Review {
			name := strings.TrimSuffix(strings.TrimPrefix(r.Task, "File[/srv/conn3x-fixture/"), "]")
			if class == "lookup::strict" || !strings.HasPrefix(name, "numbered") && name != "spaced" {
				t.Fatalf("%s: review %v", run, r)
			}
			reviewed[name] = true
		}
		if class != "lookup::strict" && len(reviewed) != 5 {
			t.Errorf("%s: left %v for review, want the four numbered and spaced", run, reviewed)
		}
		f, diags := hclsyntax.ParseConfig(res.HCL, "lookup.tf", hcl.InitialPos)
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
		got := map[string]string{}
		failed := false
		for _, c := range f.Body.(*hclsyntax.Body).Blocks {
			for _, st := range c.Body.Blocks {
				if st.Type != "step" {
					continue
				}
				attrs := st.Body.Blocks[0].Body.Attributes
				if len(attrs["content"].Expr.Variables()) > 0 {
					reads++
				}
				p, diags := attrs["path"].Expr.Value(ctx)
				v, more := attrs["content"].Expr.Value(ctx)
				if diags = append(diags, more...); diags.HasErrors() {
					failed = true
					continue
				}
				got[filepath.Base(p.AsString())] = v.AsString()
			}
		}
		if failed == w.OK {
			t.Errorf("%s: OpenVox succeeded %v, the plan fails %v", run, w.OK, failed)
		}
		if !w.OK {
			continue
		}
		if len(got)+len(reviewed) != len(w.Files) {
			t.Errorf("%s: %d steps, OpenVox wrote %d files", run, len(got), len(w.Files))
		}
		for name, content := range w.Files {
			if !reviewed[name] && got[name] != content {
				t.Errorf("%s %s: the step writes %q, OpenVox wrote %q", run, name, got[name], content)
			}
		}
	}
	// node and extra, twice, in lookup; extra twice in lookup::explicit;
	// must in lookup::strict.
	if reads != 3*3+2*3+3 {
		t.Errorf("%d steps read host data", reads)
	}
}

// convertRepo converts class a of a control repo of files, each at its
// path in the repo.
func convertRepo(t *testing.T, files map[string]string) (convert.Result, error) {
	t.Helper()
	dir := t.TempDir()
	for p, src := range files {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return ConvertClass(dir, "a")
}

const lookupHiera = "version: 5\nhierarchy:\n  - name: n\n    path: nodes/%{trusted.certname}.yaml\n  - name: c\n    path: common.yaml\n"

func TestConvertClassLookup(t *testing.T) {
	for _, c := range []struct {
		name string
		pp   string
		data map[string]string // more files, such as data/common.yaml
		want []string          // in the circuit, or in a reason or note
		not  []string          // nowhere in the circuit
	}{
		{name: "common value settles a title",
			pp:   "class a (Array $pkgs = []) {\n  package { $pkgs: }\n}\n",
			data: map[string]string{"data/common.yaml": "a::pkgs: [x, y]\n"},
			want: []string{`step "package_x"`, `step "package_y"`}, not: []string{"hostdata", "TODO(convert): takes"}},
		// Psych reads these plain scalars as numbers and booleans, so a
		// typed lookup of them isn't refused as text, and a String one
		// isn't taken as text either: OpenVox applies the first three
		// and fails the last.
		{name: "Psych's comma number as an Integer",
			pp:   "class a {\n  $v = lookup('a::n', Integer)\n  file { '/etc/x': content => 'k' }\n}\n",
			data: map[string]string{"data/common.yaml": "a::n: 1,000\n"},
			not:  []string{"its value is text"}},
		{name: "Psych's mixed-case boolean",
			pp:   "class a {\n  $v = lookup('a::b', Boolean)\n  file { '/etc/x': content => 'k' }\n}\n",
			data: map[string]string{"data/common.yaml": "a::b: tRuE\n"},
			not:  []string{"its value is text"}},
		{name: "Psych's comma float",
			pp:   "class a {\n  $v = lookup('a::f', Float)\n  file { '/etc/x': content => 'k' }\n}\n",
			data: map[string]string{"data/common.yaml": "a::f: 1,000.5\n"},
			not:  []string{"its value is text"}},
		{name: "Psych's comma hex and mixed-case infinity",
			pp:   "class a {\n  $v = lookup('a::h', Integer)\n  $w = lookup('a::i', Float)\n  file { '/etc/x': content => 'k' }\n}\n",
			data: map[string]string{"data/common.yaml": "a::h: 0x1,F\na::i: .iNf\n"},
			not:  []string{"its value is text"}},
		{name: "Psych's comma number isn't text to a String lookup",
			pp:   "class a {\n  file { '/etc/x': content => lookup('a::n', String) }\n}\n",
			data: map[string]string{"data/common.yaml": "a::n: 1,000\n"},
			not:  []string{`content = "1,000"`}},
		{name: "default when no level sets it, with no note",
			pp:   "class a ($v = 'latest') {\n  package { 'x': ensure => $v }\n}\n",
			want: []string{`state = "latest"`}, not: []string{"takes $a::v", "hostdata"}},
		{name: "per host",
			pp:   "class a ($v = 'dflt') {\n  file { '/etc/x': content => $v }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::v: one\n"},
			want: []string{`content = lookup(provider::conn3x::hostdata("${path.module}/hieradata", { certname = each.key }).values, "a::v", "dflt")`, "required_providers", "reads content from a::v in the host data"}},
		{name: "per host and common, so no default",
			pp:   "class a ($v = 'dflt') {\n  file { '/etc/x': content => $v }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::v: one\n", "data/common.yaml": "a::v: all\n"},
			want: []string{`content = provider::conn3x::hostdata("${path.module}/hieradata", { certname = each.key }).values["a::v"]`}, not: []string{"dflt"}},
		{name: "per host, no default",
			pp:   "class a (String $v) {\n  file { '/etc/x': content => $v }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::v: one\n"},
			want: []string{`.values["a::v"]`}, not: []string{"lookup("}},
		{name: "per host, no default, a step the same for each value",
			pp:   "class a (String $v) {\n  service { 'x': ensure => $v }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::v: running\n", "data/nodes/db1.yaml": "a::v: 'true'\n"},
			want: []string{"the step can't fail on a host Hiera doesn't set it for"}},
		{name: "per host, every value the same step",
			pp:   "class a ($v = 'running') {\n  service { 'x': ensure => $v }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::v: 'true'\n"},
			want: []string{`step "service_x"`}, not: []string{"hostdata", "required_providers"}},
		{name: "per host, steps of other shapes",
			pp:   "class a ($v = 'true') {\n  service { 'x': ensure => stopped, enable => $v }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::v: mask\n"},
			want: []string{"takes enable from Hiera's a::v, which differs by host, and the step differs by host in more than that value"}},
		{name: "per host, a value one step refuses",
			pp:   "class a ($v = 'running') {\n  service { 'x': ensure => $v }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::v: restarting\n"},
			want: []string{"with the value Hiera gives one host, it has ensure => restarting"}},
		{name: "per host in a title",
			pp:   "class a ($v = 'x') {\n  package { $v: }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::v: y\n"},
			want: []string{"has a title that reads $v, which Hiera sets per host as a::v"}},
		{name: "per host in text",
			pp:   "class a ($v = 'x') {\n  file { '/etc/x': content => \"v=${v}\" }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::v: y\n"},
			want: []string{"reads $v, which Hiera sets per host as a::v, and the converter reads that at plan time only as the whole value of a plain attribute"}},
		{name: "per host in a test",
			pp:   "class a ($v = 'x') {\n  if $v == 'y' { package { 'p': } }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::v: y\n"},
			want: []string{"Package[p] is in an if on line 2 whose test reads $v, which Hiera sets per host"}},
		{name: "per host in an exec",
			pp:   "class a ($v = '/bin/true') {\n  exec { 'e': command => '/bin/x', unless => $v }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::v: /bin/false\n"},
			want: []string{"sets unless to a value that reads $v, which Hiera sets per host"}},
		{name: "per host in an owner",
			pp:   "class a ($v = 'root') {\n  file { '/etc/x': content => 'c', owner => $v }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::v: app\n"},
			want: []string{"sets owner to a value that reads $v, which Hiera sets per host"}},
		{name: "per host, two in one step",
			pp:   "class a ($v = 'x', $w = '0600') {\n  file { '/etc/x': content => $v, mode => $w }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::v: y\na::w: '0644'\n"},
			want: []string{"sets content and mode to values Hiera sets per host"}},
		{name: "per host, not text",
			pp:   "class a ($v = 'x') {\n  file { '/etc/x': content => $v }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::v: [1]\n"},
			want: []string{"data/nodes/web1.yaml sets to something other than text"}},
		{name: "per host, undef default",
			pp:   "class a ($v = undef) {\n  file { '/etc/x': content => $v }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::v: y\n"},
			want: []string{"where it's unset Puppet takes the default, which isn't text"}},
		{name: "per host, a default the converter can't settle",
			pp:   "class a ($v = $facts['x']) {\n  file { '/etc/x': content => $v }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::v: y\n"},
			want: []string{"where it's unset Puppet takes the default, which reads $facts"}},
		{name: "per host, passed on by class { }",
			pp:   "class a ($v = 'x') {\n  class { 'a::b': w => $v }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::v: y\n", "modules/a/manifests/b.pp": "class a::b ($w = 'z') {\n  file { '/etc/x': content => $w }\n}\n"},
			want: []string{`"a::v", "x")`}},
		{name: "a secret's key",
			pp:   "class a ($password = 'x') {\n  file { '/etc/x': content => $password }\n}\n",
			data: map[string]string{"data/common.yaml": "a::password: hunter2\n"},
			want: []string{"is looked up in Hiera as a::password, which looks like a secret"}, not: []string{"hunter2"}},
		{name: "a secret's value",
			pp:   "class a ($url = 'x') {\n  file { '/etc/x': content => $url }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::url: postgres://u:s3cret@db/x\n"},
			want: []string{"is looked up in Hiera as a::url, which looks like a secret"}, not: []string{"s3cret"}},
		{name: "a value that interpolates",
			pp:   "class a ($v = 'x') {\n  file { '/etc/x': content => $v }\n}\n",
			data: map[string]string{"data/common.yaml": "a::v: \"%{facts.y}\"\n"},
			want: []string{"is looked up in Hiera as a::v, which interpolates"}},
		{name: "a value Hiera's YAML may read apart",
			pp:   "class a ($v = 'x') {\n  file { '/etc/x': content => $v }\n}\n",
			data: map[string]string{"data/common.yaml": "a::v: yes\n"},
			want: []string{"is looked up in Hiera as a::v, which is left out of the host data: has a value"}},
		{name: "merged by lookup_options",
			pp:   "class a ($v = []) {\n  package { $v: }\n}\n",
			data: map[string]string{"data/common.yaml": "lookup_options:\n  a::v:\n    merge: unique\na::v: [x]\n"},
			want: []string{"which lookup_options merge across levels"}},
		{name: "lookup_options first",
			pp:   "class a ($v = []) {\n  package { $v: }\n}\n",
			data: map[string]string{"data/common.yaml": "lookup_options:\n  a::v:\n    merge: first\na::v: [x]\n"},
			want: []string{`step "package_x"`}},
		{name: "no default, unset",
			pp:   "class a (String $v) {\n  package { 'x': ensure => $v }\n}\n",
			want: []string{"which has no default, and no Hiera level the converter read sets a::v, so Puppet fails to compile the catalog unless Hiera's global layer on the server sets it"}},
		{name: "a default, with a level left for review",
			pp:   "class a ($v = 'latest') {\n  package { 'x': ensure => $v }\n}\n",
			data: map[string]string{"hiera.yaml": "version: 5\nhierarchy:\n  - name: e\n    lookup_key: eyaml_lookup_key\n    path: s.eyaml\n  - name: c\n    path: common.yaml\n"},
			want: []string{"is a's parameter $v, which Puppet looks up in Hiera as a::v before it takes the default, and no Hiera level the converter read sets it, though one it left for review may"}},
		{name: "found, with a level left for review",
			pp:   "class a ($v = 'x') {\n  package { $v: }\n}\n",
			data: map[string]string{"hiera.yaml": "version: 5\nhierarchy:\n  - name: e\n    lookup_key: eyaml_lookup_key\n    path: s.eyaml\n  - name: c\n    path: common.yaml\n", "data/common.yaml": "a::v: y\n"},
			want: []string{"is looked up in Hiera as a::v, which a level the converter left for review may set first"}},
		{name: "a key left out doesn't leave the others for review",
			pp:   "class a ($v = 'x') {\n  package { $v: }\n}\n",
			data: map[string]string{"data/common.yaml": "a::v: y\na::w: \"%{facts.z}\"\n"},
			want: []string{`step "package_y"`}},
		{name: "lookup_options the converter doesn't read",
			pp:   "class a ($v = {}) {\n  file { '/etc/x': content => 'c', mode => $v }\n}\n",
			data: map[string]string{"data/common.yaml": "lookup_options:\n  a::v:\n    merge: {strategy: deep, knockout_prefix: '--'}\na::v: {}\n"},
			want: []string{"is looked up in Hiera as a::v, which has lookup_options the converter doesn't read"}},
		{name: "lookup_options that aren't a mapping",
			pp:   "class a ($v = 'x') {\n  package { $v: }\n}\n",
			data: map[string]string{"data/common.yaml": "lookup_options: [x]\na::v: y\n"},
			want: []string{"which a level the converter left for review may set first"}},
		{name: "a default Hiera sets per host",
			pp:   "class a ($v = lookup('a::q', undef, undef, 'qd')) {\n  file { '/etc/x': content => $v }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::v: one\na::q: two\n"},
			want: []string{"is looked up in Hiera as a::v, which has a default that Hiera sets per host"}},
		{name: "~ takes the default",
			pp:   "class a ($e = 'absent', $on = true) {\n  package { 'x': ensure => $e }\n  if $on { package { 'p': } }\n}\n",
			data: map[string]string{"data/common.yaml": "a::e: ~\na::on: ~\n"},
			want: []string{`state = "absent"`, `step "package_p"`}},
		{name: "~ per host",
			pp:   "class a ($v = 'x') {\n  file { '/etc/x': content => $v }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::v: ~\n", "data/nodes/db1.yaml": "a::v: y\n"},
			want: []string{"data/nodes/web1.yaml sets to ~, where other hosts get another value"}},
		{name: "lookup of ~ is undef",
			pp:   "class a {\n  $l = lookup('a::e', undef, undef, 'd')\n  file { '/etc/x': content => \"[${l}]\" }\n}\n",
			data: map[string]string{"data/common.yaml": "a::e: ~\n"},
			want: []string{`content = "[]"`}},
		{name: "a dotted key",
			pp:   "class a {\n  file { '/etc/x': content => lookup('a::h.u', undef, undef, 'dflt') }\n  file { '/etc/y': content => lookup('a::h.nope', undef, undef, 'dflt') }\n  file { '/etc/z': content => lookup('a::l.1') }\n}\n",
			data: map[string]string{"data/common.yaml": "a::h: {u: real}\na::l: [p, q]\n"},
			want: []string{`content = "real"`, `content = "dflt"`, `content = "q"`}},
		{name: "a dotted key into text",
			pp:   "class a {\n  package { lookup('a::h.u'): }\n}\n",
			data: map[string]string{"data/common.yaml": "a::h: text\n"},
			want: []string{"reads u from a value that's neither a hash nor a list"}},
		{name: "a dotted key per host",
			pp:   "class a {\n  file { '/etc/x': content => lookup('a::h.u', undef, undef, 'd') }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::h: {u: real}\n"},
			want: []string{"the converter reads a dotted key only from a value every host gets"}},
		{name: "a quoted key",
			pp:   "class a {\n  package { lookup('a::h.\"u.v\"'): }\n}\n",
			want: []string{"is quoted, which the converter doesn't split"}},
		{name: "per host in a link's target",
			pp:   "class a ($v = '/etc/a') {\n  file { '/etc/l': ensure => link, target => $v }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::v: /etc/b\n"},
			want: []string{"sets target to a value that reads $v, which Hiera sets per host"}},
		{name: "per host in a repository's location",
			pp:   "class a ($v = 'https://a') {\n  apt::source { 'r': location => $v, release => 'x', repos => 'main' }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::v: https://b\n"},
			want: []string{"sets location to a value that reads $v, which Hiera sets per host"}},
		{name: "per host in a defined type's file path",
			pp:   "class a ($v = '/etc/a') {\n  a::d { 'i': p => $v }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::v: /etc/b\n", "modules/a/manifests/d.pp": "define a::d ($p) {\n  file { $p: content => 'c' }\n}\n"},
			want: []string{"has a title that reads $p, which Hiera sets per host"}},
		{name: "per host, the same value as another attribute",
			pp:   "class a (String $v) {\n  file { '/etc/x': content => $v, mode => '0644' }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::v: '0644'\n"},
			want: []string{`content = provider::conn3x::hostdata`, `mode    = "0644"`}},
		{name: "per host in ensure, the same value as content",
			pp:   "class a (String $v) {\n  file { '/etc/x': content => 'file', ensure => $v }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::v: file\n"},
			want: []string{"sets ensure to a value that reads $v, which Hiera sets per host"}},
		{name: "per host in a cron schedule",
			pp:   "class a ($v = '0') {\n  cron { 'c': command => '/bin/x', minute => $v }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::v: '5'\n"},
			want: []string{"takes minute from Hiera's a::v, which differs by host, and minute doesn't become a step attribute as it is"}},
		{name: "per host in a service, the same step",
			pp:   "class a ($v = 'running') {\n  service { 'x': ensure => $v }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::v: 'true'\n", "data/nodes/db1.yaml": "a::v: stopped\n"},
			want: []string{"takes ensure from Hiera's a::v, which differs by host, and ensure doesn't become a step attribute as it is"}},
		{name: "a dotted key's part of digits, on a hash",
			pp:   "class a {\n  file { '/etc/x': content => lookup('a::q.1', undef, undef, 'DFLT') }\n}\n",
			data: map[string]string{"data/common.yaml": "a::q: {\"1\": quoted-one}\n"},
			want: []string{"reads 1, which Puppet takes as a number, from a hash"}, not: []string{"quoted-one"}},
		{name: "a dotted key with a space",
			pp:   "class a {\n  file { '/etc/x': content => lookup('a::h. u', undef, undef, 'DFLT') }\n  file { '/etc/y': content => lookup(' a::h.u', undef, undef, 'DFLT') }\n}\n",
			data: map[string]string{"data/common.yaml": "a::h: {u: real}\n"},
			want: []string{"is a dotted key with a space"}, not: []string{"DFLT", "real"}},
		{name: "per host, a directory's mode",
			pp:   "class a ($v = '0755') {\n  file { '/etc/d': ensure => directory, mode => $v }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::v: '0750'\n"},
			want: []string{"the step is a directory, whose mode the converter doesn't read at plan time"}},
		{name: "lookup, common",
			pp:   "class a {\n  package { lookup('a::p'): }\n}\n",
			data: map[string]string{"data/common.yaml": "a::p: x\n"},
			want: []string{`step "package_x"`}},
		{name: "lookup, default",
			pp:   "class a {\n  package { lookup('a::p', String, 'first', 'y'): }\n}\n",
			want: []string{`step "package_y"`}},
		{name: "lookup, undef type and merge",
			pp:   "class a {\n  package { lookup('a::p', undef, undef, 'y'): }\n}\n",
			want: []string{`step "package_y"`}},
		{name: "lookup, per host, whole",
			pp:   "class a {\n  file { '/etc/x': content => lookup('a::p', String, 'first', 'y') }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::p: x\n"},
			want: []string{`"a::p", "y")`}},
		{name: "lookup, per host, in a selector",
			pp:   "class a {\n  file { '/etc/x': content => lookup('a::p', String, 'first', 'y') ? { 'x' => 'a', default => 'b' } }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::p: x\n"},
			want: []string{"calls lookup, which Hiera sets per host as a::p"}},
		{name: "lookup, no default, unset",
			pp:   "class a {\n  package { lookup('a::p'): }\n}\n",
			want: []string{"looks up a::p with no default, and no Hiera level the converter read sets a::p"}},
		{name: "lookup, a default, with a level left for review",
			pp:   "class a {\n  package { lookup('a::p', undef, undef, 'y'): }\n}\n",
			data: map[string]string{"hiera.yaml": "version: 5\nhierarchy:\n  - name: e\n    lookup_key: eyaml_lookup_key\n    path: s.eyaml\n"},
			want: []string{"looks up a::p, and no Hiera level the converter read sets it, though one it left for review may"}},
		{name: "lookup, computed key",
			pp:   "class a ($k = 'a::p') {\n  package { lookup($k): }\n}\n",
			want: []string{"calls lookup with a key it computes"}},
		{name: "lookup, options hash",
			pp:   "class a {\n  package { lookup('a::p', { default_value => 'x' }): }\n}\n",
			want: []string{"calls lookup with a data type other than String, or an options hash"}},
		{name: "lookup, another type",
			pp:   "class a {\n  package { lookup('a::p', Array[String]): }\n}\n",
			want: []string{"calls lookup with a data type other than String"}},
		{name: "lookup, String, not text",
			pp:   "class a {\n  package { lookup('a::p', String): }\n}\n",
			data: map[string]string{"data/common.yaml": "a::p: [x]\n"},
			want: []string{"looks up a::p as a String, and its value isn't text"}},
		// A value one host's level sets, with no default, where a step
		// or a template reads it: the step fails the plan on the others.
		{name: "lookup one host sets, read by a step",
			pp:   "class a {\n  $v = lookup('a::v')\n  $w = $v\n  file { '/etc/x': content => $w }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::v: one\n"},
			want: []string{"hostdata"}, not: []string{"only some hosts"}},
		{name: "lookup one host sets, read by a template",
			pp:   "class a {\n  $v = lookup('a::v')\n  file { '/etc/x': content => epp('a/x.epp') }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::v: one\n", "modules/a/templates/x.epp": "<%= $a::v %>\n"},
			want: []string{"hostdata"}, not: []string{"only some hosts"}},
		{name: "lookup one host sets, set in a branch",
			pp:   "class a {\n  if $facts['x'] { $v = lookup('a::v') }\n  file { '/etc/x': content => 'k' }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::v: one\n"},
			not:  []string{"only some hosts"}},
		// Puppet checks a default's type only where it takes the default,
		// as OpenVox did with lookup::unread_found_default.
		{name: "lookup, set, with a default of another type",
			pp:   "class a {\n  $v = lookup('a::v', Boolean, 'first', 'x')\n  file { '/etc/x': content => 'k' }\n}\n",
			data: map[string]string{"data/common.yaml": "a::v: true\n"},
			want: []string{`content = "k"`}, not: []string{"its default is", "TODO(convert): The catalog"}},
		{name: "lookup, merge",
			pp:   "class a {\n  package { lookup('a::p', String, 'unique'): }\n}\n",
			want: []string{"calls lookup with a merge other than first"}},
		{name: "lookup, too many arguments",
			pp:   "class a {\n  package { lookup('a::p', undef, undef, 'x', 'y'): }\n}\n",
			want: []string{"calls lookup with 5 arguments"}},
		{name: "a fact level reads each host's facts",
			pp:   "class a ($v = 'x') {\n  file { '/etc/x': content => $v }\n}\n",
			data: map[string]string{"hiera.yaml": "version: 5\nhierarchy:\n  - name: os\n    path: os/%{facts.os.family}.yaml\n", "data/os/RedHat.yaml": "a::v: y\n"},
			want: []string{`data "conn3x_host" "facts"`, "for_each = var.a_hosts", `facts_os_family = { redhat = "RedHat"`}},
	} {
		t.Run(c.name, func(t *testing.T) {
			files := map[string]string{"hiera.yaml": lookupHiera, "modules/a/manifests/init.pp": c.pp}
			for k, v := range c.data {
				files[k] = v
			}
			res, err := convertRepo(t, files)
			if err != nil {
				t.Fatal(err)
			}
			all := string(res.HCL)
			for _, is := range append(res.Review, res.Notes...) {
				all += "\n" + is.Task + " " + is.Reason
			}
			for _, w := range c.want {
				if !strings.Contains(all, w) {
					t.Errorf("no %q in:\n%s", w, all)
				}
			}
			for _, n := range c.not {
				if strings.Contains(all, n) {
					t.Errorf("%q in:\n%s", n, all)
				}
			}
			if strings.Contains(all, hostPrefix) {
				t.Errorf("a stand-in is shown:\n%s", all)
			}
		})
	}
}

// TestConvertClassLookupLimits checks a link in the data directory, which
// may hide data, and a key set in more files than the converter compares,
// leave the lookups for review.
func TestConvertClassLookupLimits(t *testing.T) {
	files := map[string]string{"hiera.yaml": lookupHiera, "shared/web/web1.yaml": "a::v: y\n",
		"modules/a/manifests/init.pp": "class a ($v = 'x') {\n  file { '/etc/x': content => $v }\n}\n"}
	dir := t.TempDir()
	for p, src := range files {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(dir, "data"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../shared/web", filepath.Join(dir, "data", "nodes")); err != nil {
		t.Skipf("can't make a symlink here: %v", err)
	}
	res, err := ConvertClass(dir, "a")
	if err != nil {
		t.Fatal(err)
	}
	if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, "which Puppet looks up in Hiera as a::v before it takes the default, and no Hiera level the converter read sets it, though one it left for review may") {
		t.Errorf("a linked data directory: converted %d, review %v", res.Converted, res.Review)
	}

	many := map[string]string{"hiera.yaml": lookupHiera, "modules/a/manifests/init.pp": "class a ($v = 'x') {\n  file { '/etc/x': content => $v }\n}\n"}
	for i := 0; i <= maxHostValues; i++ {
		many["data/nodes/n"+strconv.Itoa(i)+".yaml"] = "a::v: v" + strconv.Itoa(i) + "\n"
	}
	res, err = convertRepo(t, many)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, "is set in more than 5000 data files") {
		t.Errorf("review %v", res.Review)
	}
}

// TestConvertClassStandInShown checks the last guard: a circuit that would
// show a stand-in, here from text written as one, isn't returned.
func TestConvertClassStandInShown(t *testing.T) {
	_, err := convertRepo(t, map[string]string{"modules/a/manifests/init.pp": "class a {\n  file { '/etc/x': content => '" + hostPrefix + "0X' }\n}\n"})
	if err == nil || !strings.Contains(err.Error(), "would write a value Hiera sets per host") {
		t.Errorf("err %v", err)
	}
}

// TestConvertClassNoHiera checks lookup() with no Hiera in the repo.
func TestConvertClassNoHiera(t *testing.T) {
	res, err := convertRepo(t, map[string]string{"modules/a/manifests/init.pp": "class a {\n  package { lookup('a::p', undef, undef, 'x'): }\n}\n"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, "calls lookup, and the control repo has no hiera.yaml") {
		t.Errorf("review %v", res.Review)
	}
	if _, err := convertRepo(t, map[string]string{"hiera.yaml": "version: [\n", "modules/a/manifests/init.pp": "class a { }\n"}); err == nil || !strings.Contains(err.Error(), "reading the control repo's Hiera") {
		t.Errorf("a hiera.yaml YAML refuses: %v", err)
	}
}

// A part of a dotted key Puppet reads as an Integer indexes a list: out of
// range or below 0 it finds nothing; :1 (which Ruby reads as 0) and a number
// too big for an int go to review; any other part is Puppet's type error.
func TestDigValueList(t *testing.T) {
	l := []any{"zero", "one"}
	for k, want := range map[string]string{
		"1":                    "one",
		"+1":                   "one",
		"2":                    "",
		"-1":                   "",
		":1":                   "review",
		"99999999999999999999": "review",
		"x":                    "review",
	} {
		v, ok, why := digValue(l, []string{k})
		got := ""
		switch {
		case why != "":
			got = "review"
		case ok:
			got = v.(string)
		}
		if got != want {
			t.Errorf("%s: %q, %v, %q; want %s", k, v, ok, why, want)
		}
	}
}

// Keys splitKey can't follow as Puppet does go to review: a NUL, which
// Ruby's strip! takes from a part, and a first part Puppet reads as a
// number, which fails its lookup (OpenVox 9.5.0: undefined method 'index'
// for an instance of Integer). A lone number is a plain key.
func TestSplitKeyOdd(t *testing.T) {
	for key, review := range map[string]bool{
		"k.a\x00.b": true,
		"k.\x00a.b": true,
		"1.a":       true,
		"+1.a":      true,
		"1":         false,
		"k\x00":     false,
		"k.1":       false,
		"a1.b":      false,
	} {
		if _, _, why := splitKey(key); (why != "") != review {
			t.Errorf("%q: %q", key, why)
		}
	}
}
