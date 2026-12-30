// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"encoding/json"
	"os"
	"path/filepath"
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
// the content OpenVox wrote there, from Hiera, a default or class { }.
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
	if len(want) != 6 {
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
		if !w.OK {
			t.Fatalf("%s: OpenVox failed", run)
		}
		res, err := ConvertClass(repo, class)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Review) > 0 {
			t.Fatalf("%s: review %v", run, res.Review)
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
		for _, c := range f.Body.(*hclsyntax.Body).Blocks {
			for _, st := range c.Body.Blocks {
				if st.Type != "step" {
					continue
				}
				attrs := st.Body.Blocks[0].Body.Attributes
				if _, ok := attrs["content"].Expr.(*hclsyntax.FunctionCallExpr); ok {
					reads++
				}
				p, diags := attrs["path"].Expr.Value(ctx)
				v, more := attrs["content"].Expr.Value(ctx)
				if diags = append(diags, more...); diags.HasErrors() {
					t.Fatalf("%s: %s", run, diags)
				}
				got[filepath.Base(p.AsString())] = v.AsString()
			}
		}
		if len(got) != len(w.Files) {
			t.Errorf("%s: %d steps, OpenVox wrote %d files", run, len(got), len(w.Files))
		}
		for name, content := range w.Files {
			if got[name] != content {
				t.Errorf("%s %s: the step writes %q, OpenVox wrote %q", run, name, got[name], content)
			}
		}
	}
	// node and extra, twice, in lookup; extra twice in lookup::explicit.
	if reads != 3*3+2*3 {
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
			pp:   "class a (String $v) {\n  package { 'x': ensure => $v }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::v: present\n", "data/nodes/db1.yaml": "a::v: installed\n"},
			want: []string{"the step can't fail on a host Hiera doesn't set it for"}},
		{name: "per host, every value the same step",
			pp:   "class a ($v = 'present') {\n  package { 'x': ensure => $v }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::v: installed\n"},
			want: []string{`step "package_x"`}, not: []string{"hostdata", "required_providers"}},
		{name: "per host, steps of other shapes",
			pp:   "class a ($v = 'latest') {\n  package { 'x': ensure => $v }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::v: '1.2'\n"},
			want: []string{"takes ensure from Hiera's a::v, which differs by host, and the step differs by host in more than that value"}},
		{name: "per host, a step with fewer attributes",
			pp:   "class a ($v = 'latest') {\n  package { 'x': ensure => $v }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::v: present\n"},
			want: []string{"the step differs by host in more than that value"}},
		{name: "per host, a value one step refuses",
			pp:   "class a ($v = 'present') {\n  package { 'x': ensure => $v }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::v: purged\n"},
			want: []string{"with the value Hiera gives one host, it has ensure => purged"}},
		{name: "per host in a title",
			pp:   "class a ($v = 'x') {\n  package { $v: }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::v: y\n"},
			want: []string{"has a title that reads $v, which Hiera sets per host as a::v"}},
		{name: "per host in text",
			pp:   "class a ($v = 'x') {\n  file { '/etc/x': content => \"v=${v}\" }\n}\n",
			data: map[string]string{"data/nodes/web1.yaml": "a::v: y\n"},
			want: []string{"reads $v, which Hiera sets per host as a::v, and the converter reads that at plan time only as the whole value of an attribute"}},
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
			want: []string{"takes $a::v from the class's default; Puppet looks it up in Hiera first, and no Hiera level the converter read sets it, though one it left for review may"}},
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
		{name: "lookup, merge",
			pp:   "class a {\n  package { lookup('a::p', undef, 'unique'): }\n}\n",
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
