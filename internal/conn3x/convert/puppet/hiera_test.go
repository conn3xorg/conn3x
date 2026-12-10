// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"
	ctyjson "github.com/zclconf/go-cty/cty/json"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"github.com/opentofu/opentofu/internal/conn3x/hostdata"
	"github.com/opentofu/opentofu/internal/lang/funcs"
)

// writeFiles writes a result's files under a new directory, as -out does.
func writeFiles(t *testing.T, files map[string][]byte) string {
	t.Helper()
	dir := t.TempDir()
	for p, b := range files {
		if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, p), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// hostFactsOf is what conn3x_host reads on each node of the fixture, in
// its own spelling, for the host the fixture's facts describe.
var hostFactsOf = map[string]map[string]cty.Value{
	"web1": hostFactsVal("redhat", "rocky", "x86_64", 2, "192.0.2.10"),
	"db1":  hostFactsVal("debian", "debian", "x86_64", 4, "192.0.2.20"),
	"app1": hostFactsVal("redhat", "almalinux", "x86_64", 8, "192.0.2.30"),
}

func hostFactsVal(family, id, arch string, cpus int64, ipv4 string) map[string]cty.Value {
	return map[string]cty.Value{"os_family": cty.StringVal(family), "os_id": cty.StringVal(id), "arch": cty.StringVal(arch), "cpus": cty.NumberIntVal(cpus), "ipv4": cty.StringVal(ipv4)}
}

// fill evaluates fact's factVars expression for a host whose conn3x_host
// facts are host.
func fill(t *testing.T, fact string, host map[string]cty.Value) string {
	t.Helper()
	e, diags := hclsyntax.ParseExpression([]byte(factVars[fact]), fact, hcl.InitialPos)
	if diags.HasErrors() {
		t.Fatal(diags)
	}
	v, diags := e.Value(&hcl.EvalContext{
		Variables: map[string]cty.Value{
			"data": cty.ObjectVal(map[string]cty.Value{"conn3x_host": cty.ObjectVal(map[string]cty.Value{
				"facts": cty.MapVal(map[string]cty.Value{"h": cty.ObjectVal(host)}),
			})}),
			"each": cty.ObjectVal(map[string]cty.Value{"key": cty.StringVal("h")}),
		},
		Functions: map[string]function.Function{"tostring": funcs.MakeToFunc(cty.String)},
	})
	if diags.HasErrors() {
		t.Fatalf("%s: %s", fact, diags.Error())
	}
	return v.AsString()
}

// factsOf fills the hostdata variables for a node of the fixture as
// hierarchy.yaml says to, from what conn3x_host reads, and checks each
// fact's value is the one the fixture gave OpenVox.
func factsOf(t *testing.T, node string) map[string][]string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "hiera", "facts", node+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var facts map[string]any
	if err := json.Unmarshal(b, &facts); err != nil {
		t.Fatal(err)
	}
	vars := map[string][]string{certname: {node}}
	for fact := range factVars {
		var v any = facts
		for _, part := range strings.Split(fact, ".") {
			m, _ := v.(map[string]any)
			v = m[part]
		}
		got := fill(t, fact, hostFactsOf[node])
		if want := fmt.Sprint(v); got != want {
			t.Errorf("%s %s: filled with %q, Puppet has %q", node, fact, got, want)
		}
		vars[factVar(fact)] = []string{got}
	}
	return vars
}

// Each expression gives, from conn3x_host's spelling, the value Facter
// gives the fact, by OpenVox facter's lib/facter/facts and resolvers: on
// each distribution Conn3x manages, for each architecture it bootstraps.
func TestFactVarsSpellPuppet(t *testing.T) {
	for _, tc := range []struct{ family, id, name, puppetFamily string }{
		{"debian", "debian", "Debian", "Debian"},
		{"debian", "ubuntu", "Ubuntu", "Debian"},
		{"redhat", "rocky", "Rocky", "RedHat"},
		{"redhat", "almalinux", "AlmaLinux", "RedHat"},
		{"redhat", "rhel", "RedHat", "RedHat"},
		{"redhat", "fedora", "Fedora", "RedHat"},
	} {
		for arch, debArch := range map[string]string{"x86_64": "amd64", "aarch64": "aarch64"} {
			host := hostFactsVal(tc.family, tc.id, arch, 2, "192.0.2.10")
			wantArch := arch
			if tc.family == "debian" {
				wantArch = debArch
			}
			for fact, want := range map[string]string{"os.family": tc.puppetFamily, "os.name": tc.name, "os.architecture": wantArch, "processors.count": "2", "networking.ip": "192.0.2.10"} {
				if got := fill(t, fact, host); got != want {
					t.Errorf("%s on %s: %s is %q, Puppet's %q", tc.id, arch, fact, got, want)
				}
			}
		}
	}
}

// TestHieraMatchesOpenVox checks, for each node of the fixture, that the
// host data the converter writes from hiera/ gives each key what puppet
// lookup gives it in OpenVox, but for the keys it leaves out and says so.
// hiera.openvox.json is written by puppet.gen.sh hiera.
func TestHieraMatchesOpenVox(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "hiera.openvox.json"))
	if err != nil {
		t.Fatal(err)
	}
	var want map[string]map[string]any
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	res, err := ConvertHiera(filepath.Join("testdata", "hiera"))
	if err != nil {
		t.Fatal(err)
	}
	// Left out on purpose: two secrets, by key and by value, and a value
	// that interpolates.
	leftOut := map[string]bool{"profile::base::root_password": true, "profile::base::db_url": true, "profile::base::banner": true}
	if len(res.Review) != 1 || res.Review[0].Task != "key profile::base::banner" {
		t.Errorf("review: %v", res.Review)
	}
	var notes []string
	for _, n := range res.Notes {
		notes = append(notes, n.Task)
	}
	if w := []string{"global layer", "modulepath", "key profile::base::root_password", "key profile::base::db_url", "key profile::base::timezone"}; !reflect.DeepEqual(notes, w) {
		t.Errorf("notes on %q, want %q", notes, w)
	}
	for p, b := range res.Files {
		for _, s := range []string{"hunter2", "s3cret"} {
			if strings.Contains(string(b), s) {
				t.Errorf("%s holds %s", p, s)
			}
		}
	}
	dir := writeFiles(t, res.Files)
	if len(want) != 3 {
		t.Fatalf("OpenVox looked up %d nodes", len(want))
	}
	keys := []string{"nohiera::enabled"} // not found: its module has no hiera.yaml
	for _, kv := range want {
		for k := range kv {
			if !slices.Contains(keys, k) {
				keys = append(keys, k)
			}
		}
	}
	for node, w := range want {
		got, err := hostdata.Load(dir, factsOf(t, node))
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range keys {
			wv, inOpenVox := w[k]
			gv, inHostdata := got.Values[k]
			switch {
			case leftOut[k] && (!inOpenVox || inHostdata):
				t.Errorf("%s %s: OpenVox has it %v, host data %v; want it left out of host data", node, k, inOpenVox, inHostdata)
			case leftOut[k]:
			case inOpenVox != inHostdata:
				t.Errorf("%s %s: OpenVox has it %v, host data %v", node, k, inOpenVox, inHostdata)
			case inOpenVox:
				js, err := ctyjson.Marshal(gv, gv.Type())
				if err != nil {
					t.Fatal(err)
				}
				var g any
				if err := json.Unmarshal(js, &g); err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(g, wv) {
					t.Errorf("%s %s: host data gives %s, OpenVox %v", node, k, js, wv)
				}
			}
		}
	}
	h := string(res.Files["hierarchy.yaml"])
	for _, s := range []string{"# " + HieraPlainText + "\n", "#   certname: the node's certname", "#   facts_os_family: { redhat = \"RedHat\", debian = \"Debian\" }[data.conn3x_host.facts[each.key].os_family]\n", `  - "data/nodes/{certname}.yaml"` + "\n", `  - "site-modules/ntp/data/{facts_os_family}.yaml"` + "\n"} {
		if !strings.Contains(h, s) {
			t.Errorf("hierarchy.yaml lacks %q:\n%s", s, h)
		}
	}
}

// convertHiera converts a control repo made of files, from a new
// directory.
func convertHiera(t *testing.T, files map[string]string) convert.Result {
	t.Helper()
	dir := t.TempDir()
	for p, s := range files {
		if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, p), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res, err := ConvertHiera(dir)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func reasons(is []convert.Issue) string {
	var out []string
	for _, i := range is {
		out = append(out, i.Task+": "+i.Reason)
	}
	return strings.Join(out, "\n")
}

// Each level, key and option host data can't read as Hiera does stays for
// review, and the rest of the file still converts.
func TestHieraReview(t *testing.T) {
	for name, tc := range map[string]struct {
		files map[string]string
		want  string // in the review reasons
		file  string // still written
	}{
		"eyaml":             {map[string]string{"hiera.yaml": "version: 5\nhierarchy:\n  - name: s\n    lookup_key: eyaml_lookup_key\n    path: s.eyaml\n  - name: c\n    path: common.yaml\n", "data/common.yaml": "a: 1\n"}, `level "s": reads hiera-eyaml`, "data/common.yaml"},
		"glob":              {map[string]string{"hiera.yaml": "version: 5\nhierarchy:\n  - name: g\n    glob: \"*.yaml\"\n  - name: c\n    path: common.yaml\n", "data/common.yaml": "a: 1\n"}, `level "g": names its files with glob`, "data/common.yaml"},
		"other fact":        {map[string]string{"hiera.yaml": "version: 5\nhierarchy:\n  - name: d\n    path: \"%{facts.networking.domain}.yaml\"\n  - name: c\n    path: common.yaml\n", "data/common.yaml": "a: 1\n"}, `level "d": names %{facts.networking.domain}.yaml, which interpolates %{facts.networking.domain}`, "data/common.yaml"},
		"release":           {map[string]string{"hiera.yaml": "version: 5\nhierarchy:\n  - name: r\n    path: \"%{facts.os.release.full}.yaml\"\n  - name: c\n    path: common.yaml\n", "data/common.yaml": "a: 1\n"}, "which Puppet reads from /etc/debian_version on Debian", "data/common.yaml"},
		"codename":          {map[string]string{"hiera.yaml": "version: 5\nhierarchy:\n  - name: n\n    path: \"%{facts.os.distro.codename}.yaml\"\n  - name: c\n    path: common.yaml\n", "data/common.yaml": "a: 1\n"}, "os_codename is empty there", "data/common.yaml"},
		"brace":             {map[string]string{"hiera.yaml": "version: 5\nhierarchy:\n  - name: b\n    path: \"{x}.yaml\"\n  - name: c\n    path: common.yaml\n", "data/common.yaml": "a: 1\n"}, `level "b": names {x}.yaml, which has a brace`, "data/common.yaml"},
		"custom backend":    {map[string]string{"hiera.yaml": "version: 5\nhierarchy:\n  - name: v\n    data_hash: vault_data\n    path: x\n  - name: c\n    path: common.yaml\n", "data/common.yaml": "a: 1\n"}, `level "v": reads its data with the data_hash vault_data`, "data/common.yaml"},
		"version 3":         {map[string]string{"hiera.yaml": ":backends: yaml\n"}, "hiera.yaml: is Hiera version 0", ""},
		"default_hierarchy": {map[string]string{"hiera.yaml": "version: 5\nhierarchy:\n  - name: c\n    path: common.yaml\ndefault_hierarchy:\n  - name: d\n    path: d.yaml\n", "data/common.yaml": "a: 1\n"}, "default_hierarchy: is read only when no other level has the key", "data/common.yaml"},
		"yes":               {map[string]string{"hiera.yaml": "version: 5\n", "data/common.yaml": "a: yes\nb: 1\n"}, "key a: has a value Hiera's YAML may read differently (line 1)", "data/common.yaml"},
		"octal":             {map[string]string{"hiera.yaml": "version: 5\n", "data/common.yaml": "a: 0755\nb: 1\n"}, "key a: has a value Hiera's YAML may read differently", "data/common.yaml"},
		"alias":             {map[string]string{"hiera.yaml": "version: 5\n", "data/common.yaml": "a: &x [1]\nb: *x\n"}, "key b: has an alias, *x", "data/common.yaml"},
		"pattern option":    {map[string]string{"hiera.yaml": "version: 5\n", "data/common.yaml": "lookup_options:\n  '^a::.*':\n    merge: deep\n  b:\n    merge: unique\nb: [1]\n"}, "lookup_options for ^a::.*: is a pattern", "data/common.yaml"},
		"convert_to":        {map[string]string{"hiera.yaml": "version: 5\n", "data/common.yaml": "lookup_options:\n  a:\n    convert_to: Sensitive\na: x\n"}, "lookup_options for a: sets convert_to", "data/common.yaml"},
		"knockout":          {map[string]string{"hiera.yaml": "version: 5\n", "data/common.yaml": "lookup_options:\n  a:\n    merge:\n      strategy: deep\n      knockout_prefix: --\na: {}\n"}, "lookup_options for a: sets the merge option knockout_prefix", "data/common.yaml"},
		"outside":           {map[string]string{"hiera.yaml": "version: 5\ndefaults:\n  datadir: ../x\n"}, `level "Common": has its data in ../x, outside the control repo`, ""},
		"modulepath":        {map[string]string{"environment.conf": "modulepath = /opt/mods:site\n", "hiera.yaml": "version: 5\n"}, "modulepath: lists /opt/mods, which isn't a directory in the control repo", ""},
	} {
		t.Run(name, func(t *testing.T) {
			res := convertHiera(t, tc.files)
			if got := reasons(res.Review); !strings.Contains(got, tc.want) {
				t.Errorf("review:\n%s\nwant %q", got, tc.want)
			}
			if tc.file != "" && res.Files[tc.file] == nil {
				t.Errorf("%s isn't written", tc.file)
			}
		})
	}
}

// What converts reads back through hostdata as Hiera reads it, the
// hierarchy is Hiera's default when hierarchy is left out, and
// lookup_options keeps only the options host data reads.
func TestHieraWrites(t *testing.T) {
	res := convertHiera(t, map[string]string{
		"hiera.yaml":       "version: 5\n",
		"data/common.yaml": "lookup_options:\n  '^x':\n    merge: deep\n  b:\n    merge: unique\na: \"yes\"\nb: [1, 2]\nc: 0.5\nd: ~\ne: x # comment\nf: no\n",
	})
	if res.Converted != 5 {
		t.Errorf("converted %d keys: %s", res.Converted, reasons(res.Review))
	}
	if got := string(res.Files["hierarchy.yaml"]); !strings.HasSuffix(got, "hierarchy:\n  - \"data/common.yaml\"\n") || strings.Contains(got, "Pass these") {
		t.Errorf("hierarchy.yaml:\n%s", got)
	}
	dir := writeFiles(t, res.Files)
	got, err := hostdata.Load(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]cty.Value{"a": cty.StringVal("yes"), "b": cty.TupleVal([]cty.Value{cty.NumberIntVal(1), cty.NumberIntVal(2)}), "c": cty.NumberFloatVal(0.5), "e": cty.StringVal("x")} {
		if !got.Values[k].RawEquals(v) {
			t.Errorf("%s: %#v, want %#v", k, got.Values[k], v)
		}
	}
	if _, ok := got.Values["f"]; ok {
		t.Errorf("f, a YAML 1.1 boolean, was written")
	}
	if want := "  \"b\":\n    \"merge\": \"unique\"\n"; !strings.Contains(string(res.Files["data/common.yaml"]), want) || strings.Contains(string(res.Files["data/common.yaml"]), "^x") {
		t.Errorf("data/common.yaml:\n%s", res.Files["data/common.yaml"])
	}
}

// A data file that's a link isn't followed: it could point anywhere on the
// machine that runs the converter.
func TestHieraLinkNotFollowed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links need privileges on Windows")
	}
	dir := t.TempDir()
	secret := filepath.Join(t.TempDir(), "outside.yaml")
	if err := os.WriteFile(secret, []byte("a: outside\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "hiera.yaml"), []byte("version: 5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "data"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(dir, "data", "common.yaml")); err != nil {
		t.Fatal(err)
	}
	res, err := ConvertHiera(dir)
	if err != nil {
		t.Fatal(err)
	}
	if res.Files["data/common.yaml"] != nil || !strings.Contains(reasons(res.Review), "isn't a regular file") {
		t.Errorf("files %v, review %s", res.Files, reasons(res.Review))
	}
}

// A control repo without hiera.yaml has no environment data in Hiera, as
// OpenVox 9.5.0 showed: data/common.yaml isn't read.
func TestHieraNoEnvironmentLayer(t *testing.T) {
	res := convertHiera(t, map[string]string{
		"data/common.yaml":           "x: 1\n",
		"modules/m/hiera.yaml":       "version: 5\n",
		"modules/m/data/common.yaml": "m::a: 1\n",
	})
	if res.Files["data/common.yaml"] != nil || res.Files["modules/m/data/common.yaml"] == nil || !strings.Contains(reasons(res.Notes), "environment layer: isn't there") {
		t.Errorf("files %v, notes %s", res.Files, reasons(res.Notes))
	}
	if _, err := ConvertHiera(t.TempDir()); err == nil {
		t.Errorf("an empty directory converted")
	}
}

// A key name with a line break in it can't end the comment hierarchy.yaml
// quotes it in, so the file still loads.
func TestHieraCommentKeepsYAML(t *testing.T) {
	res := convertHiera(t, map[string]string{"hiera.yaml": "version: 5\n", "data/common.yaml": "\"a\\nhierarchy: [evil]\\u001b\": yes\nb: 1\n"})
	dir := writeFiles(t, res.Files)
	if _, err := hostdata.Load(dir, nil); err != nil || !strings.Contains(string(res.Files["hierarchy.yaml"]), "# TODO(convert): data/common.yaml line 1, key a hierarchy: [evil] : has a value") {
		t.Errorf("%v\n%s", err, res.Files["hierarchy.yaml"])
	}
}
