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
	"github.com/zclconf/go-cty/cty/function/stdlib"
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
	"web1": hostFactsVal("redhat", "rocky", "10.0", "", "x86_64"),
	"db1":  hostFactsVal("debian", "debian", "13", "trixie", "x86_64"),
	"app1": hostFactsVal("redhat", "almalinux", "9.6", "", "x86_64"),
}

func hostFactsVal(family, id, version, codename, arch string) map[string]cty.Value {
	return map[string]cty.Value{"os_family": cty.StringVal(family), "os_id": cty.StringVal(id), "os_version": cty.StringVal(version), "os_codename": cty.StringVal(codename),
		"arch": cty.StringVal(arch), "cpus": cty.NumberIntVal(2), "ipv4": cty.StringVal("192.0.2.10")}
}

// eval evaluates fact's factVars expression for a host whose conn3x_host
// facts are host.
func eval(t *testing.T, fact string, host map[string]cty.Value) (string, hcl.Diagnostics) {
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
		Functions: map[string]function.Function{"tostring": funcs.MakeToFunc(cty.String), "split": stdlib.SplitFunc},
	})
	if diags.HasErrors() {
		return "", diags
	}
	return v.AsString(), nil
}

// factsOf fills the hostdata variables a node of the fixture needs for
// hierarchy as hierarchy.yaml says to, from what conn3x_host reads, and
// checks each fact's value is the one the fixture gave OpenVox.
func factsOf(t *testing.T, node, hierarchy string) map[string][]string {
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
		if !strings.Contains(hierarchy, "{"+factVar(fact)+"}") {
			continue
		}
		var v any = facts
		for _, part := range strings.Split(fact, ".") {
			m, _ := v.(map[string]any)
			v = m[part]
		}
		got, diags := eval(t, fact, hostFactsOf[node])
		if want := fmt.Sprint(v); diags.HasErrors() || got != want {
			t.Errorf("%s %s: filled with %q (%v), Puppet has %q", node, fact, got, diags, want)
		}
		vars[factVar(fact)] = []string{got}
	}
	return vars
}

// Each expression gives, from conn3x_host's spelling, the value Facter
// gives the fact, by OpenVox facter's lib/facter/facts and resolvers: on
// each distribution Conn3x manages, for each architecture it bootstraps.
// Where Facter reads what conn3x_host doesn't, "" here, the expression
// fails rather than give a value Puppet wouldn't.
func TestFactVarsSpellPuppet(t *testing.T) {
	for _, tc := range []struct{ family, id, version, codename, name, puppetFamily, release, major, puppetCodename string }{
		{"debian", "debian", "13", "trixie", "Debian", "Debian", "", "13", "trixie"}, // Facter reads /etc/debian_version, such as 13.1
		{"debian", "ubuntu", "24.04", "noble", "Ubuntu", "Debian", "24.04", "24.04", "noble"},
		{"redhat", "rocky", "10.0", "", "Rocky", "RedHat", "10.0", "10", ""}, // Facter reads the codename from /etc/redhat-release
		{"redhat", "almalinux", "10.0", "", "AlmaLinux", "RedHat", "10.0", "10", ""},
		{"redhat", "rhel", "9.6", "", "RedHat", "RedHat", "9.6", "9", ""},
		{"redhat", "fedora", "42", "", "Fedora", "RedHat", "42", "42", ""},
		// The maps leave out os.release.full, os.distro.codename and
		// os.architecture on these families, so they fail the plan.
		{"suse", "opensuse-leap", "15.6", "", "openSUSE", "Suse", "", "", ""},
		{"suse", "opensuse-tumbleweed", "20261209", "", "openSUSE", "Suse", "", "", ""},
		{"suse", "sles", "15.7", "", "SLES", "Suse", "", "", ""},
		{"alpine", "alpine", "3.22.8", "", "Alpine", "Alpine", "", "", ""},
		{"arch", "arch", "", "", "Archlinux", "Archlinux", "", "", ""},
	} {
		for arch, debArch := range map[string]string{"x86_64": "amd64", "aarch64": "aarch64"} {
			host := hostFactsVal(tc.family, tc.id, tc.version, tc.codename, arch)
			wantArch := arch
			switch tc.family {
			case "debian":
				wantArch = debArch
			case "suse", "alpine", "arch":
				wantArch = ""
			}
			for fact, want := range map[string]string{"os.family": tc.puppetFamily, "os.name": tc.name, "os.release.full": tc.release, "os.release.major": tc.major, "os.distro.codename": tc.puppetCodename,
				"os.architecture": wantArch, "processors.count": "2", "networking.ip": "192.0.2.10"} {
				got, diags := eval(t, fact, host)
				if want == "" && !diags.HasErrors() || want != "" && (diags.HasErrors() || got != want) {
					t.Errorf("%s on %s: %s is %q (%v), Puppet's %q", tc.id, arch, fact, got, diags, want)
				}
			}
		}
	}
}

// A host the maps don't name fails at plan time, never fills a path
// Puppet wouldn't read: CentOS Stream by os_id, Windows by os_family, i686
// by arch, and the facts left out on SUSE, Alpine and Arch Linux.
func TestFactVarsFailLoud(t *testing.T) {
	for _, tc := range []struct {
		host  map[string]cty.Value
		facts []string
	}{
		{hostFactsVal("redhat", "centos", "10", "", "x86_64"), []string{"os.name", "os.release.full", "os.release.major", "os.distro.codename"}},
		{hostFactsVal("windows", "windows", "10.0.26100", "", "x86_64"), []string{"os.family", "os.name", "os.release.full", "os.release.major", "os.distro.codename", "os.architecture"}},
		{hostFactsVal("debian", "debian", "13", "trixie", "i686"), []string{"os.architecture"}},
		// Debian testing has no VERSION_ID; Facter reads trixie/sid from
		// /etc/debian_version.
		{hostFactsVal("debian", "debian", "", "forky", "x86_64"), []string{"os.release.major"}},
		// Facter's os.name for SLED isn't verified, nor any fact on a
		// derivative such as Manjaro or postmarketOS.
		{hostFactsVal("suse", "sled", "15.7", "", "x86_64"), []string{"os.name", "os.release.full", "os.release.major", "os.distro.codename", "os.architecture"}},
		{hostFactsVal("arch", "manjaro", "25.0", "", "x86_64"), []string{"os.name", "os.release.full", "os.release.major", "os.distro.codename", "os.architecture"}},
		{hostFactsVal("alpine", "postmarketos", "v25.06", "", "aarch64"), []string{"os.name", "os.release.full", "os.release.major", "os.distro.codename", "os.architecture"}},
	} {
		for _, fact := range tc.facts {
			if got, diags := eval(t, fact, tc.host); !diags.HasErrors() {
				t.Errorf("%s on %s %s: gave %q, want an error", fact, tc.host["os_id"].AsString(), tc.host["arch"].AsString(), got)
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
		got, err := hostdata.Load(dir, factsOf(t, node, string(res.Files["hierarchy.yaml"])))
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
	for _, s := range []string{"# " + HieraPlainText + "\n", "#   certname: each.key, or what else gives the node's certname, %{trusted.certname}\n", "#   facts_os_family: { redhat = \"RedHat\", debian = \"Debian\", suse = \"Suse\", alpine = \"Alpine\", arch = \"Archlinux\" }[data.conn3x_host.facts[each.key].os_family]\n", `  - "data/nodes/{certname}.yaml"` + "\n", `  - "site-modules/ntp/data/{facts_os_family}.yaml"` + "\n"} {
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
		"glob merge":        {map[string]string{"hiera.yaml": "version: 5\nhierarchy:\n  - name: n\n    path: common.yaml\n    glob: {<<: {{}: 1}, 0: x}\n"}, `level "n": names its files with glob`, ""},
		"uri merge":         {map[string]string{"hiera.yaml": "version: 5\ndefaults: {datadir: data, uri: {<<: {[k]: 1}, 0: x}}\nhierarchy:\n  - {name: n, path: common.yaml}\n", "data/common.yaml": "a: 1\n"}, "", "data/common.yaml"},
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
