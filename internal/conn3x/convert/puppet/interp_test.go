// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	ctyjson "github.com/zclconf/go-cty/cty/json"

	"github.com/opentofu/opentofu/internal/conn3x/hostdata"
)

// interpRecord is what puppet.gen.sh interp recorded of one key.
type interpRecord struct {
	Value any     `json:"value"`
	Error *string `json:"error"`
}

// The values of testdata/interp that interpolate come to what puppet
// lookup gave each node: in the host data -hiera writes, where every host
// gets the same; with -facts, for -class, where each host's facts settle
// them; and otherwise they're left out, saying why, with what Puppet
// refuses refused. No secret one pulls in is shown.
func TestInterpMatchesOpenVox(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "interp.openvox.json"))
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	want := map[string]map[string]interpRecord{}
	for _, node := range []string{"web1", "db1"} {
		var w map[string]interpRecord
		if err := json.Unmarshal(raw[node], &w); err != nil {
			t.Fatal(err)
		}
		want[node] = w
	}
	if len(want["web1"]) != 35 {
		t.Fatalf("OpenVox looked up %d keys", len(want["web1"]))
	}
	secrets := []string{"s3cretZZinterp", "zztok3ninterp"}
	shown := func(what string, parts ...string) {
		for _, p := range parts {
			for _, s := range secrets {
				if strings.Contains(p, s) {
					t.Errorf("%s shows %s", what, s)
				}
			}
		}
	}
	repo := filepath.Join("testdata", "interp")
	res, err := ConvertHiera(repo)
	if err != nil {
		t.Fatal(err)
	}
	for p, b := range res.Files {
		shown(p, string(b))
	}
	for _, is := range append(res.Review, res.Notes...) {
		shown(is.Task, is.Task, is.Reason)
	}
	// What every host gets the same, which host data holds.
	every := map[string]bool{"base": true, "list": true, "dict": true, "lit": true, "empty": true, "lk": true, "hi": true,
		"lkmissing": true, "nested": true, "al": true, "ah": true, "as": true, "ll": true, "lh": true}
	dir := writeFiles(t, res.Files)
	for node, w := range want {
		got, err := hostdata.Load(dir, factsOf(t, node, string(res.Files["hierarchy.yaml"])))
		if err != nil {
			t.Fatal(err)
		}
		for k, r := range w {
			gv, in := got.Values[k]
			switch {
			case every[k] && !in:
				t.Errorf("-hiera %s %s: left out, OpenVox gave %v", node, k, r.Value)
			case every[k]:
				js, _ := ctyjson.Marshal(gv, gv.Type())
				var g any
				if err := json.Unmarshal(js, &g); err != nil || !reflect.DeepEqual(g, r.Value) {
					t.Errorf("-hiera %s %s: host data gives %s, OpenVox %v", node, k, js, r.Value)
				}
			case in && interpolatedKey(k):
				t.Errorf("-hiera %s %s: in host data, where it differs by host or Puppet refuses it", node, k)
			}
		}
	}
	// Refused, as OpenVox refuses them.
	for _, k := range []string{"ap", "cyc1", "cyc2", "self"} {
		refused := false
		for _, is := range res.Review {
			refused = refused || is.Task == "key "+k && strings.Contains(is.Reason, "Puppet refuses")
		}
		if !refused {
			t.Errorf("-hiera %s: review %v, want one that says Puppet refuses it", k, res.Review)
		}
	}
	// With each host's facts, -class reads what interpolates per host,
	// these among them.
	perHost := map[string]bool{"fact": true, "topfact": true, "var": true, "cert": true, "unk": true, "inlist": true, "inkey": true, "lkhost": true}
	settled := 0
	for node, w := range want {
		f := writeFacts(t, map[string]any{node: factsJSON(t, node)})
		parsed, err := readFacts(f)
		if err != nil {
			t.Fatal(err)
		}
		probe := t.TempDir()
		if err := os.CopyFS(probe, os.DirFS(repo)); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(probe, "modules", "probe", "manifests"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(probe, "modules", "probe", "manifests", "init.pp"), []byte("class probe { }\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := compileClass(probe, "probe", f, parsed)
		if err != nil {
			t.Fatal(err)
		}
		s := c.classes["probe"].scope
		for k, r := range w {
			v, why, found := s.fromHiera(k, nil, "", false)
			shown("-class "+node+" "+k, why, v.Str)
			switch {
			case r.Error != nil && why == "":
				t.Errorf("-class %s %s: %#v, where OpenVox refused it: %s", node, k, asJSON(v), *r.Error)
			case why != "" && perHost[k]:
				t.Errorf("-class %s %s: %s, where the host's facts settle it", node, k, why)
			case why != "":
			case !found && r.Value != nil || found && !reflect.DeepEqual(asJSON(v), r.Value):
				t.Errorf("-class %s %s: %v %#v, OpenVox gave %#v", node, k, found, asJSON(v), r.Value)
			default:
				settled++
			}
		}
		c.root.Close()
	}
	// Facts, the certname and a lookup of a per-host key settle per host.
	if settled < 2*(len(every)+7) {
		t.Errorf("settled %d lookups", settled)
	}
}

// interpolatedKey is whether data/common.yaml of testdata/interp has k
// interpolate.
func interpolatedKey(k string) bool {
	b, _ := os.ReadFile(filepath.Join("testdata", "interp", "data", "common.yaml"))
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, k+":") {
			return strings.Contains(line, "%{")
		}
	}
	return false
}

// factsJSON is the node's facts in testdata/interp/facts.
func factsJSON(t *testing.T, node string) any {
	b, err := os.ReadFile(filepath.Join("testdata", "interp", "facts", node+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var f any
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

// Interpolation in lookup_options makes OpenVox refuse every lookup in
// the environment, as interpopts records, so the converter reads none.
func TestInterpLookupOptions(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "interp.openvox.json"))
	if err != nil || !strings.Contains(string(b), `"plain": {"error": "Recursive lookup detected in [lookup_options]"}`) {
		t.Fatalf("%v: OpenVox didn't refuse interpopts' plain", err)
	}
	repo := t.TempDir()
	if err := os.CopyFS(repo, os.DirFS(filepath.Join("testdata", "interpopts"))); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, "modules", "a", "manifests"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "modules", "a", "manifests", "init.pp"), []byte("class a {\n  file { '/x': content => lookup('plain') }\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := ConvertClass(repo, "a")
	if err != nil || len(res.Review) == 0 || !strings.Contains(res.Review[0].Reason, "a level the converter left for review may set") {
		t.Errorf("%v, review %v", err, res.Review)
	}
	hres, err := ConvertHiera(repo)
	if err != nil || !strings.Contains(string(hres.Files["data/common.yaml"]), "plain") {
		t.Fatalf("%v", err)
	}
	found := false
	for _, is := range hres.Review {
		found = found || is.Task == "key lookup_options" && strings.Contains(is.Reason, "as recursive")
	}
	if !found {
		t.Errorf("review %v", hres.Review)
	}
}
