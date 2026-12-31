// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	ctyjson "github.com/zclconf/go-cty/cty/json"

	"github.com/opentofu/opentofu/internal/conn3x/hostdata"
)

// Each key of testdata/mapped, whose levels map a list fact to one file
// for each item, comes to what puppet lookup gave each node: in the host
// data -hiera writes, given the list; with -facts, for -class, one host's
// or the fleet's; and for Hiera classification. What the converter can't
// read the same, such as an item that isn't text, stays for review, and
// no secret in a mapped file is shown.
func TestMappedMatchesOpenVox(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "mapped.openvox.json"))
	if err != nil {
		t.Fatal(err)
	}
	var want map[string]map[string]interpRecord
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	if len(want) != 8 {
		t.Fatalf("OpenVox looked up %d nodes", len(want))
	}
	repo := filepath.Join("testdata", "mapped")
	res, err := ConvertHiera(repo)
	if err != nil {
		t.Fatal(err)
	}
	all := ""
	for _, b := range res.Files {
		all += string(b)
	}
	for _, is := range append(res.Review, res.Notes...) {
		all += is.Task + is.Reason
	}
	if strings.Contains(all, "zzMAPPEDsecret") || !strings.Contains(string(res.Files["hierarchy.yaml"]), "data/svc/{facts_services}.yaml") {
		t.Errorf("host data:\n%s", res.Files["hierarchy.yaml"])
	}
	dir := writeFiles(t, res.Files)
	hosts := map[string]any{}
	// Items that aren't text, which host data's vars can't pass as they are.
	odd := map[string]bool{"h7": true, "h8": true}
	for node, w := range want {
		facts := factsJSON(t, "mapped", node)
		hosts[node] = facts
		if odd[node] {
			continue
		}
		vars := hostVars(facts, node, string(res.Files["hierarchy.yaml"]))
		vars["facts_services"] = nil
		switch l := facts.(map[string]any)["services"].(type) {
		case string:
			vars["facts_services"] = []string{l}
		case []any:
			for _, s := range l {
				vars["facts_services"] = append(vars["facts_services"], s.(string))
			}
		}
		got, err := hostdata.Load(dir, vars)
		if err != nil {
			t.Fatal(err)
		}
		for k, r := range w {
			if strings.Contains(k, " ") {
				continue
			}
			gv, in := got.Values[k]
			switch {
			case in != (r.Error == nil):
				t.Errorf("-hiera %s %s: in host data %v, OpenVox %#v", node, k, in, r)
			case in:
				js, _ := ctyjson.Marshal(gv, gv.Type())
				var g any
				if err := json.Unmarshal(js, &g); err != nil || !reflect.DeepEqual(g, r.Value) {
					t.Errorf("-hiera %s %s: host data gives %s, OpenVox %#v", node, k, js, r.Value)
				}
			}
		}
	}
	settled := 0
	for _, node := range append(slices.Sorted(maps.Keys(want)), "") {
		hs := hosts
		if node != "" {
			hs = map[string]any{node: hosts[node]}
		}
		s, done := probeScope(t, repo, hs)
		for k := range want["h1"] {
			if strings.Contains(k, " ") {
				continue
			}
			v, why, found := s.fromHiera(k, nil, "", false)
			if strings.Contains(why+v.Str, "zzMAPPEDsecret") {
				t.Errorf("-class %s %s shows the secret", node, k)
			}
			for n := range hs {
				r := want[n][k]
				switch {
				// lookup_options merges the converter reads for no host yet.
				case why != "" && node != "" && !odd[node] && !strings.Contains(why, "lookup_options merge"):
					t.Errorf("-class %s %s: %s, where the host's facts settle it", node, k, why)
				case why != "", strings.HasPrefix(v.Str, hostPrefix):
				case r.Error != nil && found:
					t.Errorf("-class %s %s: %#v, where OpenVox found none", node, k, asJSON(v))
				case r.Error != nil:
				case !found || !reflect.DeepEqual(asJSON(v), r.Value):
					t.Errorf("-class %s %s: %v %#v, OpenVox gave %s %#v", node, k, found, asJSON(v), n, r.Value)
				default:
					settled++
				}
			}
		}
		done()
		// Hiera classification, by the same levels.
		if node != "" {
			got, why, _ := s.c.hiera.hostClasses(&classLookup{key: "classes", merge: "unique"}, node, hosts[node].(map[string]any))
			// A node's includes drop repeats, as Puppet declares a class once.
			var names []string
			for _, n := range got {
				if !slices.Contains(names, n) {
					names = append(names, n)
				}
			}
			var w []string
			for _, c := range want[node]["classes --merge unique"].Value.([]any) {
				w = append(w, c.(string))
			}
			if why == "" && !slices.Equal(names, w) || why != "" && !odd[node] {
				t.Errorf("classification %s: %v %s, OpenVox %v", node, names, why, w)
			}
		}
	}
	if settled < 30 {
		t.Errorf("settled %d", settled)
	}
}

// A list fact past maxListItems isn't walked, quickly: the lookups that
// need it stay for review.
func TestMappedBounded(t *testing.T) {
	items := make([]any, 5000)
	for i := range items {
		items[i] = fmt.Sprintf("s%d", i)
	}
	start := time.Now()
	s, done := probeScope(t, filepath.Join("testdata", "mapped"), map[string]any{"h": map[string]any{"os": map[string]any{"family": "Debian"}, "services": items}})
	defer done()
	if _, why, _ := s.fromHiera("role", nil, "", false); why == "" {
		t.Error("settled role over 5,000 services")
	}
	if d := time.Since(start); !slowInstrumented() && d > 5*time.Second {
		t.Errorf("took %v", d)
	}
}

// Without the host's facts, what a mapped level may set isn't known: a
// -class lookup and Hiera classification stay for review, as does an item
// that names another path, where -facts would otherwise read it; a first
// lookup that a level above settles needs no facts.
func TestMappedNeedsFacts(t *testing.T) {
	repo := t.TempDir()
	if err := os.CopyFS(repo, os.DirFS(filepath.Join("testdata", "mapped"))); err != nil {
		t.Fatal(err)
	}
	if err := mkWrite(filepath.Join(repo, "modules", "a", "manifests", "init.pp"), "class a {\n  file { '/srv/r': content => lookup('webonly', String, 'first', 'none') }\n}\n"); err != nil {
		t.Fatal(err)
	}
	res, err := ConvertClass(repo, "a")
	if err != nil || len(res.Review) == 0 || !strings.Contains(res.Review[0].Reason, "maps a list fact with mapped_paths") {
		t.Errorf("%v, review %v", err, res.Review)
	}
	s, done := probeScope(t, repo, map[string]any{"hx": map[string]any{"os": map[string]any{"family": "RedHat"}, "services": []any{"../svc/db"}}})
	defer done()
	if v, why, _ := s.fromHiera("role", nil, "", false); why == "" {
		t.Errorf("settled role %#v from a service that names another path", asJSON(v))
	}
	h := s.c.hiera
	if names, why, _ := h.hostClasses(&classLookup{key: "classes", merge: "unique"}, "hx", nil); why == "" {
		t.Errorf("classified h1 as %v without its facts", names)
	}
	ctl, err := os.OpenRoot(filepath.Join("testdata", "ctlhiera"))
	if err != nil {
		t.Fatal(err)
	}
	defer ctl.Close()
	ch, err := loadHiera(ctl)
	if err != nil {
		t.Fatal(err)
	}
	if names, why, _ := ch.hostClasses(&classLookup{key: "classes", merge: "first"}, "first1", nil); why != "" || !slices.Equal(names, []string{"hc::node", "hc::shared"}) {
		t.Errorf("first1: %v %s", names, why)
	}
}
