// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/opentofu/opentofu/internal/conn3x/hostdata"
	ctyjson "github.com/zclconf/go-cty/cty/json"
)

// TestUnreadLevelMatchesOpenVox converts testdata/unread, whose level
// role/%{facts.role}.yaml the converter can't fill, and checks that every
// key whose host data differs from what puppet lookup gave a node is
// flagged at that level, and no other key: a key set at a level above it
// that every host reads isn't. -class doesn't read a flagged key.
// unread.openvox.json is written by puppet.gen.sh unread.
func TestUnreadLevelMatchesOpenVox(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "unread.openvox.json"))
	if err != nil {
		t.Fatal(err)
	}
	var want map[string]map[string]interpRecord
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	if len(want) != 3 {
		t.Fatalf("OpenVox looked up %d nodes", len(want))
	}
	repo := filepath.Join("testdata", "unread")
	res, err := ConvertHiera(repo)
	if err != nil {
		t.Fatal(err)
	}
	flagged := map[string]bool{}
	level := false
	for _, is := range res.Review {
		switch {
		case is.Task == `level "role"`:
			level = strings.Contains(is.Reason, "each key from the levels below")
		case strings.HasPrefix(is.Task, "key ") && strings.Contains(is.Reason, `level "role"`):
			flagged[strings.TrimPrefix(is.Task, "key ")] = true
			if is.File != "data/role/web.yaml" {
				t.Errorf("%s flagged in %s", is.Task, is.File)
			}
		}
	}
	if !level {
		t.Errorf("the level's review doesn't say its keys come from below: %v", res.Review)
	}
	if got := slices.Sorted(maps.Keys(flagged)); !reflect.DeepEqual(got, []string{"domain", "merged", "only_role"}) {
		t.Errorf("flagged %v, want domain, merged and only_role", got)
	}
	dir := writeFiles(t, res.Files)
	for node, w := range want {
		facts := factsJSON(t, "unread", node)
		vars, _ := mappedVars(facts, node, string(res.Files["hierarchy.yaml"]))
		got, err := hostdata.Load(dir, vars)
		if err != nil {
			t.Fatalf("%s: %v", node, err)
		}
		for k, r := range w {
			gv, in := got.Values[k]
			same := in == (r.Error == nil)
			if same && in {
				js, _ := ctyjson.Marshal(gv, gv.Type())
				var g any
				same = json.Unmarshal(js, &g) == nil && reflect.DeepEqual(g, r.Value)
			}
			if !same && !flagged[k] {
				t.Errorf("%s %s: host data differs from OpenVox's %#v, and the key isn't flagged", node, k, r)
			}
		}
		s, done := probeScope(t, repo, map[string]any{node: facts})
		for k := range flagged {
			if _, why, _ := s.fromHiera(k, nil, "", false); !strings.Contains(why, "can't read") {
				t.Errorf("-class %s %s: %q, want it left for review", node, k, why)
			}
		}
		done()
	}
}
