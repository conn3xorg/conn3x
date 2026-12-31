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
			level = strings.Contains(is.Reason, "each key its files set that may differ from Puppet's is flagged") && !strings.Contains(is.Reason, "couldn't read")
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

// TestUnreadLevelCases flags what a level left for review sets in each
// path it names, under lookup_options in its own files or ones the
// converter didn't read, in a file a fact with a / or a space names, and
// says when it couldn't read every file the level may name.
func TestUnreadLevelCases(t *testing.T) {
	hier := func(levels string) string {
		return "---\nversion: 5\nhierarchy:\n" + levels + "  - name: site\n    path: site.yaml\n  - name: common\n    path: common.yaml\n"
	}
	role := "  - name: role\n    path: \"role/%{facts.role}.yaml\"\n"
	for _, c := range []struct {
		name    string
		files   map[string]string
		flagged []string
		partial bool
	}{
		{name: "every path of the level",
			files: map[string]string{
				"hiera.yaml":        hier("  - name: role\n    paths: [early.yaml, \"role/%{facts.role}.yaml\", late.yaml, \"env/%{facts.env}.yaml\"]\n"),
				"data/early.yaml":   "e: early\neo: only\n",
				"data/late.yaml":    "l: late\n",
				"data/env/dev.yaml": "v: envdev\n",
				"data/common.yaml":  "e: common\nl: common\nv: common\n",
			},
			flagged: []string{"e", "eo", "l", "v"}},
		{name: "lookup_options in the level's own file",
			files: map[string]string{
				"hiera.yaml":         hier(role),
				"data/site.yaml":     "lst: [site]\n",
				"data/role/web.yaml": "lookup_options:\n  lst:\n    merge: unique\nlst: [role]\n",
				"data/common.yaml":   "x: y\n",
			},
			flagged: []string{"lst"}},
		{name: "a pattern in lookup_options",
			files: map[string]string{
				"hiera.yaml":         hier(role),
				"data/site.yaml":     "ls: [site]\n",
				"data/role/web.yaml": "ls: [role]\n",
				"data/common.yaml":   "lookup_options:\n  '^ls':\n    merge: unique\n",
			},
			flagged: []string{"ls"}},
		{name: "a fact value with a / or a space",
			files: map[string]string{
				"hiera.yaml":                  hier(role),
				"data/role/web/front.yaml":    "a: x\n",
				"data/role/Web Server+1.yaml": "b: x\n",
				"data/common.yaml":            "c: y\n",
			},
			flagged: []string{"a", "b"}},
		{name: "a path Hiera cleans",
			files: map[string]string{
				"hiera.yaml":         hier("  - name: role\n    paths: [\"./role/%{facts.role}.yaml\", \"env//%{facts.env}.yaml\", \"x/../up/%{facts.u}.yaml\"]\n"),
				"data/role/web.yaml": "a: role\n",
				"data/env/dev.yaml":  "c: envdev\n",
				"data/up/u.yaml":     "d: up\n",
				"data/common.yaml":   "a: common\nc: common\nd: common\n",
			},
			flagged: []string{"a", "c", "d"}},
		{name: "a path that leaves the datadir",
			files: map[string]string{
				"hiera.yaml":          hier("  - name: role\n    path: \"../other/role/%{facts.role}.yaml\"\n"),
				"other/role/web.yaml": "a: role\nb: role\n",
				"data/common.yaml":    "a: common\n",
			},
			partial: true},
		{name: "a pattern in the level's own lookup_options",
			files: map[string]string{
				"hiera.yaml":         hier(role),
				"data/site.yaml":     "lst: [site]\n",
				"data/role/web.yaml": "lookup_options:\n  '^ls':\n    merge: unique\nlst: [role]\n",
				"data/common.yaml":   "x: y\n",
			},
			flagged: []string{"lst"}},
		{name: "two levels whose paths join the same",
			files: map[string]string{
				"hiera.yaml":         hier("  - name: one\n    path: \"role/%{facts.role}.yaml\\0zz\"\n  - name: two\n    paths: [\"role/%{facts.role}.yaml\", zz]\n"),
				"data/role/web.yaml": "a: role\n",
				"data/common.yaml":   "a: common\n",
			},
			flagged: []string{"a"}},
		{name: "a file it can't read",
			files: map[string]string{
				"hiera.yaml":         hier(role),
				"data/role/web.yaml": "a: [unclosed\n",
				"data/common.yaml":   "a: y\n",
			},
			partial: true},
		{name: "an interpolated datadir",
			files: map[string]string{
				"hiera.yaml":       hier("  - name: env\n    datadir: \"data/%{facts.env}\"\n    path: common.yaml\n"),
				"data/common.yaml": "a: y\n",
			},
			partial: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			for p, b := range c.files {
				if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(p)), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, p), []byte(b), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			res, err := ConvertHiera(dir)
			if err != nil {
				t.Fatal(err)
			}
			var flagged []string
			partial := false
			for _, is := range res.Review {
				if strings.HasPrefix(is.Task, "key ") && strings.Contains(is.Reason, "which the converter can't read") {
					flagged = append(flagged, strings.TrimPrefix(is.Task, "key "))
				}
				partial = partial || strings.HasPrefix(is.Task, "level ") && strings.Contains(is.Reason, "couldn't read every file it may name")
			}
			slices.Sort(flagged)
			if !reflect.DeepEqual(flagged, c.flagged) || partial != c.partial {
				t.Errorf("flagged %v, partial %v; want %v, %v\n%v", flagged, partial, c.flagged, c.partial, res.Review)
			}
		})
	}
}

// TestUnreadLevelBounded reads at most maxUnreadFiles files a run for
// levels left for review, saying so past it, and flags a key once however
// many of those levels set it.
func TestUnreadLevelBounded(t *testing.T) {
	dir := t.TempDir()
	write := func(p, b string) {
		if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, p), []byte(b), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var levels strings.Builder
	for i := range 20 {
		fmt.Fprintf(&levels, "  - name: role%d\n    path: \"role/%%{facts.role}.yaml\"\n", i)
	}
	levels.WriteString("  - name: wide\n    path: \"wide/%{facts.w}.yaml\"\n  - name: common\n    path: common.yaml\n")
	write("hiera.yaml", "---\nversion: 5\nhierarchy:\n"+levels.String())
	write("data/role/web.yaml", "a: x\n")
	for i := range maxUnreadFiles + 1 {
		write(fmt.Sprintf("data/wide/f%04d.yaml", i), "w: x\n")
	}
	write("data/common.yaml", "a: y\nw: y\n")
	res, err := ConvertHiera(dir)
	if err != nil {
		t.Fatal(err)
	}
	flags, partial := 0, false
	for _, is := range res.Review {
		if is.Task == "key a" {
			flags++
		}
		partial = partial || is.Task == `level "wide"` && strings.Contains(is.Reason, "couldn't read every file")
	}
	if flags != 1 || !partial {
		t.Errorf("flagged a %d times, the wide level partial %v; want once and true", flags, partial)
	}
}

// TestUnreadLevelLinks flags the keys a level left for review sets in the
// files it could read beside a link, and says a link, which may lead to
// more of its files, kept it from reading every one.
func TestUnreadLevelLinks(t *testing.T) {
	for _, c := range []struct {
		name    string
		link    [2]string
		flagged []string
	}{
		{name: "a linked file beside", link: [2]string{"web.yaml", "data/role/db.yaml"}, flagged: []string{"a"}},
		{name: "a linked directory", link: [2]string{"real", "data/role"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			files := map[string]string{
				"hiera.yaml":       "---\nversion: 5\nhierarchy:\n  - name: role\n    path: \"role/%{facts.role}.yaml\"\n  - name: common\n    path: common.yaml\n",
				"data/common.yaml": "a: common\n",
			}
			if c.link[1] == "data/role" {
				files["data/real/web.yaml"] = "a: linked\n"
			} else {
				files["data/role/web.yaml"] = "a: role\n"
			}
			for p, b := range files {
				if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(p)), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, p), []byte(b), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink(c.link[0], filepath.Join(dir, c.link[1])); err != nil {
				t.Skip(err)
			}
			res, err := ConvertHiera(dir)
			if err != nil {
				t.Fatal(err)
			}
			var flagged []string
			partial := false
			for _, is := range res.Review {
				if strings.HasPrefix(is.Task, "key ") && strings.Contains(is.Reason, "which the converter can't read") {
					flagged = append(flagged, strings.TrimPrefix(is.Task, "key "))
				}
				partial = partial || is.Task == `level "role"` && strings.Contains(is.Reason, "couldn't read every file")
			}
			if !reflect.DeepEqual(flagged, c.flagged) || !partial {
				t.Errorf("flagged %v, partial %v; want %v, true\n%v", flagged, partial, c.flagged, res.Review)
			}
		})
	}
}
