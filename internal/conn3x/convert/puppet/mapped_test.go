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
	"strconv"
	"strings"
	"testing"
	"time"

	ctyjson "github.com/zclconf/go-cty/cty/json"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"github.com/opentofu/opentofu/internal/conn3x/convert/puppet/pp"
	"github.com/opentofu/opentofu/internal/conn3x/hostdata"
)

// Each key of the control repos testdata/mapped, mapped2 and mapped_*,
// whose levels map a list fact to one file for each item, comes to what
// puppet lookup gave each node: in the host data -hiera writes, given the
// list; with -facts, for -class, one host's or the fleet's; and for Hiera
// classification. Nothing OpenVox refused, or found nothing for, is
// settled, an item naming a file the converter can't read the same leaves
// what it may set for review, and no secret in a mapped file is shown.
func TestMappedMatchesOpenVox(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "mapped.openvox.json"))
	if err != nil {
		t.Fatal(err)
	}
	var recs map[string]map[string]interpRecord
	if err := json.Unmarshal(b, &recs); err != nil {
		t.Fatal(err)
	}
	want := map[string]map[string]map[string]interpRecord{}
	for k, w := range recs {
		env, node, _ := strings.Cut(k, " ")
		if want[env] == nil {
			want[env] = map[string]map[string]interpRecord{}
		}
		want[env][node] = w
	}
	if len(want) != 13 {
		t.Fatalf("OpenVox looked up %d repos", len(want))
	}
	// Hosts whose every key must settle with their facts, but for what
	// lookup_options merge across levels, which -class doesn't yet.
	settles := map[string]string{
		"mapped":    "h1 h2 h3 h4 h5 h6 h7",
		"mapped2":   "webdb dup bool float num numfirst subweb hash",
		"mapped_ns": "n1", "mapped_idx": "n1", "mapped_str": "n1", "mapped_sp": "n1", "mapped_mark": "n1",
		"mapped_fallback": "n1", "mapped_fallback_above": "n1",
	}
	for _, env := range slices.Sorted(maps.Keys(want)) {
		nodes := want[env]
		repo := mappedRepo(t, env)
		res, err := ConvertHiera(repo)
		if err != nil {
			t.Fatal(err)
		}
		all := ""
		gap := false
		for _, b := range res.Files {
			all += string(b)
		}
		for _, is := range append(res.Review, res.Notes...) {
			all += is.Task + is.Reason
			gap = gap || strings.HasPrefix(is.Task, "level ") && slices.Contains(res.Review, is) || is.Task == "data file"
		}
		if strings.Contains(all, "zzMAPPEDsecret") {
			t.Errorf("%s: the host data shows a secret", env)
		}
		dir := writeFiles(t, res.Files)
		hosts := map[string]any{}
		for node, w := range nodes {
			facts := factsJSON(t, env, node)
			hosts[node] = facts
			vars, ok := mappedVars(facts, node, string(res.Files["hierarchy.yaml"]))
			if gap || !ok {
				continue
			}
			got, err := hostdata.Load(dir, vars)
			if err != nil {
				t.Fatalf("%s %s: %v", env, node, err)
			}
			for k, r := range w {
				if strings.Contains(k, " ") {
					continue
				}
				gv, in := got.Values[k]
				switch {
				case in != (r.Error == nil):
					t.Errorf("-hiera %s %s %s: in host data %v, OpenVox %#v", env, node, k, in, r)
				case in:
					js, _ := ctyjson.Marshal(gv, gv.Type())
					var g any
					if err := json.Unmarshal(js, &g); err != nil || !reflect.DeepEqual(g, r.Value) {
						t.Errorf("-hiera %s %s %s: host data gives %s, OpenVox %#v", env, node, k, js, r.Value)
					}
				}
			}
		}
		for _, node := range append(slices.Sorted(maps.Keys(nodes)), "") {
			hs := hosts
			if node != "" {
				hs = map[string]any{node: hosts[node]}
			}
			s, done := probeScope(t, repo, hs)
			for k := range nodes[slices.Sorted(maps.Keys(nodes))[0]] {
				if strings.Contains(k, " ") {
					continue
				}
				v, why, found := s.fromHiera(k, nil, "", false)
				if strings.Contains(why+v.Str, "zzMAPPEDsecret") {
					t.Errorf("-class %s %s %s shows the secret", env, node, k)
				}
				for n := range hs {
					r := nodes[n][k]
					switch {
					case why != "" && node != "" && strings.Contains(" "+settles[env]+" ", " "+node+" ") && !strings.Contains(why, "lookup_options merge"):
						t.Errorf("-class %s %s %s: %s, where the host's facts settle it", env, node, k, why)
					case why != "", strings.HasPrefix(v.Str, hostPrefix):
					case r.Error != nil && found:
						t.Errorf("-class %s %s %s: %#v, where OpenVox gave %s", env, node, k, asJSON(v), *r.Error)
					case r.Error == nil && (!found || !reflect.DeepEqual(asJSON(v), r.Value)):
						t.Errorf("-class %s %s %s: %v %#v, OpenVox gave %s %#v", env, node, k, found, asJSON(v), n, r.Value)
					}
				}
			}
			if r, ok := nodes[node]["classes --merge unique"]; ok && node != "" {
				got, why, _ := s.c.hiera.hostClasses(&classLookup{key: "classes", merge: "unique"}, node, hosts[node].(map[string]any))
				// A node's includes drop repeats, as Puppet declares a class once.
				var names, w []string
				for _, n := range got {
					if !slices.Contains(names, n) {
						names = append(names, n)
					}
				}
				for _, c := range r.Value.([]any) {
					w = append(w, c.(string))
				}
				if why == "" && !slices.Equal(names, w) || why != "" && strings.Contains(" "+settles[env]+" ", " "+node+" ") {
					t.Errorf("classification %s %s: %v %s, OpenVox %v", env, node, names, why, w)
				}
			}
			done()
		}
	}
}

// mappedRepo is testdata/env, with mapped2's files Windows can't hold
// written as its odd file lists them.
func mappedRepo(t *testing.T, env string) string {
	t.Helper()
	repo := filepath.Join("testdata", env)
	if env != "mapped2" {
		return repo
	}
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(repo)); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(repo, "odd"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(b), "\n")[2:]
	for len(lines) > 0 && lines[0] != "" {
		end := slices.Index(lines, "---")
		if err := mkWrite(filepath.Join(dir, "data", filepath.FromSlash(lines[0])), strings.Join(lines[1:end], "\n")+"\n"); err != nil {
			t.Fatal(err)
		}
		lines = lines[end+1:]
	}
	return dir
}

// mappedVars are hostdata's vars for node with facts, a mapped list's
// items as their text, as Puppet names files by them; ok is false where
// the list has an item that names no file host data can.
func mappedVars(facts any, node, hierarchy string) (map[string][]string, bool) {
	vars := hostVars(facts, node, hierarchy)
	for _, m := range placeholder.FindAllStringSubmatch(hierarchy, -1) {
		fact, ok := strings.CutPrefix(m[1], "list_facts_")
		if !ok {
			continue
		}
		v := facts
		for _, part := range strings.Split(fact, "_") {
			if l, ok := v.([]any); ok {
				if i, err := strconv.Atoi(part); err == nil && i < len(l) {
					v = l[i]
					continue
				}
			}
			mv, _ := v.(map[string]any)
			v = mv[part]
		}
		vars[m[1]] = []string{}
		var items []any
		switch x := v.(type) {
		case nil, map[string]any:
		case string:
			items = []any{x}
		case []any:
			items = x
		default:
			return nil, false
		}
		for _, it := range items {
			var s string
			switch x := it.(type) {
			case string:
				s = x
			case float64:
				s = rubyFloat(x)
				if x == float64(int64(x)) {
					s = strconv.FormatInt(int64(x), 10)
				}
			case bool:
				s = strconv.FormatBool(x)
			}
			if !pathValue.MatchString(s) || s == "." || s == ".." {
				return nil, false
			}
			vars[m[1]] = append(vars[m[1]], s)
		}
	}
	return vars, true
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
	// A list walked once for a host costs the run's budget once, however
	// many lookups read it.
	items = items[:maxListItems]
	s2, done2 := probeScope(t, filepath.Join("testdata", "mapped"), map[string]any{"h": map[string]any{"os": map[string]any{"family": "Debian"}, "services": items}})
	defer done2()
	for i := range 9000 {
		if _, why, _ := s2.fromHiera("only_common", nil, "", false); why != "" {
			t.Fatalf("lookup %d: %s", i, why)
		}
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
	if err != nil || len(res.Review) == 0 || !strings.Contains(res.Review[0].Reason, "may be set in any data file a mapped level") {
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
	// So does an interpolation's lookup of what such an item may set.
	odd := mappedRepo(t, "mapped2")
	// The node's own level, above the mapped ones, sets it.
	if err := mkWrite(filepath.Join(odd, "data", "nodes", "space.yaml"), "lk_ord: \"o-%{lookup('ord')}\"\n"); err != nil {
		t.Fatal(err)
	}
	so, doneo := probeScope(t, odd, map[string]any{"space": factsJSON(t, "mapped2", "space")})
	defer doneo()
	if v, why, _ := so.fromHiera("lk_ord", nil, "", false); why == "" {
		t.Errorf("settled lk_ord %#v, where OpenVox reads svc/my svc.yaml", asJSON(v))
	}
	// Without the host's items, a key only a file an item such as ..
	// reaches sets, data/c.yaml, isn't taken as unset.
	upRepo := t.TempDir()
	if err := os.CopyFS(upRepo, os.DirFS(filepath.Join("testdata", "mapped2"))); err != nil {
		t.Fatal(err)
	}
	if err := mkWrite(filepath.Join(upRepo, "modules", "a", "manifests", "init.pp"), "class a {\n  file { '/srv/r': content => lookup('k_up', String, 'first', 'dflt') }\n}\n"); err != nil {
		t.Fatal(err)
	}
	if res, err := ConvertClass(upRepo, "a"); err != nil || len(res.Review) == 0 || !strings.Contains(res.Review[0].Reason, "may be set in any data file a mapped level") {
		t.Errorf("k_up without -facts: %v, review %v", err, res.Review)
	}
	// The same through classification and an interpolation's lookup, and
	// in the host data -hiera fills.
	if err := mkWrite(filepath.Join(upRepo, "data", "common.yaml"), "ord: common\nk_common: c\nlk_up: \"u-%{lookup('k_up')}\"\n"); err != nil {
		t.Fatal(err)
	}
	ur, err := os.OpenRoot(upRepo)
	if err != nil {
		t.Fatal(err)
	}
	defer ur.Close()
	uh, err := loadHiera(ur)
	if err != nil {
		t.Fatal(err)
	}
	if names, why, _ := uh.hostClasses(&classLookup{key: "k_up", hasDef: true, def: pp.Value{Kind: pp.Array}}, "hx", nil); why == "" {
		t.Errorf("classified hx as %v by k_up without its facts", names)
	}
	if v, why, _ := uh.valueOf("k_up", uh.ctxFor(false, "hx", nil)); why == "" {
		t.Errorf("an interpolation read k_up as %#v without the host's facts", v)
	}
	if hres, err := ConvertHiera(upRepo); err != nil || strings.Contains(string(hres.Files["data/common.yaml"]), "lk_up") {
		t.Errorf("%v: -hiera filled lk_up:\n%s", err, hres.Files["data/common.yaml"])
	}
	// A file only an odd item names is reviewed in -hiera, unless a level
	// names it exactly.
	for repo, want := range map[string]bool{mappedRepo(t, "mapped2"): true, filepath.Join("testdata", "mapped_fallback"): false} {
		hres, err := ConvertHiera(repo)
		if err != nil {
			t.Fatal(err)
		}
		if got := slices.ContainsFunc(hres.Review, func(is convert.Issue) bool { return is.Task == unnamedFile }); got != want {
			t.Errorf("%s: unnamed file reviewed %v, want %v: %v", repo, got, want, hres.Review)
		}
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
