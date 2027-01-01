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
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	ctyjson "github.com/zclconf/go-cty/cty/json"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"github.com/opentofu/opentofu/internal/conn3x/hostdata"
)

// interpRecord is what puppet.gen.sh interp recorded of one key.
type interpRecord struct {
	Value any     `json:"value"`
	Error *string `json:"error"`
}

// The values of testdata/interp to interp4 that interpolate come to what
// puppet lookup gave each node: in the host data -hiera writes, where
// every host gets the same, and with -facts, for -class, one host's or a
// fleet's; and otherwise they're left out, saying why, and nothing
// OpenVox refused is settled. No secret, by its key's name or its value,
// one filled or one an interpolation pulls in, is shown anywhere.
func TestInterpMatchesOpenVox(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "interp.openvox.json"))
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	want := map[string]map[string]map[string]interpRecord{} // env, node, key
	for k, m := range raw {
		env, node, ok := strings.Cut(k, " ")
		if !ok || !strings.HasPrefix(env, "interp") || env == "interpopts" {
			continue
		}
		var w map[string]interpRecord
		if err := json.Unmarshal(m, &w); err != nil {
			t.Fatal(err)
		}
		if want[env] == nil {
			want[env] = map[string]map[string]interpRecord{}
		}
		want[env][node] = w
	}
	if len(want) != 5 {
		t.Fatalf("OpenVox looked up %d repos", len(want))
	}
	// interp5's pwpart is plain text no reader could tell is a secret, so
	// it's what a URL makes of it that must never show.
	secrets := []string{"ZZS1", "ZZS2", "ZZS3", "ZZS4", "ZZS6", "ZZS7", "ZZSECRET1", "ZZSECRET2", "ZZSECRET3", "ZZSECRET4", "ZZSECRET5",
		"ZZSECRET6", "ZZSECRET7", "ZZSECRET8", "ZZSECRETA", "ZZSECRETD", "ZZSECRETF", "u:ZZSECRETE", "s3cretZZinterp", "zztok3ninterp",
		"AKIAIOSFODNN7", "ghp_abcdef", "MIIEowIBAAKC"}
	shown := func(what string, parts ...string) {
		for _, p := range parts {
			for _, s := range secrets {
				if strings.Contains(p, s) {
					t.Errorf("%s shows %s", what, s)
				}
			}
		}
	}
	// What must convert, for each repo: into host data, for every host,
	// and with -facts, for each host.
	every := map[string]string{
		"interp": "base list dict lit empty lk hi lkmissing nested al ah as ll lh",
		"interp2": "lit_escape lk_lit multi lk_num lk_flt lk_bool lk_nul al_num al_bool al_missing al_sp al_chain lk_dotted hi_dotted arr hk hk_alias q dollar " +
			"yes_val oct nullish e_colons e_dq e_sq e_sp lit_lk lk_litlk al_litesc al_litlk lk_ystr lit_empty_expr aa_lk_lit zz_lk_lit",
		"interp3": "aa_lk_litlk zz_lit_lk lit_escape base apache_fmt al_lit_in_list",
		"interp5": "lk_esc_list lk_esc_hash al_esc_list lit1 lk_lit1 lk_lk_lit1 al_lit1 lk_al_lit1 hi_al al_lk dbl lk_dbl lk_lk_dbl al_lk_dbl " +
			"lk_num lk_flt2 lk_neg lk_flt4 lk_bf lk_dot lk_dot2 lk_dotmiss lk_listidx al_dot colons ml lk_int_list",
	}
	perHost := map[string]string{
		"interp":  "fact topfact var nodename unk inlist inhash lkhost",
		"interp2": "lk_litesc chain1 chain2 lk_chain al_chain_host lk_rawnode f_int f_bool f_top lk_over",
		"interp3": "aa_lk_litesc al_esc_list",
		"interp5": "lk_hostesc lk2_hostesc al_lk_hostesc list_host",
	}
	for env, nodes := range want {
		repo := filepath.Join("testdata", env)
		res, err := ConvertHiera(repo)
		if err != nil {
			t.Fatal(err)
		}
		for p, b := range res.Files {
			shown(env+" "+p, string(b))
		}
		if env == "interp2" {
			// What Puppet refuses as a syntax error, the converter says so of.
			for _, k := range []string{"nested_brace", "brace_in", "lit_emptyarg", "lk_emptyarg"} {
				if !slices.ContainsFunc(res.Review, func(is convert.Issue) bool {
					return is.Task == "key "+k && strings.Contains(is.Reason, "which Puppet refuses as a syntax error")
				}) {
					t.Errorf("-hiera interp2 %s: review %v, want a syntax error", k, res.Review)
				}
			}
		}
		for _, is := range append(res.Review, res.Notes...) {
			shown(env+" "+is.Task, is.Task, is.Reason)
		}
		// Host data is checked where the converter read every level, and
		// not for a key with a secret in it left out.
		partial := map[string]bool{}
		gap := false
		for _, is := range res.Review {
			gap = gap || strings.HasPrefix(is.Task, "level ")
		}
		for _, is := range res.Notes {
			partial[strings.TrimPrefix(is.Task, "key ")] = strings.Contains(is.Reason, "secret")
		}
		if env == "interp4" && strings.Contains(string(res.Files["data/common.yaml"]), "url") {
			// Its role level, which the converter can't read, sets domain.
			t.Errorf("interp4's url is filled from common's domain:\n%s", res.Files["data/common.yaml"])
		}
		dir := writeFiles(t, res.Files)
		hostFacts := map[string]any{}
		for node, w := range nodes {
			facts := factsJSON(t, env, node)
			hostFacts[node] = facts
			got, err := hostdata.Load(dir, hostVars(facts, node, string(res.Files["hierarchy.yaml"])))
			if err != nil {
				t.Fatal(err)
			}
			for k, r := range w {
				gv, in := got.Values[k]
				switch {
				case gap || partial[k]:
				case in && r.Error != nil:
					t.Errorf("-hiera %s %s %s: in host data, where OpenVox refused it: %s", env, node, k, *r.Error)
				case in:
					js, _ := ctyjson.Marshal(gv, gv.Type())
					var g any
					if err := json.Unmarshal(js, &g); err != nil || !reflect.DeepEqual(g, r.Value) {
						t.Errorf("-hiera %s %s %s: host data gives %s, OpenVox %#v", env, node, k, js, r.Value)
					}
				case strings.Contains(" "+every[env]+" ", " "+k+" "):
					t.Errorf("-hiera %s %s %s: left out, OpenVox gave %#v", env, node, k, r.Value)
				}
			}
		}
		// One host's facts, then the fleet's.
		for _, node := range append(slices.Sorted(maps.Keys(nodes)), "") {
			hosts := hostFacts
			if node != "" {
				hosts = map[string]any{node: hostFacts[node]}
			}
			s, done := probeScope(t, repo, hosts)
			for k := range nodes["web1"] {
				v, why, found := s.fromHiera(k, nil, "", false)
				shown("-class "+env+" "+node+" "+k, why)
				if !v.Secret {
					// A value marked secret is never written, only its mark read.
					shown("-class "+env+" "+node+" "+k, v.Str, fmt.Sprint(asJSON(v)))
				}
				for n := range hosts {
					r := nodes[n][k]
					switch {
					case why != "" && node != "" && strings.Contains(" "+perHost[env]+" ", " "+k+" "):
						t.Errorf("-class %s %s %s: %s, where the host's facts settle it", env, node, k, why)
					case why != "", strings.HasPrefix(v.Str, hostPrefix):
					case r.Error != nil:
						t.Errorf("-class %s %s %s: %#v, where OpenVox refused it on %s: %s", env, node, k, asJSON(v), n, *r.Error)
					case !found && r.Value != nil || found && !reflect.DeepEqual(asJSON(v), r.Value):
						t.Errorf("-class %s %s %s: %v %#v, OpenVox gave %s %#v", env, node, k, found, asJSON(v), n, r.Value)
					}
				}
			}
			done()
		}
		// A fleet whose hosts agree, so a secret one fills would settle.
		same := map[string]any{"web1": hostFacts["web1"], "web2": hostFacts["web1"]}
		s, done := probeScope(t, repo, same)
		for k := range nodes["web1"] {
			v, why, _ := s.fromHiera(k, nil, "", false)
			shown("-class "+env+" same-OS fleet "+k, why)
			if !v.Secret {
				shown("-class "+env+" same-OS fleet "+k, v.Str, fmt.Sprint(asJSON(v)))
			}
		}
		done()
		// And what ConvertClass writes of each key, as a file's content.
		for _, hosts := range []map[string]any{{"web1": hostFacts["web1"]}, same, hostFacts} {
			res := renderLookups(t, repo, slices.Sorted(maps.Keys(nodes["web1"])), hosts)
			shown("ConvertClass "+env, string(res.HCL))
			for _, is := range append(res.Review, res.Notes...) {
				shown("ConvertClass "+env+" "+is.Task, is.Task, is.Reason)
			}
		}
	}
}

// renderLookups is what ConvertClass writes, with the facts of hosts, of
// a class in a copy of repo whose files hold what lookup() gives of keys.
func renderLookups(t *testing.T, repo string, keys []string, hosts map[string]any) convert.Result {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(repo)); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	b.WriteString("class a {\n")
	for i, k := range keys {
		fmt.Fprintf(&b, "  file { '/srv/f%d': content => lookup('%s') }\n", i, k)
	}
	b.WriteString("}\n")
	if err := mkWrite(filepath.Join(dir, "modules", "a", "manifests", "init.pp"), b.String()); err != nil {
		t.Fatal(err)
	}
	res, err := ConvertClassFacts(dir, "a", writeFacts(t, hosts))
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// probeScope is the scope of a class compiled in a copy of repo, with the
// facts of hosts, for its fromHiera.
func probeScope(t *testing.T, repo string, hosts map[string]any) (*scope, func()) {
	t.Helper()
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
	f := writeFacts(t, hosts)
	parsed, err := readFacts(f)
	if err != nil {
		t.Fatal(err)
	}
	c, err := compileClass(probe, "probe", f, parsed)
	if err != nil {
		t.Fatal(err)
	}
	return c.classes["probe"].scope, func() { c.root.Close() }
}

// hostVars fills the placeholders of hierarchy, a hierarchy.yaml, for the
// node with facts, as Puppet fills its levels.
func hostVars(facts any, node, hierarchy string) map[string][]string {
	vars := map[string][]string{certname: {node}}
	for fact := range factVars {
		if !strings.Contains(hierarchy, "{"+factVar(fact)+"}") {
			continue
		}
		v := facts
		for _, part := range strings.Split(fact, ".") {
			m, _ := v.(map[string]any)
			v = m[part]
		}
		vars[factVar(fact)] = []string{fmt.Sprint(v)}
	}
	return vars
}

// factsJSON is the node's facts in testdata/ENV/facts.
func factsJSON(t *testing.T, env, node string) any {
	b, err := os.ReadFile(filepath.Join("testdata", env, "facts", node+".json"))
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

// Interpolation in any Hiera data, every host's and one host's with
// facts, finishes without a panic, inside its work bound; go test -fuzz
// FuzzInterp looks further.
func FuzzInterp(f *testing.F) {
	for _, env := range []string{"interp", "interp2", "interp3"} {
		b, err := os.ReadFile(filepath.Join("testdata", env, "data", "common.yaml"))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(string(b))
	}
	f.Add("list: [a, b]\nhk_alias: {\"%{alias('list')}\": 1}\n")
	f.Add("k0: x\nk1: \"%{lookup('k0')}%{lookup('k0')}\"\nk2: \"%{lookup('k1')}%{lookup('k1')}\"\n")
	f.Add(aliasChain(8, "[\"%%{alias('%s')}\", \"%%{alias('%s')}\"]", "x"))
	f.Add(aliasChain(8, "{a: \"%%{alias('%s')}\", b: \"%%{alias('%s')}\"}", "x"))
	f.Add(aliasChain(8, "[\"%%{alias('%s')}\", \"%%{alias('%s')}\"]", "\"%{facts.os.family}\""))
	f.Add("big: " + strings.Repeat("x", 1000) + "\n" + strings.Repeat("f: \"%{alias('big')}\"\n", 1))
	f.Fuzz(func(t *testing.T, data string) {
		dir := t.TempDir()
		for p, s := range map[string]string{"hiera.yaml": "version: 5\nhierarchy:\n  - name: n\n    path: nodes/%{trusted.certname}.yaml\n  - name: c\n    path: common.yaml\n",
			"data/common.yaml": data} {
			if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, p), []byte(s), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()
		h, err := loadHiera(root)
		if err != nil {
			return
		}
		facts := map[string]any{"os": map[string]any{"family": "Debian"}}
		for key := range h.raw {
			h.valueOf(key, h.ctxFor(false, "web1", facts))
		}
	})
}

// aliasChain is Hiera data of n levels, k00 the bottom, each the shape
// of two references to the one below.
func aliasChain(n int, shape, bottom string) string {
	var b strings.Builder
	b.WriteString("k00: " + bottom + "\n")
	for i := 1; i <= n; i++ {
		prev := fmt.Sprintf("k%02d", i-1)
		fmt.Fprintf(&b, "k%02d: %s\n", i, fmt.Sprintf(shape, prev, prev))
	}
	return b.String()
}

// writeHiera writes a control repo of hiera.yaml with one common level,
// or a level per os.family above it, and data/common.yaml holding data.
func writeHiera(t *testing.T, data string, os bool) string {
	t.Helper()
	repo := t.TempDir()
	h := "version: 5\nhierarchy:\n  - name: c\n    path: common.yaml\n"
	if os {
		h = "version: 5\nhierarchy:\n  - name: o\n    path: \"os/%{facts.os.family}.yaml\"\n  - name: c\n    path: common.yaml\n"
	}
	for p, s := range map[string]string{"hiera.yaml": h, "data/common.yaml": data} {
		if err := mkWrite(filepath.Join(repo, p), s); err != nil {
			t.Fatal(err)
		}
	}
	return repo
}

func mkWrite(p, s string) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return os.WriteFile(p, []byte(s), 0o600)
}

// Aliases that double a list or a hash at each of 40 levels, with text or
// a fact at the bottom, and 3,000 aliases of one long text, stop at the
// work bounds, quickly, in -hiera and with -facts, and write no more host
// data than maxInterpWork.
func TestInterpAliasBounded(t *testing.T) {
	fan := "big: " + strings.Repeat("x", 1<<20) + "\n"
	for i := range 3000 {
		fan += fmt.Sprintf("f%04d: \"%%{alias('big')}\"\n", i)
	}
	for name, data := range map[string]string{
		"list":           aliasChain(40, "[\"%%{alias('%s')}\", \"%%{alias('%s')}\"]", "xxxxxxxx"),
		"hash":           aliasChain(40, "{a: \"%%{alias('%s')}\", b: \"%%{alias('%s')}\"}", "xxxxxxxx"),
		"fact at bottom": aliasChain(40, "[\"%%{alias('%s')}\", \"%%{alias('%s')}\"]", "\"%{facts.os.family}\""),
		"fan-out":        fan,
	} {
		start := time.Now()
		repo := writeHiera(t, data, false)
		res, err := ConvertHiera(repo)
		if err != nil {
			t.Fatal(err)
		}
		size := 0
		for _, b := range res.Files {
			size += len(b)
		}
		if size > maxInterpWork+2<<20 {
			t.Errorf("%s: wrote %d bytes of host data", name, size)
		}
		s, done := probeScope(t, repo, map[string]any{"web1": map[string]any{"os": map[string]any{"family": "Debian"}}})
		for _, k := range []string{"k40", "f2999"} {
			s.fromHiera(k, nil, "", false)
		}
		done()
		if d := time.Since(start); !slowInstrumented() && d > 10*time.Second {
			t.Errorf("%s: took %v", name, d)
		}
		t.Logf("%s: %v, %d bytes", name, time.Since(start), size)
	}
}

// deepChain is n levels of one alias each in shape, k00000 the bottom.
func deepChain(n int, shape, bottom string) string {
	var b strings.Builder
	b.WriteString("k00000: " + bottom + "\n")
	for i := 1; i <= n; i++ {
		fmt.Fprintf(&b, "k%05d: %s\n", i, fmt.Sprintf(shape, fmt.Sprintf("k%05d", i-1)))
	}
	return b.String()
}

// bounded runs f and fails as soon as a context looks a key up twice, or
// past mb megabytes allocated; d is a loose backstop for a hang, as a busy
// runner takes several times as long. The lookups are the exact check: a
// context that fills a chain again for each key above it looks up
// millions.
func bounded(t *testing.T, name string, d time.Duration, mb uint64, f func()) {
	t.Helper()
	type at struct {
		c   *ictx
		key string
	}
	seen := map[at]bool{}
	looked = func(c *ictx, key string) {
		// Fail at once: a context that looks keys up again can take hours.
		if seen[at{c, key}] {
			looked = nil
			t.Fatalf("%s: looked %s up twice in one context", name, key)
		}
		seen[at{c, key}] = true
	}
	defer func() { looked = nil }()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	f()
	took := time.Since(start)
	runtime.ReadMemStats(&after)
	alloc := (after.TotalAlloc - before.TotalAlloc) >> 20
	looked = nil
	if len(seen) == 0 {
		t.Fatalf("%s: looked nothing up", name)
	}
	if !slowInstrumented() && (took > d || alloc > mb) {
		t.Errorf("%s: took %v and allocated %d MB", name, took, alloc)
	}
	t.Logf("%s: %v, %d MB", name, took, alloc)
}

// A chain 10,000 or 20,000 levels deep, of lists, hashes or a fact at the
// bottom, fills each key once, in about a second; 1,000 keys of three
// lookups of a 1 MB key, and 300 lookups of it on 5 hosts with -facts,
// stop at the run's budget, in a bounded time and memory.
func TestInterpRunBounded(t *testing.T) {
	big := "big: " + strings.Repeat("x", 1<<20) + "\n"
	many := big
	for i := range 1000 {
		many += fmt.Sprintf("m%04d: \"%%{lookup('big')}%%{lookup('big')}%%{lookup('big')}\"\n", i)
	}
	for name, data := range map[string]string{
		"deep list":           deepChain(10000, "[\"%%{alias('%s')}\"]", "x"),
		"deep hash":           deepChain(10000, "{a: \"%%{alias('%s')}\"}", "x"),
		"deep fact at bottom": deepChain(10000, "[\"%%{alias('%s')}\"]", "\"%{facts.os.family}\""),
		"deep text":           deepChain(20000, "\"%%{lookup('%s')}\"", "x"),
		"deep text with fact": deepChain(10000, "\"%%{lookup('%s')}\"", "\"%{facts.os.family}\""),
		"many keys":           many,
	} {
		repo := writeHiera(t, data, false)
		bounded(t, name+" -hiera", 30*time.Second, 600, func() {
			if _, err := ConvertHiera(repo); err != nil {
				t.Fatal(err)
			}
		})
		bounded(t, name+" -facts", 30*time.Second, 600, func() {
			s, done := probeScope(t, repo, map[string]any{"web1": map[string]any{"os": map[string]any{"family": "Debian"}}})
			for _, k := range []string{"k10000", "k20000", "m0999"} {
				s.fromHiera(k, nil, "", false)
			}
			// Many lookups on one host share what it filled, so each costs
			// what it writes, not the chain below it again.
			for i := range 300 {
				k := fmt.Sprintf("k%05d", 9999-i)
				if _, why, _ := s.fromHiera(k, nil, "", false); name == "deep text with fact" && why != "" {
					t.Errorf("%s %s: %s", name, k, why)
					break
				}
			}
			done()
		})
	}
	var pp strings.Builder
	data := big
	pp.WriteString("class a {\n")
	for i := range 300 {
		data += fmt.Sprintf("k%03d: \"%%{facts.os.family}%%{lookup('big')}\"\n", i)
		fmt.Fprintf(&pp, "  file { '/srv/k%03d': content => lookup('k%03d') }\n", i, i)
	}
	pp.WriteString("}\n")
	repo := writeHiera(t, data, true)
	if err := mkWrite(filepath.Join(repo, "modules", "a", "manifests", "init.pp"), pp.String()); err != nil {
		t.Fatal(err)
	}
	hosts := map[string]any{}
	for i := range 5 {
		hosts[fmt.Sprintf("h%d", i)] = map[string]any{"os": map[string]any{"family": []string{"Debian", "RedHat"}[i%2]}}
	}
	facts := writeFacts(t, hosts)
	bounded(t, "300 lookups on 5 hosts", 30*time.Second, 600, func() {
		res, err := ConvertClassFacts(repo, "a", facts)
		if err == nil && len(res.HCL) > maxCircuit {
			t.Errorf("wrote %d bytes", len(res.HCL))
		}
	})
}

// A circuit past maxCircuit, many resources reading one long Hiera value,
// isn't written.
func TestCircuitBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString("class a {\n")
	for i := range 70 {
		fmt.Fprintf(&b, "  file { '/srv/f%d': content => lookup('big') }\n", i)
	}
	b.WriteString("}\n")
	repo := writeHiera(t, "big: "+strings.Repeat("x", 1<<20)+"\n", false)
	if err := mkWrite(filepath.Join(repo, "modules", "a", "manifests", "init.pp"), b.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := ConvertClass(repo, "a"); err == nil || !strings.Contains(err.Error(), "more than the 64 MB the converter writes") {
		t.Errorf("%v", err)
	}
}

// Lookups of lookups that double the text at each of 40 levels stop at
// maxInterpWork, quickly, whichever way the keys sort, and stay for
// review; -facts lookups of them stop the same way.
func TestInterpBounded(t *testing.T) {
	for _, name := range []func(int) string{
		func(i int) string { return fmt.Sprintf("k%02d", i) },
		func(i int) string { return fmt.Sprintf("k%02d", 99-i) },
	} {
		var b strings.Builder
		b.WriteString(name(0) + ": xxxxxxxx\n")
		for i := 1; i <= 40; i++ {
			fmt.Fprintf(&b, "%s: \"%%{lookup('%s')}%%{lookup('%s')}\"\n", name(i), name(i-1), name(i-1))
		}
		repo := t.TempDir()
		for p, s := range map[string]string{"hiera.yaml": "version: 5\nhierarchy:\n  - name: c\n    path: common.yaml\n", "data/common.yaml": b.String()} {
			if err := os.MkdirAll(filepath.Dir(filepath.Join(repo, p)), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(repo, p), []byte(s), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		start := time.Now()
		res, err := ConvertHiera(repo)
		if err != nil {
			t.Fatal(err)
		}
		// The same over empty text costs nothing to write, so it's filled,
		// a lookup of each key once.
		empty := t.TempDir()
		for p, s := range map[string]string{"hiera.yaml": "version: 5\nhierarchy:\n  - name: c\n    path: common.yaml\n",
			"data/common.yaml": strings.Replace(b.String(), "xxxxxxxx", "''", 1)} {
			if err := os.MkdirAll(filepath.Dir(filepath.Join(empty, p)), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(empty, p), []byte(s), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		eres, err := ConvertHiera(empty)
		if err != nil || !strings.Contains(string(eres.Files["data/common.yaml"]), `"`+name(40)+`": ""`) {
			t.Errorf("%v, review %v", err, eres.Review[:min(len(eres.Review), 2)])
		}
		if err != nil {
			t.Fatal(err)
		}
		bounded := false
		for _, is := range res.Review {
			bounded = bounded || is.Task == "key "+name(40) && strings.Contains(is.Reason, "more than the converter fills")
		}
		if !bounded {
			t.Errorf("%s isn't left for review: %v", name(40), res.Review[:min(len(res.Review), 3)])
		}
		s, done := probeScope(t, repo, map[string]any{"web1": map[string]any{}})
		if _, why, _ := s.fromHiera(name(40), nil, "", false); why == "" {
			t.Errorf("-facts settles %s", name(40))
		}
		done()
		if d := time.Since(start); !slowInstrumented() && d > 10*time.Second {
			t.Errorf("took %v", d)
		}
	}
}
