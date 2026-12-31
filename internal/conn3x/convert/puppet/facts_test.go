// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"
	"github.com/zclconf/go-cty/cty/function/stdlib"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"github.com/opentofu/opentofu/internal/conn3x/convert/puppet/pp"
	"github.com/opentofu/opentofu/internal/lang/funcs"
)

// factsRecord is what puppet.gen.sh facts recorded on one host.
type factsRecord struct {
	Host struct {
		ID, Like, Version, Codename, Arch string
	} `json:"conn3x_host"`
	OS           map[string]any `json:"os"`
	CountIsNproc bool           `json:"processors_count_is_nproc"`
	IPIsIPv4     bool           `json:"networking_ip_is_ipv4"`
	Branches     map[string]struct {
		OK    bool              `json:"ok"`
		Files map[string]string `json:"files"`
		Order []string          `json:"order"`
	} `json:"branches"`
}

func factsRecords(t *testing.T) map[string]factsRecord {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join("testdata", "facts-*.openvox.json"))
	if err != nil || len(paths) != 4 {
		t.Fatalf("records %v: %v", paths, err)
	}
	out := map[string]factsRecord{}
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var r factsRecord
		if err := json.Unmarshal(b, &r); err != nil {
			t.Fatal(err)
		}
		out[strings.TrimSuffix(filepath.Base(p), ".openvox.json")] = r
	}
	return out
}

// host is what conn3x_host reads on the recorded host.
func (r factsRecord) host(t *testing.T) map[string]cty.Value {
	t.Helper()
	family := map[string]string{"debian": "debian", "rocky": "redhat"}[r.Host.ID]
	if family == "" {
		t.Fatalf("a record of %s", r.Host.ID)
	}
	return hostFactsVal(family, r.Host.ID, r.Host.Version, r.Host.Codename, r.Host.Arch)
}

// osFact is fact, under os, as Puppet gave it.
func (r factsRecord) osFact(fact string) string {
	var v any = r.OS
	for _, part := range strings.Split(strings.TrimPrefix(fact, "os."), ".") {
		m, _ := v.(map[string]any)
		v = m[part]
	}
	return fmt.Sprint(v)
}

// Each factVars expression gives, from what conn3x_host read, what
// OpenVox's puppet facts show gave on Debian 13 and Rocky Linux 10, on
// x86_64 and arm64; it fails the plan only where Facter reads what
// conn3x_host doesn't: /etc/debian_version for Debian's os.release.full,
// and /etc/redhat-release for Rocky Linux's os.distro.codename.
func TestFactsMatchOpenVox(t *testing.T) {
	for name, r := range factsRecords(t) {
		if !r.CountIsNproc || !r.IPIsIPv4 {
			t.Errorf("%s: processors.count is nproc %v, networking.ip is conn3x_host's ipv4 %v", name, r.CountIsNproc, r.IPIsIPv4)
		}
		for fact := range factVars {
			if !strings.HasPrefix(fact, "os.") {
				continue
			}
			want := r.osFact(fact)
			got, diags := eval(t, fact, r.host(t))
			fails := r.Host.ID == "debian" && fact == "os.release.full" && want != r.Host.Version ||
				r.Host.ID == "rocky" && fact == "os.distro.codename" && want != r.Host.Codename
			switch {
			case fails && !diags.HasErrors():
				t.Errorf("%s %s: gives %q, where conn3x_host doesn't read Puppet's %q", name, fact, got, want)
			case !fails && (diags.HasErrors() || got != want):
				t.Errorf("%s %s: gives %q (%v), Puppet gave %q", name, fact, got, diags, want)
			}
		}
	}
}

// whenCtx evaluates a step's when and its file's path and content for a
// host whose conn3x_host facts are host.
func whenCtx(host map[string]cty.Value) *hcl.EvalContext {
	return &hcl.EvalContext{
		Variables: map[string]cty.Value{
			"data": cty.ObjectVal(map[string]cty.Value{"conn3x_host": cty.ObjectVal(map[string]cty.Value{
				"facts": cty.MapVal(map[string]cty.Value{"h": cty.ObjectVal(host)}),
			})}),
			"each": cty.ObjectVal(map[string]cty.Value{"key": cty.StringVal("h")}),
		},
		Functions: map[string]function.Function{"tostring": funcs.MakeToFunc(cty.String), "split": stdlib.SplitFunc,
			"lower": stdlib.LowerFunc, "contains": stdlib.ContainsFunc},
	}
}

// written is what the file steps of a circuit whose when holds on host
// write, by file name, and how many steps have a when.
func written(t *testing.T, src []byte, host map[string]cty.Value) (map[string]string, int) {
	t.Helper()
	f, diags := hclsyntax.ParseConfig(src, "branches.tf", hcl.InitialPos)
	if diags.HasErrors() {
		t.Fatal(diags)
	}
	ctx := whenCtx(host)
	got, whens := map[string]string{}, 0
	for _, c := range f.Body.(*hclsyntax.Body).Blocks {
		for _, st := range c.Body.Blocks {
			if st.Type != "step" {
				continue
			}
			if w := st.Body.Attributes["when"]; w != nil {
				whens++
				v, diags := w.Expr.Value(ctx)
				if diags.HasErrors() {
					t.Fatal(diags)
				}
				if v.False() {
					continue
				}
			}
			attrs := st.Body.Blocks[0].Body.Attributes
			p, diags := attrs["path"].Expr.Value(ctx)
			v, more := attrs["content"].Expr.Value(ctx)
			if diags = append(diags, more...); diags.HasErrors() {
				t.Fatal(diags)
			}
			got[filepath.Base(p.AsString())] = v.AsString()
		}
	}
	return got, whens
}

// Without -facts, each class of testdata/branches makes the steps whose
// when holds on a host the files OpenVox wrote there; with one host's
// facts, it settles every test and value, with no when; with both hosts'
// facts, the tests they differ on get a when, and so does nothing else.
func TestBranchesMatchOpenVox(t *testing.T) {
	recs := factsRecords(t)
	all := map[string]any{}
	for name, r := range recs {
		all[name] = map[string]any{"os": r.OS}
	}
	both := writeFacts(t, all)
	for name, r := range recs {
		one := writeFacts(t, map[string]any{"h": map[string]any{"os": r.OS}})
		host := r.host(t)
		for class, w := range r.Branches {
			if class == "branches::autoreq" || strings.HasPrefix(class, "branches::order_") {
				// TestOrderAcrossBranches.
				continue
			}
			if !w.OK {
				t.Fatalf("%s %s: OpenVox failed", name, class)
			}
			res, err := ConvertClass(filepath.Join("testdata", "branches"), class)
			if err != nil {
				t.Fatal(err)
			}
			got, whens := written(t, res.HCL, host)
			if class == "branches::values" {
				// It reads facts as values, which only -facts settles.
				if len(res.Review) != 2 || len(got) != 0 {
					t.Errorf("%s %s: %d for review, steps %v", name, class, len(res.Review), got)
				}
			} else if len(res.Review) > 0 || whens == 0 || !reflect.DeepEqual(got, w.Files) {
				t.Errorf("%s %s: review %v, %d whens, the steps write %v, OpenVox wrote %v", name, class, res.Review, whens, got, w.Files)
			}

			res, err = ConvertClassFacts(filepath.Join("testdata", "branches"), class, one)
			if err != nil {
				t.Fatal(err)
			}
			got, whens = written(t, res.HCL, host)
			if len(res.Review) > 0 || whens != 0 || !reflect.DeepEqual(got, w.Files) || !hasNote(res) {
				t.Errorf("%s %s with -facts: review %v, %d whens, notes %v, the steps write %v, OpenVox wrote %v", name, class, res.Review, whens, res.Notes, got, w.Files)
			}

			res, err = ConvertClassFacts(filepath.Join("testdata", "branches"), class, both)
			if err != nil {
				t.Fatal(err)
			}
			got, whens = written(t, res.HCL, host)
			if class == "branches::case" && (whens != 3 || !hasCaseNote(res)) {
				// Every host takes the default of the case on os.family.
				t.Errorf("%s %s with every host's facts: %d whens, notes %v", name, class, whens, res.Notes)
			}
			if class == "branches::values" {
				// The hosts differ on what both files hold.
				if len(res.Review) != 2 {
					t.Errorf("%s %s with every host's facts: review %v", name, class, res.Review)
				}
			} else if len(res.Review) > 0 || !reflect.DeepEqual(got, w.Files) {
				t.Errorf("%s %s with every host's facts: review %v, the steps write %v, OpenVox wrote %v", name, class, res.Review, got, w.Files)
			}
		}
	}
}

// hasNote is whether res has the note on what -facts settled.
func hasNote(res convert.Result) bool {
	for _, n := range res.Notes {
		if n.Reason == factsNote {
			return true
		}
	}
	return false
}

// hasCaseNote is whether res notes the case on line 15 as settled.
func hasCaseNote(res convert.Result) bool {
	for _, n := range res.Notes {
		if n.Task == "the case on line 15" && strings.HasSuffix(n.Reason, factsAgain) {
			return true
		}
	}
	return false
}

func writeFacts(t *testing.T, facts map[string]any) string {
	t.Helper()
	b, err := json.Marshal(facts)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "facts.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// asJSON is v as encoding/json reads the same value.
func asJSON(v pp.Value) any {
	switch v.Kind {
	case pp.String:
		return v.Str
	case pp.Bool:
		return v.Bool
	case pp.Int:
		return float64(v.Int)
	case pp.Float:
		return v.Float
	case pp.Array:
		out := []any{}
		for _, it := range v.Items {
			out = append(out, asJSON(it))
		}
		return out
	case pp.Hash:
		out := map[string]any{}
		for i, k := range v.Keys {
			out[k.Str] = asJSON(v.Items[i])
		}
		return out
	}
	return nil
}

// With -facts, a lookup in the hiera fixture, whose hierarchy names the
// node's certname and facts, gives at convert time what puppet lookup gave
// each node in hiera.openvox.json: with one node's facts, every key it
// reads; with all three, the keys every node gets the same, and the rest
// are read at plan time as without -facts.
func TestHieraFactsMatchOpenVox(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "hiera.openvox.json"))
	if err != nil {
		t.Fatal(err)
	}
	var want map[string]map[string]any
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	repo := t.TempDir()
	if err := os.CopyFS(repo, os.DirFS(filepath.Join("testdata", "hiera"))); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, "modules", "probe", "manifests"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "modules", "probe", "manifests", "init.pp"), []byte("class probe { }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	facts := map[string]any{}
	for node := range want {
		b, err := os.ReadFile(filepath.Join("testdata", "hiera", "facts", node+".json"))
		if err != nil {
			t.Fatal(err)
		}
		var f any
		if err := json.Unmarshal(b, &f); err != nil {
			t.Fatal(err)
		}
		facts[node] = f
	}
	lookup := func(hosts map[string]any) (*scope, func()) {
		p := writeFacts(t, hosts)
		parsed, err := readFacts(p)
		if err != nil {
			t.Fatal(err)
		}
		c, err := compileClass(repo, "probe", p, parsed)
		if err != nil {
			t.Fatal(err)
		}
		return c.classes["probe"].scope, func() { c.root.Close() }
	}
	settled := 0
	for node, w := range want {
		s, done := lookup(map[string]any{node: facts[node]})
		for k, wv := range w {
			v, why, found := s.fromHiera(k, nil, "", false)
			if why != "" {
				// Left out, or merged by lookup_options, as without -facts.
				continue
			}
			settled++
			if !found || !reflect.DeepEqual(asJSON(v), wv) {
				t.Errorf("%s %s: %v %#v, puppet lookup gave %#v", node, k, found, asJSON(v), wv)
			}
			// A ~ gives a class parameter its default, as lookup.openvox.json
			// records.
			if _, _, found := s.fromHiera(k, nil, "", true); wv == nil && found {
				t.Errorf("%s %s: a class parameter takes ~", node, k)
			}
		}
		done()
	}
	if settled < 30 {
		t.Errorf("settled %d lookups", settled)
	}
	s, done := lookup(facts)
	defer done()
	perHost := 0
	for k, wv := range want["web1"] {
		same := reflect.DeepEqual(want["app1"][k], wv) && reflect.DeepEqual(want["db1"][k], wv)
		v, why, _ := s.fromHiera(k, nil, "", false)
		switch {
		case why != "":
		case same && !reflect.DeepEqual(asJSON(v), wv):
			t.Errorf("%s: %#v, every node got %#v", k, asJSON(v), wv)
		case !same && !strings.HasPrefix(v.Str, hostPrefix):
			t.Errorf("%s: %#v, where the nodes differ", k, asJSON(v))
		case !same:
			perHost++
		}
	}
	if perHost == 0 {
		t.Error("no key differs by node")
	}
}

// A fact named like a secret, or under one, is a secret, as a Hiera key
// is: never written, and what reads it stays for review.
func TestSecretFactsKept(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "modules", "a", "manifests"), 0o755); err != nil {
		t.Fatal(err)
	}
	src := "class a {\n  file { '/srv/f/a': content => $facts['db_password'] }\n  file { '/srv/f/b': content => $facts['vault']['token'] }\n  file { '/srv/f/c': content => $facts['vault']['addr'] }\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "modules", "a", "manifests", "init.pp"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	facts := writeFacts(t, map[string]any{"h": map[string]any{"db_password": "hunter2", "vault": map[string]any{"token": "s3cr3tvalue", "addr": "vault.example"}}})
	res, err := ConvertClassFacts(dir, "a", facts)
	if err != nil {
		t.Fatal(err)
	}
	shown := string(res.HCL)
	for _, r := range res.Review {
		shown += r.Reason
	}
	if strings.Contains(shown, "hunter2") || strings.Contains(shown, "s3cr3tvalue") || len(res.Review) != 2 || !strings.Contains(shown, "vault.example") {
		t.Errorf("review %v in:\n%s", res.Review, res.HCL)
	}
}

// stepRef is a step's heading, which names its resource, and its when.
var stepRef = regexp.MustCompile(`(?m)^ *# Puppet: \S+ line \d+, (.*)\n(?: *#.*\n)* *step "[^"]+" \{\n(?: *when *= *(.*)\n)?`)

// steps are the resources whose steps run on host, in the circuit's order.
func steps(t *testing.T, src []byte, host map[string]cty.Value) []string {
	t.Helper()
	var out []string
	for _, m := range stepRef.FindAllSubmatch(src, -1) {
		if len(m[2]) > 0 {
			e, diags := hclsyntax.ParseExpression(m[2], "when", hcl.InitialPos)
			if diags.HasErrors() {
				t.Fatal(diags)
			}
			v, diags := e.Value(whenCtx(host))
			if diags.HasErrors() {
				t.Fatal(diags)
			}
			if v.False() {
				continue
			}
		}
		out = append(out, string(m[1]))
	}
	return out
}

// The classes of the branches fixture whose order depends on a branch on
// facts, through an autorequire, a require of a resource that
// autorequires, or a require of a class, which OpenVox evaluated in one
// order on Debian and another on Rocky Linux. Without -facts, the steps
// that run on each host run in OpenVox's order there, and those Puppet
// orders by host stay for review; with one host's facts, every step runs,
// in that host's order.
func TestOrderAcrossBranches(t *testing.T) {
	repo := filepath.Join("testdata", "branches")
	recs := factsRecords(t)
	for _, class := range []string{"branches::autoreq", "branches::order_req", "branches::order_class", "branches::order_auto", "branches::order_late"} {
		orders := map[string]bool{}
		res, err := ConvertClass(repo, class)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Review) == 0 {
			t.Errorf("%s: no review", class)
		}
		for name, r := range recs {
			w := r.Branches[class]
			orders[strings.Join(w.Order, ",")] = true
			got := steps(t, res.HCL, r.host(t))
			var want []string
			for _, ref := range w.Order {
				if slices.Contains(got, ref) {
					want = append(want, ref)
				}
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s on %s: steps %v, OpenVox evaluated %v", class, name, got, w.Order)
			}
			res, err := ConvertClassFacts(repo, class, writeFacts(t, map[string]any{"h": map[string]any{"os": r.OS}}))
			if err != nil {
				t.Fatal(err)
			}
			if got := steps(t, res.HCL, r.host(t)); !reflect.DeepEqual(got, w.Order) || len(res.Review) > 0 {
				t.Errorf("%s on %s with -facts: steps %v, review %v, OpenVox evaluated %v", class, name, got, res.Review, w.Order)
			}
		}
		if len(orders) != 2 {
			t.Errorf("OpenVox evaluated %s in %d orders", class, len(orders))
		}
	}
}

// order sorts what Puppet declares on a host: on Debian, which takes no
// branch of branches::order_req, the order OpenVox evaluated there.
func TestOrderWithout(t *testing.T) {
	c, err := compileClass(filepath.Join("testdata", "branches"), "branches::order_req", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.root.Close()
	var got []string
	for _, r := range c.order(func(r *resource) bool { return r.when == "" }) {
		got = append(got, r.ref())
	}
	if want := factsRecords(t)["facts-debian"].Branches["branches::order_req"].Order; !reflect.DeepEqual(got, want) {
		t.Errorf("order %v, OpenVox evaluated %v", got, want)
	}
}

// Past maxWhens distinct whens, every resource stays for review, saying so.
func TestTooManyWhens(t *testing.T) {
	body := "class a {\n"
	for i := range maxWhens + 1 {
		body += fmt.Sprintf("  if $facts['os']['release']['major'] == '%d' { package { 'p%d': } }\n", i, i)
	}
	res, err := convertFiles(t, map[string]string{"a/manifests/init.pp": body + "  package { 'q': }\n}\n"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) != maxWhens+2 || !strings.Contains(res.Review[0].Reason, "more than 8 distinct tests on facts") {
		t.Errorf("review %v", res.Review)
	}
	res, err = convertFiles(t, map[string]string{"a/manifests/init.pp": strings.Replace(body, "  if $facts['os']['release']['major'] == '0' { package { 'p0': } }\n", "", 1) + "  package { 'q': }\n}\n"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) != 0 {
		t.Errorf("with %d whens, review %v", maxWhens, res.Review)
	}
}
