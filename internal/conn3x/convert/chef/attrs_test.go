// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package chef

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"
	"github.com/zclconf/go-cty/cty/function/stdlib"

	"github.com/opentofu/opentofu/internal/conn3x/convert/chef/ruby"
)

// jsonOf is x as encoding/json reads it back, for comparing with a record.
func jsonOf(x any) any {
	switch x := x.(type) {
	case map[string]any:
		m := map[string]any{}
		for k, v := range x {
			m[k] = jsonOf(v)
		}
		return m
	case []any:
		l := []any{}
		for _, v := range x {
			l = append(l, jsonOf(v))
		}
		return l
	case sym:
		return string(x)
	case int64:
		return float64(x)
	}
	return x
}

// fileSteps are the file steps of hcl whose when holds on a host with
// os_id, as path, content and mode, in order, with mode 0644 where the
// step sets none, as a file step writes it.
func fileSteps(t *testing.T, src []byte, osID string) ([][3]any, error) {
	t.Helper()
	f, diags := hclsyntax.ParseConfig(src, "main.c3x", hcl.InitialPos)
	if diags.HasErrors() {
		t.Fatal(diags)
	}
	ctx := &hcl.EvalContext{
		Variables: map[string]cty.Value{
			"data": cty.ObjectVal(map[string]cty.Value{"conn3x_host": cty.ObjectVal(map[string]cty.Value{
				"attrs_facts": cty.MapVal(map[string]cty.Value{"h": cty.ObjectVal(map[string]cty.Value{"os_id": cty.StringVal(osID)})}),
			})}),
			"each": cty.ObjectVal(map[string]cty.Value{"key": cty.StringVal("h")}),
		},
		Functions: map[string]function.Function{"contains": stdlib.ContainsFunc},
	}
	var out [][3]any
	for _, cb := range f.Body.(*hclsyntax.Body).Blocks {
		if cb.Type != "circuit" {
			continue
		}
		for _, sb := range cb.Body.Blocks {
			if sb.Type != "step" || len(sb.Body.Blocks) != 1 || sb.Body.Blocks[0].Type != "file" {
				continue
			}
			if w, ok := sb.Body.Attributes["when"]; ok {
				v, diags := w.Expr.Value(ctx)
				if diags.HasErrors() {
					return nil, diags
				}
				if v.False() {
					continue
				}
			}
			row := [3]any{nil, nil, "0644"}
			for i, k := range []string{"path", "content", "mode"} {
				if a, ok := sb.Body.Blocks[0].Body.Attributes[k]; ok {
					v, _ := a.Expr.Value(nil)
					row[i] = v.AsString()
				}
			}
			out = append(out, row)
		}
	}
	return out, nil
}

// TestAttributesMatchCinc holds the attributes the converter resolves for
// the attrs cookbook to the ones Cinc merged, on Debian 13 and Rocky Linux
// 10, and the file steps whose when holds on each to the file resources
// Cinc ran there, with what each read from attributes. It settles how
// arrays merge across levels, and Ohai's platform and platform_family.
func TestAttributesMatchCinc(t *testing.T) {
	recs, _ := filepath.Glob(filepath.Join("testdata", "attributes.*.cinc.json"))
	if len(recs) != 2 {
		t.Fatalf("want a record for Debian and one for Rocky Linux, got %v", recs)
	}
	for _, rec := range recs {
		b, err := os.ReadFile(rec)
		if err != nil {
			t.Fatal(err)
		}
		var want struct {
			OSID           string         `json:"os_id"`
			Platform       string         `json:"platform"`
			PlatformFamily string         `json:"platform_family"`
			C3x            map[string]any `json:"c3x"`
			Files          [][3]any       `json:"files"`
		}
		if err := json.Unmarshal(b, &want); err != nil {
			t.Fatal(err)
		}
		t.Run(want.OSID, func(t *testing.T) {
			if got := [2]string{ohaiFacts["platform"][want.OSID], ohaiFacts["platform_family"][want.OSID]}; got != [2]string{want.Platform, want.PlatformFamily} {
				t.Errorf("fact table gives %v for %s, Ohai %s and %s", got, want.OSID, want.Platform, want.PlatformFamily)
			}
			c, err := convertRun(filepath.Join(cookbooks, "attrs"), "", []string{cookbooks})
			if err != nil {
				t.Fatal(err)
			}
			if len(c.res.Review) != 0 {
				t.Fatalf("%+v", c.res.Review)
			}
			got := jsonOf(c.attr.merged()["c3x"]).(map[string]any)
			// What Ohai gave, the converter never fills in.
			for _, k := range []string{"plat", "branch"} {
				if _, ok := got[k]; ok {
					t.Errorf("c3x.%s is %v, which only Ohai can say", k, got[k])
				}
				if _, why := c.read(nodeRead("c3x", k)); !strings.Contains(why, "differs by host") {
					t.Errorf("c3x.%s: %q", k, why)
				}
				delete(want.C3x, k)
			}
			if !reflect.DeepEqual(got, want.C3x) {
				for k := range want.C3x {
					if !reflect.DeepEqual(got[k], want.C3x[k]) {
						t.Errorf("c3x.%s: converter %v, Cinc %v", k, got[k], want.C3x[k])
					}
				}
				for k := range got {
					if _, ok := want.C3x[k]; !ok {
						t.Errorf("c3x.%s: converter %v, Cinc none", k, got[k])
					}
				}
			}
			files, err := fileSteps(t, c.res.HCL, want.OSID)
			if err != nil {
				t.Fatal(err)
			}
			if fmt.Sprint(files) != fmt.Sprint(want.Files) {
				t.Errorf("converter's file steps on %s\n%v\nCinc's\n%v", want.OSID, files, want.Files)
			}
			// A host the fact table doesn't name fails, rather than run or
			// skip a step Chef might not.
			if _, err := fileSteps(t, c.res.HCL, "ubuntu"); err == nil {
				t.Error("a when on an Ubuntu host evaluated")
			}
		})
	}
}

func nodeRead(path ...string) ruby.Value {
	v := ruby.Value{Kind: ruby.NodeRead, Line: 1}
	for _, k := range path {
		v.Path = append(v.Path, ruby.Value{Kind: ruby.String, Str: k})
	}
	return v
}

// An attribute that looks like a secret, by its key or its value, is
// never written: what reads it stays for review, and no reason, note or
// line of the circuit shows it.
func TestAttributeSecrets(t *testing.T) {
	for _, c := range []struct{ name, attrs, recipe, want string }{
		{"key", "default['db']['password'] = 'hunter2'\n", "file '/a' do\n  content node['db']['password']\nend",
			"reads node['db']['password'] at line 2, which looks like it holds a secret"},
		{"value", "default['db']['url'] = 'postgres://app:hunter2@db/app'\n", "file '/a' do\n  content node['db']['url']\nend",
			"reads node['db']['url'] at line 2, which looks like it holds a secret"},
		{"in a hash", "default['db'] = { 'host' => 'db', 'password' => 'hunter2' }\n", "execute 'x' do\n  environment node['db']\n  creates '/a'\nend",
			"reads node['db'] at line 2, which looks like it holds a secret"},
		{"in text", "default['db']['part'] = 'hunter2'\n", "file '/a' do\n  content \"postgres://app:#{node['db']['part']}@db/app\"\nend",
			"puts an attribute in text at line 2 that then looks like it holds a secret"},
		{"copied", "default['db']['password'] = 'hunter2'\ndefault['app']['db'] = node['db']['password']\n", "file '/a' do\n  content node['app']['db']\nend",
			"reads node['app']['db'] at line 2, which a/attributes/default.rb sets at line 2, where it reads node['db']['password'] at line 2, which looks like it holds a secret"},
		{"case", "default['db']['password'] = 'hunter2'\n", "case node['db']['password']\nwhen 'hunter2'\n  file '/a' do\n    content 'x'\n  end\nend",
			"is in a case at line 1 that reads node['db']['password'] at line 1, which looks like it holds a secret"},
		{"in a list", "default['db']['urls'] = ['https://db/app', 'postgres://app:hunter2@db/app']\n", "package node['db']['urls']",
			"reads node['db']['urls'] at line 1, which looks like it holds a secret"},
		{"hash in a list", "default['db']['users'] = [{ 'name' => 'app', 'password' => 'hunter2' }]\n", "package node['db']['users']",
			"reads node['db']['users'] at line 1, which looks like it holds a secret"},
		{"higher level", "default['db']['url'] = 'https://db/app'\noverride['db']['url'] = 'postgres://app:hunter2@db/app'\n", "package node['db']['url']",
			"reads node['db']['url'] at line 1, which looks like it holds a secret"},
		{"symbol", "default['db']['mark'] = :ghp_hunter2hunter2hunter2hunter2\n", "package node['db']['mark']",
			"reads node['db']['mark'] at line 1, which looks like it holds a secret"},
		{"symbol in a list", "default['db']['marks'] = [:a, :ghp_hunter2hunter2hunter2hunter2]\n", "package node['db']['marks']",
			"reads node['db']['marks'] at line 1, which looks like it holds a secret"},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, err := cookbook(t, map[string]string{"attributes/default.rb": c.attrs, "recipes/default.rb": c.recipe + "\npackage 'tree'\n"})
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Review) != 1 || !strings.HasPrefix(res.Review[0].Reason, c.want) || res.Converted != 1 {
				t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
			}
			if s := fmt.Sprint(res.Review, res.Notes) + string(res.HCL); strings.Contains(s, "hunter2") {
				t.Errorf("the secret is shown:\n%s", s)
			}
		})
	}
}

// What the converter can't settle sends what reads it to review: a value
// Ohai gives, a key no level sets, one set in a platform branch, and a
// case on any of them.
func TestAttributeReview(t *testing.T) {
	for _, c := range []struct{ name, attrs, recipe, want string }{
		{"ohai", "", "package node['platform']", "reads node['platform'] at line 1, which Ohai or chef-client sets at the automatic level, over any level a cookbook sets, and which differs by host"},
		{"ohai under a cookbook's", "default['hostname'] = 'web'\n", "package node['hostname']", "reads node['hostname'] at line 1, which Ohai or chef-client sets"},
		{"unset", "default['a']['b'] = 'x'\n", "package node['a']['c']", "reads node['a']['c'] at line 1, which no attribute file or recipe of the run sets"},
		{"through text", "default['a'] = 'xyz'\n", "package node['a']['b']", "reads node['a']['b'] at line 1, which no attribute file or recipe of the run sets"},
		{"dig unset", "", "package node.dig('a', 'b')", "reads node['a']['b'] at line 1, which no attribute file or recipe of the run sets"},
		{"branch in a file", "if platform?('debian')\n  default['a'] = 'x'\nend\n", "package node['a']",
			"reads node['a'] at line 1, which a/attributes/default.rb sets at line 2, in an if or case on the platform, which differs by host"},
		{"branch in the recipe", "default['a'] = 'x'\n", "if platform?('debian')\n  node.default['a'] = 'y'\nend\npackage node['a']",
			"reads node['a'] at line 4, which a/recipes/default.rb sets at line 2, in an if or case on the platform"},
		{"under the key read", "default['a'] = { 'b' => 'x' }\ncase node['platform']\nwhen 'debian'\n  default['a']['b'] = 'y'\nend\n", "package node['a']['b']",
			"reads node['a']['b'] at line 1, which a/attributes/default.rb sets at line 4"},
		{"over the key read", "default['a']['b'] = 'x'\nif platform?('debian')\n  default['a'] = {}\nend\n", "package node['a']['b']",
			"reads node['a']['b'] at line 1, which a/attributes/default.rb sets at line 3"},
		{"list in text", "default['a'] = %w(x y)\n", "package \"#{node['a']}\"", "puts node['a'], a list or hash, in a string at line 1"},
		{"case on ohai", "", "case node['platform_version']\nwhen '13'\n  package 'x'\nend", "is in a case at line 1 on node['platform_version'], which the converter doesn't map to a host fact"},
		{"case on unset", "", "case node['a']\nwhen 'x'\n  package 'x'\nend", "is in a case at line 1 that reads node['a'] at line 1, which no attribute file"},
		{"data bag", "", "package data_bag_item('a', 'b')['c']", "reads data_bag_item('a', 'b')['c'] at line 1, which Chef reads from a chef-repo's data_bags/; convert the repo with -run-list or -nodes"},
		// chef-client sets these at the automatic level itself.
		{"name", "default['name'] = 'web'\n", "package node['name']", "reads node['name'] at line 1, which Ohai or chef-client sets"},
		{"chef_environment", "default['chef_environment'] = 'prod'\n", "package node['chef_environment']", "reads node['chef_environment'] at line 1, which Ohai or chef-client sets"},
		{"cookbooks", "default['cookbooks']['a'] = 'x'\n", "package node['cookbooks']['a']", "reads node['cookbooks']['a'] at line 1, which Ohai or chef-client sets"},
		// Chef keeps normal attributes on the node, so from the second run
		// on, a read before a normal set reads what it set.
		{"normal later in the recipe", "default['n']['late'] = 'default'\n", "package node['n']['late']\nnode.normal['n']['late'] = 'set-after-read'",
			"reads node['n']['late'] at line 1, which a/recipes/default.rb sets at the normal level at line 2, later in the run, and Chef keeps normal attributes on the node"},
		{"normal later in a file", "default['n'] = 'd'\ndefault['m'] = node['n']\nnormal['n'] = 'x'\n", "package node['m']",
			"reads node['m'] at line 1, which a/attributes/default.rb sets at line 2, where it reads node['n'] at line 2, which a/attributes/default.rb sets at the normal level at line 3"},
		{"normal over a hash read", "default['n']['a'] = 'x'\n", "package node['n']['a']\nnode.normal['n'] = { 'a' => 'y' }",
			"reads node['n']['a'] at line 1, which a/recipes/default.rb sets at the normal level at line 2"},
	} {
		t.Run(c.name, func(t *testing.T) {
			files := map[string]string{"recipes/default.rb": c.recipe + "\npackage 'tree'\n"}
			if c.attrs != "" {
				files["attributes/default.rb"] = c.attrs
			}
			res, err := cookbook(t, files)
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Review) != 1 || !strings.HasPrefix(res.Review[0].Reason, c.want) || res.Converted != 1 {
				t.Fatalf("converted %d, review %+v\n%s", res.Converted, res.Review, res.HCL)
			}
		})
	}
}

// Attributes settle into literals where Chef reads them, as it compiles
// the recipe, and a case on one Chef can settle picks its branch.
func TestAttributeLiterals(t *testing.T) {
	res, err := cookbook(t, map[string]string{
		"attributes/default.rb": "default['app']['user'] = 'deploy'\ndefault['app']['mode'] = 0640\ndefault['app']['env'] = { 'A' => '1', :B => 'two' }\ndefault['app']['kind'] = :web\n",
		"recipes/default.rb": "file '/a' do\n  owner node['app']['user']\n  mode node['app']['mode']\n  content \"#{node['app']['user']} ${x} %{y}\"\nend\n" +
			"execute 'run' do\n  command 'true'\n  environment node['app']['env']\n  creates '/b'\nend\n" +
			"case node['app']['kind']\nwhen 'web'\n  package 'text'\nwhen :web\n  package 'symbol'\nelse\n  package 'other'\nend\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	hcl := string(res.HCL)
	for _, want := range []string{`owner   = "deploy"`, `mode    = "0640"`, `content = "deploy $${x} %%{y}"`, `A = "1"`, `B = "two"`, `name = "symbol"`} {
		if !strings.Contains(hcl, want) {
			t.Errorf("no %s in\n%s", want, hcl)
		}
	}
	if len(res.Review) != 0 || strings.Contains(hcl, `"text"`) || strings.Contains(hcl, `"other"`) || strings.Contains(hcl, "conn3x_host") {
		t.Errorf("review %+v\n%s", res.Review, hcl)
	}
}

// A read after a normal set reads what it set, on the first run and every
// one after.
func TestAttributeNormalBeforeRead(t *testing.T) {
	res, err := cookbook(t, map[string]string{
		"attributes/default.rb": "default['n'] = 'default'\n",
		"recipes/default.rb":    "node.normal['n'] = 'normal'\npackage node['n']\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) != 0 || !strings.Contains(string(res.HCL), `name = "normal"`) {
		t.Errorf("review %+v\n%s", res.Review, res.HCL)
	}
}

// A set whose value reads an attribute is seen by every read after it,
// and so is the case it settles.
func TestAttributeSetFromRead(t *testing.T) {
	for _, c := range []struct{ name, attrs, recipe, want string }{
		{"recipe override", "default['x'] = 'new'\ndefault['y'] = 'old'\n", "node.override['y'] = node['x']\npackage node['y']", `name = "new"`},
		{"file default", "default['x'] = 'new'\ndefault['y'] = 'old'\ndefault['y'] = node['x']\n", "package node['y']", `name = "new"`},
		{"in text", "default['x'] = 'new'\ndefault['y'] = 'old'\n", "node.override['y'] = \"v-#{node['x']}\"\npackage node['y']", `name = "v-new"`},
		{"normal", "default['x'] = 'new'\ndefault['y'] = 'old'\n", "node.normal['y'] = node['x']\npackage node['y']", `name = "new"`},
		{"case", "default['x'] = 'b'\ndefault['k'] = 'a'\ndefault['k'] = node['x']\n", "case node['k']\nwhen 'a'\n  package 'a'\nwhen 'b'\n  package 'b'\nend", `name = "b"`},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, err := cookbook(t, map[string]string{"attributes/default.rb": c.attrs, "recipes/default.rb": c.recipe + "\n"})
			if err != nil {
				t.Fatal(err)
			}
			if hcl := string(res.HCL); len(res.Review) != 0 || res.Converted != 1 || !strings.Contains(hcl, c.want) {
				t.Errorf("converted %d, review %+v\n%s", res.Converted, res.Review, hcl)
			}
		})
	}
}

// A normal set later in the run is known to a read before it, even when
// knowing another leaves a case unsettled and every branch of it walked.
func TestAttributeNormalAfterCase(t *testing.T) {
	branches := "case node['k']\nwhen 'a'\n  %[1]s['z1'] = 1\nwhen 'b'\n  %[1]s['z2'] = 1\nwhen 'c'\n  %[1]s['z3'] = 1\nend\n"
	for _, c := range []struct{ name, attrs, recipe, want string }{
		{"recipe", "default['k'] = 'a'\ndefault['x'] = 'default'\n",
			fmt.Sprintf(branches, "node.normal") + "package node['x']\nnode.normal['k'] = 'b'\nnode.normal['x'] = 'later'\n",
			"reads node['x'] at line 9, which a/recipes/default.rb sets at the normal level at line 11"},
		{"attribute file", "default['k'] = 'a'\ndefault['x'] = 'default'\n" + fmt.Sprintf(branches, "normal") + "default['y'] = node['x']\nnormal['k'] = 'b'\nnormal['x'] = 'later'\n",
			"package node['y']\n",
			"reads node['y'] at line 1, which a/attributes/default.rb sets at line 11, where it reads node['x'] at line 11, which a/attributes/default.rb sets at the normal level at line 13"},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, err := cookbook(t, map[string]string{"attributes/default.rb": c.attrs, "recipes/default.rb": c.recipe})
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Review) != 1 || res.Converted != 0 || !strings.HasPrefix(res.Review[0].Reason, c.want) {
				t.Errorf("converted %d, review %+v\n%s", res.Converted, res.Review, res.HCL)
			}
		})
	}
}

// Two normal sets on one line are two sets, each known to a read before
// it.
func TestAttributeNormalsOnOneLine(t *testing.T) {
	reads := "package node['a']\npackage node['b']\n"
	for _, c := range []struct{ name, attrs, recipe string }{
		{"semicolon", "", reads + "node.normal['a'] = 'a-later'; node.normal['b'] = 'b-later'\n"},
		{"if and else", "", reads + "if platform?('debian') then node.normal['a'] = 'a-later' else node.normal['b'] = 'b-later' end\n"},
		{"when", "default['k'] = 'a'\n", reads + "case node['k']\nwhen 'b' then node.normal['a'] = 'a-later'; node.normal['b'] = 'b-later'\nend\nnode.normal['k'] = 'b'\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, err := cookbook(t, map[string]string{"attributes/default.rb": c.attrs + "default['a'] = 'a-default'\ndefault['b'] = 'b-default'\n", "recipes/default.rb": c.recipe})
			if err != nil {
				t.Fatal(err)
			}
			if res.Converted != 0 || len(res.Review) != 2 || strings.Contains(string(res.HCL), "-default") {
				t.Errorf("converted %d, review %+v\n%s", res.Converted, res.Review, res.HCL)
			}
			for _, r := range res.Review {
				if !strings.Contains(r.Reason, "at the normal level at line") {
					t.Errorf("%+v", r)
				}
			}
		})
	}
}

// A chain of cases, each settled only once a normal set after it is
// known, stops at maxPasses and sends the run to review, quickly.
func TestAttributeNormalChain(t *testing.T) {
	var attrs, recipe strings.Builder
	n := 200
	for i := 0; i <= n; i++ {
		fmt.Fprintf(&attrs, "default['k%d'] = 'y'\n", i)
	}
	for i := 1; i <= n; i++ {
		fmt.Fprintf(&recipe, "case node['k%d']\nwhen 'x'\n  node.normal['k%d'] = 'x'\nend\n", i, i-1)
	}
	fmt.Fprintf(&recipe, "package 'git'\nnode.normal['k%d'] = 'x'\n", n)
	start := time.Now()
	res, err := cookbook(t, map[string]string{"attributes/default.rb": attrs.String(), "recipes/default.rb": recipe.String()})
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("took %s", d)
	}
	if res.Converted != 0 || len(res.Review) != 1 || res.Review[0].File != "a/recipes/default.rb" || !strings.Contains(res.Review[0].Reason, "through more than 31 cases in turn") ||
		strings.Contains(string(res.HCL), "step ") || !strings.Contains(string(res.HCL), "TODO(convert): a/recipes/default.rb sets normal attributes") {
		t.Errorf("converted %d, review %+v\n%s", res.Converted, res.Review, res.HCL)
	}
}

// Long lists merged across levels and read many times stay quick: a
// first version took 41 s for two lists of 8,000.
func TestAttributeLongLists(t *testing.T) {
	var a, b strings.Builder
	for i := 0; i < 50000; i++ {
		fmt.Fprintf(&a, " a%d", i)
		fmt.Fprintf(&b, " a%d", i+25000)
	}
	recipe := strings.Repeat("package node['big']['name']\n", 20)
	start := time.Now()
	res, err := cookbook(t, map[string]string{
		"attributes/default.rb": "default['big']['name'] = 'git'\ndefault['big']['l'] = %w(" + a.String() + ")\nforce_default['big']['l'] = %w(" + b.String() + ")\n",
		"recipes/default.rb":    recipe,
	})
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("took %s", d)
	}
	if res.Converted != 20 || len(res.Review) != 0 {
		t.Errorf("converted %d, review %+v", res.Converted, res.Review)
	}
	// Lists of hashes, with a set between each read: a version that
	// compared each hash with those before it took 75 s for 6,000.
	a.Reset()
	b.Reset()
	for i := 0; i < 6000; i++ {
		fmt.Fprintf(&a, "{ 'k' => 'a%d' }, ", i)
		fmt.Fprintf(&b, "{ 'k' => 'a%d' }, ", i+3000)
	}
	start = time.Now()
	res, err = cookbook(t, map[string]string{
		"attributes/default.rb": "default['big']['name'] = 'git'\ndefault['big']['l'] = [" + a.String() + "]\nforce_default['big']['l'] = [" + b.String() + "]\n",
		"recipes/default.rb":    strings.Repeat("node.default['s'] = 'x'\npackage node['big']['name']\n", 20),
	})
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("took %s", d)
	}
	if res.Converted != 20 || len(res.Review) != 0 {
		t.Errorf("converted %d, review %+v", res.Converted, res.Review)
	}
}

// Lists merge as Ruby's | does: each item once, a hash the same whatever
// the order of its keys, and text, a symbol and a number apart.
func TestUnionOf(t *testing.T) {
	got := unionOf([]any{"1", sym("1"), int64(1), map[string]any{"a": "x", "b": "y"}, []any{"1"}},
		[]any{int64(1), map[string]any{"b": "y", "a": "x"}, []any{sym("1")}, nil, nil, true, "true"})
	want := []any{"1", sym("1"), int64(1), map[string]any{"a": "x", "b": "y"}, []any{"1"}, []any{sym("1")}, nil, true, "true"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %#v", got)
	}
}

// A platform test's names are escaped where they land in HCL, and a
// handler Chef runs only on some platforms gets the same when; a
// notification across branches stays for review.
func TestPlatformWhen(t *testing.T) {
	res, err := cookbook(t, map[string]string{"recipes/default.rb": "if platform?('${x}', 'debian')\n  file '/a' do\n    content 'x'\n    notifies :restart, 'service[web]'\n  end\n  service 'web'\nend\n" +
		"unless platform_family?('rhel')\n  file '/b' do\n    content 'x'\n    notifies :restart, 'service[web]'\n  end\nend\n"})
	if err != nil {
		t.Fatal(err)
	}
	hcl := string(res.HCL)
	when := `when = contains(["$${x}", "debian"], { debian = "debian", rocky = "rocky" }[data.conn3x_host.a_facts[each.key].os_id])`
	if strings.Count(hcl, when) != 2 || !strings.Contains(hcl, `handler "web_restart" {`+"\n    "+when) || !strings.Contains(hcl, `data "conn3x_host" "a_facts" {`) {
		t.Errorf("%s", hcl)
	}
	if len(res.Review) != 1 || res.Review[0].Task != "file[/b]" || !strings.Contains(res.Review[0].Reason, "platform branches") {
		t.Errorf("%+v", res.Review)
	}
}

// Anything in an attribute file beyond setting attributes, in a branch
// too, leaves the run for review, as does attributes.rb beside
// attributes/, whose order Chef's docs don't give.
func TestAttributeFileReview(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"call in a branch": {"attributes/default.rb": "if platform?('debian')\n  system 'id'\nend\n"},
		"attributes.rb":    {"attributes.rb": "default['a'] = 1\n", "attributes/x.rb": "default['a'] = 2\n"},
	} {
		t.Run(name, func(t *testing.T) {
			files["recipes/default.rb"] = "package node['a']\n"
			res, err := cookbook(t, files)
			if err != nil {
				t.Fatal(err)
			}
			if res.Converted != 0 || len(res.Review) != 1 || !strings.HasSuffix(res.Review[0].Reason, "so no recipe of the run converts") {
				t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
			}
		})
	}
}
