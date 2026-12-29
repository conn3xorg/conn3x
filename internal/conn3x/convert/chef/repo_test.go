// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package chef

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/zclconf/go-cty/cty"
	"gopkg.in/yaml.v3"

	"github.com/opentofu/opentofu/internal/conn3x/convert/chef/ruby"
)

// cincRepoRun is one case of testdata/repo.cinc.json.
type cincRepoRun struct {
	OK  bool `json:"ok"`
	Run *struct {
		Environment string         `json:"environment"`
		C3x         map[string]any `json:"c3x"`
		Files       [][2]any       `json:"files"`
	} `json:"run"`
}

func repoRecord(t *testing.T) map[string]cincRepoRun {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "repo.cinc.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rec map[string]cincRepoRun
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatal(err)
	}
	return rec
}

// TestRepoMatchesCinc holds each case Cinc ran from the chef-repo in
// testdata to what the converter makes of it: the environment, the
// node's merged c3x attributes, which settle the precedence of roles,
// environments and the node's normal attributes, and each file resource
// in converge order with the content it read, which settles how roles
// expand. A run Cinc failed, the converter refuses.
func TestRepoMatchesCinc(t *testing.T) {
	root, err := os.OpenRoot("testdata")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	ns, err := readNodes(filepath.Join("testdata", "nodes"))
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]*node{}
	for _, n := range ns {
		byName[n.name] = n
	}
	rec := repoRecord(t)
	if len(rec) != 22 {
		t.Fatalf("want 22 cases, got %d", len(rec))
	}
	for name, want := range rec {
		t.Run(name, func(t *testing.T) {
			key, env, _ := strings.Cut(name, "@")
			n := &node{list: strings.Split(key, ","), env: "_default"}
			if m := byName[key]; m != nil {
				cp := *m
				n = &cp
			}
			if env != "" {
				n.env = env
			}
			r := &chefRepo{dir: &book{dir: "testdata", root: root}, docs: map[string]doc{}}
			c := newConv([]string{cookbooks})
			defer c.close()
			x, why, err := r.expand(n.list, n.env)
			if err == nil && why == "" {
				err = r.compile(c, n, x)
			}
			switch {
			case name == "role[cyc1]":
				// Cinc skips the role it has expanded; the converter refuses.
				if !want.OK || !strings.Contains(why, "cyc1 > cyc2 > cyc1") {
					t.Errorf("Cinc ok %v, converter %q", want.OK, why)
				}
				return
			case name == "role[bothdef]":
				// Chef runs the symbol's list; the converter leaves it for review.
				if !want.OK || !strings.Contains(why, "both \"_default\" and :_default") {
					t.Errorf("Cinc ok %v, converter %q", want.OK, why)
				}
				return
			case name == "role[norl]", name == "role[norlsym]":
				// Chef refuses the role; the converter leaves it for review.
				if want.OK || !strings.Contains(why, "gives env_run_lists no _default") {
					t.Errorf("Cinc ok %v, converter %q", want.OK, why)
				}
				return
			case name == "recipe[repo::d]@pinned":
				// Cinc fails; the converter reads the tree, with a note
				// (TestConvertRepoPins).
				if want.OK || err != nil {
					t.Errorf("Cinc ok %v, converter %v", want.OK, err)
				}
				return
			case !want.OK:
				if err == nil {
					t.Fatalf("Cinc failed, the converter went on: %q", why)
				}
				return
			case err != nil || why != "" || len(c.res.Review) > 0:
				t.Fatalf("%v %q %+v", err, why, c.res.Review)
			}
			if n.env != want.Run.Environment {
				t.Errorf("environment %s, Cinc %s", n.env, want.Run.Environment)
			}
			got, _ := jsonOf(c.attr.merged()["c3x"]).(map[string]any)
			if !reflect.DeepEqual(got, want.Run.C3x) {
				t.Errorf("c3x: converter %v\nCinc %v", got, want.Run.C3x)
			}
			var files [][2]any
			for _, it := range c.items {
				var content any
				for _, p := range it.s.Body {
					if p.Name == "content" {
						content, _ = lit(p.Args[0])
					}
				}
				files = append(files, [2]any{it.s.Args[0].Str, content})
			}
			if !reflect.DeepEqual(files, want.Run.Files) && len(files)+len(want.Run.Files) > 0 {
				t.Errorf("files: converter %v\nCinc %v", files, want.Run.Files)
			}
		})
	}
}

// fileValue is what a converted file step writes, on each host of its
// circuit: its content literal, or the host data it reads.
var fileValue = regexp.MustCompile(`path +=( "[^"]+")\n +content = (".*"|provider::conn3x::hostdata\("\$\{path.module\}/attributes", \{ host = each.key \}\).values((?:\["[a-z_0-9]+"\])+))\n`)

// TestConvertRepoNodes holds the circuits -nodes makes from testdata's
// nodes to what Cinc wrote on each: every file step, on every host of its
// circuit, writes what Cinc's file resource did there, as a literal where
// the nodes agree and from host data where they don't.
func TestConvertRepoNodes(t *testing.T) {
	res, err := ConvertRepo("testdata", "", filepath.Join("testdata", "nodes"), "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) != 0 || res.Converted != 11 {
		t.Fatalf("%d converted, review %+v", res.Converted, res.Review)
	}
	rec := repoRecord(t)
	hcl := string(res.HCL)
	if strings.Contains(hcl, "\n\n\n") {
		t.Errorf("two blank lines in a row in\n%s", hcl)
	}
	for _, want := range []string{
		"# The recipes repob::default, repo::d, which the nodes db1 converge.\ncircuit \"repob_default_repo_d\" {\n  hosts = {\n    \"db1\" = var.node_addresses[\"db1\"]\n  }",
		"which the nodes web1, web2 converge.\ncircuit \"repo_a_repo_c_repo_b_repo_d_repo_default\" {\n  hosts = {\n    \"web1\" = \"192.0.2.11\"\n    \"web2\" = \"web2.example.test\"\n  }",
		"required_providers", "variable \"node_addresses\"",
	} {
		if !strings.Contains(hcl, want) {
			t.Errorf("no %q in\n%s", want, hcl)
		}
	}
	data := map[string]map[string]any{}
	for _, host := range []string{"web1", "web2"} {
		var m map[string]any
		if err := yaml.Unmarshal(res.Files["attributes/hosts/"+host+".yaml"], &m); err != nil || m == nil {
			t.Fatalf("%s: %v", host, err)
		}
		data[host] = m
	}
	if len(res.Files) != 3 || !strings.Contains(string(res.Files["attributes/hierarchy.yaml"]), `"hosts/{host}.yaml"`) {
		t.Errorf("files %v", res.Files)
	}
	for i, circuit := range strings.Split(hcl, "\ncircuit ")[1:] {
		hosts := [][]string{{"db1"}, {"web1", "web2"}}[i]
		for _, host := range hosts {
			var got [][2]any
			for _, m := range fileValue.FindAllStringSubmatch(circuit, -1) {
				path, _ := strconv.Unquote(strings.TrimSpace(m[1]))
				v, err := strconv.Unquote(m[2])
				if m[3] != "" {
					var x any = data[host]
					for _, k := range regexp.MustCompile(`"([a-z_0-9]+)"`).FindAllStringSubmatch(m[3], -1) {
						x = x.(map[string]any)[k[1]]
					}
					v, err = x.(string), nil
				}
				if err != nil {
					t.Fatal(err)
				}
				got = append(got, [2]any{path, v})
			}
			if want := rec[host].Run.Files; !reflect.DeepEqual(got, want) {
				t.Errorf("%s: converter %v\nCinc %v", host, got, want)
			}
		}
	}
	// -environment wins over the nodes' own, as -E does: the two web nodes
	// then differ only in rd_n.
	res, err = ConvertRepo("testdata", "", filepath.Join("testdata", "nodes"), "staging", nil)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(res.HCL), "provider::conn3x::hostdata"); n != 1 || !strings.Contains(string(res.HCL), `content = "staging"`) {
		t.Errorf("%d host data reads:\n%s", n, res.HCL)
	}
}

// A version an environment pins that the tree's cookbook doesn't meet
// fails Cinc's run; the converter reads the tree, with a note.
func TestConvertRepoPins(t *testing.T) {
	for env, want := range map[string]string{"pinned": "pins the cookbook repo to = 9.9.9, which the version here, 1.2.0, doesn't meet", "prod": "", "staging": ""} {
		res, err := ConvertRepo("testdata", "recipe[repo::d]", "", env, nil)
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		for _, n := range res.Notes {
			if n.Task == "environment "+env {
				got = n.Reason
			}
		}
		if !strings.HasPrefix(got, want) || (want == "") != (got == "") {
			t.Errorf("%s: %q", env, got)
		}
	}
	for c, want := range map[[2]string]bool{
		{"1.2.0", "= 1.2.0"}: true, {"1.2.0", "1.2.0"}: true, {"1.2.1", "= 1.2.0"}: false, {"1.2.0", "~> 1.2"}: true,
		{"1.9.0", "~> 1.2"}: true, {"2.0.0", "~> 1.2"}: false, {"1.2.9", "~> 1.2.3"}: true, {"1.3.0", "~> 1.2.3"}: false,
		{"1.2.2", "~> 1.2.3"}: false, {"1.0.0", ">= 1.0"}: true, {"0.9.0", ">= 1.0"}: false, {"1.0.0", "< 1.0"}: false,
		{"1.0.0", "<= 1.0"}: true, {"1.0.1", "> 1.0"}: true, {"", "= 1.0"}: false, {"1.0", "!= 1.0"}: false,
	} {
		if got := meets(c[0], c[1]); got != want {
			t.Errorf("meets(%q, %q) = %v", c[0], c[1], got)
		}
	}
}

// chefRepoOf makes a chef-repo of files, by path, with a cookbook s whose
// default recipe is recipe and a node per JSON in nodes, by name.
func chefRepoOf(t *testing.T, recipe string, files map[string]string, nodes map[string]string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	all := map[string]string{"cookbooks/s/metadata.rb": "name 's'\nversion '1.0.0'\n", "cookbooks/s/recipes/default.rb": recipe,
		"cookbooks/s/attributes/default.rb": "default['s']['v'] = 'cookbook'\n"}
	for p, s := range files {
		all[p] = s
	}
	for n, s := range nodes {
		all["nodes/"+n+".json"] = s
	}
	for p, s := range all {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, p), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir, filepath.Join(dir, "nodes")
}

// Each thing in a chef-repo the converter can't take exactly stays for
// review, or is an error where chef-client fails or the input isn't
// what it claims, and no secret is shown or written.
func TestRepoReview(t *testing.T) {
	const fileV = "file '/v' do\n  content node['s']['v']\nend\n"
	node := func(name, extra string) string {
		return `{"name": "` + name + `", "run_list": ["recipe[s]"]` + extra + `}`
	}
	bagV := func(keys string) string { return "file '/v' do\n  content data_bag_item('b', 'i')" + keys + "\nend\n" }
	bag := func(item string) map[string]string { return map[string]string{"data_bags/b/i.json": item} }
	// An item encrypted in format 0: bare base64 of one AES block.
	const v0 = `{"id": "i", "host": "hunter2Ahunter2Ahunter==\n"}`
	two := func(a, b string) map[string]string {
		return map[string]string{"a": node("a", a), "b": node("b", b)}
	}
	for _, c := range []struct {
		name, recipe string
		files        map[string]string
		nodes        map[string]string
		runList, env string
		want         string // in a reason, or the error
		err          bool
	}{
		{name: "role in Ruby with a call", recipe: fileV, files: map[string]string{"roles/r.rb": "name 'r'\nrun_list 'recipe[s]'\nfoo 'x'\n"},
			runList: "role[r]", want: "roles/r has foo, which the converter doesn't read"},
		{name: "role with Ruby", recipe: fileV, files: map[string]string{"roles/r.rb": "name 'r'\nrun_list \"recipe[#{node['x']}]\"\n"},
			runList: "role[r]", want: "roles/r line 2 calls run_list"},
		{name: "role as JSON and Ruby", recipe: fileV, files: map[string]string{"roles/r.rb": "name 'r'\n", "roles/r.json": "{}"},
			runList: "role[r]", want: "roles/r is both .json and .rb"},
		{name: "role with another name", recipe: fileV, files: map[string]string{"roles/r.json": `{"name": "q"}`},
			runList: "role[r]", want: "roles/r has name"},
		{name: "role with an unknown key", recipe: fileV, files: map[string]string{"roles/r.json": `{"runlist": []}`},
			runList: "role[r]", want: "roles/r has runlist"},
		{name: "role not JSON", recipe: fileV, files: map[string]string{"roles/r.json": `{"run_list": [}`}, runList: "role[r]", want: "roles/r isn't JSON"},
		{name: "environment in Ruby with a call", recipe: fileV, files: map[string]string{"environments/e.rb": "name 'e'\nsystem 'id'\n"},
			runList: "recipe[s]", env: "e", want: "environments/e has system, which the converter doesn't read, or of a kind Chef doesn't take, so no recipe of the run converts"},
		{name: "version in a run list", recipe: fileV, runList: "recipe[s@1.0.0]", want: "which isn't a recipe's name"},
		{name: "not a run list item", recipe: fileV, runList: "role[../x]", want: "which isn't recipe[NAME] or role[NAME]"},
		{name: "missing role", recipe: fileV, runList: "role[x]", want: "the repo has no roles/x, so chef-client fails", err: true},
		{name: "missing environment", recipe: fileV, runList: "recipe[s]", env: "e", want: "the repo has no environments/e, so chef-client fails", err: true},
		{name: "environment name", recipe: fileV, nodes: map[string]string{"a": `{"name": "a", "chef_environment": "../x", "run_list": ["recipe[s]"]}`},
			want: "node a: a name in environments/ isn't one chef-client takes", err: true},
		{name: "missing recipe", recipe: fileV, runList: "recipe[s::x]", want: "Chef can't load the recipe s::x", err: true},
		{name: "Policyfile", recipe: fileV, nodes: map[string]string{"a": node("a", `, "policy_name": "p"`)}, want: "uses a Policyfile"},
		{name: "node name", recipe: fileV, nodes: map[string]string{"a": node("../a", "")}, want: "has no name, or one another node has", err: true},
		{name: "node names alike", recipe: fileV, nodes: map[string]string{"a": node("a", ""), "b": node("A", "")}, want: "one another node has", err: true},
		{name: "node not JSON", recipe: fileV, nodes: map[string]string{"a": `{"name": "a"} {}`}, want: "nodes/a.json has more than one JSON value", err: true},
		{name: "node run list", recipe: fileV, nodes: map[string]string{"a": `{"name": "a", "run_list": "recipe[s]"}`}, want: "has a run_list, normal or automatic of a kind"},
		{name: "secret key", recipe: "file '/v' do\n  content node['s']['password']\nend\n",
			nodes: two(`, "normal": {"s": {"password": "hunter2a"}}`, `, "normal": {"s": {"password": "hunter2b"}}`), want: "looks like it holds a secret"},
		{name: "secret value", recipe: fileV,
			nodes: two(`, "normal": {"s": {"v": "postgres://u:hunter2a@h/db"}}`, `, "normal": {"s": {"v": "postgres://u:hunter2b@h/db"}}`), want: "looks like it holds a secret"},
		{name: "differs in text", recipe: "file '/v' do\n  content \"x#{node['s']['v']}\"\nend\n",
			nodes: two(`, "normal": {"s": {"v": "1"}}`, ""), want: "reads an attribute at line 2 that differs by node, and isn't text, or isn't all of the value"},
		{name: "differs, not text", recipe: fileV, nodes: two(`, "normal": {"s": {"v": 1}}`, ""), want: "isn't text"},
		{name: "fraction", recipe: fileV, nodes: two(`, "normal": {"s": {"v": 1.5}}`, ""), want: "holds a number with a fraction"},
		{name: "differs where a step needs the value", recipe: "execute 'x' do\n  command node['s']['v']\n  creates '/x'\nend\n",
			nodes: two(`, "normal": {"s": {"v": "0700"}}`, `, "normal": {"s": {"v": "0750"}}`), want: "reads node['s']['v'], which differs by node, where host data can't stand in"},
		{name: "differs where a handler needs the value", recipe: "service 'x' do\n  service_name node['s']['v']\n  action [:enable, :start]\nend\n",
			nodes: two(`, "normal": {"s": {"v": "a"}}`, ""), want: "where host data can't stand in"},
		{name: "differs in a name", recipe: "file node['s']['v'] do\n  content 'x'\nend\n",
			nodes: two(`, "normal": {"s": {"v": "/a"}}`, ""), want: "has a name that differs by node"},
		{name: "differs in a template", recipe: "template '/v' do\n  source 't.erb'\nend\n", files: map[string]string{"cookbooks/s/templates/t.erb": "<%= node['s']['v'] %>\n"},
			nodes: two(`, "normal": {"s": {"v": "x"}}`, ""), want: "reads node['s']['v'], which differs by node"},
		{name: "branches on one line", recipe: "case node['s']['v']; when 'x'; file '/x' do; content 'a'; end; else; file '/x' do; content 'a'; mode '0600'; end; end\n",
			nodes: two(`, "normal": {"s": {"v": "x"}}`, ""), want: "compiles to other resources on node b than on node a"},
		{name: "branches on one line, one with a block", recipe: "case node['s']['v']; when 'x'; file '/x' do mode '0644' end; else; file '/x'; end\n",
			nodes: two(`, "normal": {"s": {"v": "x"}}`, ""), want: "compiles to other resources on node b than on node a"},
		{name: "differs in a branch", recipe: "case node['s']['v']\nwhen 'x'\n  file '/x'\nend\nfile '/y'\n",
			nodes: two(`, "normal": {"s": {"v": "x"}}`, ""), want: "compiles to other resources on node b than on node a"},
		{name: "Ohai a node lacks", recipe: "file '/v' do\n  content node['fqdn']\nend\n",
			nodes: two(`, "automatic": {"fqdn": "a.test"}`, ""), want: "Ohai or chef-client sets at the automatic level"},
		{name: "encrypted bag item", recipe: bagV("['p']"), files: bag(`{"p": {"encrypted_data": "hunter2", "iv": "x", "version": 3, "cipher": "aes-256-gcm"}}`),
			runList: "recipe[s]", want: "is encrypted, or chef-vault's"},
		{name: "bag item with an encrypted value", recipe: bagV("['u']"), files: bag(`{"u": "app", "p": {"encrypted_data": "hunter2"}}`),
			runList: "recipe[s]", want: "is encrypted, or chef-vault's"},
		{name: "encrypted value in a list", recipe: bagV("['u']"), files: bag(`{"u": "app", "l": [1, {"x": {"encrypted_data": "hunter2"}}]}`),
			runList: "recipe[s]", want: "is encrypted, or chef-vault's"},
		{name: "chef-vault keys", recipe: bagV("['a']"), files: bag(`{"admins": ["a"], "clients": [], "a": "hunter2"}`),
			runList: "recipe[s]", want: "is encrypted, or chef-vault's"},
		{name: "encrypted_data_bag_item", recipe: "file '/v' do\n  content encrypted_data_bag_item('b', 'i')['p']\nend\n",
			runList: "recipe[s]", want: "reads encrypted_data_bag_item, a local variable or method call"},
		{name: "format 0 encrypted item", recipe: bagV("['host']"), files: bag(v0), runList: "recipe[s]", want: "looks like ciphertext"},
		{name: "format 0 encrypted item in a template", recipe: "template '/v' do\n  source 't.erb'\n  variables(h: data_bag_item('b', 'i')['host'])\nend\n",
			files: map[string]string{"data_bags/b/i.json": v0, "cookbooks/s/templates/t.erb": "<%= @h %>\n"}, runList: "recipe[s]", want: "looks like ciphertext"},
		{name: "format 0 encrypted item through an attribute", recipe: fileV,
			files: map[string]string{"data_bags/b/i.json": v0, "cookbooks/s/attributes/default.rb": "default['s']['v'] = data_bag_item('b', 'i')['host']\n"},
			nodes: two("", ""), want: "looks like ciphertext"},
		{name: "bag name case", recipe: "file '/v' do\n  content data_bag_item('B', 'i')['u']\nend\n", files: bag(`{"u": "x"}`),
			runList: "recipe[s]", want: "isn't in data_bags/"},
		{name: "item name case", recipe: "file '/v' do\n  content data_bag_item('b', 'I')['u']\nend\n", files: bag(`{"u": "x"}`),
			runList: "recipe[s]", want: "isn't in data_bags/"},
		{name: "wrapped item, raw_data not an object", recipe: bagV("['raw_data']"),
			files: bag(`{"json_class": "Chef::DataBagItem", "raw_data": "x"}`), runList: "recipe[s]", want: "has a raw_data that isn't an object"},
		{name: "raw_data without json_class", recipe: bagV("['u']"),
			files: bag(`{"id": "i", "u": "x", "raw_data": {"id": "i", "u": "y"}}`), runList: "recipe[s]", want: "has a raw_data key, which Chef reads as the item itself"},
		{name: "wrapped item, raw_data null", recipe: bagV("['u']"),
			files: bag(`{"json_class": "Chef::DataBagItem", "raw_data": null, "u": "x"}`), runList: "recipe[s]", want: "has a raw_data key"},
		{name: "raw_data in raw_data", recipe: bagV("['u']"),
			files: bag(`{"json_class": "Chef::DataBagItem", "raw_data": {"u": "x", "raw_data": {"u": "y"}}}`), runList: "recipe[s]", want: "has a raw_data key"},
		{name: "bag secret key", recipe: bagV("['password']"), files: bag(`{"password": "hunter2"}`), runList: "recipe[s]", want: "looks like it holds a secret"},
		{name: "bag secret value", recipe: bagV("['url']"), files: bag(`{"url": "postgres://u:hunter2@h/db"}`), runList: "recipe[s]", want: "looks like it holds a secret"},
		{name: "bag secret below", recipe: bagV("['db']"), files: bag(`{"db": {"host": "h", "password": "hunter2"}}`), runList: "recipe[s]", want: "looks like it holds a secret"},
		{name: "secret bag", recipe: "file '/v' do\n  content data_bag_item('passwords', 'i')['root']\nend\n",
			files: map[string]string{"data_bags/passwords/i.json": `{"root": "hunter2"}`}, runList: "recipe[s]", want: "looks like it holds a secret"},
		{name: "bag up", recipe: "file '/v' do\n  content data_bag_item('..', 'x')['y']\nend\n", files: map[string]string{"x.json": `{"y": "z"}`},
			runList: "recipe[s]", want: "names a data bag or item at line 2 that Chef doesn't take"},
		{name: "item up", recipe: "file '/v' do\n  content data_bag_item('b', '../b/i')['u']\nend\n", files: bag(`{"u": "x"}`),
			runList: "recipe[s]", want: "names a data bag or item at line 2 that Chef doesn't take"},
		{name: "bag by attribute no level sets", recipe: "file '/v' do\n  content data_bag_item(node['s']['b'], 'i')['u']\nend\n", files: bag(`{"u": "x"}`),
			runList: "recipe[s]", want: "reads node['s']['b'] at line 2, which no attribute file or recipe of the run sets"},
		{name: "bag by attribute not text", recipe: "file '/v' do\n  content data_bag_item(node['s']['b'], 'i')['u']\nend\n",
			files:   map[string]string{"data_bags/b/i.json": `{"u": "x"}`, "cookbooks/s/attributes/default.rb": "default['s']['b'] = ['b']\n"},
			runList: "recipe[s]", want: "names a data bag or item at line 2 that Chef doesn't take"},
		{name: "missing bag item", recipe: bagV("['u']"), runList: "recipe[s]", want: "reads data_bag_item('b', 'i')['u'] at line 2, which isn't in data_bags/, so Chef fails the run"},
		{name: "whole bag item", recipe: bagV(""), files: bag(`{"u": "x"}`), runList: "recipe[s]", want: "is the whole item"},
		{name: "missing bag key", recipe: bagV("['u']['v']"), files: bag(`{"u": "x"}`), runList: "recipe[s]", want: "which the item doesn't hold"},
		{name: "bag item's chef_type", recipe: bagV("['chef_type']"), files: bag(`{"chef_type": "data_bag_item", "json_class": "Chef::DataBagItem", "data_bag": "b", "u": "x"}`),
			runList: "recipe[s]", want: "reads data_bag_item('b', 'i')['chef_type'] at line 2, which the item doesn't hold"},
		{name: "bag item's json_class", recipe: bagV("['json_class']"), files: bag(`{"chef_type": "data_bag_item", "json_class": "Chef::DataBagItem", "data_bag": "b", "u": "x"}`),
			runList: "recipe[s]", want: "reads data_bag_item('b', 'i')['json_class'] at line 2, which the item doesn't hold"},
		{name: "bag item's data_bag", recipe: bagV("['data_bag']"), files: bag(`{"chef_type": "data_bag_item", "json_class": "Chef::DataBagItem", "data_bag": "b", "u": "x"}`),
			runList: "recipe[s]", want: "reads data_bag_item('b', 'i')['data_bag'] at line 2, which the item doesn't hold"},
		{name: "bag item not JSON", recipe: bagV("['u']"), files: bag(`{"u": "x"`), runList: "recipe[s]", want: "isn't JSON"},
		{name: "bag fraction", recipe: bagV("['u']"), files: bag(`{"u": 1.5}`), runList: "recipe[s]", want: "holds a number with a fraction"},
		{name: "bag list", recipe: "file '/v' do\n  content data_bag('b').first\nend\n", files: bag(`{"u": "x"}`), runList: "recipe[s]", want: "data_bag"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir, nodes := chefRepoOf(t, c.recipe, c.files, c.nodes)
			if c.nodes == nil {
				nodes = ""
			}
			res, err := ConvertRepo(dir, c.runList, nodes, c.env, nil)
			if c.err {
				if err == nil || !strings.Contains(err.Error(), c.want) {
					t.Fatalf("want an error with %q, got %v", c.want, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			all, _ := json.Marshal(res)
			if strings.Contains(string(all), "hunter2") {
				t.Errorf("a secret is in the result: %s", all)
			}
			for _, r := range res.Review {
				if strings.Contains(r.Reason, c.want) {
					return
				}
			}
			t.Errorf("no reason with %q in %+v\n%s", c.want, res.Review, res.HCL)
		})
	}
}

// A node's automatic attributes settle a platform branch every node of
// the circuit takes alike, and an Ohai read, from host data where they
// differ, each with a note to convert again when a host changes.
func TestRepoOhai(t *testing.T) {
	recipe := "if platform_family?('debian')\n  file '/d' do\n    content node['fqdn']\n  end\nelse\n  file '/r' do\n    content 'r'\n  end\nend\nif platform?('rocky')\n  file '/k' do\n    content 'k'\n  end\nend\n"
	auto := func(fqdn, plat string) string {
		return `{"name": "` + fqdn[:1] + `", "run_list": ["recipe[s]"], "automatic": {"fqdn": "` + fqdn + `", "platform_family": "debian", "platform": "` + plat + `"}}`
	}
	dir, nodes := chefRepoOf(t, recipe, nil, map[string]string{"a": auto("a.test", "debian"), "b": auto("b.test", "ubuntu")})
	res, err := ConvertRepo(dir, "", nodes, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	hcl := string(res.HCL)
	// /k's platform differs by node, so it keeps a when.
	for _, want := range []string{`path    = "/d"`, `.values["fqdn"]`, `"a" = "a.test"`, "when = { debian", `path    = "/k"`} {
		if !strings.Contains(hcl, want) {
			t.Errorf("no %q in\n%s", want, hcl)
		}
	}
	if strings.Contains(hcl, `"/r"`) || len(res.Review) > 0 {
		t.Errorf("review %+v\n%s", res.Review, hcl)
	}
	if !strings.Contains(string(res.Files["attributes/hosts/b.yaml"]), `"fqdn": "b.test"`) {
		t.Errorf("%s", res.Files["attributes/hosts/b.yaml"])
	}
	note := false
	for _, n := range res.Notes {
		note = note || n.Task == "circuit s_default, Ohai"
	}
	if !note {
		t.Errorf("no Ohai note in %+v", res.Notes)
	}
}

// One template rendered for two circuits whose nodes take other branches
// in it becomes two .tftpl files, each circuit reading its own.
func TestRepoTemplatesShared(t *testing.T) {
	dir, nodes := chefRepoOf(t, "template '/t' do\n  source 't.erb'\nend\n", map[string]string{
		"cookbooks/s/templates/t.erb":    "<% if node['s']['flag'] == 'yes' %>A<% else %>B<% end %>\n",
		"cookbooks/s/recipes/other.rb":   "",
		"cookbooks/s/attributes/flag.rb": "default['s']['flag'] = 'no'\n",
	}, map[string]string{
		"a": `{"name": "a", "run_list": ["recipe[s]"], "normal": {"s": {"flag": "yes"}}}`,
		"b": `{"name": "b", "run_list": ["recipe[s]", "recipe[s::other]"]}`,
	})
	res, err := ConvertRepo(dir, "", nodes, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	a, b := string(res.Files["templates/s/t.tftpl"]), string(res.Files["templates/s/t_2.tftpl"])
	hcl := string(res.HCL)
	if a != "A\n" || b != "B\n" || !strings.Contains(hcl, `templates/s/t.tftpl"`) || !strings.Contains(hcl, `templates/s/t_2.tftpl"`) {
		t.Errorf("%q %q\n%s", a, b, hcl)
	}
}

// All the nodes' JSON together is bounded too.
func TestRepoNodesCap(t *testing.T) {
	_, nodes := chefRepoOf(t, "", nil, map[string]string{"a": `{"name": "a"}`, "b": `{"name": "b"}`})
	defer func(n int) { maxNodes = n }(maxNodes)
	maxNodes = 20
	if _, err := readNodes(nodes); err == nil || !strings.Contains(err.Error(), "the nodes in "+nodes+" are more than") {
		t.Errorf("%v", err)
	}
}

// TestBagsMatchCinc holds what the converter makes of testdata's plain
// data bag items to what Cinc wrote from them, as bags.cinc.json records
// it: each file step's content and the template's bytes, read in a
// recipe, through a node attribute, in an attribute file and in a
// template's variables; and a missing item, which fails Cinc's run, left
// for review. bags::probe shows what Chef gives where the converter
// reviews instead.
func TestBagsMatchCinc(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "bags.cinc.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rec map[string]struct {
		OK    bool              `json:"ok"`
		Files map[string]string `json:"files"`
	}
	if err := json.Unmarshal(b, &rec); err != nil || len(rec) != 4 {
		t.Fatalf("%v: %d cases", err, len(rec))
	}
	for _, name := range []string{"bags::default", "bagattrs::default"} {
		res, err := ConvertRepo("testdata", "recipe["+name+"]", "", "", nil)
		if err != nil || len(res.Review) > 0 || res.Converted != len(rec[name].Files) || !rec[name].OK {
			t.Fatalf("%s: %v, %d converted, review %+v", name, err, res.Converted, res.Review)
		}
		got := map[string]string{}
		for _, m := range fileValue.FindAllStringSubmatch(string(res.HCL), -1) {
			p, _ := strconv.Unquote(strings.TrimSpace(m[1]))
			if got[filepath.Base(p)], err = strconv.Unquote(m[2]); err != nil {
				t.Fatal(err)
			}
		}
		for p, f := range render(t, res) {
			got[filepath.Base(p)] = f[0]
		}
		if !reflect.DeepEqual(got, rec[name].Files) {
			t.Errorf("%s: converter %q\nCinc %q", name, got, rec[name].Files)
		}
	}
	res, err := ConvertRepo("testdata", "recipe[bags::missing]", "", "", nil)
	if rec["bags::missing"].OK || err != nil || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, "isn't in data_bags/") {
		t.Errorf("Cinc ok %v; converter %v, review %+v", rec["bags::missing"].OK, err, res.Review)
	}
	probe := rec["bags::probe"].Files
	for k, want := range map[string]string{
		"encrypted": "raised ArgumentError", "by_id": "raised Net::HTTPClientException",
		"up_bag": "raised Chef::Exceptions::InvalidDataBagName", "up_item": "raised Chef::Exceptions::InvalidDataBagItemID",
		"missing_key": "nil", "raw_data_class": "ChefUtils::Mash",
	} {
		if probe[k] != want {
			t.Errorf("probe %s: Cinc %q, want %q", k, probe[k], want)
		}
	}
	// Without a secret, Chef gives an item with a plain value its ciphertext.
	if !strings.Contains(probe["mixed"], "encrypted_data") {
		t.Errorf("probe mixed: %q", probe["mixed"])
	}
}

// An attribute file that reads a data bag named by a node attribute,
// which differs by node, gives each node its own item's value, as host
// data.
func TestBagHostData(t *testing.T) {
	dir, nodes := chefRepoOf(t, "file '/v' do\n  content node['s']['v']\nend\n", map[string]string{
		"cookbooks/s/attributes/default.rb": "default['s']['v'] = data_bag_item(node['s']['b'], 'i')['u']\n",
		"data_bags/b1/i.json":               `{"u": "x1"}`, "data_bags/b2/i.json": `{"u": "x2"}`,
	}, map[string]string{
		"a": `{"name": "a", "run_list": ["recipe[s]"], "normal": {"s": {"b": "b1"}}}`,
		"b": `{"name": "b", "run_list": ["recipe[s]"], "normal": {"s": {"b": "b2"}}}`,
	})
	res, err := ConvertRepo(dir, "", nodes, "", nil)
	if err != nil || len(res.Review) > 0 || !strings.Contains(string(res.HCL), "provider::conn3x::hostdata") {
		t.Fatalf("%v, review %+v\n%s", err, res.Review, res.HCL)
	}
	for host, want := range map[string]string{"a": "x1", "b": "x2"} {
		if got := string(res.Files["attributes/hosts/"+host+".yaml"]); got != "\"s\":\n  \"v\": \""+want+"\"\n" {
			t.Errorf("%s: %q", host, got)
		}
	}
}

// A hex digest isn't ciphertext.
func TestBagPlainValues(t *testing.T) {
	sum := strings.Repeat("e3b0c442", 8)
	for name, tc := range map[string]struct{ item, keys, want string }{
		"sha256": {`{"url": "http://x/y", "checksum": "` + sum + `"}`, "['url']", "http://x/y"},
		"sha512": {`{"url": "http://x/y", "checksum": "` + sum + sum + `"}`, "['checksum']", sum + sum},
	} {
		t.Run(name, func(t *testing.T) {
			dir, _ := chefRepoOf(t, "file '/v' do\n  content data_bag_item('b', 'i')"+tc.keys+"\nend\n",
				map[string]string{"data_bags/b/i.json": tc.item}, nil)
			res, err := ConvertRepo(dir, "recipe[s]", "", "", nil)
			if err != nil || len(res.Review) > 0 {
				t.Fatalf("%v, review %+v", err, res.Review)
			}
			if !strings.Contains(string(res.HCL), "content = \""+tc.want+"\"") {
				t.Errorf("want content %q in\n%s", tc.want, res.HCL)
			}
		})
	}
}

// An item is read once a conversion, and each read gets a copy of it, so
// an attribute set from one and then changed leaves the item as it is.
func TestBagReadCopies(t *testing.T) {
	read := "file '/%s' do\n  content data_bag_item('b', 'i')['h']['k']\nend\n"
	dir, _ := chefRepoOf(t, fmt.Sprintf(read, "a")+"node.default['s']['h'] = data_bag_item('b', 'i')['h']\nnode.default['s']['h']['k'] = 'changed'\n"+
		fmt.Sprintf(read, "b")+"file '/c' do\n  content node['s']['h']['k']\nend\n", map[string]string{"data_bags/b/i.json": `{"h": {"k": "v"}}`}, nil)
	res, err := ConvertRepo(dir, "recipe[s]", "", "", nil)
	if err != nil || len(res.Review) > 0 {
		t.Fatalf("%v, review %+v", err, res.Review)
	}
	if got := strings.Count(string(res.HCL), `content = "v"`); got != 2 || !strings.Contains(string(res.HCL), `content = "changed"`) {
		t.Errorf("want two reads of v and one of changed in\n%s", res.HCL)
	}
}

// A hash read from a node and passed to a template is a Mash there, so
// a symbol key reads it as its text does.
func TestTemplateMashKey(t *testing.T) {
	dir, _ := chefRepoOf(t, "template '/v' do\n  source 't.erb'\n  variables(h: node['s']['h'])\nend\n", map[string]string{
		"cookbooks/s/attributes/default.rb": "default['s']['h'] = { 'k' => 'v' }\n", "cookbooks/s/templates/t.erb": "<%= @h[:k] %>\n",
	}, nil)
	res, err := ConvertRepo(dir, "recipe[s]", "", "", nil)
	if err != nil || len(res.Review) > 0 {
		t.Fatalf("%v, review %+v", err, res.Review)
	}
	if got := render(t, res)["/v"][0]; got != "v\n" {
		t.Errorf("rendered %q", got)
	}
}

// The other nodes' runs keep only what the first node's templates read
// of their attributes: each kind of read in a tag, a printed symbol path,
// an if's ==, an elsif, an unless and an each, still finds a node whose
// value differs, and none finds one where the nodes agree.
func TestPeerTemplateReads(t *testing.T) {
	tmpl := "<%= node[:s][:k] %>\n<% if node['s']['f'] == 'no' %>\na\n<% elsif node['s']['g'] %>\nb\n<% end %>\n" +
		"<% unless node['s']['u'] %>\nc\n<% end %>\n<% node['s']['l'].each do |i| %>\n<%= i %>\n<% end %>\n"
	attrs := "default['s']['k'] = 'k'\ndefault['s']['f'] = 'yes'\ndefault['s']['g'] = true\ndefault['s']['u'] = false\ndefault['s']['l'] = ['x']\n"
	node := func(n, normal string) string {
		return `{"name": "` + n + `", "run_list": ["recipe[s]"], "normal": {"s": {` + normal + `}}}`
	}
	for _, c := range []struct{ normal, want string }{
		{"", ""},
		{`"k": "j"`, "reads node['s']['k'], which differs by node"},
		{`"f": "maybe"`, "reads node['s']['f'], which differs by node"},
		{`"g": false`, "reads node['s']['g'], which differs by node"},
		{`"u": true`, "reads node['s']['u'], which differs by node"},
		{`"l": ["y"]`, "reads node['s']['l'], which differs by node"},
	} {
		t.Run(c.normal, func(t *testing.T) {
			dir, nodes := chefRepoOf(t, "template '/t' do\n  source 't.erb'\nend\n",
				map[string]string{"cookbooks/s/templates/t.erb": tmpl, "cookbooks/s/attributes/default.rb": attrs},
				map[string]string{"a": node("a", ""), "b": node("b", ""), "c": node("c", c.normal)})
			res, err := ConvertRepo(dir, "", nodes, "", nil)
			if err != nil {
				t.Fatal(err)
			}
			if c.want == "" {
				if res.Converted != 1 || len(res.Review) != 0 || string(res.Files["templates/s/t.tftpl"]) != "${node_s_k}\nb\nc\n%{ for i in node_s_l ~}\n${i}\n%{ endfor }" {
					t.Fatalf("converted %d, review %+v, files %q", res.Converted, res.Review, res.Files)
				}
				return
			}
			if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, c.want) {
				t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
			}
		})
	}
	// Two paths a join of their keys would make one: node c's a.b differs.
	dir, nodes := chefRepoOf(t, "template '/t' do\n  source 't.erb'\nend\n",
		map[string]string{"cookbooks/s/templates/t.erb": "v=<%= node['a']['b'] %>\nw=<%= node['a\x00b'] %>\n"},
		map[string]string{"a": `{"name": "a", "run_list": ["recipe[s]"], "normal": {"a": {"b": "same"}, "a\u0000b": "same"}}`,
			"c": `{"name": "c", "run_list": ["recipe[s]"], "normal": {"a": {"b": "DIFF"}, "a\u0000b": "same"}}`})
	res, err := ConvertRepo(dir, "", nodes, "", nil)
	if err != nil || res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, "reads node['a']['b'], which differs by node") {
		t.Fatalf("%v, converted %d, review %+v", err, res.Converted, res.Review)
	}
}

// A template read another node's run didn't keep goes to review, never
// to the first node's value, even nil, which a read that found nothing
// would give too.
func TestPeerReadNotKept(t *testing.T) {
	c := newConv(nil)
	c.attr.lv[0] = map[string]any{"s": map[string]any{"v": nil}}
	c.peers = []*conv{{peer: true, reads: map[string]peerRead{}}}
	tm := &erbTmpl{c: c, vars: map[string]ruby.Value{}, pass: map[string]cty.Value{}}
	if _, why := tm.Print("node['s']['v']", true); why != "reads node['s']['v'], which differs by node" {
		t.Fatalf("%q", why)
	}
}

// phCount counts as strings.Count does over the pieces joined, with
// placeholders and their pieces across and inside the files, which it
// doesn't join.
func TestPhCount(t *testing.T) {
	ph := phPrefix + "12X"
	frags := []string{phPrefix, ph, ph[:3], ph[3:], ph[:len(ph)-1], "X", "2X", "12", "C", "C3XATTR", "a", "", "P1", ph + ph[:5]}
	r := rand.New(rand.NewPCG(3, 4))
	piece := func() string {
		var b strings.Builder
		for range r.IntN(6) {
			b.WriteString(frags[r.IntN(len(frags))])
		}
		return b.String()
	}
	c := &conv{}
	for range 20000 {
		var text, tail []string
		var files [][]byte
		for range r.IntN(3) {
			text = append(text, piece())
		}
		for range r.IntN(3) {
			files = append(files, []byte(piece()))
		}
		for range r.IntN(3) {
			tail = append(tail, piece())
		}
		all := strings.Join(text, "")
		for _, f := range files {
			all += string(f)
		}
		all += strings.Join(tail, "")
		if got, want := c.phCount(ph, text, files, tail), strings.Count(all, ph); got != want {
			t.Fatalf("%q %q %q: %d, want %d", text, files, tail, got, want)
		}
	}
}

// chef-client sets policy_revision only under a policy, so with a run
// list or nodes a cookbook's own policy_revision converts, as any
// attribute does.
func TestRepoPolicyRevision(t *testing.T) {
	recipe := "file '/v' do\n  content node['policy_revision']\nend\n"
	files := map[string]string{"cookbooks/s/attributes/default.rb": "default['policy_revision'] = 'cookbook'\n"}
	dir, nodes := chefRepoOf(t, recipe, files, map[string]string{"a": `{"name": "a", "run_list": ["recipe[s]"], "automatic": {"fqdn": "a.test"}}`})
	for _, c := range []struct{ name, runList, nodes string }{{"run list", "recipe[s]", ""}, {"nodes", "", nodes}} {
		t.Run(c.name, func(t *testing.T) {
			res, err := ConvertRepo(dir, c.runList, c.nodes, "", nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Review) > 0 || !strings.Contains(string(res.HCL), `"cookbook"`) {
				t.Errorf("review %+v\n%s", res.Review, res.HCL)
			}
		})
	}
}
