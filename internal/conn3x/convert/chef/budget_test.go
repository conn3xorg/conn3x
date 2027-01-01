// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package chef

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const overBudget = "brings what the loops of the run make to more than 10 resources and attribute sets, or 300 bytes"

// TestLoopsRunBudget bounds what loops make across the whole run, not
// one file: recipes that each stay under the caps, attribute sets, and
// the bytes of what they hold, count together, before any loop is
// expanded; a run with no loops isn't counted.
func TestLoopsRunBudget(t *testing.T) {
	defer func(n, b int) { maxResources, maxBytes = n, b }(maxResources, maxBytes)
	maxResources, maxBytes = 10, 300
	loop := "%w(a b c d e f).each do |p|\n  package p\nend\n"
	for _, c := range []struct {
		name  string
		files map[string]string
		ok    bool
	}{
		{"one file", map[string]string{"recipes/default.rb": loop}, true},
		// A normal-level set makes the converter compile the run twice; each
		// pass spends anew.
		{"two passes", map[string]string{"recipes/default.rb": loop + "node.normal['z'] = 'v'\n"}, true},
		{"no loops", map[string]string{"recipes/default.rb": strings.Repeat("package 'a'\n", 12)}, true},
		{"includes", map[string]string{"recipes/default.rb": "include_recipe 'a::b'\ninclude_recipe 'a::c'\n", "recipes/b.rb": loop, "recipes/c.rb": loop}, false},
		{"sets", map[string]string{"recipes/default.rb": "%w(a b c d e f).each do |x|\n  node.normal['k'] = x\n  node.normal['j'] = x\nend\n"}, false},
		{"bytes", map[string]string{"recipes/default.rb": "%w(a b c d).each do |x|\n  file \"/#{x}\" do\n    content '" + strings.Repeat("y", 100) + "'\n  end\nend\n"}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, err := cookbook(t, c.files)
			if err != nil {
				t.Fatal(err)
			}
			over := len(res.Review) == 1 && strings.Contains(res.Review[0].Reason, overBudget)
			if c.ok == (len(res.Review) > 0) || !c.ok && (!over || res.Converted != 0) {
				t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
			}
		})
	}
}

// The nodes of a chef-repo spend from one budget, each distinct list of
// recipes once, however many nodes share it; a recipe with no loops is
// never left for review for it.
func TestLoopsRepoBudget(t *testing.T) {
	defer func(n, b int) { maxResources, maxBytes = n, b }(maxResources, maxBytes)
	maxResources, maxBytes = 10, 300
	loop := func(n int) string {
		return "%w(" + strings.Repeat("a ", n) + ").each do |p|\n  package \"#{p}\"\nend\n"
	}
	node := func(n, list string) string { return `{"name": "` + n + `", "run_list": [` + list + `]}` }
	for _, c := range []struct {
		name      string
		recipe    string
		nodes     map[string]string
		converted int
		review    int
	}{
		// Each run is under the cap, and the two lists together aren't.
		{"two lists", loop(6), map[string]string{"x": node("x", `"recipe[s]", "recipe[s::x]"`), "y": node("y", `"recipe[s]", "recipe[s::y]"`)}, 7, 1},
		{"one list", loop(6), map[string]string{"x": node("x", `"recipe[s]"`), "y": node("y", `"recipe[s]"`), "z": node("z", `"recipe[s]"`)}, 6, 0},
		// Its reason is given once, not once for each node.
		{"one list over", loop(12), map[string]string{"x": node("x", `"recipe[s]"`), "y": node("y", `"recipe[s]"`), "z": node("z", `"recipe[s]"`)}, 0, 1},
		{"plain after over", loop(12), map[string]string{"a": node("a", `"recipe[s::x]"`), "b": node("b", `"recipe[s]"`), "c": node("c", `"recipe[s::y]"`)}, 2, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir, nodes := chefRepoOf(t, c.recipe, map[string]string{"cookbooks/s/recipes/x.rb": "package 'x'\n", "cookbooks/s/recipes/y.rb": "package 'y'\n"}, c.nodes)
			res, err := ConvertRepo(dir, "", nodes, "", nil)
			if err != nil {
				t.Fatal(err)
			}
			over := true
			for _, r := range res.Review {
				over = over && strings.Contains(r.Reason, overBudget)
			}
			if res.Converted != c.converted || len(res.Review) != c.review || !over {
				t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
			}
		})
	}
}

// A file left for review whole spends nothing of the budget: its loops
// are never expanded.
func TestLoopsBudgetReviewedFile(t *testing.T) {
	defer func(n, b int) { maxResources, maxBytes = n, b }(maxResources, maxBytes)
	maxResources, maxBytes = 10, 300
	node := func(n, list string) string { return `{"name": "` + n + `", "run_list": [` + list + `]}` }
	dir, nodes := chefRepoOf(t, "%w(a b c d e f).each do |p|\n  package p\nend\n",
		map[string]string{"cookbooks/s/recipes/x.rb": "%w(a b c d e f g h).each do |p|\n  package p\nend\nc3x_nothing 'q'\n"},
		map[string]string{"a": node("a", `"recipe[s::x]"`), "b": node("b", `"recipe[s]"`)})
	res, err := ConvertRepo(dir, "", nodes, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Converted != 6 || len(res.Review) != 1 || strings.Contains(res.Review[0].Reason, overBudget) {
		t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
	}
}

const (
	overHeld  = "brings what the resources of the run hold to more than 10 resources, or 300 bytes once their attribute reads are settled"
	overFleet = "brings what the resources of the runs of nodes that share a run list with another hold to more than 40 resources, or 1200 bytes"
)

// lowHeld lowers the budgets for what resources hold for a test.
func lowHeld(t *testing.T) {
	a, b, c, d := maxHeld, maxHeldBytes, maxFleet, maxFleetBytes
	t.Cleanup(func() { maxHeld, maxHeldBytes, maxFleet, maxFleetBytes = a, b, c, d })
	maxHeld, maxHeldBytes, maxFleet, maxFleetBytes = 10, 300, 40, 1200
}

// TestHeldBudget bounds what the resources of a run hold, loops or not:
// how many, the bytes of the values they read, the text "#{}" builds,
// each source read under each name, and each template's source again
// for each distinct render of it, by its variables.
func TestHeldBudget(t *testing.T) {
	lowHeld(t)
	big := map[string]string{"attributes/default.rb": "default['big'] = '" + strings.Repeat("x", 100) + "'\n"}
	files := func(n int) string {
		s := ""
		for i := range n {
			s += fmt.Sprintf("file '/f%d' do\n  content node['big']\nend\n", i)
		}
		return s
	}
	tmpl := map[string]string{"templates/t.erb": strings.Repeat("t", 100)}
	src := map[string]string{"files/a.txt": strings.Repeat("f", 200), "files/b.txt": strings.Repeat("f", 200)}
	cf := func(names ...string) string {
		s := ""
		for i, n := range names {
			s += fmt.Sprintf("cookbook_file '/f%d' do\n  source '%s'\nend\n", i, n)
		}
		return s
	}
	for _, c := range []struct {
		name  string
		extra map[string]string
		rb    string
		ok    bool
	}{
		{"under", big, files(2), true},
		{"bytes", big, files(4), false},
		{"count", nil, strings.Repeat("package 'a'\n", 11), false},
		// Built in an attribute no resource holds.
		{"text", big, "node.default['k'] = \"#{node['big']}#{node['big']}#{node['big']}#{node['big']}\"\npackage 'a'\n", false},
		{"one template", tmpl, "template '/t' do\n  source 't.erb'\nend\n", true},
		// One render, shared, though on other lines.
		{"one render", tmpl, "template '/t' do\n  source 't.erb'\n  variables(a: 1)\nend\ntemplate '/u' do\n  source 't.erb'\n  variables(a: 1)\nend\n", true},
		{"two renders", tmpl, "template '/t' do\n  source 't.erb'\n  variables(a: 1)\nend\ntemplate '/u' do\n  source 't.erb'\n  variables(a: 2)\nend\n", false},
		{"one source", src, cf("a.txt", "a.txt"), true},
		{"two sources", src, cf("a.txt", "b.txt"), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			fs := map[string]string{"recipes/default.rb": c.rb}
			for k, v := range c.extra {
				fs[k] = v
			}
			res, err := cookbook(t, fs)
			if err != nil {
				t.Fatal(err)
			}
			over := len(res.Review) == 1 && strings.Contains(res.Review[0].Reason, overHeld)
			if c.ok != (res.Converted > 0 && !over) || !c.ok && (!over || res.Converted != 0) {
				t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
			}
		})
	}
}

// No source is read once the run holds more than the budget, whether
// the resource that reads it spent it or one before it did.
func TestHeldBudgetReadsNothing(t *testing.T) {
	lowHeld(t)
	for name, rb := range map[string]string{
		// Spent in an if, whose walk ends there, but not the recipe's.
		"spent before": "if platform?('debian')\n" + strings.Repeat("  package 'a'\n", 11) + "end\ntemplate '/t' do\n  source 't.erb'\nend\n",
		"spent by it":  "template '/t' do\n  source 't.erb'\n  variables(x: \"#{node['big']}#{node['big']}#{node['big']}#{node['big']}\")\nend\n",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for p, s := range map[string]string{"metadata.rb": "name 'a'\n", "recipes/default.rb": rb, "templates/t.erb": "t",
				"attributes/default.rb": "default['x'] = true\ndefault['big'] = '" + strings.Repeat("x", 100) + "'\n"} {
				if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, p), []byte(s), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			c, err := convertRun(dir, "", nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(c.srcs) != 0 || c.res.Converted != 0 {
				t.Fatalf("read %v, converted %d", c.srcs, c.res.Converted)
			}
		})
	}
}

// A source found only through the filesystem's case isn't Chef's on
// Linux, nor a second file to read.
func TestSourceExactName(t *testing.T) {
	res, err := cookbook(t, map[string]string{"recipes/default.rb": "cookbook_file '/f' do\n  source 'A.txt'\nend\n", "files/a.txt": "a"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Converted != 0 || len(res.Review) != 1 {
		t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
	}
}

// The first node of each run list of a chef-repo spends from one budget
// for what the resources of the runs whose steps are made hold, and the
// other nodes from one of their own, which a fleet of ordinary runs stays
// within; past either, the run list goes to review.
func TestHeldRepoBudget(t *testing.T) {
	lowHeld(t)
	nodes := func(n int, list string) map[string]string {
		m := map[string]string{}
		for i := range n {
			k := fmt.Sprintf("n%02d", i)
			m[k] = `{"name": "` + k + `", "run_list": [` + list + `]}`
		}
		return m
	}
	pkgs := func(n int) string { return strings.Repeat("package 'a'\n", n) }
	for _, c := range []struct {
		name, recipe string
		nodes        map[string]string
		converted    int
		why          string
	}{
		// Each run's resources at the cap, and many nodes.
		{"many resources", pkgs(10), nodes(5, `"recipe[s]"`), 10, ""},
		{"many nodes", pkgs(3), nodes(14, `"recipe[s]"`), 3, ""},
		{"fleet over", pkgs(10), nodes(6, `"recipe[s]"`), 0, overFleet},
		{"lists over", pkgs(6), map[string]string{"a": nodes(1, `"recipe[s]"`)["n00"], "b": strings.Replace(nodes(1, `"recipe[s]", "recipe[s::x]"`)["n00"], "n00", "n01", 2)}, 6, overHeld},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir, nd := chefRepoOf(t, c.recipe, map[string]string{"cookbooks/s/recipes/x.rb": "package 'x'\n"}, c.nodes)
			res, err := ConvertRepo(dir, "", nd, "", nil)
			if err != nil {
				t.Fatal(err)
			}
			ok := res.Converted == c.converted && (c.why == "") == (len(res.Review) == 0)
			for _, r := range res.Review {
				ok = ok && strings.Contains(r.Reason, c.why)
			}
			if !ok {
				t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
			}
		})
	}
}

// A template's source is charged to the one run of a run list's nodes
// that renders it.
func TestHeldRepoTemplate(t *testing.T) {
	lowHeld(t)
	maxFleetBytes = 300
	node := func(n string) string { return `{"name": "` + n + `", "run_list": ["recipe[s]"]}` }
	dir, nodes := chefRepoOf(t, "template '/t' do\n  source 't.erb'\nend\n", map[string]string{"cookbooks/s/templates/t.erb": strings.Repeat("t", 100)},
		map[string]string{"x": node("x"), "y": node("y"), "z": node("z")})
	res, err := ConvertRepo(dir, "", nodes, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Converted != 1 || len(res.Review) != 0 {
		t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
	}
}

// Nothing of a run is read once it holds more than the budget: not an
// include_recipe after the if that spent it, nor, once earlier run
// lists spent it, any cookbook of a later one, either of which would
// fail the conversion here.
func TestHeldBudgetStopsReading(t *testing.T) {
	lowHeld(t)
	pkgs := strings.Repeat("package 'a'\n", 11)
	res, err := cookbook(t, map[string]string{"recipes/default.rb": "if platform?('debian')\n" + pkgs + "end\ninclude_recipe 'zz::x'\n"})
	if err != nil || res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, overHeld) {
		t.Fatalf("%v, converted %d, review %+v", err, res.Converted, res.Review)
	}
	dir, nodes := chefRepoOf(t, pkgs, map[string]string{"cookbooks/u/metadata.rb": "name 'u'\ndepends 'zz'\n", "cookbooks/u/recipes/default.rb": "package 'u'\n"},
		map[string]string{"a": `{"name": "a", "run_list": ["recipe[s]"]}`, "b": `{"name": "b", "run_list": ["recipe[u]"]}`})
	res, err = ConvertRepo(dir, "", nodes, "", nil)
	if err != nil || res.Converted != 0 || len(res.Review) != 2 {
		t.Fatalf("%v, converted %d, review %+v", err, res.Converted, res.Review)
	}
	for _, r := range res.Review {
		if !strings.Contains(r.Reason, overHeld) {
			t.Errorf("review %+v", r)
		}
	}
}
