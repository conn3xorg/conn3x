// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package chef

import (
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

const overHeld = "brings what the resources of the run hold to more than 10 resources, or 300 bytes once their attribute reads are settled"

// TestHeldBudget bounds what the resources of a run hold, loops or not:
// how many, the bytes of the values they read, the text "#{}" builds,
// and each template's source, once for each resource that renders it.
func TestHeldBudget(t *testing.T) {
	defer func(n, b int) { maxHeld, maxHeldBytes = n, b }(maxHeld, maxHeldBytes)
	maxHeld, maxHeldBytes = 10, 300
	big := map[string]string{"attributes/default.rb": "default['big'] = '" + strings.Repeat("x", 100) + "'\n"}
	files := func(n int) string {
		return strings.Repeat("file '/f' do\n  content node['big']\nend\n", n)
	}
	tmpl := map[string]string{"templates/t.erb": strings.Repeat("t", 200)}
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
		{"templates", tmpl, "template '/t' do\n  source 't.erb'\nend\ntemplate '/u' do\n  source 't.erb'\nend\n", false},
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

// Every node of a chef-repo is charged for what its run's resources hold,
// nodes that share a run list too, and once it's spent no later run
// converts.
func TestHeldRepoBudget(t *testing.T) {
	defer func(n, b int) { maxHeld, maxHeldBytes = n, b }(maxHeld, maxHeldBytes)
	maxHeld, maxHeldBytes = 10, 300
	node := func(n, list string) string { return `{"name": "` + n + `", "run_list": [` + list + `]}` }
	recipe := strings.Repeat("package 'a'\n", 4)
	for _, c := range []struct {
		name      string
		nodes     map[string]string
		converted int
		review    int
	}{
		{"two nodes", map[string]string{"x": node("x", `"recipe[s]"`), "y": node("y", `"recipe[s]"`)}, 4, 0},
		{"three nodes", map[string]string{"x": node("x", `"recipe[s]"`), "y": node("y", `"recipe[s]"`), "z": node("z", `"recipe[s]"`)}, 0, 1},
		{"later list", map[string]string{"a": node("a", `"recipe[s]"`), "b": node("b", `"recipe[s]"`), "c": node("c", `"recipe[s]", "recipe[s::x]"`)}, 4, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir, nodes := chefRepoOf(t, recipe, map[string]string{"cookbooks/s/recipes/x.rb": "package 'x'\n"}, c.nodes)
			res, err := ConvertRepo(dir, "", nodes, "", nil)
			if err != nil {
				t.Fatal(err)
			}
			over := true
			for _, r := range res.Review {
				over = over && strings.Contains(r.Reason, overHeld)
			}
			if res.Converted != c.converted || len(res.Review) != c.review || !over {
				t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
			}
		})
	}
}

// A template's source is charged to the one run of a run list's nodes
// that renders it.
func TestHeldRepoTemplate(t *testing.T) {
	defer func(n, b int) { maxHeld, maxHeldBytes = n, b }(maxHeld, maxHeldBytes)
	maxHeld, maxHeldBytes = 10, 300
	node := func(n string) string { return `{"name": "` + n + `", "run_list": ["recipe[s]"]}` }
	dir, nodes := chefRepoOf(t, "template '/t' do\n  source 't.erb'\nend\n", map[string]string{"cookbooks/s/templates/t.erb": strings.Repeat("t", 200)},
		map[string]string{"x": node("x"), "y": node("y")})
	res, err := ConvertRepo(dir, "", nodes, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Converted != 1 || len(res.Review) != 0 {
		t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
	}
}
