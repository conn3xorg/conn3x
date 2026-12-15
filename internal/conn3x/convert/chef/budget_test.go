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

// The nodes of a chef-repo spend from one budget: each node's run is
// under it, all of them together aren't, and the circuit of the node
// that spends past it is left for review.
func TestLoopsRepoBudget(t *testing.T) {
	defer func(n, b int) { maxResources, maxBytes = n, b }(maxResources, maxBytes)
	maxResources, maxBytes = 10, 300
	run := func(r string) string {
		return `{"name": "` + r + `", "run_list": ["recipe[s]", "recipe[s::` + r + `]"]}`
	}
	dir, nodes := chefRepoOf(t, "%w(a b c d e f).each do |p|\n  package p\nend\n",
		map[string]string{"cookbooks/s/recipes/x.rb": "package 'x'\n", "cookbooks/s/recipes/y.rb": "package 'y'\n"},
		map[string]string{"x": run("x"), "y": run("y")})
	res, err := ConvertRepo(dir, "", nodes, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Converted != 7 || len(res.Review) != 2 || !strings.Contains(res.Review[0].Reason, overBudget) || !strings.Contains(res.Review[1].Reason, overBudget) {
		t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
	}
	// Nodes sharing a run list each compile it, so they spend together
	// too, and the circuit they share is left for review.
	dir, nodes = chefRepoOf(t, "%w(a b c d e f).each do |p|\n  package p\nend\n", nil,
		map[string]string{"x": `{"name": "x", "run_list": ["recipe[s]"]}`, "y": `{"name": "y", "run_list": ["recipe[s]"]}`})
	if res, err = ConvertRepo(dir, "", nodes, "", nil); err != nil {
		t.Fatal(err)
	}
	if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, overBudget) {
		t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
	}
}
