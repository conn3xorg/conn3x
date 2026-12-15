// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package chef

import (
	"strings"
	"testing"
)

// TestLoopsRunBudget bounds what loops make across the whole run, not
// one file: recipes that each stay under the cap, and attribute sets,
// count together, before any loop is expanded.
func TestLoopsRunBudget(t *testing.T) {
	defer func(n int) { maxResources = n }(maxResources)
	maxResources = 10
	loop := "%w(a b c d e f).each do |p|\n  package p\nend\n"
	for _, c := range []struct {
		name  string
		files map[string]string
		ok    bool
	}{
		{"one file", map[string]string{"recipes/default.rb": loop}, true},
		{"includes", map[string]string{"recipes/default.rb": "include_recipe 'a::b'\ninclude_recipe 'a::c'\n", "recipes/b.rb": loop, "recipes/c.rb": loop}, false},
		{"sets", map[string]string{"recipes/default.rb": "%w(a b c d e f).each do |x|\n  node.normal['k'] = x\n  node.normal['j'] = x\nend\n"}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, err := cookbook(t, c.files)
			if err != nil {
				t.Fatal(err)
			}
			over := len(res.Review) == 1 && strings.Contains(res.Review[0].Reason, "brings the run to more than 10 resources and attribute sets")
			if c.ok == (len(res.Review) > 0) || !c.ok && (!over || res.Converted != 0) {
				t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
			}
		})
	}
}
