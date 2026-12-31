// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

// TestOrderMatchesOpenVox holds the converter's sort to the order OpenVox
// applies each class of testdata/order in, which puppet.gen.sh records in
// order.openvox.json: unrelated resources in the order they're declared,
// include and contain, arrows each way, defined types, autorequires and a
// cycle. For order::failure it checks the resources OpenVox skips are the
// ones after the failed exec in the graph, and that the circuit says it
// stops where Puppet carries on.
func TestOrderMatchesOpenVox(t *testing.T) {
	b, err := os.ReadFile("testdata/order.openvox.json")
	if err != nil {
		t.Fatal(err)
	}
	var want map[string]struct {
		Order   []string `json:"order"`
		Skipped []string `json:"skipped"`
		Cycle   string   `json:"cycle"`
	}
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	if len(want) < 9 {
		t.Fatalf("OpenVox recorded %d classes", len(want))
	}
	for class, w := range want {
		t.Run(class, func(t *testing.T) {
			c, err := compileClass("testdata/order", class, "", nil)
			if err != nil {
				t.Fatal(err)
			}
			defer c.root.Close()
			if w.Cycle != "" {
				if !strings.Contains(c.failed, w.Cycle) {
					t.Errorf("got %q, want the cycle %s", c.failed, w.Cycle)
				}
				return
			}
			if c.failed != "" {
				t.Fatalf("refused the catalog: %s", c.failed)
			}
			var got []string
			for _, r := range c.sorted {
				got = append(got, r.ref())
			}
			if !slices.Equal(got, w.Order) {
				t.Errorf("order:\ngot  %v\nwant %v", got, w.Order)
			}
			if w.Skipped == nil {
				return
			}
			after := map[*resource]bool{}
			var walk func(int)
			walk = func(n int) {
				for _, o := range c.nodes[n].out {
					if r := c.nodes[o].res; r != nil && !after[r] {
						after[r] = true
					}
					walk(o)
				}
			}
			walk(c.index[refKey("exec", "fails")].node)
			var skipped []string
			for _, r := range c.sorted {
				if after[r] {
					skipped = append(skipped, r.ref())
				}
			}
			if !slices.Equal(skipped, w.Skipped) {
				t.Errorf("after the failed exec: got %v, OpenVox skipped %v", skipped, w.Skipped)
			}
			c.write(class)
			if !strings.Contains(string(c.res.HCL), FailNote) {
				t.Errorf("the circuit doesn't say it stops at a failed step:\n%s", c.res.HCL)
			}
		})
	}
}
