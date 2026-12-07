// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package salt

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
)

// Salt applied each requisites SLS twice, and salt.gen.py recorded which
// states ran, failed and changed, in Salt's order, into
// requisites.salt.json. The converted steps come in that order, a prereq
// runs where Salt ran its state (where what it's before changed), a rescue
// where Salt ran the onfail state (where a step it watches failed by
// itself), and the steps write what Salt wrote, use's copies included.
func TestRequisitesMatchSalt(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "requisites.salt.json"))
	if err != nil {
		t.Fatal(err)
	}
	var want map[string]struct {
		Applies [][][5]any
		Files   map[string][3]string
	}
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	if len(want) != 4 {
		t.Fatalf("records for %d SLS files, want 4", len(want))
	}
	for sls, rec := range want {
		res, err := Convert(fixtures, sls)
		if err != nil {
			t.Fatal(err)
		}
		f, diags := hclsyntax.ParseConfig(res.HCL, sls+".tf", hcl.InitialPos)
		if diags.HasErrors() {
			t.Fatal(diags)
		}
		names, review := map[string][]string{}, map[string]bool{}
		for _, s := range rec.Applies[0] {
			id := convert.Slug(s[0].(string))
			names[id] = append(names[id], s[1].(string))
		}
		for _, r := range res.Review {
			review[convert.Slug(strings.Fields(r.Task)[0])] = true
		}
		kind, watches := map[string]string{}, map[string][]string{}
		var steps []string
		for _, c := range f.Body.(*hclsyntax.Body).Blocks {
			for _, st := range c.Body.Blocks {
				if st.Type == "ssh" {
					continue
				}
				label := st.Labels[0]
				kind[label] = st.Type
				switch st.Type {
				case "step":
					steps = append(steps, label)
				case "prereq", "rescue":
					a := st.Body.Attributes[map[string]string{"prereq": "before", "rescue": "watches"}[st.Type]]
					exprs, _ := hcl.ExprList(a.Expr)
					for _, e := range exprs {
						tr, _ := hcl.AbsTraversalForExpr(e)
						watches[label] = append(watches[label], tr[1].(hcl.TraverseAttr).Name)
					}
				}
				file := st.Body.Blocks[0]
				path, diags := file.Body.Attributes["path"].Expr.Value(nil)
				if diags.HasErrors() {
					continue // a for_each path
				}
				if !slices.Contains(names[label], path.AsString()) {
					t.Errorf("%s: %s writes %s, Salt %q", sls, label, path.AsString(), names[label])
				}
				got, ok := rec.Files[filepath.Base(path.AsString())]
				if !ok {
					continue
				}
				for i, k := range []string{"mode", "owner", "content"} {
					v, def := "", map[string]string{"mode": "0644", "owner": "root"}[k]
					if a := file.Body.Attributes[k]; a != nil {
						val, _ := a.Expr.Value(nil)
						v = val.AsString()
					} else {
						v = def
					}
					if v != got[i] {
						t.Errorf("%s: %s writes %s %q, Salt %q", sls, label, k, v, got[i])
					}
				}
			}
		}
		for id := range names {
			if kind[id] == "" && !review[id] {
				t.Errorf("%s: %s is neither converted nor left for review", sls, id)
			}
			if review[id] && sls != "requisites.onfail" {
				t.Errorf("%s: %s left for review", sls, id)
			}
		}
		for n, apply := range rec.Applies {
			ran, failed, changed := map[string]bool{}, map[string]bool{}, map[string]bool{}
			var order []string
			for _, s := range apply {
				id := convert.Slug(s[0].(string))
				if !slices.Contains(order, id) {
					order = append(order, id)
				}
				ran[id] = ran[id] || s[3].(bool)
				failed[id] = failed[id] || s[2] == false && s[3].(bool)
				changed[id] = changed[id] || s[4].(bool)
			}
			saltSteps := slices.DeleteFunc(slices.Clone(order), func(id string) bool { return kind[id] != "step" })
			if !slices.Equal(saltSteps, steps) {
				t.Errorf("%s apply %d: steps %q, Salt ran %q", sls, n+1, steps, saltSteps)
			}
			for label, k := range kind {
				var runs bool
				for _, w := range watches[label] {
					runs = runs || k == "prereq" && changed[w] || k == "rescue" && failed[w]
				}
				if k != "step" && runs != ran[label] {
					t.Errorf("%s apply %d: %s %s runs %v, Salt ran it %v", sls, n+1, k, label, runs, ran[label])
				}
				if k == "prereq" && slices.Index(order, label) > slices.Index(order, steps[0]) {
					t.Errorf("%s: Salt ran prereq %s after step %s", sls, label, steps[0])
				}
			}
		}
	}
}
