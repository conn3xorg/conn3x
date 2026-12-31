// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

// defaultsRecord is what puppet.gen.sh defaults recorded for one class.
type defaultsRecord struct {
	OK    bool                 `json:"ok"`
	Error string               `json:"error"`
	Files map[string]fileState `json:"files"`
	Order []string             `json:"order"`
	Log   []string             `json:"log"`
}

type fileState struct {
	Mode, Owner, Content string
}

// Each class of testdata/defaults converts to steps that leave the files
// OpenVox left, with the modes and owners its resource defaults, default:
// bodies and params classes gave them, in the order OpenVox evaluated
// them, on Debian, with its facts and without; or it stays for review, as
// the defaults reach it by dynamic scope from another class, or only on
// the hosts that take a branch on facts, or it inherits a class that
// declares resources; or the converter refuses it, as OpenVox did.
func TestDefaultsMatchOpenVox(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "defaults.openvox.json"))
	if err != nil {
		t.Fatal(err)
	}
	var recs map[string]defaultsRecord
	if err := json.Unmarshal(b, &recs); err != nil {
		t.Fatal(err)
	}
	debian := factsRecords(t)["facts-debian"]
	host := debian.host(t)
	facts := writeFacts(t, map[string]any{"h": map[string]any{"os": debian.OS}})
	// What stays for review, by a word of why, with -facts and without.
	review := map[string]string{"defaults::reach": "by dynamic scope", "defaults::define_class": "by dynamic scope",
		"inh::res": "only for a params class"}
	unsettled := map[string]string{"defaults::fact": "only on the hosts that take the branch", "inh": "only -facts settles it",
		"inh::reader": "only -facts settles it", "inh::both": "only -facts settles it", "inh::first": "only -facts settles it"}
	repo := filepath.Join("testdata", "defaults")
	for _, class := range slices.Sorted(maps.Keys(recs)) {
		w := recs[class]
		if !w.OK {
			c, err := compileClass(repo, class, "", nil)
			if err != nil {
				t.Fatal(err)
			}
			c.root.Close()
			if !strings.Contains(c.failed, "which Puppet refuses") {
				t.Errorf("%s: took it, where OpenVox refused it with %q", class, w.Error)
			}
			continue
		}
		for _, withFacts := range []bool{false, true} {
			res, err := ConvertClass(repo, class)
			why := review[class]
			if why == "" {
				why = unsettled[class]
			}
			if withFacts {
				res, err = ConvertClassFacts(repo, class, facts)
				why = review[class]
			}
			if err != nil {
				t.Fatal(err)
			}
			if why != "" {
				if len(res.Review) == 0 || !strings.Contains(res.Review[0].Reason, why) {
					t.Errorf("%s, -facts %v: review %v, want one that says %q", class, withFacts, res.Review, why)
				}
				continue
			}
			if len(res.Review) > 0 {
				t.Errorf("%s, -facts %v: review %v", class, withFacts, res.Review)
				continue
			}
			got := fileSteps(t, res.HCL, host)
			for name, f := range got {
				if w.Files[name] != f {
					t.Errorf("%s, -facts %v: %s is %+v, OpenVox left %+v", class, withFacts, name, f, w.Files[name])
				}
			}
			for name := range w.Files {
				if _, ok := got[name]; !ok && class != "defaults::exec_path" {
					t.Errorf("%s, -facts %v: no step writes %s", class, withFacts, name)
				}
			}
			order := steps(t, res.HCL, host)
			var want []string
			for _, ref := range w.Order {
				if slices.Contains(order, ref) {
					want = append(want, ref)
				}
			}
			if !slices.Equal(order, want) || len(order) < len(w.Order)-1 {
				t.Errorf("%s, -facts %v: steps %v, OpenVox evaluated %v", class, withFacts, order, w.Order)
			}
		}
	}
	// The default path lets the exec's command be unqualified; the
	// default notify refreshes the exec, as OpenVox logged.
	res, err := ConvertClass(repo, "defaults::exec_path")
	if err != nil || !strings.Contains(string(res.HCL), `PATH = "/usr/bin:/bin"`) {
		t.Errorf("defaults::exec_path: %v\n%s", err, res.HCL)
	}
	res, err = ConvertClass(repo, "defaults::notify")
	if err != nil || !strings.Contains(string(res.HCL), "notify = [handler.exec_refresh]") || !slices.Equal(recs["defaults::notify"].Log, []string{"refreshed"}) {
		t.Errorf("defaults::notify: %v\n%s", err, res.HCL)
	}
}

// fileSteps is what the file steps of a circuit whose when holds on host
// leave, by file name: the mode and owner each sets, or the 644 and root
// a file Puppet creates gets, as defaults.openvox.json records, and its
// content.
func fileSteps(t *testing.T, src []byte, host map[string]cty.Value) map[string]fileState {
	t.Helper()
	f, diags := hclsyntax.ParseConfig(src, "defaults.tf", hcl.InitialPos)
	if diags.HasErrors() {
		t.Fatal(diags)
	}
	ctx := whenCtx(host)
	got := map[string]fileState{}
	for _, c := range f.Body.(*hclsyntax.Body).Blocks {
		for _, st := range c.Body.Blocks {
			if st.Type != "step" || st.Body.Blocks[0].Type != "file" {
				continue
			}
			if w := st.Body.Attributes["when"]; w != nil {
				if v, diags := w.Expr.Value(ctx); diags.HasErrors() {
					t.Fatal(diags)
				} else if v.False() {
					continue
				}
			}
			s := fileState{Mode: "644", Owner: "root"}
			attrs := st.Body.Blocks[0].Body.Attributes
			for k, to := range map[string]*string{"mode": &s.Mode, "owner": &s.Owner, "content": &s.Content} {
				if a := attrs[k]; a != nil {
					v, diags := a.Expr.Value(ctx)
					if diags.HasErrors() {
						t.Fatal(diags)
					}
					*to = strings.TrimPrefix(v.AsString(), "0")
				}
			}
			p, diags := attrs["path"].Expr.Value(ctx)
			if diags.HasErrors() {
				t.Fatal(diags)
			}
			got[filepath.Base(p.AsString())] = s
		}
	}
	return got
}
