// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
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
		"inh::res": "only for a params class", "inh::reach": "by dynamic scope", "inh::reach_late": "by dynamic scope",
		"inh::reach_define": "by dynamic scope", "inh::reach_exec": "by dynamic scope",
		"defaults::hidden": "by dynamic scope", "inh::hidden": "by dynamic scope", "defaults::deep": "by dynamic scope",
		"defaults::deep_define": "by dynamic scope", "defaults::deep_class": "by dynamic scope", "inh::deep": "by dynamic scope",
		"defaults::deep_pi": "by dynamic scope", "defaults::late_reach": "by dynamic scope",
		// A template the converter can't read may include any class.
		"defaults::tmpl": "which may declare defaults::inner first", "defaults::tmpl_epp": "which may declare defaults::inner first",
		"defaults::tmpl_file": "which may declare defaults::inner first", "defaults::tmpl_skip": "which may declare defaults::inner first",
		"defaults::tmpl_call": "which may declare defaults::inner first", "defaults::tmpl_qmark": "which may declare defaults::inner first",
		"defaults::tmpl_evalloop": "which may declare defaults::inner first",
		// So may a function or a template in a parameter's default.
		"defaults::param": "which may declare defaults::inner first", "defaults::param_fn": "which may declare defaults::inner first",
		"defaults::param_define": "which may declare defaults::inner first", "defaults::param_skip": "which may declare defaults::inner first"}
	unsettled := map[string]string{"defaults::fact": "only on the hosts that take the branch", "inh": "only -facts settles it",
		"inh::reader": "only -facts settles it", "inh::both": "only -facts settles it", "inh::first": "only -facts settles it",
		"defaults::hidden": "which may declare defaults::inner first", "inh::hidden": "which may declare inh::kid first",
		"defaults::deep": "which may declare defaults::inner first", "defaults::deep_define": "which may declare defaults::inner first",
		"defaults::deep_class": "which may declare defaults::inner first", "inh::deep": "which may declare inh::kid first",
		"defaults::deep_pi": "which may declare defaults::inner first",
		// A defined type's instance can't declare first what its class
		// declares, as Puppet evaluates it once the classes are done, but
		// the converter keeps it for review all the same.
		"defaults::deep_rd": "which may declare defaults::inner first"}
	// A template the converter can't read, but whose tags can't declare a
	// class, leaves only its own file for review.
	alone := map[string]string{"defaults::tmpl_join": "tmpl_join", "defaults::tmpl_unset": "tmpl_unset", "defaults::tmpl_list": "tmpl_list"}
	repo := filepath.Join("testdata", "defaults")
	for _, class := range slices.Sorted(maps.Keys(recs)) {
		w := recs[class]
		if !w.OK {
			c, err := compileClass(repo, class, "", nil)
			if err != nil {
				t.Fatal(err)
			}
			c.root.Close()
			if class == "defaults::dup_branches" {
				// Without -facts the converter can't tell whether both
				// branches hold, so what takes the default stays for review.
				res, err := ConvertClass(repo, class)
				if err != nil || c.failed != "" || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, "refuses the catalog on the hosts that reach both") {
					t.Errorf("%s: %v %q, review %v, where OpenVox refused it with %q", class, err, c.failed, res.Review, w.Error)
				}
				continue
			}
			if !strings.Contains(c.failed, "which Puppet refuses") {
				t.Errorf("%s: took it, where OpenVox refused it with %q", class, w.Error)
			}
			continue
		}
		for _, withFacts := range []bool{false, true} {
			res, err := ConvertClass(repo, class)
			why := unsettled[class]
			if why == "" {
				why = review[class]
			}
			if withFacts {
				res, err = ConvertClassFacts(repo, class, facts)
				why = review[class]
			}
			if err != nil {
				t.Fatal(err)
			}
			if why != "" {
				if !slices.ContainsFunc(res.Review, func(is convert.Issue) bool { return strings.Contains(is.Reason, why) }) {
					t.Errorf("%s, -facts %v: review %v, want one that says %q", class, withFacts, res.Review, why)
				}
				continue
			}
			if f := alone[class]; f != "" {
				if len(res.Review) != 1 || res.Review[0].Task != "File[/srv/conn3x-fixture/"+f+"]" {
					t.Errorf("%s, -facts %v: review %v, want only File[/srv/conn3x-fixture/%s]", class, withFacts, res.Review, f)
				}
			} else if len(res.Review) > 0 {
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
				if _, ok := got[name]; !ok && class != "defaults::exec_path" && name != alone[class] {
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
					*to = v.AsString()
					if k == "mode" {
						*to = strings.TrimPrefix(*to, "0")
					}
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

// Resource defaults through a deep chain of includes cost each resource
// a few steps, not the chain's length or its defaults: with 300 classes,
// each including the next and setting 200 defaults of its own, or the
// first alone, and 2,000 files in the last, the work grows with the
// classes and the files, the shape of 900 classes and 5,000 files that
// once took minutes.
func TestDefaultsBounded(t *testing.T) {
	for _, every := range []bool{true, false} {
		boundDefaults(t, every)
	}
}

func boundDefaults(t *testing.T, every bool) {
	const depth, attrs, nfiles = 300, 200, 2000
	files := map[string]string{}
	for i := range depth {
		var def strings.Builder
		if every || i == 0 {
			def.WriteString("  File {")
			for j := range attrs {
				fmt.Fprintf(&def, " a%d_%d => 'x',", i, j)
			}
			def.WriteString(" }\n")
		}
		files[fmt.Sprintf("c%d/manifests/init.pp", i)] = fmt.Sprintf("class c%d {\n%s  include c%d\n}\n", i, def.String(), i+1)
	}
	var last strings.Builder
	fmt.Fprintf(&last, "class c%d {\n", depth)
	for i := range nfiles {
		fmt.Fprintf(&last, "  file { '/srv/f%d': content => 'x' }\n", i)
	}
	files[fmt.Sprintf("c%d/manifests/init.pp", depth)] = last.String() + "}\n"
	files["a/manifests/init.pp"] = "class a {\n  include c0\n}\n"
	work := 0
	defaultWork = func(n int) { work += n }
	defer func() { defaultWork = nil }()
	start := time.Now()
	res, err := convertFiles(t, files)
	if err != nil || len(res.Review) != nfiles || !strings.Contains(res.Review[0].Reason, "by dynamic scope") {
		t.Fatalf("%v, %d for review", err, len(res.Review))
	}
	if work > 4*nfiles+2*depth {
		t.Errorf("walked %d for %d classes and %d files, every %v", work, depth, nfiles, every)
	}
	if d := time.Since(start); !slowInstrumented() && d > 10*time.Second {
		t.Errorf("took %v", d)
	}
}

// Past maxDefaultWork, what takes defaults stays for review, saying so:
// 1,000 classes each set a default every file sets too, so each of 5,000
// files walks them all.
func TestDefaultsWorkBounded(t *testing.T) {
	const depth, nfiles = 1000, 5000
	files := map[string]string{"a/manifests/init.pp": "class a {\n  include c0\n}\n"}
	for i := range depth {
		files[fmt.Sprintf("c%d/manifests/init.pp", i)] = fmt.Sprintf("class c%d {\n  File { content => 'x' }\n  include c%d\n}\n", i, i+1)
	}
	var last strings.Builder
	fmt.Fprintf(&last, "class c%d {\n", depth)
	for i := range nfiles {
		fmt.Fprintf(&last, "  file { '/srv/f%d': content => 'x' }\n", i)
	}
	files[fmt.Sprintf("c%d/manifests/init.pp", depth)] = last.String() + "}\n"
	start := time.Now()
	res, err := convertFiles(t, files)
	if err != nil || res.Converted == 0 || len(res.Review) == 0 || !strings.Contains(res.Review[0].Reason, "more scopes and attributes than the converter follows") {
		t.Fatalf("%v, %d converted, review %v", err, res.Converted, res.Review[:min(len(res.Review), 1)])
	}
	if d := time.Since(start); !slowInstrumented() && d > 20*time.Second {
		t.Errorf("took %v", d)
	}
}
