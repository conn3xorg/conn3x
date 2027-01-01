// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build unix

package chef

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

// loopsRun is one run of a recipe of the loops cookbook, as chef.gen.sh
// recorded it in loops.cinc.json.
type loopsRun struct {
	OK        bool              `json:"ok"`
	Log       []string          `json:"log"`
	Resources [][]any           `json:"resources"`
	Files     map[string]string `json:"files"`
	Said      []string          `json:"said"`
}

func loopsRuns(t *testing.T) map[string]loopsRun {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "loops.cinc.json"))
	if err != nil {
		t.Fatal(err)
	}
	var runs map[string]loopsRun
	if err := json.Unmarshal(b, &runs); err != nil {
		t.Fatal(err)
	}
	return runs
}

var probeRef = regexp.MustCompile(`^data\.conn3x_command\.loops_[a-z]+__([a-z0-9_]+)\[each\.key\]\.exit_code != 0$`)

// applyLoops converts loops::recipe and applies it once to a host whose
// /srv/c3x-loops is dir, holding pre, as a circuit applies it: in order,
// a probe where it is, a gated step
// only where its probe's exit code isn't 0, a prereq just before its step
// where that step would change, a command step unless its creates or
// unless holds. It returns the files left, the log, and each file step's
// path, or "execute", in order.
func applyLoops(t *testing.T, recipe string, pre map[string]string) (files map[string]string, log []string, order []string, review []string) {
	t.Helper()
	res, err := Convert(filepath.Join(cookbooks, "loops"), "loops::"+recipe, []string{cookbooks})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range res.Review {
		review = append(review, r.Task+": "+r.Reason)
	}
	dir := t.TempDir()
	for n, c := range pre {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "log"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	host := func(s string) string { return strings.ReplaceAll(s, "/srv/c3x-loops", dir) }
	f, diags := hclsyntax.ParseConfig(res.HCL, "c.hcl", hcl.InitialPos)
	if diags.HasErrors() {
		t.Fatal(diags)
	}
	var blocks hclsyntax.Blocks
	for _, b := range f.Body.(*hclsyntax.Body).Blocks {
		if b.Type == "circuit" {
			blocks = b.Body.Blocks
		}
	}
	str := func(b *hclsyntax.Block, k string, item cty.Value) string {
		a, ok := b.Body.Attributes[k]
		if !ok {
			return ""
		}
		v, diags := a.Expr.Value(&hcl.EvalContext{Variables: map[string]cty.Value{"item": cty.ObjectVal(map[string]cty.Value{"value": item})}})
		if diags.HasErrors() {
			t.Fatal(diags)
		}
		return v.AsString()
	}
	sh := func(script string) bool {
		return run(t, "sh", ".", host(script), map[string]string{"HOME": "/root"})
	}
	exit := map[string]bool{} // each probe's answer: whether it exited 0
	prereqs := map[string]*hclsyntax.Block{}
	for _, b := range blocks {
		switch b.Type {
		case "probe":
			exit[b.Labels[0]] = sh(str(b, "command", cty.NilVal))
			continue
		case "prereq":
			a := b.Body.Attributes["before"].Expr.(*hclsyntax.TupleConsExpr).Exprs
			if len(a) != 1 {
				t.Fatalf("prereq %s is before %d steps", b.Labels[0], len(a))
			}
			prereqs[string(a[0].Range().SliceBytes(res.HCL))] = b
			continue
		case "step":
		case "ssh":
			continue
		default:
			t.Fatalf("%s %v", b.Type, b.Labels)
		}
		skip := false
		if a, ok := b.Body.Attributes["only_if"]; ok {
			m := probeRef.FindStringSubmatch(strings.TrimSpace(string(a.SrcRange.SliceBytes(res.HCL)[len("only_if = "):])))
			read := false
			if m != nil {
				skip, read = exit[m[1]]
			}
			if !read {
				t.Fatalf("step %s reads no probe above it: %s", b.Labels[0], a.SrcRange.SliceBytes(res.HCL))
			}
		}
		// A for_each step's items run together, in no order Chef's match.
		if _, ok := b.Body.Attributes["for_each"]; ok {
			t.Fatalf("step %s has for_each", b.Labels[0])
		}
		for _, item := range []cty.Value{cty.NilVal} {
			m := b.Body.Blocks[0]
			switch m.Type {
			case "file":
				path, content := str(m, "path", item), str(m, "content", item)
				order = append(order, path)
				if skip {
					continue
				}
				now, err := os.ReadFile(host(path))
				if p := prereqs["step."+b.Labels[0]]; p != nil && (err != nil || string(now) != content) {
					sh(str(p.Body.Blocks[0], "command", cty.NilVal))
				}
				if err := os.WriteFile(host(path), []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			case "command":
				order = append(order, "execute")
				if c := str(m, "creates", item); c != "" {
					if _, err := os.Stat(host(c)); err == nil {
						continue
					}
				}
				if u := str(m, "unless", item); u != "" && sh(u) {
					continue
				}
				sh(str(m, "command", item))
			default:
				t.Fatalf("step %s: %s", b.Labels[0], m.Type)
			}
		}
	}
	files = map[string]string{}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		b, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		if e.Name() == "log" {
			log = strings.Fields(strings.ReplaceAll(string(b), " ", "\x00"))
			for i := range log {
				log[i] = strings.ReplaceAll(log[i], "\x00", " ")
			}
			continue
		}
		files[e.Name()] = string(b)
	}
	return files, log, order, review
}

// cincOrder is the files and executes of a run, in the order Cinc
// converged them, as applyLoops gives them.
func cincOrder(r loopsRun) []string {
	var out []string
	for _, x := range r.Resources {
		name := x[0].(string)
		if p, ok := strings.CutPrefix(name, "file["); ok {
			out = append(out, strings.TrimSuffix(p, "]"))
		} else if strings.HasPrefix(name, "execute[") {
			out = append(out, "execute")
		}
	}
	return out
}

// TestLoopsMatchCinc holds the converted loops, guards, :before
// notifications and ignore_failure to what Cinc 19.4.46 did with the
// loops cookbook: each converted circuit, applied to a fresh host, must
// converge the same resources in the same order, run the same commands
// and leave the same files, byte for byte, as Cinc's run.
func TestLoopsMatchCinc(t *testing.T) {
	runs := loopsRuns(t)
	for _, c := range []struct {
		recipe string
		pre    map[string]string
		// review is what's left for review; log, where it's not nil, is
		// the part of Cinc's log the converted resources wrote.
		review []string
		log    []string
	}{
		// The loop's two files on one path stay for review.
		{recipe: "each", review: []string{
			"file[/srv/c3x-loops/same]: goes to review with the file resource at loops/recipes/each.rb line 24, which writes the same file, /srv/c3x-loops/same, as this one, and two steps for it would each undo what the other sets; make them one resource",
			"file[/srv/c3x-loops/same]: writes the same file, /srv/c3x-loops/same, as the file resource at loops/recipes/each.rb line 24, and two steps for it would each undo what the other sets; make them one resource",
		}},
		{recipe: "guards"},
		{recipe: "before", pre: map[string]string{"same": "same\n"},
			review: []string{
				"file[/srv/c3x-loops/guarded]: has notifies at line 32 with :before on a guarded resource",
				"file[/srv/c3x-loops/skipped]: has notifies at line 43 with :before on a guarded resource",
			},
			log: []string{"pre_new absent"}},
		{recipe: "ignore",
			review: []string{
				"execute[…]: sets ignore_failure at line 4, and a failed step stops the host's later steps",
				"execute[…]: sets ignore_failure at line 9, and a failed step stops the host's later steps",
			},
			log: []string{}},
	} {
		t.Run(c.recipe, func(t *testing.T) {
			cinc := runs["loops::"+c.recipe]
			if !cinc.OK {
				t.Fatalf("Cinc's run of loops::%s failed", c.recipe)
			}
			files, log, order, review := applyLoops(t, c.recipe, c.pre)
			if !slices.Equal(review, c.review) {
				t.Fatalf("review\n%q\nwant\n%q", review, c.review)
			}
			wantLog, wantFiles, wantOrder := cinc.Log, cinc.Files, cincOrder(cinc)
			if c.log != nil {
				wantLog = c.log
			}
			if c.review != nil {
				// Only what the converted steps make is compared.
				wantFiles, wantOrder = map[string]string{}, nil
				for _, p := range order {
					wantOrder = append(wantOrder, p)
					if n, ok := strings.CutPrefix(p, "/srv/c3x-loops/"); ok {
						wantFiles[n] = cinc.Files[n]
					}
				}
				for n := range c.pre {
					wantFiles[n] = cinc.Files[n]
				}
			}
			if !slices.Equal(log, wantLog) {
				t.Errorf("log %q, Cinc's %q", log, wantLog)
			}
			if !slices.Equal(order, wantOrder) {
				t.Errorf("order %q, Cinc's %q", order, wantOrder)
			}
			if len(files) != len(wantFiles) {
				t.Errorf("files %q, Cinc's %q", files, wantFiles)
			}
			for n, b := range wantFiles {
				if files[n] != b {
					t.Errorf("%s holds %q, Cinc left %q", n, files[n], b)
				}
			}
		})
	}
	// What the reasons say Chef does: ignore_failure goes on past the
	// failure, and logs it, and :before runs only where the resource
	// changes, after its guards.
	ig := runs["loops::ignore"]
	if !slices.Equal(ig.Log, []string{"fails", "quiet"}) || ig.Files["after"] != "after\n" || len(ig.Said) == 0 {
		t.Errorf("ignore %+v", ig)
	}
	if b := runs["loops::before"].Log; !slices.Equal(b, []string{"pre_new absent", "guard_guarded", "pre_guarded", "guard_guarded", "guard_skipped", "guard_skipped"}) {
		t.Errorf("before %q", b)
	}
}

// TestLoopsWrittenOut holds a loop to a step for each item, in the list's
// order, as Cinc converged them: never for_each, whose items run
// together, in no order.
func TestLoopsWrittenOut(t *testing.T) {
	for _, c := range []struct{ name, recipe, want string }{
		{"package", "%w(epel-release nginx).each do |p|\n  package p\nend", "step \"epel_release_package\" {\n    package {\n      name = \"epel-release\"\n    }\n  }\n\n  # Chef: a/recipes/default.rb line 2, package[nginx]\n  step \"nginx_package\""},
		// An item is text, never a template.
		{"template text", "['${a}', '%{b}'].each do |p|\n  package p\nend", "name = \"$${a}\""},
		{"twice", "%w(git git).each do |p|\n  package p\nend", "step \"git_package_2\""},
		{"interpolated", "%w(a b).each do |p|\n  package \"lib#{p}\"\nend", "step \"liba_package\""},
		{"guard", "%w(a b).each do |p|\n  package p do\n    not_if \"test -e /#{p}\"\n  end\nend", "command = \"cd / || exit; sh -c 'test -e /b'\""},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, err := cookbook(t, map[string]string{"recipes/default.rb": c.recipe})
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Review) > 0 || !strings.Contains(string(res.HCL), c.want) || strings.Contains(string(res.HCL), "for_each") {
				t.Fatalf("review %+v\n%s", res.Review, res.HCL)
			}
		})
	}
}

// TestLoopsReview leaves for review what the converter can't follow in a
// loop, the whole recipe where Ruby could change what it makes.
func TestLoopsReview(t *testing.T) {
	for _, c := range []struct{ name, recipe, want string }{
		{"secret item", "%w(https://u:hunter2@x.example/a).each do |p|\n  package p\nend", "looks like it holds a secret"},
		{"secret in guard", "['hunter2:x'].each do |p|\n  package 'a' do\n    not_if \"curl https://u:#{p}@x.example\"\n  end\nend", "puts an attribute in text at line 3 that then looks like it holds a secret"},
		{"include", "%w(a).each do |p|\n  include_recipe 'a::b'\nend", "calls include_recipe in an if, case or loop"},
		{"hash", "[{ 'a' => 1 }].each do |p|\n  package 'a'\nend", "loops over other than literal text and integers"},
		{"too many", "%w(" + strings.Repeat("a ", 5001) + ").each do |p|\n  package 'x'\n  package 'y'\nend", "brings what the loops of the run make to more than 10000 resources and attribute sets"},
		// A probe doesn't wait for a flush, where Chef runs :immediately
		// notifications before the guards below them.
		{"probe after flush", "file '/a' do\n  content 'a'\n  notifies :restart, 'service[app]', :immediately\nend\nservice 'app' do\n  action :nothing\nend\nfile '/b' do\n  content 'b'\n  only_if 'systemctl is-active app'\nend", "has a guard, and a probe doesn't wait for the :immediately notifications Chef runs above it"},
		{"probe after subscribes", "file '/b' do\n  content 'b'\n  only_if 'systemctl is-active app'\nend\nservice 'app' do\n  action :nothing\n  subscribes :restart, 'file[/a]', :immediately\nend\nfile '/a' do\n  content 'a'\nend", "has a guard, and a probe doesn't wait"},
		// Credentials in a guard, which a probe would put in plans.
		{"mysql -p", "file '/a' do\n  not_if 'mysql -phunter2 -e \"select 1\"'\nend", "has a not_if at line 2 that looks like it holds a secret"},
		{"PGPASSWORD", "file '/a' do\n  only_if 'PGPASSWORD=hunter2 psql -c x'\nend", "has an only_if at line 2 that looks like it holds a secret"},
		{"--password=", "package 'a' do\n  not_if 'tool --password=hunter2 check'\nend", "has a not_if at line 2 that looks like it holds a secret"},
		{"loop item -p", "%w(hunter2).each do |pw|\n  file '/a' do\n    not_if \"mysql -p#{pw} -e x\"\n  end\nend", "has a not_if at line 3 that looks like it holds a secret"},
		{"execute --password=", "execute 'x' do\n  not_if 'tool --password=hunter2 check'\nend", "has a not_if at line 2 that looks like it holds a secret"},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, err := cookbook(t, map[string]string{"recipes/default.rb": c.recipe})
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Review) == 0 || !strings.Contains(res.Review[0].Reason, c.want) || strings.Contains(string(res.HCL)+res.Review[0].Reason, "hunter2") {
				t.Fatalf("review %+v\n%s", res.Review, res.HCL)
			}
		})
	}
}
