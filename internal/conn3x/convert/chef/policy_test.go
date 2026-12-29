// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package chef

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// TestPolicyMatchesCinc holds each case Cinc ran from the locks in
// testdata/policyfiles to what the converter makes of it: the merged c3x
// attributes, which settle the precedence of the lock's attributes and
// the policy group's hoisted key, and each file resource in converge
// order with the content it read, which settles the run list, a named
// one and node['chef_environment'], the group. A run Cinc failed, the
// converter refuses.
func TestPolicyMatchesCinc(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "policy.cinc.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rec map[string]cincRepoRun
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatal(err)
	}
	if len(rec) != 7 {
		t.Fatalf("want 7 cases, got %d", len(rec))
	}
	root, err := os.OpenRoot("testdata")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	// Why the converter refuses each run Cinc failed.
	refused := map[string]string{
		"pol:nosuch@prod": "has no named run list nosuch",
		"polrole@prod":    "Chef runs only recipe[NAME]",
		"polmissing@prod": "cookbook_locks doesn't hold",
	}
	for name, want := range rec {
		t.Run(name, func(t *testing.T) {
			key, group, _ := strings.Cut(name, "@")
			lock, named, _ := strings.Cut(key, ":")
			if strings.HasSuffix(group, "-E") {
				// Chef refuses an environment with a policy, and so does
				// the command (TestConvertChefPolicyFlags).
				if want.OK {
					t.Error("Cinc ran a policy with -E")
				}
				return
			}
			p, err := readPolicy("testdata", filepath.Join("testdata", "policyfiles", lock+".lock.json"), named, group)
			c := newConv([]string{cookbooks})
			defer c.close()
			var why string
			if err == nil {
				r := &chefRepo{dir: &book{dir: "testdata", root: root}, docs: map[string]doc{}, pol: p}
				c.locks = p.locks
				var x *expansion
				if x, why, err = r.expand(p.n.list, p.n.env); err == nil && why == "" {
					err = r.compile(c, p.n, x)
				}
			}
			switch {
			case !want.OK:
				if err == nil || refused[name] == "" || !strings.Contains(err.Error(), refused[name]) {
					t.Fatalf("Cinc failed; want an error with %q, got %v, %q", refused[name], err, why)
				}
				return
			case err != nil || why != "" || len(c.res.Review) > 0:
				t.Fatalf("%v %q %+v", err, why, c.res.Review)
			}
			if want.Run.Environment != group {
				t.Errorf("Cinc's environment %s, not the policy group %s", want.Run.Environment, group)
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
			if !reflect.DeepEqual(files, want.Run.Files) {
				t.Errorf("files: converter %v\nCinc %v", files, want.Run.Files)
			}
		})
	}
}

// TestConvertPolicy holds what a lock the converter doesn't follow, or
// shouldn't read, does: an error where Chef fails the run or a path
// leads out of the chef-repo, and review otherwise.
func TestConvertPolicy(t *testing.T) {
	const meta = "name 's'\nversion '1.0.0'\n"
	lockOf := func(extra, locks string) string {
		return `{"name": "p", "run_list": ["recipe[s]"], "cookbook_locks": {` + locks + `}` + extra + `}`
	}
	local := `"s": {"version": "1.0.0", "identifier": "x", "source": "cookbooks/s"}`
	for _, c := range []struct {
		name  string
		files map[string]string
		lock  string // the -policy path in the repo
		want  string // in a reason, or the error
		err   bool
	}{
		{name: "converts", files: map[string]string{"p.lock.json": lockOf("", local)}, want: ""},
		{name: "version", files: map[string]string{"p.lock.json": lockOf("", strings.Replace(local, "1.0.0", "2.0.0", 1))},
			want: "locks the cookbook s at 2.0.0, and the converter reads the one here, 1.0.0"},
		{name: "path", files: map[string]string{"p.lock.json": lockOf("", `"s": {"version": "1.0.0", "identifier": "x"}`)}, want: ""},
		{name: "Policyfile.rb", files: map[string]string{"Policyfile.rb": "run_list 's'\n"}, lock: "Policyfile.rb", want: "run chef install, or cinc install"},
		{name: "Policyfile.rb with a lock", files: map[string]string{"Policyfile.rb": "x", "Policyfile.lock.json": lockOf("", local)}, lock: "Policyfile.rb", want: ""},
		{name: "include_policy", files: map[string]string{"p.lock.json": lockOf(`, "included_policy_locks": [{"name": "base"}]`, local)}, want: "includes other policies"},
		{name: "unknown key", files: map[string]string{"p.lock.json": lockOf(`, "runlist": []`, local)}, want: "has runlist, which the converter doesn't read"},
		{name: "missing lock", lock: "q.lock.json", want: "no such file", err: true},
		{name: "not locked", files: map[string]string{"p.lock.json": lockOf("", `"t": {"version": "1.0.0"}`)}, want: "cookbook_locks doesn't hold", err: true},
		{name: "role", files: map[string]string{"p.lock.json": strings.Replace(lockOf("", local), "recipe[s]", "role[r]", 1)}, want: "Chef runs only recipe[NAME]", err: true},
		{name: "named", files: map[string]string{"p.lock.json": lockOf("", local)}, lock: "p.lock.json:nosuch", want: "has no named run list nosuch", err: true},
		{name: "source out", files: map[string]string{"p.lock.json": lockOf("", `"s": {"version": "1.0.0", "source": "../s"}`)}, want: "a source outside", err: true},
		{name: "source absolute", files: map[string]string{"p.lock.json": lockOf("", `"s": {"version": "1.0.0", "source": "/cookbooks/s"}`)}, want: "a source outside", err: true},
		{name: "named with no run_list", files: map[string]string{"p.lock.json": `{"name": "p", "named_run_lists": {"n": ["recipe[s]"]}, "cookbook_locks": {` + local + `}}`}, lock: "p.lock.json:n", want: ""},
		{name: "policy_revision", files: map[string]string{"p.lock.json": lockOf("", local), "cookbooks/s/recipes/default.rb": "file '/v' do\n  content node['policy_revision']\nend\n"},
			want: "Ohai or chef-client sets at the automatic level"},
		{name: "chef_environment", files: map[string]string{"p.lock.json": lockOf("", local), "cookbooks/s/recipes/default.rb": "file '/v' do\n  content node['chef_environment']\nend\n"}, want: ""},
		{name: "Policyfile.rb missing", lock: "typo.rb", want: "no such file", err: true},
		{name: "source link out", files: map[string]string{"p.lock.json": lockOf("", `"s": {"version": "1.0.0", "source": "link"}`)}, want: "the policy's source for the cookbook s", err: true},
		{name: "no run list", files: map[string]string{"p.lock.json": `{"name": "p", "cookbook_locks": {}}`}, want: "has no run list", err: true},
		{name: "attributes", files: map[string]string{"p.lock.json": lockOf(`, "default_attributes": []`, local)}, want: "default_attributes that isn't a hash", err: true},
		{name: "secret", files: map[string]string{"p.lock.json": lockOf(`, "default_attributes": {"s": {"v": "postgres://u:hunter2@h/db"}}`, local)}, want: "looks like it holds a secret"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			repo := filepath.Join(dir, "repo")
			files := map[string]string{"cookbooks/s/metadata.rb": meta, "cookbooks/s/recipes/default.rb": "file '/v' do\n  content node['s']['v']\nend\n",
				"cookbooks/s/attributes/default.rb": "default['s']['v'] = 'x'\n"}
			for p, s := range c.files {
				files[p] = s
			}
			for p, s := range files {
				if err := os.MkdirAll(filepath.Dir(filepath.Join(repo, p)), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(repo, p), []byte(s), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if c.name == "source link out" {
				if err := os.CopyFS(filepath.Join(dir, "s"), os.DirFS(filepath.Join(repo, "cookbooks", "s"))); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join(dir, "s"), filepath.Join(repo, "link")); err != nil {
					t.Skip(err)
				}
			}
			lock, named, _ := strings.Cut(c.lock, ":")
			if lock == "" {
				lock = "p.lock.json"
			}
			res, err := ConvertPolicy(repo, filepath.Join(repo, lock), named, "prod", nil)
			if c.err {
				if err == nil || !strings.Contains(err.Error(), c.want) {
					t.Fatalf("want an error with %q, got %v", c.want, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var all []string
			for _, i := range append(res.Review, res.Notes...) {
				all = append(all, i.Reason)
			}
			got := strings.Join(all, "\n")
			if c.want == "" && (len(res.Review) > 0 || res.Converted != 1) || !strings.Contains(got, c.want) {
				t.Errorf("want %q, got %d converted, %q", c.want, res.Converted, got)
			}
			for _, n := range res.Notes {
				// The policy's automatic keys come from the lock, so no
				// node export goes stale.
				if n.Task == "Ohai" {
					t.Errorf("an Ohai note under a policy: %+v", n)
				}
			}
			if strings.Contains(string(res.HCL), "hunter2") {
				t.Error("the secret reached the circuit")
			}
		})
	}
}
