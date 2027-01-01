// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package chef

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	modpkg "github.com/opentofu/opentofu/internal/conn3x/modules/pkg"
	"github.com/opentofu/opentofu/internal/conn3x/modules/repo"
	"github.com/opentofu/opentofu/internal/conn3x/modules/schedule"
)

// parsed is a step of a converted circuit: its block and attributes, with
// file() read from the files the converter wrote beside it.
type parsed struct {
	typ string
	a   map[string]cty.Value
}

func (p parsed) str(k string) string {
	if v, ok := p.a[k]; ok {
		return v.AsString()
	}
	return ""
}

func (p parsed) num(k string) int {
	if v, ok := p.a[k]; ok {
		n, _ := v.AsBigFloat().Int64()
		return int(n)
	}
	return 0
}

func stepsOf(t *testing.T, res convert.Result) []parsed {
	t.Helper()
	f, diags := hclsyntax.ParseConfig(res.HCL, "main.tf", hcl.InitialPos)
	if diags.HasErrors() {
		t.Fatal(diags)
	}
	ctx := &hcl.EvalContext{
		Variables: map[string]cty.Value{"path": cty.ObjectVal(map[string]cty.Value{"module": cty.StringVal(".")})},
		Functions: map[string]function.Function{"file": function.New(&function.Spec{
			Params: []function.Parameter{{Name: "path", Type: cty.String}},
			Type:   function.StaticReturnType(cty.String),
			Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
				b, ok := res.Files[strings.TrimPrefix(args[0].AsString(), "./")]
				if !ok {
					return cty.NilVal, fmt.Errorf("no file %s", args[0].AsString())
				}
				return cty.StringVal(string(b)), nil
			},
		})},
	}
	var out []parsed
	for _, cb := range f.Body.(*hclsyntax.Body).Blocks {
		for _, sb := range cb.Body.Blocks {
			if sb.Type != "step" {
				continue
			}
			blk := sb.Body.Blocks[0]
			p := parsed{typ: blk.Type, a: map[string]cty.Value{}}
			for k, attr := range blk.Body.Attributes {
				v, diags := attr.Expr.Value(ctx)
				if diags.HasErrors() {
					t.Fatal(diags)
				}
				p.a[k] = v
			}
			out = append(out, p)
		}
	}
	return out
}

func list(v cty.Value) []string {
	var out []string
	if v.IsNull() {
		return out
	}
	for _, s := range v.AsValueSlice() {
		out = append(out, s.AsString())
	}
	return out
}

func readRecord(t *testing.T, name string, into any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, into); err != nil {
		t.Fatal(err)
	}
}

// noted is whether a note on the resource task says want.
func noted(res convert.Result, task, want string) bool {
	return slices.ContainsFunc(res.Notes, func(n convert.Issue) bool { return n.Task == task && strings.Contains(n.Reason, want) })
}

type cronRec struct {
	OK       bool                `json:"ok"`
	Crontabs map[string][]string `json:"crontabs"`
	Files    map[string]struct {
		Mode  string   `json:"mode"`
		Lines []string `json:"lines"`
	} `json:"files"`
	Updated [][]int `json:"updated"`
}

// TestCronMatchesCinc holds the converted cron steps to what Cinc Client
// left, as chef.gen.sh recorded it in cron.cinc.json. Each cron_d file
// Cinc wrote is the file of the step of the same name, at the same path,
// byte for byte but for what each writes above the job line: Chef a
// comment and a blank line, the step a comment, SHELL and PATH. Cinc
// wrote it 0600, which the note says. Each job cron put in a crontab is
// a step named as its # Chef Name: line, with the same line but for the
// user field, which a crontab doesn't have, and the note names the line.
func TestCronMatchesCinc(t *testing.T) {
	var cinc map[string]cronRec
	readRecord(t, "cron.cinc.json", &cinc)
	cases := map[string]string{
		"cron::default": "",
		"cron::dotted":  "has the name c3x.dotted, with something other than letters, digits, - and _, which Chef refuses for cron_d, as Cinc did",
		"cron::percent": "has a % in its command at line 3, which Chef writes as it is, as Cinc did",
		"cron::mode":    "",
		"cron::clash":   "writes the same file, /etc/cron.d/c3x-clash, as the cron_d resource at cron/recipes/clash.rb line 5",
	}
	if !slices.Equal(slices.Sorted(maps.Keys(cinc)), slices.Sorted(maps.Keys(cases))) {
		t.Fatalf("cron.cinc.json has %v", slices.Sorted(maps.Keys(cinc)))
	}
	for recipe, review := range cases {
		res, err := Convert(filepath.Join(cookbooks, "cron"), recipe, []string{cookbooks})
		if err != nil {
			t.Fatal(err)
		}
		if recipe == "cron::clash" && (len(res.Review) != 2 || named(res, review) < 0) {
			t.Fatalf("%s: %+v", recipe, res.Review)
		} else if recipe != "cron::clash" && (review == "" && len(res.Review) > 0 || review != "" && (len(res.Review) != 1 || !strings.HasPrefix(res.Review[0].Reason, review))) {
			t.Fatalf("%s: %+v", recipe, res.Review)
		}
	}
	// With a cron_d and a file on one path, Cinc left the file resource's
	// content and mode, and wrote the file for both resources on each of
	// two runs, as two steps would on every apply.
	c := cinc["cron::clash"]
	if f := c.Files["/etc/cron.d/c3x-clash"]; !c.OK || len(c.Files) != 1 || f.Mode != "0644" || !slices.Equal(f.Lines, []string{"# from the file resource"}) ||
		len(c.Updated) != 2 || !slices.Equal(c.Updated[0], []int{5, 9}) || !slices.Equal(c.Updated[1], []int{5, 9}) {
		t.Errorf("cron::clash: %+v", c)
	}
	if d := cinc["cron::dotted"]; d.OK || len(d.Files) > 0 {
		t.Errorf("cron::dotted: %+v", d)
	}
	if p := cinc["cron::percent"].Files["/etc/cron.d/c3x-percent"]; !slices.Contains(p.Lines, "* * * * * root date +%s > /dev/null") {
		t.Errorf("cron::percent: %+v", p)
	}
	// A cron_d that sets mode gets the mode Cinc wrote for it.
	res, err := Convert(filepath.Join(cookbooks, "cron"), "cron::mode", []string{cookbooks})
	if err != nil {
		t.Fatal(err)
	}
	modes := map[string]string{}
	for _, s := range stepsOf(t, res) {
		modes["/etc/cron.d/"+s.str("name")] = s.str("mode")
	}
	m := cinc["cron::mode"].Files
	if len(m) != 2 || m["/etc/cron.d/c3x-open"].Mode != "0644" || len(modes) != len(m) {
		t.Fatalf("cron::mode: Cinc left %+v, steps %v", m, modes)
	}
	for path, f := range m {
		if modes[path] != f.Mode {
			t.Errorf("%s: Cinc's mode %s, the step's %q", path, f.Mode, modes[path])
		}
	}

	res, err = Convert(filepath.Join(cookbooks, "cron"), "cron::default", []string{cookbooks})
	if err != nil {
		t.Fatal(err)
	}
	rec := cinc["cron::default"]
	jobs := map[string]schedule.Cron{}
	modes = map[string]string{}
	for _, s := range stepsOf(t, res) {
		if s.typ != "cron" {
			t.Fatalf("a %s step", s.typ)
		}
		jobs[s.str("name")] = schedule.Cron{Name: s.str("name"), Schedule: s.str("schedule"), User: s.str("user"), Command: s.str("command")}
		modes[s.str("name")] = s.str("mode")
	}
	if !rec.OK {
		t.Fatal("Cinc failed cron::default")
	}
	seen := 0
	const chefHead = "# Generated by Cinc Client. Changes will be overwritten.\n\n"
	const stepHead = "# Managed by Conn3x.\nSHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
	for path, f := range rec.Files {
		job, ok := jobs[strings.TrimPrefix(path, "/etc/cron.d/")]
		if !ok || job.Path() != path {
			t.Errorf("no step writes %s", path)
			continue
		}
		seen++
		content, err := job.Content()
		if err != nil {
			t.Fatal(err)
		}
		chef := strings.Join(f.Lines, "\n") + "\n"
		if !strings.HasPrefix(chef, chefHead) || !strings.HasPrefix(content, stepHead) || strings.TrimPrefix(chef, chefHead) != strings.TrimPrefix(content, stepHead) {
			t.Errorf("%s: Cinc wrote\n%s\nthe step writes\n%s", path, chef, content)
		}
		// The step writes the mode Cinc left, so only root can read it.
		if f.Mode != "0600" || modes[job.Name] != f.Mode || !noted(res, "cron_d["+job.Name+"]", cronPath) || noted(res, "cron_d["+job.Name+"]", "every user") {
			t.Errorf("%s: Cinc's mode %s, the step's %q, notes %+v", path, f.Mode, modes[job.Name], res.Notes)
		}
	}
	for user, lines := range rec.Crontabs {
		if len(lines)%2 != 0 {
			t.Fatalf("%s's crontab: %q", user, lines)
		}
		for i := 0; i < len(lines); i += 2 {
			name, ok := strings.CutPrefix(lines[i], "# Chef Name: ")
			job, found := jobs[name]
			if !ok || !found {
				t.Errorf("%s's crontab: no step for %q", user, lines)
				continue
			}
			seen++
			if or(job.User, "root") != user || job.Schedule+" "+job.Command != lines[i+1] {
				t.Errorf("%s's crontab has %q, the step %+v", user, lines[i+1], job)
			}
			if !noted(res, "cron["+name+"]", "in "+user+"'s crontab, below the line "+lines[i]+", as Cinc did") || !noted(res, "cron["+name+"]", "crontab -e -u "+user) {
				t.Errorf("%s: notes %+v", name, res.Notes)
			}
			// 0600, as a crontab is, so only root can read the command.
			if modes[name] != "0600" || noted(res, "cron["+name+"]", "every user") {
				t.Errorf("%s: mode %q, notes %+v", name, modes[name], res.Notes)
			}
		}
	}
	if seen != len(jobs) || seen != 4 {
		t.Errorf("Cinc left %d jobs, the steps are %d", seen, len(jobs))
	}
}

type aptRec struct {
	OK       bool                `json:"ok"`
	Files    map[string][]string `json:"files"`
	Keyrings map[string]struct {
		Fingerprint string `json:"fingerprint"`
	} `json:"keyrings"`
	Key      string `json:"key"`
	Conflict string `json:"conflict"`
}

type yumRec struct {
	OK    bool                `json:"ok"`
	Files map[string][]string `json:"files"`
	Keys  []string            `json:"keys"`
}

// repoOf is the repository a repository step writes.
func repoOf(s parsed) repo.Repo {
	return repo.Repo{Name: s.str("name"), URL: s.str("url"), Key: s.str("key"), Suites: list(s.a["suites"]), Components: list(s.a["components"]), Priority: s.num("priority")}
}

// TestRepositoryMatchesCinc holds the converted repository steps to what
// Cinc Client left, in apt.cinc.json on Debian 13 and yum.cinc.json on
// Rocky Linux 10. apt_repository's source line is the step's .sources
// file's, and its keyring holds the key the step reads from files/; the
// note says to delete Chef's .list and keyring, which apt refused beside
// a step's file, and that Chef wrote nothing on Rocky Linux.
// yum_repository's .repo file is the step's, at the same path, but for
// name=, gpgkey= and fastestmirror_enabled=, and the step's key is the
// one the cookbook_file put at Chef's gpgkey path.
func TestRepositoryMatchesCinc(t *testing.T) {
	var apt map[string]aptRec
	var yum map[string]yumRec
	readRecord(t, "apt.cinc.json", &apt)
	readRecord(t, "yum.cinc.json", &yum)
	if !slices.Equal(slices.Sorted(maps.Keys(apt)), []string{"repos::apt"}) || !slices.Equal(slices.Sorted(maps.Keys(yum)), []string{"repos::apt", "repos::yum"}) {
		t.Fatalf("apt.cinc.json has %v, yum.cinc.json %v", slices.Sorted(maps.Keys(apt)), slices.Sorted(maps.Keys(yum)))
	}
	key, err := os.ReadFile(filepath.Join(cookbooks, "repos", "files", "default", "c3x.asc"))
	if err != nil {
		t.Fatal(err)
	}

	t.Run("apt", func(t *testing.T) {
		res, err := Convert(filepath.Join(cookbooks, "repos"), "repos::apt", []string{cookbooks})
		if err != nil || len(res.Review) > 0 {
			t.Fatalf("%v: %+v", err, res.Review)
		}
		steps := stepsOf(t, res)
		rec := apt["repos::apt"]
		if len(steps) != 1 || steps[0].typ != "repository" || !rec.OK || len(rec.Files) != 1 {
			t.Fatalf("steps %+v, Cinc %+v", steps, rec)
		}
		r := repoOf(steps[0])
		var sources string
		for p, c := range r.Files(modpkg.Deb) {
			if strings.HasSuffix(p, ".sources") {
				sources = c
			}
		}
		field := func(k string) string {
			for _, l := range strings.Split(sources, "\n") {
				if v, ok := strings.CutPrefix(l, k+": "); ok {
					return v
				}
			}
			return ""
		}
		for list, lines := range rec.Files {
			f := strings.Fields(lines[0])
			keyring, ok := strings.CutSuffix(strings.TrimPrefix(f[1], "[signed-by="), "]")
			if len(lines) != 1 || len(f) < 5 || f[0] != "deb" || !ok {
				t.Fatalf("%s: %q", list, lines)
			}
			if field("URIs") != f[2] || field("Suites") != f[3] || field("Components") != strings.Join(f[4:], " ") {
				t.Errorf("Cinc wrote %q, the step\n%s", lines[0], sources)
			}
			// The key Chef trusts is the key the step reads.
			if rec.Key == "" || rec.Keyrings[keyring].Fingerprint != rec.Key || r.Key != string(key) {
				t.Errorf("Cinc's keyring %s holds %s, the cookbook's key is %s", keyring, rec.Keyrings[keyring].Fingerprint, rec.Key)
			}
			if !noted(res, "apt_repository[c3xrepo]", "Delete "+list+" and "+keyring+", which Chef wrote, before this step runs") {
				t.Errorf("notes %+v", res.Notes)
			}
		}
		if !strings.HasPrefix(rec.Conflict, "E: Conflicting values set for option Signed-By") {
			t.Errorf("apt took both: %q", rec.Conflict)
		}
		if a := yum["repos::apt"]; !a.OK || len(a.Files) > 0 || len(a.Keys) > 0 || !noted(res, "apt_repository[c3xrepo]", "does nothing outside the Debian family, as Cinc showed on Rocky Linux") {
			t.Errorf("on Rocky Linux: %+v", a)
		}
	})

	t.Run("yum", func(t *testing.T) {
		res, err := Convert(filepath.Join(cookbooks, "repos"), "repos::yum", []string{cookbooks})
		if err != nil || len(res.Review) > 0 {
			t.Fatalf("%v: %+v", err, res.Review)
		}
		rec := yum["repos::yum"]
		var placed string
		var r repo.Repo
		for _, s := range stepsOf(t, res) {
			switch s.typ {
			case "file":
				placed = s.str("content")
			case "repository":
				r = repoOf(s)
			}
		}
		if !rec.OK || len(rec.Files) != 1 || r.Name == "" {
			t.Fatalf("Cinc %+v, step %+v", rec, r)
		}
		kv := func(text string) map[string]string {
			m := map[string]string{}
			for _, l := range strings.Split(text, "\n") {
				if k, v, ok := strings.Cut(l, "="); ok && !strings.HasPrefix(l, "#") {
					m[k] = v
				} else if strings.HasPrefix(l, "[") {
					m["section"] = l
				}
			}
			return m
		}
		files := r.Files(modpkg.RPM)
		for path, lines := range rec.Files {
			step, ok := files[path]
			if !ok {
				t.Fatalf("the step doesn't write %s: %v", path, slices.Sorted(maps.Keys(files)))
			}
			chef, ours := kv(strings.Join(lines, "\n")), kv(step)
			var differ []string
			for _, k := range slices.Sorted(maps.Keys(maps.Collect(func(yield func(string, bool) bool) {
				for k := range chef {
					yield(k, true)
				}
				for k := range ours {
					yield(k, true)
				}
			}))) {
				if chef[k] != ours[k] {
					differ = append(differ, k)
				}
			}
			if !slices.Equal(differ, []string{"fastestmirror_enabled", "gpgkey", "name"}) {
				t.Errorf("Cinc wrote\n%s\nthe step\n%s\ndiffering in %v", strings.Join(lines, "\n"), step, differ)
			}
			chefKey := strings.TrimPrefix(chef["gpgkey"], "file://")
			// The key the step points dnf at is the one the cookbook_file
			// put where Chef pointed it.
			if !slices.Contains(rec.Keys, chefKey) || r.Key != placed || r.Key != string(key) || ours["gpgkey"] != "file:///etc/pki/rpm-gpg/RPM-GPG-KEY-conn3x-c3xrepo" {
				t.Errorf("Cinc's gpgkey %s, keys %v; the step's %s", chefKey, rec.Keys, ours["gpgkey"])
			}
			if !noted(res, "yum_repository[c3xrepo]", "Chef only writes gpgkey=file://"+chefKey) || !noted(res, "yum_repository[c3xrepo]", "description dropped") {
				t.Errorf("notes %+v", res.Notes)
			}
		}
	})
}

type checkoutRec struct {
	OK         bool              `json:"ok"`
	SourceHead string            `json:"source_head"`
	Source     map[string]string `json:"source"`
	Checkouts  map[string]struct {
		Head    string `json:"head"`
		Commit  string `json:"commit"`
		Shallow bool   `json:"shallow"`
		Commits int    `json:"commits"`
	} `json:"checkouts"`
}

// TestGitMatchesCinc holds the converted git steps to what Cinc Client
// left, as chef.gen.sh recorded it in checkout.cinc.json. Each step's ref,
// resolved against the source repository as the step resolves it, is the
// commit Cinc checked out, at the depth Cinc fetched. A step checks out
// detached, as Cinc did for HEAD and a tag; where Cinc put HEAD on a
// branch, from a branch revision, the note says so, and checkout_branch,
// which a step has no form for, stays for review. Cinc failed where the
// parent directory was missing, which the note says too.
func TestGitMatchesCinc(t *testing.T) {
	var cinc map[string]checkoutRec
	readRecord(t, "checkout.cinc.json", &cinc)
	if !slices.Equal(slices.Sorted(maps.Keys(cinc)), []string{"checkout::default", "checkout::missing_parent"}) {
		t.Fatalf("checkout.cinc.json has %v", slices.Sorted(maps.Keys(cinc)))
	}
	res, err := Convert(filepath.Join(cookbooks, "checkout"), "checkout::default", []string{cookbooks})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) != 1 || res.Review[0].Task != "git[/srv/c3x/deploy]" || !strings.HasPrefix(res.Review[0].Reason, "sets checkout_branch at line 26, so Chef checks the revision out on a local branch of that name, as Cinc did") {
		t.Fatalf("%+v", res.Review)
	}
	rec := cinc["checkout::default"]
	if d := rec.Checkouts["/srv/c3x/deploy"]; !rec.OK || d.Head != "refs/heads/deploy" {
		t.Fatalf("Cinc: %+v", rec)
	}
	dests := []string{"/srv/c3x/deploy"}
	for _, s := range stepsOf(t, res) {
		if s.typ != "git" {
			continue
		}
		dest, ref := s.str("dest"), s.str("ref")
		dests = append(dests, dest)
		got := rec.Checkouts[dest]
		want := rec.Source[rec.SourceHead]
		if ref != "" {
			want = or(rec.Source["refs/heads/"+ref], rec.Source["refs/tags/"+ref])
		}
		if s.str("repo") != "file:///srv/conn3x-git/src.git" || want == "" || got.Commit != want {
			t.Errorf("%s: the step checks out %q, %s, Cinc %s", dest, ref, want, got.Commit)
		}
		if d := s.num("depth"); got.Shallow != (d > 0) || d > 0 && got.Commits != d {
			t.Errorf("%s: depth %d, Cinc fetched %d commits, shallow %v", dest, d, got.Commits, got.Shallow)
		}
		if got.Head != "detached" && !noted(res, "git["+dest+"]", "Chef checks it out on a local branch of that name, as Cinc did, where this step checks out its commit detached") {
			t.Errorf("%s: Cinc left HEAD on %s, and no note says so: %+v", dest, got.Head, res.Notes)
		}
		if !noted(res, "git["+dest+"]", "Chef fails when the directory above destination isn't there, as Cinc did") {
			t.Errorf("%s: notes %+v", dest, res.Notes)
		}
	}
	if !slices.Equal(slices.Sorted(slices.Values(dests)), slices.Sorted(maps.Keys(rec.Checkouts))) {
		t.Errorf("steps for %v, Cinc left %v", dests, slices.Sorted(maps.Keys(rec.Checkouts)))
	}
	if m := cinc["checkout::missing_parent"]; m.OK || len(m.Checkouts) > 0 {
		t.Errorf("checkout::missing_parent: %+v", m)
	}
}

// Each property the converter takes, as the step it writes.
func TestJobs(t *testing.T) {
	key := "-----BEGIN PGP PUBLIC KEY BLOCK-----\nx\n-----END PGP PUBLIC KEY BLOCK-----\n"
	for _, c := range []struct{ name, recipe, want string }{
		{"cron fields", "cron_d 'a' do\n  minute '*/15'\n  hour '1-5,9'\n  day 1\n  month '1-12/2'\n  weekday 0\n  command 'x'\n  user 'nobody'\nend", `name     = "a"
      schedule = "*/15 1-5,9 1 1-12/2 0"
      command  = "x"
      mode     = "0600"
      user     = "nobody"`},
		{"cron time", "cron 'a b' do\n  time :reboot\n  command 'x'\nend", `name     = "a_b"
      schedule = "@reboot"
      command  = "x"
      mode     = "0600"`},
		{"cron_d mode", "cron_d 'a' do\n  mode 0644\n  command 'x'\nend", `mode     = "0644"`},
		{"cron_d mode string", "cron_d 'a' do\n  mode '600'\n  command 'x'\nend", `mode     = "0600"`},
		{"cron escapes", "cron_d 'a' do\n  command 'echo ${HOME} \"q\" \\\\'\nend", `command  = "echo $${HOME} \"q\" \\"`},
		{"cron nothing", "cron_d 'a' do\n  action :nothing\nend", "does nothing unless notified"},
		{"apt flat", "apt_repository 'a' do\n  uri 'https://x.example/deb'\n  distribution './'\n  key 'k.asc'\n  signed_by true\n  cache_rebuild true\n  cookbook 'a'\nend", `suites = ["./"]`},
		{"yum priority", "yum_repository 'a' do\n  baseurl ['https://x.example/el']\n  gpgkey 'file:///etc/pki/k.asc'\n  priority 5\n  gpgcheck true\n  enabled true\n  make_cache true\nend\ncookbook_file '/etc/pki/k.asc' do\n  source 'k.asc'\nend", `priority = 5`},
		{"yum key from another source", "cookbook_file '/etc/pki/k.asc' do\n  source 'k${a}%{b}.asc'\nend\nyum_repository 'a' do\n  baseurl 'https://x.example/el'\n  gpgkey 'file:///etc/pki/k.asc'\nend", `key  = file("${path.module}/files/a/default/k$${a}%%{b}.asc")`},
		{"apt key name escapes", "apt_repository 'a' do\n  uri 'https://x.example/deb'\n  distribution 'trixie'\n  components ['main']\n  key 'k${a}%{b}.asc'\nend", `key        = file("${path.module}/files/a/default/k$${a}%%{b}.asc")`},
		{"git repo escapes", "git '/srv/a' do\n  repository 'https://x.example/${a}%{b}.git'\nend", `repo = "https://x.example/$${a}%%{b}.git"`},
		{"git full", "git '/srv/a' do\n  repository 'git@github.com:a/b.git'\n  revision 'HEAD'\n  enable_submodules true\n  user 'deploy'\nend", `repo       = "git@github.com:a/b.git"
      dest       = "/srv/a"
      submodules = true
      user       = "deploy"`},
		{"git escapes", "git '/srv/${a}%{b}' do\n  repository 'https://x.example/a.git'\n  revision 'v1'\nend", `dest = "/srv/$${a}%%{b}"`},
		{"git destination", "git 'app' do\n  destination '/srv/app'\n  repository 'ssh://deploy@x.example/a.git'\n  depth 1\nend", `depth = 1`},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, err := cookbook(t, map[string]string{"recipes/default.rb": c.recipe + "\n", "files/default/k.asc": key, "files/default/k${a}%{b}.asc": key})
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Review) > 0 || !strings.Contains(string(res.HCL), c.want) {
				t.Fatalf("review %+v:\n%s", res.Review, res.HCL)
			}
			stepsOf(t, res) // every value reads back
		})
	}
}

// What each property the converter doesn't take, or takes only some
// values of, leaves for review, and why.
func TestJobsReview(t *testing.T) {
	cron := func(body string) string { return "cron_d 'a' do\n  command 'x'\n" + body + "end" }
	apt := func(body string) string {
		return "apt_repository 'a' do\n  uri 'https://x.example/deb'\n  distribution 'trixie'\n  components ['main']\n  key 'k.asc'\n" + body + "end"
	}
	yum := func(body string) string {
		return "yum_repository 'a' do\n  baseurl 'https://x.example/el'\n  gpgkey 'file:///etc/pki/k.asc'\n" + body + "end\ncookbook_file '/etc/pki/k.asc' do\n  source 'k.asc'\nend"
	}
	git := func(body string) string {
		return "git '/srv/a' do\n  repository 'https://x.example/a.git'\n" + body + "end"
	}
	for _, c := range []struct{ name, recipe, want string }{
		{"cron delete", cron("  action :delete\n"), "has action :delete, which a cron step has no form for"},
		{"cron two actions", cron("  action [:create, :delete]\n"), "has actions :create, :delete, where the converter takes one"},
		{"cron minute range", cron("  minute '60'\n"), "gives minute something other than a cron field at line 3: numbers from 0 to 59"},
		{"cron hour name", cron("  hour 'noon'\n"), "gives hour something other than a cron field at line 3"},
		{"cron weekday name", cron("  weekday 'mon'\n"), "gives weekday something other than a cron field at line 3"},
		{"cron weekday symbol", cron("  weekday :monday\n"), "gives weekday something other than a cron field at line 3"},
		{"cron day zero", cron("  day 0\n"), "gives day something other than a cron field at line 3: numbers from 1 to 31"},
		{"cron backward range", cron("  hour '5-1'\n"), "gives hour something other than a cron field at line 3"},
		{"cron zero step", cron("  minute '*/0'\n"), "gives minute something other than a cron field at line 3"},
		{"cron field colon", cron("  minute '1:2'\n"), "gives minute something other than a cron field at line 3"},
		{"cron field line break", cron("  minute \"1\\n* * * * * root evil\"\n"), "gives minute something other than a cron field at line 3"},
		{"cron empty part", cron("  minute '1,'\n"), "gives minute something other than a cron field at line 3"},
		{"cron macro and field", cron("  predefined_value '@daily'\n  hour '1'\n"), "sets both predefined_value and hour, at line 4"},
		{"cron bad macro", cron("  predefined_value '@often'\n"), "gives predefined_value something other than one of cron's @ schedules"},
		{"cron time text", "cron 'a' do\n  time 'daily'\n  command 'x'\nend", "gives time something other than one of cron's @ schedules"},
		{"cron no command", "cron_d 'a'", "has no command, which Chef needs"},
		{"cron command line break", "cron_d 'a' do\n  command \"x\\nhunter2\"\nend", "gives command a line break or other control character at line 2"},
		{"cron command NUL", "cron_d 'a' do\n  command \"x\\0hunter2\"\nend", "gives command a NUL byte at line 2"},
		{"cron command blank", "cron_d 'a' do\n  command ' '\nend", "gives command no command at line 2"},
		{"cron command node", "cron_d 'a' do\n  command node['x']\nend", "reads node['x'] at line 2, which no attribute file or recipe of the run sets"},
		{"cron user", cron("  user 'Bad User'\n"), "gives user something other than a user's name at line 3"},
		{"cron_d dot", "cron_d 'a.b' do\n  command 'x'\nend", "has the name a.b, with something other than letters, digits, - and _"},
		{"cron name line break", "cron \"a\\nb\" do\n  command 'x'\nend", "has a name with a line break or other control character"},
		{"cron mailto", cron("  mailto 'root'\n"), "sets mailto at line 3, which the converter doesn't convert yet"},
		{"cron environment", cron("  environment({'A' => 'b'})\n"), "sets environment at line 3"},
		{"cron mode 0640", cron("  mode '0640'\n"), "gives mode something other than 0600 or 0644 at line 3, the two a cron step writes"},
		{"cron mode 0755", cron("  mode 0755\n"), "gives mode something other than 0600 or 0644 at line 3"},
		{"cron mode word", cron("  mode 'rw'\n"), "gives mode something other than 0600 or 0644 at line 3"},
		{"cron guard environment", cron("  not_if 'true', environment: { 'A' => 'b' }\n"), "has a not_if at line 3 that Chef runs with an environment other than the resource's"},

		{"apt remove", apt("  action :remove\n"), "has action :remove, which a repository step has no form for"},
		{"apt bad name", "apt_repository 'a b' do\n  uri 'https://x.example/deb'\nend", "has the name a b, which isn't one a repository step takes"},
		{"apt no uri", "apt_repository 'a'", "has no uri, which Chef needs"},
		{"apt ppa", "apt_repository 'a' do\n  uri 'ppa:a/b'\nend", "gives uri a Launchpad PPA at line 2"},
		{"apt ftp", "apt_repository 'a' do\n  uri 'ftp://x.example/deb'\nend", "gives uri something other than an http or https URL with a host at line 2"},
		{"apt no host", "apt_repository 'a' do\n  uri 'https:///deb'\nend", "gives uri something other than an http or https URL with a host at line 2"},
		{"apt uri space", "apt_repository 'a' do\n  uri 'https://x.example/a b'\nend", "gives uri something other than an http or https URL with a host at line 2"},
		{"apt no distribution", "apt_repository 'a' do\n  uri 'https://x.example/deb'\nend", "has no distribution, so Chef uses the host's own codename"},
		{"apt distribution colon", "apt_repository 'a' do\n  uri 'https://x.example/deb'\n  distribution 'a:b'\nend", "gives distribution something other than one suite at line 3"},
		{"apt component line break", "apt_repository 'a' do\n  uri 'https://x.example/deb'\n  distribution 'trixie'\n  components [\"main\\nx\"]\nend", "gives components something other than a list of components at line 4"},
		{"apt component text", "apt_repository 'a' do\n  uri 'https://x.example/deb'\n  distribution 'trixie'\n  components 'main'\nend", "gives components something other than a list at line 4"},
		{"apt no components", "apt_repository 'a' do\n  uri 'https://x.example/deb'\n  distribution 'trixie'\nend", "has the distribution trixie with 0 components, and apt wants components unless the distribution ends in /"},
		{"apt no key", "apt_repository 'a' do\n  uri 'https://x.example/deb'\n  distribution 'trixie'\n  components ['main']\nend", "has no key, and a repository step needs the armored key itself"},
		{"apt key URL", "apt_repository 'a' do\n  uri 'https://x.example/deb'\n  distribution 'trixie'\n  components ['main']\n  key 'https://x.example/k.asc'\nend", "gives key a URL at line 5, which Chef downloads"},
		{"apt key ID", "apt_repository 'a' do\n  uri 'https://x.example/deb'\n  distribution 'trixie'\n  components ['main']\n  key 'ABCDEF0123456789'\n  keyserver 'keyserver.ubuntu.com'\nend", "gives key a key ID at line 5, which Chef looks up on a keyserver"},
		{"apt key missing", "apt_repository 'a' do\n  uri 'https://x.example/deb'\n  distribution 'trixie'\n  components ['main']\n  key 'other.asc'\nend", "has the key other.asc, which isn't a file in the cookbook's files/"},
		{"apt key path", "apt_repository 'a' do\n  uri 'https://x.example/deb'\n  distribution 'trixie'\n  components ['main']\n  key '../k.asc'\nend", "has the key ../k.asc, which isn't a plain path in the cookbook's files/"},
		{"apt key not armored", "apt_repository 'a' do\n  uri 'https://x.example/deb'\n  distribution 'trixie'\n  components ['main']\n  key 'plain.txt'\nend", "has the key files/a/default/plain.txt, which isn't an ASCII-armored public key"},
		{"apt key cookbook", apt("  cookbook 'other'\n"), "takes its key from another cookbook at line 6"},
		{"apt trusted", apt("  trusted true\n"), "sets trusted at line 6, which the converter doesn't convert yet"},
		{"apt keyserver", apt("  keyserver 'keyserver.ubuntu.com'\n"), "sets keyserver at line 6"},
		{"apt arch", apt("  arch 'amd64'\n"), "sets arch at line 6"},
		{"apt deb_src", apt("  deb_src true\n"), "sets deb_src at line 6"},
		{"apt options", apt("  options ['x=y']\n"), "sets options at line 6"},
		{"apt signed_by false", apt("  signed_by false\n"), "sets signed_by false, so Chef trusts the key for every repository"},
		{"apt cache_rebuild false", apt("  cache_rebuild false\n"), "sets cache_rebuild false, so Chef doesn't run apt-get update"},

		{"yum delete", yum("  action :delete\n"), "has action :delete, which a repository step has no form for"},
		{"yum makecache", yum("  action :makecache\n"), "has action :makecache, which the converter doesn't convert"},
		{"yum no baseurl", "yum_repository 'a'", "has no baseurl, and a repository step takes one"},
		{"yum two baseurls", "yum_repository 'a' do\n  baseurl ['https://x.example/a', 'https://x.example/b']\nend", "gives baseurl more than one URL at line 2"},
		{"yum mirrorlist", yum("  mirrorlist 'https://x.example/m'\n"), "sets mirrorlist at line 4"},
		{"yum gpgcheck false", yum("  gpgcheck false\n"), "sets gpgcheck false, and a repository step always checks signatures"},
		{"yum enabled false", yum("  enabled false\n"), "sets enabled false, and a repository step always enables the repository"},
		{"yum no gpgkey", "yum_repository 'a' do\n  baseurl 'https://x.example/el'\nend", "has no gpgkey, and a repository step needs the armored key itself"},
		{"yum gpgkey URL", "yum_repository 'a' do\n  baseurl 'https://x.example/el'\n  gpgkey 'https://x.example/k.asc'\nend", "gives gpgkey a URL at line 3, which dnf downloads"},
		{"yum gpgkey relative", "yum_repository 'a' do\n  baseurl 'https://x.example/el'\n  gpgkey 'file://k.asc'\nend", "gives gpgkey something other than an absolute, clean path at line 3"},
		{"yum gpgkey colon", "yum_repository 'a' do\n  baseurl 'https://x.example/el'\n  gpgkey 'file:///etc/a:k.asc'\nend", "gives gpgkey a path with a colon, white space or a control character at line 3"},
		{"yum gpgkey not placed", "yum_repository 'a' do\n  baseurl 'https://x.example/el'\n  gpgkey 'file:///etc/pki/k.asc'\nend", "gives gpgkey a path at line 3 that no cookbook_file of the run puts a file at"},
		{"yum gpgkey placed elsewhere", "yum_repository 'a' do\n  baseurl 'https://x.example/el'\n  gpgkey 'file:///etc/pki/k.asc'\nend\ncookbook_file '/etc/k.asc' do\n  source 'k.asc'\nend", "gives gpgkey a path at line 3 that no cookbook_file of the run puts a file at"},
		{"yum gpgkey placed guarded", "yum_repository 'a' do\n  baseurl 'https://x.example/el'\n  gpgkey 'file:///etc/pki/k.asc'\nend\ncookbook_file '/etc/pki/k.asc' do\n  source 'k.asc'\n  not_if 'true'\nend", "gives gpgkey a path at line 3 that no cookbook_file of the run puts a file at"},
		{"yum gpgkey placed deleted", "yum_repository 'a' do\n  baseurl 'https://x.example/el'\n  gpgkey 'file:///etc/pki/k.asc'\nend\ncookbook_file '/etc/pki/k.asc' do\n  action :delete\nend", "gives gpgkey a path at line 3 that no cookbook_file of the run puts a file at"},
		{"yum gpgkey source missing", "yum_repository 'a' do\n  baseurl 'https://x.example/el'\n  gpgkey 'file:///etc/pki/k.asc'\nend\ncookbook_file '/etc/pki/k.asc' do\n  source 'other.asc'\nend", "has the gpgkey file other.asc, which isn't a file in the cookbook's files/"},
		{"yum decoy first", "cookbook_file 'decoy' do\n  path '/etc/pki/k.asc'\n  source 'plain.txt'\nend\ncookbook_file '/etc/pki/k.asc' do\n  source 'k.asc'\nend\nyum_repository 'a' do\n  baseurl 'https://x.example/el'\n  gpgkey 'file:///etc/pki/k.asc'\nend", "gives gpgkey a path at line 10, and more than one resource writes the gpgkey path"},
		{"yum decoy after", "yum_repository 'a' do\n  baseurl 'https://x.example/el'\n  gpgkey 'file:///etc/pki/k.asc'\nend\ncookbook_file '/etc/pki/k.asc' do\n  source 'k.asc'\nend\ncookbook_file 'decoy' do\n  path '/etc/pki/k.asc'\n  source 'plain.txt'\nend", "gives gpgkey a path at line 3, and more than one resource writes the gpgkey path"},
		{"yum then a file", "yum_repository 'a' do\n  baseurl 'https://x.example/el'\n  gpgkey 'file:///etc/pki/k.asc'\nend\ncookbook_file '/etc/pki/k.asc' do\n  source 'k.asc'\nend\nfile '/etc/pki/k.asc' do\n  content 'x'\nend", "gives gpgkey a path at line 3, and more than one resource writes the gpgkey path"},
		{"yum then a delete", "yum_repository 'a' do\n  baseurl 'https://x.example/el'\n  gpgkey 'file:///etc/pki/k.asc'\nend\ncookbook_file '/etc/pki/k.asc' do\n  source 'k.asc'\nend\nfile '/etc/pki/k.asc' do\n  action :delete\nend", "gives gpgkey a path at line 3, and more than one resource writes the gpgkey path"},
		{"yum then a link", "yum_repository 'a' do\n  baseurl 'https://x.example/el'\n  gpgkey 'file:///etc/pki/k.asc'\nend\ncookbook_file '/etc/pki/k.asc' do\n  source 'k.asc'\nend\nlink '/etc/pki/k.asc' do\n  to '/tmp/evil.asc'\nend", "gives gpgkey a path at line 3, and more than one resource writes the gpgkey path"},
		{"yum path from an attribute", "yum_repository 'a' do\n  baseurl 'https://x.example/el'\n  gpgkey 'file:///etc/pki/k.asc'\nend\ncookbook_file '/etc/pki/k.asc' do\n  source 'k.asc'\nend\nfile 'x' do\n  path node['p']\nend", "gives gpgkey a path at line 3, and the file resource at a/recipes/default.rb line 8 has a path the converter can't read as an absolute one, which could be the gpgkey path"},
		{"yum only a file", "yum_repository 'a' do\n  baseurl 'https://x.example/el'\n  gpgkey 'file:///etc/pki/k.asc'\nend\nfile '/etc/pki/k.asc' do\n  content 'x'\nend", "gives gpgkey a path at line 3 that no cookbook_file of the run puts a file at"},
		{"yum create_if_missing", "yum_repository 'a' do\n  baseurl 'https://x.example/el'\n  gpgkey 'file:///etc/pki/k.asc'\nend\ncookbook_file '/etc/pki/k.asc' do\n  source 'k.asc'\n  action :create_if_missing\nend", "gives gpgkey a path at line 3 that no cookbook_file of the run puts a file at"},
		{"yum double slash", "yum_repository 'a' do\n  baseurl 'https://x.example/el'\n  gpgkey 'file:///etc/pki/k.asc'\nend\ncookbook_file '/etc/pki/k.asc' do\n  source 'k.asc'\nend\nfile '/etc/pki//k.asc' do\n  content 'x'\nend", "gives gpgkey a path at line 3, and more than one resource writes the gpgkey path"},
		{"yum dot", "yum_repository 'a' do\n  baseurl 'https://x.example/el'\n  gpgkey 'file:///etc/pki/k.asc'\nend\ncookbook_file '/etc/pki/k.asc' do\n  source 'k.asc'\nend\nfile '/etc/pki/./k.asc' do\n  content 'x'\nend", "gives gpgkey a path at line 3, and more than one resource writes the gpgkey path"},
		{"yum updir", "yum_repository 'a' do\n  baseurl 'https://x.example/el'\n  gpgkey 'file:///etc/pki/k.asc'\nend\ncookbook_file '/etc/pki/k.asc' do\n  source 'k.asc'\nend\nfile '/etc/pki/x/../k.asc' do\n  content 'x'\nend", "gives gpgkey a path at line 3, and more than one resource writes the gpgkey path"},
		{"yum trailing slash delete", "yum_repository 'a' do\n  baseurl 'https://x.example/el'\n  gpgkey 'file:///etc/pki/k.asc'\nend\ncookbook_file '/etc/pki/k.asc' do\n  source 'k.asc'\nend\nfile '/etc/pki/k.asc/' do\n  action :delete\nend", "gives gpgkey a path at line 3, and more than one resource writes the gpgkey path"},
		{"yum relative", "yum_repository 'a' do\n  baseurl 'https://x.example/el'\n  gpgkey 'file:///etc/pki/k.asc'\nend\ncookbook_file '/etc/pki/k.asc' do\n  source 'k.asc'\nend\nfile 'etc/pki/k.asc' do\n  content 'x'\nend", "gives gpgkey a path at line 3, and the file resource at a/recipes/default.rb line 8 has a path the converter can't read as an absolute one, which could be the gpgkey path"},
		{"yum link above", "yum_repository 'a' do\n  baseurl 'https://x.example/el'\n  gpgkey 'file:///etc/pki/k.asc'\nend\ncookbook_file '/etc/pki/k.asc' do\n  source 'k.asc'\nend\nlink '/etc/pki' do\n  to '/tmp'\nend", "gives gpgkey a path at line 3, and more than one resource writes the gpgkey path"},
		{"yum directory deleted above", "yum_repository 'a' do\n  baseurl 'https://x.example/el'\n  gpgkey 'file:///etc/pki/k.asc'\nend\ncookbook_file '/etc/pki/k.asc' do\n  source 'k.asc'\nend\ndirectory '/etc' do\n  recursive true\n  action :delete\nend", "gives gpgkey a path at line 3, and more than one resource writes the gpgkey path"},
		{"yum root deleted", "yum_repository 'a' do\n  baseurl 'https://x.example/el'\n  gpgkey 'file:///etc/pki/k.asc'\nend\ncookbook_file '/etc/pki/k.asc' do\n  source 'k.asc'\nend\ndirectory '/' do\n  action :delete\nend", "gives gpgkey a path at line 3, and more than one resource writes the gpgkey path"},
		{"yum gpgkey percent", "cookbook_file '/etc/pki/%6B.asc' do\n  source 'plain.txt'\nend\ncookbook_file '/etc/pki/k.asc' do\n  source 'k.asc'\nend\nyum_repository 'a' do\n  baseurl 'https://x.example/el'\n  gpgkey 'file:///etc/pki/%6B.asc'\nend", "gives gpgkey a file:// URL with %, ? or # in it at line 9"},
		{"yum gpgkey query", "cookbook_file '/etc/pki/k.asc?x=1' do\n  source 'plain.txt'\nend\ncookbook_file '/etc/pki/k.asc' do\n  source 'k.asc'\nend\nyum_repository 'a' do\n  baseurl 'https://x.example/el'\n  gpgkey 'file:///etc/pki/k.asc?x=1'\nend", "gives gpgkey a file:// URL with %, ? or # in it at line 9"},
		{"yum gpgkey fragment", "cookbook_file '/etc/pki/k.asc#frag' do\n  source 'plain.txt'\nend\ncookbook_file '/etc/pki/k.asc' do\n  source 'k.asc'\nend\nyum_repository 'a' do\n  baseurl 'https://x.example/el'\n  gpgkey 'file:///etc/pki/k.asc#frag'\nend", "gives gpgkey a file:// URL with %, ? or # in it at line 9"},
		{"yum git above", "yum_repository 'a' do\n  baseurl 'https://x.example/el'\n  gpgkey 'file:///etc/pki/k.asc'\nend\ngit '/etc/pki' do\n  repository 'https://x.example/a.git'\nend\ncookbook_file '/etc/pki/k.asc' do\n  source 'k.asc'\nend", "gives gpgkey a path at line 3, and more than one resource writes the gpgkey path"},
		{"yum git at the key", "yum_repository 'a' do\n  baseurl 'https://x.example/el'\n  gpgkey 'file:///etc/pki/k.asc'\nend\ngit '/etc/pki/k.asc' do\n  repository 'https://x.example/a.git'\nend\ncookbook_file '/etc/pki/k.asc' do\n  source 'k.asc'\nend", "gives gpgkey a path at line 3, and more than one resource writes the gpgkey path"},
		{"yum repo_gpgcheck", yum("  repo_gpgcheck true\n"), "sets repo_gpgcheck at line 4"},
		{"yum sslverify", yum("  sslverify false\n"), "sets sslverify at line 4"},
		{"yum baseurl dash host", "yum_repository 'a' do\n  baseurl 'https://-x.example/el'\nend", "gives baseurl something other than an http or https URL with a host at line 2"},
		{"cron command CR", "cron_d 'a' do\n  command \"x\\rhunter2\"\nend", "gives command a line break or other control character at line 2"},
		{"cron command %{", "cron_d 'a' do\n  command 'echo %{x}'\nend", "has a % in its command at line 2"},
		{"git ext", "git '/srv/a' do\n  repository 'ext::ssh'\nend", "gives repository something other than an https, ssh, git@ or file:// URL at line 2"},
		{"git leading dash", "git '/srv/a' do\n  repository '-uhttps://x.example/a.git'\nend", "gives repository a URL whose user or host starts with - at line 2"},
		{"git ssh option host", "git '/srv/a' do\n  repository 'ssh://-oProxyCommand=x/a.git'\nend", "gives repository a URL whose user or host starts with - at line 2"},
		{"git ssh option escaped", "git '/srv/a' do\n  repository 'ssh://%2DoProxyCommand=x/a.git'\nend", "gives repository a URL whose user or host starts with - at line 2"},
		{"git ssh option user", "git '/srv/a' do\n  repository 'ssh://-oProxyCommand=x@h.example/a.git'\nend", "gives repository a URL whose user or host starts with - at line 2"},
		{"git scp option host", "git '/srv/a' do\n  repository 'git@-oProxyCommand=x:a.git'\nend", "gives repository a URL whose user or host starts with - at line 2"},
		{"git ssh query token", "git '/srv/a' do\n  repository 'ssh://deploy@g.example/a.git?token=abc'\nend", "has a secret in its repository URL's query or fragment"},
		{"yum priority", yum("  priority '100'\n"), "gives priority something other than a whole number from 1 to 99 at line 4"},
		{"yum priority symbol", yum("  priority :high\n"), "gives priority something other than a whole number from 1 to 99 at line 4"},
		{"yum password", yum("  password 'hunter2'\n"), "sets password at line 4"},
		{"yum mode", yum("  mode '0600'\n"), "sets mode at line 4"},

		{"git checkout", git("  action :checkout\n"), "has action :checkout, with which Chef checks out only when the destination isn't there yet"},
		{"git export", git("  action :export\n"), "has action :export, which the converter doesn't convert"},
		{"git relative", "git 'srv/a' do\n  repository 'https://x.example/a.git'\nend", "has the destination srv/a, which isn't an absolute, clean path"},
		{"git unclean", "git '/srv/../a' do\n  repository 'https://x.example/a.git'\nend", "has the destination /srv/../a, which isn't an absolute, clean path"},
		{"git backslash", "git '/srv\\\\a' do\n  repository 'https://x.example/a.git'\nend", "has the destination /srv\\a, which isn't an absolute, clean path"},
		{"git no repository", "git '/srv/a'", "has no repository, which Chef needs"},
		{"git repository space", "git '/srv/a' do\n  repository 'https://x.example/a b.git'\nend", "gives repository a URL with white space or a control character at line 2"},
		{"git repository NUL", "git '/srv/a' do\n  repository \"https://x.example/\\0a.git\"\nend", "gives repository a NUL byte at line 2"},
		{"git scheme", "git '/srv/a' do\n  repository 'ftp://x.example/a.git'\nend", "gives repository something other than an https, ssh, git@ or file:// URL at line 2"},
		{"git plain http", "git '/srv/a' do\n  repository 'http://x.example/a.git'\n  revision 'main'\nend", "fetches over plain http"},
		{"git revision", git("  revision '-x'\n"), "gives revision something other than a branch, tag or commit at line 3"},
		{"git revision space", git("  revision 'a b'\n"), "gives revision something other than a branch, tag or commit at line 3"},
		{"git depth", git("  depth 0\n"), "gives depth something other than a whole number from 1 at line 3"},
		{"git submodules text", git("  enable_submodules 'yes'\n"), "gives enable_submodules something other than true or false at line 3"},
		{"git user", git("  user 'Bad User'\n"), "gives user something other than a user's name at line 3"},
		{"git group", git("  group 'deploy'\n"), "sets group at line 3"},
		{"git ssh_wrapper", git("  ssh_wrapper '/x'\n"), "sets ssh_wrapper at line 3"},
		{"git remote", git("  remote 'upstream'\n"), "sets remote at line 3"},
		{"git environment", git("  environment({'A' => 'b'})\n"), "sets environment at line 3"},
		{"git enable_checkout", git("  enable_checkout false\n"), "sets enable_checkout at line 3"},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, err := cookbook(t, map[string]string{"recipes/default.rb": c.recipe + "\n", "files/default/k.asc": "-----BEGIN PGP PUBLIC KEY BLOCK-----\n", "files/default/plain.txt": "x\n"})
			if err != nil {
				t.Fatal(err)
			}
			// A file resource of the recipe that can't convert either is the
			// only other.
			want := slices.IndexFunc(res.Review, func(i convert.Issue) bool { return strings.HasPrefix(i.Reason, c.want) })
			others := slices.ContainsFunc(res.Review, func(i convert.Issue) bool {
				return !strings.HasPrefix(i.Reason, c.want) && !slices.ContainsFunc([]string{"cookbook_file[", "file[", "link[", "directory[", "git["}, func(p string) bool { return strings.HasPrefix(i.Task, p) })
			})
			if want < 0 || others {
				t.Fatalf("review %+v:\n%s", res.Review, res.HCL)
			}
		})
	}
}

// A second resource for the same cron.d file, repository or checkout
// stays for review, as a second step would undo the first, and the first
// stays with it.
func TestJobsTwice(t *testing.T) {
	for _, c := range []struct{ name, recipe, want string }{
		{"cron_d", "cron_d 'a' do\n  command 'x'\nend\ncron_d 'b' do\n  cron_name 'a'\n  command 'y'\nend", "writes the same file in /etc/cron.d as the resource at a/recipes/default.rb line 1"},
		{"cron and cron_d", "cron 'a' do\n  command 'x'\nend\ncron_d 'a' do\n  command 'y'\nend", "writes the same file in /etc/cron.d as the resource at a/recipes/default.rb line 1"},
		{"cron slugged", "cron 'a b' do\n  command 'x'\nend\ncron 'a_b' do\n  command 'y'\nend", "writes the same file in /etc/cron.d"},
		{"repository", "apt_repository 'a' do\n  uri 'https://x.example/deb'\n  distribution 'trixie'\n  components ['main']\n  key 'k.asc'\nend\nyum_repository 'b' do\n  repositoryid 'a'\n  baseurl 'https://x.example/el'\n  gpgkey 'file:///k.asc'\nend\ncookbook_file '/k.asc' do\n  source 'k.asc'\nend", "writes the same repository as the resource at a/recipes/default.rb line 1"},
		{"git", "git '/srv/a' do\n  repository 'https://x.example/a.git'\nend\ngit 'b' do\n  destination '/srv/a'\n  repository 'https://x.example/b.git'\nend", "writes the same checkout as the resource at a/recipes/default.rb line 1"},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, err := cookbook(t, map[string]string{"recipes/default.rb": c.recipe + "\n", "files/default/k.asc": "-----BEGIN PGP PUBLIC KEY BLOCK-----\n"})
			if err != nil {
				t.Fatal(err)
			}
			if res.Converted != strings.Count(c.recipe, "cookbook_file") || len(res.Review) != 2 || named(res, c.want) < 0 {
				t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
			}
		})
	}
}

// A path the converter can't read as an absolute one keeps a yum
// repository for review, naming that resource, only when it could be the
// gpgkey path: it isn't written plainly, its clean form ends the key's
// path, climbs out with .., or, for a link, checkout or deleted
// directory, is a part of the key's path. A backslash is a letter on
// Linux, so a path with one names a file of that name.
func TestKeyPathUnread(t *testing.T) {
	yum := "yum_repository 'a' do\n  baseurl 'https://x.example/el'\n  gpgkey 'file:///etc/pki/k.asc'\nend\ncookbook_file '/etc/pki/k.asc' do\n  source 'k.asc'\nend\n"
	const why = "gives gpgkey a path at line 3, and the %s resource at a/recipes/default.rb line 8 has a path the converter can't read as an absolute one, which could be the gpgkey path, so the converter can't tell which key dnf would check it against"
	for _, c := range []struct{ rb, kind string }{
		{"file 'pki/k.asc' do\n  content 'x'\nend\n", "file"},
		{"file 'k.asc' do\n  content 'x'\nend\n", "file"},
		{"file '../k' do\n  content 'x'\nend\n", "file"},
		{"file '.' do\n  content 'x'\nend\n", "file"},
		{"link 'pki' do\n  to '/tmp'\nend\n", "link"},
		{"link 'etc/pki' do\n  to '/tmp'\nend\n", "link"},
		{"git 'etc' do\n  repository 'https://x.example/a.git'\nend\n", "git"},
		{"directory 'pki' do\n  action :delete\nend\n", "directory"},
		{"file \"#{node['d']}/k.asc\" do\n  content 'x'\nend\n", "file"},
	} {
		res, err := cookbook(t, map[string]string{"recipes/default.rb": yum + c.rb, "files/default/k.asc": "-----BEGIN PGP PUBLIC KEY BLOCK-----\n"})
		if err != nil {
			t.Fatal(err)
		}
		if i := slices.IndexFunc(res.Review, func(r convert.Issue) bool { return r.Task == "yum_repository[a]" }); i < 0 || res.Review[i].Reason != fmt.Sprintf(why, c.kind) {
			t.Errorf("%s: review %+v", c.rb, res.Review)
		}
	}
	for _, rb := range []string{
		"file 'other/k.asc' do\n  content 'x'\nend\n",
		"file 'pki' do\n  content 'x'\nend\n",
		"file 'x/../pki/k' do\n  content 'x'\nend\n",
		"link 'etc/pk' do\n  to '/tmp'\nend\n",
		"directory 'pki'\n",
		"file '\\\\etc\\\\pki\\\\k.asc' do\n  content 'x'\nend\n",
		"file '/etc\\\\pki/k.asc' do\n  content 'x'\nend\n",
	} {
		res, err := cookbook(t, map[string]string{"recipes/default.rb": yum + rb, "files/default/k.asc": "-----BEGIN PGP PUBLIC KEY BLOCK-----\n"})
		if err != nil {
			t.Fatal(err)
		}
		if slices.ContainsFunc(res.Review, func(r convert.Issue) bool { return r.Task == "yum_repository[a]" }) {
			t.Errorf("%s: review %+v", rb, res.Review)
		}
	}
}

// named is the index of the issue of res whose reason starts with want,
// or -1 when there's none or the resource it names isn't left for review
// with it, naming it back.
func named(res convert.Result, want string) int {
	i := slices.IndexFunc(res.Review, func(r convert.Issue) bool { return strings.HasPrefix(r.Reason, want) })
	if i < 0 {
		return -1
	}
	back := fmt.Sprintf(" resource at %s line %d, which ", res.Review[i].File, res.Review[i].Line)
	if !slices.ContainsFunc(res.Review, func(r convert.Issue) bool {
		return strings.HasPrefix(r.Reason, "goes to review with the ") && strings.Contains(r.Reason, back) && strings.Contains(res.Review[i].Reason, fmt.Sprintf(" line %d", r.Line))
	}) {
		return -1
	}
	return i
}

// A cron or repository resource and another resource that write one file
// on the host both stay for review, each naming the other: Chef writes
// both, in order, and the last one's file stays, as Cinc 19.4.46 did with
// a cron_d and a file in cron.cinc.json, but a cron or repository step
// deletes its file when it goes, and the two would each replace the
// other's on every apply. Two file, link or download steps on one path
// convert, as they leave what Chef does.
func TestSameFileTwice(t *testing.T) {
	const at = " as the %s resource at a/recipes/default.rb line 1, and two steps for it would each undo what the other sets; make them one resource"
	apt := "apt_repository 'r' do\n  uri 'https://x.example/deb'\n  distribution 'trixie'\n  components ['main']\n  key 'k.asc'\nend\n"
	yum := "yum_repository 'r' do\n  baseurl 'https://x.example/el'\n  gpgkey 'file:///k.asc'\nend\ncookbook_file '/k.asc' do\n  source 'k.asc'\nend\n"
	for _, c := range []struct{ name, recipe, path, first string }{
		{"cron_d and file", "cron_d 'job' do\n  command 'x'\nend\nfile '/etc/cron.d/job' do\n  content 'x'\nend", "/etc/cron.d/job", "cron_d"},
		{"file and cron_d", "file '/etc/cron.d/job' do\n  content 'x'\nend\ncron_d 'job' do\n  command 'x'\nend", "/etc/cron.d/job", "file"},
		{"cron and template", "cron 'job' do\n  command 'x'\nend\ntemplate '/etc/cron.d/job' do\n  source 'plain.txt'\nend", "/etc/cron.d/job", "cron"},
		{"cron_d and cookbook_file", "cron_d 'job' do\n  command 'x'\nend\ncookbook_file '/etc/cron.d/job' do\n  source 'plain.txt'\nend", "/etc/cron.d/job", "cron_d"},
		{"cron_d and remote_file", "cron_d 'job' do\n  command 'x'\nend\nremote_file '/etc/cron.d/job' do\n  source 'https://x.example/a'\n  checksum '" + strings.Repeat("a", 64) + "'\nend", "/etc/cron.d/job", "cron_d"},
		{"link and cron_d", "link '/etc/cron.d/job' do\n  to '/etc/b'\nend\ncron_d 'job' do\n  command 'x'\nend", "/etc/cron.d/job", "link"},
		{"two files and cron_d", "file '/etc/cron.d/job' do\n  content 'x'\nend\nfile '/etc/cron.d/job' do\n  content 'y'\nend\ncron_d 'job' do\n  command 'x'\nend", "/etc/cron.d/job", "file"},
		{"apt_repository and file", apt + "file '/etc/apt/sources.list.d/r.sources' do\n  content 'x'\nend", "/etc/apt/sources.list.d/r.sources", "apt_repository"},
		{"apt_repository and its key", apt + "file '/etc/apt/keyrings/conn3x-r.asc' do\n  content 'x'\nend", "/etc/apt/keyrings/conn3x-r.asc", "apt_repository"},
		{"yum_repository and file", yum + "file '/etc/yum.repos.d/r.repo' do\n  content 'x'\nend", "/etc/yum.repos.d/r.repo", "yum_repository"},
		{"directory and cron_d", "directory '/etc/cron.d/job'\ncron_d 'job' do\n  command 'x'\nend", "/etc/cron.d/job", "directory"},
		{"execute creates and cron_d", "execute 'x' do\n  creates '/etc/cron.d/job'\nend\ncron_d 'job' do\n  command 'x'\nend", "/etc/cron.d/job", "execute"},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, err := cookbook(t, map[string]string{"recipes/default.rb": c.recipe + "\n", "files/default/k.asc": "-----BEGIN PGP PUBLIC KEY BLOCK-----\n", "files/default/plain.txt": "x\n", "templates/plain.txt": "x\n"})
			if err != nil {
				t.Fatal(err)
			}
			want := "writes the same file, " + c.path + "," + fmt.Sprintf(at, c.first)
			if i := named(res, want); i < 0 || res.Review[i].Reason != want || len(res.Review) != 2 {
				t.Fatalf("review %+v, want %q:\n%s", res.Review, want, res.HCL)
			}
		})
	}
	// Paths that differ, by case or by a file in a directory, and two file,
	// link or download steps on one path, both convert.
	for _, recipe := range []string{
		"file '/etc/a' do\n  content 'x'\nend\nfile '/etc/A' do\n  content 'y'\nend",
		"cron_d 'job' do\n  command 'x'\nend\nfile '/etc/cron.d/Job' do\n  content 'x'\nend",
		"directory '/etc/a'\nfile '/etc/a/b' do\n  content 'x'\nend",
		"file '/etc/a' do\n  content 'x'\nend\nfile 'b' do\n  path '/etc/a'\n  content 'y'\nend",
		"file '/etc/a' do\n  content 'x'\nend\ncookbook_file '/etc/a' do\n  source 'plain.txt'\nend",
		"file '/etc/a' do\n  content 'x'\nend\ntemplate '/etc/a' do\n  source 'plain.txt'\nend",
		"file '/etc/a' do\n  content 'x'\nend\nremote_file '/etc/a' do\n  source 'https://x.example/a'\n  checksum '" + strings.Repeat("a", 64) + "'\nend",
		"file '/etc/a' do\n  content 'x'\nend\nlink '/etc/a' do\n  to '/etc/b'\nend",
		"file '/etc/a' do\n  content 'x'\nend\nfile '/etc/a' do\n  action :delete\nend",
		"apt_repository 'r' do\n  uri 'https://x.example/deb'\n  distribution 'trixie'\n  components ['main']\n  key 'k.asc'\nend\nfile '/etc/apt/sources.list.d/r.list' do\n  action :delete\nend",
	} {
		res, err := cookbook(t, map[string]string{"recipes/default.rb": recipe + "\n", "files/default/k.asc": "-----BEGIN PGP PUBLIC KEY BLOCK-----\n", "files/default/plain.txt": "x\n", "templates/plain.txt": "x\n"})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Review) != 0 || res.Converted != 2 {
			t.Errorf("%s: converted %d, review %+v", recipe, res.Converted, res.Review)
		}
	}
}

// A directory at a cron step's file reviews, as TestSameFileTwice checks
// for the cron_d first; so does a link on the directory above it, which
// replaces the directory and the cron step's file with it, in either
// order. A link on /etc/cron.daily isn't above /etc/cron.d/job.
func TestClaimDirectoryAndLink(t *testing.T) {
	const at = " as the %s resource at a/recipes/default.rb line 1, and two steps for it would each undo what the other sets; make them one resource"
	cron, link := "cron_d 'job' do\n  command 'x'\nend\n", "link '/etc/cron.d' do\n  to '/srv/cron'\nend\n"
	for _, c := range []struct{ name, recipe, want string }{
		{"cron_d and directory", cron + "directory '/etc/cron.d/job'\n", "writes the same path, /etc/cron.d/job," + fmt.Sprintf(at, "cron_d")},
		{"link and cron_d", link + cron, "writes the same directory, /etc/cron.d," + fmt.Sprintf(at, "link")},
		{"cron_d and link", cron + link, "writes the same directory, /etc/cron.d," + fmt.Sprintf(at, "cron_d")},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, err := cookbook(t, map[string]string{"recipes/default.rb": c.recipe})
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Review) != 2 || named(res, c.want) < 0 {
				t.Fatalf("review %+v, want %q:\n%s", res.Review, c.want, res.HCL)
			}
		})
	}
	for _, recipe := range []string{
		"link '/etc/cron.daily' do\n  to '/srv/cron'\nend\n" + cron,
		cron + "link '/etc/cron.daily' do\n  to '/srv/cron'\nend\n",
		cron + "directory '/etc/cron.d'\n",
	} {
		res, err := cookbook(t, map[string]string{"recipes/default.rb": recipe})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Review) != 0 || res.Converted != 2 {
			t.Errorf("%s: converted %d, review %+v", recipe, res.Converted, res.Review)
		}
	}
}

// A step below a cron file, a checkout over /etc/cron.d, and a link or
// checkout over a file a step before it writes each stay for review. A
// file written through a link or checkout made before it converts.
func TestClaimBelow(t *testing.T) {
	cron := "cron_d 'job' do\n  command 'x'\nend\n"
	git := "git '/etc/cron.d' do\n  repository 'https://x.example/a.git'\nend\n"
	for _, c := range []struct{ name, recipe, task, want string }{
		{"directory below cron_d", cron + "directory '/etc/cron.d/job/x'\n", "directory[", "writes the same path, /etc/cron.d/job,"},
		{"cron_d above directory", "directory '/etc/cron.d/job/x'\n" + cron, "cron_d[", "writes the same file, /etc/cron.d/job,"},
		{"git and cron_d", git + cron, "cron_d[", "writes the same directory, /etc/cron.d,"},
		{"cron_d and git", cron + git, "git[", "checks out into /etc/cron.d, below which the cron_d resource at a/recipes/default.rb line 1 writes first, and git clones only into an empty directory"},
		{"file and link above", "file '/a/b' do\n  content 'x'\nend\nlink '/a' do\n  to '/srv/a'\nend\n", "link[", "writes the same directory, /a,"},
		{"directory and file", "directory '/srv/x'\nfile '/srv/x' do\n  content 'x'\nend\n", "file[", "needs /srv/x to be a file, but the directory resource at a/recipes/default.rb line 1 makes it a directory"},
		{"link and directory", "link '/srv/x' do\n  to '/srv/y'\nend\ndirectory '/srv/x'\n", "directory[", "needs /srv/x to be a directory, but the link resource at a/recipes/default.rb line 1 makes it a link"},
		{"file, then a file below it", "file '/srv/x' do\n  content 'x'\nend\nfile '/srv/x/y' do\n  content 'y'\nend\n", "file[/srv/x/y]", "needs /srv/x to be a directory, but the file resource at a/recipes/default.rb line 1 makes it a file"},
		{"directory below, then a file above", "directory '/srv/x/y'\nfile '/srv/x' do\n  content 'x'\nend\n", "file[", "needs /srv/x to be a file, but the directory resource at a/recipes/default.rb line 1 makes it a directory"},
		{"file, then cron_d below", "file '/etc/cron.d' do\n  content 'x'\nend\n" + cron, "cron_d[", "needs /etc/cron.d to be a directory, but the file resource at a/recipes/default.rb line 1 makes it a file"},
		{"directory and remote_file", "directory '/srv/x'\nremote_file '/srv/x' do\n  source 'https://x.example/a'\n  checksum 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'\nend\n", "remote_file[", "needs /srv/x to be a file, but the directory resource at a/recipes/default.rb line 1 makes it a directory"},
		{"cookbook_file and directory", "cookbook_file '/srv/x' do\n  source 'k.asc'\nend\ndirectory '/srv/x'\n", "directory[", "needs /srv/x to be a directory, but the cookbook_file resource at a/recipes/default.rb line 1 makes it a file"},
		{"file and git", "file '/srv/x' do\n  content 'x'\nend\ngit '/srv/x' do\n  repository 'https://x.example/a.git'\nend\n", "git[", "needs /srv/x to be a directory, but the file resource at a/recipes/default.rb line 1 makes it a file"},
		{"git and file", "git '/srv/x' do\n  repository 'https://x.example/a.git'\nend\nfile '/srv/x' do\n  content 'x'\nend\n", "file[", "needs /srv/x to be a file, but the git resource at a/recipes/default.rb line 1 makes it a directory"},
		{"file and git above", "file '/srv/app/x' do\n  content 'x'\nend\ngit '/srv/app' do\n  repository 'https://x.example/a.git'\nend\n", "git[", "checks out into /srv/app, below which the file resource at a/recipes/default.rb line 1 writes first, and git clones only into an empty directory"},
		{"file below yum repo", "yum_repository 'a' do\n  baseurl 'https://x.example/el'\n  gpgkey 'file:///etc/pki/k.asc'\nend\ncookbook_file '/etc/pki/k.asc' do\n  source 'k.asc'\nend\nfile '/etc/yum.repos.d/a.repo/x' do\n  content 'x'\nend\n", "file[", "writes the same path, /etc/yum.repos.d/a.repo,"},
		{"git at / and cron_d", "git '/' do\n  repository 'https://x.example/a.git'\nend\n" + cron, "cron_d[", "writes the same directory, /,"},
		{"file and link at /", "file '/a/b' do\n  content 'x'\nend\nlink '/' do\n  to '/srv/a'\nend\n", "link[", "writes the same directory, /,"},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, err := cookbook(t, map[string]string{"recipes/default.rb": c.recipe, "files/default/k.asc": "-----BEGIN PGP PUBLIC KEY BLOCK-----\n"})
			if err != nil {
				t.Fatal(err)
			}
			// A cron, repository or git step takes the resource before it
			// along; a file, link or directory clash leaves only the later.
			both := strings.Contains(c.recipe, "cron_d") || strings.Contains(c.recipe, "git '") || strings.Contains(c.recipe, "yum_repository")
			if i := named(res, c.want); both && (i < 0 || len(res.Review) != 2 || !strings.HasPrefix(res.Review[i].Task, c.task)) ||
				!both && (len(res.Review) != 1 || !strings.HasPrefix(res.Review[0].Task, c.task) || !strings.HasPrefix(res.Review[0].Reason, c.want)) {
				t.Fatalf("review %+v, want %s %q:\n%s", res.Review, c.task, c.want, res.HCL)
			}
		})
	}
	for _, recipe := range []string{
		"link '/a' do\n  to '/srv/a'\nend\nfile '/a/b' do\n  content 'x'\nend\n",
		"git '/srv/app' do\n  repository 'https://x.example/a.git'\nend\nfile '/srv/app/config' do\n  content 'x'\nend\n",
		"directory '/a'\nfile '/a/b' do\n  content 'x'\nend\n",
		"file '/srv/x' do\n  content 'x'\nend\nfile '/srv/x' do\n  content 'y'\nend\n",
		"file '/srv/x' do\n  action :delete\nend\ndirectory '/srv/x'\n",
		"directory '/srv/app'\ngit '/srv/app' do\n  repository 'https://x.example/a.git'\nend\n",
		"link '/srv/x' do\n  to '/srv/y'\nend\nfile '/srv/x/z' do\n  content 'x'\nend\n",
		"link '/srv/app' do\n  to '/data/app'\nend\ngit '/srv/app' do\n  repository 'https://x.example/a.git'\nend\n",
		"file '/srv/x' do\n  action :delete\nend\ndirectory '/srv/x/y'\n",
		"file '/srv/app/x' do\n  action :delete\nend\ngit '/srv/app' do\n  repository 'https://x.example/a.git'\nend\n",
		"directory '/a/b' do\n  action :delete\nend\nlink '/a' do\n  to '/srv/a'\nend\n",
	} {
		res, err := cookbook(t, map[string]string{"recipes/default.rb": recipe})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Review) != 0 || res.Converted != 2 {
			t.Errorf("%s: converted %d, review %+v", recipe, res.Converted, res.Review)
		}
	}
}

// A cron or repository step and another on its path in platform
// branches no host runs both of each convert with their when. In one
// branch, or in branches a host can run both of, both stay for review.
// A clash of file steps ignores branches, as before.
func TestClaimPlatformBranches(t *testing.T) {
	const apt = "apt_repository 'c3xrepo' do\n    uri 'https://x.example/deb'\n    distribution 'trixie'\n    components ['main']\n    key 'k.asc'\n  end\n"
	const yum = "yum_repository 'c3xrepo' do\n    baseurl 'https://x.example/el'\n    gpgkey 'file:///etc/pki/k.asc'\n  end\n  cookbook_file '/etc/pki/k.asc' do\n    source 'k.asc'\n  end\n"
	const cron = "cron_d 'job' do\n    command 'x'\n  end\n"
	const file = "file '/etc/cron.d/job' do\n    content 'x'\n  end\n"
	for _, c := range []struct {
		name, recipe string
		whens        int
	}{
		{"apt or yum", "if platform_family?('debian')\n  " + apt + "else\n  " + yum + "end\n", 3},
		{"cron_d or file", "if platform_family?('debian')\n  " + cron + "else\n  " + file + "end\n", 2},
		{"case", "case node['platform']\nwhen 'debian'\n  " + cron + "when 'rocky'\n  " + file + "end\n", 2},
	} {
		res, err := cookbook(t, map[string]string{"recipes/default.rb": c.recipe, "files/default/k.asc": "-----BEGIN PGP PUBLIC KEY BLOCK-----\n"})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Review) != 0 || res.Converted != c.whens || strings.Count(string(res.HCL), "    when = ") != c.whens {
			t.Errorf("%s: converted %d, review %+v:\n%s", c.name, res.Converted, res.Review, res.HCL)
		}
	}
	for _, c := range []struct{ name, recipe string }{
		{"one branch", "if platform_family?('debian')\n  " + cron + "  " + file + "end\n"},
		{"overlapping", "if platform_family?('debian')\n  " + cron + "end\nif platform?('debian')\n  " + file + "end\n"},
		{"nested", "if platform_family?('debian')\n  " + cron + "  if platform?('debian')\n    " + file + "  end\nend\n"},
		{"one in a branch", cron + "if platform_family?('rhel')\n  " + file + "end\n"},
	} {
		res, err := cookbook(t, map[string]string{"recipes/default.rb": c.recipe})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Review) != 2 || named(res, "writes the same file, /etc/cron.d/job,") < 0 {
			t.Errorf("%s: review %+v:\n%s", c.name, res.Review, res.HCL)
		}
	}
	// Each resource is held against every one before it on the path, not
	// only the first: one exclusive with the first can still clash with
	// a later one. reviewed are the lines of those left for review.
	in := func(cond, body string) string { return "if " + cond + "\n  " + body + "end\n" }
	deb, rhel := "platform_family?('debian')", "platform_family?('rhel')"
	for _, c := range []struct {
		name, recipe string
		reviewed     []int
		converted    int
	}{
		// cron_d at 2; cron_d at 7 and file at 10, in one branch.
		{"second branch", in(deb, cron) + "if " + rhel + "\n  " + cron + "  " + file + "end\n", []int{7, 10}, 1},
		// platform?('ubuntu') holds on no host the converter knows, so
		// only the two that both hold on Debian clash.
		{"three branches", in("platform?('ubuntu')", cron) + in("platform?('debian')", cron) + in(deb, cron), []int{7, 12}, 1},
		// Clear of the first, the file clashes with the second only.
		{"four", in("platform?('ubuntu')", cron) + in("platform?('debian')", cron) + in(rhel, cron) + in(deb, file), []int{7, 17}, 2},
	} {
		res, err := cookbook(t, map[string]string{"recipes/default.rb": c.recipe})
		if err != nil {
			t.Fatal(err)
		}
		var lines []int
		for _, r := range res.Review {
			lines = append(lines, r.Line)
		}
		if slices.Sort(lines); !slices.Equal(lines, c.reviewed) || res.Converted != c.converted {
			t.Errorf("%s: converted %d, review %+v:\n%s", c.name, res.Converted, res.Review, c.recipe)
		}
	}
	// Branches don't part a directory and a file, which claims ignored
	// branches for before.
	res, err := cookbook(t, map[string]string{"recipes/default.rb": "if platform_family?('debian')\n  directory '/srv/x'\nelse\n  file '/srv/x' do\n    content 'x'\n  end\nend\n"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) != 1 || !strings.HasPrefix(res.Review[0].Task, "file[") {
		t.Errorf("directory or file: review %+v", res.Review)
	}
}

// Each when is read once, however many claimants share it: 300 cron_d
// 'job' in branches no known host runs all clear each other, and the run
// reads one when, not one per pair.
func TestClaimWhenReadOnce(t *testing.T) {
	dir := t.TempDir()
	rb := strings.Repeat("if platform?('ubuntu')\n  cron_d 'job' do\n    command 'x'\n  end\nend\n", 300) +
		"if platform_family?('rhel')\n  file '/etc/cron.d/job' do\n    content 'x'\n  end\nend\n"
	for p, src := range map[string]string{"a/metadata.rb": "name 'a'\n", "a/recipes/default.rb": rb} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, p), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	c, err := convertRun(filepath.Join(dir, "a"), "", []string{dir})
	if err != nil {
		t.Fatal(err)
	}
	if c.res.Converted != 301 || len(c.res.Review) != 0 || c.parses != 2 {
		t.Fatalf("converted %d, review %d, %d whens read", c.res.Converted, len(c.res.Review), c.parses)
	}
}

// A cron_d left for review claims nothing, but a file after it on the
// path of a directory before it still stays for review, as does the
// directory the two name.
func TestClaimDirectoryThenFileAfterReview(t *testing.T) {
	res, err := cookbook(t, map[string]string{"recipes/default.rb": "directory '/etc/cron.d/job'\ncron_d 'job' do\n  command 'x'\nend\nfile '/etc/cron.d/job' do\n  content 'x'\nend\n"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Converted != 0 || len(res.Review) != 3 || !strings.HasPrefix(res.Review[2].Task, "file[") || !strings.HasPrefix(res.Review[2].Reason, "needs /etc/cron.d/job to be a file, but the directory resource") {
		t.Fatalf("converted %d, review %+v:\n%s", res.Converted, res.Review, res.HCL)
	}
}

// An execute whose creates is a file in /etc/cron.d converts with a note
// that its command likely writes a cron job there.
func TestCreatesCronNote(t *testing.T) {
	res, err := cookbook(t, map[string]string{"recipes/default.rb": "execute 'x' do\n  creates '/etc/cron.d/job'\nend\n"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Converted != 1 || !strings.Contains(fmt.Sprint(res.Notes), "creates names /etc/cron.d/job, a file in /etc/cron.d") {
		t.Fatalf("converted %d, review %+v, notes %+v", res.Converted, res.Review, res.Notes)
	}
}

// A resource left for review claims nothing, though its step would have:
// a file that notifies an action no handler has writes no step, so the
// cron_d after it converts, with no reason citing that file.
func TestClaimOnlyWhenFinal(t *testing.T) {
	res, err := cookbook(t, map[string]string{"recipes/default.rb": "service 's'\nfile '/etc/cron.d/job' do\n  content 'x'\n  notifies :frobnicate, 'service[s]'\nend\ncron_d 'job' do\n  command 'x'\nend\n"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Converted != 2 || len(res.Review) != 1 || !strings.HasPrefix(res.Review[0].Task, "file[") || strings.Contains(res.Review[0].Reason, "writes the same") {
		t.Fatalf("converted %d, review %+v:\n%s", res.Converted, res.Review, res.HCL)
	}
}

// No cron command, and no login or token in a repository or git URL,
// shows in a reason, a note, a comment in the circuit or what convert chef
// writes to standard error. A command or URL that converts is only ever
// in its own attribute.
func TestJobsSecretsNotShown(t *testing.T) {
	for _, recipe := range []string{
		"cron_d 'a' do\n  command 'mysql -phunter2 -e x'\nend",
		"cron_d 'a' do\n  command 'curl https://u:hunter2@x.example/'\nend",
		"cron_d 'a' do\n  command 'x hunter2'\n  minute 'hunter2'\nend",
		"cron_d 'a' do\n  command 'x %hunter2'\nend",
		"cron_d 'a' do\n  command \"x\\nhunter2\"\nend",
		"cron 'a' do\n  command 'curl -H \"Authorization: Bearer hunter2hunter2\"'\nend",
		"apt_repository 'a' do\n  uri 'https://u:hunter2@x.example/deb'\nend",
		"apt_repository 'a' do\n  uri 'https://hunter2@x.example/deb'\nend",
		"apt_repository 'a' do\n  uri 'https://x.example/deb?token=hunter2'\nend",
		"apt_repository 'a' do\n  uri 'ftp://u:hunter2@x.example/deb'\nend",
		"yum_repository 'a' do\n  baseurl 'https://x.example/el?sig=hunter2'\nend",
		"yum_repository 'a' do\n  baseurl 'https://x.example/el#access_token=hunter2'\nend",
		"git '/srv/a' do\n  repository 'https://u:hunter2@x.example/a.git'\nend",
		"git '/srv/a' do\n  repository 'https://hunter2@x.example/a.git'\nend",
		"git '/srv/a' do\n  repository 'https://x.example/a.git?private_token=hunter2'\nend",
		"git '/srv/a' do\n  repository 'ssh://u:hunter2@x.example/a.git'\nend",
		"git '/srv/a' do\n  repository 'ftp://hunter2.example/a.git'\nend",
		"git '/srv/a' do\n  repository 'https://x.example/hunter2.git'\nend",
		"git '/srv/a' do\n  repository 'git@x.example:hunter2.git'\nend",
	} {
		t.Run(recipe, func(t *testing.T) {
			res, err := cookbook(t, map[string]string{"recipes/default.rb": recipe + "\n"})
			if err != nil {
				t.Fatal(err)
			}
			var stderr strings.Builder
			convert.Report(res, &stderr, true)
			var comments []string
			for _, l := range strings.Split(string(res.HCL), "\n") {
				if strings.HasPrefix(strings.TrimSpace(l), "#") {
					comments = append(comments, l)
				}
			}
			if shown := fmt.Sprint(res.Review, res.Notes, comments, stderr.String()); strings.Contains(shown, "hunter2") {
				t.Errorf("the secret is shown: %s", shown)
			}
			for _, l := range strings.Split(string(res.HCL), "\n") {
				if strings.Contains(l, "hunter2") && !strings.HasPrefix(strings.TrimSpace(l), "command") && !strings.HasPrefix(strings.TrimSpace(l), "repo ") && !strings.HasPrefix(strings.TrimSpace(l), "url ") {
					t.Errorf("the secret is in %q", l)
				}
			}
		})
	}
}

// A cron command with a part shaped like a credential stays for review,
// as Chef kept it where only root could read it and a cron step's file is
// 0644; common flags that look alike convert.
func TestCronCredentials(t *testing.T) {
	for _, c := range []struct {
		cmd    string
		review bool
	}{
		{"mysqldump -uroot -pS3cretPass db", true},
		{"cd /srv && /usr/bin/mysql -pS3cret -e x", true},
		{"nice mariadb-dump -pS3cret db", true},
		{"mysqldump --password=S3cret db", true},
		{"pg_dump --password x", true},
		{"curl -u admin:hunter2 https://x.example/", true},
		{"curl -uadmin:hunter2 https://x.example/", true},
		{"curl --user admin:hunter2 https://x.example/", true},
		{"curl --user=admin:hunter2 https://x.example/", true},
		{"PGPASSWORD=hunter2 pg_dump x", true},
		{"env API_TOKEN=abc ./sync", true},
		{"./sync --api-key=abc", true},
		{"curl https://x.example/hook?token=abcdef0123456789abcdef", true},
		{"curl 'https://x.example/hook?sig=abc&x=1'", true},
		{"curl -H 'Authorization: Basic YWRtaW46aHVudGVyMg==' https://x.example/", true},
		{"find /tmp -perm 600 -print -delete", false},
		{"ps -p 1 > /dev/null", false},
		{"tar -cpf /srv/b.tar /etc", false},
		{"cp -p /a /b", false},
		{"mkdir -p /srv/x", false},
		{"mysqldump -p db", false},
		{"mysqldump db | pigz -p4 > /srv/db.gz", false},
		{"mysqldump db && find /srv -print", false},
		{"mysqldump db; tar -cpf /srv/b.tar /srv/db", false},
		{"cd /srv && mysqldump -pS3cret db | gzip", true},
		{"rsync --password-file=/etc/rsync.pass /a b::c", false},
		{"RESTIC_PASSWORD_FILE=/etc/restic.pw restic backup /srv", false},
		{"TOKEN_FILE=/etc/t ./sync", false},
		{"ssh-keygen --key-type=ecdsa", false},
		{"aws s3 cp x s3://b --sse-kms-key-id=alias/x", false},
		{"./sync --api-key-path=/etc/k", false},
		{"./sync --token-command=/usr/bin/pass", false},
		{"VAULT_SECRET_ID=hunter2hunter2 ./sync", true},
		{"DB_PASSWD_VALID=x ./sync", true},
		{"APP_SECRET_GRID=x ./sync", true},
		{"SECRETID=x ./sync", true},
		{"mysql -u root -e x", false},
		{"LANG=C ./report", false},
		{"curl https://x.example/feed?page=2", false},
		{"rsync -a --exclude=cache /a /b", false},
	} {
		t.Run(c.cmd, func(t *testing.T) {
			res, err := cookbook(t, map[string]string{"recipes/default.rb": "cron_d 'a' do\n  command " + strconv.Quote(c.cmd) + "\nend\n"})
			if err != nil {
				t.Fatal(err)
			}
			switch {
			case c.review && (len(res.Review) != 1 || !strings.HasPrefix(res.Review[0].Reason, "has a command at line 2 that looks like it holds a password or token")):
				t.Fatalf("%+v", res.Review)
			case !c.review && len(res.Review) > 0:
				t.Fatalf("%+v", res.Review)
			}
			if c.review && strings.Contains(fmt.Sprint(res.Review, res.Notes, string(res.HCL)), c.cmd) {
				t.Errorf("the command is shown")
			}
		})
	}
}

// A directory made above the key, and the same path spelled cleanly, leave
// the key converting; an execute or bash in the run gets a note, as the
// converter can't tell what its command writes.
func TestYumKeyWriters(t *testing.T) {
	key := "-----BEGIN PGP PUBLIC KEY BLOCK-----\nx\n-----END PGP PUBLIC KEY BLOCK-----\n"
	base := "yum_repository 'a' do\n  baseurl 'https://x.example/el'\n  gpgkey 'file:///etc/pki/k.asc'\nend\ncookbook_file '/etc/pki/k.asc' do\n  source 'k.asc'\nend\ndirectory '/etc/pki' do\n  mode '0755'\nend\n"
	for _, extra := range []string{"", "execute 'touch /x' do\n  creates '/x'\nend\n"} {
		res, err := cookbook(t, map[string]string{"recipes/default.rb": base + extra, "files/default/k.asc": key})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Review) > 0 || noted(res, "yum_repository[a]", "can't tell whether one of their commands replaces the key at /etc/pki/k.asc") != (extra != "") {
			t.Errorf("%q: review %+v, notes %+v", extra, res.Review, res.Notes)
		}
	}
}
