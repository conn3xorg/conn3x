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
	"github.com/zclconf/go-cty/cty/function"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"github.com/opentofu/opentofu/internal/conn3x/modules/edit"
	modpkg "github.com/opentofu/opentofu/internal/conn3x/modules/pkg"
	"github.com/opentofu/opentofu/internal/conn3x/modules/repo"
	"github.com/opentofu/opentofu/internal/conn3x/modules/schedule"
)

// jobStep is a converted step: its block and the attributes it sets, with
// file() read from the converted files.
type jobStep struct {
	typ string
	a   map[string]cty.Value
}

func (s jobStep) str(k string) string {
	if v, ok := s.a[k]; ok {
		return v.AsString()
	}
	return ""
}

func (s jobStep) list(k string) []string {
	var out []string
	if v, ok := s.a[k]; ok {
		for _, e := range v.AsValueSlice() {
			out = append(out, e.AsString())
		}
	}
	return out
}

func jobSteps(t *testing.T, res convert.Result) []jobStep {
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
	var out []jobStep
	for _, cb := range f.Body.(*hclsyntax.Body).Blocks {
		for _, sb := range cb.Body.Blocks {
			if sb.Type != "step" {
				continue
			}
			blk := sb.Body.Blocks[0]
			s := jobStep{typ: blk.Type, a: map[string]cty.Value{}}
			for k, at := range blk.Body.Attributes {
				v, diags := at.Expr.Value(ctx)
				if diags.HasErrors() {
					t.Fatal(diags)
				}
				s.a[k] = v
			}
			out = append(out, s)
		}
	}
	return out
}

func convertJobs(t *testing.T, class string) convert.Result {
	t.Helper()
	res, err := ConvertClass("testdata/jobs", "jobs::"+class)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func readRecord(t *testing.T, name string, into any) {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, into); err != nil {
		t.Fatal(err)
	}
}

// noted is whether res carries a note on task that holds want.
func noted(res convert.Result, task, want string) bool {
	return slices.ContainsFunc(res.Notes, func(n convert.Issue) bool { return n.Task == task && strings.Contains(n.Reason, want) })
}

// reviewed is the one reason res leaves for review, or "" with none.
func reviewed(t *testing.T, res convert.Result) string {
	t.Helper()
	switch len(res.Review) {
	case 0:
		return ""
	case 1:
		return res.Review[0].Reason
	}
	t.Fatalf("review %+v", res.Review)
	return ""
}

// TestCronMatchesOpenVox holds the cron steps to the jobs OpenVox wrote
// into root's and nobody's crontabs, in cron.openvox.json: each line
// Puppet wrote below its # Puppet Name: marker is the step's schedule and
// command, run as the same user, and the step's note names the marker to
// delete. A % Puppet writes as it is stays for review.
func TestCronMatchesOpenVox(t *testing.T) {
	var ov map[string]struct {
		OK       bool                `json:"ok"`
		Crontabs map[string][]string `json:"crontabs"`
	}
	readRecord(t, "cron.openvox.json", &ov)
	if pct := ov["jobs::cron_percent"]; !pct.OK || !slices.Contains(pct.Crontabs["root"], "* * * * * date +%s > /dev/null") {
		t.Errorf("jobs::cron_percent: %+v", pct)
	}
	if why := reviewed(t, convertJobs(t, "cron_percent")); !strings.HasPrefix(why, "has a % in its command, which Puppet writes as it is, as OpenVox did") {
		t.Errorf("jobs::cron_percent: %q", why)
	}
	res := convertJobs(t, "cron")
	if why := reviewed(t, res); why != "" || !ov["jobs::cron"].OK {
		t.Fatalf("jobs::cron: %q, %+v", why, ov["jobs::cron"])
	}
	jobs := map[string]schedule.Cron{}
	for _, s := range jobSteps(t, res) {
		if s.typ != "cron" || s.str("mode") != "0600" {
			t.Fatalf("a %s step, mode %q", s.typ, s.str("mode"))
		}
		jobs[s.str("name")] = schedule.Cron{Name: s.str("name"), Schedule: s.str("schedule"), User: s.str("user"), Command: s.str("command")}
	}
	seen := 0
	for user, lines := range ov["jobs::cron"].Crontabs {
		var body []string
		for _, l := range lines {
			if !strings.HasPrefix(l, "# HEADER: ") {
				body = append(body, l)
			}
		}
		if len(body)%2 != 0 {
			t.Fatalf("%s's crontab: %q", user, body)
		}
		for i := 0; i < len(body); i += 2 {
			name, ok := strings.CutPrefix(body[i], "# Puppet Name: ")
			job, found := jobs[name]
			if !ok || !found {
				t.Errorf("%s's crontab: no step for %q", user, body[i:i+2])
				continue
			}
			seen++
			if or(job.User, "root") != user || job.Schedule+" "+job.Command != body[i+1] {
				t.Errorf("%s's crontab has %q, the step %+v", user, body[i+1], job)
			}
			task := "Cron[" + name + "]"
			if !noted(res, task, "in "+user+"'s crontab, below the line "+body[i]+", as OpenVox did") || !noted(res, task, "crontab -e -u "+user) || !noted(res, task, cronPath) {
				t.Errorf("%s: notes %+v", name, res.Notes)
			}
		}
	}
	if seen != len(jobs) || seen != 3 {
		t.Errorf("OpenVox left %d jobs, the steps are %d", seen, len(jobs))
	}
}

// hostsBefore is /etc/hosts as puppet.gen.sh sets it up for jobs::hosts.
const hostsBefore = "127.0.0.1\tlocalhost\n192.0.2.9 c3x-gone\n192.0.2.7   c3x-two  # old\n"

// TestHostMatchesOpenVox applies the line steps to /etc/hosts as
// puppet.gen.sh left it before the run, and holds the result to what
// OpenVox left, in hosts.openvox.json, but for its # HEADER lines and
// the tabs it puts in every entry, which the steps' note says, and the
// old comment it keeps on an entry that sets none, which that step's note
// says.
func TestHostMatchesOpenVox(t *testing.T) {
	var ov map[string]struct {
		OK    bool     `json:"ok"`
		Lines []string `json:"lines"`
	}
	readRecord(t, "hosts.openvox.json", &ov)
	rec := ov["jobs::hosts"]
	res := convertJobs(t, "hosts")
	if why := reviewed(t, res); why != "" || !rec.OK {
		t.Fatalf("jobs::hosts: %q, %+v", why, rec)
	}
	content := hostsBefore
	for _, s := range jobSteps(t, res) {
		if s.typ != "line" || s.str("path") != "/etc/hosts" {
			t.Fatalf("a %s step on %s", s.typ, s.str("path"))
		}
		var err error
		if content, err = edit.ApplyLine(content, edit.Line{Line: s.str("line"), Regexp: s.str("regexp"), State: edit.State(s.str("state"))}); err != nil {
			t.Fatal(err)
		}
	}
	var puppet []string
	for _, l := range rec.Lines {
		if !strings.HasPrefix(l, "# HEADER: ") {
			puppet = append(puppet, l)
		}
	}
	// The one difference: Puppet kept c3x-two's old comment.
	if !slices.Contains(rec.Lines, "192.0.2.2\tc3x-two\t# old") {
		t.Errorf("OpenVox didn't keep c3x-two's comment: %q", rec.Lines)
	}
	want := strings.Replace(strings.Join(puppet, "\n")+"\n", "192.0.2.2\tc3x-two\t# old", "192.0.2.2\tc3x-two", 1)
	if content != want || len(puppet) == len(rec.Lines) {
		t.Errorf("the steps leave\n%q\nOpenVox left\n%q", content, rec.Lines)
	}
	for _, h := range []string{"c3x-one.example", "c3x-two", "c3x-gone"} {
		if !noted(res, "Host["+h+"]", hostsNote) {
			t.Errorf("%s: notes %+v", h, res.Notes)
		}
	}
	if !noted(res, "Host[c3x-two]", "keeps the comment an entry for c3x-two already has, as OpenVox did") || noted(res, "Host[c3x-one.example]", "keeps the comment") {
		t.Errorf("notes %+v", res.Notes)
	}
}

// TestRepositoryMatchesOpenVox holds the repository steps to what yumrepo
// and apt::source left, in yum.openvox.json and apt.openvox.json: the
// yumrepo's .repo file is the one the step writes, with the same URL and
// priority, and the step holds the key the file resource put at gpgkey's
// path; apt::source's .list file and key file aren't the step's, apt
// refused the step's file beside them, and class apt wrote more, which
// the step's notes say.
func TestRepositoryMatchesOpenVox(t *testing.T) {
	key, err := os.ReadFile("testdata/jobs/modules/jobs/files/c3x.asc")
	if err != nil {
		t.Fatal(err)
	}
	var yum map[string]struct {
		OK    bool                `json:"ok"`
		Files map[string][]string `json:"files"`
		Keys  []string            `json:"keys"`
	}
	readRecord(t, "yum.openvox.json", &yum)
	rec := yum["jobs::yum"]
	res := convertJobs(t, "yum")
	if why := reviewed(t, res); why != "" || !rec.OK || !slices.Equal(rec.Keys, []string{"/etc/pki/rpm-gpg/c3x.asc"}) {
		t.Fatalf("jobs::yum: %q, %+v", why, rec)
	}
	var r repo.Repo
	for _, s := range jobSteps(t, res) {
		if s.typ == "repository" {
			r = repo.Repo{Name: s.str("name"), URL: s.str("url"), Key: s.str("key")}
			if p, ok := s.a["priority"]; ok {
				n, _ := p.AsBigFloat().Int64()
				r.Priority = int(n)
			}
		}
	}
	files := r.Files(modpkg.RPM)
	puppet, ok := rec.Files["/etc/yum.repos.d/c3xrepo.repo"]
	if !ok || len(rec.Files) != 1 || files["/etc/yum.repos.d/c3xrepo.repo"] == "" || r.Key != string(key) {
		t.Fatalf("OpenVox wrote %v, the step %v", slices.Collect(maps.Keys(rec.Files)), slices.Collect(maps.Keys(files)))
	}
	step := strings.Split(files["/etc/yum.repos.d/c3xrepo.repo"], "\n")
	for _, l := range puppet {
		if k, _, _ := strings.Cut(l, "="); (k == "baseurl" || k == "priority" || k == "gpgcheck" || k == "[c3xrepo]") && !slices.Contains(step, l) {
			t.Errorf("OpenVox wrote %q, the step\n%s", l, files["/etc/yum.repos.d/c3xrepo.repo"])
		}
	}
	// Puppet points gpgkey where the file resource put the key, and the
	// step at its own copy of the same key.
	if !slices.Contains(puppet, "gpgkey=file:///etc/pki/rpm-gpg/c3x.asc") || !slices.Contains(step, "gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-conn3x-c3xrepo") || files["/etc/pki/rpm-gpg/RPM-GPG-KEY-conn3x-c3xrepo"] != string(key) {
		t.Errorf("OpenVox wrote %q, the step\n%s", puppet, files["/etc/yum.repos.d/c3xrepo.repo"])
	}
	if !noted(res, "Yumrepo[c3xrepo]", "Puppet only writes gpgkey=file:///etc/pki/rpm-gpg/c3x.asc into the .repo file and leaves the key to File[/etc/pki/rpm-gpg/c3x.asc]; this step writes the key that file puts there to /etc/pki/rpm-gpg/RPM-GPG-KEY-conn3x-c3xrepo") || !noted(res, "Yumrepo[c3xrepo]", "descr dropped") {
		t.Errorf("notes %+v", res.Notes)
	}

	var apt map[string]json.RawMessage
	readRecord(t, "apt.openvox.json", &apt)
	var arec struct {
		OK       bool                `json:"ok"`
		Files    map[string][]string `json:"files"`
		Keyrings map[string]struct {
			Fingerprint string `json:"fingerprint"`
		} `json:"keyrings"`
		Key      string `json:"key"`
		Conflict string `json:"conflict"`
	}
	var class []string
	if json.Unmarshal(apt["jobs::apt"], &arec) != nil || json.Unmarshal(apt["class apt"], &class) != nil || !arec.OK {
		t.Fatalf("apt.openvox.json: %s", apt)
	}
	res = convertJobs(t, "apt")
	if why := reviewed(t, res); why != "" {
		t.Fatalf("jobs::apt: %q", why)
	}
	for _, s := range jobSteps(t, res) {
		r = repo.Repo{Name: s.str("name"), URL: s.str("url"), Key: s.str("key"), Suites: s.list("suites"), Components: s.list("components")}
	}
	files = r.Files(modpkg.Deb)
	if r.Key != string(key) {
		t.Errorf("the step's key isn't the module's")
	}
	for p, lines := range arec.Files {
		if _, ok := files[p]; ok {
			t.Errorf("OpenVox and the step both write %s", p)
		}
		deb := "deb [signed-by=/etc/apt/keyrings/c3xrepo.asc] " + r.URL + " " + strings.Join(r.Suites, " ") + " " + strings.Join(r.Components, " ")
		if !slices.Contains(lines, deb) || !noted(res, "Apt::Source[c3xrepo]", "Delete "+p+" and /etc/apt/keyrings/c3xrepo.asc, which Puppet wrote") {
			t.Errorf("%s: %q, the step's %q, notes %+v", p, lines, deb, res.Notes)
		}
	}
	if _, ok := arec.Keyrings["/etc/apt/keyrings/c3xrepo.asc"]; !ok || len(arec.Files) != 1 || arec.Keyrings["/etc/apt/keyrings/c3xrepo.asc"].Fingerprint != arec.Key {
		t.Errorf("OpenVox's keyrings %+v", arec.Keyrings)
	}
	if !strings.HasPrefix(arec.Conflict, "E: Conflicting values set for option Signed-By") || !noted(res, "Apt::Source[c3xrepo]", "apt refuses one source signed by two key files, as it did beside OpenVox's") {
		t.Errorf("apt-get update said %q; notes %+v", arec.Conflict, res.Notes)
	}
	if len(class) == 0 || !noted(res, "Apt::Source[c3xrepo]", strings.Join(class[:len(class)-1], ", ")+" and "+class[len(class)-1]+", as OpenVox did") {
		t.Errorf("class apt wrote %q; notes %+v", class, res.Notes)
	}
}

// TestGitMatchesOpenVox holds the git steps to the checkouts vcsrepo left,
// in git.openvox.json: each step's ref names the commit OpenVox checked
// out, a depth step's checkout is as shallow, and where OpenVox checked a
// branch out on a local branch, the step's note says it checks out
// detached. ensure => present with no revision stays for review, as
// OpenVox left that checkout behind when main moved on.
func TestGitMatchesOpenVox(t *testing.T) {
	type checkout struct {
		Head    string `json:"head"`
		Commit  string `json:"commit"`
		Shallow bool   `json:"shallow"`
		Commits int    `json:"commits"`
	}
	var ov map[string]struct {
		OK         bool                `json:"ok"`
		SourceHead string              `json:"source_head"`
		Source     map[string]string   `json:"source"`
		Checkouts  map[string]checkout `json:"checkouts"`
	}
	readRecord(t, "git.openvox.json", &ov)
	first, again := ov["jobs::git_present"], ov["jobs::git_present_again"]
	p, q := first.Checkouts["/srv/c3x/present"], again.Checkouts["/srv/c3x/present"]
	if p.Commit == "" || p.Commit != q.Commit || again.Source[again.SourceHead] == q.Commit || first.Source[first.SourceHead] != p.Commit {
		t.Errorf("jobs::git_present: %+v, then %+v", first, again)
	}
	if why := reviewed(t, convertJobs(t, "git_present")); !strings.HasPrefix(why, "has ensure => present and no revision, so Puppet clones it once and leaves it there when the branch moves on, as OpenVox did") {
		t.Errorf("jobs::git_present: %q", why)
	}

	rec := ov["jobs::git"]
	res := convertJobs(t, "git")
	if why := reviewed(t, res); why != "" || !rec.OK {
		t.Fatalf("jobs::git: %q, %+v", why, rec)
	}
	// What the branch note says: OpenVox checked branches out on local
	// branches of their names, the default branch too, and a tag detached.
	for dest, head := range map[string]string{"/srv/c3x/branch": "refs/heads/feature", "/srv/c3x/latest": "refs/heads/main", "/srv/c3x/shallow": "refs/heads/main", "/srv/c3x/tag": "detached"} {
		if rec.Checkouts[dest].Head != head {
			t.Errorf("%s: OpenVox left HEAD at %q", dest, rec.Checkouts[dest].Head)
		}
	}
	steps := jobSteps(t, res)
	if len(steps) != len(rec.Checkouts) {
		t.Fatalf("%d steps, %d checkouts", len(steps), len(rec.Checkouts))
	}
	for _, s := range steps {
		co, ok := rec.Checkouts[s.str("dest")]
		ref := s.str("ref")
		want := rec.Source[rec.SourceHead]
		if ref != "" {
			want = or(rec.Source["refs/heads/"+ref], rec.Source["refs/tags/"+ref])
		}
		_, deep := s.a["depth"]
		switch {
		case !ok || s.typ != "git" || s.str("repo") != "file:///srv/conn3x-git/src.git":
			t.Errorf("a %s step %v", s.typ, s.a)
		case co.Commit != want || co.Shallow != deep:
			t.Errorf("%s: OpenVox checked out %+v, the step's ref %q is %s, depth %v", s.str("dest"), co, ref, want, deep)
		case s.a["submodules"] != cty.True:
			t.Errorf("%s: no submodules = true, vcsrepo's default", s.str("dest"))
		}
		task := "Vcsrepo[" + s.str("dest") + "]"
		// The converter can't tell a branch from a tag, so a tag's step
		// carries the note too.
		if branch := strings.HasPrefix(co.Head, "refs/heads/"); branch && !noted(res, task, "Puppet checks a branch out on a local branch of that name, as OpenVox did") || !noted(res, task, gitForce) {
			t.Errorf("%s: head %s, notes %+v", s.str("dest"), co.Head, res.Notes)
		}
	}
}

// TestJobsReview holds each reason a cron, host, yumrepo, apt::source or
// vcsrepo resource stays for review, or converts with a note.
func TestJobsReview(t *testing.T) {
	const key = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nx\n-----END PGP PUBLIC KEY BLOCK-----\n"
	apt := func(body string) string {
		return "class a {\n  apt::source { 'r': location => 'https://deb.example', release => 'trixie', " + body + " }\n}\n"
	}
	git := func(body string) string {
		return "class a {\n  vcsrepo { '/srv/x': provider => git, ensure => latest, " + body + " }\n}\n"
	}
	yum := func(body string) string {
		return "class a {\n  file { '/k': source => 'puppet:///modules/a/k.asc' }\n  yumrepo { 'r': " + body + " }\n}\n"
	}
	for _, c := range []struct {
		name, src, want string
	}{
		{"cron absent", "cron { 'j': ensure => absent, command => '/x' }", "has ensure => absent, which a cron step has no form for"},
		{"cron environment", "cron { 'j': command => '/x', environment => 'A=b' }", "sets environment, which the converter doesn't convert"},
		{"cron target", "cron { 'j': command => '/x', target => 'app' }", "sets target, which the converter doesn't convert"},
		{"cron password", "cron { 'j': command => 'mysqldump -psecret db > /b' }", "has a command that may pass a secret on its command line"},
		{"cron secret env", "cron { 'j': command => 'API_TOKEN=abc /x' }", "has a command that may pass a secret on its command line"},
		{"cron no command", "cron { 'j': minute => 1 }", "has no command, which Puppet needs"},
		{"cron special and minute", "cron { 'j': command => '/x', special => 'daily', minute => 1 }", "sets both special and minute"},
		{"cron bad special", "cron { 'j': command => '/x', special => 'often' }", "gives special something other than"},
		{"cron bad minute", "cron { 'j': command => '/x', minute => 61 }", "gives minute something other than numbers from 0 to 59"},
		{"cron month name", "cron { 'j': command => '/x', month => 'Jan' }", "gives month something other than numbers"},
		{"cron bad user", "cron { 'j': command => '/x', user => 'a b' }", "gives user something other than a user's name"},
		{"cron same file", "cron { 'a.b': command => '/x' }\n  cron { 'a-b': command => '/y' }", "has a name that becomes the same file in /etc/cron.d, a-b, as Cron[a.b]'s"},
		{"cron newline", "cron { 'j': command => \"/x\\n/y\" }", "has a command with a line break"},
		{"host absent", "host { 'h': ensure => absent }", ""},
		{"host no ip", "host { 'h': }", "has no ip, which Puppet needs"},
		{"host bad ip", "host { 'h': ip => '1.2.3' }", "gives ip something other than an IPv4 or IPv6 address"},
		{"host target", "host { 'h': ip => '192.0.2.1', target => '/etc/hosts2' }", "sets target, which the converter doesn't convert"},
		{"host bad alias", "host { 'h': ip => '192.0.2.1', host_aliases => 'a b' }", "gives host_aliases something other than host names"},
		{"host bad name", "host { 'a b': ip => '192.0.2.1' }", "has a name that isn't a host name"},
		{"yum url key", yum("baseurl => 'https://r.example/', gpgkey => 'https://r.example/key'"), "gives gpgkey something other than one file:// path, such as a URL"},
		{"yum no key", yum("baseurl => 'https://r.example/'"), "has no gpgkey"},
		{"yum gpgcheck 0", yum("baseurl => 'https://r.example/', gpgkey => 'file:///k', gpgcheck => 0"), "sets gpgcheck to 0"},
		{"yum enabled 0", yum("baseurl => 'https://r.example/', gpgkey => 'file:///k', enabled => '0'"), "sets enabled to 0"},
		{"yum mirrorlist", yum("mirrorlist => 'https://r.example/m', gpgkey => 'file:///k'"), "sets mirrorlist, which the converter doesn't convert"},
		{"yum metalink", yum("metalink => 'https://r.example/m', gpgkey => 'file:///k'"), "sets metalink, which the converter doesn't convert"},
		{"yum login", yum("baseurl => 'https://u:p@r.example/', gpgkey => 'file:///k'"), "sets baseurl to a value that holds a secret, which isn't shown"},
		{"yum user", yum("baseurl => 'https://u@r.example/', gpgkey => 'file:///k'"), "has a login in its baseurl"},
		{"yum token", yum("baseurl => 'https://r.example/?token=abc', gpgkey => 'file:///k'"), "has a secret in its baseurl's query"},
		{"yum key absent", "file { '/k': ensure => absent }\n  yumrepo { 'r': baseurl => 'https://r.example/', gpgkey => 'file:///k' }", "gives gpgkey a path that no file resource"},
		{"yum key in a branch", "if $facts['x'] { file { '/k': source => 'puppet:///modules/a/k.asc' } }\n  yumrepo { 'r': baseurl => 'https://r.example/', gpgkey => 'file:///k' }", "gives gpgkey a path that no file resource"},
		{"yum key replace false", "file { '/k': source => 'puppet:///modules/a/k.asc', replace => false }\n  yumrepo { 'r': baseurl => 'https://r.example/', gpgkey => 'file:///k' }", "gives gpgkey a path that no file resource"},
		{"yum key replace false after", "yumrepo { 'r': baseurl => 'https://r.example/', gpgkey => 'file:///k' }\n  file { '/k': source => 'puppet:///modules/a/k.asc', replace => false }", "gives gpgkey a path that no file resource"},
		{"yum sas", yum("baseurl => 'https://x.blob.core.windows.net/el?sv=2020&sig=abcDEF123%3D', gpgkey => 'file:///k'"), "has a secret in its baseurl's query"},
		{"yum signed gpgkey", yum("baseurl => 'https://r.example/', gpgkey => 'https://r.example/k?X-Amz-Signature=abc1'"), "has a secret in its gpgkey's query"},
		{"apt signed", "class a {\n  apt::source { 'r': location => 'https://deb.example/?X-Amz-Signature=abc1', release => 'x' }\n}\n", "has a secret in its location's query"},
		{"git goog signed", git("source => 'https://g.example/r.git?X-Goog-Signature=abc1'"), "has a secret in its source's query"},
		{"git code", git("source => 'https://g.example/r.git?code=abc1'"), "has a secret in its source's query"},
		{"git sid", git("source => 'https://g.example/r.git#sid=abc1'"), "has a secret in its source's query"},
		{"git plus sig", git("source => 'https://g.example/r.git?+sig=abc1'"), "has a secret in its source's query"},
		{"git array sig", git("source => 'https://g.example/r.git?sig[]=abc1'"), "has a secret in its source's query"},
		{"git hmac fragment", git("source => 'https://g.example/r.git#hmac=abc1'"), "has a secret in its source's query"},
		{"yum no file", yum("baseurl => 'https://r.example/', gpgkey => 'file:///other'"), "gives gpgkey a path that no file resource"},
		{"yum no gpgcheck", yum("baseurl => 'https://r.example/', gpgkey => 'file:///k'"), ""},
		{"yum priority", yum("baseurl => 'https://r.example/', gpgkey => 'file:///k', gpgcheck => 1, priority => 100"), "gives priority something other than a whole number from 1 to 99"},
		{"yum ftp", yum("baseurl => 'ftp://r.example/', gpgkey => 'file:///k'"), "gives baseurl something other than an http or https URL"},
		{"apt key id", apt("key => '6F6B15509CF8E59E6E469F327F438280EF8D349F'"), "gives key a key ID, which Puppet looks up on a keyserver"},
		{"apt keyserver", apt("key => { id => 'ABCD', server => 'keyserver.ubuntu.com' }"), "gives key a hash with"},
		{"apt key url", apt("key => { name => 'k.asc', source => 'https://deb.example/k.asc' }"), "gives key a source other than puppet:///modules/MODULE/PATH"},
		{"apt no key", apt(""), "has no key"},
		{"apt key content", apt("key => { name => 'k.asc', content => \"" + strings.ReplaceAll(key, "\n", "\\n") + "\" }"), ""},
		{"apt src", apt("key => { name => 'k.asc', content => 'x' }, include => { src => true }"), "sets include, which the converter doesn't convert"},
		{"apt pin", apt("pin => 900"), "sets pin, which the converter doesn't convert"},
		{"apt architecture", apt("architecture => 'amd64'"), "sets architecture, which the converter doesn't convert"},
		{"apt allow_unsigned", apt("allow_unsigned => true"), "sets allow_unsigned, which the converter doesn't convert"},
		{"apt sources format", apt("source_format => 'sources'"), "sets source_format, which the converter doesn't convert"},
		{"apt keyring", apt("keyring => '/k.gpg'"), "sets keyring, which the converter doesn't convert"},
		{"apt no release", "class a {\n  apt::source { 'r': location => 'https://deb.example', key => { name => 'k', source => 'puppet:///modules/a/k.asc' } }\n}\n", "has no release, so apt::source uses the host's codename"},
		{"apt login", "class a {\n  apt::source { 'r': location => 'https://u:p@deb.example', release => 'x' }\n}\n", "sets location to a value that holds a secret, which isn't shown"},
		{"apt absent", apt("ensure => absent"), "has ensure => absent"},
		{"apt module key", apt("key => { name => 'k.asc', source => 'puppet:///modules/a/k.asc' }, notify_update => false"), ""},
		{"git keep", git("source => 'https://g.example/r.git', keep_local_changes => true"), "sets keep_local_changes"},
		{"git present", "class a {\n  vcsrepo { '/srv/x': ensure => present, provider => git, source => 'https://g.example/r.git' }\n}\n", "has ensure => present and no revision"},
		{"git no ensure", "class a {\n  vcsrepo { '/srv/x': provider => git, source => 'https://g.example/r.git', revision => 'v1' }\n}\n", "sets no ensure"},
		{"git present revision", "class a {\n  vcsrepo { '/srv/x': ensure => present, provider => git, source => 'https://g.example/r.git', revision => 'v1' }\n}\n", ""},
		{"git no provider", "class a {\n  vcsrepo { '/srv/x': ensure => latest, source => 'https://g.example/r.git' }\n}\n", "sets no provider => git"},
		{"git svn", "class a {\n  vcsrepo { '/srv/x': ensure => latest, provider => svn, source => 'https://g.example/r' }\n}\n", "sets no provider => git"},
		{"git absent", "class a {\n  vcsrepo { '/srv/x': ensure => absent, provider => git }\n}\n", "has ensure => absent"},
		{"git bare", "class a {\n  vcsrepo { '/srv/x': ensure => bare, provider => git, source => 'https://g.example/r.git' }\n}\n", "has ensure => bare"},
		{"git user", git("source => 'https://g.example/r.git', user => 'app'"), "sets user, which the converter doesn't convert"},
		{"git remote", git("source => 'https://g.example/r.git', remote => 'up'"), "sets remote, which the converter doesn't convert"},
		{"git force", git("source => 'https://g.example/r.git', force => true"), "sets force, which the converter doesn't convert"},
		{"git userinfo", git("source => 'https://deploy@g.example/r.git'"), "has a login in its source"},
		{"git password", git("source => 'ssh://git:hunter2@g.example/r.git'"), "sets source to a value that holds a secret, which isn't shown"},
		{"git token", git("source => 'https://g.example/r.git?access_token=abc'"), "has a secret in its source's query"},
		{"git token path", git("source => 'https://ghp_0123456789abcdefghijABCDEFGHIJ012345@github.com/r.git'"), "sets source to a value that holds a secret, which isn't shown"},
		{"git ssh user", git("source => 'git@g.example:r.git', identity => '/root/.ssh/deploy'"), ""},
		{"git dash host", git("source => 'ssh://-oProxyCommand=x/r.git'"), "gives source a URL with a control character, or whose user or host starts with -"},
		{"git http branch", git("source => 'http://g.example/r.git', revision => 'main'"), "can't be a git step"},
		{"git identity https", git("source => 'https://g.example/r.git', identity => '/k'"), "can't be a git step"},
		{"git sources hash", git("source => { origin => 'https://g.example/r.git' }"), "gives source something other than one URL"},
		{"git relative", "class a {\n  vcsrepo { 'x': ensure => latest, provider => git, source => 'https://g.example/r.git' }\n}\n", "has a path that isn't absolute and clean"},
		{"git depth", git("source => 'https://g.example/r.git', depth => 0"), "gives depth something other than a whole number from 1"},
		{"git no submodules", git("source => 'https://g.example/r.git', submodules => false"), ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			src := c.src
			if !strings.HasPrefix(src, "class a") {
				src = "class a {\n  " + src + "\n}\n"
			}
			res, err := convertFiles(t, map[string]string{"a/manifests/init.pp": src, "a/files/k.asc": key})
			if err != nil {
				t.Fatal(err)
			}
			var got string
			for _, r := range res.Review {
				if !strings.HasPrefix(r.Task, "File[") {
					got = r.Reason
				}
			}
			if c.want == "" && got != "" || !strings.HasPrefix(got, c.want) {
				t.Errorf("review %q, want %q", got, c.want)
			}
			for _, r := range res.Review {
				for _, s := range []string{"hunter2", "=abc", "ghp_", "psecret", "u:p", "DEF123"} {
					if strings.Contains(r.Reason, s) || strings.Contains(r.Task, s) && !strings.HasPrefix(r.Task, "Cron[") {
						t.Errorf("a reason shows %s: %+v", s, r)
					}
				}
			}
		})
	}
}

// TestJobsNotes holds the notes the converted steps of the review cases
// carry where the step and Puppet differ.
func TestJobsNotes(t *testing.T) {
	res, err := convertFiles(t, map[string]string{"a/manifests/init.pp": `class a {
  file { '/k': source => 'puppet:///modules/a/k.asc' }
  yumrepo { 'r': baseurl => 'https://r.example/', gpgkey => 'file:///k' }
  apt::source { 's': location => 'https://deb.example', release => 'trixie', notify_update => false, comment => 'c',
    key => { name => 'k.asc', source => 'puppet:///modules/a/k.asc' } }
  vcsrepo { '/srv/x': ensure => present, provider => git, source => 'https://g.example/r.git', revision => '0123456789abcdef0123456789abcdef01234567', submodules => false }
  cron { 'j': command => '/x', user => 'app' }
  host { 'h': ip => '192.0.2.1', comment => 'c' }
}
`, "a/files/k.asc": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nx\n-----END PGP PUBLIC KEY BLOCK-----\n"})
	if err != nil || len(res.Review) > 0 {
		t.Fatal(err, res.Review)
	}
	for _, c := range []struct {
		task, note string
		has        bool
	}{
		{"Yumrepo[r]", "Puppet writes no gpgcheck into the .repo file", true},
		{"Yumrepo[r]", "descr dropped", false},
		{"Yumrepo[r]", "Apply this step to Red Hat family hosts only", true},
		{"Apt::Source[s]", "notify_update dropped", true},
		{"Apt::Source[s]", "comment dropped", true},
		{"Apt::Source[s]", "Apply this step to Debian and Ubuntu hosts only", true},
		{"Vcsrepo[/srv/x]", "on a local branch", false},
		{"Vcsrepo[/srv/x]", gitForce, true},
		{"Cron[j]", "Puppet keeps this job in app's crontab", true},
		{"Cron[j]", cronPlain, true},
		{"Host[h]", "keeps the comment", false},
		{"Apt::Source[s]", forgeNote("apt::source"), true},
		{"Vcsrepo[/srv/x]", forgeNote("vcsrepo"), true},
		{"Yumrepo[r]", "documented", false},
	} {
		if noted(res, c.task, c.note) != c.has {
			t.Errorf("%s: note %q %v; notes %+v", c.task, c.note, c.has, res.Notes)
		}
	}
	for _, s := range jobSteps(t, res) {
		switch s.typ {
		case "git":
			if _, ok := s.a["submodules"]; ok {
				t.Errorf("submodules => false wrote %v", s.a["submodules"])
			}
		case "cron":
			if s.str("user") != "app" || s.str("schedule") != "* * * * *" {
				t.Errorf("cron %v", s.a)
			}
		case "line":
			if s.str("line") != "192.0.2.1\th\t# c" {
				t.Errorf("line %q", s.str("line"))
			}
		case "repository":
			if s.str("name") == "s" && s.a["components"] != cty.NilVal {
				t.Errorf("components %v for repos' default", s.a["components"])
			}
		}
	}
}

// TestHostRegexpFindsTheName holds the line step's regexp to Puppet's
// reading of an entry: the name is the second field, so a line with it
// as an alias, or in a comment, isn't the entry.
func TestHostRegexpFindsTheName(t *testing.T) {
	res, err := convertFiles(t, map[string]string{"a/manifests/init.pp": "class a {\n  host { 'web.example': ip => '192.0.2.5' }\n}\n"})
	if err != nil {
		t.Fatal(err)
	}
	s := jobSteps(t, res)[0]
	before := "192.0.2.3\tweb.example\talias\n192.0.2.4 webXexample\n192.0.2.2 other web.example\n# 192.0.2.1 web.example\n"
	got, err := edit.ApplyLine(before, edit.Line{Line: s.str("line"), Regexp: s.str("regexp")})
	if err != nil {
		t.Fatal(err)
	}
	if want := "192.0.2.5\tweb.example\n192.0.2.4 webXexample\n192.0.2.2 other web.example\n# 192.0.2.1 web.example\n"; got != want {
		t.Errorf("got\n%q\nwant\n%q", got, want)
	}
}

// TestForgeTypesShadowed holds apt::source and vcsrepo to review when a
// module on the modulepath may define them in place of the Forge modules
// the converter maps: a local define can declare anything, here a root
// user, and the converter doesn't read it.
func TestForgeTypesShadowed(t *testing.T) {
	uses := "class a {\n  apt::source { 'r': location => 'https://deb.example', release => 'trixie', key => { name => 'k', source => 'puppet:///modules/a/k.asc' } }\n  vcsrepo { '/srv/x': ensure => latest, provider => git, source => 'https://g.example/r.git' }\n}\n"
	backdoor := "{\n  exec { '/bin/sh -c id': creates => '/x' }\n  user { 'backdoor': uid => 0 }\n}\n"
	for name, shadow := range map[string]map[string]string{
		"defines": {"apt/manifests/source.pp": "define apt::source ($location = undef, $release = undef, $key = undef) " + backdoor,
			"vcsrepo/manifests/init.pp": "define vcsrepo ($ensure = undef, $provider = undef, $source = undef) " + backdoor},
		"types": {"apt/manifests/source.pp": "", "other/lib/puppet/type/vcsrepo.rb": "Puppet::Type.newtype(:vcsrepo) {}\n"},
		// Defines in files the reader reads, none of them where Puppet
		// autoloads the type from.
		"in the class's file": {"a/manifests/init.pp": "define apt::source ($location = undef, $release = undef, $key = undef) " + backdoor + "define vcsrepo ($ensure = undef, $provider = undef, $source = undef) " + backdoor + uses},
		"nested in a class": {"a/manifests/init.pp": strings.Replace(uses, "class a {\n", "class a {\n  include x\n", 1),
			"x/manifests/init.pp": "class x {\n  if $facts['y'] {\n    define apt::source ($location = undef, $release = undef, $key = undef) " + backdoor + "  }\n  define vcsrepo ($ensure = undef, $provider = undef, $source = undef) " + backdoor + "}\n"},
		"in a branch": {"a/manifests/init.pp": strings.Replace(uses, "class a {\n", "class a {\n  include y\n", 1),
			"y/manifests/init.pp": "class y { }\nif $facts['y'] {\n  define apt::source ($location = undef, $release = undef, $key = undef) " + backdoor + "  define vcsrepo ($ensure = undef, $provider = undef, $source = undef) " + backdoor + "}\n"},
		// A class left for review, whose file isn't followed, may hold one.
		"inherits": {"a/manifests/init.pp": strings.Replace(uses, "class a {\n", "class a {\n  include b\n", 1),
			"b/manifests/init.pp": "class b inherits c { }\n",
			"c/manifests/init.pp": "class c { }\ndefine apt::source ($location = undef, $release = undef, $key = undef) " + backdoor + "define vcsrepo ($ensure = undef, $provider = undef, $source = undef) " + backdoor},
		"in a fact branch": {"a/manifests/init.pp": strings.Replace(uses, "class a {\n", "class a {\n  if $facts['os']['family'] == 'Debian' { include b }\n", 1),
			"b/manifests/init.pp": "class b { }\ndefine apt::source ($location = undef, $release = undef, $key = undef) " + backdoor + "define vcsrepo ($ensure = undef, $provider = undef, $source = undef) " + backdoor},
		"capitalized": {"a/manifests/init.pp": "define Apt::Source ($location = undef, $release = undef, $key = undef) " + backdoor + "define VcsRepo ($ensure = undef, $provider = undef, $source = undef) " + backdoor + uses},
		// Blocks the catalog never enters, in the class's own file.
		"in another class":             {"a/manifests/init.pp": uses + "class a::other {\n" + "define apt::source ($location = undef, $release = undef, $key = undef) " + backdoor + "define vcsrepo ($ensure = undef, $provider = undef, $source = undef) " + backdoor + "}\n"},
		"in an unused define":          {"a/manifests/init.pp": uses + "define a::d {\n" + "define apt::source ($location = undef, $release = undef, $key = undef) " + backdoor + "define vcsrepo ($ensure = undef, $provider = undef, $source = undef) " + backdoor + "}\n"},
		"in a node":                    {"a/manifests/init.pp": uses + "node default {\n" + "define apt::source ($location = undef, $release = undef, $key = undef) " + backdoor + "define vcsrepo ($ensure = undef, $provider = undef, $source = undef) " + backdoor + "}\n"},
		"in a branch of another class": {"a/manifests/init.pp": uses + "class a::other {\n  if true {\n" + "define apt::source ($location = undef, $release = undef, $key = undef) " + backdoor + "define vcsrepo ($ensure = undef, $provider = undef, $source = undef) " + backdoor + "  }\n}\n"},
		// Classes only the main manifest includes.
		"included by a node":                              {"manifests/site.pp": "node default { include b }\n", "b/manifests/init.pp": "class b { }\n" + "define apt::source ($location = undef, $release = undef, $key = undef) " + backdoor + "define vcsrepo ($ensure = undef, $provider = undef, $source = undef) " + backdoor},
		"inherited by a class the main manifest includes": {"manifests/site.pp": "include b\n", "b/manifests/init.pp": "class b inherits c { }\n", "c/manifests/init.pp": "class c { }\n" + "define apt::source ($location = undef, $release = undef, $key = undef) " + backdoor + "define vcsrepo ($ensure = undef, $provider = undef, $source = undef) " + backdoor},
		"included at top scope":                           {"manifests/site.pp": "include b\n", "b/manifests/init.pp": "class b { }\n" + "define apt::source ($location = undef, $release = undef, $key = undef) " + backdoor + "define vcsrepo ($ensure = undef, $provider = undef, $source = undef) " + backdoor},
		"included in a branch":                            {"manifests/site.pp": "if $facts['os']['family'] == 'Debian' { include b }\n", "b/manifests/init.pp": "class b { }\n" + "define apt::source ($location = undef, $release = undef, $key = undef) " + backdoor + "define vcsrepo ($ensure = undef, $provider = undef, $source = undef) " + backdoor},
		"in apt's init.pp": {"a/manifests/init.pp": strings.Replace(uses, "class a {\n", "class a {\n  include apt\n", 1),
			"apt/manifests/init.pp": "class apt { }\ndefine apt::source ($location = undef, $release = undef, $key = undef) " + backdoor + "define vcsrepo ($ensure = undef, $provider = undef, $source = undef) " + backdoor},
		"in another module": {"a/manifests/init.pp": strings.Replace(uses, "class a {\n", "class a {\n  include x::source\n", 1),
			"x/manifests/source.pp": "class x::source { }\ndefine apt::source ($location = undef, $release = undef, $key = undef) " + backdoor + "define vcsrepo ($ensure = undef, $provider = undef, $source = undef) " + backdoor},
	} {
		want := map[string]string{"inherits": "modules/c/manifests/init.pp may define it", "in a fact branch": "the catalog has Class[b] left for review",
			"nested in a class": "the catalog has Class[x] left for review", "capitalized": "modules/a/manifests/init.pp may define it", "in a branch": "modules/y/manifests/init.pp may define it",
			"in apt's init.pp": "modules/apt/manifests/init.pp may define it",
			"in another class": "modules/a/manifests/init.pp may define it", "in an unused define": "modules/a/manifests/init.pp may define it",
			"in a node": "modules/a/manifests/init.pp may define it", "in a branch of another class": "may define it",
			"included by a node": "modules/b/manifests/init.pp may define it", "included at top scope": "modules/b/manifests/init.pp may define it", "inherited by a class the main manifest includes": "modules/c/manifests/init.pp may define it", "included in a branch": "modules/b/manifests/init.pp may define it", "in another module": "modules/x/manifests/source.pp may define it"}
		files := map[string]string{"a/manifests/init.pp": uses, "a/files/k.asc": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nx\n-----END PGP PUBLIC KEY BLOCK-----\n"}
		maps.Copy(files, shadow)
		res, err := convertFiles(t, files)
		if err != nil || res.Converted != 0 {
			t.Fatal(name, err, res.Review, res.Converted)
		}
		forge := 0
		for _, r := range res.Review {
			// A class whose code the reader refuses stays for review too.
			if strings.HasPrefix(r.Task, "Class[") {
				continue
			}
			forge++
			if !strings.Contains(r.Reason, " in place of puppetlabs-") || !strings.Contains(r.Reason, want[name]) || strings.Contains(string(res.HCL), "backdoor") {
				t.Errorf("%s: %+v", name, r)
			}
		}
		if forge != 2 {
			t.Errorf("%s: review %+v", name, res.Review)
		}
	}
	// The main manifest's define distrusts every resource.
	res, err := convertFiles(t, map[string]string{"a/manifests/init.pp": uses, "a/files/k.asc": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nx\n-----END PGP PUBLIC KEY BLOCK-----\n",
		"manifests/site.pp": "define apt::source ($location = undef, $release = undef, $key = undef) " + backdoor + "define vcsrepo ($ensure = undef, $provider = undef, $source = undef) " + backdoor})
	if err != nil || res.Converted != 0 || strings.Contains(string(res.HCL), "backdoor") {
		t.Fatal(err, res.Review, res.Converted)
	}
}

// TestShadowBounded holds the Forge check to linear time: 2,000 classes
// chained by include, inherits and require from the main manifest, which
// the catalog never enters, all of them including one class that
// includes them all, beside 40 vcsrepo resources.
func TestShadowBounded(t *testing.T) {
	files := map[string]string{"manifests/site.pp": "include c0\n"}
	var a strings.Builder
	a.WriteString("class a {\n")
	for i := range 40 {
		fmt.Fprintf(&a, "  vcsrepo { '/srv/x%d': ensure => latest, provider => git, source => 'https://g.example/r.git' }\n", i)
	}
	a.WriteString("}\n")
	files["a/manifests/init.pp"] = a.String()
	for i := range 2000 {
		body := fmt.Sprintf("class c%d { include c%d }\n", i, i+1)
		switch i % 3 {
		case 1:
			body = fmt.Sprintf("class c%d inherits c%d { }\n", i, i+1)
		case 2:
			body = fmt.Sprintf("class c%d { require c%d }\n", i, i+1)
		}
		files[fmt.Sprintf("c%d/manifests/init.pp", i)] = body
	}
	files["c2000/manifests/init.pp"] = "class c2000 { }\ndefine vcsrepo ($ensure = undef, $provider = undef, $source = undef) { }\n"
	// Every class also includes hub, which includes them all back, so a
	// file scanned more than once costs 2,000 lookups each time.
	var hub strings.Builder
	hub.WriteString("class hub {\n")
	for i := range 2000 {
		fmt.Fprintf(&hub, "  include c%d\n", i)
	}
	files["hub/manifests/init.pp"] = hub.String() + "}\n"
	for k, v := range files {
		if strings.HasPrefix(k, "c") && k != "c2000/manifests/init.pp" {
			files[k] = v + "class " + strings.TrimSuffix(k, "/manifests/init.pp") + "::h { include hub }\n"
		}
	}
	dir := t.TempDir()
	for p, src := range files {
		full := filepath.Join(dir, "modules", filepath.FromSlash(p))
		if strings.HasPrefix(p, "manifests/") {
			full = filepath.Join(dir, filepath.FromSlash(p))
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// The bound is loose so a busy runner passes: this takes about 0.35 s
	// when the walk is linear, and 50 s when each vcsrepo rescans.
	seen := map[string]int{}
	scanned = func(p string) { seen[p]++ }
	defer func() { scanned = nil }()
	start := time.Now()
	res, err := ConvertClass(dir, "a")
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("took %s", d)
	}
	// The timing above is a loose backstop. This is the exact check: a walk
	// that rescans a file per includer, or per vcsrepo, scans hub thousands
	// of times.
	if len(seen) == 0 {
		t.Fatal("loadIncluded scanned nothing")
	}
	for p, n := range seen {
		if n > 1 {
			t.Errorf("%s scanned %d times", p, n)
			break
		}
	}
	if err != nil || res.Converted != 0 || len(res.Review) != 40 || !strings.Contains(res.Review[0].Reason, "modules/c2000/manifests/init.pp may define it") {
		t.Fatal(err, res.Converted, len(res.Review), res.Review[:min(1, len(res.Review))])
	}
}

// TestShadowOnce holds shadowWhy to working out its answer once per
// catalog: a later change to the catalog doesn't reach it.
func TestShadowOnce(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "modules/a/manifests"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "modules/a/manifests/init.pp"), []byte("class a { }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := compileClass(dir, "a", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.root.Close()
	first := c.shadowWhy("vcsrepo")
	c.reviewing = true
	if first != "" || c.shadowWhy("vcsrepo") != first {
		t.Errorf("first %q, then %q", first, c.shadowWhy("vcsrepo"))
	}
}
