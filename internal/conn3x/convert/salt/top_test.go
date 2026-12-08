// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package salt

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
)

const topFixtures = "testdata/top"

// TestTopMatchesSalt checks, for each minion in the roster, that the
// converter puts it in the circuit of the SLS files Salt's own top_matches
// gives it, and that the circuit's states are in the order Salt compiles
// that minion's highstate in. top.salt.json is written by salt.gen.py top.
func TestTopMatchesSalt(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "top.salt.json"))
	if err != nil {
		t.Fatal(err)
	}
	var want map[string]struct {
		SLS       []string       `json:"sls"`
		PillarSLS []string       `json:"pillar_sls"`
		Login     map[string]any `json:"login"`
		States    [][3]string    `json:"states"`
	}
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	tp, err := readTop(topFixtures, filepath.Join(topFixtures, "roster"), filepath.Join(topFixtures, "pillar"), filepath.Join(topFixtures, "master"), filepath.Join(topFixtures, "grains.json"))
	if err != nil {
		t.Fatal(err)
	}
	for id, w := range want {
		// The pillar top file's grain target, matched by the grains.
		if p := tp.pillar.of[id]; p == nil || !slices.Equal(p.sls, w.PillarSLS) {
			t.Errorf("%s: converter's pillar SLS files %v, Salt's %q", id, p, w.PillarSLS)
		}
	}
	for _, e := range tp.entries {
		if e.why != "" {
			t.Errorf("target %s stays for review: %s", e.target, e.why)
		}
	}
	if len(tp.minions) != len(want) {
		t.Fatalf("the converter read %d minions, Salt %d", len(tp.minions), len(want))
	}
	in := map[string]*group{}
	lists := map[string]bool{}
	for _, g := range tp.groups {
		key := strings.Join(g.sls, " ")
		if lists[key] {
			t.Errorf("two circuits run %s", key)
		}
		lists[key] = true
		for _, m := range g.minions {
			in[m.id] = g
		}
	}
	for _, m := range tp.minions {
		got := map[string]any{"sudo": m.sudo}
		for k, v := range map[string]string{"user": m.user, "port": m.port, "priv": m.priv} {
			if v != "" {
				got[k] = v
			}
		}
		if w := want[m.id].Login; !maps.Equal(got, w) {
			t.Errorf("%s: converter's login %v, Salt's %v", m.id, got, w)
		}
	}
	for id, w := range want {
		g := in[id]
		var sls []string
		for _, s := range w.SLS {
			if !slices.Contains(sls, s) {
				sls = append(sls, s)
			}
		}
		if g == nil {
			if len(sls) > 0 {
				t.Errorf("%s is in no circuit; Salt gives it %q", id, sls)
			}
			continue
		}
		if !slices.Equal(g.sls, sls) {
			t.Errorf("%s: converter's SLS files %q, Salt's %q", id, g.sls, sls)
		}
		chunks, err := loadAll(topFixtures, g.sls, "facts", nil).compile()
		if err != nil {
			t.Fatal(err)
		}
		var got [][3]string
		for _, c := range chunks {
			got = append(got, [3]string{c.d.id, c.d.sls, c.d.mod + "." + c.d.fun})
		}
		if !slices.Equal(got, w.States) {
			t.Errorf("%s: converter's order\n%q\nSalt's\n%q", id, got, w.States)
		}
	}
}

func TestTopCompound(t *testing.T) {
	ms := map[string]*minion{
		"web1": {id: "web1", host: "10.0.0.1"},
		"db2":  {id: "db2", host: "db2.example"},
	}
	for _, c := range []struct {
		target, minion string
		want           tri
	}{
		{"web*", "web1", yes},
		{"web* and db*", "web1", no},
		// Python's precedence: db2 or (web1 and not db2).
		{"db* or web1 and not db2", "db2", yes},
		{"( db* or web1 ) and not db2", "db2", no},
		// not after a word gets an and before it.
		{"web* not db*", "web1", yes},
		{"L@a,web1 and E@w.b[0-9]$", "web1", yes},
		{"L@a, web1", "web1", unknown},
		{"S@10.0.0.0/24", "web1", yes},
		{"S@10.0.1.0/24", "web1", no},
		{"S@10.0.0.0/24", "db2", unknown},
		{"web* or G@os:Debian", "web1", yes},
		{"web* and G@os:Debian", "web1", unknown},
		{"web* and G@os:Debian", "db2", no},
		{"N@group", "web1", unknown},
		{"and web*", "web1", unknown},
		{"( or web* )", "web1", unknown},
		{"web* db*", "web1", unknown},
		{"not not web*", "web1", unknown},
		{"( web*", "web1", unknown},
	} {
		e := &entry{target: c.target, match: "compound"}
		if got, why := e.matches(ms[c.minion]); got != c.want {
			t.Errorf("%q on %s: %d (%s), want %d", c.target, c.minion, got, why, c.want)
		}
	}
}

func TestTopMatchers(t *testing.T) {
	m := &minion{id: "web1", host: "192.168.1.5"}
	for _, c := range []struct {
		match, target string
		want          tri
	}{
		{"list", "web1,web2", yes},
		{"list", "web10,web2", no},
		{"list", "web2, web1", no},
		{"list", "web1", yes},
		{"glob", "web[0-9]", yes},
		{"glob", "web1,web2", no},
		// A glob is no compound: L@ is part of the pattern.
		{"glob", "L@web1", no},
		{"pcre", "web", yes},
		{"pcre", "eb1", no},
		{"pcre", `web\d`, unknown},
		{"ipcidr", "192.168.1.5", yes},
		{"ipcidr", "192.168.1.0/24", yes},
		{"ipcidr", "192.168.1.1/24", unknown},
		{"ipcidr", "fe80::/10", no},
	} {
		e := &entry{target: c.target, match: c.match}
		if got, why := e.matches(m); got != c.want {
			t.Errorf("%s %q: %d (%s), want %d", c.match, c.target, got, why, c.want)
		}
	}
}

func writeTree(t *testing.T, files map[string]string) string {
	dir := t.TempDir()
	for p, s := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, p), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestConvertTop(t *testing.T) {
	res, err := ConvertTopGrains(topFixtures, filepath.Join(topFixtures, "roster"), filepath.Join(topFixtures, "pillar"), "", filepath.Join(topFixtures, "grains.json"))
	if err != nil {
		t.Fatal(err)
	}
	hcl := string(res.HCL)
	for _, want := range []string{
		`circuit "common_db_prec_rocky_east_pcre_port_site_sec_atsec" {
  hosts = {
    db1 = "10.2.0.1"
  }

  ssh {
    user             = "deploy"
    port             = 2222
    private_key_file = var.ssh_private_key_file
    become           = true
  }`,
		`circuit "common_web_net_extra_prec_family_east_role_exact_front_port_atos_atapp" {
  hosts = {
    web1 = "10.1.0.11"
  }

  ssh {
    user             = "deploy"
    private_key_file = "/etc/salt/pki/master/ssh/deploy"
    become           = true
  }`,
		// No user in the roster: Salt's default, root, through the variable.
		`circuit "common_mon_family_atos" {
  hosts = {
    mon1  = "10.3.0.1"
    mon22 = "10.3.0.22"
  }

  ssh {
    user             = var.ssh_user
    private_key_file = var.ssh_private_key_file
    become           = true
  }`,
		"# The SLS files common, mon, family and atos, in that order, which top.sls gives mon1 and mon22.",
		// No target but the pillar one, J@app:port:80[0-9]0, matches it.
		"# The SLS file port, which top.sls gives lonely.",
		`# TODO(convert): target nomatch* (top.sls line 30) matches no minion in the roster.`,
		`# TODO(convert): target 10.1.0.0/16 (top.sls line 16) is matched on each minion's roster host only`,
		`# TODO(convert): target os_family:Debian (top.sls line 34) is matched on the grains in testdata/top/grains.json`,
	} {
		if !strings.Contains(hcl, want) {
			t.Errorf("no\n%s\nin\n%s", want, hcl)
		}
	}
	// Matched on, never shown.
	for _, bad := range []string{"s3cr", "s3cret-never-shown"} {
		if strings.Contains(hcl, bad) || slices.ContainsFunc(append(res.Review, res.Notes...), func(i convert.Issue) bool { return strings.Contains(i.Task+i.Reason, bad) }) {
			t.Errorf("the pillar secret's value is in the output")
		}
	}
	for _, want := range []string{
		`variable "ssh_user"`,
	} {
		if !strings.Contains(hcl, want) {
			t.Errorf("no\n%s\nin\n%s", want, hcl)
		}
	}
	if len(res.Review) != 0 || res.Converted == 0 {
		t.Errorf("converted %d, review %v", res.Converted, res.Review)
	}
}

func TestConvertTopReview(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"top.sls": `base:
  'web*':
    - app
  'G@os:Debian or web1':
    - app
  'db':
    - match: grain
    - app
  'N@group':
    - app
  'app*':
    - app.*
  'S@10.0.0.0/8':
    - app
  'web2':
    - app
    - other: x
dev:
  '*':
    - app
`,
		"app.sls": "curl:\n  pkg.installed: []\n",
		"roster": `web1:
  host: 10.0.0.1
  user: admin
  sudo: True
  passwd: hunter2-secret
  tty: True
  colour: blue
web2:
  host: web2.example
  user: deploy
  priv_passwd: hunter3-secret
`,
	})
	res, err := ConvertTop(dir, filepath.Join(dir, "roster"), "")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range res.Review {
		got[r.Task] += r.Reason + "\n"
	}
	for task, want := range map[string]string{
		"environment dev":                    "is an environment other than base",
		"target G@os:Debian or web1":         "targets by grain, which converts only with -grains, each minion's grains as salt '*' grains.items --out=json prints them; it matches at least web1",
		"target db":                          "targets by grain",
		"target N@group":                     "names a nodegroup",
		"target app*":                        "names SLS files by the pattern app.*",
		"target S@10.0.0.0/8":                "web2's roster host web2.example isn't an IP address; it matches at least web1",
		"target web2":                        "has the item other: x",
		"circuit app, minion web1":           "has a password (passwd), which the converter never copies",
		"circuit app, minions web1 and web2": "have different users (admin, deploy)",
	} {
		if !strings.Contains(got[task], want) {
			t.Errorf("%s: %q, want %q", task, got[task], want)
		}
	}
	out := string(res.HCL)
	if strings.Contains(out, "hunter") || strings.Contains(strings.Join(slices.Collect(func(yield func(string) bool) {
		for _, r := range append(res.Review, res.Notes...) {
			yield(r.Reason)
		}
	}), "\n"), "hunter") {
		t.Errorf("a roster secret got into the output:\n%s", out)
	}
	var notes []string
	for _, n := range res.Notes {
		notes = append(notes, n.Task+": "+n.Reason)
	}
	for _, want := range []string{
		"minion web1: sets tty, which only tunes salt-ssh itself",
		"minion web1: sets colour, which the converter doesn't know",
	} {
		if !slices.ContainsFunc(notes, func(n string) bool { return strings.HasPrefix(n, want) }) {
			t.Errorf("no note %q in %q", want, notes)
		}
	}
}

func TestConvertTopNoRoster(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"top.sls":   "base:\n  'web*':\n    - app\n  'G@os:Debian':\n    - app\n  'db*': other\n  'x:y':\n    - match: compound_pillar_exact\n    - app\n",
		"app.sls":   "curl:\n  pkg.installed: []\n",
		"other.sls": "jq:\n  pkg.installed: []\n",
	})
	res, err := ConvertTop(dir, "", "")
	if err != nil {
		t.Fatal(err)
	}
	// Salt can't match it at all, roster or not.
	if len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, "compound_pillar_exact") {
		t.Errorf("review %v", res.Review)
	}
	hcl := string(res.HCL)
	for _, want := range []string{
		`variable "app_hosts" {
  type        = map(string)
  description = "Hosts top.sls gives the Salt states app, with the target \"web*\" and \"G@os:Debian\", as name = address."
}`,
		`circuit "app" {
  hosts = var.app_hosts`,
		`circuit "other" {
  hosts = var.other_hosts`,
		"is converted without -roster, so each circuit's hosts are a variable to set",
	} {
		if !strings.Contains(hcl, want) {
			t.Errorf("no\n%s\nin\n%s", want, hcl)
		}
	}
	if res.Converted != 2 {
		t.Errorf("converted %d", res.Converted)
	}
}

func TestConvertTopErrors(t *testing.T) {
	for files, want := range map[string]string{
		"":          "no top.sls in",
		"- base":    "isn't a mapping",
		"base: [a]": "base isn't a mapping of targets",
	} {
		m := map[string]string{}
		if files != "" {
			m["top.sls"] = files
		}
		if _, err := ConvertTop(writeTree(t, m), "", ""); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", files, err, want)
		}
	}
}

// Each circuit reads facts from its own conn3x_host data source, on its
// own hosts, logging in as the circuit does.
func TestConvertTopFacts(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"top.sls": "base:\n  'web*':\n    - fam\n  'db*':\n    - fam\n    - app\n",
		"fam.sls": "{% if grains['os_family'] == 'Debian' %}\ncurl:\n  pkg.installed: []\n{% endif %}\n",
		"app.sls": "jq:\n  pkg.installed: []\n",
		"roster":  "web1:\n  host: 10.0.0.1\n  user: root\n  port: 2222\ndb1: 10.0.0.2\n",
	})
	res, err := ConvertTop(dir, filepath.Join(dir, "roster"), "")
	if err != nil {
		t.Fatal(err)
	}
	hcl := string(res.HCL)
	for _, want := range []string{
		`data "conn3x_host" "fam_facts" {
  for_each = {
    web1 = "10.0.0.1"
  }

  ssh {
    host             = each.value
    user             = "root"
    port             = 2222
    private_key_file = var.ssh_private_key_file
  }
}`,
		`when = data.conn3x_host.fam_facts[each.key].os_family == "debian"`,
		`data "conn3x_host" "fam_app_facts" {`,
		`when = data.conn3x_host.fam_app_facts[each.key].os_family == "debian"`,
	} {
		if !strings.Contains(hcl, want) {
			t.Errorf("no\n%s\nin\n%s", want, hcl)
		}
	}
	// Logging in as root needs no sudo.
	if strings.Count(hcl, "become") != 1 {
		t.Errorf("become on root's circuit:\n%s", hcl)
	}
}

// TestFnmatchMatchesSalt checks fnmatch against Salt's own glob matcher,
// Python's fnmatch, over every pattern and ID in fnmatch.salt.json, which
// salt.gen.py fnmatch writes.
func TestFnmatchMatchesSalt(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "fnmatch.salt.json"))
	if err != nil {
		t.Fatal(err)
	}
	var want struct {
		IDs      []string    `json:"ids"`
		Patterns [][2]string `json:"patterns"`
	}
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	if len(want.Patterns) < 1000 {
		t.Fatalf("only %d patterns", len(want.Patterns))
	}
	for _, p := range want.Patterns {
		for i, id := range want.IDs {
			if got := fnmatch(p[0], id); got != (p[1][i] == '1') {
				t.Errorf("fnmatch(%q, %q) = %t, Salt's %c", p[0], id, got, p[1][i])
			}
		}
	}
}

// A top file or roster with Jinja goes to review, as Jinja in an SLS does,
// instead of stopping the run: Salt renders it, and the converter doesn't.
func TestConvertTopJinja(t *testing.T) {
	dir := writeTree(t, map[string]string{
		// Only one entry is templated, and the YAML reads without rendering.
		"top.sls": "base:\n  'web*':\n    - app\n{% if grains['os'] == 'Debian' %}\n  'db*':\n    - app\n{% endif %}\n",
		"app.sls": "curl:\n  pkg.installed: []\n",
		"roster":  "web1: 10.0.0.1\n",
	})
	res, err := ConvertTop(dir, filepath.Join(dir, "roster"), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) != 1 || res.Review[0].Task != "top.sls" || !strings.Contains(res.Review[0].Reason, "has Jinja") || !strings.Contains(res.Review[0].Reason, "no circuit is written from it") {
		t.Errorf("review %v", res.Review)
	}
	if hcl := string(res.HCL); strings.Contains(hcl, `circuit "`) || !strings.Contains(hcl, "# TODO(convert): top.sls (top.sls) has Jinja") {
		t.Errorf("circuits from a Jinja top file:\n%s", hcl)
	}

	dir = writeTree(t, map[string]string{
		"top.sls": "base:\n  'web*':\n    - app\n  'G@os:Debian':\n    - app\n",
		"app.sls": "curl:\n  pkg.installed: []\n",
		"roster":  "{% for i in range(2) %}\nweb{{ i }}: 10.0.0.{{ i }}\n{% endfor %}\n",
	})
	res, err = ConvertTop(dir, filepath.Join(dir, "roster"), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) != 1 || res.Review[0].Task != "roster" || !strings.Contains(res.Review[0].Reason, "has Jinja") || !strings.Contains(res.Review[0].Reason, "no host is written from it") {
		t.Errorf("review %v", res.Review)
	}
	hcl := string(res.HCL)
	for _, want := range []string{
		`circuit "app" {
  hosts = var.app_hosts`,
		// Without the roster, a grain target converts as it does without -roster.
		`with the target \"web*\" and \"G@os:Debian\"`,
		"is converted without the roster's minions",
	} {
		if !strings.Contains(hcl, want) {
			t.Errorf("no\n%s\nin\n%s", want, hcl)
		}
	}
	if strings.Contains(hcl, "10.0.0") {
		t.Errorf("a host from a Jinja roster:\n%s", hcl)
	}
}

func TestConvertTopRosterDefaults(t *testing.T) {
	files := map[string]string{
		"top.sls": "base:\n  '*':\n    - app\n",
		"app.sls": "curl:\n  pkg.installed: []\n",
		"roster":  "web1: 10.0.0.1\nweb2:\n  host: 10.0.0.2\n  port: 2222\n",
		"master": `interface: 0.0.0.0
roster_defaults:
  user: fleet
  priv: /etc/salt/pki/master/ssh/fleet
  sudo: True
  passwd: hunter2-secret
  priv_passwd: hunter3-secret
`,
	}
	dir := writeTree(t, files)
	res, err := ConvertTop(dir, filepath.Join(dir, "roster"), "")
	if err != nil {
		t.Fatal(err)
	}
	// Without -master-config, a note says what was assumed.
	if !slices.ContainsFunc(res.Notes, func(i convert.Issue) bool {
		return i.Task == "roster" && strings.HasPrefix(i.Reason, "leaves port, priv and user unset for web1 and web2; salt-ssh fills them from the master config's roster_defaults, which -master-config reads, or else its ssh_user")
	}) {
		t.Errorf("no note on what the roster leaves unset in %v", res.Notes)
	}

	res, err = ConvertTopMaster(dir, filepath.Join(dir, "roster"), "", filepath.Join(dir, "master"))
	if err != nil {
		t.Fatal(err)
	}
	hcl := string(res.HCL)
	if want := `  ssh {
    user             = "fleet"
    private_key_file = "/etc/salt/pki/master/ssh/fleet"
    become           = true
  }`; !strings.Contains(hcl, want) {
		t.Errorf("no\n%s\nin\n%s", want, hcl)
	}
	var reasons []string
	for _, i := range append(res.Review, res.Notes...) {
		reasons = append(reasons, i.Task+": "+i.Reason)
	}
	all := strings.Join(reasons, "\n")
	if strings.Contains(hcl+all, "hunter") {
		t.Errorf("a roster_defaults secret got into the output:\n%s\n%s", hcl, all)
	}
	for _, want := range []string{
		"minion web1: has a password (passwd), which the converter never copies into a circuit; log in with a key, and give sudo a password with become_password_file if it needs one (from roster_defaults in " + filepath.Join(dir, "master") + ")",
		"minion web2: has a passphrase for its key (priv_passwd)",
		"minions web1 and web2: have different ports (2222, Salt's default)",
		"roster: leaves port unset for web1; salt-ssh fills them from its ssh_user",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("no %q in\n%s", want, all)
		}
	}

	// master.d beside it may replace its roster_defaults.
	if err := os.Mkdir(filepath.Join(dir, "master.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "master.d", "ssh.conf"), []byte("roster_defaults: {user: other}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if res, err = ConvertTopMaster(dir, filepath.Join(dir, "roster"), "", filepath.Join(dir, "master")); err != nil || !slices.ContainsFunc(res.Notes, func(i convert.Issue) bool {
		return i.Task == "master config" && strings.Contains(i.Reason, "a roster_defaults in one of them replaces this file's")
	}) {
		t.Errorf("%v, no note on master.d in %v", err, res.Notes)
	}

	for master, want := range map[string]string{
		"roster_defaults: [a]\n":                 "roster_defaults isn't a mapping",
		"roster_defaults: &d {user: a}\nx: *d\n": "anchors or aliases",
		"- a\n":                                  "isn't a mapping",
	} {
		files["master"] = master
		dir := writeTree(t, files)
		if _, err := ConvertTopMaster(dir, filepath.Join(dir, "roster"), "", filepath.Join(dir, "master")); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", master, err, want)
		}
	}
	if _, err := ConvertTopMaster(dir, "", "", filepath.Join(dir, "master")); err == nil || !strings.Contains(err.Error(), "-master-config needs -roster") {
		t.Errorf("-master-config without -roster: %v", err)
	}
}

func TestConvertTopTargeting(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"top.sls": `base:
  'G@os:Debian or web1':
    - app
  'I@db:password:hunter* and not web1':
    - app
  'J@role:db.* and web2':
    - app
  'x:y':
    - match: compound_pillar_exact
    - app
`,
		"app.sls": "curl:\n  pkg.installed: []\n",
		"roster":  "web1: 10.0.0.1\ndb1: 10.0.0.2\nweb2: 10.0.0.3\n",
		"grains":  `{"web1": {"os": "Debian"}, "web2": {"os": "Rocky"}, "db1": "Minion did not return. [No response]"}`,
	})
	pdir := filepath.Join(dir, "p")
	if err := os.Mkdir(pdir, 0o755); err != nil {
		t.Fatal(err)
	}
	for p, s := range map[string]string{
		"top.sls":    "base:\n  '*':\n    - common\n  'G@os:Debian':\n    - deb\n",
		"common.sls": "db:\n  password: hunter2\nrole: dbx\n",
		"deb.sls":    "deb: true\n",
	} {
		if err := os.WriteFile(filepath.Join(pdir, p), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	reviews := func(res convert.Result) map[string]string {
		got := map[string]string{}
		for _, r := range res.Review {
			got[r.Task] += r.Reason + "\n"
		}
		return got
	}
	check := func(res convert.Result, want map[string]string) {
		t.Helper()
		got := reviews(res)
		for task, w := range want {
			if !strings.Contains(got[task], w) {
				t.Errorf("%s: %q, want %q", task, got[task], w)
			}
		}
		all := string(res.HCL)
		for _, i := range append(res.Review, res.Notes...) {
			all += i.Task + i.Reason
		}
		if strings.Contains(all, "hunter") {
			t.Errorf("a pillar secret got into the output:\n%s", all)
		}
	}
	// Without -grains or -pillar, neither resolves.
	res, err := ConvertTop(dir, filepath.Join(dir, "roster"), "")
	if err != nil {
		t.Fatal(err)
	}
	check(res, map[string]string{
		"target G@os:Debian or web1":          "targets by grain, which converts only with -grains",
		"target I@db:password:… and not web1": "targets by pillar, which converts only with -pillar",
		"target J@role:db.* and web2":         "targets by pillar, which converts only with -pillar",
		"target x:y":                          "compound_pillar_exact",
	})
	// With both: a minion without grains, or a pillar, stays unsure.
	res, err = ConvertTopGrains(dir, filepath.Join(dir, "roster"), pdir, "", filepath.Join(dir, "grains"))
	if err != nil {
		t.Fatal(err)
	}
	check(res, map[string]string{
		"target G@os:Debian or web1":          "db1 has no grains in " + filepath.Join(dir, "grains") + " (it isn't a mapping of grains); it matches at least web1",
		"pillar target G@os:Debian":           "db1 has no grains in",
		"target I@db:password:… and not web1": "db1's pillar isn't compiled (see its note); it matches at least web2",
	})
	if why, ok := reviews(res)["target J@role:db.* and web2"]; ok {
		t.Errorf("J@role:db.* and web2 stays for review: %v", why)
	}
	if !strings.Contains(string(res.HCL), `web2 = "10.0.0.3"`) {
		t.Errorf("web2 isn't in a circuit:\n%s", res.HCL)
	}
	if _, ok := res.Files["pillar/hosts/db1.yaml"]; ok {
		t.Errorf("db1's pillar was written without its grains")
	}
	if _, ok := res.Files["pillar/hosts/web2.yaml"]; !ok {
		t.Errorf("web2's pillar wasn't written")
	}

	// A pillar target in the pillar top file is matched against the pillar
	// before it's compiled, so Salt matches nothing with it by default.
	if err := os.WriteFile(filepath.Join(pdir, "top.sls"), []byte("base:\n  '*':\n    - common\n  'I@db:password:hunter2':\n    - deb\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err = ConvertTopGrains(dir, filepath.Join(dir, "roster"), pdir, "", filepath.Join(dir, "grains"))
	if err != nil {
		t.Fatal(err)
	}
	check(res, map[string]string{"pillar target I@db:password:…": "the pillar Salt had before compiling"})
	if len(res.Files) > 1 {
		t.Errorf("pillar written although a pillar target stays for review: %v", slices.Collect(maps.Keys(res.Files)))
	}

	// A Jinja pillar top file is review, not an error, and writes no pillar.
	if err := os.WriteFile(filepath.Join(pdir, "top.sls"), []byte("base:\n  '*':\n    - common\n{% if 1 %}\n  'web*':\n    - deb\n{% endif %}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err = ConvertTopGrains(dir, filepath.Join(dir, "roster"), pdir, "", filepath.Join(dir, "grains"))
	if err != nil {
		t.Fatal(err)
	}
	check(res, map[string]string{"pillar top.sls": "has Jinja, which the converter doesn't render in a top file or roster yet; Salt renders it for each minion"})
	for p := range res.Files {
		if strings.HasPrefix(p, "pillar/hosts/") {
			t.Errorf("%s written from a Jinja pillar top file", p)
		}
	}

	if _, err := ConvertTopGrains(dir, "", "", "", filepath.Join(dir, "grains")); err == nil || !strings.Contains(err.Error(), "-grains needs -roster") {
		t.Errorf("-grains without -roster: %v", err)
	}
}

// A roster value salt-ssh and the converter would read differently stays
// for review, naming the setting, never its value.
func TestConvertTopRosterValues(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"top.sls": "base:\n  '*':\n    - app\n",
		"app.sls": "curl:\n  pkg.installed: []\n",
		"roster": `h-map:
  host: {a: b}
h-null:
  host:
  user: x
p-zero: {host: 10.0.0.1, port: 0}
p-octal: {host: 10.0.0.2, port: 0022}
p-big: {host: 10.0.0.3, port: 65536}
p-overflow: {host: 10.0.0.4, port: 99999999999999999999}
p-ok: {host: 10.0.0.5, port: '2222'}
s-text: {host: 10.0.0.6, sudo: maybe-secret}
`,
	})
	res, err := ConvertTop(dir, filepath.Join(dir, "roster"), "")
	if err != nil {
		t.Fatal(err)
	}
	var reasons []string
	for _, r := range res.Review {
		reasons = append(reasons, r.Task+": "+r.Reason)
	}
	all := strings.Join(reasons, "\n")
	for _, want := range []string{
		"minion h-map: sets host to something other than text",
		"minion h-null: sets host to something other than text",
		"minion p-zero: sets port to something other than a number from 1 to 65535",
		"minion p-octal: sets port to something other than a number from 1 to 65535",
		"minion p-big: sets port to something other than a number from 1 to 65535",
		"minion p-overflow: sets port to something other than a number from 1 to 65535",
		"minion s-text: sets sudo to something the converter can't read as true or false",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("no %q in\n%s", want, all)
		}
	}
	for _, bad := range []string{"p-ok: sets port", "0022", "65536", "99999", "maybe-secret"} {
		if strings.Contains(all, bad) {
			t.Errorf("%q in\n%s", bad, all)
		}
	}
	if strings.Contains(string(res.HCL), `h-map = ""`) || strings.Contains(string(res.HCL), `h-null = ""`) {
		t.Errorf("a host written as empty text:\n%s", res.HCL)
	}
}
