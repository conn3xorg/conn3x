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
		SLS    []string    `json:"sls"`
		States [][3]string `json:"states"`
	}
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	tp, err := readTop(topFixtures, filepath.Join(topFixtures, "roster"), "")
	if err != nil {
		t.Fatal(err)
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
		if err := os.WriteFile(filepath.Join(dir, p), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestConvertTop(t *testing.T) {
	res, err := ConvertTop(topFixtures, filepath.Join(topFixtures, "roster"), "")
	if err != nil {
		t.Fatal(err)
	}
	hcl := string(res.HCL)
	for _, want := range []string{
		`circuit "common_db_prec" {
  hosts = {
    db1 = "10.2.0.1"
    db2 = "10.2.0.2"
  }

  ssh {
    user             = "deploy"
    port             = 2222
    private_key_file = var.ssh_private_key_file
    become           = true
  }`,
		`circuit "common_web_net_extra_prec" {
  hosts = {
    web1 = "10.1.0.11"
  }

  ssh {
    user             = "deploy"
    private_key_file = "/etc/salt/pki/master/ssh/deploy"
    become           = true
  }`,
		// No user in the roster: Salt's default, root, through the variable.
		`circuit "common_mon" {
  hosts = {
    mon1  = "10.3.0.1"
    mon22 = "10.3.0.22"
  }

  ssh {
    user             = var.ssh_user
    private_key_file = var.ssh_private_key_file
    become           = true
  }`,
		"# The SLS files common and mon, in that order, which top.sls gives mon1 and mon22.",
		"# TODO(convert): minion lonely (testdata/top/roster line 30) isn't in any circuit",
		`# TODO(convert): target nomatch* (top.sls line 30) matches no minion in the roster.`,
		`# TODO(convert): target 10.1.0.0/16 (top.sls line 16) is matched on each minion's roster host only`,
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
		"target G@os:Debian or web1":         "targets by grain, which the roster doesn't hold; grain and pillar targeting isn't converted yet; it matches at least web1",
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
		"top.sls":   "base:\n  'web*':\n    - app\n  'G@os:Debian':\n    - app\n  'db*': other\n",
		"app.sls":   "curl:\n  pkg.installed: []\n",
		"other.sls": "jq:\n  pkg.installed: []\n",
	})
	res, err := ConvertTop(dir, "", "")
	if err != nil {
		t.Fatal(err)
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
	if len(res.Review) != 0 || res.Converted != 2 {
		t.Errorf("converted %d, review %v", res.Converted, res.Review)
	}
}

func TestConvertTopErrors(t *testing.T) {
	for files, want := range map[string]string{
		"":                              "no top.sls in",
		"{% if 1 %}base: {}{% endif %}": "has Jinja",
		"- base":                        "isn't a mapping",
		"base: [a]":                     "base isn't a mapping of targets",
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
