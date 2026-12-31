// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclwrite"

	"github.com/opentofu/opentofu/internal/conn3x/convert/puppet/pp"
)

// repoCircuit is a circuit as a test reads it back: its hosts, its text,
// and the path, content and mode of each file step, by name.
type repoCircuit struct {
	hosts, text string
	steps       map[string][2]string
}

func repoCircuits(t *testing.T, src []byte) map[string]repoCircuit {
	t.Helper()
	f, diags := hclwrite.ParseConfig(src, "out.tf", hcl.InitialPos)
	if diags.HasErrors() {
		t.Fatalf("the circuits don't parse: %s\n%s", diags, src)
	}
	attr := func(b *hclwrite.Body, k string) string {
		if a := b.GetAttribute(k); a != nil {
			return strings.TrimSpace(string(a.Expr().BuildTokens(nil).Bytes()))
		}
		return ""
	}
	out := map[string]repoCircuit{}
	for _, b := range f.Body().Blocks() {
		if b.Type() != "circuit" {
			continue
		}
		c := repoCircuit{hosts: attr(b.Body(), "hosts"), text: string(b.BuildTokens(nil).Bytes()), steps: map[string][2]string{}}
		for _, s := range b.Body().Blocks() {
			for _, fb := range s.Body().Blocks() {
				p, err := strconv.Unquote(attr(fb.Body(), "path"))
				content, err2 := strconv.Unquote(attr(fb.Body(), "content"))
				if fb.Type() != "file" || err != nil || err2 != nil {
					t.Fatalf("step %s isn't a file step with a path and content", s.Labels())
				}
				c.steps[filepath.Base(p)] = [2]string{content, attr(fb.Body(), "mode")}
			}
		}
		out[b.Labels()[0]] = c
	}
	return out
}

var fixtureFile = regexp.MustCompile(`File\[/srv/conn3x-fixture/(\w+)\]`)

// TestControlMatchesOpenVox holds convert puppet of a whole control repo to
// what OpenVox compiled for each certname from its main manifest, which
// puppet.gen.sh records in control.openvox.json: the target that gets a
// node definition is in a circuit whose resources come in the order
// OpenVox evaluated them, with what it wrote, and one whose catalog
// OpenVox refused is in no circuit, with the reason. db1.example.com, which
// two regexes match, stays for review, as Puppet doesn't promise which it
// takes, though OpenVox took the one it read first; and ctlconf's
// top-scope file, which is in no class, is in no circuit.
func TestControlMatchesOpenVox(t *testing.T) {
	b, err := os.ReadFile("testdata/control.openvox.json")
	if err != nil {
		t.Fatal(err)
	}
	var want map[string]struct {
		OK    bool
		Error string
		Order []string
		Files map[string]struct{ Mode, Content string }
	}
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	if len(want) < 14 {
		t.Fatalf("OpenVox recorded %d nodes", len(want))
	}
	envs := map[string][]string{}
	for k := range want {
		env, node, _ := strings.Cut(k, " ")
		envs[env] = append(envs[env], node)
	}
	for env, nodes := range envs {
		inv := filepath.Join(t.TempDir(), "inventory.yaml")
		var quoted []string
		for _, n := range nodes {
			quoted = append(quoted, strconv.Quote(n))
		}
		if err := os.WriteFile(inv, []byte("targets: ["+strings.Join(quoted, ", ")+"]\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := ConvertRepo(filepath.Join("testdata", env), inv, "")
		if err != nil {
			t.Fatal(err)
		}
		circuits := repoCircuits(t, res.HCL)
		for _, node := range nodes {
			t.Run(env+" "+node, func(t *testing.T) {
				w := want[env+" "+node]
				var in []string
				for name, c := range circuits {
					if regexp.MustCompile(`(?m)^\s*"?` + regexp.QuoteMeta(node) + `"?\s+=`).MatchString(c.hosts) {
						in = append(in, name)
					}
				}
				var why []string
				for _, is := range res.Review {
					if is.Task == "target "+node || is.Task == "main manifest" || len(in) == 1 && strings.HasPrefix(is.Task, "circuit "+in[0]+", circuit ") {
						why = append(why, is.Reason)
					}
				}
				// What OpenVox refused, or why the converter leaves a node for
				// review where it can't be sure Puppet does the same.
				reason := map[string]string{
					"Could not find node statement":        "matches no node definition, and there's no node default",
					"Certificate names must be lower case": "has capitals in its name",
					"is already defined; cannot redefine":  "and so refuses every catalog",
					"contains illegal characters":          "which Puppet refuses, and so refuses every catalog",
					"empty char-class":                     "or Puppet may refuse",
					"Could not find class ::c::a c::b":     "isn't a name Puppet takes for a class",
					"string contains null byte":            "isn't a name Puppet takes for a class",
					"unmatched range specifier":            "or Puppet may refuse",
				}
				found := ""
				for k, r := range reason {
					if !w.OK && strings.Contains(w.Error, k) {
						found = r
					}
				}
				switch {
				case node == "db1.example.com":
					found = "matches the regexes /^db/"
				case node == "n]":
					found = "has characters other than letters"
				case env == "ctlre":
					found = "which Ruby, as Puppet, and the converter may read differently"
				}
				if !w.OK || found != "" {
					// A catalog refused stays in its circuit, with the reason.
					refused := len(in) == 1 && strings.Contains(circuits[in[0]].text, "TODO(convert): The catalog")
					if len(in) > 0 && !refused || found == "" || !strings.Contains(strings.Join(why, "\n"), found) {
						t.Errorf("OpenVox: %q; the converter put it in %v, for review %q", w.Error, in, why)
					}
					return
				}
				if len(in) != 1 {
					t.Fatalf("it's in the circuits %v, for review %q", in, why)
				}
				c := circuits[in[0]]
				var got []string
				for _, m := range fixtureFile.FindAllStringSubmatch(c.text, -1) {
					if !slices.Contains(got, m[1]) {
						got = append(got, m[1])
					}
				}
				// ctlconf's top file is declared at top scope, in no class.
				order := slices.DeleteFunc(slices.Clone(w.Order), func(s string) bool { return env == "ctlconf" && s == "top" })
				if !slices.Equal(got, order) {
					t.Errorf("resources %v, OpenVox evaluated %v", got, w.Order)
				}
				for name, s := range c.steps {
					f := w.Files[name]
					if s[0] != f.Content || s[1] != "" || f.Mode != "644" {
						t.Errorf("%s: content %q mode %q, OpenVox wrote %q mode %s", name, s[0], s[1], f.Content, f.Mode)
					}
				}
				if env == "ctlconf" {
					// modulepath lists site-modules first, and OpenVox took its role::web.
					if len(c.steps) > 0 || !strings.Contains(c.text, "site-modules/role/manifests/web.pp") || !strings.Contains(c.text, "declares File at top scope") {
						t.Errorf("ctlconf's circuit:\n%s", c.text)
					}
				} else if len(c.steps) != len(w.Order) {
					t.Errorf("%d steps, OpenVox wrote %d files", len(c.steps), len(w.Order))
				}
			})
		}
	}
}

// TestInventoryLikeOpenBolt reads an OpenBolt inventory as OpenBolt does
// (lib/bolt/inventory/group.rb and target.rb): a target's URI first, then
// its own config, then its groups', a child group's over its parent's and
// an earlier group's over a later one's, setting by setting, so web4 takes
// its port from the later group; a string target that names one
// defined elsewhere is that target; and what can't be carried over, or may
// be a secret, stays for review and is never written.
func TestInventoryLikeOpenBolt(t *testing.T) {
	inv := filepath.Join(t.TempDir(), "inventory.yaml")
	src := `version: 2
config:
  ssh:
    user: admin
    port: 2200
    private-key: /k/top
    connect-timeout: 5
targets:
  - name: web1.example.com
    alias: w1
    uri: ssh://root@10.0.0.1:22
    config:
      ssh:
        user: ignored
groups:
  - name: g
    config:
      ssh:
        user: guser
        private-key: /k/g
    targets: [web3.example.com, web4.example.com]
    groups:
      - name: inner
        config:
          ssh:
            user: inner
        targets: [web4.example.com]
  - name: later
    config:
      ssh:
        user: later
        port: 2300
    targets: [web4.example.com, w1]
  - name: secrets
    targets:
      - name: multi1.example.com
        uri: ssh://u:PWINURI@10.0.0.5
      - name: app1
        uri: app1
        config:
          ssh:
            private-key:
              key-data: SECRETKEYDATA
      - name: app1.example.com
        uri: app1.example.com
        config:
          ssh:
            password:
              _plugin: env_var
              var: SECRETPW
      - name: other.example.com
        config:
          transport: winrm
      - name: web2.example.com
        uri: 10.0.0.2
        config:
          ssh:
            password: SECRETPLAIN
      - name: db1.example.com
        uri: db1.example.com
        config:
          ssh:
            run-as: deploy
            sudo-password: SECRETSUDO
      - name: rem.example.com
        uri: ssh://rem.example.com
        config:
          transport: remote
      - name: plus.example.com
        uri: plus.example.com
        config:
          ssh:
            port: "+22"
      - name: zero.example.com
        uri: ssh://zero.example.com:022
      - name: nokey.example.com
        uri: nokey.example.com
        config:
          ssh:
            private-key: ~
            sudo-executable: doas
      - ssh://u@urionly.example.com:2222
      - name: bolturi.example.com
        uri: root:SECRETBOLT@bolt1/://
      - name: root:SECRETNAME@db9
        uri: db9
`
	if err := os.WriteFile(inv, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	ts, whys, err := readInventory(inv)
	if err != nil || len(whys) > 0 {
		t.Fatal(err, whys)
	}
	got := map[string]string{}
	for _, tg := range ts {
		got[tg.name] = strings.Join([]string{tg.host, tg.user, tg.port, tg.key, strconv.Itoa(len(tg.review))}, " ")
	}
	want := map[string]string{
		"web1.example.com":                 "10.0.0.1 root 22 /k/top 0",
		"web3.example.com":                 "web3.example.com guser 2200 /k/g 0",
		"web4.example.com":                 "web4.example.com inner 2300 /k/g 0",
		"multi1.example.com":               "10.0.0.5 u 2200 /k/top 1",
		"app1":                             "app1 admin 2200  1",
		"app1.example.com":                 "app1.example.com admin 2200 /k/top 1",
		"other.example.com":                "    1",
		"db1.example.com":                  "db1.example.com admin 2200 /k/top 2",
		"rem.example.com":                  "    1",
		"plus.example.com":                 "plus.example.com admin  /k/top 1",
		"zero.example.com":                 "zero.example.com admin 2200 /k/top 1",
		"nokey.example.com":                "nokey.example.com admin 2200  1",
		"ssh://u@urionly.example.com:2222": "urionly.example.com u 2222 /k/top 0",
		"bolturi.example.com":              "bolt1 root 2200 /k/top 1",
		"root:SECRETNAME@db9":              "    1",
		"web2.example.com":                 "10.0.0.2 admin 2200 /k/top 1",
	}
	if !maps.Equal(got, want) {
		t.Errorf("targets\n%v, want\n%v", got, want)
	}
	for _, tg := range ts {
		if tg.name == "nokey.example.com" && !slices.Contains(tg.notes, "sets sudo-executable, which isn't carried over; become runs sudo") ||
			tg.name == "rem.example.com" && !slices.Contains(tg.review, "connects with OpenBolt's remote transport, not ssh") ||
			// OpenBolt reads a uri with a : before :// as having no scheme.
			tg.name == "bolturi.example.com" && !slices.Contains(tg.review, "has a password in its uri, which the converter never copies into a circuit; log in with a key") ||
			tg.name == "root:SECRETNAME@db9" && (tg.shown != "root:(hidden)@db9" || !slices.Contains(tg.review, "has what may be a password in its name, which the converter never shows or copies into a circuit")) ||
			strings.HasPrefix(tg.name, "ssh://") && len(tg.notes) != 2 {
			t.Errorf("%s: review %q, notes %q", tg.name, tg.review, tg.notes)
		}
	}
	res, err := ConvertRepo("testdata/control", inv, "")
	if err != nil {
		t.Fatal(err)
	}
	shown := string(res.HCL)
	for _, is := range append(res.Review, res.Notes...) {
		shown += is.Reason
	}
	for _, s := range []string{"PWINURI", "SECRETKEYDATA", "SECRETPW", "SECRETSUDO", "SECRETPLAIN", "SECRETBOLT", "SECRETNAME"} {
		if strings.Contains(shown, s) {
			t.Errorf("%s is written", s)
		}
	}
	// web1, web3 and web4 get the same classes and log in differently, so
	// their circuit logs in with the variables.
	if !strings.Contains(shown, "have different users (root, guser, inner)") || !strings.Contains(shown, "connect-timeout, which only tunes") ||
		!strings.Contains(shown, `variable "ssh_user"`) || !strings.Contains(shown, `variable "ssh_private_key_file"`) {
		t.Errorf("the circuits:\n%s", shown)
	}
}

// Without -inventory, each node definition's list of classes is a circuit,
// and two that give the same list share one, with a variable for its
// hosts.
func TestConvertRepoWithoutInventory(t *testing.T) {
	res, err := ConvertRepo("testdata/control", "", "")
	if err != nil {
		t.Fatal(err)
	}
	circuits := repoCircuits(t, res.HCL)
	if len(circuits) != 7 || circuits["ctl_top_a_b_ctl_top_a_ctl_top_z_ctl_web"].hosts != "var.ctl_top_a_b_ctl_top_a_ctl_top_z_ctl_web_hosts" ||
		!strings.Contains(string(res.HCL), `"Hosts to apply what the main manifest gives node 'web1.example.com' and node 'WEB3.Example.com', 'web4.example.com' to, as certname = address."`) {
		t.Errorf("%d circuits:\n%s", len(circuits), res.HCL)
	}
	if _, err := ConvertRepo("testdata/control", "", "facts.json"); err == nil || !strings.Contains(err.Error(), "-facts needs -inventory") {
		t.Errorf("-facts without -inventory: %v", err)
	}
}

// Code the converter doesn't follow in the main manifest leaves what it may
// change for review: Hiera-driven classification it can't settle or an
// include in a branch on every circuit, and node-scope code on that
// node's hosts.
func TestConvertRepoReview(t *testing.T) {
	for site, want := range map[string]string{
		"hiera_include('classes')\nnode default { include a }\n":                            "gets its classes from Hiera, and the control repo has no hiera.yaml for the converter to read",
		"lookup('classes', {merge => unique}).include\nnode default { include a }\n":        "or with an options hash, which the converter doesn't read",
		"if $facts['os']['family'] == 'RedHat' { include a }\nnode default { include a }\n": "has an if that may declare classes",
		"node default {\n  $x = 1\n  include a\n}\n":                                        "the node-scope variable $x",
		"node default {\n  class { 'a': p => 1 }\n}\n":                                      "class { } with parameters",
		"node default { file { '/x': } }\n":                                                 "File declared at node scope",
		"node 'a' {}\nnode 'b' inherits 'a' {}\n":                                           "has a node that inherits, which Puppet no longer takes",
		"class { 'a': }\nnode default { include a }\n":                                      "declares classes with class { } at top scope",
	} {
		dir := t.TempDir()
		files := map[string]string{"manifests/site.pp": site + "node 'a1' { include a1 }\n", "modules/a/manifests/init.pp": "class a {\n}\n",
			"modules/a1/manifests/init.pp": "class a1 {\n  package { 'x': }\n}\n"}
		for p, s := range files {
			if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, p), []byte(s), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		res, err := ConvertRepo(dir, "", "")
		var why []string
		other := false
		for _, is := range res.Review {
			why = append(why, is.Reason)
			// Another node's code reaches nothing the node a1 gets.
			other = other || strings.HasPrefix(is.Task, "circuit a1,")
		}
		// A top-scope resource reaches every class, which is right.
		if err != nil || !strings.Contains(strings.Join(why, "\n"), want) || other && !strings.HasPrefix(site, "class {") {
			t.Errorf("%q: %v, for review %q", site, err, why)
		}
	}
}

// Node names are filed as Puppet files them, which ctldup records, and a
// regex converts only when Ruby and RE2 read it the same; a certname one
// may match otherwise stays for review.
func TestNodeNames(t *testing.T) {
	for _, tc := range []struct {
		v    pp.Value
		want string
	}{
		{pp.Value{Kind: pp.Regex, Str: `^db\d`}, "__node_regexp__dbd"},
		{pp.Value{Kind: pp.Regex, Str: `..a-b:c_d.E$`}, "__node_regexp__a-b:c_d.e"},
		{pp.Value{Kind: pp.String, Str: "WEB1"}, "web1"},
		{pp.Value{Kind: pp.Default}, "default"},
	} {
		if got := nodeKey(tc.v); got != tc.want {
			t.Errorf("%v: %s, want %s", tc.v, got, tc.want)
		}
	}
	r := &ctlRepo{exact: map[string]*nodeDef{}, nodes: []*nodeDef{{names: []pp.Value{{Kind: pp.Regex, Str: `(?i)web`}}, res: []*regexp.Regexp{nil}}}}
	if n, why := r.match("web1"); n != nil || !strings.Contains(why, "may match the regex /(?i)web/") {
		t.Errorf("a regex Ruby may read differently: %v, %q", n, why)
	}
	for p, want := range map[string]bool{
		`^web\d+\.example\.com$`: true, `^(?:db|app)[0-9]{2,}`: true, `[a-z]+`: true,
		`(?i)web`: false, `\h+`: false, `a{,3}`: false, `[a-z&&[^aeiou]]`: false, `[[:alpha:]]`: false, `\Z`: false, `é`: false,
		`^web[0-9[a-f]]$`: false, `^q++r$`: false, `x{2}+`: false, `[]a]`: false, `[^]a]`: false, `[\b]`: false, `(?<n>a)`: false,
		`\p{L}`: false, `^[^a-z]\b`: true, `\Aweb\z`: true, `[a-`: false,
		`^web\d{2}?$`: false, `^web\d{2}+$`: false, `^web\d{2}$`: true, `^u[\w-z]$`: false, `^u[a-\d]$`: false, `^u[\w-]$`: true, `[a-z-]`: true,
	} {
		if got := rubySafe(p); got != want {
			t.Errorf("rubySafe(%q) = %v", p, got)
		}
	}
}

// Circuits whose steps read facts share one conn3x_host data source over
// all their hosts, and -facts gives each circuit its own hosts' facts, or
// none when the file lacks one of them.
func TestConvertRepoFacts(t *testing.T) {
	dir := t.TempDir()
	for p, s := range map[string]string{
		"manifests/site.pp":           "node default { include a }\nnode 'b1' { include a, b }\n",
		"modules/a/manifests/init.pp": "class a {\n  if $facts['os']['family'] == 'RedHat' {\n    package { 'x': ensure => installed }\n  }\n}\n",
		"modules/b/manifests/init.pp": "class b {\n}\n",
		"inventory.yaml":              "targets: [a1, a2, b1]\n",
		"facts.json":                  `{"a1": {"os": {"family": "RedHat"}}, "a2": {"os": {"family": "RedHat"}}, "zz": {}}`,
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, p), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res, err := ConvertRepo(dir, filepath.Join(dir, "inventory.yaml"), "")
	if err != nil {
		t.Fatal(err)
	}
	if got := string(res.HCL); strings.Count(got, `data "conn3x_host" "facts"`) != 1 || !strings.Contains(got, "for_each = merge({") || strings.Count(got, "when =") != 2 {
		t.Errorf("without -facts:\n%s", got)
	}
	if _, diags := hclwrite.ParseConfig(res.HCL, "out.tf", hcl.InitialPos); diags.HasErrors() {
		t.Fatal(diags)
	}
	res, err = ConvertRepo(dir, filepath.Join(dir, "inventory.yaml"), filepath.Join(dir, "facts.json"))
	if err != nil {
		t.Fatal(err)
	}
	var notes []string
	for _, n := range res.Notes {
		notes = append(notes, n.Task+": "+n.Reason)
	}
	// a1 and a2 are RedHat in facts.json, so the package needs no when;
	// b1 has no facts there, so its circuit reads them at plan time.
	if got := string(res.HCL); strings.Count(got, "when =") != 1 || !strings.Contains(strings.Join(notes, "\n"), "circuit a_b: has no facts for b1") ||
		!strings.Contains(strings.Join(notes, "\n"), "facts: has facts for zz, which the inventory doesn't name") {
		t.Errorf("with -facts, notes %q:\n%s", notes, got)
	}
}

// writeRepo writes files, by path, under a new directory.
func writeRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for p, s := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, p), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// One template rendered two ways in two circuits gets two files, as
// they share templates/.
func TestConvertRepoTemplates(t *testing.T) {
	dir := writeRepo(t, map[string]string{
		"manifests/site.pp":         "node 'n1' { include c::wa }\nnode 'n2' { include c::wb }\n",
		"modules/c/templates/t.epp": "<% if $mode == 'a' { -%>\nfor a\n<% } else { -%>\nfor b\n<% } -%>\n",
		"modules/c/manifests/wa.pp": "class c::wa {\n  class { 'c::t': mode => 'a' }\n}\n",
		"modules/c/manifests/wb.pp": "class c::wb {\n  class { 'c::t': mode => 'b' }\n}\n",
		"modules/c/manifests/t.pp":  "class c::t ($mode) {\n  file { '/srv/t':\n    ensure  => file,\n    content => epp('c/t.epp', { 'mode' => $mode }),\n  }\n}\n",
		"inventory.yaml":            "targets: [n1, n2]\n",
	})
	res, err := ConvertRepo(dir, filepath.Join(dir, "inventory.yaml"), "")
	if err != nil {
		t.Fatal(err)
	}
	a, b := res.Files["templates/c/t.tftpl"], res.Files["templates/c/t_2.tftpl"]
	if len(res.Files) != 2 || string(a) == string(b) || !strings.Contains(string(res.HCL), "templates/c/t_2.tftpl") {
		t.Errorf("files %q:\n%s", slices.Sorted(maps.Keys(res.Files)), res.HCL)
	}
}

// A class list's key can't be mistaken for another's: include 'a b' names
// one class Puppet can't find, not a and b.
func TestConvertRepoClassKey(t *testing.T) {
	dir := writeRepo(t, map[string]string{
		"manifests/site.pp":           "node 'x' { include 'a b' }\nnode 'y' { include a, b }\nnode 'z' { include \"a\\u{0}b\" }\n",
		"modules/a/manifests/init.pp": "class a {\n}\n",
		"modules/b/manifests/init.pp": "class b {\n}\n",
		"inventory.yaml":              "targets: [x, y, z]\n",
	})
	res, err := ConvertRepo(dir, filepath.Join(dir, "inventory.yaml"), "")
	if err != nil {
		t.Fatal(err)
	}
	if c := repoCircuits(t, res.HCL); len(c) != 3 || !strings.Contains(c["a_b_2"].text+c["a_b"].text, "isn't a name Puppet takes for a class") {
		t.Errorf("%d circuits:\n%s", len(c), res.HCL)
	}
}

// Matching many targets against many regex nodes stays quick: each regex
// is compiled once, and a group's targets are a set; and a note on them
// all stays short.
func TestConvertRepoScale(t *testing.T) {
	if slowInstrumented() {
		t.Skip("timing under -race or -cover")
	}
	var site, inv strings.Builder
	for i := range 400 {
		fmt.Fprintf(&site, "node /^r%03d-/ { include a }\n", i)
	}
	site.WriteString("node default { include a }\n")
	inv.WriteString("groups:\n  - name: all_hosts\n    targets:\n")
	for i := range 60_000 {
		fmt.Fprintf(&inv, "      - h%06d.example.com\n", i)
	}
	dir := writeRepo(t, map[string]string{"manifests/site.pp": site.String(), "modules/a/manifests/init.pp": "class a {\n}\n", "inventory.yaml": inv.String()})
	start := time.Now()
	res, err := ConvertRepo(dir, filepath.Join(dir, "inventory.yaml"), "")
	if err != nil {
		t.Fatal(err)
	}
	// A note on every target names the first ten.
	if d := time.Since(start); d > 20*time.Second || !strings.Contains(string(res.HCL), "h059999.example.com") ||
		!strings.Contains(string(res.HCL), "h000009.example.com and 59990 more") {
		t.Errorf("took %s", d)
	}
}
