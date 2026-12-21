// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestReadInventory(t *testing.T) {
	for _, file := range []string{"hosts.ini", "hosts.yml", "hosts.json", "hosts-yaml", "hosts-ini"} {
		inv, err := ReadInventory(filepath.Join("testdata", "inv", file))
		if err != nil {
			t.Errorf("%s: %v", file, err)
			continue
		}
		web := inv.Group("web")
		if web == nil {
			t.Errorf("%s: missing web group, got %v", file, inv.GroupNames())
			continue
		}
		if want := map[string]string{"web1": "203.0.113.10", "web2": "203.0.113.11"}; !reflect.DeepEqual(web.Addresses(), want) {
			t.Errorf("%s: web = %v", file, web.Addresses())
		}
		if _, ok := web.Common("ansible_user"); ok {
			t.Errorf("%s: web hosts disagree on ansible_user, but Common said they agree", file)
		}
		db := inv.Group("db")
		if u, ok := db.Common("ansible_user"); !ok || u != "admin" {
			t.Errorf("%s: db user = %q, %v", file, u, ok)
		}
		if got := inv.Group("prod").Addresses(); len(got) != 3 || got["db1.example.com"] != "db1.example.com" {
			t.Errorf("%s: prod = %v", file, got)
		}
		if got := inv.Group("all").Addresses(); len(got) != 3 {
			t.Errorf("%s: all = %v", file, got)
		}
		if inv.Group("nope") != nil {
			t.Errorf("%s: found a group that isn't there", file)
		}
	}
}

func TestReadInventoryExtensionlessHost(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hosts")
	writeFile(t, path, "web1\n")
	inv, err := ReadInventory(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := inv.Ordered("all"); !reflect.DeepEqual(got, []string{"web1"}) {
		t.Errorf("hosts = %v, want [web1]", got)
	}
}

func TestReadInventoryExtensionlessYAMLError(t *testing.T) {
	for _, tc := range []struct {
		name, body string
	}{
		{"invalid indentation", "all:\n    hosts:\n  children:\n"},
		{"preamble", "# generated\r\n--- # inventory\r\nall: # group\r\n    hosts:\r\n  children:\r\n"},
		{"invalid flow mapping", "all: {\n"},
		{"root flow mapping", "{all: {\n"},
		{"root JSON mapping", "{\"all\":{\n"},
		{"anchor", "all: &inventory\n    hosts:\n  children:\n"},
		{"YAML directive", "%YAML 1.1\n---\nall:\n    hosts:\n  children:\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "hosts")
			writeFile(t, path, tc.body)
			inv, err := ReadInventory(path)
			if err == nil || !strings.Contains(err.Error(), "yaml:") {
				t.Fatalf("ReadInventory returned %v, %v, want a YAML syntax error", inv, err)
			}
		})
	}
}

func TestReadInventoryExtensionlessINIWithColon(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       []string
	}{
		{"port", "# inventory: local\nlegacy01:2222\nlegacy02\n", []string{"legacy01", "legacy02"}},
		{"IPv6", "2001:db8::1\nlegacy01\n", []string{"2001:db8::1", "legacy01"}},
		{"IPv6 with port", "[2001:db8::]:2222\nlegacy01\n", []string{"2001:db8::", "legacy01"}},
		{"host variable", "legacy01 ansible_user='a: b'\nlegacy02\n", []string{"legacy01", "legacy02"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "hosts")
			writeFile(t, path, tc.body)
			inv, err := ReadInventory(path)
			if err != nil {
				t.Fatal(err)
			}
			if got := inv.Ordered("all"); !slices.Equal(got, tc.want) {
				t.Errorf("hosts = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestConvertWithInventory(t *testing.T) {
	inv, err := ReadInventory(filepath.Join("testdata", "inv", "hosts.ini"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "play.yml")
	writeFile(t, path, `- name: Databases
  hosts: db
  tasks:
    - package: {name: postgresql}
- name: Web
  hosts: web
  tasks:
    - package: {name: nginx}
`)
	res, err := ConvertWith(path, Options{Inventory: inv})
	if err != nil {
		t.Fatal(err)
	}
	out := string(res.HCL)
	for _, want := range []string{
		`hosts = {
    "db1.example.com" = "db1.example.com"
  }`,
		`user             = "admin"`,
		`port             = 2222`,
		`web1 = "203.0.113.10"`,
		`TODO(convert): Play "web" (play.yml line 5) has hosts with different ansible_user (deploy`,
		`variable "ssh_user"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output is missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, `variable "db_hosts"`) || strings.Contains(out, `variable "web_hosts"`) {
		t.Errorf("hosts variables left in although the inventory resolves them:\n%s", out)
	}
	if res.Converted != 2 || len(res.Review) != 1 {
		t.Errorf("converted %d, review %+v", res.Converted, res.Review)
	}
}

// An inventory login password, by any of the ssh plugin's names, is never
// copied: the play is marked for review, pointing at password_file.
func TestConvertInventoryPassword(t *testing.T) {
	for _, name := range []string{"ansible_password", "ansible_ssh_pass", "ansible_ssh_password"} {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "hosts"), "[web]\nweb1 ansible_host=192.0.2.1 "+name+"=Canary-Login-Pw\n")
		inv, err := ReadInventory(filepath.Join(dir, "hosts"))
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "play.yml")
		writeFile(t, path, "- hosts: web\n  tasks:\n    - package: {name: nginx}\n")
		res, err := ConvertWith(path, Options{Inventory: inv})
		if err != nil {
			t.Fatal(err)
		}
		out := string(res.HCL)
		// The login password withholds every name, so the hosts'
		// addresses are withheld too (#2220 rescan 24).
		if strings.Contains(out, "Canary-Login-Pw") || strings.Contains(out, "192.0.2.1") || !strings.Contains(out, "logs in with the inventory's "+name) || !strings.Contains(out, "password_file") || len(res.Review) != 2 {
			t.Errorf("%s: review %+v\n%s", name, res.Review, out)
		}
	}
}

// group_vars/ and host_vars/ beside the inventory outrank the inventory
// file's own variables, as in Ansible: group_vars/all over every group in
// the file, a deeper group over a shallower one, and host_vars over all.
func TestReadInventoryVarsDirs(t *testing.T) {
	inv, err := ReadInventory(filepath.Join("testdata", "invdirs", "hosts.ini"))
	if err != nil {
		t.Fatal(err)
	}
	web := inv.Group("web")
	want := map[string]string{"ansible_host": "203.0.113.10", "role": "from-web", "region": "us", "port": "8080", "tier": "host_vars"}
	if got := web.Vars("web1"); !reflect.DeepEqual(got, want) {
		t.Errorf("web1 = %v, want %v", got, want)
	}
	if got := web.Vars("web2")["tier"]; got != "" {
		t.Errorf("web2's tier = %q, want none", got)
	}

	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "hosts.ini"), "[web]\nweb1\n")
	if err := os.Mkdir(filepath.Join(dir, "group_vars"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "group_vars", "web.yml"), "$ANSIBLE_VAULT;1.1;AES256\n3132\n")
	if inv, err := ReadInventory(filepath.Join(dir, "hosts.ini")); err != nil || len(inv.VaultFiles()) != 1 {
		t.Errorf("an encrypted group_vars file: %v", err)
	}
}

func TestInventoryHostRanges(t *testing.T) {
	for pattern, want := range map[string]string{
		"web[01:03]":            "web01,web02,web03",
		"web[8:10].example.com": "web8.example.com,web9.example.com,web10.example.com",
		"db-[a:c]":              "db-a,db-b,db-c",
		"n[1:9:4]":              "n1,n5,n9",
		"x[a:z:300]":            "xa",
		"x[y:z:2]":              "xy",
		"r[1:2]-[a:b]":          "r1-a,r1-b,r2-a,r2-b",
		"plain":                 "plain",
	} {
		got, err := expandRange(pattern)
		if err != nil || strings.Join(got, ",") != want {
			t.Errorf("%s = %v, %v; want %s", pattern, got, err, want)
		}
	}
	for _, bad := range []string{"web[3:1]", "web[1:x]", "web[01]", "web[1:2", "web]", "web[1:5:0]", "web[0:99999]", "db-[a:cc]"} {
		if _, err := expandRange(bad); err == nil {
			t.Errorf("%s should be refused", bad)
		}
	}
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "hosts.ini"), "[web]\nweb[1:2] ansible_user=deploy\n")
	inv, err := ReadInventory(filepath.Join(dir, "hosts.ini"))
	if err != nil {
		t.Fatal(err)
	}
	if got := inv.Group("web").Names(); strings.Join(got, ",") != "web1,web2" || inv.Group("web").Vars("web2")["ansible_user"] != "deploy" {
		t.Errorf("web = %v", got)
	}
}

// A host pattern's :port sets the host's ansible_port, as Ansible's
// parse_address reads it, in an INI inventory and in a YAML one. The line's
// own ansible_port wins.
func TestInventoryHostPort(t *testing.T) {
	want := map[string]string{ // host: ansible_port
		"web2":        "2222",
		"192.0.2.5":   "2222",
		"app01":       "2222",
		"app02":       "2222",
		"app03":       "2222",
		"2001:db8::1": "",
		"2001:db8::2": "2222",
		"web4:abc":    "",
		"web3":        "22",
	}
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "hosts.ini"), `[web]
web2:2222 ansible_host=192.0.2.2
192.0.2.5:2222
app[01:03]:2222
2001:db8::1
[2001:db8::2]:2222
web4:abc
web3:2222 ansible_port=22
`)
	writeFile(t, filepath.Join(dir, "hosts.yml"), `all:
  children:
    web:
      hosts:
        "web2:2222": { ansible_host: 192.0.2.2 }
        "192.0.2.5:2222": {}
        "app[01:03]:2222": {}
        "2001:db8::1": {}
        "[2001:db8::2]:2222": {}
        "web4:abc": {}
        "web3:2222": { ansible_port: 22 }
`)
	for _, file := range []string{"hosts.ini", "hosts.yml"} {
		inv, err := ReadInventory(filepath.Join(dir, file))
		if err != nil {
			t.Fatal(err)
		}
		web := inv.Group("web")
		names := web.Names()
		if len(names) != len(want) {
			t.Errorf("%s: hosts %v, want %d", file, names, len(want))
		}
		for host, port := range want {
			if !slices.Contains(names, host) {
				t.Errorf("%s: no host %q in %v", file, host, names)
				continue
			}
			if got := web.Vars(host)["ansible_port"]; got != port {
				t.Errorf("%s: %s ansible_port = %q, want %q", file, host, got, port)
			}
		}
		if got := web.Vars("web2")["ansible_host"]; got != "192.0.2.2" {
			t.Errorf("%s: web2 ansible_host = %q", file, got)
		}
	}
}

// A playbook converted with -i finds values the inventory and its
// group_vars set for every host in the play; the play's own vars win.
func TestConvertUsesInventoryVars(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "hosts.ini"), "[web]\nweb1\nweb2\n\n[web:vars]\nmotd=managed by conn3x\nport=8080\n")
	if err := os.Mkdir(filepath.Join(dir, "group_vars"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "group_vars", "web.yml"), "site_root: /srv/site\n")
	writeFile(t, filepath.Join(dir, "play.yml"), `- hosts: web
  vars:
    port: 9090
  tasks:
    - name: motd
      copy: { dest: /etc/motd, content: "{{ motd }}\n" }
    - name: root
      file: { path: "{{ site_root }}", state: directory }
    - name: port
      copy: { dest: /etc/port, content: "{{ port }}\n" }
`)
	inv, err := ReadInventory(filepath.Join(dir, "hosts.ini"))
	if err != nil {
		t.Fatal(err)
	}
	res, err := ConvertWith(filepath.Join(dir, "play.yml"), Options{Inventory: inv})
	if err != nil {
		t.Fatal(err)
	}
	hcl := string(res.HCL)
	for _, want := range []string{"managed by conn3x", `path = "/srv/site"`, "9090"} {
		if !strings.Contains(hcl, want) {
			t.Errorf("missing %q:\n%s", want, hcl)
		}
	}
	if res.Converted != 3 || len(res.Review) != 0 {
		t.Errorf("converted %d, review %v", res.Converted, res.Review)
	}
}

// Ordered is the order Ansible counts a subscript in: the file's, a group's
// own hosts before its children's, and each host once.
func TestInventoryOrdered(t *testing.T) {
	p := filepath.Join(t.TempDir(), "hosts.ini")
	if err := os.WriteFile(p, []byte(`[web]
zeta
alpha
web[01:02]

[db]
mid

[prod:children]
db
web

[prod]
alpha
`), 0o644); err != nil {
		t.Fatal(err)
	}
	inv, err := ReadInventory(p)
	if err != nil {
		t.Fatal(err)
	}
	for group, want := range map[string]string{
		"web":  "zeta alpha web01 web02",
		"prod": "alpha mid zeta web01 web02",
		"all":  "zeta alpha web01 web02 mid",
	} {
		if got := strings.Join(inv.Ordered(group), " "); got != want {
			t.Errorf("%s: %q, want %q", group, got, want)
		}
	}
}

func TestReadInventoryQuotedHostVars(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hosts.ini")
	src := `[edge]
iap1 ansible_user=deploy ansible_ssh_common_args='-o ProxyCommand="gcloud compute start-iap-tunnel %h %p --listen-on-stdin"' motd="hello there"
web1 ansible_host=192.0.2.10  # moved from ansible_host=192.0.2.99
web2 note="x # y" #ansible_host=192.0.2.99
`
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	inv, err := ReadInventory(path)
	if err != nil {
		t.Fatal(err)
	}
	v := inv.Group("all").Vars("iap1")
	want := map[string]string{
		"ansible_user":            "deploy",
		"ansible_ssh_common_args": `-o ProxyCommand="gcloud compute start-iap-tunnel %h %p --listen-on-stdin"`,
		"motd":                    "hello there",
	}
	for k, w := range want {
		if v[k] != w {
			t.Errorf("%s = %q, want %q", k, v[k], w)
		}
	}
	// A # that starts a word ends the line, as Ansible's shlex comments=True
	// does; a # inside a quoted value stays part of it.
	if got := inv.Group("all").Vars("web1")["ansible_host"]; got != "192.0.2.10" {
		t.Errorf("web1 ansible_host = %q, want the value before the comment", got)
	}
	w2 := inv.Group("all").Vars("web2")
	if w2["note"] != "x # y" || w2["ansible_host"] != "" {
		t.Errorf("web2 = %v, want note %q and no ansible_host", w2, "x # y")
	}
}

// A [group:vars] value loses one pair of matching quotes and nothing else,
// as Ansible's _parse_value does (#1816). A value that isn't one quoted
// string, such as 'open, is kept as written.
func TestReadInventoryQuotedGroupVars(t *testing.T) {
	tests := map[string]struct{ value, want string }{
		"other quote inside": {`'say "hi"'`, `say "hi"`},
		"apostrophe inside":  {`"it's"`, `it's`},
		"one character":      {`'x'`, `x`},
		"opening quote only": {`'x`, `'x`},
		"unquoted":           {`x`, `x`},
		"unclosed word":      {`'open`, `'open`},
		"empty quoted":       {`''`, ``},
		"lone quote":         {`'`, `'`},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "hosts.ini")
			src := "[web]\nweb1\n\n[web:vars]\ngreeting=" + tc.value + "\n"
			if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
				t.Fatal(err)
			}
			inv, err := ReadInventory(path)
			if err != nil {
				t.Fatal(err)
			}
			if got := inv.Group("web").Vars("web1")["greeting"]; got != tc.want {
				t.Errorf("greeting=%s reads as %q, want %q", tc.value, got, tc.want)
			}
		})
	}
}

// A directory reads as ansible -i reads one (#1637): every file in it and
// under it, by name, adds to one inventory, and group_vars/ is read from
// inside it. Hidden files, *.md, *~ and the like are passed over. What
// ansible-inventory 2.21.3 lists for the same tree: web has web1 and web2,
// web1's a is b.yml's 2, and both web hosts get x, y and z.
func TestReadInventoryDirectory(t *testing.T) {
	dir := t.TempDir()
	for _, sub := range []string{"sub", "group_vars"} {
		if err := os.Mkdir(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, filepath.Join(dir, "a.ini"), "[web]\nweb1 a=1\n\n[web:vars]\nx=1\n")
	writeFile(t, filepath.Join(dir, "b.yml"), "web:\n  hosts:\n    web2:\n    web1:\n      a: 2\n  vars:\n    y: \"2\"\n")
	writeFile(t, filepath.Join(dir, "sub", "d.ini"), "[db]\ndb1\n")
	writeFile(t, filepath.Join(dir, "group_vars", "web.yml"), "z: \"3\"\n")
	for i, ignored := range []string{"notes.md", ".hidden", "a.ini~", "old.retry", "x.cfg"} {
		writeFile(t, filepath.Join(dir, ignored), fmt.Sprintf("[nope]\nghost%d\n", i))
	}
	inv, err := ReadInventory(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := inv.Group("all").Names(); !reflect.DeepEqual(got, []string{"db1", "web1", "web2"}) {
		t.Errorf("all = %v", got)
	}
	web := inv.Group("web")
	if got := web.Names(); !reflect.DeepEqual(got, []string{"web1", "web2"}) {
		t.Errorf("web = %v", got)
	}
	for host, want := range map[string]map[string]string{
		"web1": {"a": "2", "x": "1", "y": "2", "z": "3"},
		"web2": {"x": "1", "y": "2", "z": "3"},
	} {
		got := web.Vars(host)
		for k, v := range want {
			if got[k] != v {
				t.Errorf("%s: %s = %q, want %q (all: %v)", host, k, got[k], v, got)
			}
		}
		if _, ok := got["a"]; host == "web2" && ok {
			t.Errorf("web2 got web1's a: %v", got)
		}
	}
	// A plugin config is refused, naming the file, as Ansible's yaml
	// plugin refuses one, rather than read as an empty group.
	writeFile(t, filepath.Join(dir, "aws_ec2.yml"), "plugin: amazon.aws.aws_ec2\nregions:\n  - us-east-1\n")
	if _, err := ReadInventory(dir); err == nil || !strings.Contains(err.Error(), "aws_ec2.yml: this is a config for the amazon.aws.aws_ec2 inventory plugin") {
		t.Errorf("plugin config: %v", err)
	}
	if err := os.Remove(filepath.Join(dir, "aws_ec2.yml")); err != nil {
		t.Fatal(err)
	}
	// A file that isn't an inventory names itself, as a single file does.
	writeFile(t, filepath.Join(dir, "c.yml"), "web: [oops\n")
	if _, err := ReadInventory(dir); err == nil || !strings.Contains(err.Error(), "c.yml") {
		t.Errorf("bad file: %v", err)
	}
}

// A linked directory is read, as Ansible's os.path.isdir follows it, and
// a link back up the tree is read once rather than forever. An executable
// INI file still reads, as Ansible falls back to INI when running it fails,
// but a script that isn't INI says it's a script (#1739 review).
func TestReadInventoryDirectoryLinksAndScripts(t *testing.T) {
	root := t.TempDir()
	env, shared := filepath.Join(root, "env"), filepath.Join(root, "shared")
	for _, d := range []string{env, shared} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, filepath.Join(env, "a.ini"), "[web]\nweb1\n")
	if err := os.Chmod(filepath.Join(env, "a.ini"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(shared, "s.ini"), "[db]\ndb1\n")
	for link, target := range map[string]string{filepath.Join(env, "common"): "../shared", filepath.Join(shared, "loop"): ".."} {
		if err := os.Symlink(target, link); err != nil {
			t.Skip("can't make links here:", err)
		}
	}
	inv, err := ReadInventory(env)
	if err != nil {
		t.Fatal(err)
	}
	if got := inv.Group("all").Names(); !reflect.DeepEqual(got, []string{"db1", "web1"}) {
		t.Errorf("all = %v", got)
	}
	writeFile(t, filepath.Join(env, "ec2.py"), "#!/usr/bin/env python3\nimport json\n")
	if _, err := ReadInventory(env); err == nil || !strings.Contains(err.Error(), "ec2.py looks like an") {
		t.Errorf("script: %v", err)
	}
}

// The usual layout keeps secrets in group_vars/all/vault.yml, encrypted
// whole with ansible-vault, beside a plain vars.yml. The encrypted file's
// values are left unset, as an inline !vault value's are, rather than
// stopping the read, and VaultFiles names it (#1641). testdata/vaultinv's
// vault.yml was made with ansible-vault 2.21.3 encrypt, password "testpw",
// from "vault_db_password: s3cret".
func TestReadInventoryVaultFile(t *testing.T) {
	inv, err := ReadInventory(filepath.Join("testdata", "vaultinv", "inv.ini"))
	if err != nil {
		t.Fatal(err)
	}
	vars := inv.Group("all").Vars("h")
	if vars["ansible_user"] != "deploy" || vars["app_port"] != "8080" {
		t.Errorf("vars.yml's values: %v", vars)
	}
	if _, ok := vars["vault_db_password"]; ok {
		t.Errorf("an encrypted file's value came through: %v", vars)
	}
	if got, want := inv.VaultFiles(), []string{filepath.Join("testdata", "vaultinv", "group_vars", "all", "vault.yml")}; !reflect.DeepEqual(got, want) {
		t.Errorf("VaultFiles = %v, want %v", got, want)
	}
}
