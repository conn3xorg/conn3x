// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestReadInventoryRefuses(t *testing.T) {
	if _, err := ReadInventory(filepath.Join(t.TempDir(), "nope.ini")); !os.IsNotExist(err) {
		t.Errorf("missing: %v", err)
	}
	for name, c := range map[string]struct{ src, want string }{
		"ipv6.ini":      {"[web]\n2001:db8::\n", `line 2: invalid host pattern "2001:db8::" supplied, ending in ':' is not allowed`},
		"port":          {"[web]\nweb1:\n", `line 2: invalid host pattern "web1:" supplied, ending in ':' is not allowed`},
		"port.ini":      {"[web]\nweb1:\n", `line 2: invalid host pattern "web1:" supplied, ending in ':' is not allowed`},
		"rport.ini":     {"web[01:03]:\n", `line 1: invalid host pattern "web[01:03]:" supplied, ending in ':' is not allowed`},
		"bport.ini":     {"[web]\n[2001:db8::1]:\n", `line 2: invalid host pattern "[2001:db8::1]:" supplied, ending in ':' is not allowed`},
		"dashes.ini":    {"---\nweb1\n", `line 1: invalid host pattern "---"`},
		"nul.ini":       {"web1\x00\n", "has a NUL byte"},
		"vars.ini":      {"[web:vars]\nnovalue\n", "line 2: expected key=value"},
		"kind.ini":      {"[web:other]\nx\n", `line 1: [web:other] has unknown kind "other"`},
		"kindempty.ini": {"[web:host]\n[db]\ndb1\n", `line 1: [web:host] has unknown kind`},
		"quote.ini":     {"web1 a='open\n", "line 1:"},
		"nokv.ini":      {"[web]\nweb1 ansible_user ops\n", `line 2: "ansible_user" isn't key=value`},
		"range.ini":     {"web[1:x]\n", `line 1: host pattern "web[1:x]"`},
		"loop.ini":      {"[a:children]\nb\n[b:children]\na\n", "is a child of itself"},
		"space.ini":     {"[ web ]\nweb1\n", `line 1: "[ web ]" isn't a section header`},
		"bad.yml":       {"all: [\n", "bad.yml:"},
		"bad.json":      {"all: [\n", "bad.json:"},
		"range":         {"all:\n  hosts:\n    'web[3:1]': {}\n", `host pattern "web[3:1]"`},
		"range.yml":     {"all:\n  hosts:\n    'web[3:1]': {}\n", `host pattern "web[3:1]"`},
		"child.yml":     {"all:\n  children:\n    web:\n      hosts:\n        'x]': {}\n", "a ] without a ["},
		"toomany.ini":   {"h[0:99][0:999]\n", "it makes more than 10000 hosts"},
		"varsgroup.ini": {"[web]\nweb1\n\n[wbe:vars]\nhttp_port=8080\n", `line 4: [wbe:vars] is for group "wbe", which the file doesn't define`},
		"child.ini":     {"[web]\nweb1\n\n[prod:children]\nweb\ndbs\n", `line 6: [prod:children] names group "dbs", which the file doesn't define`},
		"hostlist.yml":  {"all:\n  children:\n    web:\n      hosts:\n        - web1\n        - web2\n", `line 5: group "web": hosts must be a mapping of host names, not a list`},
		"varslist.yml":  {"all:\n  vars:\n    - a=1\n", `line 3: group "all": vars must be a mapping of variables, not a list`},
		"kids.json":     {"{\"all\": {\"children\": [\"web\"]}}\n", `group "all": children must be a mapping of group names, not a list`},
		"kids.ini":      {"[prod:children]\nweb db\n[web]\nweb1\n[db]\ndb1\n", `line 2: [prod:children] takes one group name`},
		"list.yml":      {"- web1\n- web2\n", `top level must be a mapping`},
		"scalar.yml":    {"just-a-string\n", `not a single value`},
	} {
		p := filepath.Join(t.TempDir(), name)
		writeFile(t, p, c.src)
		if _, err := ReadInventory(p); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

// [name:hosts] is the same section as [name], as Ansible reads it.
func TestReadInventoryHostsKind(t *testing.T) {
	for name, src := range map[string]string{
		"plain":      "[web]\nweb1\n",
		"hosts kind": "[web:hosts]\nweb1\n",
	} {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "hosts.ini")
			writeFile(t, p, src)
			inv, err := ReadInventory(p)
			if err != nil {
				t.Fatal(err)
			}
			if got := inv.Group("web").Names(); !slices.Equal(got, []string{"web1"}) {
				t.Errorf("web = %v, want web1", got)
			}
		})
	}
}

func TestReadInventorySectionComment(t *testing.T) {
	src := "[web]  # front ends\nweb1 ansible_host=192.0.2.10\n" +
		"[web:vars]  # shared\nhttp_port=80\n" +
		"[edge:children] # all front ends\nweb  # front ends\n"
	for _, name := range []string{"hosts.ini", "hosts"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), name)
			writeFile(t, path, src)
			inv, err := ReadInventory(path)
			if err != nil {
				t.Fatal(err)
			}
			for _, group := range []string{"web", "edge"} {
				g := inv.Group(group)
				if g == nil || !slices.Equal(g.Names(), []string{"web1"}) {
					t.Fatalf("group %s = %v, want web1", group, g)
				}
				if got := g.Vars("web1"); got["ansible_host"] != "192.0.2.10" || got["http_port"] != "80" {
					t.Errorf("group %s variables for web1 = %v", group, got)
				}
			}
		})
	}
}

func TestReadInventoryYAMLUnknownKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hosts.yml")
	writeFile(t, path, "web:\n  host:\n    ignored: {}\n")
	inv, err := ReadInventory(path)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{path + `: group "web" has key "host", which was skipped: a group takes hosts, vars and children; did you mean "hosts"?`}
	if !slices.Equal(inv.Warnings, want) {
		t.Errorf("warnings = %q, want %q", inv.Warnings, want)
	}
	if got := inv.Ordered("all"); len(got) != 0 {
		t.Errorf("hosts = %v, want none from the skipped key", got)
	}

	writeFile(t, path, "web:\n  hosts:\n    web1: {}\n  vars:\n    tier: frontend\n  children:\n    edge: {}\n")
	valid, err := ReadInventory(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(valid.Warnings) != 0 {
		t.Errorf("valid group warns: %q", valid.Warnings)
	}
}

func TestReadInventoryYAMLStringGroup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "str.yml")
	writeFile(t, path, "all:\n  hosts:\n    db1:\nweb: web1\n")
	inv, err := ReadInventory(path)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{path + `: group "web" is a single value, not a mapping of hosts, vars and children, so it was skipped`}
	if !slices.Equal(inv.Warnings, want) {
		t.Errorf("warnings = %q, want %q", inv.Warnings, want)
	}
	if inv.Group("web") != nil {
		t.Errorf("Group(web) = %v, want nil for skipped string group", inv.Group("web"))
	}
	if got := inv.Ordered("all"); !slices.Equal(got, []string{"db1"}) {
		t.Errorf("all = %v, want [db1]", got)
	}

	childPath := filepath.Join(t.TempDir(), "child-str.yml")
	writeFile(t, childPath, "all:\n  children:\n    web: web1\n")
	childInv, err := ReadInventory(childPath)
	if err != nil {
		t.Fatal(err)
	}
	wantChild := []string{childPath + `: group "web" is a single value, not a mapping of hosts, vars and children, so it was skipped`}
	if !slices.Equal(childInv.Warnings, wantChild) {
		t.Errorf("child warnings = %q, want %q", childInv.Warnings, wantChild)
	}
	if childInv.Group("web") != nil {
		t.Errorf("child Group(web) = %v, want nil", childInv.Group("web"))
	}

	for _, tc := range []struct {
		name string
		src  string
	}{
		{"empty-string", "all:\n  hosts:\n    db1:\nweb: \"\"\n"},
		{"numeric", "all:\n  hosts:\n    db1:\nweb: 5\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), tc.name+".yml")
			writeFile(t, p, tc.src)
			inv, err := ReadInventory(p)
			if err != nil {
				t.Fatal(err)
			}
			want := []string{p + `: group "web" is a single value, not a mapping of hosts, vars and children, so it was skipped`}
			if !slices.Equal(inv.Warnings, want) {
				t.Errorf("warnings = %q, want %q", inv.Warnings, want)
			}
			if inv.Group("web") != nil {
				t.Errorf("Group(web) = %v, want nil", inv.Group("web"))
			}
		})
	}

	nullPath := filepath.Join(t.TempDir(), "null-groups.yml")
	writeFile(t, nullPath, "web:\ncache: ~\n")
	nullInv, err := ReadInventory(nullPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(nullInv.Warnings) != 0 {
		t.Errorf("null group warnings = %q, want none", nullInv.Warnings)
	}
	if nullInv.Group("web") == nil || nullInv.Group("cache") == nil {
		t.Errorf("null groups web=%v cache=%v, want non-nil", nullInv.Group("web"), nullInv.Group("cache"))
	}
}

func TestReadInventoryDirectoryYAMLWarnings(t *testing.T) {
	dir := t.TempDir()
	first := filepath.Join(dir, "a.yml")
	second := filepath.Join(dir, "b.yml")
	writeFile(t, first, "zed:\n  zoo: {}\nalpha:\n  vras: {}\n  host: {}\n")
	writeFile(t, second, "web:\n  host: {}\n")
	inv, err := ReadInventory(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		first + `: group "alpha" has key "host", which was skipped: a group takes hosts, vars and children; did you mean "hosts"?`,
		first + `: group "alpha" has key "vras", which was skipped: a group takes hosts, vars and children; did you mean "vars"?`,
		first + `: group "zed" has key "zoo", which was skipped: a group takes hosts, vars and children`,
		second + `: group "web" has key "host", which was skipped: a group takes hosts, vars and children; did you mean "hosts"?`,
	}
	if !slices.Equal(inv.Warnings, want) {
		t.Errorf("warnings = %q, want %q", inv.Warnings, want)
	}
}

// As Ansible's yaml plugin reads them, hosts, children or vars written as
// one plain string are that one name (a var with a null value), and an
// empty value is none.
func TestReadInventoryYAMLStringEntries(t *testing.T) {
	p := filepath.Join(t.TempDir(), "hosts.yml")
	writeFile(t, p, "all:\n  children:\n    web:\n      hosts: web1\n      vars: tier\n    app:\n      children: web\n    db:\n      hosts:\n      vars:\n")
	inv, err := ReadInventory(p)
	if err != nil {
		t.Fatal(err)
	}
	if got := inv.Group("web").Names(); !slices.Equal(got, []string{"web1"}) {
		t.Errorf("web %v", got)
	}
	if v, ok := inv.Group("web").Vars("web1")["tier"]; !ok || v != "" {
		t.Errorf("web1 tier = %q, %v; want the var, empty", v, ok)
	}
	if got := inv.Group("app").Names(); !slices.Equal(got, []string{"web1"}) {
		t.Errorf("app %v", got)
	}
	if got := inv.Group("db").Names(); len(got) != 0 {
		t.Errorf("db %v", got)
	}
}

// A group counts as defined by a [name] or [name:children] section
// anywhere in the file, as Ansible reads it: before or after the [name:vars]
// section, or the [x:children] section that names it. all and ungrouped
// always exist.
func TestReadInventoryGroupsDefinedLater(t *testing.T) {
	p := filepath.Join(t.TempDir(), "hosts.ini")
	writeFile(t, p, "[all:vars]\nregion=eu\n\n[web:vars]\nhttp_port=8080\n\n[prod:children]\nweb\nedge\n\n[web]\nweb1\n\n[edge:children]\nweb\n")
	inv, err := ReadInventory(p)
	if err != nil {
		t.Fatal(err)
	}
	if got := inv.Group("web").Vars("web1"); got["http_port"] != "8080" || got["region"] != "eu" {
		t.Errorf("web1 vars %v", got)
	}
	if got := inv.Group("prod").Names(); !slices.Equal(got, []string{"web1"}) {
		t.Errorf("prod %v", got)
	}
}

func TestReadInventoryYAMLAndVarsDirs(t *testing.T) {
	dir := writeRole(t, map[string]string{
		"hosts.yml":                "all:\n  vars: { region: eu }\n  children:\n    web:\n      hosts:\n        web1: { ansible_host: 10.0.0.1 }\n        web2: {}\n",
		"group_vars/web/a.yml":     "tier: front\nlist: [1, 2]\n",
		"group_vars/web/b.yml":     "tier: edge\n",
		"group_vars/web/notes.txt": "tier: ignored\n",
		"group_vars/all.json":      "{\"dc\": \"one\"}\n",
		"group_vars/empty.yml":     "",
		"host_vars/web1.yml":       "rack: r1\n",
	})
	inv, err := ReadInventory(filepath.Join(dir, "hosts.yml"))
	if err != nil {
		t.Fatal(err)
	}
	web := inv.Group("web")
	if got := web.Names(); !slices.Equal(got, []string{"web1", "web2"}) {
		t.Errorf("names %v", got)
	}
	v := web.Vars("web1")
	if v["region"] != "eu" || v["tier"] != "edge" || v["dc"] != "one" || v["rack"] != "r1" || v["list"] != "" {
		t.Errorf("web1 vars %v", v)
	}
	if a := web.Addresses(); a["web1"] != "10.0.0.1" || a["web2"] != "web2" {
		t.Errorf("addresses %v", a)
	}
	if c, ok := web.Common("tier"); !ok || c != "edge" {
		t.Errorf("common tier %q, %v", c, ok)
	}
	if _, ok := web.Common("rack"); ok {
		t.Error("rack, set on one host, is common")
	}
	if got := web.Values("rack"); !slices.Equal(got, []string{"r1"}) {
		t.Errorf("values %v", got)
	}
	if got := inv.Ordered("all"); !slices.Contains(got, "web1") || !slices.Contains(got, "web2") {
		t.Errorf("ordered all %v", got)
	}
	if got := inv.Ordered("nosuch"); len(got) != 0 {
		t.Errorf("ordered for a missing group %v", got)
	}
	if !slices.Contains(inv.GroupNames(), "web") {
		t.Errorf("groups %v", inv.GroupNames())
	}

	// A vault file in group_vars is passed over and named (#1641).
	writeFile(t, filepath.Join(dir, "group_vars", "web", "c.yml"), "$ANSIBLE_VAULT;1.1;AES256\n00\n")
	if inv, err := ReadInventory(filepath.Join(dir, "hosts.yml")); err != nil || len(inv.VaultFiles()) != 1 || !strings.HasSuffix(inv.VaultFiles()[0], "c.yml") {
		t.Errorf("vault: %v", err)
	}
	writeFile(t, filepath.Join(dir, "group_vars", "web", "c.yml"), "- [\n")
	if _, err := ReadInventory(filepath.Join(dir, "hosts.yml")); err == nil || !strings.Contains(err.Error(), "c.yml") {
		t.Errorf("bad YAML: %v", err)
	}
	writeFile(t, filepath.Join(dir, "group_vars", "web", "c.yml"), "")
	writeFile(t, filepath.Join(dir, "host_vars", "web2"), "- [\n")
	if _, err := ReadInventory(filepath.Join(dir, "hosts.yml")); err == nil || !strings.Contains(err.Error(), "web2") {
		t.Errorf("bad host_vars: %v", err)
	}
	// An empty YAML inventory has no hosts.
	p := filepath.Join(t.TempDir(), "empty.yaml")
	writeFile(t, p, "")
	if inv, err := ReadInventory(p); err != nil || len(inv.Ordered("all")) != 0 {
		t.Errorf("empty: %v", err)
	}
}

// AddHost takes a name as it is, and keeps the variables a host has.
func TestInventoryAddHost(t *testing.T) {
	inv := NewInventory()
	inv.AddHost("web", "web[1:2]", map[string]string{"a": "1"})
	inv.AddHost("web", "web[1:2]", map[string]string{"a": "2", "b": "3"})
	inv.AddHost("db", "web[1:2]", nil)
	g := inv.Group("web")
	if got := g.Names(); !slices.Equal(got, []string{"web[1:2]"}) {
		t.Errorf("names %v", got)
	}
	if v := g.Vars("web[1:2]"); v["a"] != "1" || v["b"] != "3" {
		t.Errorf("vars %v", v)
	}
	if got := inv.Ordered("all"); !slices.Equal(got, []string{"web[1:2]"}) {
		t.Errorf("all %v", got)
	}
}
