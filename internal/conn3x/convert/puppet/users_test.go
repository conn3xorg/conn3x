// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
)

// userRec is a user as ../chef/testdata/users.rb records it. A shell of
// "default" is the one useradd gives, and the password is the field of
// /etc/shadow without the !s in front that lock it.
type userRec struct {
	UID       int      `json:"uid"`
	Group     string   `json:"group"`
	Home      string   `json:"home"`
	HomeMode  string   `json:"home_mode"`
	HomeOwner string   `json:"home_owner,omitempty"`
	Shell     string   `json:"shell"`
	Comment   string   `json:"comment"`
	Locked    bool     `json:"locked"`
	Password  string   `json:"password"`
	Groups    []string `json:"groups"`
}

type groupRec struct {
	GID     int      `json:"gid"`
	Members []string `json:"members"`
}

type usersRec struct {
	OK     bool                `json:"ok"`
	Users  map[string]userRec  `json:"users"`
	Groups map[string]groupRec `json:"groups"`
}

// TestUsersMatchOpenVox holds the converted user and group steps to what
// OpenVox left, as puppet.gen.sh recorded it in users.openvox.json on
// Debian and users-rpm.openvox.json on Rocky Linux, for each class of the
// users fixture: run as the module pages describe the steps, from what
// puppet.gen.sh set up for the class, they leave the users and groups
// OpenVox left. That settles managehome's default (false, so create_home
// is always written), membership minimum (append = true) and inclusive,
// a user or group with no ensure (made all the same), uid and gid as text,
// a system user and group (ids below 1000), and that a changed home isn't
// moved. A password, which converts to a note, is the one difference.
func TestUsersMatchOpenVox(t *testing.T) {
	// The ids useradd and groupadd gave what the steps don't set an id for,
	// in the jobs' containers after the modes before users ran: the order
	// fixture's users and #2486's packages already hold some. A change in
	// the record has to change these too.
	common := map[string]map[string]int{
		"users::basic":     {"user c3xplain": 4203, "group c3xextra": 4204, "group c3xplain": 4205, "group c3xtextuid": 4202},
		"users::minimum":   {"user c3xmember": 1001, "group c3xpre": 1002, "group c3xteam": 1003, "group c3xmember": 1004},
		"users::inclusive": {"user c3xmember": 1001, "group c3xpre": 1002, "group c3xteam": 1003, "group c3xmember": 1004},
		"users::noensure":  {"group c3xnoensure": 4300},
		"users::move":      {"user c3xmove": 1001, "group c3xmove": 1002},
		"users::password":  {"user c3xpw": 1001, "group c3xpw": 1002},
	}
	system := map[string]map[string]int{
		"testdata/users.openvox.json":     {"user c3xsys": 994, "group c3xsys": 993, "group c3xsysgrp": 994},
		"testdata/users-rpm.openvox.json": {"user c3xsys": 998, "group c3xsys": 997, "group c3xsysgrp": 998},
	}
	for _, file := range []string{"testdata/users.openvox.json", "testdata/users-rpm.openvox.json"} {
		ids := maps.Clone(common)
		ids["users::basic"] = maps.Clone(ids["users::basic"])
		maps.Copy(ids["users::basic"], system[file])
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var ov map[string]usersRec
		if err := json.Unmarshal(b, &ov); err != nil {
			t.Fatal(err)
		}
		member := userRec{Group: "c3xmember", Home: "/home/c3xmember", Shell: "default", Locked: true, Groups: []string{"c3xpre"}}
		memberGroups := map[string]groupRec{"c3xpre": {}, "c3xteam": {}, "c3xmember": {}}
		setup := map[string]usersRec{
			"users::minimum":   {Users: map[string]userRec{"c3xmember": member}, Groups: memberGroups},
			"users::inclusive": {Users: map[string]userRec{"c3xmember": member}, Groups: memberGroups},
			"users::move": {Users: map[string]userRec{"c3xmove": {Group: "c3xmove", Home: "/srv/c3xold", HomeMode: "0700", HomeOwner: "c3xmove:c3xmove", Shell: "default", Locked: true, Groups: []string{}}},
				Groups: map[string]groupRec{"c3xmove": {}}},
		}
		classes := []string{"users::basic", "users::minimum", "users::inclusive", "users::noensure", "users::move", "users::password"}
		if !slices.Equal(slices.Sorted(maps.Keys(ov)), slices.Sorted(slices.Values(classes))) {
			t.Fatalf("%s has %v", file, slices.Sorted(maps.Keys(ov)))
		}
		for _, class := range classes {
			t.Run(file+"/"+class, func(t *testing.T) {
				rec := ov[class]
				res, err := ConvertClass("testdata/users", class)
				switch {
				case err != nil:
					t.Fatal(err)
				case len(res.Review) > 0:
					t.Fatalf("%+v", res.Review)
				case !rec.OK:
					t.Fatal("OpenVox's run failed")
				}
				users, groups := applyUsers(t, res, setup[class], ids[class])
				if class == "users::password" {
					// The note says to set it, and OpenVox set it as given.
					if !strings.Contains(string(res.HCL), passwordNote) || rec.Users["c3xpw"].Password == "" || rec.Users["c3xpw"].Locked {
						t.Fatalf("no note, or OpenVox left %+v", rec.Users["c3xpw"])
					}
					u := users["c3xpw"]
					u.Password, u.Locked = rec.Users["c3xpw"].Password, false
					users["c3xpw"] = u
				}
				if got, want := fmt.Sprintf("%+v", users), fmt.Sprintf("%+v", rec.Users); got != want {
					t.Errorf("steps leave\n%s\nOpenVox left\n%s", got, want)
				}
				if got, want := fmt.Sprintf("%+v", groups), fmt.Sprintf("%+v", rec.Groups); got != want {
					t.Errorf("steps leave groups\n%s\nOpenVox left\n%s", got, want)
				}
			})
		}
	}
}

// applyUsers is the users that the user steps of res leave, on a host
// with users from setup, as the user module page describes the step:
// useradd -m, or -M with create_home = false, a group of the user's name,
// home in /home, mode 0700 (HOME_MODE in login.defs on Debian 13 and
// Rocky Linux 10), a new user locked with no password; usermod for one
// already there, which doesn't move its home; groups, or with append =
// true those added to the ones it's in; and the groups group steps and
// useradd make, with their members. An id the step doesn't set is the
// one in ids, by "user NAME" or "group NAME", and a system one is below
// 1000.
func applyUsers(t *testing.T, res convert.Result, setup usersRec, ids map[string]int) (map[string]userRec, map[string]groupRec) {
	t.Helper()
	f, diags := hclsyntax.ParseConfig(res.HCL, "main.tf", hcl.InitialPos)
	if diags.HasErrors() {
		t.Fatal(diags)
	}
	users := maps.Clone(setup.Users)
	if users == nil {
		users = map[string]userRec{}
	}
	groups := map[string]groupRec{}
	for name := range setup.Groups {
		groups[name] = groupRec{GID: ids["group "+name]}
	}
	// A gid the step doesn't set is the one groupadd gave in rec, below
	// 1000 for a system group.
	newGroup := func(name string, gid cty.Value, system bool) {
		g := groupRec{GID: ids["group "+name]}
		if gid != cty.NilVal {
			n, _ := gid.AsBigFloat().Int64()
			g.GID = int(n)
		} else if system != (g.GID < 1000) {
			t.Errorf("group %s: system %v, groupadd gives gid %d", name, system, g.GID)
		}
		groups[name] = g
	}
	for _, cb := range f.Body.(*hclsyntax.Body).Blocks {
		for _, sb := range cb.Body.Blocks {
			if sb.Type != "step" {
				continue
			}
			a := map[string]cty.Value{}
			for k, attr := range sb.Body.Blocks[0].Body.Attributes {
				v, diags := attr.Expr.Value(nil)
				if diags.HasErrors() {
					t.Fatal(diags)
				}
				a[k] = v
			}
			name := a["name"].AsString()
			if sb.Body.Blocks[0].Type == "group" {
				if _, there := groups[name]; !there {
					newGroup(name, a["gid"], a["system"] == cty.True)
				}
				continue
			}
			u, there := users[name]
			if !there {
				u = userRec{UID: ids["user "+name], Group: name, Home: "/home/" + name, Shell: "default", Locked: true, Groups: []string{}}
			} else {
				u.UID = ids["user "+name]
			}
			if v, ok := a["uid"]; ok {
				n, _ := v.AsBigFloat().Int64()
				u.UID = int(n)
			} else if !there && (a["system"] == cty.True) != (u.UID < 1000) {
				t.Errorf("%s: system %v, useradd gives uid %d", name, a["system"], u.UID)
			}
			if v, ok := a["group"]; ok {
				u.Group = v.AsString()
			}
			if v, ok := a["home"]; ok && v.AsString() != u.Home {
				u.Home, u.HomeMode, u.HomeOwner = v.AsString(), "", ""
			}
			if v, ok := a["shell"]; ok {
				u.Shell = v.AsString()
			}
			if v, ok := a["comment"]; ok {
				u.Comment = v.AsString()
			}
			if v, ok := a["groups"]; ok {
				var gs []string
				if a["append"] == cty.True {
					gs = slices.Clone(u.Groups)
				}
				for _, g := range v.AsValueSlice() {
					if !slices.Contains(gs, g.AsString()) {
						gs = append(gs, g.AsString())
					}
				}
				slices.Sort(gs)
				u.Groups = gs
			}
			if !there && a["create_home"] != cty.False {
				u.HomeMode, u.HomeOwner = "0700", name+":"+u.Group
			}
			if _, ok := a["group"]; !ok && !there {
				newGroup(name, cty.NilVal, a["system"] == cty.True)
			}
			users[name] = u
		}
	}
	for name, g := range groups {
		g.Members = []string{}
		for _, u := range slices.Sorted(maps.Keys(users)) {
			if slices.Contains(users[u].Groups, name) {
				g.Members = append(g.Members, u)
			}
		}
		groups[name] = g
	}
	return users, groups
}

// Each user and group attribute, as the step it writes or why it stays
// for review.
func TestUserCases(t *testing.T) {
	for _, c := range []struct{ name, pp, want, hcl string }{
		{"user", "user { 'app': ensure => present, uid => 990, gid => 'app', groups => 'web', home => '/srv/app', shell => '/bin/sh', comment => 'App', system => true, managehome => true }",
			"step user_app", "uid         = 990\n      group       = \"app\"\n      groups      = [\"web\"]\n      append      = true\n      home        = \"/srv/app\"\n      shell       = \"/bin/sh\"\n      comment     = \"App\"\n      system      = true\n      create_home = true"},
		{"name", "user { 'x': name => 'app' }", "step user_x", "name        = \"app\"\n      create_home = false"},
		{"uid text", "user { 'app': uid => '42' }", "step user_app", "uid "},
		{"inclusive", "user { 'app': groups => ['a', 'b'], membership => inclusive }", "step user_app", "-append"},
		{"membership without groups", "user { 'app': membership => inclusive }", "step user_app", "-groups"},
		{"password", "user { 'app': password => '$6$x$y' }", "note User[app] " + passwordNote, "-$6$x$y"},
		{"absent", "user { 'app': ensure => absent }", "has ensure => absent, and a user step has no state that removes one", ""},
		{"role", "user { 'app': ensure => role }", "has ensure => role, which the converter doesn't convert", ""},
		{"purge_ssh_keys", "user { 'app': purge_ssh_keys => true }", "sets purge_ssh_keys, which the converter doesn't convert", ""},
		{"expiry", "user { 'app': expiry => '2030-01-01' }", "sets expiry, which the converter doesn't convert", ""},
		{"roles", "user { 'app': roles => ['r'] }", "sets roles, which the converter doesn't convert", ""},
		{"attributes", "user { 'app': attributes => ['a=b'] }", "sets attributes, which the converter doesn't convert", ""},
		{"numeric gid", "user { 'app': gid => 990 }", "gives gid a number, and a user step's group takes the group's name", ""},
		{"numeric gid text", "user { 'app': gid => '990' }", "gives gid a number", ""},
		{"gid leading 0", "user { 'app': gid => '0990' }", "gives gid a number", ""},
		{"uid leading 0", "user { 'app': uid => '0990' }", "gives uid as text with a leading 0", ""},
		{"uid too big", "user { 'app': uid => 4294967295 }", "gives uid a number that isn't one a host takes", ""},
		{"uid negative", "user { 'app': uid => -1 }", "", ""},
		{"uid not a number", "user { 'app': uid => 'abc' }", "gives uid something other than a whole number", ""},
		{"bad membership", "user { 'app': groups => ['a'], membership => partial }", "has membership => partial", ""},
		{"empty groups", "user { 'app': groups => [] }", "sets groups to an empty list", ""},
		{"groups not names", "user { 'app': groups => [1] }", "gives groups something other than group names", ""},
		{"groups with a comma", "user { 'app': groups => 'a,b' }", "would make a user step that conn3x validate refuses: group name \"a,b\" is not valid", ""},
		{"bad name", "user { 'App': }", "would make a user step that conn3x validate refuses: user name \"App\"", ""},
		{"relative home", "user { 'app': home => 'srv' }", "home \"srv\" must be an absolute path", ""},
		{"comment with a colon", "user { 'app': comment => 'a:b' }", "gives comment a colon, a control character", ""},
		{"comment with a newline", `user { 'app': comment => "a\nb" }`, "gives comment a colon, a control character or a line or paragraph separator, such as a line break", ""},
		{"home with a newline", `user { 'app': home => "/srv/a\nb" }`, "gives home a colon, a control character", ""},
		{"shell with NUL", `user { 'app': shell => "/bin/sh\u0000" }`, "gives shell a colon, a control character", ""},
		{"comment with NEL", `user { 'app': comment => "a\u0085b" }`, "gives comment a colon, a control character or a line or paragraph separator", ""},
		{"home with LS", `user { 'app': home => "/srv/a\u2028b" }`, "gives home a colon, a control character or a line or paragraph separator", ""},
		{"shell with PS", `user { 'app': shell => "/bin/sh\u2029" }`, "gives shell a colon, a control character or a line or paragraph separator", ""},
		{"password undef", "user { 'app': password => undef }", "step user_app", "-password_hash_wo"},
		{"password from an undef variable", "$p = undef\n  user { 'app': password => $p }", "step user_app", "-password_hash_wo"},
		{"password from an unknown variable", "user { 'app': password => $nothing }", "note User[app] " + passwordNote, ""},
		{"groups twice", "user { 'app': groups => ['b', 'a', 'b'] }", "step user_app", `groups      = ["b", "a"]`},
		{"system not a bool", "user { 'app': system => 'yes' }", "gives system something other than true or false", ""},
		{"managehome not a bool", "user { 'app': managehome => 1 }", "sets managehome to something other than text", ""},
		{"group", "group { 'app': ensure => present, gid => 990, system => true }", "step group_app", "gid    = 990\n      system = true"},
		{"group gid text", "group { 'app': gid => '990' }", "step group_app", "gid  = 990"},
		{"group name", "group { 'x': name => 'app' }", "step group_x", "name = \"app\""},
		{"group members", "group { 'app': members => ['a'] }", "sets members, and a group step has no member list", ""},
		{"group auth_membership", "group { 'app': auth_membership => true }", "sets auth_membership, and a group step has no member list", ""},
		{"group absent", "group { 'app': ensure => absent }", "has ensure => absent, and a group step has no state that removes one", ""},
		{"group gid name", "group { 'app': gid => 'x' }", "gives gid something other than a whole number", ""},
		{"group bad name", "group { 'A': }", "group name \"A\" is not valid", ""},
		{"group other", "group { 'app': allowdupe => true }", "sets allowdupe, which the converter doesn't convert", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			files := map[string]string{"a/manifests/init.pp": "class a {\n  " + c.pp + "\n}\n"}
			got := summary(t, files)
			if !strings.Contains(got, c.want) || c.want == "" && !strings.Contains(got, "review ") {
				t.Errorf("got:\n%s", got)
			}
			if c.hcl == "" {
				return
			}
			res := convertA(t, files)
			if no, ok := strings.CutPrefix(c.hcl, "-"); ok == strings.Contains(string(res.HCL), no) {
				t.Errorf("no %q in:\n%s", c.hcl, res.HCL)
			}
		})
	}
}

func convertA(t *testing.T, files map[string]string) convert.Result {
	t.Helper()
	dir := t.TempDir()
	for p, src := range files {
		full := dir + "/modules/" + p
		if err := os.MkdirAll(full[:strings.LastIndex(full, "/")], 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res, err := ConvertClass(dir, "a")
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// A user's password, a crypt hash or anything else, from text or a
// parameter named like a secret, never reaches the circuit, its notes or
// reasons or the report, whether the user converts or stays for review;
// and a password elsewhere, such as in a comment, keeps the user for
// review without being shown.
func TestUserPasswordNotShown(t *testing.T) {
	for _, src := range []string{
		"class a {\n  user { 'app': password => '$6$hunter2$" + strings.Repeat("a", 86) + "' }\n}\n",
		"class a {\n  user { 'app': password => 'hunter2' }\n}\n",
		"class a ($root_password = 'hunter2') {\n  user { 'app': password => $root_password }\n}\n",
		"class a {\n  user { 'app': password => Sensitive('hunter2'), expiry => '2030-01-01' }\n}\n",
		"class a {\n  user { 'App': password => 'hunter2' }\n}\n",
		"class a {\n  user { 'app': comment => 'password=hunter2' }\n}\n",
		"class a {\n  group { 'app': members => ['password=hunter2'] }\n}\n",
	} {
		t.Run(src, func(t *testing.T) {
			res := convertA(t, map[string]string{"a/manifests/init.pp": src})
			var stderr strings.Builder
			convert.Report(res, &stderr, true)
			if shown := fmt.Sprint(string(res.HCL), res.Review, res.Notes, res.Files, stderr.String()); strings.Contains(shown, "hunter2") {
				t.Errorf("the password is shown: %s", shown)
			}
		})
	}
}

// A user's comment and shell may take a value Hiera sets per host, read
// at plan time, as a file's content may, once every value makes a step
// that differs only there; uid, gid, groups, home and password may not.
// A value one host gets that the step refuses keeps it for review, and
// one that looks like a secret, which lookup keeps out, isn't shown.
func TestUserPerHost(t *testing.T) {
	read := `provider::conn3x::hostdata("${path.module}/hieradata", { certname = each.key }).values`
	for _, c := range []struct {
		attr, value, want string
	}{
		{"comment", "Web", `comment     = lookup(` + read + `, "a::v", "dflt")`},
		{"shell", "/bin/zsh", `shell       = lookup(` + read + `, "a::v", "/bin/sh")`},
		{"shell", "zsh", `shell "zsh" must be an absolute path`},
		{"comment", "a:b", "with the value Hiera gives one host, it gives comment a colon"},
		{"comment", "password=hunter2", "which looks like a secret, or holds one, which the converter keeps out of host data and circuits"},
		{"uid", "42", "sets uid to a value that reads $v, which Hiera sets per host"},
		{"gid", "app", "sets gid to a value that reads $v, which Hiera sets per host"},
		{"groups", "app", "sets groups to a value that reads $v, which Hiera sets per host"},
		{"home", "/srv/x", "sets home to a value that reads $v, which Hiera sets per host"},
		{"password", "$6$x$y", passwordNote},
	} {
		t.Run(c.attr+" "+c.value, func(t *testing.T) {
			def := "dflt"
			if c.attr == "shell" {
				def = "/bin/sh"
			}
			files := map[string]string{
				"hiera.yaml":                  lookupHiera,
				"data/nodes/web1.yaml":        "a::v: '" + c.value + "'\n",
				"modules/a/manifests/init.pp": "class a ($v = '" + def + "') {\n  user { 'app': " + c.attr + " => $v }\n}\n",
			}
			res, err := convertRepo(t, files)
			if err != nil {
				t.Fatal(err)
			}
			all := string(res.HCL)
			for _, is := range append(res.Review, res.Notes...) {
				all += "\n" + is.Task + " " + is.Reason
			}
			if !strings.Contains(all, c.want) {
				t.Errorf("no %q in:\n%s", c.want, all)
			}
			if strings.Contains(all, "hunter2") || strings.Contains(all, "$6$x$y") {
				t.Errorf("a value is shown:\n%s", all)
			}
		})
	}
}
