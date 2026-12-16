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
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
)

// userRec is a user as users.rb records it. A shell of "default" is the
// one useradd gives, and the password is the field of /etc/shadow
// without the !s in front that lock it.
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

// TestUserMatchesCinc holds the converted user and group steps to what
// Cinc Client left, as chef.gen.sh recorded it in users.cinc.json, for
// each recipe of the users cookbook. users::default converts whole, and
// what its steps leave on a host with none of them, as the module pages
// describe them, is what Cinc left: so manage_home's default, false, is
// create_home = false, system is a uid and gid below 1000, and a lock or
// password is the shadow field Cinc wrote. Where Cinc did otherwise, the
// converter says so in a note, or leaves the resource for review.
func TestUserMatchesCinc(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "users.cinc.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cinc map[string]usersRec
	if err := json.Unmarshal(b, &cinc); err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		review, note string
	}{
		"users::default": {},
		// Cinc emptied c3xpre, which the group step leaves; and put
		// c3xmember in c3xteam, which a group step can't.
		"users::members":       {review: "sets members at line 9, and a group step has no member list", note: "Chef takes every user out of the group, as Cinc did"},
		"users::lock_missing":  {review: "has action :lock alone, with which Chef fails on a user that isn't there"},
		"users::unlock_nopass": {review: "unlocks a user it gives no password: usermod -U refuses that with only a warning, so Cinc left the user locked"},
	}
	if !slices.Equal(slices.Sorted(maps.Keys(cinc)), slices.Sorted(maps.Keys(cases))) {
		t.Fatalf("users.cinc.json has %v", slices.Sorted(maps.Keys(cinc)))
	}
	for recipe, c := range cases {
		t.Run(recipe, func(t *testing.T) {
			res, err := Convert(filepath.Join(cookbooks, "users"), recipe, []string{cookbooks})
			if err != nil {
				t.Fatal(err)
			}
			switch {
			case c.review == "" && len(res.Review) > 0:
				t.Fatalf("%+v", res.Review)
			case c.review != "" && (len(res.Review) != 1 || !strings.HasPrefix(res.Review[0].Reason, c.review)):
				t.Fatalf("%+v", res.Review)
			case !strings.Contains(string(res.HCL), c.note):
				t.Fatalf("no note %q:\n%s", c.note, res.HCL)
			}
		})
	}

	t.Run("users::default steps", func(t *testing.T) {
		res, err := Convert(filepath.Join(cookbooks, "users"), "users::default", []string{cookbooks})
		if err != nil {
			t.Fatal(err)
		}
		rec := cinc["users::default"]
		users, groups := applyUsers(t, res)
		if !rec.OK || !slices.Equal(slices.Sorted(maps.Keys(users)), slices.Sorted(maps.Keys(rec.Users))) {
			t.Fatalf("steps make users %v, Cinc %v", slices.Sorted(maps.Keys(users)), slices.Sorted(maps.Keys(rec.Users)))
		}
		for name, s := range users {
			got := rec.Users[name]
			// useradd picks a uid the step doesn't set, for both.
			if s.UID == 0 {
				s.UID = got.UID
			}
			if s.system != (got.UID < 1000) {
				t.Errorf("%s: system %v, Cinc gave uid %d", name, s.system, got.UID)
			}
			if fmt.Sprintf("%+v", s.userRec) != fmt.Sprintf("%+v", got) {
				t.Errorf("%s: steps leave %+v, Cinc left %+v", name, s.userRec, got)
			}
		}
		if !slices.Equal(slices.Sorted(maps.Keys(groups)), slices.Sorted(maps.Keys(rec.Groups))) {
			t.Fatalf("steps make groups %v, Cinc %v", slices.Sorted(maps.Keys(groups)), slices.Sorted(maps.Keys(rec.Groups)))
		}
		for name, g := range groups {
			got := rec.Groups[name]
			if g.gid != 0 && g.gid != got.GID || g.system != (got.GID < 1000) || len(got.Members) > 0 {
				t.Errorf("%s: steps leave %+v, Cinc left %+v", name, g, got)
			}
		}
	})

	t.Run("records", func(t *testing.T) {
		// What the members, lock_missing and unlock_nopass reasons and note
		// say Cinc did.
		m := cinc["users::members"]
		if !m.OK || len(m.Groups["c3xpre"].Members) != 0 || !slices.Equal(m.Groups["c3xteam"].Members, []string{"c3xmember"}) {
			t.Errorf("users::members: %+v", m)
		}
		if l := cinc["users::lock_missing"]; l.OK || len(l.Users) > 0 {
			t.Errorf("users::lock_missing: %+v", l)
		}
		if u := cinc["users::unlock_nopass"]; !u.OK || !u.Users["c3xnopass"].Locked || u.Users["c3xnopass"].Password != "" {
			t.Errorf("users::unlock_nopass: %+v", u)
		}
	})
}

type userLeft struct {
	userRec
	system bool
}

type groupLeft struct {
	gid    int
	system bool
}

// applyUsers is what the user and group steps of res leave on a host that
// has none of them, as the user and group module pages describe the
// steps: useradd -m, or -M with create_home = false, and its defaults
// for what a step doesn't set (a group of the user's name, home in
// /home, mode 0700, as HOME_MODE in login.defs has it on Debian 13 and
// Rocky Linux 10); a new userRec with no password, locked; and groupadd.
func applyUsers(t *testing.T, res convert.Result) (map[string]userLeft, map[string]groupLeft) {
	t.Helper()
	f, diags := hclsyntax.ParseConfig(res.HCL, "main.tf", hcl.InitialPos)
	if diags.HasErrors() {
		t.Fatal(diags)
	}
	users, groups := map[string]userLeft{}, map[string]groupLeft{}
	for _, cb := range f.Body.(*hclsyntax.Body).Blocks {
		for _, sb := range cb.Body.Blocks {
			if sb.Type != "step" {
				continue
			}
			blk := sb.Body.Blocks[0]
			a := map[string]cty.Value{}
			for k, attr := range blk.Body.Attributes {
				v, diags := attr.Expr.Value(nil)
				if diags.HasErrors() {
					t.Fatal(diags)
				}
				a[k] = v
			}
			str := func(k, def string) string {
				if v, ok := a[k]; ok {
					return v.AsString()
				}
				return def
			}
			num := func(k string) int {
				if v, ok := a[k]; ok {
					n, _ := v.AsBigFloat().Int64()
					return int(n)
				}
				return 0
			}
			name := a["name"].AsString()
			system := a["system"] == cty.True
			switch blk.Type {
			case "group":
				groups[name] = groupLeft{gid: num("gid"), system: system}
			case "user":
				u := userLeft{system: system, userRec: userRec{
					UID: num("uid"), Group: str("group", name), Home: str("home", "/home/"+name), Shell: str("shell", "default"),
					Comment: str("comment", ""), Password: str("password_hash_wo", ""), Groups: []string{},
				}}
				u.Locked = u.Password == ""
				if v, ok := a["locked"]; ok {
					u.Locked = v.True()
				}
				if a["create_home"] != cty.False {
					u.HomeMode, u.HomeOwner = "0700", name+":"+u.Group
				}
				if _, ok := a["group"]; !ok {
					groups[name] = groupLeft{system: system}
				}
				users[name] = u
			default:
				t.Fatalf("a %s step", blk.Type)
			}
		}
	}
	return users, groups
}

// Each user and group property the converter knows, as the step it
// writes, with what lands in HCL escaped.
func TestUsers(t *testing.T) {
	hash := "$6$salt$" + strings.Repeat("a", 86)
	for _, c := range []struct{ name, recipe, want string }{
		{"plain user", "user 'deploy'", `step "deploy_user" {
    user {
      name        = "deploy"
      create_home = false
    }
  }`},
		{"username", "user 'the deploy user' do\n  username 'deploy'\n  manage_home true\nend", `name        = "deploy"
      create_home = true`},
		{"uid string", "user 'deploy' do\n  uid '1500'\nend", `uid         = 1500`},
		{"every property", "user 'deploy' do\n  uid 1500\n  gid 'devs'\n  home '/srv/deploy'\n  shell '/bin/bash'\n  comment 'Deploy user'\n  system true\n  manage_home false\nend", `name        = "deploy"
      uid         = 1500
      group       = "devs"
      home        = "/srv/deploy"
      shell       = "/bin/bash"
      comment     = "Deploy user"
      system      = true
      create_home = false`},
		{"comment escaped", "user 'deploy' do\n  comment '${x} %{y} \"q\"'\nend", `comment     = "$${x} %%{y} \"q\""`},
		{"home escaped", "user 'deploy' do\n  home '/srv/${x}/%{y}'\nend", `home        = "/srv/$${x}/%%{y}"`},
		{"password", "user 'deploy' do\n  password '" + hash + "'\n  sensitive true\nend", `password_hash_wo = "` + hash + `"`},
		{"lock", "user 'deploy' do\n  action [:create, :lock]\nend", `locked      = true`},
		{"unlock", "user 'deploy' do\n  password '" + hash + "'\n  action [:create, :unlock]\nend", `locked           = false`},
		{"user nothing", "user 'deploy' do\n  action :nothing\nend", "user[deploy], does nothing unless notified"},
		{"user no actions", "user 'deploy' do\n  action []\nend", "user[deploy], does nothing unless notified"},
		{"group", "group 'devs'", `step "devs_group" {
    group {
      name = "devs"
    }
  }`},
		{"group every property", "group 'app' do\n  group_name 'app'\n  gid '990'\n  system true\n  append true\n  action :create\nend", `name   = "app"
      gid    = 990
      system = true`},
		{"uid 0", "user 'deploy' do\n  uid 0\nend", `uid         = 0`},
		{"octal uid", "user 'deploy' do\n  uid 01750\nend", `uid         = 1000`},
		{"group gid 0", "group 'devs' do\n  gid 0\nend", `gid  = 0`},
		{"privileged group append", "group 'docker' do\n  append true\nend", `name = "docker"`},
		{"group nothing", "group 'devs' do\n  action :nothing\nend", "group[devs], does nothing unless notified"},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, err := cookbook(t, map[string]string{"recipes/default.rb": c.recipe + "\n"})
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Review) > 0 || !strings.Contains(string(res.HCL), c.want) {
				t.Errorf("review %v\n%s", res.Review, res.HCL)
			}
			// The hash lands in password_hash_wo and nowhere else.
			if strings.Count(string(res.HCL), "$6$salt$") > 1 || strings.Contains(fmt.Sprint(res.Notes), "$6$") {
				t.Errorf("the hash is shown: %+v\n%s", res.Notes, res.HCL)
			}
		})
	}
}

// Notes say where a step does other than Chef, and only there.
func TestUserNotes(t *testing.T) {
	for _, c := range []struct {
		recipe string
		notes  []string
	}{
		{"user 'deploy'", nil},
		{"user 'deploy' do\n  manage_home true\nend", nil},
		{"user 'deploy' do\n  home '/srv/deploy'\nend", nil},
		{"user 'deploy' do\n  home '/srv/deploy'\n  manage_home true\nend", []string{"With manage_home true, Chef moves the home directory's files"}},
		{"group 'devs'", []string{"Chef sets the group's members to the resource's list on every converge"}},
		{"group 'devs' do\n  append true\nend", nil},
		{"user 'deploy' do\n  password '$6$s$abc'\nend", []string{"The password's crypt hash is in password_hash_wo", "Chef sets the password with usermod -p whenever it differs from the shadow field"}},
		{"user 'deploy' do\n  password '$6$s$abc'\n  action [:create, :lock]\nend", []string{"The password's crypt hash is in password_hash_wo"}},
		{"user 'deploy' do\n  password '$6$s$abc'\n  action [:create, :unlock]\nend", []string{"The password's crypt hash is in password_hash_wo"}},
		{"group 'devs' do\n  append false\nend", []string{"Chef sets the group's members to the resource's list on every converge"}},
	} {
		t.Run(c.recipe, func(t *testing.T) {
			res, err := cookbook(t, map[string]string{"recipes/default.rb": c.recipe + "\n"})
			if err != nil || len(res.Review) > 0 || len(res.Notes) != len(c.notes) {
				t.Fatalf("%v: review %+v, notes %+v", err, res.Review, res.Notes)
			}
			for i, n := range c.notes {
				if !strings.HasPrefix(res.Notes[i].Reason, n) {
					t.Errorf("%+v", res.Notes)
				}
			}
		})
	}
}

// Each user or group the converter doesn't convert stays for review, with
// no password, hash or comment quoted in the reason or the circuit.
func TestUserReview(t *testing.T) {
	hash := "$6$hunter2$" + strings.Repeat("h", 86)
	for _, c := range []struct{ name, recipe, want string }{
		{"remove", "user 'deploy' do\n  action :remove\nend", "has action :remove, and a user step has no state that removes one"},
		{"modify", "user 'deploy' do\n  action :modify\nend", "has action :modify, with which Chef changes only a user that's already there"},
		{"manage", "group 'devs' do\n  action :manage\nend", "has action :manage, with which Chef changes only a group that's already there"},
		{"lock alone", "user 'deploy' do\n  action :lock\nend", "has action :lock alone, with which Chef fails on a user that isn't there"},
		{"unlock alone", "user 'deploy' do\n  action :unlock\nend", "has action :unlock alone"},
		{"lock first", "user 'deploy' do\n  action [:lock, :create]\nend", "has actions :lock, :create, which the converter doesn't convert"},
		{"unlock no password", "user 'deploy' do\n  action [:create, :unlock]\nend", "unlocks a user it gives no password"},
		{"group remove", "group 'devs' do\n  action :remove\nend", "has action :remove, and a group step has no state that removes one"},
		{"group lock", "group 'devs' do\n  action [:create, :lock]\nend", "has actions :create, :lock, which the converter doesn't convert"},
		{"bad name", "user 'Deploy'", "has the name Deploy, which isn't a name a user step takes"},
		{"bad username", "user 'deploy' do\n  username 'a b'\nend", "has the name a b, which isn't a name a user step takes"},
		{"bad group name", "group 'Staff'", "has the name Staff, which isn't a name a group step takes"},
		{"uid text", "user 'deploy' do\n  uid 'x'\nend", "gives uid something other than a whole number at line 2"},
		{"uid negative", "user 'deploy' do\n  uid -1\nend", "gives uid a number at line 2 that isn't one a host takes"},
		{"uid huge", "user 'deploy' do\n  uid 4294967295\nend", "gives uid a number at line 2 that isn't one a host takes"},
		{"numeric gid", "user 'deploy' do\n  gid 100\nend", "gives gid a number at line 2, and a user step's group takes the group's name"},
		{"numeric gid text", "user 'deploy' do\n  gid '100'\nend", "gives gid a number at line 2"},
		{"gid bad name", "user 'deploy' do\n  gid 'Staff'\nend", "gives gid something other than a group's name at line 2"},
		{"relative home", "user 'deploy' do\n  home 'srv/deploy'\nend", "gives home something other than an absolute, clean path at line 2"},
		{"unclean home", "user 'deploy' do\n  home '/srv/../deploy'\nend", "gives home something other than an absolute, clean path at line 2"},
		{"backslash home", "user 'deploy' do\n  home '/srv\\\\deploy'\nend", "gives home something other than an absolute, clean path at line 2"},
		{"NUL home", "user 'deploy' do\n  home \"/srv/\\0hunter2\"\nend", "gives home a path with a NUL byte at line 2"},
		{"home not NFC", "user 'deploy' do\n  home '/srv/cafe\u0301'\nend", "gives home a path at line 2 with text that isn't in Unicode NFC"},
		{"relative shell", "user 'deploy' do\n  shell 'bash'\nend", "gives shell something other than an absolute, clean path at line 2"},
		{"comment colon", "user 'deploy' do\n  comment 'hunter2: x'\nend", "gives comment a colon or a control character, such as a line break, at line 2"},
		{"comment newline", "user 'deploy' do\n  comment \"a\\nhunter2\"\nend", "gives comment a colon or a control character, such as a line break, at line 2"},
		{"comment NUL", "user 'deploy' do\n  comment \"a\\0hunter2\"\nend", "gives comment a NUL byte at line 2"},
		{"comment secret", "user 'deploy' do\n  comment 'token ghp_" + strings.Repeat("a", 36) + " hunter2'\nend", "gives comment text at line 2 that looks like it holds a secret"},
		{"comment node", "user 'deploy' do\n  comment node['c']\nend", "reads node['c'] at line 2, which no attribute file or recipe of the run sets"},
		{"comment not NFC", "user 'deploy' do\n  comment 'cafe\u0301 hunter2'\nend", "gives comment text at line 2 with text that isn't in Unicode NFC"},
		{"system text", "user 'deploy' do\n  system 'yes'\nend", "gives system something other than true or false at line 2"},
		{"manage_home text", "user 'deploy' do\n  manage_home 'yes'\nend", "gives manage_home something other than true or false at line 2"},
		{"sensitive text", "user 'deploy' do\n  sensitive 'yes'\nend", "gives sensitive something other than true or false at line 2"},
		{"plain password", "user 'deploy' do\n  password 'hunter2'\nend", "gives password something other than a crypt hash at line 2"},
		{"NUL password", "user 'deploy' do\n  password \"$6$a$b\\0hunter2\"\nend", "gives password a NUL byte at line 2"},
		{"locked hash", "user 'deploy' do\n  password '!" + hash + "'\nend", "gives password something other than a crypt hash at line 2"},
		{"password node", "user 'deploy' do\n  password node['p']\nend", "reads node['p'] at line 2, which no attribute file or recipe of the run sets"},
		{"salt", "user 'deploy' do\n  password '" + hash + "'\n  salt 'hunter2'\nend", "sets salt at line 3, which the converter doesn't convert yet"},
		{"iterations", "user 'deploy' do\n  iterations 25000\nend", "sets iterations at line 2, which the converter doesn't convert yet"},
		{"non_unique", "user 'deploy' do\n  non_unique true\nend", "sets non_unique at line 2, which the converter doesn't convert yet"},
		{"expire_date", "user 'deploy' do\n  expire_date '2030-01-01'\nend", "sets expire_date at line 2, which the converter doesn't convert yet"},
		{"guard cwd", "user 'deploy' do\n  not_if 'id deploy', cwd: 'tmp'\nend", "gives not_if's cwd something other than an absolute, clean path at line 2"},
		{"members", "group 'devs' do\n  members ['hunter2']\nend", "sets members at line 2, and a group step has no member list"},
		{"excluded_members", "group 'devs' do\n  excluded_members 'hunter2'\n  append true\nend", "sets excluded_members at line 2, and a group step has no member list"},
		{"group gid text", "group 'devs' do\n  gid 'devs'\nend", "gives gid something other than a whole number at line 2"},
		{"group append text", "group 'devs' do\n  append 'yes'\nend", "gives append something other than true or false at line 2"},
		{"home newline", "user 'deploy' do\n  home \"/home/p1\\nroot2::0:0::/root:/bin/bash\"\nend", "gives home a colon or a control character, such as a line break, at line 2"},
		{"shell newline", "user 'deploy' do\n  shell \"/bin/bash\\nroot2::0:0::/root:/bin/bash\"\nend", "gives shell a colon or a control character, such as a line break, at line 2"},
		{"home colon", "user 'deploy' do\n  home '/home/p3:x'\nend", "gives home a colon or a control character, such as a line break, at line 2"},
		{"home CR", "user 'deploy' do\n  home \"/home/p4\\rroot2\"\nend", "gives home a colon or a control character, such as a line break, at line 2"},
		{"shell escape", "user 'deploy' do\n  shell \"/bin/sh\\eroot2\"\nend", "gives shell a colon or a control character, such as a line break, at line 2"},
		{"comment tab", "user 'deploy' do\n  comment \"a\\thunter2\"\nend", "gives comment a colon or a control character, such as a line break, at line 2"},
		{"uid leading zero", "user 'deploy' do\n  uid '01750'\nend", "gives uid as text with a leading 0 at line 2"},
		{"gid 0", "user 'deploy' do\n  gid 0\nend", "gives gid a number at line 2, and a user step's group takes the group's name"},
		{"privileged group", "group 'sudo'", "is a group Chef empties of members on every converge, and a group step can't, so anyone already in it would stay"},
		{"privileged group append false", "group 'wheel' do\n  append false\n  gid 10\nend", "is a group Chef empties of members on every converge"},
		{"privileged systemd-journal", "group 'systemd-journal'", "is a group Chef empties of members on every converge"},
		{"privileged by group_name", "group 'the docker group' do\n  group_name 'docker'\nend", "is a group Chef empties of members on every converge"},
		{"group comment", "group 'devs' do\n  comment 'hunter2'\nend", "sets comment at line 2, which the converter doesn't convert yet"},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, err := cookbook(t, map[string]string{"recipes/default.rb": c.recipe + "\npackage 'tree'\n"})
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Review) != 1 || res.Review[0].Line != 1 || !strings.HasPrefix(res.Review[0].Reason, c.want) || res.Converted != 1 {
				t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
			}
			hcl := string(res.HCL)
			if strings.Contains(fmt.Sprint(res.Review), "hunter2") || strings.Contains(hcl, "hunter2") {
				t.Errorf("the value is shown: %+v\n%s", res.Review, hcl)
			}
			if !strings.Contains(hcl, "# TODO(convert): Resource ") || !strings.Contains(hcl, `step "tree_package"`) {
				t.Errorf("%s", hcl)
			}
		})
	}
}

// A second resource for a user or group already converted, by title or
// by username or group_name, stays for review, naming the first.
func TestUserTwice(t *testing.T) {
	for _, c := range []struct{ name, recipe, want string }{
		{"user by title", "user 'deploy'\nuser 'deploy' do\n  shell '/bin/sh'\nend", "is for the same user as the resource at a/recipes/default.rb line 1"},
		{"user by username", "user 'deploy'\nuser 'the deploy user' do\n  username 'deploy'\nend", "is for the same user as the resource at a/recipes/default.rb line 1"},
		{"group by group_name", "group 'devs'\ngroup 'developers' do\n  group_name 'devs'\nend", "is for the same group as the resource at a/recipes/default.rb line 1"},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, err := cookbook(t, map[string]string{"recipes/default.rb": c.recipe + "\n"})
			if err != nil {
				t.Fatal(err)
			}
			if res.Converted != 1 || len(res.Review) != 1 || res.Review[0].Line != 2 || !strings.HasPrefix(res.Review[0].Reason, c.want) {
				t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
			}
		})
	}
	// A third resource names the first too, and a privileged duplicate
	// says Chef would empty the group as well.
	res, err := cookbook(t, map[string]string{"recipes/default.rb": "user 'deploy'\nuser 'x' do\n  username 'deploy'\nend\nuser 'deploy' do\n  shell '/bin/sh'\nend\ngroup 'sudo' do\n  append true\nend\ngroup 'sudo'\n"})
	if err != nil || res.Converted != 2 || len(res.Review) != 3 {
		t.Fatalf("%v: %+v", err, res)
	}
	for _, r := range res.Review[:2] {
		if !strings.HasPrefix(r.Reason, "is for the same user as the resource at a/recipes/default.rb line 1") {
			t.Errorf("%+v", r)
		}
	}
	if !strings.Contains(res.Review[2].Reason, "Chef also empties this group") {
		t.Errorf("privileged duplicate: %+v", res.Review[2])
	}
	// One that makes no step claims nothing, so the next one converts.
	res, err = cookbook(t, map[string]string{"recipes/default.rb": "user 'n1' do\n  action :nothing\nend\nuser 'n1' do\n  shell '/bin/sh'\nend\n"})
	if err != nil || len(res.Review) > 0 {
		t.Fatalf("%v: %+v", err, res)
	}
	// A user and a group of one name are two accounts.
	res, err = cookbook(t, map[string]string{"recipes/default.rb": "group 'deploy'\nuser 'deploy' do\n  gid 'deploy'\nend\n"})
	if err != nil || res.Converted != 2 || len(res.Review) > 0 {
		t.Fatalf("%v: %+v", err, res)
	}
}

// No password or hash, of any kind, shows in a reason, a note, a comment
// in the circuit or what convert chef writes to standard error: a crypt
// hash lands only in password_hash_wo, and anything else stays for review.
func TestUserPasswordNotShown(t *testing.T) {
	for _, pw := range []string{
		"$6$hunter2$" + strings.Repeat("a", 86),
		"$y$j9T$hunter2salt$" + strings.Repeat("b", 43),
		"$7$CU..../....hunter2$" + strings.Repeat("c", 43),
		"$1$hunter2$" + strings.Repeat("d", 22),
		"hunter2abcdEf", // DES-shaped, 13 characters
		"hunter2",
	} {
		for _, action := range []string{"", "  action [:create, :lock]\n", "  action [:create, :unlock]\n"} {
			t.Run(pw+action, func(t *testing.T) {
				res, err := cookbook(t, map[string]string{"recipes/default.rb": "user 'deploy' do\n  password '" + pw + "'\n  comment 'Deploy'\n" + action + "end\n"})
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
					t.Errorf("the password is shown: %s", shown)
				}
				lines := 0
				for _, l := range strings.Split(string(res.HCL), "\n") {
					if strings.Contains(l, "hunter2") {
						lines++
						if !strings.HasPrefix(strings.TrimSpace(l), "password_hash_wo = ") {
							t.Errorf("the password is in %q", l)
						}
					}
				}
				if lines > 1 || (lines == 1) != (len(res.Review) == 0) {
					t.Errorf("%d lines hold it, review %+v", lines, res.Review)
				}
			})
		}
	}
}

// Every privileged group, plain, goes to review, by title or group_name.
func TestUserPrivilegedAll(t *testing.T) {
	for name := range privileged {
		for _, recipe := range []string{"group '" + name + "'", "group 'g' do\n  group_name '" + name + "'\nend"} {
			res, err := cookbook(t, map[string]string{"recipes/default.rb": recipe + "\n"})
			if err != nil || len(res.Review) != 1 || !strings.HasPrefix(res.Review[0].Reason, "is a group Chef empties") {
				t.Errorf("%s: %v %+v", recipe, err, res.Review)
			}
		}
	}
}

// mask hides all of text that looks like it holds a secret, even where the
// match stops before it, as a name's does at Bearer.
func TestMaskWhole(t *testing.T) {
	for _, s := range []string{`curl -H "X-Auth-Token: Bearer hunter2hunter2" https://example.com`, "api_key: Bearer hunter2hunter2"} {
		if got := mask(s); got != "…" {
			t.Errorf("%q: %q", s, got)
		}
	}
	if got := mask("echo hi"); got != "echo hi" {
		t.Errorf("echo hi: %q", got)
	}
}

// A title that looks like a secret is hidden whole, not just the part the
// pattern matched: a crypt hash's salt and digest stay out too.
func TestTitleMaskedWhole(t *testing.T) {
	hash := "$6$hunter2salt$abcdefghijklmnop"
	res, err := cookbook(t, map[string]string{"recipes/default.rb": "user '" + hash + "' do\n  username 'deploy'\nend\n"})
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	convert.Report(res, &out, false)
	for _, where := range []string{fmt.Sprint(res.Review), string(res.HCL), out.String()} {
		if strings.Contains(where, "hunter2salt") || strings.Contains(where, "abcdefghijklmnop") {
			t.Errorf("the hash shows: %s", where)
		}
	}
}
