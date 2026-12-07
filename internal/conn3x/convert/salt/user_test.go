// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package salt

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

// The converted steps of user.written ask useradd, usermod and groupadd
// for what Salt left on the host, which salt.gen.py read into
// user.salt.json. The salt-fixtures job has no conn3x to apply them with,
// so this holds each step's arguments to Salt's result. A user step left
// without an argument leaves it to useradd, as Salt does, so only the
// arguments set are compared, plus what they decide: the primary group
// is the user's own without group, a system account has an ID under 1000,
// and the home directory exists unless create_home is false.
func TestUserMatchesSalt(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "user.salt.json"))
	if err != nil {
		t.Fatal(err)
	}
	var want struct {
		Users map[string]struct {
			Passwd string
			Groups []string
			Home   []string
			Shadow []string
		}
		Groups map[string]string
	}
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	res, err := Convert(fixtures, "user.written")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) > 0 {
		t.Fatalf("review %v", res.Review)
	}
	f, diags := hclsyntax.ParseConfig(res.HCL, "user.tf", hcl.InitialPos)
	if diags.HasErrors() {
		t.Fatal(diags)
	}
	gid := func(group string) int {
		fields := strings.Split(want.Groups[group], ":")
		if len(fields) != 4 {
			t.Fatalf("Salt left no group %s", group)
		}
		n, _ := strconv.Atoi(fields[2])
		return n
	}
	password := map[string]string{}
	for _, n := range res.Notes {
		for _, w := range []string{"password_wo", "password_hash_wo"} {
			if strings.HasPrefix(n.Reason, "Set "+w+" ") {
				password[strings.TrimSuffix(n.Task, " (user.present)")] = w
			}
		}
	}
	users := map[string]map[string]cty.Value{}
	groups := map[string][]string{}
	for _, c := range f.Body.(*hclsyntax.Body).Blocks {
		for _, st := range c.Body.Blocks {
			if st.Type != "step" {
				continue
			}
			blk := st.Body.Blocks[0]
			names := []cty.Value{cty.NilVal}
			if fe, ok := st.Body.Attributes["for_each"]; ok {
				v, _ := fe.Expr.Value(nil)
				names = v.AsValueSlice()
			}
			for _, item := range names {
				ctx := &hcl.EvalContext{Variables: map[string]cty.Value{"item": cty.ObjectVal(map[string]cty.Value{"value": item})}}
				args := map[string]cty.Value{}
				for k, a := range blk.Body.Attributes {
					if args[k], diags = a.Expr.Value(ctx); diags.HasErrors() {
						t.Fatal(diags)
					}
				}
				name := args["name"].AsString()
				switch blk.Type {
				case "group":
					g := gid(name)
					if v, ok := args["gid"]; ok && v.AsBigFloat().String() != strconv.Itoa(g) {
						t.Errorf("group %s: gid %s, Salt made %d", name, v.AsBigFloat(), g)
					}
					if _, ok := args["system"]; ok != (g < 1000) {
						t.Errorf("group %s: system %v, Salt made gid %d", name, ok, g)
					}
				case "user":
					if users[name] == nil {
						users[name] = map[string]cty.Value{}
					}
					// A later step for the same user changes what it set.
					for k, v := range args {
						users[name][k] = v
					}
					if v, ok := args["groups"]; ok {
						var gs []string
						for _, g := range v.AsValueSlice() {
							gs = append(gs, g.AsString())
						}
						if _, ok := args["append"]; ok {
							gs = append(gs, groups[name]...)
						}
						groups[name] = gs
					}
				default:
					t.Errorf("a %s step", blk.Type)
				}
			}
		}
	}
	for name, u := range users {
		got, ok := want.Users[name]
		if !ok {
			t.Errorf("user %s: Salt made no such user", name)
			continue
		}
		p := strings.Split(got.Passwd, ":")
		str := func(k, def string) string {
			if v, ok := u[k]; ok {
				return v.AsString()
			}
			return def
		}
		is := func(k string, def bool) bool {
			if v, ok := u[k]; ok {
				return v.True()
			}
			return def
		}
		uid, _ := strconv.Atoi(p[2])
		if v, ok := u["uid"]; ok && v.AsBigFloat().String() != p[2] {
			t.Errorf("user %s: uid %s, Salt made %s", name, v.AsBigFloat(), p[2])
		}
		if _, ok := u["uid"]; !ok && is("system", false) != (uid < 1000) {
			t.Errorf("user %s: system %v, Salt made uid %d", name, is("system", false), uid)
		}
		primary := str("group", name)
		if strconv.Itoa(gid(primary)) != p[3] {
			t.Errorf("user %s: primary group %s, Salt made gid %s", name, primary, p[3])
		}
		gs := append(slices.Clone(groups[name]), primary)
		slices.Sort(gs)
		if gs = slices.Compact(gs); !slices.Equal(gs, got.Groups) {
			t.Errorf("user %s: groups %q, Salt left %q", name, gs, got.Groups)
		}
		for i, k := range map[int][2]string{4: {"comment", ""}, 5: {"home", "/home/" + name}, 6: {"shell", p[6]}} {
			if v := str(k[0], k[1]); v != p[i] {
				t.Errorf("user %s: %s %q, Salt made %q", name, k[0], v, p[i])
			}
		}
		if home := is("create_home", true); home != (got.Home != nil) || home && (got.Home[1] != name || got.Home[2] != primary) {
			t.Errorf("user %s: create_home %v, Salt left %q", name, home, got.Home)
		}
		if v, ok := u["expires"]; ok {
			days := ""
			if v.AsString() != "" {
				d, err := time.Parse(time.DateOnly, v.AsString())
				if err != nil {
					t.Fatal(err)
				}
				days = strconv.FormatInt(d.Unix()/86400, 10)
			}
			if days != got.Shadow[5] {
				t.Errorf("user %s: expires %q, Salt set %q days", name, v.AsString(), got.Shadow[5])
			}
		}
		// The step makes a $6$ hash of password_wo and sets
		// password_hash_wo as it is, which the fixture gives as $6$.
		kind := map[string]string{"": "!", "password_wo": "$6$", "password_hash_wo": "$6$"}[password[name]]
		if kind != got.Shadow[0] {
			t.Errorf("user %s: password %q, Salt left a %q", name, password[name], got.Shadow[0])
		}
	}
	if len(users) != len(want.Users) {
		t.Errorf("steps for %d users, Salt made %d", len(users), len(want.Users))
	}
}

// A password from a state is never copied into the circuit, its notes or
// its reasons, whether a hash or not.
func TestUserPasswordStaysOut(t *testing.T) {
	for _, sls := range []string{"user.written", "review.user", "review.git"} {
		res, err := Convert(fixtures, sls)
		if err != nil {
			t.Fatal(err)
		}
		out := string(res.HCL)
		for _, r := range append(res.Notes, res.Review...) {
			out += r.Reason
		}
		for _, pw := range []string{"c3x-test", "c3x-plain-test", "c3xsalt", "c3x-git-secret"} {
			if strings.Contains(out, pw) {
				t.Errorf("%s: the output has the password %s", sls, pw)
			}
		}
	}
}

// What only an existing user shows, which user.written can't, is a note.
func TestUserNotes(t *testing.T) {
	dir := t.TempDir()
	src := "u:\n  user.present:\n    - uid: 900\n    - gid: app\n    - createhome: True\n    - password: $6$x$y\n    - enforce_password: False\n"
	if err := os.WriteFile(filepath.Join(dir, "a.sls"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := Convert(dir, "a")
	if err != nil {
		t.Fatal(err)
	}
	var notes []string
	for _, n := range res.Notes {
		notes = append(notes, n.Reason)
	}
	for _, w := range []string{
		"Salt fails rather than change the uid of a user that already has another (allow_uid_change: False); this step changes it with usermod -u.",
		"Salt fails rather than change the gid of a user that already has another (allow_gid_change: False); this step changes it with usermod -g.",
		"Salt also creates the home directory of a user that's already there without one",
		"Set password_hash_wo from a sensitive variable holding the state's password, which is a crypt hash. It isn't copied here. Add password_on_create = true, as the state had enforce_password: False.",
	} {
		if !slices.ContainsFunc(notes, func(n string) bool { return strings.HasPrefix(n, w) }) {
			t.Errorf("no note %q in %q", w, notes)
		}
	}
	if len(notes) != 4 || strings.Contains(string(res.HCL), "$y") {
		t.Errorf("notes %q\n%s", notes, res.HCL)
	}
}
