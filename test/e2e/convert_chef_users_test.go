// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// cincUser is a user as users.rb records it in users.cinc.json: a shell
// of "default" is the one useradd gives, and the password is the field of
// /etc/shadow without the !s in front that lock it.
type cincUser struct {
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

type cincGroup struct {
	GID     int      `json:"gid"`
	Members []string `json:"members"`
}

// users::default, converted, leaves on Rocky Linux 10 and Debian 13 the
// users and groups Cinc 19.4.46 left in users.cinc.json: each account's
// passwd entry, shadow lock and password, primary group, and home
// directory's mode and owner, read back from the host the way users.rb
// reads them. TestUserMatchesCinc holds the converted steps to the same
// record as the module pages describe them; this runs them.
func TestConvertChefUsers(t *testing.T) {
	_, here, _, _ := runtime.Caller(0)
	td := filepath.Join(filepath.Dir(here), "..", "..", "internal", "conn3x", "convert", "chef", "testdata")
	b, err := os.ReadFile(filepath.Join(td, "users.cinc.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rec map[string]struct {
		OK     bool
		Users  map[string]cincUser
		Groups map[string]cincGroup
	}
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatal(err)
	}
	cinc := rec["users::default"]
	if !cinc.OK || len(cinc.Users) != 6 || len(cinc.Groups) != 7 {
		t.Fatalf("users.cinc.json isn't the record this test reads: %+v", cinc)
	}

	for _, image := range linuxImages {
		if image != "rocky10" && image != "debian13" {
			continue
		}
		t.Run(image, func(t *testing.T) {
			h := startHost(t, image)
			w := newWorkdir(t, "convert_chef_users")
			if out, code := w.conn3x("convert", "chef", "-recipe", "users", "-out", "users.tf", filepath.Join(td, "cookbooks", "users")); code != 0 || !strings.Contains(out, "Converted all 8 resources.") {
				t.Fatalf("convert exited %d:\n%s", code, out)
			}
			tf, err := os.ReadFile(filepath.Join(w.dir, "users.tf"))
			if err != nil {
				t.Fatal(err)
			}
			// The test host listens on a mapped port with its own known_hosts.
			patched := strings.Replace(string(tf), "private_key_file = var.ssh_private_key_file",
				fmt.Sprintf("private_key_file = var.ssh_private_key_file\n    port = %s\n    known_hosts_file = %q", h.port, h.knownHosts), 1)
			if err := os.WriteFile(filepath.Join(w.dir, "users.tf"), []byte(patched), 0o644); err != nil {
				t.Fatal(err)
			}
			w.writeAs("terraform.tfvars", struct{ Key string }{h.keyFile})
			w.mustConn3x("init", "-no-color")
			w.mustConn3x("apply", "-auto-approve", "-no-color")

			users, groups := readUsers(h)
			if !slices.Equal(slices.Sorted(maps.Keys(users)), slices.Sorted(maps.Keys(cinc.Users))) {
				t.Errorf("the host has users %v, Cinc left %v", slices.Sorted(maps.Keys(users)), slices.Sorted(maps.Keys(cinc.Users)))
			}
			// useradd and groupadd give a system account the highest id
			// below 1000 that's free, and the test images already hold
			// some that Cinc's host didn't, such as systemd-oom's 999 on
			// Rocky Linux: so a system id need only be one.
			sys := func(got, want *int) {
				if *got < 1000 && *want < 1000 {
					*got = *want
				}
			}
			for name, want := range cinc.Users {
				got := users[name]
				sys(&got.UID, &want.UID)
				if fmt.Sprintf("%+v", got) != fmt.Sprintf("%+v", want) {
					t.Errorf("%s: the host has %+v, Cinc left %+v", name, got, want)
				}
			}
			if !slices.Equal(slices.Sorted(maps.Keys(groups)), slices.Sorted(maps.Keys(cinc.Groups))) {
				t.Errorf("the host has groups %v, Cinc left %v", slices.Sorted(maps.Keys(groups)), slices.Sorted(maps.Keys(cinc.Groups)))
			}
			for name, want := range cinc.Groups {
				got := groups[name]
				sys(&got.GID, &want.GID)
				if fmt.Sprintf("%+v", got) != fmt.Sprintf("%+v", want) {
					t.Errorf("group %s: the host has %+v, Cinc left %+v", name, got, want)
				}
			}
			if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
				t.Fatalf("plan after apply:\n%s", out)
			}
		})
	}
}

// readUsers reads each user and group whose name starts with c3x from h
// as users.rb does.
func readUsers(h *host) (map[string]cincUser, map[string]cincGroup) {
	h.t.Helper()
	var defShell string
	for _, l := range strings.Split(h.exec("", "useradd", "-D"), "\n") {
		if s, ok := strings.CutPrefix(l, "SHELL="); ok {
			defShell = s
		}
	}
	fields := func(db string) [][]string {
		var out [][]string
		for _, l := range strings.Split(strings.TrimSpace(h.exec("", "getent", db)), "\n") {
			if f := strings.Split(l, ":"); strings.HasPrefix(f[0], "c3x") {
				out = append(out, f)
			}
		}
		return out
	}
	groups, byGID := map[string]cincGroup{}, map[string]string{}
	for _, f := range fields("group") {
		gid, _ := strconv.Atoi(f[2])
		g := cincGroup{GID: gid, Members: []string{}}
		if f[3] != "" {
			g.Members = strings.Split(f[3], ",")
			slices.Sort(g.Members)
		}
		groups[f[0]], byGID[f[2]] = g, f[0]
	}
	shadow := map[string]string{}
	for _, f := range fields("shadow") {
		shadow[f[0]] = f[1]
	}
	users := map[string]cincUser{}
	for _, f := range fields("passwd") {
		uid, _ := strconv.Atoi(f[2])
		u := cincUser{UID: uid, Group: byGID[f[3]], Home: f[5], Shell: f[6], Comment: f[4], Groups: []string{}}
		if u.Group == "" {
			u.Group = "gid " + f[3]
		}
		if u.Shell == defShell {
			u.Shell = "default"
		}
		u.Password = strings.TrimLeft(shadow[f[0]], "!")
		u.Locked = u.Password != shadow[f[0]]
		if st := strings.Fields(h.exec("", "sh", "-c", `test ! -d "$1" || stat -c '%a %U:%G' "$1"`, "sh", u.Home)); len(st) == 2 {
			mode, _ := strconv.ParseUint(st[0], 8, 32)
			u.HomeMode, u.HomeOwner = fmt.Sprintf("%04o", mode), st[1]
		}
		for name, g := range groups {
			if slices.Contains(g.Members, f[0]) {
				u.Groups = append(u.Groups, name)
			}
		}
		slices.Sort(u.Groups)
		users[f[0]] = u
	}
	return users, groups
}
