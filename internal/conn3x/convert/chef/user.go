// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package chef

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/zclconf/go-cty/cty"
	"golang.org/x/text/unicode/norm"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"github.com/opentofu/opentofu/internal/conn3x/convert/chef/ruby"
	"github.com/opentofu/opentofu/internal/conn3x/modules/account"
)

// What Cinc 19.4.46 did with the users cookbook, in
// testdata/users.cinc.json, is behind each note and reason here that says
// what Chef does, with lib/chef/provider/user/linux.rb and
// provider/group/groupadd.rb in Chef 19.4.46 for how:
//
//   - Chef creates a user with useradd -M, so with no home directory,
//     unless manage_home is true, which gives -m: manage_home defaults to
//     false.
//   - Chef sets the members of a group to the list it's given on every
//     converge, an empty one by default, unless append is true.
//   - :lock alone fails on a user that isn't there.
//   - :unlock on a user with no password leaves it locked, as usermod -U
//     refuses with only a warning, and the run succeeds.

// privileged are groups that commonly grant root, or a way to it, where
// members Chef would have taken out mustn't quietly stay.
var privileged = set("root", "sudo", "wheel", "admin", "adm", "docker", "lxd", "libvirt", "kvm", "disk", "shadow",
	"systemd-journal", "staff", "operator", "incus-admin", "libvirtd", "sys", "kmem", "tty", "lpadmin")

// passwdBreaking is whether s holds a colon or a control character, which
// split or break a line of /etc/passwd.
func passwdBreaking(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r == ':' || unicode.IsControl(r) })
}

// accountName is whether s is a name a user or group step takes.
func accountName(s string) bool { return account.GroupSpec{Name: s}.Validate() == nil }

const badName = ", which isn't a name a %s step takes: lowercase letters, digits, - and _, starting with a letter or _, 32 at most"

// accountActions is the one action of a user or group resource the
// converter converts, create, with lock or unlock after it for a user, or
// why not. none is a resource that does nothing.
func accountActions(kind string, actions []string) (act []string, none bool, why string) {
	if actions == nil {
		actions = []string{"create"}
	}
	switch {
	case len(actions) == 0 || slices.Equal(actions, []string{"nothing"}):
		return nil, true, ""
	case slices.Equal(actions, []string{"create"}):
	case kind == "user" && (slices.Equal(actions, []string{"create", "lock"}) || slices.Equal(actions, []string{"create", "unlock"})):
	case kind == "user" && len(actions) == 1 && (actions[0] == "lock" || actions[0] == "unlock"):
		return nil, false, fmt.Sprintf("has action :%s alone, with which Chef fails on a user that isn't there, as Cinc did, where a user step creates it; make it action [:create, :%s] if the user is meant to be made", actions[0], actions[0])
	case len(actions) == 1 && actions[0] == "remove":
		return nil, false, fmt.Sprintf("has action :remove, and a %s step has no state that removes one: on_remove = \"delete\" removes it only when the step itself goes", kind)
	case len(actions) == 1 && (actions[0] == "modify" || actions[0] == "manage"):
		return nil, false, fmt.Sprintf("has action :%s, with which Chef changes only a %s that's already there, where a %s step creates it", actions[0], kind, kind)
	case len(actions) > 1:
		return nil, false, fmt.Sprintf("has actions %s, which the converter doesn't convert", syms(actions))
	default:
		return nil, false, fmt.Sprintf("has action :%s, which the converter doesn't convert", actions[0])
	}
	return actions, false, ""
}

// wholeID is v, given to prop at line, as a uid or gid, which Chef takes
// as an Integer or a String of digits.
func wholeID(v ruby.Value, prop string, line int) (int64, bool, string) {
	var n int64
	var err error
	switch {
	case v.Kind == ruby.Int:
		n = v.Int
	case plain(v) && uidText.MatchString(v.Str) && len(v.Str) > 1 && v.Str[0] == '0':
		// Chef compares the text with the host's number as text.
		return 0, true, fmt.Sprintf("gives %s as text with a leading 0 at line %d, which the converter doesn't read as a number either way; give it as a number", prop, line)
	case plain(v) && uidText.MatchString(v.Str):
		n, err = strconv.ParseInt(v.Str, 10, 64)
	default:
		return 0, false, ""
	}
	if err != nil || n < 0 || n > 4294967294 {
		return 0, true, fmt.Sprintf("gives %s a number at line %d that isn't one a host takes, from 0 to 4294967294", prop, line)
	}
	return n, true, ""
}

// boolOf takes k from g as true or false, or says why it can't.
func boolOf(g given, k string) (val, set bool, why string) {
	v, line, ok := g.take(k)
	if !ok {
		return false, false, ""
	}
	if v.Kind != ruby.Bool {
		return false, false, fmt.Sprintf("gives %s something other than true or false at line %d", k, line)
	}
	return v.Bool, true, ""
}

// userStep converts a user resource for the user name.
func userStep(name string, actions []string, g given) (step, string) {
	act, none, why := accountActions("user", actions)
	switch {
	case why != "":
		return step{}, why
	case none:
		return step{}, ""
	case !accountName(name):
		return step{}, fmt.Sprintf("has the name %s"+badName, quote(name), "user")
	}
	st := step{block: "user", attrs: []attr{{k: "name", v: cty.StringVal(name)}}}
	if v, line, ok := g.take("uid"); ok {
		n, num, why := wholeID(v, "uid", line)
		switch {
		case why != "":
			return step{}, why
		case !num:
			return step{}, fmt.Sprintf("gives uid something other than a whole number at line %d", line)
		}
		st.attrs = append(st.attrs, attr{k: "uid", v: cty.NumberIntVal(n)})
	}
	if v, line, ok := g.take("gid"); ok {
		_, num, _ := wholeID(v, "gid", line)
		switch {
		case num:
			return step{}, fmt.Sprintf("gives gid a number at line %d, and a user step's group takes the group's name", line)
		case !plain(v) || !accountName(v.Str):
			return step{}, fmt.Sprintf("gives gid something other than a group's name at line %d", line)
		}
		st.attrs = append(st.attrs, attr{k: "group", v: cty.StringVal(v.Str)})
	}
	home := false
	for _, k := range []string{"home", "shell"} {
		v, line, ok := g.take(k)
		if !ok {
			continue
		}
		p, why := cleanPath(v, k, line)
		switch {
		case why != "":
		case passwdBreaking(p):
			why = fmt.Sprintf("gives %s a colon or a control character, such as a line break, at line %d, which a user step would write into /etc/passwd, where they split or break its fields", k, line)
		case !norm.NFC.IsNormalString(p):
			why = fmt.Sprintf("gives %s a path at line %d with %s", k, line, notNFC)
		}
		if why != "" {
			return step{}, why
		}
		home = home || k == "home"
		st.attrs = append(st.attrs, attr{k: k, v: cty.StringVal(p)})
	}
	// The comment is never quoted: it can hold anything.
	if v, line, ok := g.take("comment"); ok {
		switch {
		case !plain(v):
			return step{}, fmt.Sprintf("gives comment something other than plain text at line %d", line)
		case strings.ContainsRune(v.Str, 0):
			return step{}, fmt.Sprintf("gives comment a NUL byte at line %d", line)
		case passwdBreaking(v.Str):
			return step{}, fmt.Sprintf("gives comment a colon or a control character, such as a line break, at line %d, which a user step would write into /etc/passwd, where they split or break its fields", line)
		case !norm.NFC.IsNormalString(v.Str):
			return step{}, fmt.Sprintf("gives comment text at line %d with %s", line, notNFC)
		case convert.SecretValue.MatchString(v.Str):
			return step{}, fmt.Sprintf("gives comment text at line %d that looks like it holds a secret, and a user step's comment is in plans and state", line)
		}
		st.attrs = append(st.attrs, attr{k: "comment", v: cty.StringVal(v.Str)})
	}
	system, _, why := boolOf(g, "system")
	if why != "" {
		return step{}, why
	}
	if system {
		st.attrs = append(st.attrs, attr{k: "system", v: cty.True})
	}
	// Written either way: a user step's create_home defaults to true.
	manage, _, why := boolOf(g, "manage_home")
	if why != "" {
		return step{}, why
	}
	st.attrs = append(st.attrs, attr{k: "create_home", v: cty.BoolVal(manage)})
	if manage && home {
		// usermod_options in provider/user/linux.rb.
		st.notes = append(st.notes, "With manage_home true, Chef moves the home directory's files, with usermod -m, when home changes on a user that's already there; this step changes home and leaves the files where they were.")
	}
	// sensitive only keeps Chef's logs quiet, and the password never
	// reaches a plan or log here.
	if _, _, why := boolOf(g, "sensitive"); why != "" {
		return step{}, why
	}
	hash := ""
	// The password is never quoted, and lands only in password_hash_wo.
	if v, line, ok := g.take("password"); ok {
		switch {
		case !plain(v):
			return step{}, fmt.Sprintf("gives password something other than plain text at line %d", line)
		case strings.ContainsRune(v.Str, 0):
			return step{}, fmt.Sprintf("gives password a NUL byte at line %d", line)
		case !account.IsHash(v.Str):
			return step{}, fmt.Sprintf("gives password something other than a crypt hash at line %d, which Chef writes into /etc/shadow as it is; give the hash, as openssl passwd -6 prints it", line)
		}
		hash = v.Str
	}
	if len(act) == 2 {
		if act[1] == "unlock" && hash == "" {
			return step{}, "unlocks a user it gives no password: usermod -U refuses that with only a warning, so Cinc left the user locked and its run went on, where a user step stops with an error; give it a password, or drop :unlock"
		}
		st.attrs = append(st.attrs, attr{k: "locked", v: cty.BoolVal(act[1] == "lock")})
	}
	if hash != "" {
		st.attrs = append(st.attrs, attr{k: "password_hash_wo", v: cty.StringVal(hash)})
		st.notes = append(st.notes, "The password's crypt hash is in password_hash_wo, so it stays out of the plan and state, but it's still written here: move it into an ephemeral variable.")
		if len(act) == 1 {
			// compare_user in provider/user.rb compares the hash with the
			// whole shadow field, ! and all, and usermod -p replaces it.
			st.notes = append(st.notes, "Chef sets the password with usermod -p whenever it differs from the shadow field, and the ! that locks an account makes it differ, so Chef unlocks a locked account on every converge; this step keeps a lock it finds. Add locked = false if the account is meant to be unlocked.")
		}
	}
	return st, ""
}

// groupStep converts a group resource for the group name.
func groupStep(name string, actions []string, g given) (step, string) {
	_, none, why := accountActions("group", actions)
	switch {
	case why != "":
		return step{}, why
	case none:
		return step{}, ""
	case !accountName(name):
		return step{}, fmt.Sprintf("has the name %s"+badName, quote(name), "group")
	}
	for _, k := range []string{"members", "excluded_members"} {
		if _, line, ok := g.take(k); ok {
			return step{}, fmt.Sprintf("sets %s at line %d, and a group step has no member list: put the group in groups, with append = true, on each member's user step", k, line)
		}
	}
	st := step{block: "group", attrs: []attr{{k: "name", v: cty.StringVal(name)}}}
	if v, line, ok := g.take("gid"); ok {
		n, num, why := wholeID(v, "gid", line)
		switch {
		case why != "":
			return step{}, why
		case !num:
			return step{}, fmt.Sprintf("gives gid something other than a whole number at line %d", line)
		}
		st.attrs = append(st.attrs, attr{k: "gid", v: cty.NumberIntVal(n)})
	}
	system, _, why := boolOf(g, "system")
	if why != "" {
		return step{}, why
	}
	if system {
		st.attrs = append(st.attrs, attr{k: "system", v: cty.True})
	}
	appendOnly, _, why := boolOf(g, "append")
	if why != "" {
		return step{}, why
	}
	switch {
	case appendOnly:
	case privileged[name]:
		return step{}, "is a group Chef empties of members on every converge, and a group step can't, so anyone already in it would stay"
	default:
		st.notes = append(st.notes, "Chef sets the group's members to the resource's list on every converge, and this one lists none, so Chef takes every user out of the group, as Cinc did; this step leaves the members alone, so take out by hand any user who shouldn't be in it. That matters if the group grants privileges, such as through sudoers.")
	}
	return st, ""
}
