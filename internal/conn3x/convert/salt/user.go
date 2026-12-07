// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package salt

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/zclconf/go-cty/cty"
	"gopkg.in/yaml.v3"

	"github.com/opentofu/opentofu/internal/conn3x/modules/account"
)

// What user.present and group.present are read from in Salt 3008.6's
// salt/states/user.py and group.py. Any other argument stays for review.
var (
	userArgs = set("uid", "gid", "groups", "remove_groups", "home", "createhome", "shell", "system", "fullname",
		"password", "hash_password", "enforce_password", "expire", "allow_uid_change", "allow_gid_change")
	groupArgs = set("gid", "system", "members", "addusers", "delusers")
)

// wholeNumber reads an int as Salt's YAML does, or says why not.
func wholeNumber(d *decl, k string) (int64, bool, string) {
	n := d.get(k)
	if null(n) {
		return 0, false, ""
	}
	i, err := strconv.ParseInt(n.Value, 10, 64)
	if n.Kind != yaml.ScalarNode || n.Tag != "!!int" || err != nil {
		return 0, false, fmt.Sprintf("sets %s to %s, which isn't a whole number Salt's YAML reads as one", k, n.Value)
	}
	return i, true, ""
}

// userState translates user.present into a user step. Salt's useradd
// module and the step both run useradd and usermod, so what's left to
// check is which arguments each passes.
func userState(d *decl, s *step, name string) string {
	str1 := func(k, to string) (string, string) {
		n := d.get(k)
		if null(n) {
			return "", ""
		}
		v, ok := text1(n)
		if !ok || v == "" {
			return "", fmt.Sprintf("sets %s to %s, which isn't text Salt's YAML reads as text; quote it", k, n.Value)
		}
		if to != "" {
			s.attrs = append(s.attrs, [2]any{to, cty.StringVal(v)})
		}
		return v, ""
	}
	uid, ok, why := wholeNumber(d, "uid")
	if why != "" {
		return why
	}
	if ok {
		s.attrs = append(s.attrs, [2]any{"uid", cty.NumberIntVal(uid)})
	}
	if n := d.get("gid"); !null(n) && n.Tag == "!!int" {
		return "sets gid to a number, and a user step's group takes the group's name"
	}
	gid, why := str1("gid", "group")
	if why != "" {
		return why
	}
	for _, c := range []struct{ k, set, arg, cmd string }{{"allow_uid_change", "uid", "uid", "-u"}, {"allow_gid_change", "gid", "group", "-g"}} {
		allow, why := flag(d, c.k, false)
		if why != "" {
			return why
		}
		if !allow && !null(d.get(c.set)) {
			s.notes = append(s.notes, fmt.Sprintf("Salt fails rather than change the %s of a user that already has another (%s: False); this step changes it with usermod %s.", c.set, c.k, c.cmd))
		}
	}
	if n := d.get("groups"); !null(n) {
		if n.Kind != yaml.SequenceNode {
			return "sets groups to something other than a list of them"
		}
		var vals []cty.Value
		for _, g := range n.Content {
			v, ok := text1(g)
			switch {
			case !ok:
				return "has a groups entry Salt's YAML reads as something other than text; quote it"
			case v == name || v == gid:
				// Salt drops the primary group before comparing; a step
				// would keep asking to add it.
				return fmt.Sprintf("lists %s in groups, which Salt leaves out as the user's own group, and a user step keeps planning to add", v)
			}
			vals = append(vals, cty.StringVal(v))
		}
		if len(vals) == 0 {
			return "sets groups to an empty list, which takes the user out of every group; the converter doesn't write an empty groups yet"
		}
		s.attrs = append(s.attrs, [2]any{"groups", cty.ListVal(vals)})
		// _changes in user.py: remove_groups False adds the user's current
		// groups to the ones wanted, and chgroups runs usermod -a -G.
		remove, why := flag(d, "remove_groups", true)
		if why != "" {
			return why
		}
		if !remove {
			s.attrs = append(s.attrs, [2]any{"append", cty.True})
		}
	}
	for _, k := range [][2]string{{"home", "home"}, {"shell", "shell"}} {
		if _, why := str1(k[0], k[1]); why != "" {
			return why
		}
	}
	// useradd.add passes -m, or -M with createhome: False.
	home, why := flag(d, "createhome", true)
	switch {
	case why != "":
		return why
	case !home:
		s.attrs = append(s.attrs, [2]any{"create_home", cty.False})
	default:
		s.notes = append(s.notes, "Salt also creates the home directory of a user that's already there without one, mode 0755; this step creates it only with the user.")
	}
	system, why := flag(d, "system", false)
	if why != "" {
		return why
	}
	if system {
		s.attrs = append(s.attrs, [2]any{"system", cty.True})
	}
	// Salt's fullname is the first of the comment field's commas, which
	// _update_gecos sets alone.
	full, why := str1("fullname", "")
	switch {
	case why != "":
		return why
	case strings.Contains(full, ","):
		return "sets fullname with a comma, which Salt refuses"
	case full != "":
		s.attrs = append(s.attrs, [2]any{"comment", cty.StringVal(full)})
		s.notes = append(s.notes, "Salt sets only the full name, before the first comma of the comment field, and keeps a room or phone after it; this step sets the whole field.")
	}
	// shadow.set_expire runs chage -E with days since 1970; -1 is none, and
	// present skips 0.
	days, ok, why := wholeNumber(d, "expire")
	switch {
	case why != "":
		return why
	case !ok || days == 0:
	case days == -1:
		s.attrs = append(s.attrs, [2]any{"expires", cty.StringVal("")})
	case days < 0:
		return fmt.Sprintf("sets expire to %d, which chage refuses", days)
	default:
		s.attrs = append(s.attrs, [2]any{"expires", cty.StringVal(time.Unix(days*86400, 0).UTC().Format(time.DateOnly))})
	}
	return userPassword(d, s)
}

// userPassword writes the note for a password, which is never copied: the
// step takes it only write-only, from a variable. Nothing here may put the
// value in a reason or a note.
func userPassword(d *decl, s *step) string {
	n := d.get("password")
	if null(n) {
		return ""
	}
	hash, why := flag(d, "hash_password", false)
	if why != "" {
		return why
	}
	enforce, why := flag(d, "enforce_password", true)
	if why != "" {
		return why
	}
	pw, ok := text1(n)
	switch {
	case !ok || pw == "":
		return "sets password to something Salt's YAML doesn't read as text"
	case !hash && !account.IsHash(pw):
		// shadow.set_password writes whatever it's given into /etc/shadow.
		return "sets password to something that isn't a crypt hash, which Salt writes into /etc/shadow as it is; add hash_password: True if it's the password itself"
	}
	note := "Set password_hash_wo from a sensitive variable holding the state's password, which is a crypt hash. It isn't copied here."
	if hash {
		// gen_password in salt/modules/linux_shadow.py defaults to sha512.
		note = "Set password_wo from a sensitive variable holding the state's password, which Salt hashes (hash_password: True) with SHA-512, as this step does. It isn't copied here. Salt keeps the salt and kind of a hash the user already has; this step makes a new $6$ hash."
	}
	if !enforce {
		note += " Add password_on_create = true, as the state had enforce_password: False. Salt also sets the password of a user that's already there with none; this step sets it only on a user it creates."
	}
	s.notes = append(s.notes, note)
	return ""
}

// groupState translates group.present into a group step.
func groupState(d *decl, s *step) string {
	for _, k := range []string{"members", "addusers", "delusers"} {
		if d.get(k) != nil {
			return fmt.Sprintf("sets %s, and a group step has no members: put the group in groups on each user's step", k)
		}
	}
	gid, ok, why := wholeNumber(d, "gid")
	switch {
	case why != "":
		return why
	case ok && gid == 0:
		// present checks that no group has the gid before groupadd, which
		// then gets no -g; _changes skips a gid of 0.
		return "sets gid to 0, which root's group has, so Salt fails to create the group and leaves one that's there as it is"
	}
	if ok {
		s.attrs = append(s.attrs, [2]any{"gid", cty.NumberIntVal(gid)})
	}
	system, why := flag(d, "system", false)
	if why != "" {
		return why
	}
	if system {
		s.attrs = append(s.attrs, [2]any{"system", cty.True})
	}
	return ""
}

// accountGone is the reason user.absent and group.absent stay for review.
func accountGone(mod string) string {
	return fmt.Sprintf("is %s.absent, and a %s step has no state that removes one: on_remove = \"delete\" removes it only when the step itself goes", mod, mod)
}
