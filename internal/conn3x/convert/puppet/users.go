// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"slices"
	"strconv"
	"strings"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/conn3x/convert/puppet/pp"
	"github.com/opentofu/opentofu/internal/conn3x/modules/account"
)

// What OpenVox 9.5.0 did with the users fixture, in
// testdata/users.openvox.json and users-rpm.openvox.json, is behind each
// choice here that says what Puppet does:
//
//   - managehome defaults to false: a new user gets no home directory.
//   - membership minimum, the default, adds the user to its groups and
//     leaves the others it's in; inclusive takes it out of the others.
//   - a user or group with no ensure is created all the same.
//   - managehome true doesn't move the home directory when home changes,
//     as a user step doesn't.
//   - uid and gid given as text of digits are those numbers.
//   - password is written into /etc/shadow as it's given, a crypt hash.

// passwordNote is the note on a user with a password, which is never
// read, so it can't reach the circuit or the report.
const passwordNote = "Set password_hash_wo from an ephemeral variable holding the resource's password, which is a crypt hash. It isn't copied here."

// user converts a user resource into a user step.
func (c *catalog) user(r *resource) (string, []attr, string) {
	switch e, _, why := text(r, "ensure"); {
	case why != "":
		return "", nil, why
	case e == "absent":
		return "", nil, "has ensure => absent, and a user step has no state that removes one: on_remove = \"delete\" removes it only when the step itself goes"
	case e != "" && e != "present":
		return "", nil, "has ensure => " + e + ", which the converter doesn't convert"
	}
	if why := other(r, "ensure", "name", "uid", "gid", "groups", "membership", "home", "shell", "comment", "system", "managehome", "password"); why != "" {
		return "", nil, why
	}
	spec := account.UserSpec{Name: r.title}
	if n, ok, why := str(r, "name"); why != "" {
		return "", nil, why
	} else if ok {
		spec.Name = n
	}
	attrs := []attr{{k: "name", v: cty.StringVal(spec.Name)}}
	if n, ok, why := wholeID(r, "uid"); why != "" {
		return "", nil, why
	} else if ok {
		attrs = append(attrs, attr{k: "uid", v: cty.NumberIntVal(n)})
	} else if _, set := r.attrs["uid"]; set {
		return "", nil, "gives uid something other than a whole number"
	}
	if _, ok, _ := wholeID(r, "gid"); ok {
		return "", nil, "gives gid a number, and a user step's group takes the group's name"
	}
	if g, ok, why := str(r, "gid"); why != "" {
		return "", nil, why
	} else if ok {
		spec.Group = &g
		attrs = append(attrs, attr{k: "group", v: cty.StringVal(g)})
	}
	groups, hasGroups, why := names(r, "groups")
	if why != "" {
		return "", nil, why
	}
	m, hasM, why := text(r, "membership")
	switch {
	case why != "":
		return "", nil, why
	case hasM && m != "minimum" && m != "inclusive":
		return "", nil, "has membership => " + m + ", which the converter doesn't convert"
	}
	if hasGroups {
		spec.Groups = &groups
		vals := make([]cty.Value, len(groups))
		for i, g := range groups {
			vals[i] = cty.StringVal(g)
		}
		attrs = append(attrs, attr{k: "groups", v: cty.ListVal(vals)})
		if m != "inclusive" {
			attrs = append(attrs, attr{k: "append", v: cty.True})
		}
	}
	for _, k := range []string{"home", "shell", "comment"} {
		v, ok, why := str(r, k)
		switch {
		case why != "":
			return "", nil, why
		case ok && (strings.ContainsAny(v, ":\u0085\u2028\u2029") || controls(v, "")):
			return "", nil, "gives " + k + " a colon, a control character or a line or paragraph separator, such as a line break, which a user step would write into /etc/passwd, where they split or break its fields"
		case ok:
			switch k {
			case "home":
				spec.Home = &v
			case "shell":
				spec.Shell = &v
			default:
				spec.Comment = &v
			}
			attrs = append(attrs, attr{k: k, v: cty.StringVal(v)})
		}
	}
	if err := spec.Validate(); err != nil {
		return "", nil, "would make a user step that conn3x validate refuses: " + err.Error()
	}
	system, why := trueFalse(r, "system")
	if why != "" {
		return "", nil, why
	}
	if system {
		attrs = append(attrs, attr{k: "system", v: cty.True})
	}
	// Written either way: Puppet's managehome defaults to false, and a user
	// step's create_home to true.
	home, why := trueFalse(r, "managehome")
	if why != "" {
		return "", nil, why
	}
	attrs = append(attrs, attr{k: "create_home", v: cty.BoolVal(home)})
	if _, ok := r.attrs["password"]; ok {
		r.notes = append(r.notes, passwordNote)
	}
	return "user", attrs, ""
}

// group converts a group resource into a group step.
func (c *catalog) group(r *resource) (string, []attr, string) {
	switch e, _, why := text(r, "ensure"); {
	case why != "":
		return "", nil, why
	case e == "absent":
		return "", nil, "has ensure => absent, and a group step has no state that removes one: on_remove = \"delete\" removes it only when the step itself goes"
	case e != "" && e != "present":
		return "", nil, "has ensure => " + e + ", which the converter doesn't convert"
	}
	for _, k := range []string{"members", "auth_membership"} {
		if _, ok := r.attrs[k]; ok {
			return "", nil, "sets " + k + ", and a group step has no member list: put the group in groups on each member's user step"
		}
	}
	if why := other(r, "ensure", "name", "gid", "system"); why != "" {
		return "", nil, why
	}
	spec := account.GroupSpec{Name: r.title}
	if n, ok, why := str(r, "name"); why != "" {
		return "", nil, why
	} else if ok {
		spec.Name = n
	}
	if err := spec.Validate(); err != nil {
		return "", nil, "would make a group step that conn3x validate refuses: " + err.Error()
	}
	attrs := []attr{{k: "name", v: cty.StringVal(spec.Name)}}
	if n, ok, why := wholeID(r, "gid"); why != "" {
		return "", nil, why
	} else if ok {
		attrs = append(attrs, attr{k: "gid", v: cty.NumberIntVal(n)})
	} else if _, set := r.attrs["gid"]; set {
		return "", nil, "gives gid something other than a whole number"
	}
	system, why := trueFalse(r, "system")
	if why != "" {
		return "", nil, why
	}
	if system {
		attrs = append(attrs, attr{k: "system", v: cty.True})
	}
	return "group", attrs, ""
}

// wholeID is attribute k of r as a uid or gid, a number or text of
// digits, as OpenVox takes both; ok is whether it's one, and why says
// why one isn't one a host takes.
func wholeID(r *resource, k string) (n int64, ok bool, why string) {
	v, set := r.attrs[k]
	var err error
	switch {
	case !set:
		return 0, false, ""
	case v.Kind == pp.Int:
		n = v.Int
	case v.Kind == pp.String && digits(v.Str) && (len(v.Str) == 1 || v.Str[0] != '0'):
		n, err = strconv.ParseInt(v.Str, 10, 64)
	case v.Kind == pp.String && digits(v.Str):
		return 0, true, "gives " + k + " as text with a leading 0, which the converter doesn't read as a number either way; give it as a number"
	default:
		return 0, false, ""
	}
	if err != nil || n < 0 || n > 4294967294 {
		return 0, true, "gives " + k + " a number that isn't one a host takes, from 0 to 4294967294"
	}
	return n, true, ""
}

func digits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

// names is attribute k of r as a list of names, from one or an array of
// them.
func names(r *resource, k string) ([]string, bool, string) {
	v, ok := r.attrs[k]
	if !ok {
		return nil, false, ""
	}
	items := []pp.Value{v}
	if v.Kind == pp.Array {
		items = v.Items
	}
	var out []string
	for _, it := range items {
		if it.Kind != pp.String || it.Str == "" {
			return nil, false, "gives " + k + " something other than group names"
		}
		if !slices.Contains(out, it.Str) {
			out = append(out, it.Str)
		}
	}
	if len(out) == 0 {
		return nil, false, "sets " + k + " to an empty list, which the converter doesn't convert"
	}
	return out, true, ""
}

// trueFalse is attribute k of r as true or false, unset being false.
func trueFalse(r *resource, k string) (bool, string) {
	v, ok, why := text(r, k)
	switch {
	case why != "":
		return false, why
	case ok && v != "true" && v != "false":
		return false, "gives " + k + " something other than true or false"
	}
	return v == "true", ""
}
