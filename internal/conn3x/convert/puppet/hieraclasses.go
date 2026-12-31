// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"slices"
	"strings"

	"github.com/opentofu/opentofu/internal/conn3x/convert/puppet/pp"
)

// What ctlhiera.openvox.json records of how Hiera classifies a node, on
// OpenVox 9.5.0: lookup(key, type, merge, default).include, include of
// such a lookup(), each over one that includes each item, and
// hiera_include(key) declare the classes Hiera gives the certname, where
// the statement stands among the node's own includes. first takes the
// highest level's value, unique every level's from the highest down with
// repeats dropped, and deep every level's from the lowest up; hash
// refuses lists. Without a merge, lookup_options' applies, else first,
// but hiera_include always merges unique. A value of one name is that
// class. With no value, lookup takes the default, and without one Puppet
// refuses the catalog, as it does for undef as the type.

// classLookup is a classification from Hiera.
type classLookup struct {
	key    string
	merge  string // first, unique or deep, or "" for lookup_options' or first
	def    []string
	hasDef bool
	list   bool // the type is Array, which one name isn't
}

// readClassLookup reads v, what an include declares, as a classification,
// or says why it can't; it's nil and "" when v isn't a lookup() or
// hiera_include.
func readClassLookup(v pp.Value) (*classLookup, string) {
	if v.Kind != pp.Call || v.Str != "lookup" && v.Str != "hiera_include" {
		return nil, ""
	}
	args := v.Items
	text := func(a pp.Value) bool { return a.Kind == pp.String && a.Items == nil }
	switch {
	case len(args) == 0 || !text(args[0]):
		return nil, "looks up classes in Hiera by a key it computes, or with no key"
	case v.Str == "hiera_include" && len(args) > 1:
		return nil, "calls hiera_include with a default, which the converter doesn't read"
	case v.Str == "hiera_include":
		return &classLookup{key: args[0].Str, merge: "unique"}, ""
	case len(args) > 4:
		return nil, "calls lookup with more than 4 arguments, which Puppet refuses"
	}
	cl := &classLookup{key: args[0].Str}
	if len(args) > 1 {
		switch t := args[1]; {
		case t.Kind == pp.Type && t.Str == "Array" && t.Items == nil,
			t.Kind == pp.Type && t.Str == "Array" && len(t.Items) == 1 && t.Items[0].Kind == pp.Type && t.Items[0].Str == "String" && t.Items[0].Items == nil:
			cl.list = true
		case t.Kind == pp.Undef:
			return nil, "calls lookup with undef as the data type, which Puppet refuses, as ctlhiera.openvox.json records"
		default:
			return nil, "looks up classes in Hiera as a data type other than Array or Array[String], or with an options hash, which the converter doesn't read"
		}
	}
	if len(args) > 2 {
		switch m := args[2]; {
		case m.Kind == pp.Undef:
		case text(m) && (m.Str == "first" || m.Str == "unique" || m.Str == "deep"):
			cl.merge = m.Str
		case text(m) && m.Str == "hash":
			return nil, "merges the classes by hash, which Puppet refuses for a list, as ctlhiera.openvox.json records"
		default:
			return nil, "merges the classes in a way other than first, unique or deep, which the converter doesn't read"
		}
	}
	if len(args) > 3 {
		names, ok := plainNames(args[3:])
		if !ok {
			return nil, "looks up classes in Hiera with a default that isn't text or a list of it"
		}
		cl.def, cl.hasDef = names, true
	}
	return cl, ""
}

// eachLookup reads $l.each |$c| { include $c } over a lookup() as the
// classification it is, or says it isn't one.
func eachLookup(s *pp.Stmt) (*classLookup, string, bool) {
	if s.Kind != pp.Each || len(s.Params) != 1 || s.Params[0].Type != nil || len(s.Body) != 1 {
		return nil, "", false
	}
	b := &s.Body[0]
	if b.Kind != pp.Include || b.Name == "fail" || len(b.Args) != 1 || b.Args[0].Kind != pp.Var || b.Args[0].Str != s.Params[0].Name || b.Args[0].Items != nil {
		return nil, "", false
	}
	cl, why := readClassLookup(s.Value)
	return cl, why, cl != nil || why != ""
}

// hostClasses are the classes Hiera's lookup cl gives the host cert, ""
// when the hosts aren't known, with its facts, or why the converter can't
// say. refuses is set when Puppet refuses the host's catalog.
func (h *hiera) hostClasses(cl *classLookup, cert string, facts map[string]any) (names []string, why string, refuses bool) {
	as := "gets its classes from Hiera's " + cl.key + ", which "
	switch {
	case h == nil:
		return nil, "gets its classes from Hiera, and the control repo has no hiera.yaml for the converter to read", false
	case h.left[cl.key] != "":
		return nil, as + h.left[cl.key], false
	case h.gap() != "":
		return nil, as + h.gap(), false
	}
	in := func(sets []setAt, line string) bool {
		return slices.ContainsFunc(sets, func(a setAt) bool { return h.layerOf[a.file] == line })
	}
	at := func(sets []setAt, p string) (any, bool) {
		i := slices.IndexFunc(sets, func(a setAt) bool { return a.file == p })
		if i < 0 {
			return nil, false
		}
		return sets[i].val, true
	}
	sets, opts := h.keys[cl.key], h.mergeAt[cl.key]
	var vals []any
	merge := cl.merge
	for _, line := range h.lines {
		if !in(sets, line) && !in(opts, line) {
			continue
		}
		p, ok := fillLine(line, cert, facts)
		if !ok {
			what := "the certname of each host, which -inventory names"
			if cert != "" {
				what = "a fact of the host, which -facts gives"
			}
			return nil, as + "the level " + line + " sets by " + what, false
		}
		if o, ok := at(opts, p); ok && merge == "" {
			merge, _ = o.(string)
		}
		if v, ok := at(sets, p); ok {
			vals = append(vals, v)
			if cl.merge == "first" {
				break // what lower levels set doesn't matter
			}
		}
	}
	if len(vals) == 0 {
		if !cl.hasDef {
			return nil, as + "no level sets for it, and lookup has no default, so Puppet refuses its catalog", true
		}
		return cl.def, "", false
	}
	switch merge {
	case "", "first":
		vals = vals[:1]
	case "deep":
		slices.Reverse(vals)
	case "unique":
	default:
		// Only first, unique, hash and deep are kept, and hash refuses a list.
		return nil, as + "lookup_options merge by hash, which Puppet refuses for a list", true
	}
	for _, v := range vals {
		switch x := v.(type) {
		case string:
			// As ctlhiera.openvox.json records for typed1 and single1: a
			// unique merge makes one name a list.
			switch {
			case cl.list && len(vals) == 1 && merge == "deep":
				return nil, as + "is one name, where the lookup asks for an Array, and the converter doesn't know whether a deep merge makes it one", false
			case cl.list && len(vals) == 1 && merge != "unique":
				return nil, as + "is one name, where the lookup asks for an Array, so Puppet refuses its catalog", true
			}
			names = append(names, x)
		case []any:
			for _, e := range x {
				t, ok := e.(string)
				if !ok {
					return nil, as + "holds something other than class names", true
				}
				names = append(names, t)
			}
		default:
			return nil, as + "is neither a class name nor a list of them", true
		}
	}
	// The node's includes drop repeats, as Puppet declares a class once.
	return names, "", false
}

// declsOf are the classes an include's args declare, by name or from
// Hiera, or why the converter can't say.
func declsOf(args []pp.Value, file string, line int) ([]decl, string) {
	var out []decl
	for _, a := range args {
		cl, why := readClassLookup(a)
		switch {
		case why != "":
			return nil, why
		case cl != nil:
			out = append(out, decl{hiera: cl, file: file, line: line})
			continue
		}
		names, ok := plainNames([]pp.Value{a})
		if !ok {
			return nil, "names classes by a variable or an expression"
		}
		for _, n := range names {
			out = append(out, decl{name: n, file: file, line: line})
		}
	}
	return out, ""
}

// noteHiera notes once that Hiera's key gave targets their classes.
func (r *ctlRepo) noteHiera(key string) {
	if !slices.Contains(r.hieraKeys, key) {
		r.hieraKeys = append(r.hieraKeys, key)
		r.add(false, "Hiera key "+key, "hiera.yaml", 0, "gave each node its classes when the control repo was converted, from the Hiera levels its certname and facts pick; convert again when the data or a host's facts change, or a host joins")
	}
}

// expand is ds with each lookup from Hiera replaced by the classes it gives
// cert, with its facts, or why the converter can't say.
func (r *ctlRepo) expand(ds []decl, cert string, facts map[string]any) ([]decl, string) {
	var out []decl
	for _, d := range ds {
		if d.hiera == nil {
			out = append(out, d)
			continue
		}
		names, why, refuses := r.hiera.hostClasses(d.hiera, cert, facts)
		if why != "" {
			if refuses && !strings.HasSuffix(why, "catalog") {
				why += ", so Puppet refuses its catalog"
			}
			return nil, why
		}
		r.noteHiera(d.hiera.key)
		for _, n := range names {
			out = append(out, decl{name: n, file: d.file, line: d.line})
		}
	}
	return out, ""
}
