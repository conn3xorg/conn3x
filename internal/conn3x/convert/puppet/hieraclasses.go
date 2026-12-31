// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"slices"
	"strings"

	"github.com/opentofu/opentofu/internal/conn3x/convert/puppet/pp"
)

// What ctlhiera.openvox.json and ctlhiera2.openvox.json record of how
// Hiera classifies a node, on OpenVox 9.5.0: lookup(key, type, merge,
// default).include, include of such a lookup(), each over one that
// includes each item, and hiera_include(key) declare the classes Hiera
// gives the certname, where the statement stands among the node's own
// includes. first takes the highest level's value; unique every level's
// from the highest down, lists flattened, repeats dropped; deep folds from
// the lowest level up, a list onto a list appending what it lacks, and
// anything else taking the higher level's; hash takes a value only one
// level sets, and refuses lists from two. Without a merge, lookup_options'
// applies, else first, but hiera_include always merges unique. A nested
// list flattens, and one name is that class, unless the type is Array,
// which refuses it, as each does, which walks its characters. With no
// value, lookup takes the default, which an Array type refuses unless
// it's a list, and without one Puppet refuses the catalog. undef as the
// type or the merge refuses the catalog with fewer than 4 arguments.

// classLookup is a classification from Hiera.
type classLookup struct {
	key    string
	dig    []string // the keys and indexes a dotted key reads into the value
	merge  string   // first, unique, deep or hash, or "" for lookup_options' or first
	def    pp.Value
	hasDef bool
	list   bool // the type is Array or Array[String]
	strict bool // the type is Array[String]
	each   bool // each walks the value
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
	case len(args) > 4:
		return nil, "calls lookup with more than 4 arguments, which Puppet refuses"
	}
	cl := &classLookup{}
	if k := args[0].Str; len(k) > 1 && strings.HasPrefix(k, `"`) && strings.HasSuffix(k, `"`) && !strings.Contains(k[1:len(k)-1], `"`) {
		// Quoted whole, the key isn't split at its dots.
		cl.key = k[1 : len(k)-1]
	} else {
		var why string
		if cl.key, cl.dig, why = splitKey(k); why != "" {
			return nil, "looks up classes in Hiera as " + k + ", which " + why
		}
	}
	if v.Str == "hiera_include" {
		cl.merge = "unique"
		return cl, ""
	}
	undef := "calls lookup with undef as the data type or the merge and fewer than 4 arguments, which Puppet refuses, as ctlhiera2.openvox.json records"
	if len(args) > 1 {
		switch t := args[1]; {
		case t.Kind == pp.Type && t.Str == "Array" && t.Items == nil:
			cl.list = true
		case t.Kind == pp.Type && t.Str == "Array" && len(t.Items) == 1 && t.Items[0].Kind == pp.Type && t.Items[0].Str == "String" && t.Items[0].Items == nil:
			cl.list, cl.strict = true, true
		case t.Kind == pp.Undef && len(args) < 4:
			return nil, undef
		case t.Kind == pp.Undef:
		default:
			return nil, "looks up classes in Hiera as a data type other than Array or Array[String], or with an options hash, which the converter doesn't read"
		}
	}
	if len(args) > 2 {
		switch m := args[2]; {
		case m.Kind == pp.Undef && len(args) < 4:
			return nil, undef
		case m.Kind == pp.Undef:
		case text(m) && (m.Str == "first" || m.Str == "unique" || m.Str == "deep" || m.Str == "hash"):
			cl.merge = m.Str
		default:
			return nil, "merges the classes in a way other than first, unique, deep or hash, which the converter doesn't read"
		}
	}
	if len(args) > 3 {
		if _, ok := plainNames(args[3:]); !ok && args[3].Kind != pp.Undef {
			return nil, "looks up classes in Hiera with a default that isn't text, a list of it or undef"
		}
		cl.def, cl.hasDef = args[3], true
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
	if cl != nil {
		cl.each = true
	}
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
	at := func(sets []setAt, p string) (any, bool) {
		i := slices.IndexFunc(sets, func(a setAt) bool { return a.file == p })
		if i < 0 {
			return nil, false
		}
		return sets[i].val, true
	}
	sets, opts := h.keys[cl.key], h.mergeAt[cl.key]
	if h.hostWhy[cl.key] != "" {
		// Only the host's lookup fills it.
		// The data as written: filled values are filled once already.
		sets = append(slices.Clone(h.plain[cl.key]), h.raw[cl.key]...)
	}
	var vals []any
	merge := cl.merge
	for _, line := range h.lines {
		ps, ok, why := h.linePaths(line, cert, facts)
		if why != "" {
			return nil, as + why, false
		}
		if !ok && h.mapped(line) {
			// Without the host's items, a mapped level may name any file.
			return nil, as + "is read past a mapped level, whose items may name any data file; -facts says what each host's name", false
		}
		if !ok {
			// A file sets the key that this level may name for the host.
			re := linePattern(line)
			if slices.ContainsFunc(append(slices.Clone(sets), opts...), func(a setAt) bool { return re.MatchString(a.file) }) {
				what := "the certname of each host, which -inventory names"
				if cert != "" {
					what = "a fact of the host, which -facts gives"
				}
				return nil, as + "the level " + line + " sets by " + what, false
			}
			continue
		}
		for _, p := range ps {
			if o, ok := at(opts, p); ok && merge == "" {
				merge, _ = o.(string)
			}
			if v, ok := at(sets, p); ok {
				if h.hostWhy[cl.key] != "" && interpolates(v) {
					var why string
					var refuses bool
					if v, why, refuses = h.fillKey(cl.key, v, h.ctxFor(false, cert, facts)); why != "" {
						return nil, as + why, refuses
					}
				}
				vals = append(vals, v)
			}
		}
		if cl.merge == "first" && len(vals) > 0 {
			break // what lower levels set doesn't matter
		}
	}

	if merge == "" {
		merge = "first"
	}
	if len(cl.dig) > 0 && merge != "first" {
		return nil, as + "is a dotted key merged by " + merge + ", which the converter doesn't dig into", false
	}
	var v any
	switch {
	case len(vals) == 0 && !cl.hasDef:
		return nil, as + "no level sets for it, and lookup has no default, so Puppet refuses its catalog", true
	case len(vals) == 0:
		if cl.list && cl.def.Kind != pp.Array {
			return nil, as + "no level sets for it, and lookup's default isn't the Array its type asks for, so Puppet refuses its catalog", true
		}
		if cl.def.Kind == pp.Undef {
			return nil, as + "no level sets for it, and lookup's default is undef, which the converter doesn't declare", false
		}
		if cl.def.Kind == pp.String && cl.def.Items == nil {
			v = cl.def.Str // one name, so the checks below see it as Puppet does
			break
		}
		v, _ = plainNames([]pp.Value{cl.def})
		vs := []any{}
		for _, n := range v.([]string) {
			vs = append(vs, n)
		}
		v = vs
	case merge == "first":
		v = vals[0]
		if len(cl.dig) > 0 {
			var found bool
			var why string
			if v, found, why = digValue(v, cl.dig); why != "" {
				return nil, as + why, false
			} else if !found {
				return nil, as + "has nothing at " + strings.Join(cl.dig, ".") + ", which the converter doesn't look for at lower levels", false
			}
		}
	case merge == "unique":
		var all []any
		for _, x := range vals {
			all = append(all, flatten(x)...)
		}
		v = all
	case merge == "deep":
		// Puppet folds from the highest level down: a lower list goes in
		// front of a list above it, and anything else leaves what's above.
		v = vals[0]
		for _, lower := range vals[1:] {
			hi, ok1 := v.([]any)
			lo, ok2 := lower.([]any)
			if ok1 && ok2 {
				v = append(slices.Clone(lo), hi...)
			}
		}
	case merge == "hash" && len(vals) > 1:
		return nil, as + "is merged by hash from two levels, which Puppet refuses for a list", true
	case merge == "hash":
		v = vals[0]
	default:
		return nil, as + "lookup_options merge by " + merge + ", which the converter doesn't read", false
	}
	switch x := v.(type) {
	case string:
		switch {
		case cl.list:
			return nil, as + "is one name, where the lookup asks for an Array, so Puppet refuses its catalog", true
		case cl.each && len(x) > 1:
			return nil, as + "is one name, whose characters each walks, so Puppet refuses its catalog", true
		}
		return []string{x}, "", false
	case []any:
		for _, e := range x {
			if _, ok := e.(string); cl.strict && !ok {
				return nil, as + "holds something other than text, where the lookup asks for Array[String], so Puppet refuses its catalog", true
			}
		}
		for _, e := range flatten(x) {
			t, ok := e.(string)
			if !ok {
				return nil, as + "holds something other than class names, so Puppet refuses its catalog", true
			}
			names = append(names, t)
		}
		// The node's includes drop repeats, as Puppet declares a class once.
		return names, "", false
	}
	return nil, as + "is neither a class name nor a list of them, so Puppet refuses its catalog", true
}

// flatten is v as a list of what isn't a list, nested lists opened in
// order.
func flatten(v any) []any {
	l, ok := v.([]any)
	if !ok {
		return []any{v}
	}
	var out []any
	for _, e := range l {
		out = append(out, flatten(e)...)
	}
	return out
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
