// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"strconv"
	"strings"

	"github.com/opentofu/opentofu/internal/conn3x/convert/puppet/pp"
)

// facts are the top-scope variables that hold what the host says.
var facts = map[string]bool{"facts": true, "trusted": true, "server_facts": true}

// settle is what v comes to as Puppet compiles the catalog, or why the
// converter can't say at convert time. A settled value is a literal, an
// array or hash of them, or a type such as a reference.
func (s *scope) settle(v pp.Value) (pp.Value, string) {
	switch v.Kind {
	case pp.String:
		if v.Items == nil {
			return v, ""
		}
		var b strings.Builder
		for _, p := range v.Items {
			if p.Kind == pp.String {
				b.WriteString(p.Str)
				continue
			}
			pv, why := s.settle(p)
			if why != "" {
				return v, why
			}
			t, ok := interpolated(pv)
			if !ok {
				return v, "interpolates a value that isn't text, a whole number or a boolean"
			}
			b.WriteString(t)
		}
		return pp.Value{Kind: pp.String, Line: v.Line, Str: b.String()}, ""
	case pp.Array, pp.Type:
		out := v
		out.Items = make([]pp.Value, len(v.Items))
		for i, it := range v.Items {
			sv, why := s.settle(it)
			if why != "" {
				return v, why
			}
			out.Items[i] = sv
		}
		return out, ""
	case pp.Hash:
		out := v
		out.Keys, out.Items = make([]pp.Value, len(v.Keys)), make([]pp.Value, len(v.Items))
		for i := range v.Keys {
			k, why := s.settle(v.Keys[i])
			if why != "" {
				return v, why
			}
			it, why := s.settle(v.Items[i])
			if why != "" {
				return v, why
			}
			out.Keys[i], out.Items[i] = k, it
		}
		return out, ""
	case pp.Var:
		val, why := s.lookup(v.Str)
		if why != "" {
			return v, why
		}
		for _, k := range v.Items {
			kv, why := s.settle(k)
			if why != "" {
				return v, why
			}
			if val, why = index(val, kv); why != "" {
				return v, "reads $" + v.Str + "[...], which " + why
			}
		}
		return val, ""
	case pp.Call:
		return v, "calls " + v.Str + ", which convert puppet -class doesn't read yet"
	case pp.Selector:
		subject, why := s.settle(*v.Of)
		if why != "" {
			return v, why
		}
		def := -1
		for i, k := range v.Keys {
			if k.Kind == pp.Default {
				def = i
				continue
			}
			ok, why := s.match(subject, k)
			if why != "" {
				return v, "is a selector whose case " + why
			}
			if ok {
				return s.settle(v.Items[i])
			}
		}
		if def < 0 {
			return v, "is a selector with no case that matches, which Puppet refuses"
		}
		return s.settle(v.Items[def])
	case pp.Op:
		return s.op(v)
	}
	return v, ""
}

func (s *scope) op(v pp.Value) (pp.Value, string) {
	b := func(x bool) pp.Value { return pp.Value{Kind: pp.Bool, Line: v.Line, Bool: x} }
	l, why := s.settle(v.Items[0])
	if why != "" {
		return v, why
	}
	switch v.Str {
	case "!":
		return b(!truthy(l)), ""
	case "and", "or":
		if truthy(l) == (v.Str == "or") {
			return b(v.Str == "or"), ""
		}
		r, why := s.settle(v.Items[1])
		if why != "" {
			return v, why
		}
		return b(truthy(r)), ""
	case "=~":
		return v, "matches a regex, which the converter doesn't evaluate yet"
	}
	r, why := s.settle(v.Items[1])
	if why != "" {
		return v, why
	}
	var ok bool
	switch v.Str {
	case "==", "!=":
		ok, why = equal(l, r)
		ok = ok == (v.Str == "==")
	case "in":
		ok, why = in(l, r)
	}
	if why != "" {
		return v, why
	}
	return b(ok), ""
}

// lookup reads the variable name, as Puppet finds it from this scope:
// here, or qualified in a class declared before.
func (s *scope) lookup(name string) (pp.Value, string) {
	if top, ok := strings.CutPrefix(name, "::"); ok {
		if facts[top] {
			return pp.Value{}, "reads $::" + top + ", which comes from the host, and convert puppet -class doesn't read facts yet"
		}
		return pp.Value{}, "reads the top-scope $::" + top + ", which may be a fact or set in site.pp, which convert puppet -class doesn't read"
	}
	if i := strings.LastIndex(name, "::"); i >= 0 {
		k := s.c.classes[name[:i]]
		if k == nil || k.scope == nil {
			return pp.Value{}, "reads $" + name + " from a class that isn't declared before it, which Puppet reads as undef"
		}
		return k.scope.local(name[i+2:], name)
	}
	if facts[name] {
		return pp.Value{}, "reads $" + name + ", which comes from the host, and convert puppet -class doesn't read facts yet"
	}
	return s.local(name, name)
}

func (s *scope) local(name, written string) (pp.Value, string) {
	if why := s.why[name]; why != "" {
		return pp.Value{}, "reads $" + written + ", which " + why
	}
	if v, ok := s.vars[name]; ok {
		if s.defaults[name] {
			s.c.usedDefaults = append(s.c.usedDefaults, s.class+"::"+name)
		}
		return v, ""
	}
	return pp.Value{}, "reads $" + written + ", which isn't set in " + s.class + "; it may be a fact or set in site.pp, which convert puppet -class doesn't read"
}

// index is v[k].
func index(v, k pp.Value) (pp.Value, string) {
	switch {
	case v.Kind == pp.Array && k.Kind == pp.Int:
		if k.Int >= 0 && k.Int < int64(len(v.Items)) {
			return v.Items[k.Int], ""
		}
		return pp.Value{Kind: pp.Undef}, ""
	case v.Kind == pp.Hash:
		for i, hk := range v.Keys {
			if same(hk, k) {
				return v.Items[i], ""
			}
		}
		return pp.Value{Kind: pp.Undef}, ""
	}
	return pp.Value{}, "the converter doesn't read from that value"
}

// same is whether two hash keys are the same key: exactly, unlike ==.
func same(a, b pp.Value) bool {
	switch {
	case a.Kind == pp.String && b.Kind == pp.String:
		return a.Str == b.Str
	case a.Kind == pp.Int && b.Kind == pp.Int:
		return a.Int == b.Int
	}
	return false
}

// interpolated is v as Puppet writes it into a string.
func interpolated(v pp.Value) (string, bool) {
	switch v.Kind {
	case pp.String:
		return v.Str, true
	case pp.Int:
		return strconv.FormatInt(v.Int, 10), true
	case pp.Bool:
		return strconv.FormatBool(v.Bool), true
	case pp.Undef:
		return "", true
	}
	return "", false
}

// truthy is Puppet's truth: everything but false and undef, even "".
func truthy(v pp.Value) bool {
	switch v.Kind {
	case pp.Undef:
		return false
	case pp.Bool:
		return v.Bool
	}
	return true
}

// equal is Puppet's ==, which compares text without regard to case, and
// numbers by value.
func equal(a, b pp.Value) (bool, string) {
	num := func(v pp.Value) (float64, bool) {
		switch v.Kind {
		case pp.Int:
			return float64(v.Int), true
		case pp.Float:
			return v.Float, true
		}
		return 0, false
	}
	if x, ok := num(a); ok {
		y, ok := num(b)
		return ok && x == y, ""
	}
	if a.Kind == pp.Hash || b.Kind == pp.Hash || a.Kind == pp.Regex || b.Kind == pp.Regex {
		return false, "compares a hash or a regex, which the converter doesn't yet"
	}
	if a.Kind != b.Kind {
		return false, ""
	}
	switch a.Kind {
	case pp.String:
		return strings.EqualFold(a.Str, b.Str), ""
	case pp.Bool:
		return a.Bool == b.Bool, ""
	case pp.Undef, pp.Default:
		return true, ""
	case pp.Type:
		if !strings.EqualFold(a.Str, b.Str) {
			return false, ""
		}
		fallthrough
	case pp.Array:
		if len(a.Items) != len(b.Items) {
			return false, ""
		}
		for i := range a.Items {
			if ok, why := equal(a.Items[i], b.Items[i]); !ok || why != "" {
				return false, why
			}
		}
		return true, ""
	}
	return false, "compares values the converter doesn't yet"
}

// in is Puppet's in: a substring, without regard to case; an item of an
// array; or a key of a hash.
func in(a, b pp.Value) (bool, string) {
	switch b.Kind {
	case pp.String:
		if a.Kind != pp.String {
			return false, "tests in with something other than text in text"
		}
		return strings.Contains(strings.ToLower(b.Str), strings.ToLower(a.Str)), ""
	case pp.Array, pp.Hash:
		items := b.Items
		if b.Kind == pp.Hash {
			items = b.Keys
		}
		for _, it := range items {
			ok, why := equal(a, it)
			if why != "" || ok {
				return ok, why
			}
		}
		return false, ""
	}
	return false, "tests in with something the converter doesn't yet"
}
