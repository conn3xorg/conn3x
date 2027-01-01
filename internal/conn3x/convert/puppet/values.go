// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"strconv"
	"strings"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"github.com/opentofu/opentofu/internal/conn3x/convert/puppet/pp"
)

// facts are the top-scope variables that hold what the host says.
var facts = map[string]bool{"facts": true, "trusted": true, "server_facts": true}

const (
	// maxText is the longest text a value may settle to, and maxItems the
	// most values an array or hash may hold, nested ones counted: past
	// them, values doubled in a loop of assignments would take the
	// machine's memory.
	maxText  = 1 << 20
	maxItems = 100_000
)

// size is how many values v holds, itself included. A settled array,
// hash or type keeps it in Int, which they don't otherwise use.
func size(v pp.Value) int64 {
	switch v.Kind {
	case pp.Array, pp.Hash, pp.Type:
		return v.Int
	}
	return 1
}

// settle is what v comes to as Puppet compiles the catalog, or why the
// converter can't say at convert time. A settled value is a literal, an
// array or hash of them, or a type such as a reference. A value read from
// a variable or hash key named like a secret, or text that looks like
// one, is marked Secret, and so is anything built from it.
func (s *scope) settle(v pp.Value) (res pp.Value, resWhy string) {
	// Only the value given, not one in it, may be a host read.
	whole := s.c.whole
	s.c.whole = false
	if s.c.metering {
		// What a template reads costs as much as the values it comes to,
		// wherever they come from: a variable, lookup(), a literal.
		defer func() {
			if resWhy == "" {
				resWhy = s.c.charge(bytesOf(res))
			}
		}()
	}
	switch v.Kind {
	case pp.String:
		if v.Items == nil {
			v.Secret = convert.LooksSecret(v.Str)
			return v, ""
		}
		var b strings.Builder
		secret := false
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
			if b.Len()+len(t) > maxText {
				return v, "builds text longer than " + strconv.Itoa(maxText) + " bytes"
			}
			b.WriteString(t)
			secret = secret || pv.Secret
		}
		// Text built in a loop of assignments can each stay under maxText
		// and still take the machine's memory between them.
		if s.c.text += b.Len(); s.c.text > maxAllText {
			s.c.fail(s.file, v.Line, "builds more than "+strconv.Itoa(maxAllText)+" bytes of text in all, more than the converter follows")
			return v, "builds more than " + strconv.Itoa(maxAllText) + " bytes of text in all"
		}
		out := pp.Value{Kind: pp.String, Line: v.Line, Str: b.String()}
		out.Secret = secret || convert.LooksSecret(out.Str)
		return out, ""
	case pp.Array, pp.Type, pp.Hash:
		out := v
		out.Int = 1
		out.Items = make([]pp.Value, len(v.Items))
		for i, it := range v.Items {
			mark := s.c.refusals
			sv, why := s.settle(it)
			if why != "" {
				return v, s.refused(why, mark, v.Items[i+1:], v.Keys)
			}
			out.Items[i] = sv
			out.Int += size(sv)
			out.Secret = out.Secret || sv.Secret
		}
		if v.Kind == pp.Hash {
			out.Keys = make([]pp.Value, len(v.Keys))
			for i := range v.Keys {
				mark := s.c.refusals
				k, why := s.settle(v.Keys[i])
				if why != "" {
					return v, s.refused(why, mark, v.Keys[i+1:])
				}
				if k.Kind == pp.String && convert.Secretish(k.Str) {
					out.Items[i].Secret = true
				}
				out.Keys[i] = k
				out.Int += size(k)
				out.Secret = out.Secret || out.Items[i].Secret || k.Secret
			}
		}
		if out.Int > maxItems {
			return v, "builds more than " + strconv.Itoa(maxItems) + " values"
		}
		return out, ""
	case pp.Var:
		if isFacts(v.Str) && s.c.facts != nil {
			return s.factRead(v)
		}
		val, why := s.lookup(v.Str)
		if why != "" {
			return v, why
		}
		// Before any [] read: a value Hiera sets per host is text that
		// stands for it, which a read would see into.
		if why := s.hostWhy(val, "reads $"+v.Str); why != "" && (!whole || len(v.Items) > 0) {
			return v, why
		}
		for _, k := range v.Items {
			kv, why := s.settle(k)
			if why != "" {
				return v, why
			}
			secret := val.Secret
			if val, why = s.c.indexKey(val, kv); why != "" {
				return v, "reads $" + v.Str + "[...], which " + why
			}
			val.Secret = val.Secret || secret
		}
		return val, ""
	case pp.Call:
		if v.Str == "lookup" {
			out, why := s.lookupCall(v)
			if why == "" && !whole {
				why = s.hostWhy(out, "calls lookup")
			}
			return out, why
		}
		if v.Str == "epp" {
			return s.epp(v, whole)
		}
		if v.Str == "template" {
			return s.erb(v, whole)
		}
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

// refused is why the converter stopped at a value of an array or a hash,
// or, where Puppet evaluates rest, the values after it, and refuses one,
// why it does. mark is the refusals counted before that value.
func (s *scope) refused(why string, mark int, rest ...[]pp.Value) string {
	for _, r := range rest {
		for _, v := range r {
			if s.c.refusals > mark {
				return why
			}
			if _, w := s.settle(v); s.c.refusals > mark {
				return w
			}
		}
	}
	return why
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
	s.c.walked(l, r)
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
			return pp.Value{}, "reads $::" + top + ", which comes from the host" + fromHost(top)
		}
		return pp.Value{}, "reads the top-scope $::" + top + ", which may be a fact or set in site.pp, which convert puppet -class doesn't read"
	}
	if i := strings.LastIndex(name, "::"); i >= 0 {
		k := s.c.classes[name[:i]]
		if k == nil || k.scope == nil {
			return pp.Value{}, "reads $" + name + " from a class that isn't declared before it, which Puppet reads as undef"
		}
		return k.scope.own(name[i+2:], name)
	}
	if facts[name] {
		return pp.Value{}, "reads $" + name + ", which comes from the host" + fromHost(name)
	}
	return s.local(name, name)
}

// fromHost ends the reason for a read of the top-scope variable name,
// which comes from the host.
func fromHost(name string) string {
	if name == "facts" {
		return ", and only -facts settles it at convert time"
	}
	return ", and convert puppet -class doesn't read it"
}

// local reads the variable name as code in this scope does: the running
// lambdas' own first, innermost out, then the scope's.
func (s *scope) local(name, written string) (pp.Value, string) {
	if v, why, ok := s.lamRead(name, written); ok {
		return v, why
	}
	return s.own(name, written)
}

// lamRead reads the variable name from the running lambdas, innermost
// out, and says whether one holds it.
func (s *scope) lamRead(name, written string) (pp.Value, string, bool) {
	for l := s.lam; l != nil; l = l.up {
		if why := l.why[name]; why != "" {
			return pp.Value{}, "reads $" + written + ", which " + why, true
		}
		if v, ok := l.vars[name]; ok {
			s.c.usedDefaults = append(s.c.usedDefaults, l.defs[name]...)
			v.Secret = v.Secret || convert.Secretish(name)
			return v, "", true
		}
	}
	return pp.Value{}, "", false
}

// own reads the variable name of this scope, as a qualified name does:
// its own, else one a running lambda of it holds, as each.openvox.json
// records for each::q_inh and each::q_noown, else the class it inherits.
func (s *scope) own(name, written string) (pp.Value, string) {
	if why := s.why[name]; why != "" {
		return pp.Value{}, "reads $" + written + ", which " + why
	}
	v, ok := s.vars[name]
	if !ok {
		if v, why, ok := s.lamRead(name, written); ok {
			return v, why
		}
	}
	if !ok && s.inherits != nil {
		return s.inherits.own(name, written)
	}
	if !ok {
		return pp.Value{}, "reads $" + written + ", which isn't set in " + s.class + "; it may be a fact or set in site.pp, which convert puppet -class doesn't read"
	}
	if s.defaults[name] {
		s.c.usedDefaults = append(s.c.usedDefaults, s.class+"::"+name)
	}
	// What it was set from read these defaults.
	s.c.usedDefaults = append(s.c.usedDefaults, s.defs[name]...)
	if convert.Secretish(name) {
		v.Secret = true
	}
	return v, ""
}

// keyMap is the keys of one hash, for index: each key's first place,
// and where the first key it doesn't compare is.
type keyMap struct {
	at  map[hashKey]int
	bad int
}

type hashKey struct {
	kind pp.Kind
	str  string
	num  int64
}

// keyReads, when a test sets it, hears how many keys index and indexKey
// read.
var keyReads func(n int)

// indexKey is index(v, k), through a map of v's keys made once for a hash
// with many: reading many keys of one would read them all for each.
func (c *catalog) indexKey(v, k pp.Value) (pp.Value, string) {
	if v.Kind != pp.Hash || len(v.Keys) < 64 || k.Kind != pp.String && k.Kind != pp.Int {
		return index(v, k)
	}
	id := keysID{&v.Keys[0], len(v.Keys)}
	m := c.keyMaps[id]
	if m == nil {
		if keyReads != nil {
			keyReads(len(v.Keys))
		}
		m = &keyMap{at: map[hashKey]int{}, bad: len(v.Keys)}
		for i, hk := range v.Keys {
			if hk.Kind != pp.String && hk.Kind != pp.Int {
				m.bad = i
				break
			}
			if _, ok := m.at[keyOf(hk)]; !ok {
				m.at[keyOf(hk)] = i
			}
		}
		if c.keyMaps == nil {
			c.keyMaps = map[keysID]*keyMap{}
		}
		c.keyMaps[id] = m
	}
	if keyReads != nil {
		keyReads(1)
	}
	switch i, ok := m.at[keyOf(k)]; {
	case ok:
		return v.Items[i], ""
	case m.bad < len(v.Keys):
		return pp.Value{}, "has a key the converter doesn't compare"
	}
	return pp.Value{Kind: pp.Undef}, ""
}

// keyOf is what index compares of k, text or a whole number: a number
// by its value, not as written.
func keyOf(k pp.Value) hashKey {
	if k.Kind == pp.Int {
		return hashKey{kind: pp.Int, num: k.Int}
	}
	return hashKey{kind: k.Kind, str: k.Str}
}

// keysID is a hash's keys, by where they're held.
type keysID struct {
	first *pp.Value
	n     int
}

// index is v[k]: from the end for a negative index, as Puppet reads one.
func index(v, k pp.Value) (pp.Value, string) {
	switch {
	case v.Kind == pp.Array && k.Kind == pp.Int:
		i := k.Int
		if i < 0 {
			i += int64(len(v.Items))
		}
		if i >= 0 && i < int64(len(v.Items)) {
			return v.Items[i], ""
		}
		return pp.Value{Kind: pp.Undef}, ""
	case v.Kind == pp.Hash && (k.Kind == pp.String || k.Kind == pp.Int):
		for i, hk := range v.Keys {
			if keyReads != nil {
				keyReads(1)
			}
			if hk.Kind != pp.String && hk.Kind != pp.Int {
				return pp.Value{}, "has a key the converter doesn't compare"
			}
			if hk.Kind == k.Kind && (k.Kind == pp.String && hk.Str == k.Str || k.Kind == pp.Int && hk.Int == k.Int) {
				return v.Items[i], ""
			}
		}
		return pp.Value{Kind: pp.Undef}, ""
	case v.Kind == pp.Hash:
		return pp.Value{}, "reads it with a key the converter doesn't compare"
	}
	return pp.Value{}, "the converter doesn't read from that value"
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

// lower folds A to Z only, as Puppet does when it compares text.
func lower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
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
	switch {
	case a.Kind == pp.Hash || b.Kind == pp.Hash || a.Kind == pp.Regex || b.Kind == pp.Regex:
		return false, "compares a hash or a regex, which the converter doesn't yet"
	case a.Kind == pp.Type || b.Kind == pp.Type:
		// A data type matches the values of that type, which the converter
		// doesn't check.
		return false, "compares a data type, which the converter doesn't yet"
	case a.Kind == pp.Default || b.Kind == pp.Default:
		return false, "compares default, which the converter doesn't yet"
	case a.Kind != b.Kind:
		return false, ""
	}
	switch a.Kind {
	case pp.String:
		return lower(a.Str) == lower(b.Str), ""
	case pp.Bool:
		return a.Bool == b.Bool, ""
	case pp.Undef:
		return true, ""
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
		return strings.Contains(lower(b.Str), lower(a.Str)), ""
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
