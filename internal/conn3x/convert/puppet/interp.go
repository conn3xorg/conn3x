// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"maps"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/opentofu/opentofu/internal/conn3x/convert/puppet/pp"
)

// What interp.openvox.json records of interpolation in Hiera values, on
// OpenVox 9.5.0, which interp settles as Puppet does: %{} is empty,
// %{literal('x')} is x, %{lookup('k')} and %{hiera('k')} are the host's
// value of k as text, empty where no level sets it, a list or hash
// written as Ruby inspects it, and %{alias('k')}, only as a whole value,
// is that value, of any type. %{facts.x}, %{::x} and %{x} read the host's
// facts, %{facts.x} empty where it has none, the other two refusing the
// lookup; %{trusted.certname} is its certname. Lists and hash keys
// interpolate too. A lookup that reaches itself is refused, and so is an
// alias in a longer text. %{scope('x')} and a variable no fact names read
// what the code around the lookup sets, which the converter doesn't
// follow.

// ictx is whose values interpolation reads: every host's, where it must
// come to the same on all, or the host cert's with its facts.
type ictx struct {
	every bool
	cert  string
	facts map[string]any
	stack []string // the keys being looked up, for cycles
}

// lookupArg is a function's quoted argument in an interpolation.
var lookupArg = regexp.MustCompile(`^(lookup|hiera|alias|literal|scope)\((?:'([^']*)'|"([^"]*)")\)$`)

// interpolate is v with each interpolation in its text, keys of hashes
// too, as Puppet fills them, or why the converter can't say; refuses is
// set where Puppet refuses the lookup.
func (h *hiera) interpolate(v any, c *ictx) (out any, why string, refuses bool) {
	switch x := v.(type) {
	case string:
		if m := interp.FindStringSubmatch(x); m != nil && m[0] == x {
			if f := lookupArg.FindStringSubmatch(strings.TrimSpace(m[1])); f != nil && f[1] == "alias" {
				return h.valueOf(f[2]+f[3], c)
			}
		}
		var b strings.Builder
		last := 0
		for _, loc := range interp.FindAllStringSubmatchIndex(x, -1) {
			b.WriteString(x[last:loc[0]])
			last = loc[1]
			t, why, refuses := h.expr(strings.TrimSpace(x[loc[2]:loc[3]]), c)
			if why != "" {
				return nil, why, refuses
			}
			b.WriteString(t)
		}
		b.WriteString(x[last:])
		return b.String(), "", false
	case []any:
		l := make([]any, len(x))
		for i, e := range x {
			if l[i], why, refuses = h.interpolate(e, c); why != "" {
				return nil, why, refuses
			}
		}
		return l, "", false
	case map[string]any:
		m := map[string]any{}
		for _, k := range slices.Sorted(maps.Keys(x)) {
			kv, why, refuses := h.interpolate(k, c)
			if why != "" {
				return nil, why, refuses
			}
			if m[kv.(string)], why, refuses = h.interpolate(x[k], c); why != "" {
				return nil, why, refuses
			}
		}
		return m, "", false
	}
	return v, "", false
}

// expr is what the interpolation %{e} writes into text.
func (h *hiera) expr(e string, c *ictx) (string, string, bool) {
	at := "interpolates %{" + e + "}, "
	if e == "" {
		return "", "", false
	}
	if f := lookupArg.FindStringSubmatch(e); f != nil {
		arg := f[2] + f[3]
		switch f[1] {
		case "literal":
			return arg, "", false
		case "alias":
			return "", at + "an alias in a longer text, which Puppet refuses", true
		case "scope":
			return "", at + "which reads a variable of the code that looks the key up, which the converter doesn't follow", false
		}
		v, why, refuses := h.valueOf(arg, c)
		if why != "" {
			return "", why, refuses
		}
		t, ok := inspect(v)
		if !ok {
			return "", at + "whose value isn't text, or a list or hash of it, which the converter doesn't write as Puppet does", false
		}
		return t, "", false
	}
	if strings.ContainsAny(e, "()'\"") {
		return "", at + "which the converter doesn't read", false
	}
	if c.every {
		return "", at + "which differs by host, and host data doesn't interpolate", false
	}
	if e == "trusted.certname" {
		if c.cert == "" {
			return "", at + "which needs each host's certname, which -inventory names", false
		}
		return c.cert, "", false
	}
	name, strict := strings.TrimPrefix(e, "facts."), true
	if name != e {
		strict = false // a fact the host lacks is empty, as OpenVox did
	} else {
		name = strings.TrimPrefix(e, "::")
	}
	if c.facts == nil || strings.HasPrefix(name, "trusted.") || strings.HasPrefix(name, "server_facts.") {
		return "", at + "which reads the host's facts, which -facts gives, or another variable the converter doesn't read", false
	}
	var keys []pp.Value
	for _, k := range strings.Split(name, ".") {
		keys = append(keys, pp.Value{Kind: pp.String, Str: k})
	}
	switch v, ok := dig(c.facts, keys); x := v.(type) {
	case string:
		return x, "", false
	case int64:
		return strconv.FormatInt(x, 10), "", false
	case nil:
		if !ok && !strict {
			return "", "", false
		}
	}
	return "", at + "which isn't a fact of the host that's text or a whole number; a variable the code sets, or a fact it lacks, which Puppet refuses, the converter doesn't follow", false
}

// valueOf is the value of key Puppet's lookup gives in context c, nil
// where no level sets it, with its own interpolations filled.
func (h *hiera) valueOf(key string, c *ictx) (any, string, bool) {
	as := "looks up " + key + ", which "
	if slices.Contains(c.stack, key) {
		return nil, as + "is already being looked up, a cycle Puppet refuses as recursive", true
	}
	switch {
	case strings.Contains(key, "."):
		return nil, as + "is a dotted key, which the converter doesn't dig into in an interpolation", false
	case h.left[key] != "":
		return nil, as + h.left[key], false
	case h.merged[key]:
		return nil, as + "lookup_options merge, which the converter doesn't follow in an interpolation", false
	}
	sets := append(slices.Clone(h.keys[key]), h.raw[key]...)
	var v any
	found := false
	if c.every {
		for _, a := range sets {
			if strings.Contains(h.layerOf[a.file], "{") {
				return nil, as + "differs by host, and host data doesn't interpolate", false
			}
		}
		rank := func(a setAt) int { return slices.Index(h.lines, h.layerOf[a.file]) }
		sort.SliceStable(sets, func(i, j int) bool { return rank(sets[i]) < rank(sets[j]) })
		if len(sets) > 0 {
			v, found = sets[0].val, true
		}
	} else {
		for _, line := range h.lines {
			p, ok := fillLine(line, c.cert, c.facts)
			if !ok {
				re := linePattern(line)
				if slices.ContainsFunc(sets, func(a setAt) bool { return re.MatchString(a.file) }) {
					return nil, as + "the level " + line + " sets by the host's certname or facts, which -inventory and -facts give", false
				}
				continue
			}
			if i := slices.IndexFunc(sets, func(a setAt) bool { return a.file == p }); i >= 0 {
				v, found = sets[i].val, true
				break
			}
		}
	}
	if !found || !interpolates(v) {
		return v, "", false
	}
	inner := *c
	inner.stack = append(slices.Clone(c.stack), key)
	return h.interpolate(v, &inner)
}

// plainASCII is whether s needs no escape where Ruby inspects it: printable ASCII
// without a quote or backslash.
func plainASCII(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r > '~' || r == '"' || r == '\\' })
}

// inspect writes v as Puppet interpolates it into text: text as it is,
// nothing for undef, and a list or hash of text as Ruby inspects it.
func inspect(v any) (string, bool) {
	switch x := v.(type) {
	case nil:
		return "", true
	case string:
		return x, true
	case []any:
		var parts []string
		for _, e := range x {
			s, ok := e.(string)
			if !ok || !plainASCII(s) {
				return "", false
			}
			parts = append(parts, `"`+s+`"`)
		}
		return "[" + strings.Join(parts, ", ") + "]", true
	case map[string]any:
		var parts []string
		for _, k := range slices.Sorted(maps.Keys(x)) {
			s, ok := x[k].(string)
			if !ok || len(x) > 1 || !plainASCII(k) || !plainASCII(s) {
				// shortcut: one pair only, as Ruby keeps a hash's order, which
				// the converter's reading of it loses; widen it with an ordered read.
				return "", false
			}
			parts = append(parts, `"`+k+`" => "`+s+`"`)
		}
		return "{" + strings.Join(parts, ", ") + "}", true
	}
	return "", false
}
