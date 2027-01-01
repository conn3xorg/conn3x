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
// OpenVox 9.5.0, which interpolate follows as Puppet does. A value is
// interpolated once: %{literal('%')}{x} stays %{x}. %{}, %{::}, %{''} and
// %{""} are empty, %{literal('x')} is x, and %{lookup('k')} and
// %{hiera('k')} are the host's value of k, by its lookup_options, as
// text: a number or a boolean as written, undef and a key no level sets
// as nothing, a list or hash as Ruby inspects it, and text interpolated
// again, so a lookup of %{literal('%')}{x} reads x. %{alias('k')}, only
// as the whole value, is k's value of any type, not interpolated again,
// and nothing where no level sets k. %{facts.x}, %{::x} and %{x} read the
// host's facts, %{facts.x} empty where it has none, the other two
// refusing the lookup; %{trusted.certname} is its certname. Lists and
// hash keys interpolate too, a key that isn't text as Ruby inspects it. A
// lookup that reaches itself is refused, as are an alias in a longer text
// and an expression with a ( or { that isn't one call with a quoted
// argument, such as %{literal('')}.

// ictx is whose values interpolation reads: every host's, where it must
// come to the same on all, or the host cert's with its facts.
type ictx struct {
	every bool
	cert  string
	facts map[string]any
	path  map[string]bool // the keys being looked up, for cycles
	// memo is each key's value, filled, as this context's lookups found
	// it, and work what filling has cost the run, for maxInterpWork.
	memo map[string]memoValue
	work *int
}

type memoValue struct {
	v       any
	why     string
	refuses bool
}

// maxInterpWork bounds the text and values interpolation makes in a run,
// every value written each time it's used, which lookups of lookups could
// otherwise double at each level.
const maxInterpWork = 16 << 20

// ctxFor is the run's context for every host, or for the host cert with
// its facts: one memo for all the keys it fills, and the run's one budget.
func (h *hiera) ctxFor(every bool, cert string, facts map[string]any) *ictx {
	id := "every"
	if !every {
		id = "host\x00" + cert
	}
	if c := h.ctxs[id]; c != nil {
		return c
	}
	c := &ictx{every: every, cert: cert, facts: facts, path: map[string]bool{}, memo: map[string]memoValue{}, work: &h.work}
	h.ctxs[id] = c
	return c
}

// fillKey is v, a value of key, filled in context c.
func (h *hiera) fillKey(key string, v any, c *ictx) (any, string, bool) {
	if c.path[key] {
		return nil, "looks up " + key + ", which is already being looked up, a cycle Puppet refuses as recursive", true
	}
	c.path[key] = true
	defer delete(c.path, key)
	return h.interpolate(v, c)
}

var (
	// valueInterp is an interpolation in a Hiera value, as Puppet finds it.
	valueInterp = regexp.MustCompile(`%\{([^}]*)\}`)
	// callExpr is a function call with a quoted argument, Puppet's pattern.
	// Ruby's ^ and $ match at each line, so a call on any line of the
	// expression is the expression, as OpenVox reads a%{x\nlookup('k')}b.
	callExpr = regexp.MustCompile(`(?m)^(\w+)\((?:'([^']+)'|"([^"]+)")\)$`)
	// nameExpr is a variable, such as facts.os.family or ::fqdn.
	nameExpr = regexp.MustCompile(`^(?:::)?[a-z_][a-zA-Z0-9_]*(?:\.[a-zA-Z0-9_]+)*$`)
)

// interpolate is v with each interpolation in its text, keys of hashes
// too, filled as Puppet fills them, or why the converter can't say;
// refuses is set where Puppet refuses the lookup.
func (h *hiera) interpolate(v any, c *ictx) (out any, why string, refuses bool) {
	if *c.work > maxInterpWork {
		// The run's budget is spent: nothing more is filled.
		return nil, c.over(), false
	}
	switch x := v.(type) {
	case string:
		if m := valueInterp.FindStringSubmatch(x); m != nil && m[0] == x {
			if f := callExpr.FindStringSubmatch(strings.TrimSpace(m[1])); f != nil && f[1] == "alias" {
				v, why, refuses := h.valueOf(f[2]+f[3], c)
				if v == notSet {
					v = "" // as OpenVox gave for a key no level sets
				}
				if why == "" && !c.charge(v) {
					return nil, c.over(), false
				}
				return v, why, refuses
			}
		}
		var b strings.Builder
		last := 0
		for _, loc := range valueInterp.FindAllStringSubmatchIndex(x, -1) {
			b.WriteString(x[last:loc[0]])
			last = loc[1]
			t, why, refuses := h.expr(strings.TrimSpace(x[loc[2]:loc[3]]), c)
			if why != "" {
				return nil, why, refuses
			}
			if *c.work += len(t) + 1; *c.work > maxInterpWork {
				return nil, c.over(), false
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
			ks, ok := inspect(kv)
			if !ok {
				return nil, "interpolates a hash key into something the converter doesn't write as Puppet does", false
			}
			if _, dup := m[ks]; dup {
				// Puppet keeps the one written last, an order the converter's
				// reading of the hash loses.
				return nil, "interpolates two keys of a hash into one, " + strconv.Quote(ks) + ", where Puppet keeps the one written last", false
			}
			if m[ks], why, refuses = h.interpolate(x[k], c); why != "" {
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
	switch e {
	case "", "::", "''", `""`:
		return "", "", false
	}
	if f := callExpr.FindStringSubmatch(e); f != nil {
		arg := f[2] + f[3]
		switch f[1] {
		case "literal":
			return arg, "", false
		case "alias":
			return "", at + "an alias in a longer text, which Puppet refuses", true
		case "lookup", "hiera":
		default:
			return "", at + "which reads what the code that looks the key up sets, or a function the converter doesn't read", false
		}
		v, why, refuses := h.valueOf(arg, c)
		if why != "" {
			return "", why, refuses
		}
		if v == notSet {
			return "", "", false
		}
		// What a lookup returns is interpolated again, text, lists and
		// hashes alike, as OpenVox did.
		if v, why, refuses = h.fillKey(arg, v, c); why != "" {
			return "", why, refuses
		}
		t, ok := inspect(v)
		if !ok {
			return "", at + "whose value the converter doesn't write as text as Puppet does, such as a hash of several keys", false
		}
		return t, "", false
	}
	if strings.ContainsAny(e, "({") {
		return "", at + "which isn't one call with a quoted argument, which Puppet refuses as a syntax error", true
	}
	if !nameExpr.MatchString(e) {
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
	if c.facts == nil || strings.HasPrefix(name, "trusted.") || strings.HasPrefix(name, "server_facts.") || name == "facts" {
		return "", at + "which reads the host's facts, which -facts gives, or another variable the converter doesn't read", false
	}
	var keys []pp.Value
	for _, k := range strings.Split(name, ".") {
		keys = append(keys, pp.Value{Kind: pp.String, Str: k})
	}
	switch v, ok := dig(c.facts, keys); x := v.(type) {
	case string:
		if !strings.Contains(x, "%{") {
			return x, "", false
		}
	case int64:
		return strconv.FormatInt(x, 10), "", false
	case bool:
		return strconv.FormatBool(x), "", false
	case nil:
		if !ok && !strict {
			return "", "", false
		}
	}
	return "", at + "which isn't a fact of the host that's plain text, a whole number or a boolean; a variable the code sets, a fact that interpolates, or one the host lacks, which Puppet refuses, the converter doesn't follow", false
}

// notSet is the value of a key no level sets.
var notSet any = struct{ notSet bool }{true}

// charge adds the size of v, text and items, to the work c takes, and
// says whether that's within maxInterpWork. A memo's value counts each
// time it's used, as what's written holds it each time.
func (c *ictx) charge(v any) bool {
	// Each item costs its depth too, as YAML indents it so.
	var walk func(any, int) bool
	walk = func(v any, depth int) bool {
		*c.work += 1 + 2*depth
		switch x := v.(type) {
		case string:
			*c.work += len(x)
		case []any:
			for _, e := range x {
				if !walk(e, depth+1) {
					return false
				}
			}
		case map[string]any:
			for k, e := range x {
				if *c.work += len(k); !walk(e, depth+1) {
					return false
				}
			}
		}
		return *c.work <= maxInterpWork
	}
	return walk(v, 0)
}

// over is why interpolation that took more than maxInterpWork stops.
func (c *ictx) over() string {
	return "interpolates more than the converter fills, " + strconv.Itoa(maxInterpWork>>20) + " MB of text and values"
}

// looked, when a test sets it, hears each key valueOf looks up past the
// memo, so a test can hold a context to one lookup a key.
var looked func(c *ictx, key string)

// valueOf is the value of key Puppet's lookup gives in context c, notSet
// where no level sets it, interpolated once.
func (h *hiera) valueOf(key string, c *ictx) (any, string, bool) {
	if c.path[key] {
		return nil, "looks up " + key + ", which is already being looked up, a cycle Puppet refuses as recursive", true
	}
	if m, ok := c.memo[key]; ok {
		return m.v, m.why, m.refuses
	}
	if looked != nil {
		looked(c, key)
	}
	v, why, refuses := h.value(key, c)
	c.memo[key] = memoValue{v, why, refuses}
	return v, why, refuses
}

func (h *hiera) value(key string, c *ictx) (any, string, bool) {
	as := "looks up " + key + ", which "
	root, dig, why := splitKey(key)
	switch {
	case why != "":
		return nil, as + why, false
	case h.left[root] != "":
		return nil, as + h.left[root], false
	case h.merged[root]:
		return nil, as + "lookup_options merge, which the converter doesn't follow in an interpolation", false
	case h.gap() != "":
		return nil, as + h.gap(), false
	}
	sets := append(slices.Clone(h.plain[root]), h.raw[root]...)
	var v any
	found := false
	if c.every {
		for _, a := range sets {
			if strings.Contains(h.layerOf[a.file], "{") {
				return nil, as + "differs by host, and host data doesn't interpolate", false
			}
		}
		if h.mappedWhy(sets) != "" {
			return nil, as + "differs by host, as a mapped level's item may name any data file, and host data doesn't interpolate", false
		}
		rank := func(a setAt) int { return slices.Index(h.lines, h.layerOf[a.file]) }
		sort.SliceStable(sets, func(i, j int) bool { return rank(sets[i]) < rank(sets[j]) })
		if len(sets) > 0 {
			v, found = sets[0].val, true
		}
	} else {
	lines:
		for _, line := range h.lines {
			ps, ok, why := h.linePaths(line, c.cert, c.facts)
			if why != "" {
				return nil, as + why, false
			}
			if !ok && h.mapped(line) {
				return nil, as + "is read past a mapped level, whose items may name any data file; -facts says what each host's name", false
			}
			if !ok {
				re := h.pattern(line)
				if slices.ContainsFunc(sets, func(a setAt) bool { return re.MatchString(a.file) }) {
					return nil, as + "the level " + line + " sets by the host's certname or facts, which -inventory and -facts give", false
				}
				continue
			}
			for _, p := range ps {
				if i := slices.IndexFunc(sets, func(a setAt) bool { return a.file == p }); i >= 0 {
					v, found = sets[i].val, true
					break lines
				}
			}
		}
	}
	if found && interpolates(v) {
		var why string
		var refuses bool
		if v, why, refuses = h.fillKey(key, v, c); why != "" {
			return nil, why, refuses
		}
	}
	if found && len(dig) > 0 {
		var why string
		if v, found, why = digValue(v, dig); why != "" {
			return nil, as + why, false
		}
	}
	if !found {
		return notSet, "", false
	}
	return v, "", false
}

// rubyFloat is x as Ruby's Float#to_s writes it: 1.0, 0.5, and with an
// exponent below 1e-4 or from 1e16, 1.0e-06 and 1.0e+20.
func rubyFloat(x float64) string {
	a := x
	if a < 0 {
		a = -a
	}
	if a != 0 && (a < 1e-4 || a >= 1e16) {
		t := strconv.FormatFloat(x, 'e', -1, 64)
		if m, e, ok := strings.Cut(t, "e"); ok && !strings.Contains(m, ".") {
			t = m + ".0e" + e
		}
		return t
	}
	t := strconv.FormatFloat(x, 'f', -1, 64)
	if !strings.Contains(t, ".") {
		t += ".0"
	}
	return t
}

// plainASCII is whether s needs no escape where Ruby inspects it: printable
// ASCII without a quote or backslash.
func plainASCII(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r > '~' || r == '"' || r == '\\' })
}

// inspect writes v as Puppet interpolates it into text: text as it is,
// nothing for undef, numbers and booleans as written, and a list, or a
// hash of one key, of text as Ruby inspects it.
func inspect(v any) (string, bool) {
	switch x := v.(type) {
	case nil:
		return "", true
	case string:
		return x, true
	case int64:
		return strconv.FormatInt(x, 10), true
	case bool:
		return strconv.FormatBool(x), true
	case float64:
		return rubyFloat(x), true
	case []any:
		var parts []string
		for _, e := range x {
			switch y := e.(type) {
			case string:
				if !plainASCII(y) {
					return "", false
				}
				parts = append(parts, `"`+y+`"`)
			case int64, float64, bool:
				t, _ := inspect(y)
				parts = append(parts, t)
			default:
				return "", false
			}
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
