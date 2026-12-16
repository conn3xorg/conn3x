// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package salt

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
)

// Grain and pillar targets: G@, P@, I@ and J@ in a compound target, and
// match: grain, grain_pcre, pillar, pillar_pcre and pillar_exact. Each of
// Salt 3008.6's matchers for them (salt/matchers/grain_match.py and the
// others) returns False when the target has no delimiter, and otherwise
// subdict_match on the minion's grains, or its pillar.

// pyJSON reads JSON documents, one after another, as Python's json module
// gives them: whole numbers as int64, any other number as float64.
func pyJSON(r io.Reader) ([]any, error) {
	dec := json.NewDecoder(r)
	dec.UseNumber()
	var out []any
	for {
		var v any
		err := dec.Decode(&v)
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		out = append(out, pyNumbers(v))
	}
}

func pyNumbers(v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			x[k] = pyNumbers(e)
		}
	case []any:
		for i, e := range x {
			x[i] = pyNumbers(e)
		}
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return i
		}
		f, _ := x.Float64()
		return f
	}
	return v
}

// maxGrains is the largest grains file the converter reads: grains.items
// for every minion is tens of KiB each in JSON, so a few thousand minions
// fit, and it's still read whole into memory.
const maxGrains = 64 << 20

// readGrains reads each minion's grains from what salt '*' grains.items
// --out=json prints: an object of minion ID to grains for each minion, one
// after another, or all in one with --static. A minion whose value isn't a
// mapping, such as one that didn't return, has nil.
func readGrains(path string) (map[string]map[string]any, error) {
	b, err := readRegular(path, path, "", maxGrains)
	if err != nil {
		return nil, err
	}
	bad := func(err error) error {
		return fmt.Errorf("%s isn't the JSON salt '*' grains.items --out=json prints: %w", path, err)
	}
	docs, err := pyJSON(bytes.NewReader(b))
	if err != nil {
		return nil, bad(err)
	}
	out := map[string]map[string]any{}
	for _, d := range docs {
		m, ok := d.(map[string]any)
		if !ok {
			return nil, bad(errors.New("each document maps minion IDs to their grains"))
		}
		for id, g := range m {
			if _, dup := out[id]; dup {
				return nil, fmt.Errorf("%s names %s twice", path, id)
			}
			out[id], _ = g.(map[string]any)
		}
	}
	return out, nil
}

// byData matches a grain (kind G) or pillar (kind I) target on m's grains
// or pillar, as a glob (mode g), a regular expression (p) or exactly (e).
func (e *entry) byData(kind, mode byte, tgt, delim string, m *minion) (tri, string) {
	data, what := m.grains, "grain"
	if kind == 'I' {
		data, what = m.pillar, "pillar"
		switch {
		case e.pillarTop:
			// salt/pillar/__init__.py: Pillar's matchers get pillar_data,
			// opts' pillar (464, 508), which the master config doesn't set,
			// before compile_pillar merges any SLS (1240-1243).
			return unknown, "targets by pillar in the pillar top file, where Salt matches it against the pillar Salt had before compiling: none with the master config's defaults, so it matches no minion, or ext_pillar's with ext_pillar_first: True, and the converter doesn't read ext_pillar"
		case data == nil:
			return unknown, m.noPillar
		}
	} else {
		if data == nil {
			return unknown, m.noGrains
		}
		e.grain = true
	}
	if !strings.Contains(tgt, delim) {
		return no, ""
	}
	r, why := subdictMatch(data, tgt, delim, mode)
	if r == unknown {
		if kind == 'I' && hidePillar(tgt, delim) != tgt {
			why = "matches a key that looks like a secret by a pattern the converter can't settle"
		}
		why = fmt.Sprintf("targets by %s, which the converter can't settle here: it %s", what, why)
	}
	return r, why
}

// subdictMatch is salt.utils.data.subdict_match (salt/utils/data.py
// 889-1025 in 3008.6): expr split at delim, the longest key first, each key
// walked with traverse_dict_and_list and the rest matched against what it
// finds, lower-cased, as a glob (mode g), a regular expression (p) or
// exactly (e). Where the answer turns on how Python prints a value, it's
// unknown, with why.
func subdictMatch(data any, expr, delim string, mode byte) (tri, string) {
	s := &subdict{mode: mode}
	if r := s.match(data, expr, delim); r != unknown {
		return r, ""
	}
	return unknown, s.why
}

type subdict struct {
	mode byte
	why  string
	// seen is each match on a mapping already made: the same mapping and
	// the rest of the target give the same answer, and without it a target
	// with n delimiters on grains nested as deep takes 2^n tries.
	seen map[seenKey]tri
}

type seenKey struct {
	data        uintptr
	expr, delim string
}

func (s *subdict) unsure(why string) tri {
	if s.why == "" {
		s.why = why
	}
	return unknown
}

// or3 is Kleene's or.
func or3(a, b tri) tri {
	switch {
	case a == yes || b == yes:
		return yes
	case a == unknown || b == unknown:
		return unknown
	}
	return no
}

func (s *subdict) match(data any, expr, delim string) tri {
	d, ok := data.(map[string]any)
	if !ok {
		return s.matchOnce(data, expr, delim)
	}
	k := seenKey{reflect.ValueOf(d).Pointer(), expr, delim}
	if r, ok := s.seen[k]; ok {
		return r
	}
	if s.seen == nil {
		s.seen = map[seenKey]tri{}
	}
	r := s.matchOnce(data, expr, delim)
	s.seen[k] = r
	return r
}

func (s *subdict) matchOnce(data any, expr, delim string) tri {
	splits := strings.Split(expr, delim)
	r := no
	for idx := len(splits) - 1; idx > 0 && r != yes; idx-- {
		key := strings.Join(splits[:idx], delim)
		matchstr, m := expr, data
		if key != "*" {
			matchstr = strings.Join(splits[idx:], delim)
			var found tri
			if m, found = s.traverse(data, key, delim); found != yes {
				r = or3(r, found)
				continue
			}
		}
		switch x := m.(type) {
		case map[string]any:
			// match == {} is skipped, as the default traverse gives is.
			if len(x) > 0 {
				r = or3(r, s.dict(x, matchstr))
			}
		case []any:
			for _, v := range x {
				if d, ok := v.(map[string]any); ok {
					r = or3(r, s.dict(d, matchstr))
				}
				r = or3(r, s.value(v, matchstr))
			}
		default:
			r = or3(r, s.value(m, matchstr))
		}
	}
	return r
}

// dict is subdict_match's _dict_match: the key itself, a key matching the
// pattern, a nested key with :, and with *: in front, any value below.
func (s *subdict) dict(target map[string]any, pattern string) tri {
	wildcard := strings.HasPrefix(pattern, "*:")
	if wildcard {
		pattern = pattern[2:]
	}
	if _, ok := target[pattern]; ok || pattern == "*" {
		return yes
	}
	r := no
	for k := range target {
		r = or3(r, s.value(k, pattern))
	}
	// Called without a delimiter, so with Salt's default.
	r = or3(r, s.match(target, pattern, ":"))
	if !wildcard || r == yes {
		return r
	}
	for _, v := range target {
		switch x := v.(type) {
		case map[string]any:
			r = or3(r, s.dict(x, pattern))
		case []any:
			for _, e := range x {
				r = or3(r, s.value(e, pattern))
			}
		default:
			r = or3(r, s.value(v, pattern))
		}
	}
	return r
}

// value is subdict_match's _match: str() of the value and the pattern,
// both lower-cased, then fnmatch, re.match or ==.
func (s *subdict) value(v any, pattern string) tri {
	t, ok := pyStr(v)
	if !ok {
		// str() of a list or mapping starts with [ or {, which only a
		// pattern starting with one of those, or a glob's * ? or [, matches.
		switch v.(type) {
		case map[string]any, []any:
			if s.mode != 'p' && (pattern == "" || !strings.ContainsRune("*?[{", rune(pattern[0]))) {
				return no
			}
		}
		return s.unsure("compares a value Python prints in a way the converter doesn't copy, a decimal, a list or a mapping")
	}
	if !ascii(t) || !ascii(pattern) {
		return s.unsure("compares text other than ASCII, which Salt lower-cases the Python way")
	}
	t, p := strings.ToLower(t), strings.ToLower(pattern)
	switch s.mode {
	case 'p':
		r, why := pcre(p, t)
		if r == unknown {
			s.unsure(why)
		}
		return r
	case 'e':
		return of(t == p)
	}
	return of(fnmatch(p, t))
}

// plainKey is a key YAML reads back as the same text or as something other
// than text, so a mapping with only text keys lacks it either way:
// traverse_dict_and_list tries a missing key again as yamlify_arg reads it
// (salt/utils/data.py 859-883, salt/utils/args.py 135).
var plainKey = regexp.MustCompile(`^(?:[A-Za-z0-9_][A-Za-z0-9_.@/+=-]*)?$`)

// traverse is traverse_dict_and_list (salt/utils/data.py 807-886) with {} as
// the default: what key, split at delim, walks to in data, and yes, or no
// for the default.
func (s *subdict) traverse(data any, key, delim string) (any, tri) {
	ptr := data
	for _, each := range strings.Split(key, delim) {
		switch x := ptr.(type) {
		case map[string]any:
			v, ok := x[each]
			if !ok {
				if !plainKey.MatchString(each) {
					return nil, s.unsure("walks a key Salt reads again as YAML when it isn't there, which the converter doesn't")
				}
				return nil, no
			}
			ptr = v
		case []any:
			i, isInt, sure := pyInt(each)
			switch {
			case !sure:
				return nil, s.unsure("indexes a list by text Python's int() may read as a number")
			case isInt:
				// Python indexes from the end too; the mappings in a list
				// have only text keys, so none holds the number itself.
				if i < 0 {
					i += len(x)
				}
				if i < 0 || i >= len(x) {
					return nil, no
				}
				ptr = x[i]
			default:
				// The first mapping in the list with the key.
				found := false
				for _, e := range x {
					if d, ok := e.(map[string]any); ok {
						if v, ok := d[each]; ok {
							ptr, found = v, true
							break
						}
					}
				}
				if !found {
					return nil, no
				}
			}
		default:
			// Text, a number, true or None can't be indexed by text.
			return nil, no
		}
	}
	return ptr, yes
}

var decimal = regexp.MustCompile(`^[+-]?[0-9]+$`)

// pyInt is Python's int() of s: the number, whether it is one, and whether
// the converter can be sure.
func pyInt(s string) (int, bool, bool) {
	if decimal.MatchString(s) {
		i, err := strconv.Atoi(s)
		if err != nil {
			// Too big to index any list.
			return math.MaxInt, true, true
		}
		return i, true, true
	}
	// Without a digit, int() fails; with one, spaces, _ and other scripts'
	// digits may still make a number.
	return 0, false, strings.IndexFunc(s, unicode.IsDigit) < 0
}

// pyStr is Python's str() of a value from JSON or pillar YAML, but for a
// decimal, a list or a mapping.
func pyStr(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case bool:
		if x {
			return "True", true
		}
		return "False", true
	case nil:
		return "None", true
	case int64:
		return strconv.FormatInt(x, 10), true
	}
	return "", false
}

func ascii(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return r > unicode.MaxASCII }) < 0
}

// parseWord is parse_target in salt/utils/minions.py on a compound word: its
// engine, the letter before @ (0 for none), its delimiter, and its pattern.
func parseWord(w string) (byte, string, string) {
	if len(w) > 2 && strings.IndexByte("GPIJ", w[0]) >= 0 {
		// G, P, I and J take a delimiter between the letter and @, which
		// TARGET_REX tries first: G@@os@Debian is os@Debian split at @.
		if _, n := utf8.DecodeRuneInString(w[1:]); len(w) > 2+n && w[1+n] == '@' {
			return w[0], w[1 : 1+n], w[2+n:]
		}
	}
	if len(w) > 2 && w[1] == '@' && strings.IndexByte("GPIJLNSERTM", w[0]) >= 0 {
		return w[0], ":", w[2:]
	}
	return 0, ":", w
}

// showTarget is a target as a reason or note shows it: a pillar target
// keyed by a name that looks like a secret, or with a pattern that looks
// like one, without the pattern, which may be the secret itself.
func showTarget(tgt, match string) string {
	switch match {
	case "pillar", "pillar_pcre", "pillar_exact", "compound_pillar_exact":
		return hidePillar(tgt, ":")
	case "compound":
	default:
		return tgt
	}
	words := strings.Fields(tgt)
	hid := false
	for i, w := range words {
		// Salt reads (I@a:b) as a glob, but its pattern may be the secret.
		open := len(w) - len(strings.TrimLeft(w, "("))
		core := strings.TrimRight(w[open:], ")")
		if engine, delim, p := parseWord(core); engine == 'I' || engine == 'J' {
			if h := hidePillar(p, delim); h != p {
				words[i], hid = w[:open+len(core)-len(p)]+h+w[open+len(core):], true
			}
		}
	}
	if !hid {
		return tgt
	}
	return strings.Join(words, " ")
}

func hidePillar(p, delim string) string {
	// The key comes first, so db:password:x shows as db:password:…, though
	// SecretValue matches password:x too.
	parts := strings.Split(p, delim)
	for i, k := range parts[:len(parts)-1] {
		if convert.Secretish(k) {
			if shown := strings.Join(parts[:i+1], delim); !convert.SecretValue.MatchString(shown) {
				return shown + delim + "…"
			}
			return "…"
		}
	}
	if convert.SecretValue.MatchString(p) {
		return "…"
	}
	return p
}
