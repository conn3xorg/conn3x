// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/opentofu/opentofu/internal/conn3x/convert/erb"
	"github.com/opentofu/opentofu/internal/conn3x/convert/puppet/pp"
)

// What OpenVox 9.5.0 rendered, in testdata/templates-erb.openvox.json, is
// behind how a template() ERB file converts: unlike an EPP template, it
// sees the local variables of the class that calls it, by @x, as well as
// by scope['x'] and scope.lookupvar('x'), which read other classes' by
// their qualified names too; "" and 0 are true, and undef, nil to Ruby,
// isn't; == compares text by case, and a number never equals text; and
// <%= %> prints undef as nothing. An @x that isn't set prints nothing
// too, where scope[] fails the catalog, so either is review.

// erb settles template(path) as a stand-in for what it renders, as epp
// does for an EPP template, with the Ruby in its tags read by rubyExpr.
func (s *scope) erb(v pp.Value, whole bool) (pp.Value, string) {
	args := v.Items
	switch {
	case !whole:
		return v, "renders a template where the converter reads one only as the whole of a file's content"
	case s.lam != nil:
		return v, "renders a template in an each, where the converter doesn't say which variables it sees"
	case len(args) == 0:
		return v, "calls template with no file, which Puppet refuses"
	case len(args) > 1:
		return v, "renders " + strconv.Itoa(len(args)) + " templates with one template(), which joins them, where a template step renders one"
	case args[0].Kind != pp.String || args[0].Items != nil:
		return v, "renders a template whose path it computes, which the converter doesn't follow"
	}
	name := args[0].Str
	mod, rel, ok := tmplPath(name)
	if !ok {
		return v, "renders the template " + strconv.Quote(name) + ", which isn't a plain path in a module's templates/"
	}
	defer s.c.meter()()
	raw, leave, why := s.c.enter(name, mod, rel)
	defer leave()
	if why != "" {
		return v, why
	}
	// The calling scope: template() sees the class's own variables.
	t := &eppTmpl{s: s, pass: map[string]string{}, r: &rendered{src: name}, memo: map[string]memo{}, ruby: true}
	nodes, why := erb.Parse("templates/"+mod+"/"+rel, string(raw), erb.Handler{Ruby: true, Print: t.print, Test: t.test, Each: t.each,
		EndEach: func() { t.loops = t.loops[:len(t.loops)-1] }})
	if s.c.failed != "" {
		return v, "renders " + name + ", and " + s.c.failed
	}
	if why != "" {
		return v, "renders the template " + name + ", which " + why
	}
	k, why := s.c.keep(t, nodes, v.Line)
	if why != "" {
		return v, "renders the template " + name + ", " + why
	}
	return k, ""
}

const rubyQuoted = `'[^'\\]*'|"[^"\\#]*"`

var (
	// rubyRef is a variable, by @x, scope['x'] or scope.lookupvar('x'),
	// or a loop's item, with [] reads of text or whole-number keys;
	// rubyTest is one, alone or == or != a literal.
	rubyRef  = regexp.MustCompile(`^(?:@([a-z_]\w*)|scope(?:\[(` + rubyQuoted + `)\]|\.lookupvar\((` + rubyQuoted + `)\))|([a-z_]\w*))((?:\[(?:` + rubyQuoted + `|-?(?:0|[1-9][0-9]*))\])*)$`)
	rubyKey  = regexp.MustCompile(`\[(?:'([^']*)'|"([^"]*)"|(-?[0-9]+))\]`)
	rubyTest = regexp.MustCompile(`^(.+?)(?: *(==|!=) *(` + rubyQuoted + `|-?(?:0|[1-9][0-9]*)|true|false|nil))?$`)
	// puppetVar is a variable's name as scope[] takes it: top-scope or
	// qualified by a class.
	puppetVar  = regexp.MustCompile(`^(?:::)?(?:[a-z][a-z0-9_]*::)*[a-z_][A-Za-z0-9_]*$`)
	scopeFunc  = regexp.MustCompile(`\bscope\s*\.\s*(function_\w+)`)
	rubyMethod = regexp.MustCompile(`[\w\])'"]\s*(?:\.|&\.)\s*[A-Za-z_]`)
)

// rubyExpr is rubyRef's value for code, as expr is for Puppet's, or the
// loop's item it prints whole, by its name.
func (t *eppTmpl) rubyExpr(code, what string) (pp.Value, string, string) {
	m := rubyRef.FindStringSubmatch(code)
	switch {
	case m == nil && scopeFunc.MatchString(code):
		return pp.Value{}, "", "calls " + scopeFunc.FindStringSubmatch(code)[1] + ", a Puppet function called from Ruby, which the converter doesn't translate"
	case m == nil && rubyMethod.MatchString(code):
		return pp.Value{}, "", "calls a Ruby method other than each on a list, which the converter doesn't translate exactly"
	case m == nil:
		return pp.Value{}, "", "has Ruby the converter doesn't translate exactly, such as an operator or a literal"
	}
	var keys []pp.Value
	for _, k := range rubyKey.FindAllStringSubmatch(m[5], -1) {
		if k[3] == "" {
			keys = append(keys, pp.Value{Kind: pp.String, Str: k[1] + k[2]})
			continue
		}
		n, err := strconv.ParseInt(k[3], 10, 64)
		if err != nil {
			return pp.Value{}, "", "reads an index too big for the converter"
		}
		keys = append(keys, pp.Value{Kind: pp.Int, Int: n})
	}
	name := m[1]
	switch {
	case m[4] != "":
		// A bare name is a loop's item, or a method of the template's.
		loop := false
		for _, l := range t.loops {
			loop = loop || l == m[4]
		}
		switch {
		case !loop:
			return pp.Value{}, "", "calls " + m[4] + ", a method of Puppet's templates, which the converter doesn't translate"
		case keys != nil || what != "print":
			return pp.Value{}, "", what + loopWhy
		}
		return pp.Value{}, m[4], ""
	case m[1] == "":
		q := m[2] + m[3]
		if name = q[1 : len(q)-1]; !puppetVar.MatchString(name) {
			return pp.Value{}, "", "reads the variable " + q + ", which isn't a name Puppet gives one"
		}
	}
	return pp.Value{Kind: pp.Var, Str: name, Items: keys}, "", ""
}

// rubyCond is cond for Ruby's test code: Ruby's truth, which on Puppet's
// values is Puppet's, or == or != a literal, as Ruby compares them.
func (t *eppTmpl) rubyCond(code string) (pp.Value, func(pp.Value) (bool, string), string) {
	m := rubyTest.FindStringSubmatch(code)
	if m == nil {
		return pp.Value{}, nil, "has Ruby the converter doesn't translate exactly, such as an operator or a literal"
	}
	v, _, why := t.rubyExpr(m[1], "test")
	op, lit := m[2], m[3]
	return v, func(x pp.Value) (bool, string) {
		if op == "" {
			return truthy(x), ""
		}
		var eq bool
		switch {
		case lit == "nil":
			eq = x.Kind == pp.Undef
		case lit == "true" || lit == "false":
			eq = x.Kind == pp.Bool && x.Bool == (lit == "true")
		case lit[0] == '\'' || lit[0] == '"':
			eq = x.Kind == pp.String && x.Str == lit[1:len(lit)-1]
		case x.Kind == pp.Float:
			return false, "compares a number with a fraction to a whole one, which the converter doesn't yet"
		default:
			n, err := strconv.ParseInt(lit, 10, 64)
			if err != nil {
				return false, "compares with a number too big for the converter"
			}
			eq = x.Kind == pp.Int && x.Int == n
		}
		return eq == (op == "=="), ""
	}, why
}

// sigil is what a variable's name is written after in the template's tags.
func (t *eppTmpl) sigil() string {
	if t.ruby {
		return ""
	}
	return "$"
}

// rubyPure are methods of the strings, numbers, lists and hashes Puppet
// passes a template that call nothing of the template's, given no block;
// rubyWords are the keywords plainRuby takes as they are.
const (
	rubyPure = " join split upcase downcase capitalize swapcase strip lstrip rstrip chomp chop chars lines " +
		"to_s to_i to_f to_a to_h inspect length size count first last sort uniq compact flatten reverse keys values " +
		"empty? nil? include? key? has_key? member? start_with? end_with? sub gsub tr delete squeeze center ljust rjust min max sum "
	rubyWords = " true false nil and or not if unless then else "
)

// plainRuby is whether code, the Ruby in an ERB tag, can only read
// values: variables by @x, scope['x'] or scope.lookupvar('x'), the loop
// items named in loops, literals, operators, and the methods in
// rubyPure. Any other name may call a function, as may any other method,
// a constant, a global, a block, a symbol, a backtick or a string that
// interpolates, so code with one isn't plain.
func plainRuby(code string, loops []string) bool {
	word := func(i int) int {
		for i < len(code) && (code[i] == '_' || code[i] >= 'a' && code[i] <= 'z' || code[i] >= 'A' && code[i] <= 'Z' || code[i] >= '0' && code[i] <= '9') {
			i++
		}
		return i
	}
	lower := func(i int) bool { return i < len(code) && (code[i] == '_' || code[i] >= 'a' && code[i] <= 'z') }
	for i := 0; i < len(code); {
		switch c := code[i]; {
		case strings.IndexByte(" \t\n\v\f\r", c) >= 0:
			i++
		case c == '@':
			if !lower(i + 1) {
				return false
			}
			i = word(i + 1)
		case c == '\'' || c == '"':
			j := i + 1
			for ; j < len(code) && code[j] != c; j++ {
				if c == '"' && code[j] == '#' {
					return false
				}
				if code[j] == '\\' {
					j++
				}
			}
			if j >= len(code) {
				return false
			}
			i = j + 1
		case c >= '0' && c <= '9':
			for i++; i < len(code) && (code[i] >= '0' && code[i] <= '9' || code[i] == '_' || code[i] == '.' && i+1 < len(code) && code[i+1] >= '0' && code[i+1] <= '9'); i++ {
			}
		case c == '.' || c == '&' && strings.HasPrefix(code[i:], "&."):
			j := i + 1
			if c == '&' {
				j++
			}
			for j < len(code) && (code[j] == ' ' || code[j] == '\t') {
				j++
			}
			if !lower(j) {
				return false
			}
			k := word(j)
			if k < len(code) && code[k] == '?' {
				k++
			}
			if !strings.Contains(rubyPure, " "+code[j:k]+" ") {
				return false
			}
			i = k
		case lower(i):
			j := word(i)
			w := code[i:j]
			switch {
			case w == "scope" && strings.HasPrefix(code[j:], "["):
			case w == "scope" && strings.HasPrefix(code[j:], ".lookupvar("):
				j += len(".lookupvar")
			case strings.Contains(rubyWords, " "+w+" ") || slices.Contains(loops, w):
			default:
				return false
			}
			i = j
		case strings.IndexByte("+-*/<>=!&|?:,()[]", c) >= 0:
			i++
		default:
			return false
		}
	}
	return true
}
