// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package convert

import (
	"fmt"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"
)

// UnprovableRegexp says why a Python regexp, the argument arg, might not match what the same
// text matches in Go, or "" when it can't differ. It lists what is safe, not
// what's known to differ, so anything unforeseen is refused.
func UnprovableRegexp(arg, p string) string {
	refuse := func(what, why string) string {
		return fmt.Sprintf("has a %s using %s, %s; rewrite it without that or use a guarded command step", arg, what, why)
	}
	inClass := false
	for i := 0; i < len(p); i++ {
		c := p[i]
		next := byte(0)
		if i+1 < len(p) {
			next = p[i+1]
		}
		switch {
		case c == '\\':
			if (next >= '0' && next <= '9') || (next >= 'a' && next <= 'z') || (next >= 'A' && next <= 'Z') {
				if !strings.ContainsRune("tnrfvaA", rune(next)) {
					return refuse(`\`+string(next), "which means something else in Python, such as Unicode rather than ASCII classes, or a backreference Go doesn't have")
				}
			}
			i++
		case inClass:
			if c == '[' && next == ':' {
				return refuse("[:", "a POSIX class in Go and plain characters in Python")
			}
			inClass = c != ']'
		case c == '[':
			inClass = true
			if next == '^' {
				i++
				next = 0
				if i+1 < len(p) {
					next = p[i+1]
				}
			}
			if next == ']' {
				i++
			}
		case c == '(' && next == '?':
			if !strings.HasPrefix(p[i:], "(?:") && !strings.HasPrefix(p[i:], "(?P<") {
				return refuse(p[i:min(i+3, len(p))], "a lookaround, flag or group form that Go lacks or reads differently")
			}
		case c == '{' && next == ',':
			return refuse("{,n}", "a repeat in Python and plain text in Go")
		}
	}
	re, err := syntax.Parse(p, syntax.Perl)
	if err != nil {
		return "has a " + arg + " Go can't compile: " + err.Error()
	}
	if nullable(re) {
		return refuse("a pattern that can match nothing", "where Python and Go replace different empty matches")
	}
	if loopsOnEmpty(re) {
		return refuse("a repeat of something that can match nothing", "where Python and Go can capture differently")
	}
	return ""
}

func nullable(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpLiteral, syntax.OpCharClass, syntax.OpAnyChar, syntax.OpAnyCharNotNL, syntax.OpNoMatch:
		return false
	case syntax.OpCapture, syntax.OpPlus:
		return nullable(re.Sub[0])
	case syntax.OpRepeat:
		return re.Min == 0 || nullable(re.Sub[0])
	case syntax.OpConcat:
		for _, sub := range re.Sub {
			if !nullable(sub) {
				return false
			}
		}
		return true
	case syntax.OpAlternate:
		for _, sub := range re.Sub {
			if nullable(sub) {
				return true
			}
		}
		return false
	}
	return true // stars, optionals and anchors
}

func loopsOnEmpty(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpStar, syntax.OpPlus, syntax.OpQuest, syntax.OpRepeat:
		if nullable(re.Sub[0]) {
			return true
		}
	}
	for _, sub := range re.Sub {
		if loopsOnEmpty(sub) {
			return true
		}
	}
	return false
}

var groupName = regexp.MustCompile(`^(0|[1-9][0-9]*|[A-Za-z_][A-Za-z0-9_]*)$`)

// GoTemplate rewrites a Python replacement for Go: backreferences become
// ${n}, and a dollar sign, plain text in Python, becomes $$. A reference to
// a group that isn't there is an error in Python, and only blank in Go.
// arg and pattern name the replacement and its regexp in tool's arguments.
func GoTemplate(py string, re *regexp.Regexp, arg, pattern, tool string) (string, string) {
	escapes := map[byte]string{'\\': `\`, 'n': "\n", 't': "\t", 'r': "\r", 'f': "\f", 'v': "\v", 'a': "\a", 'b': "\b"}
	var b strings.Builder
	ref := func(name string) string {
		n, err := strconv.Atoi(name)
		if (err == nil && n > re.NumSubexp()) || (err != nil && re.SubexpIndex(name) < 0) {
			return fmt.Sprintf(`has a %s naming group %s, which %s doesn't have, so %s fails`, arg, name, pattern, tool)
		}
		b.WriteString("${" + name + "}")
		return ""
	}
	for i := 0; i < len(py); i++ {
		switch c := py[i]; {
		case c == '$':
			b.WriteString("$$")
		case c != '\\':
			b.WriteByte(c)
		case i+1 == len(py):
			return "", fmt.Sprintf(`has a %s ending in a lone \, which %s fails on`, arg, tool)
		default:
			i++
			next := py[i]
			if v, ok := escapes[next]; ok {
				b.WriteString(v)
				continue
			}
			var name string
			switch {
			case next >= '1' && next <= '9' && (i+1 == len(py) || py[i+1] < '0' || py[i+1] > '9'):
				name = string(next)
			case next == 'g' && i+1 < len(py) && py[i+1] == '<' && strings.IndexByte(py[i:], '>') > 0:
				end := i + strings.IndexByte(py[i:], '>')
				name = py[i+2 : end]
				i = end
				if !groupName.MatchString(name) {
					return "", fmt.Sprintf(`has a %s with the reference \g<%s>, which the converter can't read`, arg, name)
				}
			default:
				return "", fmt.Sprintf(`has a %s with \%c, which the converter can't prove means the same in Conn3x`, arg, next)
			}
			if why := ref(name); why != "" {
				return "", why
			}
		}
	}
	return b.String(), ""
}
