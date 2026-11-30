// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// argEscape matches a backslash Ansible reads as an escape in a free-form
// line: before a quote or an =, or one parse_kv decodes, such as \n.
var argEscape = regexp.MustCompile(`\\[\\'"abfnrtvxuUN0-7=\n]`)

// splitArgs splits a free-form argument line, such as
// name={{ redis_daemon }} state=restarted, into words as Ansible's
// split_args does: whitespace inside {{ }}, {% %}, {# #} or quotes doesn't
// end a word. It reports false for a line with a block or a quote left
// open, or with an escape, which Ansible decodes and this doesn't.
func splitArgs(s string) ([]string, bool) {
	if argEscape.MatchString(s) {
		return nil, false
	}
	var words []string
	var quote byte
	depth := map[byte]int{} // open blocks by their second character
	start := -1
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		if quote == 0 && depth['{']+depth['%']+depth['#'] == 0 && unicode.IsSpace(r) {
			if start >= 0 {
				words = append(words, s[start:i])
				start = -1
			}
			i += n
			continue
		}
		if start < 0 {
			start = i
		}
		// As in Ansible, quotes count inside a block and blocks inside quotes.
		switch c := s[i]; {
		case c == '"' || c == '\'':
			switch quote {
			case 0:
				quote = c
			case c:
				quote = 0
			}
		case i+1 < len(s) && c == '{' && (s[i+1] == '{' || s[i+1] == '%' || s[i+1] == '#'):
			depth[s[i+1]]++
			n = 2
		case i+1 < len(s) && s[i+1] == '}' && (c == '}' || c == '%' || c == '#'):
			if c == '}' {
				c = '{'
			}
			if depth[c]--; depth[c] < 0 {
				return nil, false
			}
			n = 2
		}
		i += n
	}
	if quote != 0 || depth['{']+depth['%']+depth['#'] != 0 {
		return nil, false
	}
	if start >= 0 {
		words = append(words, s[start:])
	}
	return words, true
}

// unquoteArg takes the outer quotes off a free-form value, as Ansible's
// unquote does.
func unquoteArg(s string) string {
	if len(s) > 1 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}

// commandWords splits a command or shell line as Ansible's parse_kv does,
// or reports false for a line splitArgs refuses or with whitespace other
// than spaces and newlines, which Ansible doesn't split at and splitArgs
// does.
func commandWords(s string) ([]string, bool) {
	if strings.IndexFunc(s, func(r rune) bool { return unicode.IsSpace(r) && r != ' ' && r != '\n' }) >= 0 {
		return nil, false
	}
	return splitArgs(s)
}

// commandArgs takes the options Ansible's parse_kv pulls out of a command or
// shell line, the inlineArgs, and returns the line left and the options. As
// in Ansible, a word goes with the whitespace after it, and any other k=v
// word stays in the command. A line commandWords can't split comes back as
// it is.
func commandArgs(v *yaml.Node) (*yaml.Node, map[string]*yaml.Node) {
	words, ok := commandWords(v.Value)
	if !ok {
		return v, nil
	}
	opts := map[string]*yaml.Node{}
	var rest strings.Builder
	s := v.Value
	for _, w := range words {
		i := strings.Index(s, w)
		k, val, _ := strings.Cut(w, "=")
		if !inlineArgs[k] {
			rest.WriteString(s[:i+len(w)])
			s = s[i+len(w):]
			continue
		}
		opts[k] = &yaml.Node{Kind: yaml.ScalarNode, Value: unquoteArg(strings.TrimSpace(val)), Line: v.Line}
		rest.WriteString(s[:i])
		s = strings.TrimLeft(s[i+len(w):], " \n")
	}
	if len(opts) == 0 {
		return v, nil
	}
	rest.WriteString(s)
	raw := *v
	raw.Value = strings.TrimSpace(rest.String())
	// What's left is text to Ansible, never retyped as YAML 1.1.
	raw.Style = yaml.DoubleQuotedStyle
	return &raw, opts
}

// shlexWord is one argument of a command line as Python's shlex.split
// gives it: its text, with any marks in it, and what surrounds each mark.
type shlexWord struct {
	text   []byte
	marks  []shlexMark
	quoted bool // a quote opened in it, so it stands even when empty
	lit    bool // it has a character that isn't a mark's
}

// shlexMark is a mark in a shlexWord: the quote it's inside, 0 for none,
// and whether only marks come before it in the argument.
type shlexMark struct {
	quote byte
	first bool
}

func (w *shlexWord) add(c byte) { w.text, w.lit = append(w.text, c), true }

// shlexSplit splits s as Python's shlex.split(s) does, which is how
// Ansible's command module reads a free-form command: POSIX mode, no
// comments, so # is plain text. A mark in s is read as one piece of text
// whose characters it can't see. why is Python's error, or says a
// backslash escapes a mark, which depends on the value's first character.
func shlexSplit(s string) (words []shlexWord, why string) {
	const escape = '\\'
	var w shlexWord
	state, esc := byte(' '), byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == 0 {
			if state == escape {
				return nil, "has a backslash before a variable, which escapes the first character of its value"
			}
			j := i + 1 + strings.IndexByte(s[i+1:], 0)
			m := shlexMark{first: !w.lit}
			if state == '\'' || state == '"' {
				m.quote = state
			} else {
				state = 'a'
			}
			w.marks = append(w.marks, m)
			w.text = append(w.text, s[i:j+1]...)
			i = j
			continue
		}
		switch state {
		case ' ', 'a':
			switch {
			case strings.IndexByte(" \t\r\n", c) >= 0:
				if state == 'a' {
					words, w, state = append(words, w), shlexWord{}, ' '
				}
			case c == '\'' || c == '"':
				state, w.quoted = c, true
			case c == escape:
				state, esc = escape, 'a'
			default:
				w.add(c)
				state = 'a'
			}
		case '\'', '"':
			switch {
			case c == state:
				state = 'a'
			case c == escape && state == '"':
				state, esc = escape, '"'
			default:
				w.add(c)
			}
		case escape:
			// Inside double quotes only " and \ are escaped; the
			// backslash stays before anything else.
			if esc == '"' && c != escape && c != '"' {
				w.add(escape)
			}
			w.add(c)
			state = esc
		}
	}
	switch state {
	case '\'', '"':
		return nil, "has a quote left open, so Ansible's command module stops with No closing quotation"
	case escape:
		return nil, "ends in a backslash, so Ansible's command module stops with No escaped character"
	case 'a':
		words = append(words, w)
	}
	return words, ""
}
