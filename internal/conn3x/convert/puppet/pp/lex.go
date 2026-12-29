// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package pp

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

type tokKind uint8

const (
	tEOF    tokKind = iota
	tName           // a lowercase name or bare word, qualified or not; keywords too
	tType           // a capitalized name: a type or resource reference
	tVar            // $name; text is the name without the $
	tString         // a quoted string; parts holds its text and interpolations
	tNumber         // text is as written
	tRegex          // /.../; text is what's between the slashes
	tPunct          // an operator or bracket; text is the operator
	tBad            // a value the reader doesn't take, lexed past whole; text says why
)

type token struct {
	kind  tokKind
	space bool // whitespace or a comment came right before it
	nl    bool // a line break came between it and the token before
	line  int
	text  string
	parts []strPart // a tString's pieces
}

// strPart is a piece of a double-quoted string: literal text, or the
// tokens of a $x or ${...} in it.
type strPart struct {
	lit    string
	interp bool
	toks   []token
	line   int
}

// heredoc is a @(TAG) whose body starts at the next line break.
type heredoc struct {
	tag  string
	line int
}

type lexer struct {
	src      string
	pos      int
	line     int
	depth    int
	toks     []token
	heredocs []heredoc
	space    bool
	nl       bool
	count    int // tokens so far, in every interpolation too
}

// puncts are Puppet's operators, longest first so each is read whole.
var puncts = []string{
	"<<|", "|>>",
	"=>", "+>", "->", "~>", "<-", "<~", "==", "!=", "=~", "!~", "<=", ">=", "<|", "|>", "<<", ">>", "@@",
	"{", "}", "[", "]", "(", ")", ",", ";", ":", "=", "<", ">", "!", "|", "@", "?", "*", "+", "-", "/", "%", ".",
}

func lex(src string) ([]token, *refusal) {
	l := &lexer{src: src, line: 1}
	if err := l.run(false); err != nil {
		return nil, err
	}
	if len(l.heredocs) > 0 {
		return nil, &refusal{l.heredocs[0].line, "has a heredoc tagged " + strconv.Quote(l.heredocs[0].tag) + " with no end"}
	}
	l.toks = append(l.toks, token{kind: tEOF, line: l.line, nl: true, space: true})
	return l.toks, nil
}

func isLower(c byte) bool { return c >= 'a' && c <= 'z' }
func isUpper(c byte) bool { return c >= 'A' && c <= 'Z' }
func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isWord(c byte) bool  { return isLower(c) || isUpper(c) || isDigit(c) || c == '_' }

func (l *lexer) peekc(n int) byte {
	if l.pos+n < len(l.src) {
		return l.src[l.pos+n]
	}
	return 0
}

func (l *lexer) emit(t token) {
	t.space, t.nl = l.space, l.nl
	l.space, l.nl = false, false
	l.toks = append(l.toks, t)
	l.count++
}

// tooMany is the refusal for a file of more than maxTokens tokens.
func (l *lexer) tooMany() *refusal {
	if l.count > maxTokens {
		return &refusal{l.line, "has more than " + strconv.Itoa(maxTokens) + " tokens"}
	}
	return nil
}

// run lexes to the end of src, or, inBrace, to the } that closes a ${.
func (l *lexer) run(inBrace bool) *refusal {
	braces := 0
	for l.pos < len(l.src) {
		if err := l.tooMany(); err != nil {
			return err
		}
		c := l.src[l.pos]
		switch {
		case c == '\n':
			l.pos++
			l.line++
			l.space, l.nl = true, true
			if len(l.heredocs) > 0 {
				if inBrace {
					return &refusal{l.line - 1, "has a heredoc inside an interpolation"}
				}
				if err := l.heredocBodies(); err != nil {
					return err
				}
			}
		case c == ' ' || c == '\t' || c == '\r':
			l.pos++
			l.space = true
		case c == '#':
			for l.pos < len(l.src) && l.src[l.pos] != '\n' {
				l.pos++
			}
			l.space = true
		case c == '/' && l.peekc(1) == '*':
			end := strings.Index(l.src[l.pos+2:], "*/")
			if end < 0 {
				return &refusal{l.line, "has a /* comment with no */"}
			}
			body := l.src[l.pos : l.pos+2+end+2]
			if len(l.heredocs) > 0 && strings.Contains(body, "\n") {
				return &refusal{l.line, "has a heredoc on a line a comment carries on from"}
			}
			l.line += strings.Count(body, "\n")
			l.pos += len(body)
			l.space = true
		case c == '$':
			if err := l.variable(); err != nil {
				return err
			}
		// A bare name first in ${} is a variable's, which may start with _.
		case isLower(c) || c == ':' && l.peekc(1) == ':' && isLower(l.peekc(2)) || inBrace && len(l.toks) == 0 && c == '_' && isWord(l.peekc(1)):
			l.word(tName)
		case isUpper(c):
			l.word(tType)
		case isDigit(c):
			if err := l.number(); err != nil {
				return err
			}
		case c == '\'' || c == '"':
			if err := l.str(c); err != nil {
				return err
			}
		case c == '@' && l.peekc(1) == '(':
			if err := l.heredocTag(); err != nil {
				return err
			}
		case c == '/' && l.regexOK():
			if err := l.regex(); err != nil {
				return err
			}
		default:
			op := ""
			for _, p := range puncts {
				if strings.HasPrefix(l.src[l.pos:], p) {
					op = p
					break
				}
			}
			if op == "" {
				return &refusal{l.line, "has the character " + strconv.Quote(l.src[l.pos:l.pos+1]) + ", which the reader doesn't take outside a string"}
			}
			if inBrace {
				switch op {
				case "{":
					braces++
				case "}":
					if braces == 0 {
						l.pos++
						return nil
					}
					braces--
				}
			}
			l.emit(token{kind: tPunct, line: l.line, text: op})
			l.pos += len(op)
		}
	}
	if inBrace {
		return &refusal{l.line, "has a ${ with no } in a string"}
	}
	return nil
}

// regexOK is whether a / here starts a regex: it does unless it follows
// a value, where it would divide.
func (l *lexer) regexOK() bool {
	if len(l.toks) == 0 {
		return true
	}
	t := l.toks[len(l.toks)-1]
	switch t.kind {
	case tVar, tNumber, tString, tType, tRegex, tBad:
		return false
	case tName:
		return keywords[t.text]
	case tPunct:
		return t.text != ")" && t.text != "]"
	}
	return true
}

// word reads a name, or a type name when kind is tType, with its :: parts.
func (l *lexer) word(kind tokKind) {
	start, line := l.pos, l.line
	if l.src[l.pos] == ':' {
		l.pos += 2
	}
	for {
		for l.pos < len(l.src) && isWord(l.src[l.pos]) {
			l.pos++
		}
		next := l.peekc(2)
		if l.peekc(0) != ':' || l.peekc(1) != ':' || kind == tName && !isLower(next) || kind == tType && !isUpper(next) {
			break
		}
		l.pos += 2
	}
	text := l.src[start:l.pos]
	switch {
	case l.peekc(0) == '-' && isWord(l.peekc(1)):
		for l.pos < len(l.src) && (isWord(l.src[l.pos]) || l.src[l.pos] == '-') {
			l.pos++
		}
		l.emit(token{kind: tBad, line: line, text: "has the bare word " + l.src[start:l.pos] + " with a hyphen in it; quote it"})
	case l.peekc(0) == ':' && l.peekc(1) == ':' && isWord(l.peekc(2)):
		for l.pos < len(l.src) && (isWord(l.src[l.pos]) || l.src[l.pos] == ':') {
			l.pos++
		}
		l.emit(token{kind: tBad, line: line, text: "has the name " + l.src[start:l.pos] + ", whose parts don't all start with the same case"})
	default:
		l.emit(token{kind: kind, line: line, text: text})
	}
}

// varName reads a variable's name at the lexer's position, after the $,
// and returns it, or "" when there's none.
func (l *lexer) varName() string {
	start := l.pos
	if isDigit(l.peekc(0)) {
		for l.pos < len(l.src) && isDigit(l.src[l.pos]) {
			l.pos++
		}
		return l.src[start:l.pos]
	}
	if l.peekc(0) == ':' && l.peekc(1) == ':' {
		l.pos += 2
	}
	for {
		if c := l.peekc(0); !isLower(c) && c != '_' {
			l.pos = start
			return ""
		}
		for l.pos < len(l.src) && isWord(l.src[l.pos]) {
			l.pos++
		}
		if c := l.peekc(2); l.peekc(0) != ':' || l.peekc(1) != ':' || !isLower(c) && c != '_' {
			return l.src[start:l.pos]
		}
		l.pos += 2
	}
}

func (l *lexer) variable() *refusal {
	l.pos++
	name := l.varName()
	if name == "" {
		return &refusal{l.line, "has a $ with no variable name after it"}
	}
	if l.peekc(0) == ':' && l.peekc(1) == ':' && isWord(l.peekc(2)) {
		start := l.pos
		for l.pos < len(l.src) && (isWord(l.src[l.pos]) || l.src[l.pos] == ':') {
			l.pos++
		}
		l.emit(token{kind: tBad, line: l.line, text: "has $" + name + l.src[start:l.pos] + ", a name the reader doesn't take"})
		return nil
	}
	l.emit(token{kind: tVar, line: l.line, text: name})
	return nil
}

func (l *lexer) number() *refusal {
	start := l.pos
	if l.peekc(0) == '0' && (l.peekc(1) == 'x' || l.peekc(1) == 'X') {
		l.pos += 2
		for c := l.peekc(0); isDigit(c) || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'; c = l.peekc(0) {
			l.pos++
		}
	} else {
		for isDigit(l.peekc(0)) {
			l.pos++
		}
		if l.peekc(0) == '.' && isDigit(l.peekc(1)) {
			l.pos++
			for isDigit(l.peekc(0)) {
				l.pos++
			}
		}
		if c := l.peekc(0); c == 'e' || c == 'E' {
			l.pos++
			if c := l.peekc(0); c == '+' || c == '-' {
				l.pos++
			}
			for isDigit(l.peekc(0)) {
				l.pos++
			}
		}
	}
	if isWord(l.peekc(0)) || l.peekc(0) == '.' {
		for l.pos < len(l.src) && (isWord(l.src[l.pos]) || l.src[l.pos] == '.') {
			l.pos++
		}
		return &refusal{l.line, "has the number " + l.src[start:l.pos] + ", which the reader can't read"}
	}
	l.emit(token{kind: tNumber, line: l.line, text: l.src[start:l.pos]})
	return nil
}

func (l *lexer) regex() *refusal {
	start := l.pos + 1
	for i := start; i < len(l.src); i++ {
		switch l.src[i] {
		case '\\':
			i++
		case '\n':
			return &refusal{l.line, "has a regex that runs past the end of its line"}
		case '/':
			l.emit(token{kind: tRegex, line: l.line, text: l.src[start:i]})
			l.pos = i + 1
			return nil
		}
	}
	return &refusal{l.line, "has a regex with no closing /"}
}

// escaped and escapes are the letters after a backslash in a
// double-quoted string, and what each means; \u is read on its own.
const escaped, escapes = "\\\"'$nrts", "\\\"'$\n\r\t "

// str reads a quoted string. A string the reader can't take whole is a
// tBad, read to its end, so the tokens after it still line up.
func (l *lexer) str(q byte) *refusal {
	line := l.line
	l.pos++
	var parts []strPart
	var lit strings.Builder
	bad := ""
	flush := func() {
		if lit.Len() > 0 {
			parts = append(parts, strPart{lit: lit.String(), line: line})
			lit.Reset()
		}
	}
	for {
		if l.pos >= len(l.src) {
			return &refusal{line, "has a string with no closing quote"}
		}
		c := l.src[l.pos]
		switch {
		case c == q:
			l.pos++
			flush()
			if bad != "" {
				l.emit(token{kind: tBad, line: line, text: bad})
			} else {
				l.emit(token{kind: tString, line: line, parts: parts})
			}
			return nil
		case c == '\n':
			if len(l.heredocs) > 0 {
				return &refusal{l.line, "has a heredoc on a line a string carries on from"}
			}
			l.line++
			lit.WriteByte(c)
			l.pos++
		case c == '\\' && q == '\'':
			if n := l.peekc(1); n == '\\' || n == '\'' {
				lit.WriteByte(n)
				l.pos += 2
			} else {
				lit.WriteByte(c)
				l.pos++
			}
		case c == '\\':
			n := l.peekc(1)
			if e := strings.IndexByte(escaped, n); e >= 0 && n != 0 {
				lit.WriteByte(escapes[e])
				l.pos += 2
				break
			}
			if n == 'u' {
				r, size := unicodeEscape(l.src[l.pos:min(len(l.src), l.pos+maxEscape)])
				if size > 0 {
					lit.WriteRune(r)
					l.pos += size
					break
				}
			}
			r, size := utf8.DecodeRuneInString(l.src[l.pos+1:])
			if bad == "" {
				bad = "has a string with the escape " + strconv.Quote(`\`+string(r)) + ", which Puppet doesn't define"
			}
			if n == '\n' {
				if len(l.heredocs) > 0 {
					return &refusal{l.line, "has a heredoc on a line a string carries on from"}
				}
				l.line++
			}
			l.pos += 1 + size
		case c == '$' && q == '"' && l.peekc(1) == '{':
			flush()
			if l.depth >= maxDepth {
				return &refusal{l.line, "nests interpolations deeper than " + strconv.Itoa(maxDepth)}
			}
			pline := l.line
			l.pos += 2
			outer, space, nl := l.toks, l.space, l.nl
			l.toks, l.space, l.nl = nil, false, false
			l.depth++
			err := l.run(true)
			l.depth--
			inner := l.toks
			l.toks, l.space, l.nl = outer, space, nl
			if err != nil {
				return err
			}
			parts = append(parts, strPart{interp: true, toks: inner, line: pline})
		case c == '$' && q == '"':
			l.pos++
			start := l.pos
			name := l.varName()
			if name == "" {
				if isUpper(l.peekc(0)) && bad == "" {
					bad = "has $ and a capital letter in a string, which isn't a variable Puppet takes; write \\$ for a $"
				}
				lit.WriteByte('$')
				break
			}
			flush()
			switch {
			case bad != "":
			case l.peekc(0) == '[':
				bad = "has [ right after $" + name + " in a string; write ${" + l.src[start:l.pos] + "[...]}"
			case l.peekc(0) == ':' && l.peekc(1) == ':' && isWord(l.peekc(2)):
				bad = "has $" + name + ":: and more in a string; write ${" + name + "}:: for the variable $" + name + ", or name the whole variable in ${}"
			}
			parts = append(parts, strPart{interp: true, toks: []token{{kind: tVar, line: l.line, text: name}}, line: l.line})
			l.count++
			if err := l.tooMany(); err != nil {
				return err
			}
		default:
			lit.WriteByte(c)
			l.pos++
		}
	}
}

// maxEscape is the longest escape there is, \u{10FFFF}: str passes
// unicodeEscape no more than that, so a \u{ with no } costs no more than
// a short one.
const maxEscape = len(`\u{10FFFF}`)

// unicodeEscape reads \uXXXX or \u{X...} at the start of s, or returns a
// size of 0.
func unicodeEscape(s string) (rune, int) {
	hex := func(h string) (rune, bool) {
		var r rune
		for i := 0; i < len(h); i++ {
			c := h[i]
			switch {
			case isDigit(c):
				r = r*16 + rune(c-'0')
			case c >= 'a' && c <= 'f':
				r = r*16 + rune(c-'a'+10)
			case c >= 'A' && c <= 'F':
				r = r*16 + rune(c-'A'+10)
			default:
				return 0, false
			}
		}
		return r, h != "" && r <= 0x10ffff && (r < 0xd800 || r > 0xdfff)
	}
	if strings.HasPrefix(s, `\u{`) {
		end := strings.IndexByte(s, '}')
		if end < 0 {
			return 0, 0
		}
		if r, ok := hex(s[3:end]); ok {
			return r, end + 1
		}
		return 0, 0
	}
	if len(s) >= 6 {
		if r, ok := hex(s[2:6]); ok {
			return r, 6
		}
	}
	return 0, 0
}

// heredocTag reads @(TAG), with its optional quotes, :syntax and /flags,
// and leaves the body for the next line break. The heredoc itself is a
// value the reader doesn't take yet.
func (l *lexer) heredocTag() *refusal {
	end := strings.IndexAny(l.src[l.pos:], ")\n")
	if end < 0 || l.src[l.pos+end] != ')' {
		return &refusal{l.line, "has a @( heredoc with no ) on its line"}
	}
	spec := l.src[l.pos+2 : l.pos+end]
	tag := spec
	if i := strings.IndexAny(tag, ":/"); i >= 0 {
		tag = tag[:i]
	}
	tag = strings.TrimSpace(tag)
	if len(tag) >= 2 && tag[0] == '"' && tag[len(tag)-1] == '"' {
		tag = tag[1 : len(tag)-1]
	}
	if tag == "" || strings.ContainsAny(tag, `"`) {
		return &refusal{l.line, "has a heredoc whose tag " + strconv.Quote(spec) + " the reader can't read"}
	}
	l.heredocs = append(l.heredocs, heredoc{tag: tag, line: l.line})
	l.emit(token{kind: tBad, line: l.line, text: "has a heredoc, which the reader doesn't take yet"})
	l.pos += end + 1
	return nil
}

// heredocBodies skips the bodies of the heredocs waiting on the line
// that just ended, each up to the line that ends it: its tag alone, after
// an optional | and -.
func (l *lexer) heredocBodies() *refusal {
	for _, h := range l.heredocs {
		for {
			if l.pos >= len(l.src) {
				return &refusal{h.line, "has a heredoc tagged " + strconv.Quote(h.tag) + " with no end"}
			}
			eol := strings.IndexByte(l.src[l.pos:], '\n')
			line := l.src[l.pos:]
			if eol >= 0 {
				line = line[:eol]
			}
			l.pos += len(line)
			if eol >= 0 {
				l.pos++
				l.line++
			}
			t := strings.TrimLeft(line, " \t")
			t = strings.TrimLeft(strings.TrimPrefix(t, "|"), " \t")
			t = strings.TrimLeft(strings.TrimPrefix(t, "-"), " \t")
			if strings.TrimRight(t, " \t\r") == h.tag {
				break
			}
		}
	}
	l.heredocs = nil
	return nil
}
