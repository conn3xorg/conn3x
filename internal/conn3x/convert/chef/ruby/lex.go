// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ruby

import (
	"fmt"
	"strings"
)

type tokKind int

const (
	tEOF     tokKind = iota
	tNewline         // a line break or ; that ends a statement
	tIdent           // a name, with a trailing ? or ! when it has one
	tConst           // a name starting with a capital: a Ruby constant
	tLabel           // name: as a hash key
	tString          // a quoted string: parts holds its text and #{} pieces
	tSymbol          // :name; text is the name
	tInt             // text is as written
	tWords           // %w(...); words holds them
	tPunct           // operators and brackets; text is the operator
	tBad             // Ruby the reader doesn't take, read past whole; text says what
)

type token struct {
	kind  tokKind
	text  string
	line  int
	space bool // whitespace came right before it
	parts []strPart
	words []string
}

// strPart is a piece of a double-quoted string: literal text, or the
// tokens of a #{} in it.
type strPart struct {
	lit    string
	interp []token
	line   int
}

// lexer splits src into tokens. Anything that would need Ruby run to know
// where it ends, the lexer still reads past whole, so the statements after
// it line up.
type lexer struct {
	src     string
	pos     int
	line    int
	depth   int
	toks    []token
	heredoc []heredoc // waiting for the line break that starts their bodies
}

type heredoc struct {
	id     string
	indent bool // <<- or <<~: the terminator may be indented
	line   int
}

// lexErr is where and why the lexer stopped.
type lexErr struct {
	line int
	why  string
}

func lex(src string) ([]token, *lexErr) {
	l := &lexer{src: src, line: 1}
	if l.atLineStart("=begin") {
		if err := l.blockComment(); err != nil {
			return nil, err
		}
	}
	toks, err := l.run("")
	if err != nil {
		return nil, err
	}
	return append(toks, token{kind: tEOF, line: l.line}), nil
}

func isIdentStart(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}

func isIdent(c byte) bool { return isIdentStart(c) || c >= '0' && c <= '9' }

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// rubySpace is the whitespace Ruby skips between tokens and splits %w on.
func rubySpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\v' || c == '\f' || c == '\r'
}

func (l *lexer) peek(i int) byte {
	if l.pos+i < len(l.src) {
		return l.src[l.pos+i]
	}
	return 0
}

// valueNext is whether a value, not an operator, can come next: Ruby's own
// rule for telling a regexp or %w from a division or modulo.
func (l *lexer) valueNext(space bool) bool {
	if len(l.toks) == 0 {
		return true
	}
	t := l.toks[len(l.toks)-1]
	switch t.kind {
	case tNewline, tLabel:
		return true
	case tPunct:
		return t.text != ")" && t.text != "]" && t.text != "}"
	case tIdent:
		// A method call's first argument after a space: package %w(a b).
		return keywords[t.text] || space && l.peek(1) != ' ' && l.peek(1) != '='
	}
	return false
}

// run reads tokens until the end, or until the } that closes a #{ when
// closer is "}".
func (l *lexer) run(closer string) ([]token, *lexErr) {
	l.depth++
	defer func() { l.depth-- }()
	if l.depth > maxDepth {
		return nil, &lexErr{l.line, fmt.Sprintf("nests deeper than %d levels", maxDepth)}
	}
	saved := l.toks
	l.toks = nil
	defer func() { l.toks = saved }()
	braces := 0
	space := false
	start := l.line
	emit := func(k tokKind, text string) {
		l.toks = append(l.toks, token{kind: k, text: text, line: start, space: space})
		space = false
	}
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		start = l.line
		switch {
		case rubySpace(c):
			l.pos++
			space = true
			continue
		case c == '\\' && l.peek(1) == '\n':
			l.pos += 2
			l.line++
			space = true
			continue
		case c == '#':
			for l.pos < len(l.src) && l.src[l.pos] != '\n' {
				l.pos++
			}
			continue
		case c == '\n':
			l.pos++
			l.line++
			if closer == "" && l.atLineStart("=begin") {
				if err := l.blockComment(); err != nil {
					return nil, err
				}
			}
			if closer == "" && l.atLineStart("__END__") {
				l.pos = len(l.src)
			}
			if err := l.heredocBodies(); err != nil {
				return nil, err
			}
			emit(tNewline, "\n")
			continue
		case c == ';':
			l.pos++
			emit(tNewline, ";")
			continue
		}
		// What's left is a token; space says whether whitespace came first.
		switch {
		case c == '}' && closer == "}" && braces == 0:
			l.pos++
			return l.toks, nil
		case isIdentStart(c):
			j := l.pos
			for j < len(l.src) && isIdent(l.src[j]) {
				j++
			}
			// A ? or ! ends a method name unless it starts != or ?: or ==.
			if j < len(l.src) && (l.src[j] == '?' || l.src[j] == '!') && (j+1 >= len(l.src) || l.src[j+1] != '=') {
				j++
			}
			word := l.src[l.pos:j]
			l.pos = j
			switch {
			case l.peek(0) == ':' && l.peek(1) != ':' && word[len(word)-1] != '?' && word[len(word)-1] != '!':
				l.pos++
				emit(tLabel, word)
			case word[0] >= 'A' && word[0] <= 'Z':
				emit(tConst, word)
			default:
				emit(tIdent, word)
			}
		case isDigit(c):
			j := l.pos
			for j < len(l.src) && (isIdent(l.src[j]) || l.src[j] == '.' && j+1 < len(l.src) && isDigit(l.src[j+1])) {
				j++
			}
			emit(tInt, l.src[l.pos:j])
			l.pos = j
		case c == '\'':
			s, err := l.single()
			if err != nil {
				return nil, err
			}
			emit(tString, "")
			l.toks[len(l.toks)-1].parts = []strPart{{lit: s, line: start}}
		case c == '"' || c == '`':
			parts, err := l.double(c)
			if err != nil {
				return nil, err
			}
			if c == '`' {
				emit(tBad, "runs a shell command in backquotes")
				continue
			}
			emit(tString, "")
			l.toks[len(l.toks)-1].parts = parts
		case c == ':' && l.peek(1) == ':':
			l.pos += 2
			emit(tPunct, "::")
		case c == ':' && isIdentStart(l.peek(1)):
			j := l.pos + 1
			for j < len(l.src) && isIdent(l.src[j]) {
				j++
			}
			if j < len(l.src) && (l.src[j] == '?' || l.src[j] == '!' || l.src[j] == '=') && (j+1 >= len(l.src) || l.src[j+1] != '=' && l.src[j+1] != '>' && l.src[j+1] != '~') {
				j++
			}
			emit(tSymbol, l.src[l.pos+1:j])
			l.pos = j
		case c == ':' && (l.peek(1) == '"' || l.peek(1) == '\''):
			l.pos++
			var err *lexErr
			if l.peek(0) == '"' {
				_, err = l.double('"')
			} else {
				_, err = l.single()
			}
			if err != nil {
				return nil, err
			}
			emit(tBad, "has a quoted symbol")
		case c == '%' && l.valueNext(space) && l.percentOpens():
			kind, words, escaped, err := l.percent()
			if err != nil {
				return nil, err
			}
			if kind != 'w' || escaped {
				emit(tBad, fmt.Sprintf("has a %%%c literal", kind)+map[bool]string{true: " with a backslash"}[escaped])
				continue
			}
			emit(tWords, "")
			l.toks[len(l.toks)-1].words = words
		case c == '/' && l.valueNext(space):
			if err := l.regexp(); err != nil {
				return nil, err
			}
			emit(tBad, "has a regular expression")
		case c == '<' && l.peek(1) == '<' && l.valueNext(space) && l.heredocStart():
			// heredocStart queued the body; the rest of the line goes on.
			emit(tBad, "has a heredoc string")
		case c == '?' && (len(l.toks) == 0 || space || l.toks[len(l.toks)-1].kind == tPunct) && l.peek(1) != 0 && !rubySpace(l.peek(1)) && l.peek(1) != '\n' && !isIdent(l.peek(2)):
			// ?a, a character literal; ?\n takes one more.
			l.pos += 2
			if l.src[l.pos-1] == '\\' && l.pos < len(l.src) {
				l.pos++
			}
			emit(tBad, "has a character literal")
		case c == '@' || c == '$':
			j := l.pos + 1
			for j < len(l.src) && (l.src[j] == '@' || isIdent(l.src[j])) {
				j++
			}
			if j == l.pos+1 && j < len(l.src) {
				j++ // $!, $0 and the like
			}
			name := l.src[l.pos:j]
			l.pos = j
			emit(tBad, "reads "+name)
		default:
			op := l.operator()
			l.pos += len(op)
			switch op {
			case "{":
				braces++
			case "}":
				braces--
			}
			emit(tPunct, op)
		}
	}
	if closer != "" {
		return nil, &lexErr{l.line, "has a #{ that doesn't close"}
	}
	if len(l.heredoc) > 0 {
		h := l.heredoc[0]
		return nil, &lexErr{h.line, fmt.Sprintf("has a heredoc whose %s never comes", h.id)}
	}
	return l.toks, nil
}

var operators = []string{
	"**=", "<=>", "===", "...", "<<=", ">>=", "&&=", "||=",
	"=>", "==", "!=", "=~", "!~", ">=", "<=", "&&", "||", "<<", ">>", "+=", "-=", "*=", "/=", "%=", "|=", "&=", "^=", "**", "..", "->", "&.",
}

func (l *lexer) operator() string {
	for _, op := range operators {
		if strings.HasPrefix(l.src[l.pos:], op) {
			return op
		}
	}
	return l.src[l.pos : l.pos+1]
}

// atLineStart is whether the line at l.pos starts with word, then
// whitespace or its end, as =begin, =end and __END__ must.
func (l *lexer) atLineStart(word string) bool {
	if !strings.HasPrefix(l.src[l.pos:], word) {
		return false
	}
	j := l.pos + len(word)
	return j == len(l.src) || rubySpace(l.src[j]) || l.src[j] == '\n'
}

// blockComment skips =begin to =end, both at the start of a line.
func (l *lexer) blockComment() *lexErr {
	start := l.line
	for {
		i := strings.IndexByte(l.src[l.pos:], '\n')
		if i < 0 {
			return &lexErr{start, "has an =begin with no =end"}
		}
		end := l.atLineStart("=end")
		l.pos += i + 1
		l.line++
		if end {
			return nil
		}
	}
}

// single reads a single-quoted string, where only \\ and \' are escapes.
func (l *lexer) single() (string, *lexErr) {
	start := l.line
	var b strings.Builder
	for l.pos++; l.pos < len(l.src); l.pos++ {
		c := l.src[l.pos]
		switch {
		case c == '\\' && (l.peek(1) == '\\' || l.peek(1) == '\''):
			l.pos++
			b.WriteByte(l.src[l.pos])
		case c == '\'':
			l.pos++
			return b.String(), nil
		default:
			if c == '\n' {
				l.line++
			}
			b.WriteByte(c)
		}
	}
	return "", &lexErr{start, "has a string that doesn't close"}
}

// escapes are the backslash escapes of a double-quoted string the reader
// takes. Ruby has more (octal, \u, \x, \M-, \C-) and drops the backslash
// from any other letter; those strings stay for review.
var escapes = map[byte]string{
	'\\': "\\", '"': "\"", '\'': "'", '#': "#", 'n': "\n", 't': "\t", 'r': "\r",
	's': " ", 'e': "\x1b", 'a': "\a", 'b': "\b", 'f': "\f", 'v': "\v",
}

// double reads a double-quoted (or backquoted) string into its literal
// text and the tokens of each #{}. An escape or #@ the reader doesn't take
// becomes a tBad token in the part list, so the parser refuses the string.
func (l *lexer) double(quote byte) ([]strPart, *lexErr) {
	start := l.line
	var parts []strPart
	var b strings.Builder
	line := l.line
	flush := func() {
		if b.Len() > 0 {
			parts = append(parts, strPart{lit: b.String(), line: line})
			b.Reset()
		}
		line = l.line
	}
	bad := func(why string) {
		flush()
		parts = append(parts, strPart{interp: []token{{kind: tBad, text: why, line: l.line}}, line: l.line})
	}
	for l.pos++; l.pos < len(l.src); {
		c := l.src[l.pos]
		switch {
		case c == quote:
			l.pos++
			flush()
			if parts == nil {
				parts = []strPart{{line: start}}
			}
			return parts, nil
		case c == '\\':
			e := l.peek(1)
			if s, ok := escapes[e]; ok {
				b.WriteString(s)
			} else if e == '0' && !isDigit(l.peek(2)) {
				b.WriteByte(0)
			} else {
				bad(fmt.Sprintf("has the escape \\%c in a string", e))
			}
			if e == '\n' {
				l.line++
			}
			l.pos += 2
		case c == '#' && l.peek(1) == '{':
			flush()
			l.pos += 2
			toks, err := l.run("}")
			if err != nil {
				return nil, err
			}
			parts = append(parts, strPart{interp: toks, line: line})
			line = l.line
		case c == '#' && (l.peek(1) == '@' || l.peek(1) == '$'):
			bad("interpolates " + string(l.peek(1)) + " in a string")
			l.pos += 2
		default:
			if c == '\n' {
				l.line++
			}
			b.WriteByte(c)
			l.pos++
		}
	}
	return nil, &lexErr{start, "has a string that doesn't close"}
}

func (l *lexer) percentOpens() bool {
	c := l.peek(1)
	if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
		c = l.peek(2)
	}
	return c != 0 && !isIdent(c) && !rubySpace(c) && c != '\n' && c != '='
}

// percent reads a %w( ) or any other % literal, with nested brackets.
func (l *lexer) percent() (kind byte, words []string, escaped bool, err *lexErr) {
	start := l.line
	kind = 'Q'
	l.pos++
	if c := l.src[l.pos]; c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
		kind = c
		l.pos++
	}
	open := l.src[l.pos]
	closeCh := map[byte]byte{'(': ')', '[': ']', '{': '}', '<': '>'}[open]
	if closeCh == 0 {
		closeCh = open
	}
	l.pos++
	depth := 0
	from := l.pos
	for ; l.pos < len(l.src); l.pos++ {
		c := l.src[l.pos]
		switch {
		case c == '\n':
			l.line++
		case c == '\\':
			escaped = true
			l.pos++
			if l.pos < len(l.src) && l.src[l.pos] == '\n' {
				l.line++
			}
		case c == open && open != closeCh:
			depth++
		case c == closeCh && depth > 0:
			depth--
		case c == closeCh:
			body := l.src[from:l.pos]
			l.pos++
			return kind, strings.FieldsFunc(body, func(r rune) bool { return r < 0x80 && (rubySpace(byte(r)) || r == '\n') }), escaped, nil
		}
	}
	return 0, nil, false, &lexErr{start, "has a % literal that doesn't close"}
}

// regexp reads past a /regexp/ and its flags.
func (l *lexer) regexp() *lexErr {
	start := l.line
	for l.pos++; l.pos < len(l.src); l.pos++ {
		switch l.src[l.pos] {
		case '\\':
			l.pos++
		case '\n':
			l.line++
		case '/':
			l.pos++
			for l.pos < len(l.src) && isIdent(l.src[l.pos]) {
				l.pos++
			}
			return nil
		}
	}
	return &lexErr{start, "has a regular expression that doesn't close"}
}

// heredocStart reads <<ID, <<-ID, <<~ID or a quoted ID, and queues the
// body for the next line break. It says false, reading nothing, for <<
// that isn't one.
func (l *lexer) heredocStart() bool {
	j := l.pos + 2
	indent := false
	if j < len(l.src) && (l.src[j] == '-' || l.src[j] == '~') {
		indent = true
		j++
	}
	var id string
	switch {
	case j < len(l.src) && (l.src[j] == '\'' || l.src[j] == '"' || l.src[j] == '`'):
		k := strings.IndexByte(l.src[j+1:], l.src[j])
		if k < 0 || strings.Contains(l.src[j+1:j+1+k], "\n") {
			return false
		}
		id = l.src[j+1 : j+1+k]
		j += k + 2
	case j < len(l.src) && isIdentStart(l.src[j]):
		k := j
		for k < len(l.src) && isIdent(l.src[k]) {
			k++
		}
		id = l.src[j:k]
		j = k
	default:
		return false
	}
	l.heredoc = append(l.heredoc, heredoc{id: id, indent: indent, line: l.line})
	l.pos = j
	return true
}

// heredocBodies skips the bodies queued on the line just ended.
func (l *lexer) heredocBodies() *lexErr {
	for len(l.heredoc) > 0 {
		h := l.heredoc[0]
		l.heredoc = l.heredoc[1:]
		for {
			if l.pos >= len(l.src) {
				return &lexErr{h.line, fmt.Sprintf("has a heredoc whose %s never comes", h.id)}
			}
			i := strings.IndexByte(l.src[l.pos:], '\n')
			end := len(l.src)
			if i >= 0 {
				end = l.pos + i
			}
			line := strings.TrimSuffix(l.src[l.pos:end], "\r")
			if h.indent {
				line = strings.TrimLeft(line, " \t")
			}
			l.pos = end
			if i >= 0 {
				l.pos++
				l.line++
			}
			if line == h.id {
				break
			}
		}
	}
	return nil
}
