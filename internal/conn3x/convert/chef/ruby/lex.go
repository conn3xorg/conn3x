// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ruby

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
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
	space bool // whitespace came right before it
	line  int
	text  string
	x     *tokExtra // a tString's or tWords' contents
}

type tokExtra struct {
	parts []strPart
	words []string
}

// strPart is a piece of a double-quoted string: literal text, or the
// tokens of a #{} in it.
type strPart struct {
	lit      string
	isInterp bool // a #{}, whose tokens are interp, even when there are none
	interp   []token
	line     int
}

// lexer splits src into tokens. Anything that would need Ruby run to know
// where it ends, the lexer still reads past whole, so the statements after
// it line up.
type lexer struct {
	src     string
	pos     int
	line    int
	depth   int
	count   int // tokens so far, in every #{} too
	toks    []token
	heredoc []heredoc // waiting for the line break that starts their bodies
	// unsafe is the first thing the lexer can't be sure it reads as Ruby
	// does. The tokens after it might not be the ones Ruby sees, so the
	// whole file is refused.
	unsafe *lexErr
	// dotEnd and dotLine remember leadingDot's last scan: from any line
	// start before dotEnd, the next line with code is dotLine's answer.
	dotEnd, dotLine int
	// locals are the block parameters read so far, which Ruby reads as
	// local variables from there on.
	locals map[string]bool
}

type heredoc struct {
	id       string
	indent   bool // <<- or <<~: the terminator may be indented
	squiggly bool // <<~: the body's indentation is taken off
	interp   bool // not single-quoted: #{} and \ work in the body
	line     int
	x        *tokExtra // the string token's, which the body fills in
}

// maxTokens bounds the memory a file can make the reader use.
const maxTokens = 200_000

// ambiguous are the operators Ruby reads as the start of a string, regexp
// or heredoc, or as an operator, by whether what's before them is a local
// variable, which the lexer can't know.
var ambiguous = map[string]string{
	"/":   "has `/`, which Ruby reads as a division or a regexp by what's before it",
	"/=":  "has `/=`, which Ruby reads as an operator or a regexp by what's before it",
	"%":   "has `%`, which Ruby reads as an operator or a string by what's before it",
	"%=":  "has `%=`, which Ruby reads as an operator or a string by what's before it",
	"<<":  "has `<<`, which Ruby reads as an operator or a heredoc by what's before it",
	"<<=": "has `<<=`, which Ruby reads as an operator or a heredoc by what's before it",
	"?":   "has `?`, which Ruby reads as an operator or a character by what's before it",
	"|":   "has `|`, as a block's parameters or an or, which can make local variables",
	"->":  "has a lambda",
}

// assigns are the operators that assign; before them, a name is a local
// variable from then on, which changes how Ruby reads it.
var assigns = map[string]bool{
	"=": true, "+=": true, "-=": true, "*=": true, "/=": true, "%=": true, "**=": true, "||=": true,
	"&&=": true, "|=": true, "&=": true, "^=": true, "<<=": true, ">>=": true,
}

// localKeywords change what names mean from then on: def's parameters
// and the like make local variables, and alias and undef change methods.
var localKeywords = map[string]string{
	"def": "can make local variables", "for": "can make local variables", "rescue": "can make local variables",
	"in": "can make local variables", "alias": "renames methods", "undef": "removes methods",
}

// endsValue are the keywords after which Ruby reads / or % as an operator.
var endsValue = map[string]bool{"end": true, "self": true, "nil": true, "true": true, "false": true,
	"__FILE__": true, "__LINE__": true, "__ENCODING__": true, "redo": true, "retry": true}

func (l *lexer) refuseFile(line int, why string) {
	if l.unsafe == nil {
		l.unsafe = &lexErr{line, why}
	}
}

// lexErr is where and why the lexer stopped.
type lexErr struct {
	line int
	why  string
}

func lex(src string) ([]token, *lexErr) {
	l := &lexer{src: src, line: 1}
	if err := l.lineStart(""); err != nil {
		return nil, err
	}
	toks, err := l.run("")
	// Something ambiguous before the error is likely why the lexer went
	// wrong, so it's the reason given.
	if err != nil && (l.unsafe == nil || l.unsafe.line > err.line) {
		return nil, err
	}
	if l.unsafe != nil {
		return nil, l.unsafe
	}
	return append(toks, token{kind: tEOF, line: l.line}), nil
}

// short is s cut to 40 bytes at a character's start, for a reason.
func short(s string) string {
	if len(s) <= 40 {
		return s
	}
	i := 40
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i] + "..."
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
		// After . or :: comes a method's name, such as <<, never a value.
		return t.text != ")" && t.text != "]" && t.text != "}" && t.text != "." && t.text != "&." && t.text != "::"
	case tIdent:
		// A method call's first argument after a space: package %w(a b).
		// The name can't be a local variable: a file that makes one is
		// refused whole.
		if endsValue[t.text] || l.locals[t.text] {
			return false
		}
		if keywords[t.text] {
			return true
		}
		// Ruby reads x <<-EOH as a heredoc only when x starts a command.
		commandStart := len(l.toks) == 1
		if n := len(l.toks); n > 1 {
			b := l.toks[n-2]
			commandStart = b.kind == tNewline || b.kind == tIdent && (b.text == "do" || b.text == "then" || b.text == "else")
		}
		return commandStart && space && l.peek(1) != ' ' && l.peek(1) != '='
	}
	return false
}

// blockParam is whether a | is one of do |x|'s, which the parser takes for
// a loop; the x it closes on is a local variable from then on.
func (l *lexer) blockParam() bool {
	n := len(l.toks)
	if n > 0 && l.toks[n-1].kind == tIdent && l.toks[n-1].text == "do" {
		return true
	}
	if n < 3 || l.toks[n-1].kind != tIdent || keywords[l.toks[n-1].text] || l.toks[n-2].kind != tPunct || l.toks[n-2].text != "|" || l.toks[n-3].text != "do" {
		return false
	}
	if l.locals == nil {
		l.locals = map[string]bool{}
	}
	l.locals[l.toks[n-1].text] = true
	return true
}

// chefApplyLocals are the local variables chef-apply's recipe sees.
var chefApplyLocals = map[string]bool{"recipe": true, "run_context": true, "runner": true}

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
		switch {
		case k == tPunct && text == "|" && l.blockParam():
		case k == tPunct && ambiguous[text] != "":
			l.refuseFile(start, ambiguous[text])
		case k == tPunct && assigns[text] && len(l.toks) > 0 && l.toks[len(l.toks)-1].kind == tIdent:
			l.refuseFile(start, fmt.Sprintf("assigns the local variable %s", l.toks[len(l.toks)-1].text))
		case k == tPunct && assigns[text] && (len(l.toks) == 0 || l.toks[len(l.toks)-1].text != "]"):
			l.refuseFile(start, fmt.Sprintf("assigns with %s", text))
		case k == tIdent && (text == "it" || len(text) == 2 && text[0] == '_' && text[1] >= '1' && text[1] <= '9'):
			l.refuseFile(start, fmt.Sprintf("uses %s, which Ruby reads as a block's parameter", text))
		case k == tIdent && text == "filename":
			// Chef loads a file with instance_eval(IO.read(filename), ...),
			// so filename is a local variable in every recipe.
			l.refuseFile(start, "uses filename, a local variable where Chef loads the file")
		case k == tIdent && chefApplyLocals[text]:
			// chef-apply evaluates a recipe where these are local
			// variables, and chef-client where they're methods.
			l.refuseFile(start, fmt.Sprintf("uses %s, a local variable where chef-apply loads the file", text))
		case k == tIdent && localKeywords[text] != "":
			l.refuseFile(start, fmt.Sprintf("uses Ruby's %s, which %s", text, localKeywords[text]))
		}
		l.count++
		l.toks = append(l.toks, token{kind: k, text: text, line: start, space: space})
		space = false
	}
	for l.pos < len(l.src) {
		if l.count > maxTokens {
			return nil, &lexErr{l.line, fmt.Sprintf("has more than %d tokens", maxTokens)}
		}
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
			if l.atLineStart("=begin") || l.atEnd() {
				l.refuseFile(l.line, "continues a line onto =begin or __END__")
			}
			continue
		case c == '#':
			for l.pos < len(l.src) && l.src[l.pos] != '\n' {
				l.pos++
			}
			continue
		case c == '\n':
			l.pos++
			l.line++
			// Ruby reads the heredoc bodies first, then looks at the line
			// after them.
			if err := l.heredocBodies(); err != nil {
				return nil, err
			}
			if err := l.lineStart(closer); err != nil {
				return nil, err
			}
			if n := l.leadingDot(); n > 0 {
				l.refuseFile(n, "starts a line with . or &., which Ruby joins to the statement before")
			}
			if l.continues() {
				space = true
				continue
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
			// A ? or ! ends a method name unless it starts != or ?: or ==,
			// or the name is a keyword: and! is and, then !.
			if base := l.src[l.pos:j]; j < len(l.src) && (l.src[j] == '?' || l.src[j] == '!') && (j+1 >= len(l.src) || l.src[j+1] != '=') &&
				!keywords[base] {
				j++
			}
			word := l.src[l.pos:j]
			l.pos = j
			if n := len(l.toks); n > 0 && keywords[word] && l.toks[n-1].kind == tPunct && (l.toks[n-1].text == "." || l.toks[n-1].text == "&." || l.toks[n-1].text == "::") {
				// x.end calls a method named end; the reader would take it
				// for the keyword.
				l.refuseFile(start, "calls a method named "+word)
			}
			switch {
			case strings.IndexFunc(word, func(r rune) bool { return r >= utf8.RuneSelf }) >= 0:
				// Ruby reads a name starting with a capital in any script
				// as a constant; the reader takes ASCII names only.
				emit(tBad, "has the non-ASCII name "+short(word))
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
			// 1do is 1 then do to Ruby; anything in a number but digits and
			// _ is read differently, so the file is refused.
			if num := l.src[l.pos:j]; !decInt.MatchString(num) && !octInt.MatchString(num) {
				l.refuseFile(start, fmt.Sprintf("has the number %s; the reader takes decimal and 0-prefixed octal integers", num))
			}
			emit(tInt, l.src[l.pos:j])
			l.pos = j
		case c == '\'':
			s, err := l.single()
			if err != nil {
				return nil, err
			}
			emit(tString, "")
			l.toks[len(l.toks)-1].x = &tokExtra{parts: []strPart{{lit: s, line: start}}}
		case c == '"' || c == '`':
			parts, err := l.double(c)
			if err != nil {
				return nil, err
			}
			if c == '`' {
				l.refuseFile(start, "runs a shell command in backquotes")
				emit(tBad, "runs a shell command in backquotes")
				continue
			}
			emit(tString, "")
			l.toks[len(l.toks)-1].x = &tokExtra{parts: parts}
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
				why := fmt.Sprintf("has a %%%c literal", kind) + map[bool]string{true: " with a backslash"}[escaped]
				// Only %w can't hold a #{}, which may hide its closer.
				l.refuseFile(start, why)
				emit(tBad, why)
				continue
			}
			emit(tWords, "")
			l.toks[len(l.toks)-1].x = &tokExtra{words: words}
			l.count += len(words)
		case c == '/' && l.valueNext(space):
			if err := l.regexp(); err != nil {
				return nil, err
			}
			l.refuseFile(start, "has a regular expression")
			emit(tBad, "has a regular expression")
		case c == '<' && l.peek(1) == '<' && l.valueNext(space) && l.heredocStart(closer != ""):
			// heredocStart queued the body, which fills in the string at
			// the line break; the rest of the line goes on.
			emit(tString, "")
			l.toks[len(l.toks)-1].x = l.heredoc[len(l.heredoc)-1].x
		case c == '?' && (len(l.toks) == 0 || space || l.toks[len(l.toks)-1].kind == tPunct) && l.peek(1) != 0 && !rubySpace(l.peek(1)) && l.peek(1) != '\n' && !isIdent(l.peek(2)):
			// ?a, a character literal; ?\n takes one more.
			l.pos += 2
			if l.src[l.pos-1] == '\\' && l.pos < len(l.src) {
				l.pos++
			}
			l.refuseFile(start, "has a character literal")
			emit(tBad, "has a character literal")
		case c == '@' || c == '$':
			j := l.pos + 1
			for j < len(l.src) && (l.src[j] == '@' || isIdent(l.src[j])) {
				j++
			}
			if j == l.pos+1 && j < len(l.src) && l.src[j] != '\n' && !rubySpace(l.src[j]) {
				j++ // $!, $0 and the like
			}
			name := l.src[l.pos:j]
			l.pos = j
			// Which characters Ruby's special variables take ($', $") decides
			// where strings start, so the reader doesn't follow them.
			l.refuseFile(start, "reads the variable "+name)
			emit(tBad, "reads "+name)
		default:
			op := l.operator()
			if len(op) == 1 && !strings.Contains("()[]{},.=<>!~+-*/%&|^?:", op) {
				l.refuseFile(start, fmt.Sprintf("has the character %q, which Ruby doesn't take there", op))
			}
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
	if l.count > maxTokens {
		return nil, &lexErr{l.line, fmt.Sprintf("has more than %d tokens", maxTokens)}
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

// continuers are the keywords a line break after doesn't end a statement.
var continuers = map[string]bool{"and": true, "or": true, "not": true, "if": true, "unless": true,
	"while": true, "until": true, "do": true, "then": true, "else": true, "begin": true, "ensure": true}

// continues is whether Ruby reads past the line break just read, as it
// does after an operator, an open bracket, a comma or a label.
func (l *lexer) continues() bool {
	if len(l.toks) == 0 {
		return false
	}
	switch t := l.toks[len(l.toks)-1]; t.kind {
	case tPunct:
		return t.text != ")" && t.text != "]" && t.text != "}"
	case tLabel:
		return true
	case tIdent:
		return continuers[t.text]
	}
	return false
}

// leadingDot is the line number of the next line with code on it, past
// blank and comment lines, when it starts with . or &. (not ..); else 0.
func (l *lexer) leadingDot() int {
	if l.pos < l.dotEnd {
		return l.dotLine // a line break in the blank and comment lines scanned last time
	}
	line := l.line
	i := l.pos
	l.dotEnd, l.dotLine = len(l.src), 0
	for ; i < len(l.src); line++ {
		for i < len(l.src) && rubySpace(l.src[i]) {
			i++
		}
		switch {
		case i < len(l.src) && (l.src[i] == '\n' || l.src[i] == '#'):
			j := strings.IndexByte(l.src[i:], '\n')
			if j < 0 {
				return 0
			}
			i += j + 1
			continue
		case strings.HasPrefix(l.src[i:], "&.") || strings.HasPrefix(l.src[i:], ".") && !strings.HasPrefix(l.src[i:], ".."):
			l.dotLine = line
		}
		l.dotEnd = i
		return l.dotLine
	}
	return 0
}

// atEnd is whether the line at l.pos is __END__ alone, past which Ruby
// reads nothing as code.
func (l *lexer) atEnd() bool {
	rest, ok := strings.CutPrefix(l.src[l.pos:], "__END__")
	return ok && (rest == "" || rest[0] == '\n' || strings.HasPrefix(rest, "\r\n"))
}

// lineStart reads what Ruby reads at the start of a line: any =begin
// comments, one after another, then __END__. Inside a #{ } the file is
// refused instead, since the reader doesn't follow Ruby there.
func (l *lexer) lineStart(closer string) *lexErr {
	for l.atLineStart("=begin") {
		if closer != "" {
			l.refuseFile(l.line, "has =begin inside a #{ }")
			return nil
		}
		if err := l.blockComment(); err != nil {
			return err
		}
	}
	if l.atEnd() {
		if closer != "" {
			l.refuseFile(l.line, "has __END__ inside a #{ }")
			return nil
		}
		l.pos = len(l.src)
	}
	return nil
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
		case c == '\r' && l.peek(1) == '\n':
			// Ruby reads a CR LF line break in a literal as LF.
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
	// bad marks the string as one the parser refuses, once: more would
	// only cost memory.
	marked := false
	bad := func(why string) {
		if marked {
			return
		}
		marked = true
		flush()
		l.count++
		parts = append(parts, strPart{isInterp: true, interp: []token{{kind: tBad, text: why, line: l.line}}, line: l.line})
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
			} else if e == '\n' {
				bad("has a \\ at the end of a line in a string")
			} else {
				r, _ := utf8.DecodeRuneInString(l.src[l.pos+1:])
				bad(fmt.Sprintf("has the escape \\%c in a string", r))
			}
			if e == '\n' {
				l.line++
			}
			// Past the whole character escaped, not just its first byte.
			_, size := utf8.DecodeRuneInString(l.src[l.pos+1:])
			l.pos += 1 + max(size, 1)
		case c == '#' && l.peek(1) == '{':
			flush()
			l.pos += 2
			toks, err := l.run("}")
			if err != nil {
				return nil, err
			}
			parts = append(parts, strPart{isInterp: true, interp: toks, line: line})
			line = l.line
		case c == '#' && (l.peek(1) == '@' || l.peek(1) == '$'):
			// "#$"" reads the variable $", and with it the closing quote.
			l.refuseFile(l.line, "interpolates "+string(l.peek(1))+" in a string")
			bad("interpolates " + string(l.peek(1)) + " in a string")
			l.pos += 2
		case c == '\r' && l.peek(1) == '\n':
			l.pos++ // Ruby reads a CR LF line break in a literal as LF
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
//
// The reader reads a body only where it's sure Ruby does the same: last
// on its line but for a comment, outside any #{ }. Any other refuses the
// file.
func (l *lexer) heredocStart(inInterp bool) bool {
	j := l.pos + 2
	indent, squiggly := false, false
	if j < len(l.src) && (l.src[j] == '-' || l.src[j] == '~') {
		indent, squiggly = true, l.src[j] == '~'
		j++
	}
	var id string
	interp := true
	switch {
	case j < len(l.src) && (l.src[j] == '\'' || l.src[j] == '"' || l.src[j] == '`'):
		k := strings.IndexByte(l.src[j+1:], l.src[j])
		if k < 0 || strings.Contains(l.src[j+1:j+1+k], "\n") {
			return false
		}
		if l.src[j] == '`' {
			l.refuseFile(l.line, "runs a shell command in a heredoc")
		}
		interp = l.src[j] != '\''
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
	opener := l.src[l.pos:j]
	rest := l.src[j:]
	if i := strings.IndexByte(rest, '\n'); i >= 0 {
		rest = rest[:i]
	}
	rest = strings.TrimLeft(rest, " \t\r")
	switch {
	case inInterp:
		l.refuseFile(l.line, "has a heredoc inside a #{ }")
	case !heredocID.MatchString(id):
		l.refuseFile(l.line, "has a heredoc whose name isn't a plain word")
	case rest != "" && rest[0] != '#':
		l.refuseFile(l.line, "has code after a heredoc's "+opener+" on its line")
	}
	x := &tokExtra{parts: []strPart{{line: l.line}}}
	l.heredoc = append(l.heredoc, heredoc{id: id, indent: indent, squiggly: squiggly, interp: interp, line: l.line, x: x})
	l.pos = j
	return true
}

var heredocID = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// heredocBodies reads the bodies queued on the line just ended into their
// strings.
func (l *lexer) heredocBodies() *lexErr {
	for len(l.heredoc) > 0 {
		h := l.heredoc[0]
		l.heredoc = l.heredoc[1:]
		var lines []string
		for {
			if l.pos >= len(l.src) {
				return &lexErr{h.line, fmt.Sprintf("has a heredoc whose %s never comes", h.id)}
			}
			i := strings.IndexByte(l.src[l.pos:], '\n')
			end := len(l.src)
			if i >= 0 {
				end = l.pos + i
			}
			raw := l.src[l.pos:end]
			line := raw
			if h.indent {
				line = strings.TrimLeft(line, " \t\v\f\r")
			}
			l.pos = end
			if i >= 0 {
				l.pos++
				l.line++
			}
			if strings.Contains(raw, "\r") {
				// Ruby drops the CR of a CR LF in a heredoc, and may take a
				// line with one as its end; the reader doesn't follow it.
				l.refuseFile(l.line-1, "has a carriage return in a heredoc")
			}
			if line == h.id {
				break
			}
			switch {
			case h.interp && (strings.Contains(raw, "#{") || strings.Contains(raw, "#@") || strings.Contains(raw, "#$") || strings.HasSuffix(raw, "\\")):
				l.refuseFile(l.line-1, "has a heredoc whose body interpolates, with #{ }, #@ or #$, or ends a line with \\")
			}
			lines = append(lines, raw)
		}
		if h.squiggly {
			lines = l.dedent(lines, h.line)
		}
		body := strings.Join(lines, "\n")
		if len(lines) > 0 {
			body += "\n"
		}
		if h.interp {
			body = l.unescape(body, h.line)
		}
		h.x.parts[0].lit = body
	}
	return nil
}

// dedent takes off a <<~ body's indentation, as Ruby does: the fewest
// leading spaces of any line with more than spaces on it, and from a line
// of only spaces, as many of them as there are. Ruby counts a tab to the
// next multiple of 8 and keeps one it would have to split, which the
// reader doesn't follow, so a tab or the like in the indentation refuses
// the file.
func (l *lexer) dedent(lines []string, line int) []string {
	indent := -1
	for _, s := range lines {
		n := len(s) - len(strings.TrimLeft(s, " "))
		if n < len(s) && strings.ContainsRune("\t\v\f", rune(s[n])) {
			l.refuseFile(line, "has a <<~ heredoc indented with a tab or the like")
			return lines
		}
		if n < len(s) && (indent < 0 || n < indent) {
			indent = n
		}
	}
	out := make([]string, len(lines))
	for i, s := range lines {
		out[i] = s[min(max(indent, 0), len(s)-len(strings.TrimLeft(s, " "))):]
	}
	return out
}

// unescape reads the backslash escapes of an interpolating heredoc's
// body, as double does a double-quoted string's.
func (l *lexer) unescape(s string, line int) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			continue
		}
		e := byte(0)
		if i+1 < len(s) {
			e = s[i+1]
		}
		if r, ok := escapes[e]; ok {
			b.WriteString(r)
		} else if e == '0' && (i+2 >= len(s) || !isDigit(s[i+2])) {
			b.WriteByte(0)
		} else {
			r, _ := utf8.DecodeRuneInString(s[i+1:])
			l.refuseFile(line, fmt.Sprintf("has the escape \\%c in a heredoc", r))
			return s
		}
		i++
	}
	return b.String()
}
