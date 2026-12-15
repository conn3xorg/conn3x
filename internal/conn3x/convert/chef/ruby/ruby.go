// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

// Package ruby reads the static subset of Ruby that Chef recipes,
// attribute files, metadata.rb and roles in .rb form are written in,
// without running any of it. It takes calls with literal arguments and an
// optional do ... end block of the same, node attribute reads, attribute
// assignments, if, unless and case on platform tests, and a loop,
// LIST.each do |x| ... end, over literal text and integers, whose x is
// read in its body. Everything else is refused with the line and a
// reason, never guessed at.
//
// The reader knows Ruby, not Chef: package 'nginx', include_recipe 'x' and
// depends 'y' are all calls to it. Which calls are resources, and which of
// their properties convert, is the converter's to say.
//
// A call the reader reads must be one Ruby runs, never text Ruby reads as
// a string, a comment or data after __END__. Where Ruby splits a file into
// tokens by something the reader can't know, such as whether a name is a
// local variable (x /y/ divides when x is one, starts a regexp when it's a
// method), the reader refuses the whole file: a regexp, a % literal other
// than %w, a character literal, backquotes, an ambiguous operator, a local
// variable, a heredoc that doesn't end its line, or one whose body
// interpolates.
// oracle_test.go holds the reader to Ruby's own parser.
package ruby

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// maxSize is the largest file the reader takes. Recipes run to a few
	// kilobytes; this bounds the work any one file can cause.
	maxSize = 1 << 20
	// maxDepth bounds how deep blocks, branches, values and #{} nest.
	maxDepth = 64
)

// Kind is the kind of a Value.
type Kind int

const (
	String   Kind = iota + 1 // Str, or Parts when it interpolates node reads
	Symbol                   // Str is the name, without the colon
	Int                      // Int, and Raw as written, such as 0644
	Bool                     // Bool
	Nil                      //
	Array                    // Items; %w(...) too, as Strings
	Hash                     // Keys and Items, in the order written
	NodeRead                 // Path: node['a'][:b], or node.dig('a', :b) with Dig
	DataBag                  // Items: the bag and item names, String or NodeRead; Path: the keys read from the item
	Local                    // Str: a loop's variable, read in its body
)

// Value is a literal, or a read the converter can settle at convert time.
type Value struct {
	Kind  Kind
	Line  int
	Str   string
	Raw   string
	Int   int64
	Bool  bool
	Items []Value
	Keys  []Value
	Path  []Value // String or Symbol keys
	Dig   bool    // a NodeRead written node.dig, which gives nil, not an error, for a missing key
	Parts []Value // an interpolated String: String and NodeRead pieces in order
}

// StmtKind is the kind of a Stmt.
type StmtKind int

const (
	// Call is a method called with literal arguments: a resource, a
	// property in a resource's block, or a keyword such as include_recipe.
	Call StmtKind = iota + 1
	// Assign sets an attribute: default['a']['b'] = 1 in an attribute file,
	// or node.default['a']['b'] = 1 in a recipe.
	Assign
	// If is an if, unless or case, as its branches.
	If
	// Each is LIST.each do |x| ... end over literal text and integers: Args
	// are the Array and x, as a Local; Body is what's in the block, at the
	// top of a recipe, but for another loop. A loop over anything else is
	// refused, and kept with its body, for a count of what's in it.
	Each
)

// Stmt is one statement.
type Stmt struct {
	Kind StmtKind
	Line int
	// Name is a Call's method, or an Assign's precedence level (default,
	// force_default, normal, override or force_override).
	Name string
	// Args are a Call's arguments. Trailing k: v and 'k' => v pairs are one
	// Hash, last, as Ruby passes them.
	Args []Value
	// Block is whether a Call has a do ... end block; Body is what's in it.
	Block bool
	Body  []Stmt
	// Node is whether an Assign is written node.default[...], as in a
	// recipe, not default[...], as in an attribute file.
	Node bool
	// Path and Value are what an Assign sets.
	Path  []Value
	Value Value
	// Branches are an If's, in order; an else has a nil Cond.
	Branches []Branch
}

// Branch is one branch of an if, unless or case.
type Branch struct {
	Cond *Cond
	Body []Stmt
}

// Cond is a branch's test: Func(Values...), such as
// platform_family?('debian', 'rhel'), negated by unless; or, for a case's
// when, Subject == any of Values.
type Cond struct {
	Func    string // platform_family? or platform?; "" for a when
	Line    int    // where Func is called, or where the when is
	Not     bool
	Subject *Value // a when's: the NodeRead the case is on
	Values  []Value
}

// File is what the reader makes of one file.
type File struct {
	Stmts []Stmt
	// Refused are the statements the reader can't follow, in a block or
	// not. A file with any is for review as a whole: what the reader can't
	// follow could add, drop or change what the rest does. Stmts still holds
	// what the reader could read around them, to count, not to convert.
	//
	// shortcut: a refusal in a resource's block could leave just that
	// resource for review, as the design on #540 has it; that comes back
	// once the reader has a track record against Ruby.
	Refused []Refusal
}

// Refusal is a line and what's on it the reader doesn't take.
type Refusal struct {
	Line int
	Why  string
}

// keywords are Ruby's reserved words, which are never method names here.
var keywords = map[string]bool{}

func init() {
	for _, k := range strings.Fields(`alias and begin BEGIN break case class def defined? do else elsif end END ensure
		false for if in module next nil not or redo rescue retry return self super then true undef unless until when while yield
		__FILE__ __LINE__ __ENCODING__ __method__ __dir__`) {
		keywords[k] = true
	}
}

// levels are the attribute precedence levels an assignment can set.
var levels = map[string]bool{"default": true, "force_default": true, "normal": true, "override": true, "force_override": true}

// platformTests are the tests an if or unless can make.
var platformTests = map[string]bool{"platform_family?": true, "platform?": true}

// Read reads src, a Ruby file from a cookbook, role or chef-repo.
func Read(src string) File {
	if len(src) > maxSize {
		return File{Refused: []Refusal{{1, fmt.Sprintf("is larger than %d bytes", maxSize)}}}
	}
	if !utf8.ValidString(src) {
		return File{Refused: []Refusal{{1, "isn't valid UTF-8"}}}
	}
	// Ruby stops reading at any of these, even mid-line, so what follows
	// one would be read by the reader and not by Ruby.
	if i := strings.IndexAny(src, "\x00\x04\x1a"); i >= 0 {
		return File{Refused: []Refusal{{1 + strings.Count(src[:i], "\n"), "has a NUL, ^D or ^Z byte, where Ruby stops reading"}}}
	}
	// Ruby and the reader would read __END__ or =begin right after a byte
	// order mark differently, and Chef's own loaders differ on the mark.
	if strings.HasPrefix(src, "\ufeff") {
		return File{Refused: []Refusal{{1, "starts with a byte order mark"}}}
	}
	if line := codingComment(src); line > 0 {
		return File{Refused: []Refusal{{line, "mentions coding where Ruby reads an encoding comment; the reader takes files with none"}}}
	}
	toks, err := lex(src)
	if err != nil {
		return File{Refused: []Refusal{{err.line, err.why}}}
	}
	p := &parser{toks: toks}
	stmts := p.stmts(false)
	if t := p.peek(0); !p.fatal && t.kind != tEOF {
		p.refuse(t.line, fmt.Sprintf("has %s with nothing open", describe(t)))
	}
	if p.more > 0 {
		p.refused = append(p.refused, Refusal{p.moreLine, fmt.Sprintf("has %d more statements the reader doesn't take", p.more)})
	}
	return File{Stmts: stmts, Refused: p.refused}
}

// codingComment is the line of a magic comment that could set the file's
// encoding, or 0. Ruby honours one on the first line, or the second after
// a #! line, even after code, and Emacs-style settings can name a second
// encoding Ruby takes over the first. In another encoding the same bytes
// can be other characters, and a \ another string's end. UTF-8 is Ruby's
// default, so the reader takes no such comment at all: any line 1 or 2,
// or comment line before the first code, that mentions coding refuses
// the file.
func codingComment(src string) int {
	for i, line := range strings.Split(src, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") && i >= 2 {
			return 0
		}
		if strings.Contains(strings.ToLower(line), "coding") {
			return i + 1
		}
	}
	return 0
}

type parser struct {
	toks    []token
	i       int
	depth   int
	refused []Refusal
	// fatal is set once the reader can't tell where a statement ends, so
	// nothing after it can be read.
	fatal bool
	// more counts refusals past maxRefusals, from moreLine on.
	more, moreLine int
	loops          []string // the variables of the loops being read, outermost first
}

// refusal is why a statement, value or test can't be read.
type refusal struct {
	line int
	why  string
}

func (p *parser) peek(n int) token {
	if p.i+n < len(p.toks) {
		return p.toks[p.i+n]
	}
	return p.toks[len(p.toks)-1]
}

func (p *parser) next() token {
	t := p.peek(0)
	if p.i < len(p.toks)-1 {
		p.i++
	}
	return t
}

func (p *parser) is(n int, kind tokKind, text string) bool {
	t := p.peek(n)
	return t.kind == kind && t.text == text
}

// maxRefusals is how many refusals a file lists; the rest are counted.
const maxRefusals = 100

func (p *parser) refuse(line int, why string) {
	if len(p.refused) < maxRefusals {
		p.refused = append(p.refused, Refusal{line, why})
		return
	}
	if p.more == 0 {
		p.moreLine = line
	}
	p.more++
}

func (p *parser) fail(line int, why string) {
	if !p.fatal {
		p.refuse(line, why)
	}
	p.fatal = true
}

// skipLines skips line breaks, but not ;, which Ruby doesn't allow
// everywhere a line break goes.
func (p *parser) skipLines() {
	for p.is(0, tNewline, "\n") {
		p.next()
	}
}

func (p *parser) skipNewlines() {
	for p.peek(0).kind == tNewline {
		p.next()
	}
}

// structure are the keywords that open, close or split a block of Ruby.
var structure = map[string]bool{"do": true, "if": true, "unless": true, "while": true, "until": true, "case": true,
	"begin": true, "def": true, "class": true, "module": true, "for": true, "then": true}

// standsAlone are the keywords an if after is a modifier of.
var standsAlone = map[string]bool{"end": true, "return": true, "next": true, "break": true, "redo": true,
	"retry": true, "super": true, "yield": true, "self": true, "nil": true, "true": true, "false": true}

// enders end a list of statements: the end of a block or branch.
var enders = map[string]bool{"end": true, "else": true, "elsif": true, "when": true, "rescue": true, "ensure": true, "in": true}

func (p *parser) atEnder() bool {
	t := p.peek(0)
	return t.kind == tEOF || t.kind == tIdent && enders[t.text] || t.kind == tPunct && t.text == "}"
}

// atStmtEnd is whether the statement just read has ended.
func (p *parser) atStmtEnd() bool { return p.peek(0).kind == tNewline || p.atEnder() }

// stmts reads statements up to an ender. A statement it can't read is a
// Refusal of the file; it skips past it to read on.
func (p *parser) stmts(inBlock bool) []Stmt {
	var out []Stmt
	for {
		p.skipNewlines()
		if p.fatal || p.atEnder() {
			return out
		}
		start := p.i
		var s Stmt
		var r *refusal
		if inBlock {
			s, r = p.property()
		} else {
			s, r = p.stmt()
		}
		if p.fatal {
			return out
		}
		if r == nil && !p.atStmtEnd() {
			r = &refusal{p.peek(0).line, fmt.Sprintf("has %s after the statement", describe(p.peek(0)))}
		}
		if r == nil {
			out = append(out, s)
			continue
		}
		p.i = start
		p.refuse(r.line, r.why)
		p.skip(inBlock)
	}
}

// skip moves past one statement the reader couldn't read, keeping count
// of brackets and of the keywords end closes, so the next one lines up.
// It stops at a line break outside them, or at an end, else or bracket
// that closes what's around the statement.
//
// In a block, only brackets are followed: a keyword such as if or do in
// the statement refuses the file, since the reader can't be sure where
// Ruby ends it, and a call after it might be in another block or none.
func (p *parser) skip(inBlock bool) {
	var open []string // the closer each open bracket or keyword waits for
	loopDo := false   // the do of a while, until or for, which shares its end
	stmtStart := true
	closers := map[string]string{"(": ")", "[": "]", "{": "}"}
	for first := true; ; first = false {
		t := p.peek(0)
		if t.kind == tEOF {
			if len(open) > 0 {
				p.fail(t.line, "has a block or bracket that doesn't close")
			}
			return
		}
		closing := t.kind == tPunct && (t.text == ")" || t.text == "]" || t.text == "}") || t.kind == tIdent && t.text == "end"
		if len(open) == 0 && closing && t.text != "end" {
			// Nothing a statement sits in closes with a bracket.
			p.fail(t.line, fmt.Sprintf("has %s with nothing open", describe(t)))
			return
		}
		if !first && len(open) == 0 && (t.kind == tNewline || p.atEnder()) {
			return
		}
		if closing && len(open) > 0 && open[len(open)-1] != t.text {
			p.fail(t.line, fmt.Sprintf("has %s where %s closes", describe(t), "`"+open[len(open)-1]+"`"))
			return
		}
		if inBlock && t.kind == tIdent && structure[t.text] {
			p.fail(t.line, fmt.Sprintf("has Ruby's %s in a resource's block, so the reader can't tell where the block ends", t.text))
			return
		}
		p.next()
		switch {
		case t.kind == tPunct && closers[t.text] != "":
			open = append(open, closers[t.text])
		case closing:
			open = open[:len(open)-1]
		case t.kind == tNewline:
			loopDo = false
		case t.kind != tIdent:
		case t.text == "do" && loopDo:
			loopDo = false
		case t.text == "do" || t.text == "case" || t.text == "begin" || t.text == "def" || t.text == "class" || t.text == "module":
			open = append(open, "end")
		case (t.text == "if" || t.text == "unless" || t.text == "while" || t.text == "until" || t.text == "for") && stmtStart:
			open = append(open, "end")
			loopDo = t.text == "while" || t.text == "until" || t.text == "for"
		}
		// An if starts a statement after a line break, an operator, or
		// another keyword; elsewhere, and after a keyword that can stand
		// alone (return if x), it's a modifier.
		stmtStart = t.kind == tNewline || t.kind == tPunct && t.text != ")" && t.text != "]" && t.text != "}" || t.kind == tIdent && keywords[t.text] && !standsAlone[t.text]
	}
}

func (p *parser) enter() *refusal {
	p.depth++
	if p.depth > maxDepth {
		p.fail(p.peek(0).line, fmt.Sprintf("nests deeper than %d levels", maxDepth))
		return &refusal{p.peek(0).line, "nests too deep"}
	}
	return nil
}

func (p *parser) leave() { p.depth-- }

// stmt reads one statement outside a block.
func (p *parser) stmt() (Stmt, *refusal) {
	if r := p.enter(); r != nil {
		return Stmt{}, r
	}
	defer p.leave()
	t := p.peek(0)
	switch {
	case t.kind == tIdent && (t.text == "if" || t.text == "unless"):
		return p.ifStmt()
	case t.kind == tIdent && t.text == "case":
		return p.caseStmt()
	case t.kind == tIdent && levels[t.text] && p.is(1, tPunct, "[") && !p.peek(1).space:
		p.next()
		return p.assign(t.line, t.text, false)
	case t.kind == tIdent && t.text == "node" && p.is(1, tPunct, ".") && p.peek(2).kind == tIdent && levels[p.peek(2).text] && p.is(3, tPunct, "[") && !p.peek(3).space:
		p.i += 3
		return p.assign(t.line, p.peek(-1).text, true)
	case t.kind == tWords || t.kind == tPunct && t.text == "[" || t.kind == tIdent && t.text == "node" && p.is(1, tPunct, "[") && !p.peek(1).space:
		if s, r := p.each(); s.Kind == Each {
			return s, r
		}
	}
	return p.call(true)
}

// each reads LIST.each do |x| ... end, or reads nothing, leaving what
// else it is for call to refuse.
func (p *parser) each() (s Stmt, r *refusal) {
	start := p.i
	list, r := p.value()
	x := p.peek(4)
	for k, want := range []string{".", "each", "do", "|", x.text, "|"} {
		if t := p.peek(k); r != nil || t.text != want || t.kind != tPunct && t.kind != tIdent {
			p.i = start
			return s, nil
		}
	}
	s = Stmt{Kind: Each, Line: p.peek(1).line, Name: "each", Args: []Value{list, {Kind: Local, Line: x.line, Str: x.text}}}
	p.i += 6
	why := ""
	for _, it := range list.Items {
		if it.Kind != Int && (it.Kind != String || it.Parts != nil) {
			why = "loops over other than literal text and integers"
		}
	}
	if list.Kind != Array {
		why = "loops over an attribute, not a literal list"
	}
	if len(p.loops) > 0 {
		why = "has a loop in a loop"
	}
	if levels[x.text] || x.text == "node" || x.text == "data_bag_item" {
		return s, &refusal{s.Line, "names a loop's variable " + x.text}
	}
	if why != "" {
		// Refused, but its body is read still, so a file left for review
		// counts the resources in it.
		p.refuse(s.Line, why)
	}
	p.loops = append(p.loops, x.text)
	s.Body = p.stmts(false)
	p.loops = p.loops[:len(p.loops)-1]
	return s, p.end(token{kind: tIdent, text: "do", line: s.Line})
}

// property reads one statement in a do ... end block: a call with
// literal arguments and no block of its own.
func (p *parser) property() (Stmt, *refusal) {
	if r := p.enter(); r != nil {
		return Stmt{}, r
	}
	defer p.leave()
	return p.call(false)
}

// call reads name args, with a do ... end block when block is true.
func (p *parser) call(block bool) (Stmt, *refusal) {
	t := p.peek(0)
	if r := notCall(t, p.peek(1), p.peek(2)); r != nil {
		return Stmt{}, r
	}
	if slices.Contains(p.loops, t.text) {
		return Stmt{}, &refusal{t.line, "calls the loop's variable " + t.text}
	}
	p.next()
	s := Stmt{Kind: Call, Line: t.line, Name: t.text}
	var r *refusal
	switch n := p.peek(0); {
	case n.kind == tPunct && n.text == "(" && !n.space:
		s.Args, r = p.args(true)
	case n.kind == tPunct && n.text == "(":
		return s, &refusal{n.line, fmt.Sprintf("puts a space between %s and (", t.text)}
	case startsValue(n):
		s.Args, r = p.args(false)
	}
	if r != nil {
		return s, r
	}
	switch n := p.peek(0); {
	case n.kind == tPunct && n.text == "{":
		return s, &refusal{n.line, fmt.Sprintf("passes %s a { } block, which is Ruby the converter doesn't run", t.text)}
	case n.kind == tIdent && n.text == "do" && !block:
		return s, &refusal{n.line, fmt.Sprintf("passes %s a do block, which is Ruby the converter doesn't run", t.text)}
	case n.kind == tIdent && n.text == "do":
		p.next()
		if p.is(0, tPunct, "|") {
			return s, &refusal{n.line, fmt.Sprintf("passes %s a block that takes arguments", t.text)}
		}
		s.Block = true
		s.Body = p.stmts(true)
		if p.fatal {
			return s, nil
		}
		if !p.is(0, tIdent, "end") {
			p.fail(n.line, fmt.Sprintf("has a do with no end; %s comes first", describe(p.peek(0))))
			return s, nil
		}
		p.next()
	}
	return s, nil
}

// notCall says why a statement starting with t isn't a call the reader
// takes, or nil when it is one.
func notCall(t, n, n2 token) *refusal {
	switch {
	case n.kind == tPunct && (n.text == "." || n.text == "&.") && n2.kind == tIdent:
		return &refusal{n.line, fmt.Sprintf("calls .%s on %s", n2.text, describe(t))}
	case t.kind == tBad:
		return &refusal{t.line, t.text}
	case t.kind == tConst:
		return &refusal{t.line, fmt.Sprintf("uses the Ruby constant %s", t.text)}
	case t.kind == tIdent && keywords[t.text]:
		return &refusal{t.line, fmt.Sprintf("uses Ruby's %s", t.text)}
	case t.kind != tIdent:
		return &refusal{t.line, fmt.Sprintf("starts with %s", describe(t))}
	case n.kind == tPunct && n.text == "=":
		return &refusal{t.line, fmt.Sprintf("assigns the local variable %s", t.text)}
	case n.kind == tPunct && strings.HasSuffix(n.text, "=") && n.text != "==" && n.text != "!=" && n.text != "=>" && n.text != ">=" && n.text != "<=":
		return &refusal{t.line, fmt.Sprintf("changes %s with %s", t.text, n.text)}
	case n.kind == tPunct && n.text == "[" && !n.space:
		return &refusal{t.line, fmt.Sprintf("uses %s[...] as a statement, not a value", t.text)}
	}
	return nil
}

func startsValue(t token) bool {
	switch t.kind {
	case tString, tSymbol, tInt, tWords, tLabel, tBad, tConst:
		return true
	case tIdent:
		return !keywords[t.text] || t.text == "true" || t.text == "false" || t.text == "nil"
	case tPunct:
		// package -1 passes -1; package - 1 subtracts.
		return t.text == "[" || t.text == "-" && t.space || t.text == "::" || t.text == "->"
	}
	return false
}

// args reads a call's arguments, in ( ) when paren is true.
func (p *parser) args(paren bool) ([]Value, *refusal) {
	if paren {
		p.next()
		p.skipLines()
		if p.is(0, tPunct, ")") {
			p.next()
			return nil, nil
		}
	}
	var args []Value
	kw := -1 // the Hash the k: v pairs go into
	seen := map[string]bool{}
	for {
		line := p.peek(0).line
		var key, val Value
		var r *refusal
		pair := false
		if t := p.peek(0); t.kind == tLabel {
			p.next()
			key, pair = Value{Kind: Symbol, Line: t.line, Str: t.text}, true
		} else if key, r = p.value(); r != nil {
			return nil, r
		} else if p.is(0, tPunct, "=>") {
			p.next()
			pair = true
		}
		if pair {
			p.skipLines()
			if val, r = p.value(); r != nil {
				return nil, r
			}
			if kw < 0 {
				kw = len(args)
				args = append(args, Value{Kind: Hash, Line: line})
			}
			if r := seenKey(seen, key); r != nil {
				return nil, r
			}
			args[kw].Keys = append(args[kw].Keys, key)
			args[kw].Items = append(args[kw].Items, val)
		} else if kw >= 0 {
			return nil, &refusal{line, "passes an argument after k: v pairs"}
		} else {
			args = append(args, key)
		}
		if !p.is(0, tPunct, ",") {
			break
		}
		p.next()
		p.skipLines()
	}
	if paren {
		p.skipLines()
		if !p.is(0, tPunct, ")") {
			return nil, &refusal{p.peek(0).line, fmt.Sprintf("has %s where the arguments' ) goes", describe(p.peek(0)))}
		}
		p.next()
	}
	return args, nil
}

// assign reads the [key]... = value of an attribute assignment.
func (p *parser) assign(line int, level string, node bool) (Stmt, *refusal) {
	s := Stmt{Kind: Assign, Line: line, Name: level, Node: node}
	var r *refusal
	if s.Path, r = p.keys(); r != nil {
		return s, r
	}
	if t := p.peek(0); t.kind != tPunct || t.text != "=" {
		return s, &refusal{t.line, fmt.Sprintf("has %s after %s[...], not =", describe(t), level)}
	}
	p.next()
	p.skipLines()
	s.Value, r = p.value()
	return s, r
}

// keys reads ['a'][:b]...: plain strings and symbols only.
func (p *parser) keys() ([]Value, *refusal) {
	var path []Value
	for p.is(0, tPunct, "[") && !p.peek(0).space {
		p.next()
		t := p.peek(0)
		k, r := p.value()
		if r != nil {
			return nil, r
		}
		if k.Kind != String && k.Kind != Symbol || k.Parts != nil {
			return nil, &refusal{t.line, fmt.Sprintf("reads an attribute by %s, not a plain string or symbol", describe(t))}
		}
		if !p.is(0, tPunct, "]") {
			return nil, &refusal{p.peek(0).line, fmt.Sprintf("has %s in an attribute's [ ]", describe(p.peek(0)))}
		}
		p.next()
		path = append(path, k)
	}
	return path, nil
}

var (
	decInt = regexp.MustCompile(`^-?(0|[1-9](_?[0-9])*)$`)
	octInt = regexp.MustCompile(`^-?0_?[0-7](_?[0-7])*$`)
)

// value reads a literal, a node read or a data bag read.
func (p *parser) value() (Value, *refusal) {
	if r := p.enter(); r != nil {
		return Value{}, r
	}
	defer p.leave()
	t := p.next()
	v := Value{Line: t.line}
	switch {
	case t.kind == tString:
		return p.str(t)
	case t.kind == tSymbol:
		v.Kind, v.Str = Symbol, t.text
	case t.kind == tInt || t.kind == tPunct && t.text == "-" && p.peek(0).kind == tInt && !p.peek(0).space:
		raw := t.text
		if t.kind == tPunct {
			raw = "-" + p.next().text
		}
		digits := strings.ReplaceAll(raw, "_", "")
		base := 10
		switch {
		case decInt.MatchString(raw):
		case octInt.MatchString(raw):
			base = 8
		default:
			return v, &refusal{t.line, fmt.Sprintf("has the number %s; the reader takes decimal and 0-prefixed octal integers", raw)}
		}
		n, err := strconv.ParseInt(digits, base, 64)
		if err != nil {
			return v, &refusal{t.line, fmt.Sprintf("has the number %s, which is too large", raw)}
		}
		v.Kind, v.Int, v.Raw = Int, n, raw
	case t.kind == tIdent && (t.text == "true" || t.text == "false"):
		v.Kind, v.Bool = Bool, t.text == "true"
	case t.kind == tIdent && t.text == "nil":
		v.Kind = Nil
	case t.kind == tWords:
		v.Kind = Array
		for _, w := range t.x.words {
			v.Items = append(v.Items, Value{Kind: String, Line: t.line, Str: w})
		}
	case t.kind == tPunct && t.text == "[":
		v.Kind = Array
		p.skipLines()
		for !p.is(0, tPunct, "]") {
			item, r := p.value()
			if r != nil {
				return v, r
			}
			v.Items = append(v.Items, item)
			// Ruby takes a line break before ], not before a comma.
			if !p.is(0, tPunct, ",") {
				p.skipLines()
				break
			}
			p.next()
			p.skipLines()
		}
		if !p.is(0, tPunct, "]") {
			return v, &refusal{p.peek(0).line, fmt.Sprintf("has %s in a [ ] list", describe(p.peek(0)))}
		}
		p.next()
	case t.kind == tPunct && t.text == "{":
		return p.hash(v)
	case t.kind == tIdent && slices.Contains(p.loops, t.text):
		v.Kind, v.Str = Local, t.text
	case t.kind == tIdent && t.text == "node":
		return p.nodeRead(v)
	case t.kind == tIdent && t.text == "data_bag_item":
		return p.dataBag(v)
	case t.kind == tBad:
		return v, &refusal{t.line, t.text}
	case t.kind == tConst:
		return v, &refusal{t.line, fmt.Sprintf("uses the Ruby constant %s", t.text)}
	case t.kind == tIdent && !keywords[t.text]:
		return v, &refusal{t.line, fmt.Sprintf("reads %s, a local variable or method call", t.text)}
	default:
		return v, &refusal{t.line, fmt.Sprintf("has %s where a value goes", describe(t))}
	}
	return v, nil
}

func (p *parser) hash(v Value) (Value, *refusal) {
	v.Kind = Hash
	seen := map[string]bool{}
	p.skipLines()
	for !p.is(0, tPunct, "}") {
		var key Value
		if t := p.peek(0); t.kind == tLabel {
			p.next()
			key = Value{Kind: Symbol, Line: t.line, Str: t.text}
		} else {
			var r *refusal
			if key, r = p.value(); r != nil {
				return v, r
			}
			if !p.is(0, tPunct, "=>") {
				return v, &refusal{p.peek(0).line, fmt.Sprintf("has %s where a hash's => goes", describe(p.peek(0)))}
			}
			p.next()
		}
		p.skipLines()
		val, r := p.value()
		if r != nil {
			return v, r
		}
		if r := seenKey(seen, key); r != nil {
			return v, r
		}
		v.Keys, v.Items = append(v.Keys, key), append(v.Items, val)
		if !p.is(0, tPunct, ",") {
			p.skipLines()
			break
		}
		p.next()
		p.skipLines()
	}
	if !p.is(0, tPunct, "}") {
		return v, &refusal{p.peek(0).line, fmt.Sprintf("has %s in a { } hash", describe(p.peek(0)))}
	}
	p.next()
	return v, nil
}

// seenKey refuses a hash key the reader can't compare with the others,
// or one already in seen, since Ruby keeps only the last of the two; it
// adds the key to seen.
func seenKey(seen map[string]bool, k Value) *refusal {
	var id string
	switch {
	case k.Kind == String && k.Parts == nil:
		id = "s" + k.Str
	case k.Kind == Symbol:
		id = "y" + k.Str
	case k.Kind == Int:
		id = "i" + strconv.FormatInt(k.Int, 10)
	case k.Kind == Bool:
		id = "b" + strconv.FormatBool(k.Bool)
	case k.Kind == Nil:
		id = "n"
	default:
		return &refusal{k.Line, "has a hash key that isn't a plain literal"}
	}
	if seen[id] {
		return &refusal{k.Line, "has the same hash key twice, of which Ruby keeps the last"}
	}
	seen[id] = true
	return nil
}

// nodeRead reads node['a'][:b] or node.dig('a', :b), node just read.
func (p *parser) nodeRead(v Value) (Value, *refusal) {
	v.Kind = NodeRead
	if p.is(0, tPunct, ".") && p.is(1, tIdent, "dig") && p.is(2, tPunct, "(") && !p.peek(2).space {
		p.i += 2
		args, r := p.args(true)
		if r != nil {
			return v, r
		}
		for _, a := range args {
			if a.Kind != String && a.Kind != Symbol || a.Parts != nil {
				return v, &refusal{a.Line, "digs into node by something other than a plain string or symbol"}
			}
		}
		if len(args) == 0 {
			return v, &refusal{v.Line, "calls node.dig with nothing to dig"}
		}
		v.Path, v.Dig = args, true
		return v, nil
	}
	if p.is(0, tPunct, ".") && p.peek(1).kind == tIdent {
		return v, &refusal{v.Line, fmt.Sprintf("calls node.%s", p.peek(1).text)}
	}
	var r *refusal
	if v.Path, r = p.keys(); r != nil {
		return v, r
	}
	if len(v.Path) == 0 {
		return v, &refusal{v.Line, "uses node other than to read an attribute"}
	}
	return v, nil
}

// dataBag reads data_bag_item('bag', 'item') and the keys read from it.
func (p *parser) dataBag(v Value) (Value, *refusal) {
	v.Kind = DataBag
	if !p.is(0, tPunct, "(") || p.peek(0).space {
		return v, &refusal{v.Line, "calls data_bag_item without ( )"}
	}
	args, r := p.args(true)
	if r != nil {
		return v, r
	}
	if len(args) != 2 {
		return v, &refusal{v.Line, fmt.Sprintf("calls data_bag_item with %d arguments; a plain item takes 2", len(args))}
	}
	for _, a := range args {
		if a.Kind != String && a.Kind != NodeRead {
			return v, &refusal{a.Line, "names a data bag or item with something other than a string or node attribute"}
		}
	}
	v.Items = args
	v.Path, r = p.keys()
	return v, r
}

// str makes a String of a string token, reading each #{} in it, which may
// only be a node read.
func (p *parser) str(t token) (Value, *refusal) {
	v := Value{Kind: String, Line: t.line}
	if len(t.x.parts) == 1 && !t.x.parts[0].isInterp {
		v.Str = t.x.parts[0].lit
		return v, nil
	}
	for _, part := range t.x.parts {
		if !part.isInterp {
			v.Parts = append(v.Parts, Value{Kind: String, Line: part.line, Str: part.lit})
			continue
		}
		sub := &parser{toks: append(part.interp, token{kind: tEOF, line: part.line}), depth: p.depth, loops: p.loops}
		sub.skipNewlines()
		first := sub.peek(0)
		if first.kind == tBad {
			return v, &refusal{first.line, first.text}
		}
		r := &refusal{first.line, "interpolates something other than a node attribute in a string"}
		if first.kind != tIdent || first.text != "node" && !slices.Contains(p.loops, first.text) {
			return v, r
		}
		read, r2 := sub.value()
		sub.skipNewlines()
		if sub.fatal {
			p.fail(sub.refused[0].Line, sub.refused[0].Why)
			return v, &refusal{sub.refused[0].Line, sub.refused[0].Why}
		}
		if r2 != nil {
			return v, r
		}
		if sub.peek(0).kind != tEOF {
			return v, &refusal{first.line, fmt.Sprintf("interpolates a node attribute with %s after it", describe(sub.peek(0)))}
		}
		v.Parts = append(v.Parts, read)
	}
	return v, nil
}

// ifStmt reads an if or unless whose tests are platform tests.
func (p *parser) ifStmt() (Stmt, *refusal) {
	t := p.next()
	s := Stmt{Kind: If, Line: t.line}
	cond, r := p.cond(t.text == "unless")
	if r != nil {
		return s, r
	}
	for {
		if r := p.then(); r != nil {
			return s, r
		}
		body := p.stmts(false)
		if p.fatal {
			return s, nil
		}
		s.Branches = append(s.Branches, Branch{Cond: cond, Body: body})
		switch n := p.peek(0); {
		case n.kind == tIdent && n.text == "elsif" && t.text == "if":
			p.next()
			if cond, r = p.cond(false); r != nil {
				return s, r
			}
			continue
		case n.kind == tIdent && n.text == "else":
			p.next()
			body := p.stmts(false)
			if p.fatal {
				return s, nil
			}
			s.Branches = append(s.Branches, Branch{Body: body})
		}
		break
	}
	return s, p.end(t)
}

// end reads the end of the if or case opened by t.
func (p *parser) end(t token) *refusal {
	if !p.is(0, tIdent, "end") {
		p.fail(t.line, fmt.Sprintf("has %s %s with no end; %s comes first", map[bool]string{true: "an", false: "a"}[t.text == "if" || t.text == "unless"], t.text, describe(p.peek(0))))
		return nil
	}
	p.next()
	return nil
}

// then reads what ends a test: then, a line break, or both.
func (p *parser) then() *refusal {
	t := p.peek(0)
	switch {
	case t.kind == tIdent && t.text == "then":
		p.next()
	case t.kind == tNewline:
	default:
		return &refusal{t.line, fmt.Sprintf("has %s after its test", describe(t))}
	}
	return nil
}

// cond reads platform_family?('a', ...) or platform?(...).
func (p *parser) cond(not bool) (*Cond, *refusal) {
	t := p.peek(0)
	if t.kind != tIdent || !platformTests[t.text] {
		return nil, &refusal{t.line, fmt.Sprintf("tests %s; the reader takes platform_family?, platform? and case on a node attribute", describe(t))}
	}
	p.next()
	c := &Cond{Func: t.text, Line: t.line, Not: not}
	var r *refusal
	switch n := p.peek(0); {
	case n.kind == tPunct && n.text == "(" && !n.space:
		c.Values, r = p.args(true)
	case n.kind == tString:
		c.Values, r = p.args(false)
	default:
		return nil, &refusal{n.line, fmt.Sprintf("calls %s with %s", t.text, describe(n))}
	}
	if r != nil {
		return nil, r
	}
	if len(c.Values) == 0 {
		return nil, &refusal{t.line, fmt.Sprintf("calls %s with no names", t.text)}
	}
	for _, v := range c.Values {
		if v.Kind != String || v.Parts != nil {
			return nil, &refusal{v.Line, fmt.Sprintf("passes %s something other than a plain string", t.text)}
		}
	}
	return c, nil
}

// caseStmt reads a case on a node attribute whose whens are literals.
func (p *parser) caseStmt() (Stmt, *refusal) {
	t := p.next()
	s := Stmt{Kind: If, Line: t.line}
	subj := p.peek(0)
	if subj.kind != tIdent || subj.text != "node" {
		return s, &refusal{subj.line, fmt.Sprintf("has a case on %s; the reader takes a case on a node attribute", describe(subj))}
	}
	read, r := p.value()
	if r != nil {
		return s, r
	}
	if p.peek(0).kind != tNewline {
		return s, &refusal{p.peek(0).line, fmt.Sprintf("has %s after the case's subject", describe(p.peek(0)))}
	}
	p.skipNewlines()
	for p.is(0, tIdent, "when") {
		w := p.next()
		c := &Cond{Subject: &read, Line: w.line}
		for {
			v, r := p.value()
			if r != nil {
				return s, r
			}
			if v.Kind != String && v.Kind != Symbol && v.Kind != Int || v.Parts != nil {
				return s, &refusal{w.line, "has a when on something other than a plain string, symbol or integer"}
			}
			c.Values = append(c.Values, v)
			if !p.is(0, tPunct, ",") {
				break
			}
			p.next()
			p.skipLines()
		}
		if r := p.then(); r != nil {
			return s, r
		}
		body := p.stmts(false)
		if p.fatal {
			return s, nil
		}
		s.Branches = append(s.Branches, Branch{Cond: c, Body: body})
	}
	if len(s.Branches) == 0 {
		return s, &refusal{p.peek(0).line, fmt.Sprintf("has %s where a case's first when goes", describe(p.peek(0)))}
	}
	if p.is(0, tIdent, "else") {
		p.next()
		body := p.stmts(false)
		if p.fatal {
			return s, nil
		}
		s.Branches = append(s.Branches, Branch{Body: body})
	}
	return s, p.end(t)
}

// describe names a token for a reason.
func describe(t token) string {
	switch t.kind {
	case tEOF:
		return "the end of the file"
	case tNewline:
		if t.text == ";" {
			return "a ;"
		}
		return "a line break"
	case tString:
		return "a string"
	case tSymbol:
		return ":" + t.text
	case tInt:
		return t.text
	case tWords:
		return "a %w list"
	case tLabel:
		return t.text + ":"
	case tBad:
		return strings.TrimPrefix(t.text, "has ")
	}
	return "`" + t.text + "`"
}
