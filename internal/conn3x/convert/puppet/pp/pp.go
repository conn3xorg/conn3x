// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

// Package pp reads the static subset of the Puppet language that
// `conn3x convert puppet` converts, without running any of it: class and
// define definitions with typed parameters and defaults, node
// definitions, resource declarations with one title or an array of them,
// resource defaults, include, contain and require, resource-like class
// declarations, relationship arrows, variable assignment, if, unless,
// case and selectors, each with a lambda as a statement, and the values
// those take: literals, interpolated
// strings, arrays, hashes, variables with [] reads such as
// $facts['os']['family'], types and references such as Package['x'], and
// calls to lookup, epp, template and file.
//
// The reader knows the language, not Puppet's resource types: package,
// before and notify are names to it. Which resources convert, and what a
// relationship means, is the converter's to say.
//
// Everything else is refused with its line and a reason, never guessed
// at, and where the refusal lands follows the design on #541. A value in
// a resource's attributes the reader can't take is a refusal on that
// resource's Body; a statement it can't take is an Unknown statement where
// it stood, so the class or node around it is for review; and a file it
// can't split into tokens, or whose braces it can't follow, comes back
// with no statements at all. Every refusal is also in File.Refused, in
// the order the reader met them.
//
// An Unknown is skipped whole, braces and all, so a resource declared
// inside it, such as in a map block, isn't in the File: a count of the
// resources a class for review holds is a count of the ones the reader
// saw, and can be short.
//
// The reader is written from the Puppet language documentation, not from
// any Puppet, OpenVox or other parser's code.
package pp

import (
	"errors"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
)

const (
	// maxSize is the largest file the reader takes. Manifests run to a
	// few kilobytes; this bounds the work any one file can cause.
	maxSize = 1 << 20
	// maxDepth bounds how deep blocks, values and interpolations nest.
	maxDepth = 64
	// maxRefusals is how many refusals a file lists; the rest are counted.
	maxRefusals = 100
	// maxTokens bounds the tokens in a file, and so the statements and
	// values the reader keeps for it.
	maxTokens = 100_000
	// maxStmts bounds the statements in a file, nested ones too.
	maxStmts = 20_000
)

// Kind is the kind of a Value.
type Kind uint8

const (
	String   Kind = iota + 1 // Str; Items, String and Var pieces in order, when it interpolates; Bare when written as a bare word
	Int                      // Int, and Str as written, such as 0644
	Float                    // Float, and Str as written
	Bool                     // Bool
	Undef                    //
	Default                  // the default keyword, in a case, a selector or a node name
	Array                    // Items
	Hash                     // Keys and Items, in the order written
	Var                      // Str is the name without the $, as written (facts, ntp::servers, ::fqdn); Items the keys of its [] reads
	Type                     // Str is the type's name (String, Package, Stdlib::Absolutepath); Items its [] parameters, so Package['x'] is a reference
	Regex                    // Str is the pattern between the slashes
	Call                     // Str is lookup, epp, template or file; Items are its arguments
	Selector                 // Of ? { Keys[i] => Items[i], ... }
	Op                       // Str is ==, !=, =~, in, and, or or !; Items are its operands
)

// The reader keeps operators as written and settles none of them. Puppet's
// ==, != and in compare strings without regard to case, and case options
// and selector cases match that way too, so a converter that tests a fact
// has to as well; =~ is case-sensitive unless the regex says otherwise.

// Value is a literal, or an expression the converter can settle. It's
// copied often, so it holds no more than Kind says it needs.
type Value struct {
	Kind  Kind
	Bool  bool
	Bare  bool
	paren bool // written in parentheses
	// Secret is for a converter to mark a value that holds, or is built
	// from, a secret; the reader never sets it.
	Secret bool
	// Sorted is for a converter to mark a hash whose keys it put in
	// order, where the order written is lost; the reader never sets it.
	Sorted bool
	Line   int
	Str    string
	Int    int64
	Float  float64
	Items  []Value
	Keys   []Value
	Of     *Value
}

// StmtKind is the kind of a Stmt.
type StmtKind uint8

const (
	// Class is a class definition: Name, Params, Parent when it inherits,
	// and Body.
	Class StmtKind = iota + 1
	// Define is a defined type's definition: Name, Params and Body.
	Define
	// Node is a node definition: Args are its names, which are Strings,
	// Regexes or Default, and Body.
	Node
	// Resource is a resource declaration: Name is the type as written
	// (package, apt::source, or class for a resource-like class), and
	// Bodies are its titles and attributes, one per title or array of them,
	// each with the attributes of a default: body it doesn't set itself.
	Resource
	// Defaults are resource defaults, File { mode => '0644' }: Name is the
	// type as written, and Bodies holds one Body with no Title.
	Defaults
	// Include is include, contain, require or fail, as Name says, and Args
	// as written. fail stops Puppet compiling the catalog.
	Include
	// Assign is $Name = Value.
	Assign
	// If is an if or unless, as Name says, with Branches in order; an
	// else's Cond is nil. An unless isn't negated: its Cond is as written.
	If
	// Case is case Value { ... }, with a Branch per option and its Matches.
	Case
	// Chain is a relationship chain: Body holds its operands, each a
	// Resource or a Ref, and Arrows the ->, ~>, <- or <~ between them.
	Chain
	// Ref is a chain operand that's a reference or an array of them: Value.
	Ref
	// Unknown is a statement the reader doesn't take, and Why says why.
	// What it is can add, drop or change resources anywhere around it.
	Unknown
	// Each is $v.each |$x| { } or each($v) |$x| { }: Value is what it
	// walks, Params the lambda's and Body its statements. Why and Plain
	// are as an Unknown's would be, for code that doesn't follow it.
	Each
)

// Stmt is one statement.
type Stmt struct {
	Kind     StmtKind
	Line     int
	Name     string
	Params   []Param
	Parent   string
	Bodies   []Body
	Args     []Value
	Value    Value
	Branches []Branch
	Arrows   []string
	Body     []Stmt
	Why      string
	// Plain is, for an Unknown, whether every token the reader skipped is
	// one that can't declare, override, collect or relate a resource
	// (see plain), so the statement can't change any.
	Plain bool
	// Refused are a Class's or Define's parameters the reader can't take.
	Refused []Refusal
}

// Param is a class or define parameter. Type and Default are nil when
// they aren't written.
type Param struct {
	Line    int
	Name    string
	Type    *Value
	Default *Value
}

// Body is one title, or array of titles, and its attributes. Refused are
// the attributes the reader can't take, which leave the resource for
// review; Attrs holds the rest.
type Body struct {
	Line    int
	Title   Value
	Attrs   []Attr
	Refused []Refusal
}

// Attr is name => value.
type Attr struct {
	Line  int
	Name  string
	Value Value
}

// Branch is one branch of an if, unless or case: Cond for an if, nil for
// an else; Matches for a case option.
type Branch struct {
	Line    int
	Cond    *Value
	Matches []Value
	Body    []Stmt
}

// Refusal is a line and what's on it the reader doesn't take. Runs is
// whether what's refused may run code that declares classes or
// resources: it isn't plain (see plain), or it calls include, contain or
// require. It's set for a statement, an attribute and a parameter.
type Refusal struct {
	File string
	Line int
	Why  string
	Runs bool
}

func (r Refusal) String() string { return r.File + ":" + strconv.Itoa(r.Line) + ": " + r.Why }

// File is what the reader makes of one file. A file it can't read at all
// has no Stmts and one Refusal, which says why.
type File struct {
	Name    string
	Stmts   []Stmt
	Refused []Refusal
}

// ErrNoRoot is ReadFile's error without a root to read through.
var ErrNoRoot = errors.New("pp.ReadFile needs a root to read through")

// ReadFile reads name, a path in root, as convert.OpenRegular opens it:
// through root, so no symlink leads outside it, and only when it's a
// regular file. Past maxSize bytes it isn't read at all.
func ReadFile(root *os.Root, name string) (File, error) {
	if root == nil {
		return File{}, ErrNoRoot
	}
	f, err := convert.OpenRegular(root, name)
	if err != nil {
		return File{}, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil {
		return File{}, err
	}
	return Read(name, string(b)), nil
}

// keywords are Puppet's reserved words.
var keywords = map[string]bool{}

func init() {
	for _, k := range strings.Fields(`and application attr case class component consumes default define else elsif
		environment false function if import in inherits node or plan private produces regexp site true type undef unit unless`) {
		keywords[k] = true
	}
}

// keyWords are the reserved words OpenVox 9.5.0 takes as a bare hash
// key, such as {type => 1}; the others it refuses there.
var keyWords = map[string]bool{"application": true, "component": true, "consumes": true, "environment": true, "function": true,
	"import": true, "plan": true, "produces": true, "regexp": true, "site": true, "type": true, "unit": true}

// ClassName is whether s is a name Puppet takes for a class or defined
// type: parts of a lowercase letter, then lowercase letters, digits and
// _, joined by ::, with :: in front or not.
func ClassName(s string) bool {
	for _, seg := range strings.Split(strings.TrimPrefix(s, "::"), "::") {
		if seg == "" || !isLower(seg[0]) || strings.Trim(seg, "abcdefghijklmnopqrstuvwxyz0123456789_") != "" {
			return false
		}
	}
	return true
}

// reservedClass are names Puppet keeps for itself.
var reservedClass = map[string]bool{"main": true, "settings": true}

// statementFuncs are the functions the reader takes as statements.
var statementFuncs = map[string]bool{"include": true, "contain": true, "require": true, "fail": true}

// valueFuncs are the functions the reader takes in values.
var valueFuncs = map[string]bool{"lookup": true, "epp": true, "template": true, "file": true}

// Read reads src, a Puppet manifest, as the file name.
func Read(name, src string) File {
	whole := func(line int, why string) File {
		return File{Name: name, Refused: []Refusal{{File: name, Line: line, Why: why}}}
	}
	if len(src) > maxSize {
		return whole(1, "is larger than "+strconv.Itoa(maxSize)+" bytes")
	}
	if !utf8.ValidString(src) {
		return whole(1, "isn't valid UTF-8")
	}
	if strings.HasPrefix(src, "\ufeff") {
		return whole(1, "starts with a byte order mark")
	}
	if i := strings.IndexByte(src, 0); i >= 0 {
		return whole(1+strings.Count(src[:i], "\n"), "has a NUL byte")
	}
	toks, err := lex(src)
	if err != nil {
		return whole(err.line, err.why)
	}
	p := &parser{file: name, toks: toks, eachAt: -1}
	stmts := p.stmts(true)
	if t := p.peek(0); !p.fatal && t.kind != tEOF {
		p.fail(t.line, "has "+describe(t)+" with nothing open")
	}
	if !p.fatal {
		p.dupKeys()
	}
	if p.more > 0 {
		p.refused = append(p.refused, Refusal{File: name, Line: p.moreLine, Why: "has " + strconv.Itoa(p.more) + " more things the reader doesn't take"})
	}
	if p.fatal {
		stmts = nil
	}
	return File{Name: name, Stmts: stmts, Refused: p.refused}
}

type parser struct {
	file    string
	toks    []token
	i       int
	depth   int
	refused []Refusal
	// fatal is set once the reader can't tell where a statement ends, so
	// nothing in the file can be trusted.
	fatal          bool
	more, moreLine int
	count          int // statements so far
	// eachAt is the token a statement's value starts at, where postfix
	// leaves a .each for operand to read with its lambda.
	eachAt int
	// keysOnly is for dupKeys: a hash skips a key or value it can't read.
	keysOnly bool
}

// refusal is why a statement or value can't be read.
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

func (p *parser) is(n int, text string) bool {
	t := p.peek(n)
	return t.kind == tPunct && t.text == text
}

func (p *parser) refuse(line int, why string) Refusal {
	r := Refusal{File: p.file, Line: line, Why: why}
	if len(p.refused) < maxRefusals {
		p.refused = append(p.refused, r)
	} else {
		if p.more == 0 {
			p.moreLine = line
		}
		p.more++
	}
	return r
}

// fail refuses the whole file: its one refusal is why.
func (p *parser) fail(line int, why string) {
	if !p.fatal {
		p.refused = []Refusal{{File: p.file, Line: line, Why: why}}
		p.more = 0
	}
	p.fatal = true
}

func describe(t token) string {
	switch t.kind {
	case tEOF:
		return "the end of the file"
	case tName, tType:
		return t.text
	case tVar:
		return "$" + t.text
	case tString:
		return "a string"
	case tNumber:
		return "the number " + t.text
	case tRegex:
		return "a regex"
	case tBad:
		return "a value the reader doesn't take"
	}
	return "'" + t.text + "'"
}

func (p *parser) expect(text string) *refusal {
	if t := p.peek(0); !p.is(0, text) {
		return &refusal{t.line, "expects '" + text + "', not " + describe(t)}
	}
	p.next()
	return nil
}

// enter counts a level of nesting, and fails the file past maxDepth.
func (p *parser) enter(line int) *refusal {
	p.depth++
	if p.depth > maxDepth {
		p.fail(line, "nests deeper than "+strconv.Itoa(maxDepth))
		return &refusal{line, "nests too deep"}
	}
	return nil
}

// stmts reads statements up to a } or the end of the file. A statement
// it can't read becomes an Unknown, and it reads on after it.
func (p *parser) stmts(top bool) []Stmt {
	var out []Stmt
	for {
		for p.is(0, ";") {
			p.next()
		}
		if p.fatal || p.peek(0).kind == tEOF || p.is(0, "}") {
			return out
		}
		if p.count++; p.count > maxStmts {
			p.fail(p.peek(0).line, "has more than "+strconv.Itoa(maxStmts)+" statements")
			return out
		}
		if p.is(0, "{") && len(out) > 0 {
			// Puppet reads it as part of the statement before, as
			// each.openvox.json records for each::hash_after.
			p.fail(p.peek(0).line, "starts a statement with { after another statement, which Puppet refuses as a syntax error")
			return out
		}
		start, refused, more, depth, count := p.i, len(p.refused), p.more, p.depth, p.count
		s, r := p.stmt(top)
		if p.fatal {
			return out
		}
		if r == nil {
			if t := p.peek(0); t.kind != tEOF && !t.nl && !p.is(0, ";") && !p.is(0, "}") && !endsInBrace(s) {
				r = &refusal{t.line, "has " + describe(t) + " after a statement on the same line"}
			}
		}
		if r != nil {
			p.refused, p.more, p.depth, p.count = p.refused[:refused], more, depth, count
			p.i = start
			p.resync()
			p.refuse(r.line, r.why)
			if n := len(p.refused); n > refused {
				p.refused[n-1].Runs = runs(p.toks[start:p.i])
			}
			out = append(out, Stmt{Kind: Unknown, Line: p.toks[start].line, Why: r.why, Plain: plain(p.toks[start:p.i])})
			continue
		}
		if s.Kind == Each {
			s.Plain = plain(p.toks[start:p.i])
		}
		out = append(out, s)
	}
}

// DataType is whether name is one of Puppet's data types, which declare
// nothing.
func DataType(name string) bool { return dataTypes[name] }

// dataTypes are Puppet's data types, which an argument such as
// lookup's Array[String] names, and which declare nothing.
var dataTypes = map[string]bool{}

// pure are the functions known to declare, realize, collect and relate
// nothing, and to call nothing that could: a plain statement calls only
// these, by name or as a method.
var pure = map[string]bool{}

// plainKeywords are the keywords a test or a branch is written with.
var plainKeywords = map[string]bool{"if": true, "elsif": true, "else": true, "unless": true, "case": true, "and": true,
	"or": true, "in": true, "true": true, "false": true, "undef": true, "default": true}

// plainPuncts are the operators and brackets of values, tests, calls and
// lambdas, which declare nothing.
var plainPuncts = map[string]bool{".": true, "(": true, ")": true, "[": true, "]": true, ",": true, "|": true,
	"=": true, "{": true, "}": true, ";": true, ":": true, "?": true, "!": true, "==": true, "!=": true,
	"<": true, ">": true, "<=": true, ">=": true, "=~": true, "!~": true, "+": true, "-": true, "*": true,
	"/": true, "%": true, "<<": true, ">>": true}

func init() {
	for _, f := range strings.Fields(`lookup hiera hiera_array hiera_hash hiera_include versioncmp each map filter
		reduce with include contain require notice warning info debug err split join upcase downcase strip regsubst
		sprintf size length empty keys values merge flatten unique sort pick fqdn_rand defined`) {
		pure[f] = true
	}
	for _, t := range strings.Fields(`Any Array Boolean Callable Collection Data Enum Float Hash Integer Iterable
		Iterator NotUndef Numeric Optional Pattern Regexp Scalar ScalarData SemVer SemVerRange Sensitive String
		Struct Timespan Timestamp Tuple Undef Variant`) {
		dataTypes[t] = true
	}
}

// runs is whether toks, a value the reader skipped, may run code that
// declares classes or resources, as a template does: they aren't plain,
// or call include, contain, require or hiera_include, which plain lets
// pass.
func runs(toks []token) bool {
	if !plain(toks) {
		return true
	}
	for _, t := range toks {
		if t.kind == tName && (t.text == "include" || t.text == "contain" || t.text == "require" || t.text == "hiera_include") {
			return true
		}
		for _, p := range t.parts {
			if p.interp && runs(p.toks) {
				return true
			}
		}
	}
	return false
}

// plain is whether every token of a statement the reader skipped is one
// that can't declare, override, collect, realize or relate a resource:
// names, strings, variables, numbers and regexes, the keywords of tests,
// the operators and brackets of values and calls, data types not followed
// by { or by [...] {, and calls, by name or as methods, of the pure
// functions only. => is plain only in an argument of such a call. An
// interpolation in a string is read the same way, and a heredoc, which
// the reader doesn't take, isn't plain.
func plain(toks []token) bool {
	// open holds a frame for each bracket still open: whether it's a pure
	// call's argument list, or inside one, and whether a data type opened
	// it, for Type[...] {.
	type frame struct{ call, typed bool }
	var open []frame
	inCall := func() bool { return len(open) > 0 && open[len(open)-1].call }
	for i, t := range toks {
		var prev, next token
		if i > 0 {
			prev = toks[i-1]
		}
		if i+1 < len(toks) {
			next = toks[i+1]
		}
		brace := next.kind == tPunct && next.text == "{"
		switch t.kind {
		case tVar, tNumber, tRegex:
		case tString:
			for _, p := range t.parts {
				if p.interp && !plain(p.toks) {
					return false
				}
			}
		case tName:
			// A name is a call when ( follows it, a method after ., and a
			// call without parentheses when a value follows it on its line.
			called := next.kind == tPunct && next.text == "(" || prev.kind == tPunct && prev.text == "." ||
				!next.nl && (next.kind == tString || next.kind == tVar || next.kind == tNumber || next.kind == tType ||
					next.kind == tName && !keywords[next.text])
			switch {
			case keywords[t.text]:
				if !plainKeywords[t.text] || brace && t.text != "else" && t.text != "default" {
					return false
				}
			case brace:
				return false
			case called && (!pure[t.text] || strings.Contains(t.text, "::")):
				return false
			}
		case tType:
			if !dataTypes[t.text] || brace {
				return false
			}
		case tPunct:
			switch t.text {
			case "(", "[", "{":
				f := frame{call: inCall(), typed: t.text == "[" && prev.kind == tType && !t.space}
				if t.text == "(" && prev.kind == tName && pure[prev.text] {
					f.call = true
				}
				open = append(open, f)
			case ")", "]", "}":
				if len(open) > 0 {
					f := open[len(open)-1]
					open = open[:len(open)-1]
					if t.text == "]" && f.typed && brace {
						return false
					}
				}
			case "=>":
				if !inCall() {
					return false
				}
			default:
				if !plainPuncts[t.text] {
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}

func endsInBrace(s Stmt) bool {
	switch s.Kind {
	case Class, Define, Node, Resource, Defaults, If, Case:
		return true
	case Chain:
		return endsInBrace(s.Body[len(s.Body)-1])
	}
	return false
}

// resync skips the statement at p.i, which the reader can't read: to a ;,
// the } that closes the block it's in, or the first token on a later line
// that can't carry the statement on, all outside any brackets it opens.
func (p *parser) resync() {
	depth := 0
	for first := true; ; first = false {
		t := p.peek(0)
		if t.kind == tEOF {
			return
		}
		if depth == 0 && !first {
			if p.is(0, ";") {
				p.next()
				return
			}
			if p.is(0, "}") || t.nl && !continues(p.peek(-1), t) {
				return
			}
		}
		if t.kind == tPunct {
			switch t.text {
			case "{", "[", "(", "<|", "<<|":
				depth++
			case "}", "]", ")", "|>", "|>>":
				if depth > 0 {
					depth--
				}
			}
		}
		p.next()
	}
}

// continues is whether t, first on its line, carries on the statement
// prev is in.
func continues(prev, t token) bool {
	if prev.kind == tPunct && prev.text != ")" && prev.text != "]" && prev.text != "}" && prev.text != "|>" && prev.text != "|>>" {
		return true
	}
	if prev.kind == tName && keywords[prev.text] && prev.text != "default" && prev.text != "true" && prev.text != "false" && prev.text != "undef" {
		return true
	}
	switch t.kind {
	case tPunct:
		return t.text != "[" && t.text != "@" && t.text != "@@"
	case tName:
		switch t.text {
		case "else", "elsif", "and", "or", "in":
			return true
		}
	}
	return false
}

func (p *parser) stmt(top bool) (Stmt, *refusal) {
	t := p.peek(0)
	switch t.kind {
	case tName:
		switch t.text {
		case "class":
			if p.is(1, "{") {
				return p.chain(top)
			}
			return p.definition(top, Class)
		case "define":
			return p.definition(top, Define)
		case "node":
			return p.node(top)
		case "if", "unless":
			return p.ifStmt()
		case "case":
			return p.caseStmt()
		case "else", "elsif":
			return Stmt{}, &refusal{t.line, "has " + t.text + " with no if before it"}
		}
		if keywords[t.text] {
			return Stmt{}, &refusal{t.line, "has the keyword " + t.text + " where a statement goes, which the reader doesn't take"}
		}
		if p.is(1, "{") {
			return p.chain(top)
		}
		if statementFuncs[t.text] {
			return p.call()
		}
		if valueFuncs[t.text] && p.is(1, "(") && p.method(1, "each") && p.is(p.closeAt(1)+3, "|") {
			return p.chain(top)
		}
		// Hiera classifies nodes so, as the design on #541 says.
		if t.text == "lookup" && p.is(1, "(") && p.method(1, "include") {
			v, r := p.primary()
			if r != nil {
				return Stmt{}, r
			}
			p.next()
			p.next()
			return Stmt{Kind: Include, Line: t.line, Name: "include", Args: []Value{v}}, nil
		}
		if t.text == "hiera_include" && p.is(1, "(") && !p.peek(1).space {
			p.next()
			args, r := p.list("(", ")")
			if r != nil {
				return Stmt{}, r
			}
			return Stmt{Kind: Include, Line: t.line, Name: "include", Args: []Value{{Kind: Call, Line: t.line, Str: "hiera_include", Items: args}}}, nil
		}
		if t.text == "each" && p.is(1, "(") && !p.peek(1).space {
			p.next()
			args, r := p.list("(", ")")
			if r != nil {
				return Stmt{}, r
			}
			if len(args) != 1 {
				return Stmt{}, &refusal{t.line, "calls each with " + strconv.Itoa(len(args)) + " arguments, where the reader takes one"}
			}
			return p.lambda(Stmt{Kind: Each, Line: t.line, Value: args[0]})
		}
		if p.is(1, "(") || startsValue(p.peek(1)) && !p.peek(1).nl {
			return Stmt{}, &refusal{t.line, "calls " + t.text + ", a function the reader doesn't take"}
		}
		return Stmt{}, &refusal{t.line, "has the bare word " + t.text + " where a statement goes"}
	case tVar:
		if p.is(1, "=") {
			return p.assign()
		}
	case tType:
		if p.is(1, "{") {
			return p.defaults()
		}
	case tPunct:
		switch t.text {
		case "@":
			return Stmt{}, &refusal{t.line, "declares a virtual resource with @, which the reader doesn't take"}
		case "@@":
			return Stmt{}, &refusal{t.line, "declares an exported resource with @@, which the reader doesn't take"}
		}
	}
	return p.chain(top)
}

// startsValue is whether t can start a value, for a call written without
// parentheses.
func startsValue(t token) bool {
	switch t.kind {
	case tName:
		return !keywords[t.text] || t.text == "true" || t.text == "false" || t.text == "undef" || t.text == "default"
	case tType, tVar, tString, tNumber, tRegex, tBad:
		return true
	}
	return false
}

func (p *parser) definition(top bool, kind StmtKind) (Stmt, *refusal) {
	kw := p.next()
	if !top {
		return Stmt{}, &refusal{kw.line, "defines a " + kw.text + " inside a block; the reader takes definitions at the top of a file"}
	}
	name := p.next()
	if name.kind == tBad {
		return Stmt{}, &refusal{name.line, name.text}
	}
	if name.kind != tName || keywords[name.text] {
		return Stmt{}, &refusal{name.line, "has " + describe(name) + " where the " + kw.text + "'s name goes"}
	}
	if !ClassName(name.text) || reservedClass[strings.TrimPrefix(name.text, "::")] || strings.HasSuffix(name.text, "::init") {
		return Stmt{}, &refusal{name.line, "names a " + kw.text + " " + name.text + ", which isn't lowercase letters, digits and _ starting with a letter in each part, or is one Puppet reserves"}
	}
	s := Stmt{Kind: kind, Line: kw.line, Name: strings.TrimPrefix(name.text, "::")}
	if p.is(0, "(") {
		p.next()
		for !p.is(0, ")") {
			if p.peek(0).kind == tEOF {
				p.fail(kw.line, "has no ) to close "+s.Name+"'s parameters")
				return Stmt{}, &refusal{kw.line, "fatal"}
			}
			start, depth := p.i, p.depth
			prm, r := p.param()
			if p.fatal {
				return Stmt{}, r
			}
			if r == nil && !p.is(0, ",") && !p.is(0, ")") {
				r = &refusal{p.peek(0).line, "expects ',' or ')' after a parameter, not " + describe(p.peek(0))}
			}
			if r != nil {
				p.i, p.depth = start, depth
				p.skipTo(",", ")")
				if !p.is(0, ",") && !p.is(0, ")") {
					return Stmt{}, r
				}
				rf := p.refuse(r.line, r.why)
				rf.Runs = runs(p.toks[start:p.i])
				s.Refused = append(s.Refused, rf)
			} else {
				s.Params = append(s.Params, prm)
			}
			if p.is(0, ",") {
				p.next()
			}
		}
		p.next()
	}
	if p.peek(0).kind == tName && p.peek(0).text == "inherits" {
		p.next()
		parent := p.next()
		if kind != Class || parent.kind != tName || keywords[parent.text] || !ClassName(parent.text) {
			return Stmt{}, &refusal{parent.line, "inherits " + describe(parent) + ", which the reader doesn't take"}
		}
		s.Parent = strings.TrimPrefix(parent.text, "::")
	}
	body, r := p.block()
	s.Body = body
	return s, r
}

func (p *parser) param() (Param, *refusal) {
	t := p.peek(0)
	prm := Param{Line: t.line}
	if t.kind == tType {
		typ, r := p.value()
		if r != nil {
			return prm, r
		}
		if typ.Kind != Type {
			return prm, &refusal{t.line, "has a parameter type that isn't a type"}
		}
		prm.Type = &typ
	}
	v := p.next()
	if v.kind != tVar {
		if v.kind == tPunct && v.text == "*" {
			return prm, &refusal{v.line, "has a parameter that captures the rest with *, which only functions and lambdas take"}
		}
		return prm, &refusal{v.line, "has " + describe(v) + " where a parameter goes"}
	}
	if strings.Contains(v.text, "::") || isDigit(v.text[0]) {
		return prm, &refusal{v.line, "has the parameter $" + v.text + ", which isn't a plain name"}
	}
	prm.Name = v.text
	if p.is(0, "=") {
		p.next()
		d, r := p.expr()
		if r != nil {
			return prm, &refusal{r.line, "$" + prm.Name + "'s default " + r.why}
		}
		prm.Default = &d
	}
	return prm, nil
}

// skipTo skips a value the reader can't read, to the first of stops
// outside any brackets or lambda |parameters| it opens, or a } that
// closes one it didn't.
func (p *parser) skipTo(stops ...string) {
	depth := 0
	var pipes []int // the depth each open lambda |parameters| opened at
	for {
		t := p.peek(0)
		if t.kind == tEOF {
			return
		}
		if t.kind == tPunct {
			if depth == 0 && ((len(pipes) == 0 && stopsAt(stops, t.text)) || t.text == "}" || t.text == ")" || t.text == "]") {
				return
			}
			switch t.text {
			case "|":
				// A | before the lambda's { or >> return type closes its
				// parameters; any other opens them, nested in a default too.
				if n := len(pipes); p.is(1, "{") || p.is(1, ">>") {
					if n > 0 && pipes[n-1] == depth {
						pipes = pipes[:n-1]
					}
				} else {
					pipes = append(pipes, depth)
				}
			case "{", "[", "(", "<|", "<<|":
				depth++
			case "}", "]", ")", "|>", "|>>":
				depth--
			}
		}
		p.next()
	}
}

func stopsAt(stops []string, s string) bool {
	for _, x := range stops {
		if x == s {
			return true
		}
	}
	return false
}

// block reads { statements }.
func (p *parser) block() ([]Stmt, *refusal) {
	open := p.peek(0)
	if r := p.expect("{"); r != nil {
		return nil, r
	}
	if r := p.enter(open.line); r != nil {
		return nil, r
	}
	body := p.stmts(false)
	p.depth--
	if p.fatal {
		return nil, &refusal{open.line, "fatal"}
	}
	if !p.is(0, "}") {
		p.fail(open.line, "has no } to close the { on line "+strconv.Itoa(open.line))
		return nil, &refusal{open.line, "fatal"}
	}
	p.next()
	return body, nil
}

func (p *parser) node(top bool) (Stmt, *refusal) {
	kw := p.next()
	if !top {
		return Stmt{}, &refusal{kw.line, "defines a node inside a block; the reader takes definitions at the top of a file"}
	}
	s := Stmt{Kind: Node, Line: kw.line}
	for {
		t := p.peek(0)
		v, r := p.value()
		if r != nil {
			return Stmt{}, r
		}
		switch {
		case v.Kind == String && v.Items == nil && !v.Bare, v.Kind == Regex, v.Kind == Default:
		default:
			return Stmt{}, &refusal{t.line, "has a node name that isn't a quoted string without interpolation, a regex or default"}
		}
		s.Args = append(s.Args, v)
		if !p.is(0, ",") {
			break
		}
		p.next()
		if p.is(0, "{") {
			break
		}
	}
	if t := p.peek(0); t.kind == tName && t.text == "inherits" {
		return Stmt{}, &refusal{t.line, "has a node that inherits, which Puppet no longer takes"}
	}
	body, r := p.block()
	s.Body = body
	return s, r
}

func (p *parser) ifStmt() (Stmt, *refusal) {
	kw := p.next()
	s := Stmt{Kind: If, Line: kw.line, Name: kw.text}
	line := kw.line
	for {
		cond, r := p.expr()
		if r != nil {
			return Stmt{}, r
		}
		body, r := p.block()
		if r != nil {
			return Stmt{}, r
		}
		s.Branches = append(s.Branches, Branch{Line: line, Cond: &cond, Body: body})
		t := p.peek(0)
		if t.kind != tName || t.text != "elsif" && t.text != "else" {
			return s, nil
		}
		p.next()
		if t.text == "elsif" {
			if kw.text == "unless" {
				return Stmt{}, &refusal{t.line, "has elsif after unless, which Puppet doesn't take"}
			}
			line = t.line
			continue
		}
		body, r = p.block()
		if r != nil {
			return Stmt{}, r
		}
		s.Branches = append(s.Branches, Branch{Line: t.line, Body: body})
		return s, nil
	}
}

func (p *parser) caseStmt() (Stmt, *refusal) {
	kw := p.next()
	subject, r := p.expr()
	if r != nil {
		return Stmt{}, r
	}
	s := Stmt{Kind: Case, Line: kw.line, Value: subject}
	open := p.peek(0)
	if r := p.expect("{"); r != nil {
		return Stmt{}, r
	}
	if r := p.enter(open.line); r != nil {
		return Stmt{}, r
	}
	defer func() { p.depth-- }()
	for !p.is(0, "}") {
		if p.peek(0).kind == tEOF {
			p.fail(open.line, "has no } to close the { on line "+strconv.Itoa(open.line))
			return Stmt{}, &refusal{open.line, "fatal"}
		}
		br := Branch{Line: p.peek(0).line}
		for {
			m, r := p.value()
			if r != nil {
				return Stmt{}, r
			}
			br.Matches = append(br.Matches, m)
			if !p.is(0, ",") {
				break
			}
			p.next()
		}
		if r := p.expect(":"); r != nil {
			return Stmt{}, r
		}
		body, r := p.block()
		if r != nil {
			return Stmt{}, r
		}
		br.Body = body
		s.Branches = append(s.Branches, br)
	}
	p.next()
	return s, nil
}

func (p *parser) call() (Stmt, *refusal) {
	name := p.next()
	s := Stmt{Kind: Include, Line: name.line, Name: name.text}
	if p.is(0, "(") && !p.peek(0).space {
		args, r := p.list("(", ")")
		if r != nil {
			return Stmt{}, r
		}
		s.Args = args
	} else {
		for {
			if !startsValue(p.peek(0)) && !p.is(0, "[") && !p.is(0, "(") {
				return Stmt{}, &refusal{name.line, "calls " + name.text + " with nothing to " + name.text}
			}
			v, r := p.value()
			if r != nil {
				return Stmt{}, r
			}
			s.Args = append(s.Args, v)
			if !p.is(0, ",") {
				break
			}
			p.next()
		}
	}
	if len(s.Args) == 0 {
		return Stmt{}, &refusal{name.line, "calls " + name.text + " with nothing to " + name.text}
	}
	if p.is(0, "|") {
		return Stmt{}, &refusal{p.peek(0).line, "passes " + name.text + " a lambda"}
	}
	return s, nil
}

func (p *parser) assign() (Stmt, *refusal) {
	v := p.next()
	p.next()
	if strings.Contains(v.text, "::") {
		return Stmt{}, &refusal{v.line, "assigns $" + v.text + ", a variable in another scope, which Puppet doesn't allow"}
	}
	if isDigit(v.text[0]) {
		return Stmt{}, &refusal{v.line, "assigns $" + v.text + ", a regex match capture"}
	}
	val, r := p.expr()
	if r != nil {
		return Stmt{}, r
	}
	if p.is(0, "=") {
		return Stmt{}, &refusal{v.line, "chains assignments, which the reader doesn't take"}
	}
	return Stmt{Kind: Assign, Line: v.line, Name: v.text, Value: val}, nil
}

func (p *parser) defaults() (Stmt, *refusal) {
	t := p.next()
	s := Stmt{Kind: Defaults, Line: t.line, Name: t.text}
	open := p.peek(0)
	p.next()
	if r := p.enter(open.line); r != nil {
		return Stmt{}, r
	}
	defer func() { p.depth-- }()
	b := Body{Line: open.line}
	if r := p.attrs(&b); r != nil {
		return Stmt{}, r
	}
	if r := p.expect("}"); r != nil {
		return Stmt{}, r
	}
	s.Bodies = []Body{b}
	return s, nil
}

// arrows are the relationship operators.
var arrows = map[string]bool{"->": true, "~>": true, "<-": true, "<~": true}

// chain reads a resource declaration or a reference, and the arrows and
// operands after it, if any.
func (p *parser) chain(top bool) (Stmt, *refusal) {
	first, r := p.operand()
	if r != nil {
		return Stmt{}, r
	}
	if t := p.peek(0); t.kind != tPunct || !arrows[t.text] {
		if first.Kind == Ref {
			return Stmt{}, &refusal{first.Line, "has a value where a statement goes"}
		}
		return first, nil
	}
	if first.Kind == Each {
		return Stmt{}, &refusal{first.Line, "relates an each's value, which the reader doesn't take"}
	}
	s := Stmt{Kind: Chain, Line: first.Line, Body: []Stmt{first}}
	for t := p.peek(0); t.kind == tPunct && arrows[t.text]; t = p.peek(0) {
		p.next()
		o, r := p.operand()
		if r != nil {
			return Stmt{}, r
		}
		if o.Kind == Each {
			return Stmt{}, &refusal{o.Line, "relates an each's value, which the reader doesn't take"}
		}
		s.Arrows = append(s.Arrows, t.text)
		s.Body = append(s.Body, o)
	}
	return s, nil
}

// operand reads a resource declaration, or a reference or array of them.
func (p *parser) operand() (Stmt, *refusal) {
	t := p.peek(0)
	if t.kind == tName && !keywords[t.text] || t.kind == tName && t.text == "class" {
		if p.is(1, "{") {
			return p.resource()
		}
	}
	if t.kind == tPunct && (t.text == "@" || t.text == "@@") {
		return Stmt{}, &refusal{t.line, "declares a virtual or exported resource, which the reader doesn't take"}
	}
	p.eachAt = p.i
	v, r := p.expr()
	p.eachAt = -1
	if r != nil {
		return Stmt{}, r
	}
	if p.is(0, ".") && p.peek(1).kind == tName && p.peek(1).text == "each" {
		p.next()
		p.next()
		return p.lambda(Stmt{Kind: Each, Line: t.line, Value: v})
	}
	if p.is(0, "{") && v.Kind == Type {
		return Stmt{}, &refusal{t.line, "overrides " + v.Str + "'s attributes, which the reader doesn't take"}
	}
	if !isRef(v, true) {
		if p.is(0, "=") {
			return Stmt{}, &refusal{t.line, "assigns to something other than a variable, which the reader doesn't take"}
		}
		return Stmt{}, &refusal{t.line, "has a value where a statement goes"}
	}
	return Stmt{Kind: Ref, Line: t.line, Value: v}, nil
}

// closeAt is the offset of the bracket that closes the one at n, or of
// the end of the file.
func (p *parser) closeAt(n int) int {
	for depth := 0; ; n++ {
		switch t := p.peek(n); {
		case t.kind == tEOF:
			return n
		case t.kind == tPunct && (t.text == "(" || t.text == "[" || t.text == "{"):
			depth++
		case t.kind == tPunct && (t.text == ")" || t.text == "]" || t.text == "}"):
			if depth--; depth == 0 {
				return n
			}
		}
	}
}

// method is whether the ( at n closes before .name, as in
// lookup('k').each |$x| { } or lookup('classes').include.
func (p *parser) method(n int, name string) bool {
	c := p.closeAt(n)
	return p.is(c+1, ".") && p.peek(c+2).kind == tName && p.peek(c+2).text == name
}

// lambda reads each's lambda, |params| { body }, into s.
func (p *parser) lambda(s Stmt) (Stmt, *refusal) {
	s.Why = "iterates with each, which the converter follows only in a class or a defined type"
	if r := p.expect("|"); r != nil {
		return Stmt{}, r
	}
	for !p.is(0, "|") {
		prm, r := p.param()
		if r != nil {
			return Stmt{}, r
		}
		if prm.Default != nil {
			return Stmt{}, &refusal{prm.Line, "gives the lambda's $" + prm.Name + " a default, which the reader doesn't take"}
		}
		s.Params = append(s.Params, prm)
		if !p.is(0, ",") {
			break
		}
		p.next()
	}
	if r := p.expect("|"); r != nil {
		return Stmt{}, r
	}
	body, r := p.block()
	s.Body = body
	return s, r
}

// isRef is whether v is a resource reference, or, when arrays, an array
// of them.
func isRef(v Value, arrays bool) bool {
	switch v.Kind {
	case Type:
		return len(v.Items) > 0
	case Array:
		for _, it := range v.Items {
			if !arrays || !isRef(it, false) {
				return false
			}
		}
		return arrays && len(v.Items) > 0
	}
	return false
}

func (p *parser) resource() (Stmt, *refusal) {
	t := p.next()
	s := Stmt{Kind: Resource, Line: t.line, Name: strings.TrimPrefix(t.text, "::")}
	var defaults *Body
	open := p.next()
	if r := p.enter(open.line); r != nil {
		return Stmt{}, r
	}
	defer func() { p.depth-- }()
	for !p.is(0, "}") {
		tt := p.peek(0)
		if tt.kind == tEOF {
			p.fail(open.line, "has no } to close the { on line "+strconv.Itoa(open.line))
			return Stmt{}, &refusal{open.line, "fatal"}
		}
		isDefault := tt.kind == tName && tt.text == "default" && p.is(1, ":")
		if isDefault && defaults != nil {
			return Stmt{}, &refusal{tt.line, "has a second default: body"}
		}
		var title Value
		if isDefault {
			p.next()
		} else {
			var r *refusal
			if title, r = p.expr(); r != nil {
				return Stmt{}, &refusal{r.line, "has a title that " + r.why}
			}
		}
		if r := p.expect(":"); r != nil {
			return Stmt{}, r
		}
		b := Body{Line: tt.line, Title: title}
		if r := p.attrs(&b); r != nil {
			return Stmt{}, r
		}
		if isDefault {
			defaults = &b
		} else {
			s.Bodies = append(s.Bodies, b)
		}
		if p.is(0, ";") {
			p.next()
		} else if !p.is(0, "}") {
			return Stmt{}, &refusal{p.peek(0).line, "expects ';' or '}' after a resource's attributes, not " + describe(p.peek(0))}
		}
	}
	p.next()
	if len(s.Bodies) == 0 {
		return Stmt{}, &refusal{t.line, "declares " + s.Name + " with no title"}
	}
	if defaults != nil {
		// A default: body gives every other body of the declaration the
		// attributes it doesn't set itself, wherever it's written.
		for i := range s.Bodies {
			b := &s.Bodies[i]
			set := map[string]bool{}
			for _, a := range b.Attrs {
				set[a.Name] = true
			}
			for _, a := range defaults.Attrs {
				if !set[a.Name] {
					b.Attrs = append(b.Attrs, a)
				}
			}
			for _, r := range defaults.Refused {
				if i > 0 { // each body holds its own, listed, as File.Refused says
					runs := r.Runs
					r = p.refuse(r.Line, r.Why)
					r.Runs = runs
				}
				b.Refused = append(b.Refused, r)
			}
		}
	}
	return s, nil
}

// attrs reads name => value, ... up to a ; or }, into b. An attribute the
// reader can't take is a refusal on b.
func (p *parser) attrs(b *Body) *refusal {
	seen := map[string]bool{}
	for !p.is(0, ";") && !p.is(0, "}") {
		n := p.peek(0)
		if n.kind == tEOF {
			p.fail(n.line, "has no } to close a resource's attributes")
			return &refusal{n.line, "fatal"}
		}
		var why string
		switch {
		case n.kind == tPunct && n.text == "*":
			if !p.is(1, "=>") {
				return &refusal{p.peek(1).line, "expects '=>' after *, not " + describe(p.peek(1))}
			}
			why = "splats a hash of attributes with * =>, which the reader doesn't take"
		case n.kind != tName:
			return &refusal{n.line, "has " + describe(n) + " where an attribute's name goes"}
		case p.is(1, "+>"):
			why = "adds to " + n.text + " with +>, which the reader doesn't take"
		case !p.is(1, "=>"):
			return &refusal{p.peek(1).line, "expects '=>' after " + n.text + ", not " + describe(p.peek(1))}
		case seen[n.text]:
			why = "sets " + n.text + " twice"
		}
		p.next()
		p.next()
		start, depth := p.i, p.depth
		if why == "" {
			v, r := p.expr()
			if p.fatal {
				return r
			}
			if r == nil && !p.is(0, ",") && !p.is(0, ";") && !p.is(0, "}") {
				r = &refusal{p.peek(0).line, "has " + describe(p.peek(0)) + " after its value"}
			}
			if r == nil {
				seen[n.text] = true
				b.Attrs = append(b.Attrs, Attr{Line: n.line, Name: n.text, Value: v})
			} else {
				why = n.text + " " + r.why
			}
		}
		if why != "" {
			p.i, p.depth = start, depth
			p.skipTo(",", ";")
			r := p.refuse(n.line, why)
			r.Runs = runs(p.toks[start:p.i])
			b.Refused = append(b.Refused, r)
		}
		if p.is(0, ",") {
			p.next()
		}
	}
	return nil
}

// binops are the operators the reader takes between values, by
// precedence, lowest first.
var binops = map[string]int{"or": 1, "and": 2, "==": 3, "!=": 3, "=~": 4, "in": 5}

// otherOps are Puppet's other operators between values.
var otherOps = map[string]bool{"+": true, "-": true, "*": true, "/": true, "%": true, "<<": true, ">>": true,
	"<": true, ">": true, "<=": true, ">=": true, "!~": true}

func (p *parser) expr() (Value, *refusal) { return p.binary(1) }

func (p *parser) binary(min int) (Value, *refusal) {
	left, r := p.unary()
	if r != nil {
		return left, r
	}
	for {
		t := p.peek(0)
		prec, ok := 0, false
		if t.kind == tPunct || t.kind == tName {
			prec, ok = binops[t.text]
		}
		if !ok {
			if t.kind == tPunct && otherOps[t.text] {
				return left, &refusal{t.line, "uses the operator " + t.text + ", which the reader doesn't take"}
			}
			return left, nil
		}
		if prec < min {
			return left, nil
		}
		p.next()
		right, r := p.binary(prec + 1)
		if r != nil {
			return left, r
		}
		if left.Kind == Selector && !left.paren || right.Kind == Selector && !right.paren {
			return left, &refusal{t.line, "has a selector beside an operator; put the selector in parentheses"}
		}
		left = Value{Kind: Op, Line: t.line, Str: t.text, Items: []Value{left, right}}
	}
}

func (p *parser) unary() (Value, *refusal) {
	t := p.peek(0)
	if r := p.enter(t.line); r != nil {
		return Value{}, r
	}
	defer func() { p.depth-- }()
	if p.is(0, "!") {
		p.next()
		v, r := p.unary()
		if r != nil {
			return v, r
		}
		if v.Kind == Selector && !v.paren {
			return v, &refusal{t.line, "has a selector beside an operator; put the selector in parentheses"}
		}
		return Value{Kind: Op, Line: t.line, Str: "!", Items: []Value{v}}, nil
	}
	if p.is(0, "-") && p.peek(1).kind == tNumber && !p.peek(1).space {
		p.next()
		n := p.next()
		return number(n, "-")
	}
	return p.postfix()
}

func number(t token, sign string) (Value, *refusal) {
	raw := sign + t.text
	if strings.ContainsAny(t.text, ".eE") && !strings.HasPrefix(t.text, "0x") && !strings.HasPrefix(t.text, "0X") {
		f, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			return Value{}, &refusal{t.line, "has the number " + raw + ", which the reader can't read"}
		}
		return Value{Kind: Float, Line: t.line, Str: raw, Float: f}, nil
	}
	n, err := strconv.ParseInt(raw, 0, 64)
	if err != nil {
		return Value{}, &refusal{t.line, "has the number " + raw + ", which the reader can't read"}
	}
	return Value{Kind: Int, Line: t.line, Str: raw, Int: n}, nil
}

func (p *parser) postfix() (Value, *refusal) {
	start := p.i
	v, r := p.primary()
	if r != nil {
		return v, r
	}
	for {
		t := p.peek(0)
		switch {
		case p.is(0, "[") && !t.space && (v.Kind == Var || v.Kind == Type && v.Items == nil):
			keys, r := p.list("[", "]")
			if r != nil {
				return v, r
			}
			if len(keys) == 0 {
				return v, &refusal{t.line, "has [] with nothing in it"}
			}
			if v.Kind == Type {
				v.Items = keys
				break
			}
			if len(keys) > 1 {
				return v, &refusal{t.line, "slices $" + v.Str + ", which the reader doesn't take"}
			}
			v.Items = append(v.Items, keys[0])
		case p.is(0, "[") && !t.space:
			return v, &refusal{t.line, "reads [] from something other than a variable or a type"}
		case p.is(0, "."):
			name := p.peek(1)
			if start == p.eachAt && name.kind == tName && name.text == "each" && p.is(2, "|") {
				return v, nil
			}
			return v, &refusal{t.line, "calls the method " + describe(name) + ", which the reader doesn't take"}
		case p.is(0, "|"):
			return v, &refusal{t.line, "passes a lambda, which the reader doesn't take"}
		case p.is(0, "<|") || p.is(0, "<<|"):
			return v, &refusal{t.line, "collects resources with " + t.text + " |>, which the reader doesn't take"}
		case p.is(0, "?"):
			if v.Kind == Selector && !v.paren {
				return v, &refusal{t.line, "has a selector on a selector; put the first in parentheses"}
			}
			p.next()
			sel, r := p.selector(v)
			if r != nil {
				return v, r
			}
			v = sel
		default:
			return v, nil
		}
	}
}

func (p *parser) selector(subject Value) (Value, *refusal) {
	open := p.peek(0)
	if r := p.expect("{"); r != nil {
		return Value{}, r
	}
	s := Value{Kind: Selector, Line: open.line, Of: &subject}
	for !p.is(0, "}") {
		k, r := p.value()
		if r != nil {
			return Value{}, r
		}
		if r := p.expect("=>"); r != nil {
			return Value{}, r
		}
		v, r := p.expr()
		if r != nil {
			return Value{}, r
		}
		s.Keys = append(s.Keys, k)
		s.Items = append(s.Items, v)
		if !p.is(0, ",") {
			break
		}
		p.next()
	}
	if r := p.expect("}"); r != nil {
		return Value{}, r
	}
	if len(s.Keys) == 0 {
		return Value{}, &refusal{open.line, "has a selector with no cases"}
	}
	return s, nil
}

// value reads a value with no operators around it: a node name, a case
// option, a selector's case or a parameter's type.
func (p *parser) value() (Value, *refusal) {
	t := p.peek(0)
	if r := p.enter(t.line); r != nil {
		return Value{}, r
	}
	defer func() { p.depth-- }()
	if p.is(0, "-") && p.peek(1).kind == tNumber && !p.peek(1).space {
		p.next()
		return number(p.next(), "-")
	}
	return p.postfix()
}

// list reads open values, ... close, with an optional trailing comma.
func (p *parser) list(open, close string) ([]Value, *refusal) {
	if r := p.expect(open); r != nil {
		return nil, r
	}
	var out []Value
	for !p.is(0, close) {
		v, r := p.expr()
		if r != nil {
			return nil, r
		}
		out = append(out, v)
		if !p.is(0, ",") {
			break
		}
		p.next()
	}
	if r := p.expect(close); r != nil {
		return nil, r
	}
	return out, nil
}

func (p *parser) primary() (Value, *refusal) {
	t := p.next()
	switch t.kind {
	case tString:
		return p.str(t)
	case tNumber:
		return number(t, "")
	case tRegex:
		return Value{Kind: Regex, Line: t.line, Str: t.text}, nil
	case tBad:
		return Value{}, &refusal{t.line, t.text}
	case tVar:
		if isDigit(t.text[0]) {
			return Value{}, &refusal{t.line, "reads $" + t.text + ", a regex match capture, which the reader doesn't take"}
		}
		return Value{Kind: Var, Line: t.line, Str: t.text}, nil
	case tType:
		if p.is(0, "(") {
			return Value{}, &refusal{t.line, "calls " + t.text + " as a function, which the reader doesn't take"}
		}
		return Value{Kind: Type, Line: t.line, Str: t.text}, nil
	case tName:
		switch t.text {
		case "true", "false":
			return Value{Kind: Bool, Line: t.line, Bool: t.text == "true"}, nil
		case "undef":
			return Value{Kind: Undef, Line: t.line}, nil
		case "default":
			return Value{Kind: Default, Line: t.line}, nil
		}
		if keywords[t.text] {
			return Value{}, &refusal{t.line, "has the keyword " + t.text + " where a value goes"}
		}
		if p.is(0, "(") {
			if !valueFuncs[t.text] {
				return Value{}, &refusal{t.line, "calls " + t.text + ", a function the reader doesn't take"}
			}
			args, r := p.list("(", ")")
			if r != nil {
				return Value{}, r
			}
			return Value{Kind: Call, Line: t.line, Str: t.text, Items: args}, nil
		}
		if valueFuncs[t.text] || statementFuncs[t.text] {
			if startsValue(p.peek(0)) && !p.peek(0).nl {
				return Value{}, &refusal{t.line, "calls " + t.text + " without parentheses, which the reader doesn't take in a value"}
			}
		}
		return Value{Kind: String, Line: t.line, Str: t.text, Bare: true}, nil
	case tPunct:
		switch t.text {
		case "[":
			p.i--
			items, r := p.list("[", "]")
			return Value{Kind: Array, Line: t.line, Items: items}, r
		case "{":
			return p.hash(t)
		case "(":
			v, r := p.expr()
			if r != nil {
				return v, r
			}
			if r := p.expect(")"); r != nil {
				return v, r
			}
			v.paren = true
			return v, nil
		case "*":
			return Value{}, &refusal{t.line, "splats with *, which the reader doesn't take"}
		case "<|", "<<|":
			return Value{}, &refusal{t.line, "collects resources with " + t.text + " |>, which the reader doesn't take"}
		}
	}
	return Value{}, &refusal{t.line, "has " + describe(t) + " where a value goes"}
}

func (p *parser) hash(open token) (Value, *refusal) {
	h := Value{Kind: Hash, Line: open.line}
	seen := map[string]bool{}
	for !p.is(0, "}") {
		var k Value
		var r *refusal
		at := p.i
		if t := p.peek(0); t.kind == tName && keyWords[t.text] && p.is(1, "=>") {
			p.next()
			k = Value{Kind: String, Line: t.line, Str: t.text, Bare: true}
		} else if k, r = p.expr(); r != nil {
			if !p.keysOnly || p.fatal {
				return h, r
			}
			k = Value{} // not literal
			// Skip from the hash's own depth, not the bracket expr stopped in.
			p.i = at
			p.skipTo("=>")
		}
		if r := p.expect("=>"); r != nil {
			return h, r
		}
		// Puppet refuses the file for a literal key written twice.
		if lit, ok := literalKey(k); ok {
			if seen[lit] {
				name := "a key"
				if k.Kind == String || k.Kind == Int || k.Kind == Type && k.Items == nil {
					name = "the key " + k.Str
				}
				p.fail(k.Line, "declares "+name+" more than once in a hash")
			}
			seen[lit] = true
		}
		at = p.i
		v, r := p.expr()
		if r != nil {
			if !p.keysOnly || p.fatal {
				return h, r
			}
			p.i = at
			p.skipTo(",")
		}
		h.Keys = append(h.Keys, k)
		h.Items = append(h.Items, v)
		if !p.is(0, ",") {
			break
		}
		p.next()
	}
	return h, p.expect("}")
}

// hashAfter are the tokens a { after which starts a hash, not a block.
var hashAfter = map[string]bool{"{": true, "(": true, ",": true, "=>": true, "=": true, "[": true, "+": true}

// dupKeys refuses the file for a key written twice in any hash, as
// OpenVox does, in the values the reader refused too, such as a call it
// doesn't take, a lambda, a function or a type alias.
func (p *parser) dupKeys() {
	spent := 0
	for j := 1; j < len(p.toks); j++ {
		if t, b := p.toks[j], p.toks[j-1]; t.kind != tPunct || t.text != "{" || b.kind != tPunct || !hashAfter[b.text] {
			continue
		}
		q := &parser{file: p.file, toks: p.toks, i: j + 1, eachAt: -1, keysOnly: true}
		_, r := q.hash(p.toks[j])
		if q.fatal && strings.HasSuffix(q.refused[0].Why, " more than once in a hash") {
			p.fail(q.refused[0].Line, q.refused[0].Why)
			return
		}
		// shortcut: stops after reading 16 times the file's tokens, which
		// takes hashes nested deep in values the reader can't read; a key
		// written twice after that point goes unchecked, so stopping only
		// ever misses a refusal, never adds one.
		if spent += q.i - j; spent > 16*len(p.toks) {
			return
		}
		if r == nil && !q.fatal {
			j = q.i - 1 // the hashes inside it are checked
		}
	}
}

// literalKey is a hash key as Puppet compares literal ones, or false
// when it isn't one: a bare word and a quoted string are the same key,
// 1 and 0x1 too, 1.0 and 1e0, 0.0 and -0.0, and a type and its name in
// lower case (String and 'string'); a type with parameters is the list of
// them (Array[String] and ['string']), and so is a variable's last []
// read ($x[a] and ['a']). 1 and 1.0 aren't the same, nor
// true and 'true'. A hash key's own entries compare in any order.
// Members are length-prefixed, so the key grows linearly with nesting.
func literalKey(k Value) (string, bool) {
	if k.paren { // Puppet doesn't count ('a') as literal
		return "", false
	}
	switch k.Kind {
	case String:
		return "s" + k.Str, k.Items == nil
	case Int:
		return "i" + strconv.FormatInt(k.Int, 10), true
	case Float:
		return "f" + strconv.FormatFloat(k.Float+0, 'g', -1, 64), true // +0 makes -0.0 0.0
	case Bool:
		return "b" + strconv.FormatBool(k.Bool), true
	case Undef:
		return "u", true
	case Default:
		return "d", true
	case Regex:
		return "r" + k.Str, true
	case Type:
		switch {
		case k.Items == nil:
			return "s" + strings.ToLower(k.Str), true
		case len(k.Items) == 1 && k.Items[0].Kind == Array:
			return "", false // OpenVox doesn't count File[['/a']] as literal
		}
		return listKey(k.Items)
	case Var:
		// OpenVox counts $x[a][b] as its last read, ['b'], whatever it reads.
		if n := len(k.Items); n > 0 && k.Items[n-1].Kind != Array {
			return listKey(k.Items[n-1:])
		}
	case Array:
		return listKey(k.Items)
	case Hash:
		parts := make([]string, 0, len(k.Items))
		for i, it := range k.Items {
			kk, ok := literalKey(k.Keys[i])
			if !ok {
				return "", false
			}
			v, ok := literalKey(it)
			if !ok {
				return "", false
			}
			parts = append(parts, lenPrefix(lenPrefix(kk)+lenPrefix(v)))
		}
		slices.Sort(parts)
		return "h" + strings.Join(parts, ""), true
	}
	return "", false
}

func listKey(items []Value) (string, bool) {
	var b strings.Builder
	b.WriteString("a")
	for _, it := range items {
		v, ok := literalKey(it)
		if !ok {
			return "", false
		}
		b.WriteString(lenPrefix(v))
	}
	return b.String(), true
}

func lenPrefix(s string) string { return strconv.Itoa(len(s)) + ":" + s }

// str reads a string token's parts. Each interpolation must be a variable,
// with [] reads or not: ${x} and ${facts['os']} read $x and $facts.
func (p *parser) str(t token) (Value, *refusal) {
	v := Value{Kind: String, Line: t.line}
	interp := false
	var lit strings.Builder
	for _, part := range t.parts {
		if !part.interp {
			lit.WriteString(part.lit)
			v.Items = append(v.Items, Value{Kind: String, Line: part.line, Str: part.lit})
			continue
		}
		interp = true
		if len(part.toks) == 0 {
			return v, &refusal{part.line, "has an empty ${} in a string"}
		}
		toks := part.toks
		if len(toks) > 0 && toks[0].kind == tName && !keywords[toks[0].text] {
			toks = append([]token{{kind: tVar, line: toks[0].line, text: strings.Clone(toks[0].text)}}, toks[1:]...)
		}
		toks = append(toks[:len(toks):len(toks)], token{kind: tEOF, line: part.line, nl: true, space: true})
		sub := &parser{file: p.file, toks: toks, depth: p.depth}
		iv, r := sub.expr()
		if sub.fatal {
			p.fail(part.line, sub.refused[0].Why)
			return v, &refusal{part.line, "fatal"}
		}
		if r != nil {
			return v, &refusal{r.line, "interpolates something that " + r.why}
		}
		if iv.Kind != Var || sub.peek(0).kind != tEOF {
			return v, &refusal{part.line, "interpolates something other than a variable, which the reader doesn't take"}
		}
		v.Items = append(v.Items, iv)
	}
	if !interp {
		v.Items = nil
		v.Str = lit.String()
	}
	return v, nil
}
