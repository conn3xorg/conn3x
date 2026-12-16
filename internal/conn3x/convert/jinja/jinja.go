// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

// Package jinja reads a Jinja template into text, prints, ifs and fors, as
// Jinja's lexer splits it under the Environment settings the tool that
// renders it uses, and writes the result in templatefile syntax. What a
// print or a test means is the converter's: a Handler says, or why it
// can't translate it.
package jinja

import (
	"bytes"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Settings are the Jinja Environment options that change which text a
// template renders.
type Settings struct {
	// TrimBlocks drops the line break right after a block or comment tag.
	TrimBlocks bool
	// LstripBlocks drops the spaces and tabs between the start of a line
	// and a block or comment tag.
	LstripBlocks bool
}

// Node is one piece of a template: literal text, a value it prints, an if
// with its elif and else branches, or a for over a list. Info is what the
// converter keeps about a print.
type Node[T any] struct {
	Text     string
	Print    string    // what a {{ }} prints, as HCL in the template's scope
	Info     T         // the Handler's own, for a print
	Branches []Case[T] // an if: each branch in order, an else with Cond ""
	LoopVar  string    // a for: the name each item is bound to
	List     string    // a for: the list it walks
	Body     []Node[T] // a for: what each item prints
}

// Case is one branch of an if.
type Case[T any] struct {
	Cond string // the HCL the step passes for it, as a name in the template
	Body []Node[T]
}

// Handler translates what a template prints and tests. Each method that
// returns a string returns why it can't translate the tag, or "".
type Handler[T any] interface {
	// Print reads the expression of a {{ }} that starts at start.
	Print(expr string, start int) (Node[T], string)
	// If and Elif read the test of an if or elif, returning the condition
	// the template tests in its place.
	If(test string, start int) (string, string)
	Elif(test string, start int) (string, string)
	Else()
	EndIf()
	// For reads a for's head; EndFor checks the loop once its body is read.
	For(head string, start int) (*Node[T], string)
	EndFor(start int) string
	// Fixed says whether a condition If or Elif returned is the same on
	// every host, and which; Drop is told of one whose branch is left out.
	Fixed(cond string) (val, fixed bool)
	Drop(cond string)
}

var (
	// ForHead is a for over a name, or over a field of a loop's item.
	ForHead = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*) in ([A-Za-z_][A-Za-z0-9_]*)(?:\.([A-Za-z_][A-Za-z0-9_]*))?$`)
	// PrintExpr is a {{ }} of a name or a loop item's field, and a filter.
	PrintExpr  = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)(?:\.([A-Za-z_][A-Za-z0-9_]*))?(?:\s*\|\s*(.+))?$`)
	identifier = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

// At names the line of path that src[:i] ends on.
func At(path, src string, i int) string {
	return fmt.Sprintf("%s line %d", path, 1+strings.Count(src[:i], "\n"))
}

// PySpace is whitespace as Python's str.rstrip and re's \s find it, which
// Jinja's - strips: Go's unicode.IsSpace and the separators \x1c to \x1f.
func PySpace(r rune) bool { return unicode.IsSpace(r) || r >= 0x1c && r <= 0x1f }

const (
	trimNone  = iota
	trimLine  // trim_blocks: the line break right after a block or comment tag
	trimSpace // a - before the tag's end: all the whitespace after it
)

type parser[T any] struct {
	path, src string
	s         Settings
	h         Handler[T]
	pos       int
	// lineStart is whether the tag just read ended in a line break, as
	// Jinja's lexer tracks it for lstrip_blocks; true at the start.
	lineStart bool
}

// tag is the next tag from p.pos: the text before it, as whitespace
// control leaves it, the kind ({{, {% or {#), what's inside, and where it
// starts. kind is "" at the end.
func (p *parser[T]) tag(trim int) (lit, kind, body string, start int, next int, why string) {
	rest := p.src[p.pos:]
	// The first {{, {% or {#, found in one pass: searching for each of
	// the three to the end would take the template's length again for
	// each tag.
	i := -1
	for off := 0; i < 0; {
		k := strings.IndexByte(rest[off:], '{')
		if k < 0 || off+k+1 >= len(rest) {
			break
		}
		if c := rest[off+k+1]; c == '{' || c == '%' || c == '#' {
			i = off + k
		}
		off += k + 1
	}
	end := len(rest)
	if i >= 0 {
		end = i
	}
	lit = rest[:end]
	lineStart := p.lineStart
	switch trim {
	case trimLine:
		var cut bool
		lit, cut = strings.CutPrefix(lit, "\n")
		lineStart = lineStart || cut
	case trimSpace:
		lit = strings.TrimLeftFunc(lit, PySpace)
	}
	if i < 0 {
		p.pos = len(p.src)
		return lit, "", "", 0, 0, ""
	}
	start = p.pos + i
	kind = p.src[start : start+2]
	j := start + 2
	sign := byte(0)
	if j < len(p.src) && (p.src[j] == '-' || p.src[j] == '+') {
		sign = p.src[j]
		j++
	}
	switch {
	case sign == '-':
		lit = strings.TrimRightFunc(lit, PySpace)
	case sign == 0 && p.s.LstripBlocks && kind != "{{":
		// Spaces and tabs alone between a line's start and the tag go.
		l := strings.LastIndexByte(lit, '\n') + 1
		if (l > 0 || lineStart) && strings.Trim(lit[l:], " \t") == "" {
			lit = lit[:l]
		}
	}
	closer := map[string]string{"{{": "}}", "{%": "%}", "{#": "#}"}[kind]
	k := strings.Index(p.src[j:], closer)
	if kind != "{#" {
		k = closeIndex(p.src[j:], closer)
	}
	if k < 0 {
		return "", "", "", 0, 0, fmt.Sprintf("has a %s that doesn't close (%s)", kind, At(p.path, p.src, start))
	}
	body = p.src[j : j+k]
	p.pos = j + k + 2
	next = trimNone
	if kind != "{{" && p.s.TrimBlocks {
		next = trimLine
	}
	switch {
	case strings.HasSuffix(body, "-"):
		body, next = body[:len(body)-1], trimSpace
	case strings.HasSuffix(body, "+") && kind != "{{":
		body, next = body[:len(body)-1], trimNone
	}
	// Set once the next tag's text is trimmed: only a line break trim_blocks
	// takes counts, besides the template's start.
	p.lineStart = false
	return lit, kind, strings.TrimSpace(body), start, next, ""
}

// closeIndex is where closer first ends a tag in s, outside quotes.
func closeIndex(s, closer string) int {
	quote := byte(0)
	for i := 0; i < len(s); i++ {
		switch {
		case quote != 0:
			switch s[i] {
			case '\\':
				i++
			case quote:
				quote = 0
			}
		case s[i] == '\'' || s[i] == '"':
			quote = s[i]
		case strings.HasPrefix(s[i:], closer):
			return i
		}
	}
	return -1
}

// Parse reads the template src, from the file path, into nodes, or says
// what it can't translate. It takes text, {# comments #}, {{ }}, if, elif,
// else, for and block, with Jinja's whitespace control, and leaves the
// meaning of each print, test and loop to h.
func Parse[T any](path, src string, s Settings, h Handler[T]) ([]Node[T], string) {
	p := &parser[T]{path: path, src: src, s: s, h: h, lineStart: true}
	return p.parse()
}

func (p *parser[T]) parse() ([]Node[T], string) {
	type frame struct {
		node    *Node[T]
		kw      string // if, for or block
		name    string // a block's
		hasElse bool
		start   int
		// An if whose test the converter works out now: dead while the
		// branch read is one Jinja can't take, its nodes going to sink,
		// and taken once a branch always is.
		dead, taken bool
		sink        []Node[T]
	}
	var root []Node[T]
	var stack []*frame
	blocks := map[string]bool{}
	// target is the list the next piece goes into. A block renders in
	// place, as it does without an extends, so it adds nothing.
	target := func() *[]Node[T] {
		for i := len(stack) - 1; i >= 0; i-- {
			switch f := stack[i]; {
			case f.dead:
				return &f.sink
			case f.kw == "for":
				return &f.node.Body
			case f.kw == "if":
				return &f.node.Branches[len(f.node.Branches)-1].Body
			}
		}
		return &root
	}
	// branch starts an if's branch: dead after one that's always taken or
	// when its test is always false, so it's left out and its name not
	// passed.
	branch := func(f *frame, cond string) {
		val, fixed := p.h.Fixed(cond)
		if f.dead = f.taken || fixed && !val; f.dead {
			if fixed {
				p.h.Drop(cond)
			}
			return
		}
		f.taken = fixed && val
		f.node.Branches = append(f.node.Branches, Case[T]{Cond: cond})
	}
	trim := trimNone
	for {
		lit, kind, body, start, next, why := p.tag(trim)
		if why != "" {
			return nil, why
		}
		trim = next
		if lit != "" {
			*target() = append(*target(), Node[T]{Text: lit})
		}
		dead := false
		for _, f := range stack {
			dead = dead || f.dead
		}
		if dead && kind != "" && kind != "{#" {
			// Jinja compiles a branch that never runs, so it has to be one
			// it can, which these plain forms are.
			kw, rest, _ := strings.Cut(body, " ")
			top := stack[len(stack)-1]
			switch {
			case kind == "{{" && PrintExpr.MatchString(body) && !strings.Contains(body, "|"):
				continue
			case kind == "{%" && kw == "for" && ForHead.MatchString(strings.TrimSpace(rest)):
				stack = append(stack, &frame{node: &Node[T]{}, kw: "for", start: start, dead: true})
				continue
			case kind == "{%" && body == "endfor" && top.kw == "for":
				stack = stack[:len(stack)-1]
				continue
			case kind == "{%" && top.kw == "if" && (kw == "elif" || body == "else" || body == "endif"):
				// The dead if's own next branch or end.
			default:
				return nil, fmt.Sprintf("uses %s %s %s in a branch that never runs (%s), which the converter can't check Jinja would compile", kind, body, map[string]string{"{{": "}}", "{%": "%}"}[kind], At(p.path, p.src, start))
			}
		}
		switch kind {
		case "":
			if len(stack) > 0 {
				f := stack[len(stack)-1]
				return nil, fmt.Sprintf("has a {%% %s %%} that doesn't end (%s)", f.kw, At(p.path, p.src, f.start))
			}
			return root, ""
		case "{#":
			continue
		case "{{":
			n, why := p.h.Print(body, start)
			if why != "" {
				return nil, why
			}
			*target() = append(*target(), n)
			continue
		}
		kw, rest := body, ""
		if i := strings.IndexFunc(body, unicode.IsSpace); i >= 0 {
			kw, rest = body[:i], strings.TrimSpace(body[i:])
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		inIf := top != nil && top.kw == "if" && !top.hasElse
		switch {
		case kw == "if":
			cond, why := p.h.If(rest, start)
			if why != "" {
				return nil, why
			}
			// A placeholder, which the if replaces at its endif.
			*target() = append(*target(), Node[T]{})
			f := &frame{node: &Node[T]{}, kw: "if", start: start}
			branch(f, cond)
			stack = append(stack, f)
		case kw == "elif" && inIf:
			cond, why := p.h.Elif(rest, start)
			if why != "" {
				return nil, why
			}
			branch(top, cond)
		case kw == "else" && rest == "" && inIf:
			p.h.Else()
			top.hasElse = true
			branch(top, "")
		case kw == "block" && identifier.MatchString(rest):
			// A block can't see a loop's variable, and a name twice is an error.
			loops := slices.ContainsFunc(stack, func(f *frame) bool { return f.kw == "for" })
			if loops || blocks[rest] {
				return nil, fmt.Sprintf("uses {%% block %s %%} (%s) inside a for or twice, which the converter can't translate", rest, At(p.path, p.src, start))
			}
			blocks[rest] = true
			stack = append(stack, &frame{kw: "block", name: rest, start: start})
		case kw == "endblock" && top != nil && top.kw == "block" && (rest == "" || rest == top.name):
			stack = stack[:len(stack)-1]
		case kw == "endif" && rest == "" && top != nil && top.kw == "if",
			kw == "endfor" && rest == "" && top != nil && top.kw == "for":
			stack = stack[:len(stack)-1]
			if top.kw == "for" {
				if why := p.h.EndFor(top.start); why != "" {
					return nil, why
				}
			} else {
				p.h.EndIf()
			}
			list := target()
			switch b := top.node.Branches; {
			case top.kw == "if" && len(b) == 0:
				*list = (*list)[:len(*list)-1]
			case top.kw == "if" && b[0].Cond == "":
				// Only the else is left, which always renders.
				*list = append((*list)[:len(*list)-1], b[0].Body...)
			default:
				(*list)[len(*list)-1] = *top.node
			}
		case kw == "for":
			n, why := p.h.For(rest, start)
			if why != "" {
				return nil, why
			}
			*target() = append(*target(), Node[T]{})
			stack = append(stack, &frame{node: n, kw: "for", start: start})
		default:
			return nil, fmt.Sprintf("uses {%% %s %%} (%s), which the converter can't translate yet", kw, At(p.path, p.src, start))
		}
	}
}

// Write writes nodes in templatefile syntax. A directive that text
// without leading whitespace follows ends its line with ~}, which drops
// just that line break, so the template keeps Jinja's lines.
func Write[T any](nodes []Node[T]) []byte {
	var w writer
	write(&w, nodes)
	return w.out
}

type writer struct {
	out       []byte
	directive bool // the last thing written is a %{ }
}

func write[T any](w *writer, nodes []Node[T]) {
	for _, n := range nodes {
		switch {
		case n.Branches != nil:
			for i, c := range n.Branches {
				switch {
				case i == 0:
					w.open("%{ if " + c.Cond + " }")
				case c.Cond == "":
					w.open("%{ else }")
				default:
					// HCL has no elif: the rest nests in the else.
					w.open("%{ else }")
					w.open("%{ if " + c.Cond + " }")
				}
				write(w, c.Body)
			}
			for _, c := range n.Branches {
				if c.Cond != "" {
					w.open("%{ endif }")
				}
			}
		case n.LoopVar != "":
			w.open("%{ for " + n.LoopVar + " in " + n.List + " }")
			write(w, n.Body)
			w.open("%{ endfor }")
		case n.Print != "":
			w.open("${" + n.Print + "}")
		default:
			w.text(n.Text)
		}
	}
}

func (w *writer) text(s string) {
	if s == "" {
		return
	}
	if r, _ := utf8.DecodeRuneInString(s); w.directive && !PySpace(r) {
		w.newline()
	}
	if s[0] == '{' {
		w.guard()
	}
	w.out = append(w.out, strings.NewReplacer("${", "$${", "%{", "%%{").Replace(s)...)
	w.directive = false
}

// guard writes the $ and % the output ends in, which are text, as an
// interpolation of their own, so what's written next can't join them
// into a ${ or %{ sequence or one of HCL's $${ and %%{ escapes.
func (w *writer) guard() {
	if run := string(w.out[len(bytes.TrimRight(w.out, "$%")):]); run != "" {
		w.out = append(w.out[:len(w.out)-len(run)], `${"`+run+`"}`...)
	}
}

// newline ends the directive just written with ~} and a line break.
func (w *writer) newline() {
	w.out = append(w.out[:len(w.out)-1], "~}\n"...)
	w.directive = false
}

// open writes a ${ or %{ sequence. Text that ends in the same $ or %
// would make it $${ or %%{, which HCL reads as an escape, so guard
// rewrites it.
func (w *writer) open(seq string) {
	if w.directive {
		w.newline()
	}
	if bytes.HasSuffix(w.out, []byte(seq[:1])) {
		w.guard()
	}
	w.out = append(w.out, seq...)
	w.directive = seq[0] == '%'
}
