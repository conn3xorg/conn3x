// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"
)

// tmplNode is one piece of a Jinja template: literal text, a name it
// prints, an if with its elif and else branches, or a for over a list.
type tmplNode struct {
	text     string
	print    string     // the name in {{ name }}
	kind     byte       // what print prints, as tmplShape reads it
	branches []tmplCase // an if: each branch in order, an else with cond ""
	loopVar  string     // a for: the name each item is bound to
	list     string     // a for: the list default it walks
	body     []tmplNode // a for: what each item prints
}

type tmplCase struct {
	cond string // the HCL the step passes for it, as a name in the template
	body []tmplNode
}

var (
	tmplFor  = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*) in ([A-Za-z_][A-Za-z0-9_]*)$`)
	tmplName = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*`)
)

// template rewrites a role's Jinja template in templatefile syntax. It
// takes text, {{ name }} of a role variable, {# comments #}, if, elif,
// else and for over a list default, with Jinja's whitespace control, and
// lexes the template as Ansible's template action has Jinja do it:
// trim_blocks on, lstrip_blocks off, the last line break dropped and the
// trailing ones put back after (ansible-core's TemplateOverrides and
// _post_render_mutation). It returns the new file's path in the circuit
// and the vars the template step passes it.
func (in *input) template(p string) (source, vars, why string) {
	b, err := os.ReadFile(filepath.Join(in.dir, p))
	if err != nil {
		return "", "", "can't be read: " + err.Error()
	}
	text := string(b)
	switch {
	case !utf8.ValidString(text):
		return "", "", "isn't UTF-8 text"
	case strings.Contains(text, "\r"):
		return "", "", "has Windows line endings, which Ansible writes as \\n"
	case strings.HasPrefix(text, "#jinja2:"):
		return "", "", "changes Jinja's settings in its first line"
	}
	t := &tmplParse{in: in, path: p, src: strings.TrimSuffix(text, "\n"), names: map[string]string{}}
	nodes, why := t.parse()
	if why != "" {
		return "", "", why
	}
	// Ansible adds line breaks back until the output ends in as many as
	// the template does.
	want := len(text) - len(strings.TrimRight(text, "\n"))
	nodes, ok := tmplEnd(nodes, want)
	if !ok {
		return "", "", fmt.Sprintf("ends in line breaks Ansible adds back only as far as the output it renders lacks them, which the converter can't work out for every branch (%s)", p)
	}
	var w tmplWriter
	w.write(nodes)
	out := string(w.out)
	var lines []string
	for _, name := range sortedSet(t.used()) {
		lines = append(lines, name+" = "+t.names[name])
	}
	if len(lines) > 0 {
		vars = "{\n" + strings.Join(lines, "\n") + "\n}"
	}
	source = strings.TrimSuffix(p, ".j2") + ".tftpl"
	if have, ok := in.role.files[source]; ok && string(have) != out {
		return "", "", "would be written to " + source + ", where another template already is"
	}
	if in.out == nil {
		in.out = map[string][]byte{}
	}
	in.out[source] = []byte(out)
	return source, vars, ""
}

type tmplParse struct {
	in    *input
	path  string
	src   string
	pos   int
	names map[string]string // what the step passes the template, by name
	loops []string          // the loop variables in scope
}

func (t *tmplParse) used() map[string]bool {
	m := map[string]bool{}
	for k := range t.names {
		m[k] = true
	}
	return m
}

func (t *tmplParse) at(i int) string {
	return fmt.Sprintf("%s line %d", t.path, 1+strings.Count(t.src[:i], "\n"))
}

// tag is the next tag from t.pos: the text before it, as whitespace
// control leaves it, the kind ({{, {% or {#), what's inside, and where it
// starts. kind is "" at the end.
func (t *tmplParse) tag(trim int) (lit, kind, body string, start int, next int, why string) {
	rest := t.src[t.pos:]
	i := -1
	for _, open := range []string{"{{", "{%", "{#"} {
		if j := strings.Index(rest, open); j >= 0 && (i < 0 || j < i) {
			i = j
		}
	}
	end := len(rest)
	if i >= 0 {
		end = i
	}
	lit = rest[:end]
	switch trim {
	case trimLine:
		lit = strings.TrimPrefix(lit, "\n")
	case trimSpace:
		lit = strings.TrimLeftFunc(lit, pySpace)
	}
	if i < 0 {
		t.pos = len(t.src)
		return lit, "", "", 0, 0, ""
	}
	start = t.pos + i
	kind = t.src[start : start+2]
	j := start + 2
	if j < len(t.src) && (t.src[j] == '-' || t.src[j] == '+') {
		if t.src[j] == '-' {
			lit = strings.TrimRightFunc(lit, pySpace)
		}
		j++
	}
	closer := map[string]string{"{{": "}}", "{%": "%}", "{#": "#}"}[kind]
	k := strings.Index(t.src[j:], closer)
	if kind != "{#" {
		k = closeIndex(t.src[j:], closer)
	}
	if k < 0 {
		return "", "", "", 0, 0, fmt.Sprintf("has a %s that doesn't close (%s)", kind, t.at(start))
	}
	body = t.src[j : j+k]
	t.pos = j + k + 2
	next = trimLine
	if kind == "{{" {
		next = trimNone
	}
	switch {
	case strings.HasSuffix(body, "-"):
		body, next = body[:len(body)-1], trimSpace
	case strings.HasSuffix(body, "+") && kind != "{{":
		body, next = body[:len(body)-1], trimNone
	}
	return lit, kind, strings.TrimSpace(body), start, next, ""
}

const (
	trimNone  = iota
	trimLine  // trim_blocks: the line break right after a block or comment tag
	trimSpace // a - before the tag's end: all the whitespace after it
)

// pySpace is whitespace as Python's str.rstrip and re's \s find it, which
// Jinja's - strips: Go's unicode.IsSpace and the separators \x1c to \x1f.
func pySpace(r rune) bool { return unicode.IsSpace(r) || r >= 0x1c && r <= 0x1f }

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

// parse reads the template into nodes, or says what it can't translate.
func (t *tmplParse) parse() ([]tmplNode, string) {
	type frame struct {
		node    *tmplNode
		isFor   bool
		hasElse bool
		start   int
	}
	var root []tmplNode
	var stack []*frame
	// target is the list the next piece goes into.
	target := func() *[]tmplNode {
		if len(stack) == 0 {
			return &root
		}
		f := stack[len(stack)-1]
		if f.isFor {
			return &f.node.body
		}
		return &f.node.branches[len(f.node.branches)-1].body
	}
	trim := trimNone
	for {
		lit, kind, body, start, next, why := t.tag(trim)
		if why != "" {
			return nil, why
		}
		trim = next
		if lit != "" {
			*target() = append(*target(), tmplNode{text: lit})
		}
		switch kind {
		case "":
			if len(stack) > 0 {
				f := stack[len(stack)-1]
				return nil, fmt.Sprintf("has a {%% %s %%} that doesn't end (%s)", map[bool]string{false: "if", true: "for"}[f.isFor], t.at(f.start))
			}
			return root, ""
		case "{#":
			continue
		case "{{":
			kind, why := t.print(body, start)
			if why != "" {
				return nil, why
			}
			*target() = append(*target(), tmplNode{print: body, kind: kind})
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
		switch {
		case kw == "if":
			cond, why := t.cond(rest, start)
			if why != "" {
				return nil, why
			}
			// A placeholder, which the if replaces at its endif.
			*target() = append(*target(), tmplNode{})
			stack = append(stack, &frame{node: &tmplNode{branches: []tmplCase{{cond: cond}}}, start: start})
		case kw == "elif" && top != nil && !top.isFor && !top.hasElse:
			cond, why := t.cond(rest, start)
			if why != "" {
				return nil, why
			}
			top.node.branches = append(top.node.branches, tmplCase{cond: cond})
		case kw == "else" && rest == "" && top != nil && !top.isFor && !top.hasElse:
			top.hasElse = true
			top.node.branches = append(top.node.branches, tmplCase{})
		case kw == "endif" && rest == "" && top != nil && !top.isFor,
			kw == "endfor" && rest == "" && top != nil && top.isFor:
			stack = stack[:len(stack)-1]
			if top.isFor {
				t.loops = t.loops[:len(t.loops)-1]
			}
			list := target()
			(*list)[len(*list)-1] = *top.node
		case kw == "for":
			n, why := t.loop(rest, start)
			if why != "" {
				return nil, why
			}
			*target() = append(*target(), tmplNode{})
			stack = append(stack, &frame{node: n, isFor: true, start: start})
			t.loops = append(t.loops, n.loopVar)
		default:
			return nil, fmt.Sprintf("uses {%% %s %%} (%s), which the converter can't translate yet", kw, t.at(start))
		}
	}
}

// print checks a {{ }} prints a role variable as Ansible would, and notes
// what the step passes for it.
func (t *tmplParse) print(name string, start int) (kind byte, why string) {
	if !identifier.MatchString(name) {
		return 0, fmt.Sprintf("uses a Jinja expression other than {{ name }}, {{ %s }} (%s)", name, t.at(start))
	}
	for _, l := range t.loops {
		if l == name {
			return 'u', ""
		}
	}
	in := t.in
	d := in.role.defaults[name]
	var pass string
	switch {
	case has(in.vars, name):
		// A vars file's value could be a number, which Ansible prints alone without the line break after it.
		kind, pass = 'u', string(hclwrite.TokensForValue(cty.StringVal(in.vars[name])).Bytes())
	case d != nil && d.boolean:
		// Ansible prints a boolean the Python way, True or False.
		return 0, fmt.Sprintf("prints %q (%s), a true-or-false default that Ansible writes as True or False and Conn3x as true or false", name, t.at(start))
	case d != nil && d.number:
		kind, pass = 'n', in.role.ref(name)
	case d != nil:
		kind, pass = 't', in.role.ref(name)
	default:
		return 0, fmt.Sprintf("refers to %q (%s), which isn't a role variable the converter can fill in", name, t.at(start))
	}
	if have := t.names[name]; have != "" && have != pass {
		return 0, fmt.Sprintf("prints %q (%s), a name the converter already uses for an if", name, t.at(start))
	}
	t.names[name] = pass
	return kind, ""
}

// loop reads a for over a list default of plain values.
func (t *tmplParse) loop(head string, start int) (*tmplNode, string) {
	r := t.in.role
	m := tmplFor.FindStringSubmatch(head)
	if m == nil {
		return nil, fmt.Sprintf("uses {%% for %s %%} (%s), which the converter can't translate yet; it takes only for x in a list default", head, t.at(start))
	}
	v, list := m[1], m[2]
	if _, ok := r.lists[list]; !ok || has(t.in.vars, list) {
		return nil, fmt.Sprintf("loops over %q (%s), which isn't a list default of plain values", list, t.at(start))
	}
	if v == "loop" || has(t.in.vars, v) || r.defaults[v] != nil || r.lists[v] != nil || t.names[v] != "" || strings.HasPrefix(v, "if_") {
		return nil, fmt.Sprintf("loops with a variable named %q (%s), which hides another name", v, t.at(start))
	}
	for _, l := range t.loops {
		if l == v {
			return nil, fmt.Sprintf("loops with a variable named %q (%s), which hides another name", v, t.at(start))
		}
	}
	t.in.tmplLists = append(t.in.tmplLists, list)
	t.names[list] = r.ref(list)
	return &tmplNode{loopVar: v, list: list}, ""
}

// cond is the name the template tests for an if, which the step sets to
// the condition in HCL: a when's translation, and a name alone tested as
// Jinja tests it, the Python way. A condition on a loop variable can't be
// set from the step, so it stays.
func (t *tmplParse) cond(cond string, start int) (string, string) {
	cond = strings.Join(strings.Fields(cond), " ")
	for _, n := range tmplName.FindAllString(cond, -1) {
		for _, l := range t.loops {
			if n == l {
				return "", fmt.Sprintf("tests %q in an if (%s), which reads the loop's item; the converter can't translate that yet", cond, t.at(start))
			}
		}
	}
	r := t.in.role
	e := r.combinedBy(cond, t.atom)
	if e == "" {
		return "", fmt.Sprintf("tests %q in an if (%s), which the converter can't translate yet", cond, t.at(start))
	}
	t.in.tmplWhens = append(t.in.tmplWhens, e)
	// A default alone, or negated, the template tests by its own name.
	base := strings.TrimPrefix(e, "!")
	if n, ok := strings.CutPrefix(base, "var."); ok && identifier.MatchString(n) && (t.names[n] == "" || t.names[n] == base) {
		t.names[n] = base
		return strings.TrimSuffix(e, base) + n, ""
	}
	name := fmt.Sprintf("if_%d", 1+strings.Count(t.src[:start], "\n"))
	for i := 2; t.names[name] != "" && t.names[name] != e; i++ {
		name = fmt.Sprintf("if_%d_%d", 1+strings.Count(t.src[:start], "\n"), i)
	}
	t.names[name] = e
	return name, ""
}

// atom is one part of a template's if: a role default alone, true when
// it's true, text that isn't empty, a number that isn't 0 or a list with
// items, as Jinja finds it; a test of whether a name the role always
// defines is; or what a when takes. A name a vars file sets for the
// hosts at hand stays, as a when's translation reads the default.
func (t *tmplParse) atom(cond string) string {
	in, r := t.in, t.in.role
	for _, n := range tmplName.FindAllString(cond, -1) {
		if has(in.vars, n) {
			return ""
		}
	}
	if m := definedTest.FindStringSubmatch(cond); m != nil {
		if k, _ := r.defined(m[1]); k == definedAlways {
			return fmt.Sprint((m[2] == "") == (m[3] == "defined"))
		}
	}
	if identifier.MatchString(cond) {
		if _, ok := r.lists[cond]; ok {
			t.in.tmplLists = append(t.in.tmplLists, cond)
			return "length(" + r.ref(cond) + ") > 0"
		}
		switch d := r.defaults[cond]; {
		case d == nil:
			return ""
		case d.number:
			return r.ref(cond) + " != 0"
		case !d.boolean:
			return r.ref(cond) + ` != ""`
		}
	}
	return r.whenAtom(cond)
}

// tmplShape is what the converter knows of one way a template can render:
// how many chunks Jinja yields, 0, 1 or 2 for more, which one when there's
// one, and the line breaks it ends in; open is set while every chunk is
// only line breaks. Ansible's concat hands back a lone chunk as its own
// value, so a number printed alone gets no line break back, and no chunk
// at all is an empty file.
type tmplShape struct {
	chunks int
	kind   byte // with one chunk: 't' text, 'n' a number, 'u' a value of unknown type
	nl     int
	open   bool
}

func (a tmplShape) then(b tmplShape) tmplShape {
	c := tmplShape{chunks: min(2, a.chunks+b.chunks), nl: b.nl}
	switch {
	case b.chunks == 0:
		c.kind = a.kind
	case a.chunks == 0:
		c.kind = b.kind
	}
	if b.open {
		c.nl, c.open = a.nl+b.nl, a.open
	}
	return c
}

// tmplShapes are the shapes nodes can render as. A loop runs up to
// limit+1 times, after which more line breaks change nothing. The ifs
// are taken as independent, which only adds shapes.
// shortcut: a printed value is taken to end in something other than a line break; model it if one turns up.
func tmplShapes(nodes []tmplNode, limit int) map[tmplShape]bool {
	set := map[tmplShape]bool{{open: true}: true}
	for _, n := range nodes {
		var next map[tmplShape]bool
		switch {
		case n.branches != nil:
			next = map[tmplShape]bool{}
			for _, c := range withElse(n.branches) {
				for s := range tmplShapes(c.body, limit) {
					next[s] = true
				}
			}
		case n.loopVar != "":
			body := tmplShapes(n.body, limit)
			next = map[tmplShape]bool{{open: true}: true}
			for run, k := next, 0; k <= limit; k++ {
				run = tmplJoin(run, body)
				for s := range run {
					next[s] = true
				}
			}
		case n.print != "":
			next = map[tmplShape]bool{{chunks: 1, kind: n.kind}: true}
		default:
			k := len(n.text) - len(strings.TrimRight(n.text, "\n"))
			next = map[tmplShape]bool{{chunks: 1, kind: 't', nl: k, open: k == len(n.text)}: true}
		}
		set = tmplJoin(set, next)
	}
	return set
}

func tmplJoin(a, b map[tmplShape]bool) map[tmplShape]bool {
	out := map[tmplShape]bool{}
	for x := range a {
		for y := range b {
			out[x.then(y)] = true
		}
	}
	return out
}

// tmplPad is how many line breaks to add after nodes so the file is the
// one Ansible writes: Ansible adds them until the output ends in want,
// when what it renders is text (_post_render_mutation), so every shape
// has to need as many.
func tmplPad(nodes []tmplNode, want int) (int, bool) {
	pad := -1
	for s := range tmplShapes(nodes, want) {
		p := max(0, want-s.nl)
		switch {
		case s.chunks == 0, s.chunks == 1 && s.kind == 'n':
			p = 0
		case s.chunks == 1 && s.kind == 'u':
			return 0, false
		}
		if pad >= 0 && p != pad {
			return 0, false
		}
		pad = p
	}
	return pad, true
}

// withElse is an if's branches with an empty else when it has none.
func withElse(cases []tmplCase) []tmplCase {
	out := append([]tmplCase{}, cases...)
	if out[len(out)-1].cond != "" {
		out = append(out, tmplCase{})
	}
	return out
}

// tmplEnd adds the line breaks Ansible adds back to nodes: after them all
// when every shape needs as many, and otherwise, where nodes end in an if
// and line breaks, at the end of each of its branches.
func tmplEnd(nodes []tmplNode, want int) ([]tmplNode, bool) {
	if pad, ok := tmplPad(nodes, want); ok {
		return append(nodes, tmplNode{text: strings.Repeat("\n", pad)}), true
	}
	i := len(nodes) - 1
	for i >= 0 && nodes[i].branches == nil && nodes[i].loopVar == "" && nodes[i].print == "" && strings.Trim(nodes[i].text, "\n") == "" {
		i--
	}
	if i < 0 || nodes[i].branches == nil {
		return nil, false
	}
	cases := withElse(nodes[i].branches)
	for j, c := range cases {
		path := append(append(append([]tmplNode{}, nodes[:i]...), tmplNode{branches: []tmplCase{{body: c.body}}}), nodes[i+1:]...)
		pad, ok := tmplPad(path, want)
		if !ok {
			return nil, false
		}
		cases[j].body = append(append([]tmplNode{}, c.body...), tmplNode{text: strings.Repeat("\n", pad)})
	}
	if last := cases[len(cases)-1]; last.cond == "" && len(last.body) == 1 && last.body[0].text == "" {
		cases = cases[:len(cases)-1] // an else that adds nothing
	}
	out := append([]tmplNode{}, nodes...)
	out[i].branches = cases
	return out, true
}

// tmplWriter writes nodes in templatefile syntax. A directive that text
// without leading whitespace follows ends its line with ~}, which drops
// just that line break, so the template keeps Jinja's lines.
type tmplWriter struct {
	out       []byte
	directive bool // the last thing written is a %{ }
}

func (w *tmplWriter) write(nodes []tmplNode) {
	for _, n := range nodes {
		switch {
		case n.branches != nil:
			for i, c := range n.branches {
				switch {
				case i == 0:
					w.open("%{ if " + c.cond + " }")
				case c.cond == "":
					w.open("%{ else }")
				default:
					// HCL has no elif: the rest nests in the else.
					w.open("%{ else }")
					w.open("%{ if " + c.cond + " }")
				}
				w.write(c.body)
			}
			for _, c := range n.branches {
				if c.cond != "" {
					w.open("%{ endif }")
				}
			}
		case n.loopVar != "":
			w.open("%{ for " + n.loopVar + " in " + n.list + " }")
			w.write(n.body)
			w.open("%{ endfor }")
		case n.print != "":
			w.open("${" + n.print + "}")
		default:
			w.text(n.text)
		}
	}
}

func (w *tmplWriter) text(s string) {
	if s == "" {
		return
	}
	if r, _ := utf8.DecodeRuneInString(s); w.directive && !pySpace(r) {
		w.newline()
	}
	w.out = append(w.out, strings.NewReplacer("${", "$${", "%{", "%%{").Replace(s)...)
	w.directive = false
}

// newline ends the directive just written with ~} and a line break.
func (w *tmplWriter) newline() {
	w.out = append(w.out[:len(w.out)-1], "~}\n"...)
	w.directive = false
}

// open writes a ${ or %{ sequence. Text that ends in the same $ or %
// would make it $${ or %%{, which HCL reads as an escape, so those are
// written as an interpolation of their own.
func (w *tmplWriter) open(seq string) {
	if w.directive {
		w.newline()
	}
	run := len(w.out) - len(strings.TrimRight(string(w.out), seq[:1]))
	if run > 0 {
		w.out = append(w.out[:len(w.out)-run], `${"`+strings.Repeat(seq[:1], run)+`"}`...)
	}
	w.out = append(w.out, seq...)
	w.directive = seq[0] == '%'
}
