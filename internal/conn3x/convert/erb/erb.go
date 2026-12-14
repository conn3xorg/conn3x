// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

// Package erb reads an ERB template the way Chef 19 renders one, with
// Erubis 2.7 and its trim mode on, into the node tree jinja.Write writes
// in templatefile syntax. It knows the tags and the if, unless and each
// around them; what the Ruby inside a tag means is the Handler's.
//
// What Cinc 19.4.46 rendered, in chef/testdata/templates.cinc.json, is
// behind the whitespace rules: a <% %> or <%# %> tag with only spaces and
// tabs before it on its line, and only spaces and tabs then a line break
// after it, takes that whole line with it; any other tag takes nothing.
// <%- is <%, and -%> trims nothing more on a <% %>. On a <%= %>, -%>
// drops the spaces and line break right after it, if that's all there is.
// <%% writes <% and the rest of the tag as it is.
package erb

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/opentofu/opentofu/internal/conn3x/convert/jinja"
)

// Node is a piece of a converted template.
type Node = jinja.Node[struct{}]

// Handler says what the Ruby in a tag means. Each returns why it can't,
// or "". live is false in a branch Chef never runs, where Ruby only
// parses the tag, so a Handler only checks its form.
//
// It's funcs, not an interface: a type converted to one keeps every
// exported method of all it holds in the binary, which a converter's
// state would make tens of kilobytes.
type Handler struct {
	// Print is the HCL a <%= %> of code prints.
	Print func(code string, live bool) (string, string)
	// Test is whether the test of an if, elsif or unless holds.
	Test func(code string, live bool) (bool, string)
	// Each reads list.each do |name|, returning the loop's variable and
	// the HCL of its list; EndEach ends it.
	Each    func(list, name string, live bool) (string, string, string)
	EndEach func()
}

// tag is Erubis 2.7's pattern, less the \r Parse refuses.
var tag = regexp.MustCompile(`(?s)<%(=+|-|#|%)?(.*?)([-=])?%>([ \t]*\n)?`)

var (
	cond = regexp.MustCompile(`^(if|elsif|unless) +(.+)$`)
	each = regexp.MustCompile(`^(.+)\.each +do +\| *([a-z_][A-Za-z0-9_]*) *\|$`)
)

type frame struct {
	kw                        string // if, unless or each
	outer, live, taken, else_ bool
	loop                      *Node
}

type parser struct {
	h     Handler
	root  []Node
	stack []*frame
}

func (p *parser) live() bool { return len(p.stack) == 0 || p.stack[len(p.stack)-1].live }

func (p *parser) add(n Node) {
	if !p.live() || n.Text == "" && n.Print == "" && n.LoopVar == "" {
		return
	}
	out := &p.root
	for i := len(p.stack) - 1; i >= 0; i-- {
		if l := p.stack[i].loop; l != nil {
			out = &l.Body
			break
		}
	}
	*out = append(*out, n)
}

// Parse reads src, the template at path, or says why it can't.
func Parse(path, src string, h Handler) ([]Node, string) {
	switch {
	case strings.Contains(src, "\r"):
		return nil, "has a carriage return, which the converter doesn't keep apart from a line break"
	case strings.HasPrefix(src, "\uFEFF"):
		// Chef keeps it; templatefile drops it.
		return nil, "starts with a byte order mark"
	}
	p := &parser{h: h}
	pos, bol := 0, true
	for _, m := range tag.FindAllStringSubmatchIndex(src, -1) {
		text := src[pos:m[0]]
		pos = m[1]
		get := func(i int) string {
			if m[2*i] < 0 {
				return ""
			}
			return src[m[2*i]:m[2*i+1]]
		}
		ind, code, tail, rspace := get(1), get(2), get(3), get(4)
		at := fmt.Sprintf(" (%s line %d)", path, 1+strings.Count(src[:m[0]], "\n"))
		// Only a <% %> or <%# %> alone on its line takes the line with it.
		lspace, trim := "", false
		if ind == "" || ind == "-" || ind == "#" {
			text, lspace, trim = spaces(text, bol)
		}
		bol = rspace != ""
		trim = trim && bol
		if !trim {
			text += lspace
		}
		p.add(Node{Text: text})
		switch ind {
		case "=":
			if tail != "" {
				rspace = ""
			}
			hcl, why := h.Print(strings.TrimSpace(code), p.live())
			if why != "" {
				return nil, why + at
			}
			p.add(Node{Print: hcl})
		case "%":
			p.add(Node{Text: "<%" + code + tail + "%>"})
		case "#":
		case "", "-":
			if why := p.stmt(strings.TrimSpace(code)); why != "" {
				return nil, why + at
			}
		default:
			return nil, "uses <%" + ind + ", which escapes HTML" + at
		}
		if !trim {
			p.add(Node{Text: rspace})
		}
	}
	if len(p.stack) > 0 {
		return nil, "has an " + p.stack[len(p.stack)-1].kw + " that doesn't end"
	}
	p.add(Node{Text: src[pos:]})
	return p.root, ""
}

// spaces splits off the spaces and tabs text ends with when they're all
// of its last line, as Erubis's detect_spaces_at_bol does: bol says the
// text starts a line. ok is whether the tag after text starts its line.
func spaces(text string, bol bool) (rest, lspace string, ok bool) {
	if text == "" {
		return "", "", bol
	}
	i := strings.LastIndexByte(text, '\n')
	if i < 0 && !bol || strings.Trim(text[i+1:], " \t") != "" {
		return text, "", false
	}
	return text[:i+1], text[i+1:], true
}

func (p *parser) stmt(code string) string {
	var top *frame
	if len(p.stack) > 0 {
		top = p.stack[len(p.stack)-1]
	}
	live := p.live()
	if m := cond.FindStringSubmatch(code); m != nil {
		switch {
		case m[1] == "elsif" && (top == nil || top.kw != "if" || top.else_):
			return "has an elsif outside an if"
		case m[1] == "elsif":
			ok, why := p.h.Test(m[2], top.outer && !top.taken)
			top.live = top.outer && !top.taken && ok
			top.taken = top.taken || ok
			return why
		}
		ok, why := p.h.Test(m[2], live)
		ok = ok != (m[1] == "unless")
		p.stack = append(p.stack, &frame{kw: m[1], outer: live, live: live && ok, taken: ok})
		return why
	}
	if m := each.FindStringSubmatch(code); m != nil {
		v, list, why := p.h.Each(m[1], m[2], live)
		p.stack = append(p.stack, &frame{kw: "each", outer: live, live: live, loop: &Node{LoopVar: v, List: list}})
		return why
	}
	switch {
	case code == "else" && top != nil && top.kw != "each" && !top.else_:
		top.live, top.else_ = top.outer && !top.taken, true
	case code == "end" && top != nil:
		p.stack = p.stack[:len(p.stack)-1]
		if top.loop != nil {
			p.h.EndEach()
			p.add(*top.loop)
		}
	default:
		return "has Ruby in a <% %> tag other than if, elsif, else, unless, end or a list's each do |item|"
	}
	return ""
}
