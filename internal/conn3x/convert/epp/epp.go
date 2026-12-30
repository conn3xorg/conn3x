// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

// Package epp reads an EPP template, as Puppet renders one, into the node
// tree jinja.Write writes in templatefile syntax. It knows the tags, the
// parameter tag, and the if, elsif, else, unless and each around them;
// what the Puppet inside a tag means is the Handler's.
//
// What OpenVox 9.5.0 rendered, in puppet/testdata/templates.openvox.json,
// is behind the whitespace rules: <%- drops the spaces and tabs right
// before the tag, whatever comes before them on the line, and -%> drops
// the spaces and tabs right after it and then one line break, if there's
// one; a <%# comment trims the same way, with a - after the #. Without
// a - nothing is trimmed. <%% writes <%, and %%> writes %>.
package epp

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/opentofu/opentofu/internal/conn3x/convert/jinja"
)

// Node is a piece of a converted template.
type Node = jinja.Node[struct{}]

// Handler says what the Puppet in a tag means. Each returns why it can't,
// or "". live is false in a branch Puppet never runs, where it only
// parses the tag, so a Handler only checks its form.
type Handler struct {
	// Params reads what's between the bars of the parameter tag.
	Params func(code string) string
	// Print is the HCL a <%= %> of code prints.
	Print func(code string, live bool) (string, string)
	// Test is whether the test of an if, elsif or unless holds.
	Test func(code string, live bool) (bool, string)
	// Each reads list.each |$name| {, returning the loop's variable and
	// the HCL of its list; EndEach ends it.
	Each    func(list, name string, live bool) (string, string, string)
	EndEach func()
}

var (
	ifTag    = regexp.MustCompile(`^(if|unless)\b\s*(.+?)\s*\{$`)
	elsifTag = regexp.MustCompile(`^\}\s*elsif\b\s*(.+?)\s*\{$`)
	elseTag  = regexp.MustCompile(`^\}\s*else\s*\{$`)
	eachTag  = regexp.MustCompile(`^(.+?)\s*\.each\s*\|\s*\$([a-z_][A-Za-z0-9_]*)\s*\|\s*\{$`)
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
		return nil, "starts with a byte order mark"
	}
	p := &parser{h: h}
	var text strings.Builder
	pos := 0
	// first is whether only comments have come so far, where the
	// parameter tag may go.
	first := true
	for {
		i := strings.Index(src[pos:], "<%")
		if i < 0 {
			text.WriteString(src[pos:])
			break
		}
		text.WriteString(src[pos : pos+i])
		start := pos + i
		pos = start + 2
		if strings.HasPrefix(src[pos:], "%") {
			text.WriteString("<%")
			pos++
			continue
		}
		at := fmt.Sprintf(" (%s line %d)", path, 1+strings.Count(src[:start], "\n"))
		kind := byte(0)
		if pos < len(src) && strings.IndexByte("=#-", src[pos]) >= 0 {
			kind = src[pos]
			pos++
		}
		ltrim := kind == '-' || kind == '#' && strings.HasPrefix(src[pos:], "-")
		var end int
		if kind == '#' {
			end = strings.Index(src[pos:], "%>")
		} else {
			end = closeIndex(src[pos:])
		}
		if end < 0 {
			return nil, "has a <% that doesn't close" + at
		}
		code := src[pos : pos+end]
		pos += end + 2
		rtrim := strings.HasSuffix(code, "-")
		if rtrim {
			code = code[:len(code)-1]
		}
		lit := text.String()
		if ltrim {
			lit = strings.TrimRight(lit, " \t")
		}
		text.Reset()
		if rtrim {
			rest := strings.TrimLeft(src[pos:], " \t")
			pos = len(src) - len(strings.TrimPrefix(rest, "\n"))
		}
		if kind == '#' {
			// A comment writes nothing; the text around it joins up.
			text.WriteString(lit)
			continue
		}
		code = strings.TrimSpace(code)
		if kind != '=' && strings.HasPrefix(code, "|") {
			if !first || lit != "" {
				return nil, "has a parameter tag after text or another tag, which Puppet refuses" + at
			}
			first = false
			if len(code) < 2 || !strings.HasSuffix(code, "|") {
				return nil, "has a parameter tag that doesn't end in |" + at
			}
			if why := h.Params(code[1 : len(code)-1]); why != "" {
				return nil, why + at
			}
			continue
		}
		first = false
		p.add(Node{Text: lit})
		if kind == '=' {
			hcl, why := h.Print(code, p.live())
			if why != "" {
				return nil, why + at
			}
			p.add(Node{Print: hcl})
			continue
		}
		if why := p.stmt(code); why != "" {
			return nil, why + at
		}
	}
	if len(p.stack) > 0 {
		return nil, "has an " + p.stack[len(p.stack)-1].kw + " that doesn't end"
	}
	p.add(Node{Text: text.String()})
	return fixText(p.root), ""
}

// fixText writes %%> as %>, as Puppet does in a template's text.
func fixText(nodes []Node) []Node {
	for i := range nodes {
		nodes[i].Text = strings.ReplaceAll(nodes[i].Text, "%%>", "%>")
		nodes[i].Body = fixText(nodes[i].Body)
	}
	return nodes
}

// closeIndex is where %> first ends a tag in s, outside quotes.
func closeIndex(s string) int {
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
		case strings.HasPrefix(s[i:], "%>"):
			return i
		}
	}
	return -1
}

func (p *parser) stmt(code string) string {
	var top *frame
	if len(p.stack) > 0 {
		top = p.stack[len(p.stack)-1]
	}
	live := p.live()
	if m := ifTag.FindStringSubmatch(code); m != nil {
		ok, why := p.h.Test(m[2], live)
		ok = ok != (m[1] == "unless")
		p.stack = append(p.stack, &frame{kw: m[1], outer: live, live: live && ok, taken: ok})
		return why
	}
	if m := elsifTag.FindStringSubmatch(code); m != nil {
		if top == nil || top.kw != "if" || top.else_ {
			return "has an elsif outside an if"
		}
		ok, why := p.h.Test(m[1], top.outer && !top.taken)
		top.live = top.outer && !top.taken && ok
		top.taken = top.taken || ok
		return why
	}
	if m := eachTag.FindStringSubmatch(code); m != nil {
		v, list, why := p.h.Each(m[1], m[2], live)
		p.stack = append(p.stack, &frame{kw: "each", outer: live, live: live, loop: &Node{LoopVar: v, List: list}})
		return why
	}
	switch {
	case elseTag.MatchString(code) && top != nil && top.kw != "each" && !top.else_:
		top.live, top.else_ = top.outer && !top.taken, true
	case code == "}" && top != nil:
		p.stack = p.stack[:len(p.stack)-1]
		if top.loop != nil {
			p.h.EndEach()
			p.add(*top.loop)
		}
	default:
		return "has Puppet in a <% %> tag other than an if, elsif, else, unless, a closing } or a list's each |$item| {"
	}
	return ""
}
