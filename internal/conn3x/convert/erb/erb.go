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
//
// With Handler.Ruby, it reads one the way Puppet renders it, with Ruby's
// own ERB and trim_mode '-'; what OpenVox 9.5.0 rendered, in
// puppet/testdata/templates-erb.openvox.json, is behind the rules: no tag
// takes its line with it; -%> on any tag takes the line break right
// after it; <%- takes the spaces and tabs before it when they start a
// line or follow a tag or <%%, where the scan stands; and <%% writes <% and leaves what follows it as text.
package erb

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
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
	// Ruby is whether the template is read as Ruby's ERB with trim_mode
	// '-' reads one, as Puppet renders it, not as Erubis does, as Chef.
	Ruby bool
}

// tag is Erubis 2.7's pattern, less the \r Parse refuses.
var tag = regexp.MustCompile(`(?s)<%(=+|-|#|%)?(.*?)([-=])?%>([ \t]*\n)?`)

var (
	cond = regexp.MustCompile(`^(if|elsif|unless) +(.+)$`)
	each = regexp.MustCompile(`^(.+)\.each +do +\| *([a-z_][A-Za-z0-9_]*) *\|$`)
)

// keywords are the names each's pattern can match that Ruby refuses as a
// block's variable, and _erbout, the buffer Puppet's ERB writes to.
var keywords = map[string]bool{}

func init() {
	for _, k := range strings.Fields("alias and begin break case class def do else elsif end ensure false for if in module next nil not or redo rescue retry return self super then true undef unless until when while yield __FILE__ __LINE__ __ENCODING__ _erbout _1 _2 _3 _4 _5 _6 _7 _8 _9") {
		keywords[k] = true
	}
}

type frame struct {
	kw                        string // if, unless or each
	outer, live, taken, else_ bool
	loop                      *Node
	out                       *[]Node // where a node inside it goes
}

type parser struct {
	h     Handler
	root  []Node
	stack []*frame
	lines convert.Lines
	lpos  int // where lines last counted to
}

// worked, when a test sets it, hears each step add and at take.
var worked func(n int)

// at names the line src[i] is on, for a reason, counting on from the
// tag before, so a template's tags take as long as its text in all.
func (p *parser) at(path, src string, i int) string {
	if worked != nil {
		worked(i - p.lpos)
	}
	p.lpos = i
	return fmt.Sprintf(" (%s line %d)", path, p.lines.At(src, i))
}

// push opens f, whose nodes go where the frame around it puts them, or
// in its loop's body.
func (p *parser) push(f *frame) {
	f.out = &p.root
	if len(p.stack) > 0 {
		f.out = p.stack[len(p.stack)-1].out
	}
	if f.loop != nil {
		f.out = &f.loop.Body
	}
	p.stack = append(p.stack, f)
}

func (p *parser) live() bool { return len(p.stack) == 0 || p.stack[len(p.stack)-1].live }

func (p *parser) add(n Node) {
	if !p.live() || n.Text == "" && n.Print == "" && n.LoopVar == "" {
		return
	}
	if worked != nil {
		worked(1)
	}
	out := &p.root
	if len(p.stack) > 0 {
		out = p.stack[len(p.stack)-1].out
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
	if h.Ruby {
		return p.ruby(path, src)
	}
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
		at := p.at(path, src, m[0])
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

// ruby reads src as Ruby's ERB::Compiler does with its
// ExplicitScanner, which trim_mode '-' picks.
func (p *parser) ruby(path, src string) ([]Node, string) {
	pos := 0
	for {
		i := strings.Index(src[pos:], "<%")
		if i < 0 {
			break
		}
		start := pos + i
		text := src[pos:start]
		at := p.at(path, src, start)
		kind, j := "", start+2
		switch {
		case strings.HasPrefix(src[j:], "%"):
			p.add(Node{Text: text + "<%"})
			pos = j + 1
			continue
		case strings.HasPrefix(src[j:], "-"):
			// ^[ \t]*<%-: spaces and tabs from the start of a line, or
			// from where the scan stands, after a tag or <%%, as
			// StringScanner's ^ matches there too.
			if k := strings.TrimRight(text, " \t"); k == "" || strings.HasSuffix(k, "\n") {
				text = k
			}
			j++
		case strings.HasPrefix(src[j:], "="), strings.HasPrefix(src[j:], "#"):
			kind = src[j : j+1]
			j++
		}
		// The tag ends at the first -%>, or %>, but for %%>, which is %>
		// in the code.
		var code strings.Builder
		end := -1
		for k := j; end < 0 && k < len(src); k++ {
			switch {
			case strings.HasPrefix(src[k:], "-%>"):
				end = k + 3
				if end < len(src) && src[end] == '\n' {
					end++
				}
			case strings.HasPrefix(src[k:], "%%>"):
				code.WriteString(src[j:k] + "%>")
				j, k = k+3, k+2
				continue
			case strings.HasPrefix(src[k:], "%>"):
				end = k + 2
			default:
				continue
			}
			code.WriteString(src[j:k])
		}
		if end < 0 {
			return nil, "has a tag that doesn't end" + at
		}
		pos = end
		p.add(Node{Text: text})
		// Ruby's own space, not Unicode's: it reads any other as a name.
		c := strings.Trim(code.String(), " \t\n\v\f")
		switch kind {
		case "=":
			hcl, why := p.h.Print(c, p.live())
			if why != "" {
				return nil, why + at
			}
			p.add(Node{Print: hcl})
		case "":
			if why := p.stmt(c); why != "" {
				return nil, why + at
			}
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
		p.push(&frame{kw: m[1], outer: live, live: live && ok, taken: ok})
		return why
	}
	if m := each.FindStringSubmatch(code); m != nil {
		if keywords[m[2]] {
			return "names a list's item " + m[2] + ", a name Ruby reserves"
		}
		v, list, why := p.h.Each(m[1], m[2], live)
		p.push(&frame{kw: "each", outer: live, live: live, loop: &Node{LoopVar: v, List: list}})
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
