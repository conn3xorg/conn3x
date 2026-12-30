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
// one; a <%# comment trims the same way, with a - after the #, and
// ends at the first %> that isn't %%>. Without a - nothing is trimmed.
// <%% writes <%, and %%> writes %> within each run of text between
// tags. Puppet refuses an if or unless with nothing in it, unless only
// comments follow it. A template that ends in a comment or <%% after
// text, which OpenVox leaves out, is one the converter doesn't take.
package epp

import (
	"bytes"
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
	filled                    bool // a branch, or the loop's body, has text, a print or a tag of code
	loop                      *Node
}

type parser struct {
	h     Handler
	root  []Node
	stack []*frame
	fatal bool // Puppet refuses the template
}

func (p *parser) live() bool { return len(p.stack) == 0 || p.stack[len(p.stack)-1].live }

// fill marks the innermost if or loop as holding something.
func (p *parser) fill() {
	if len(p.stack) > 0 {
		p.stack[len(p.stack)-1].filled = true
	}
}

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

// Parse reads src, the template at path, or says why it can't; fatal
// is whether that's a template Puppet refuses, so the catalog fails.
func Parse(path, src string, h Handler) (nodes []Node, why string, fatal bool) {
	switch {
	case strings.Contains(src, "\r"):
		return nil, "has a carriage return, which the converter doesn't keep apart from a line break", false
	case strings.HasPrefix(src, "\uFEFF"):
		return nil, "starts with a byte order mark", false
	}
	p := &parser{h: h}
	// text is what's come since the last tag that writes or runs
	// anything; a comment doesn't end it. Each run of text between tags
	// has its %%> written as %>, as Puppet does, apart from the next.
	var text []byte
	pos := 0
	// first is whether only comments have come so far, where the
	// parameter tag may go.
	first := true
	// last is where the last tag other than a comment ended, before any
	// trim, and ending what the template ends in: a comment, a <%%, or
	// anything else.
	last, ending := 0, byte(0)
	for {
		i := strings.Index(src[pos:], "<%")
		if i < 0 {
			text = append(text, strings.ReplaceAll(src[pos:], "%%>", "%>")...)
			if pos < len(src) {
				ending = 0
			}
			break
		}
		text = append(text, strings.ReplaceAll(src[pos:pos+i], "%%>", "%>")...)
		start := pos + i
		pos = start + 2
		if strings.HasPrefix(src[pos:], "%") {
			text = append(text, "<%"...)
			pos++
			ending = '%'
			continue
		}
		at := func() string { return fmt.Sprintf(" (%s line %d)", path, 1+strings.Count(src[:start], "\n")) }
		kind := byte(0)
		if pos < len(src) && strings.IndexByte("=#-", src[pos]) >= 0 {
			kind = src[pos]
			pos++
		}
		ltrim := kind == '-' || kind == '#' && strings.HasPrefix(src[pos:], "-")
		var end int
		if kind == '#' {
			end = commentEnd(src[pos:])
		} else {
			end = closeIndex(src[pos:], 0)
		}
		switch {
		case end == -2:
			return nil, "has a tag with a / or an @, such as a regex, a /* comment or a heredoc, which the converter doesn't follow to the tag's end" + at(), false
		case end < 0:
			return nil, "has a <% that doesn't close" + at(), false
		}
		code := src[pos : pos+end]
		pos += end + 2
		after := src[pos:]
		rtrim := strings.HasSuffix(code, "-")
		if rtrim {
			code = code[:len(code)-1]
		}
		if ltrim {
			text = bytes.TrimRight(text, " \t")
		}
		if rtrim {
			rest := strings.TrimLeft(src[pos:], " \t")
			pos = len(src) - len(strings.TrimPrefix(rest, "\n"))
		}
		if kind == '#' {
			// A comment writes nothing; the text around it joins up.
			ending = '#'
			continue
		}
		last, ending = len(src)-len(after), 0
		lit := string(text)
		text = text[:0]
		code = strings.TrimSpace(code)
		if kind != '=' && strings.HasPrefix(code, "|") {
			if !first || lit != "" {
				return nil, "has a parameter tag after text or another tag, which Puppet refuses" + at(), false
			}
			first = false
			if len(code) < 2 || !strings.HasSuffix(code, "|") {
				return nil, "has a parameter tag that doesn't end in |" + at(), false
			}
			if why := h.Params(code[1 : len(code)-1]); why != "" {
				return nil, why + at(), false
			}
			continue
		}
		first = false
		if lit != "" {
			p.fill()
		}
		p.add(Node{Text: lit})
		if kind == '=' {
			p.fill()
			hcl, why := h.Print(code, p.live())
			if why != "" {
				return nil, why + at(), false
			}
			p.add(Node{Print: hcl})
			continue
		}
		if why := p.stmt(code, after); why != "" {
			return nil, why + at(), p.fatal
		}
	}
	if len(p.stack) > 0 {
		return nil, "has an " + p.stack[len(p.stack)-1].kw + " that doesn't end", false
	}
	if ending != 0 && !onlyComments(src[last:]) {
		// OpenVox wrote none of x<%# c %>, x <%%, or the spaces in
		// <%= 1 %>  <%# c %>, and the converter doesn't follow why.
		return nil, "ends in a comment or <%% after text, which OpenVox leaves out in a way the converter doesn't follow", false
	}
	p.add(Node{Text: string(text)})
	return p.root, "", false
}

// commentEnd is where %> ends a comment in s: Puppet passes over %%>.
func commentEnd(s string) int {
	for off := 0; ; {
		k := strings.Index(s[off:], "%>")
		if k < 0 {
			return -1
		}
		if off+k == 0 || s[off+k-1] != '%' {
			return off + k
		}
		off += k + 2
	}
}

// closeIndex is where %> first ends a tag in s, outside quotes, a ${ }
// in double quotes and # comments, or, with depth, the } that closes a
// ${. It's -2 at a / or an @, which may start a regex, a comment or a
// heredoc the converter doesn't follow, and -1 when nothing closes.
func closeIndex(s string, depth int) int {
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '/' || c == '@':
			return -2
		case c == '#':
			nl := strings.IndexByte(s[i:], '\n')
			if nl < 0 {
				return -1
			}
			i += nl
		case c == '\'':
			for i++; i < len(s) && s[i] != '\''; i++ {
				if s[i] == '\\' {
					i++
				}
			}
		case c == '"':
			for i++; i < len(s) && s[i] != '"'; i++ {
				switch {
				case s[i] == '\\':
					i++
				case strings.HasPrefix(s[i:], "${"):
					// The } that closes it, past what's quoted inside.
					k := closeIndex(s[i+2:], 1)
					if k < 0 {
						return k
					}
					i += 2 + k
				}
			}
		case depth > 0 && c == '{':
			depth++
		case depth > 0 && c == '}':
			if depth--; depth == 0 {
				return i
			}
		case depth == 0 && strings.HasPrefix(s[i:], "%>"):
			return i
		}
		if i >= len(s) {
			break
		}
	}
	return -1
}

// onlyComments is whether s, the rest of a template, is comment tags
// and nothing else, not even a line break a - trims.
func onlyComments(s string) bool {
	for s != "" {
		if !strings.HasPrefix(s, "<%#") {
			return false
		}
		k := commentEnd(s[3:])
		if k < 0 {
			return false
		}
		s = s[3+k+2:]
	}
	return true
}

// codeTag is whether s has a tag other than a comment, or <%%.
func codeTag(s string) bool {
	for {
		i := strings.Index(s, "<%")
		if i < 0 {
			return false
		}
		if s = s[i+2:]; s == "" || s[0] != '#' && s[0] != '%' {
			return true
		}
		s = s[1:]
	}
}

// stmt reads the code of a <% %> tag; after is the template after it.
func (p *parser) stmt(code, after string) string {
	var top *frame
	if len(p.stack) > 0 {
		top = p.stack[len(p.stack)-1]
	}
	live := p.live()
	if m := ifTag.FindStringSubmatch(code); m != nil {
		p.fill()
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
		p.fill()
		v, list, why := p.h.Each(m[1], m[2], live)
		p.stack = append(p.stack, &frame{kw: "each", outer: live, live: live, loop: &Node{LoopVar: v, List: list}})
		return why
	}
	switch {
	case elseTag.MatchString(code) && top != nil && top.kw != "each" && !top.else_:
		top.live, top.else_ = top.outer && !top.taken, true
	case code == "}" && top != nil:
		p.stack = p.stack[:len(p.stack)-1]
		switch {
		case top.loop != nil || top.filled:
		case len(p.stack) == 0 && !top.else_ && onlyComments(after):
			// As OpenVox took one with only comments after it.
		case len(p.stack) == 0 && !top.else_ && !codeTag(after) && (strings.HasSuffix(after, "%>") || strings.HasSuffix(after, "<%%")):
			// OpenVox took one with spaces and then a comment after it.
			return "has an " + top.kw + " with nothing in it, and a template that ends in a tag or <%% after it, which the converter can't say Puppet takes"
		case len(p.stack) == 0 && !top.else_:
			// As OpenVox refused one, on or off, with or without elsif.
			p.fatal = true
			return "has an " + top.kw + " with nothing in it, which Puppet takes as having no effect"
		default:
			return "has an " + top.kw + " with nothing in any branch, in another block or with an else, which the converter can't say Puppet takes"
		}
		if top.loop != nil {
			p.h.EndEach()
			p.add(*top.loop)
		}
	default:
		return "has Puppet in a <% %> tag other than an if, elsif, else, unless, a closing } or a list's each |$item| {"
	}
	return ""
}
