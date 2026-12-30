// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package epp

import (
	"strings"
	"testing"
)

// flat writes nodes back as text, a print as [code] and a loop as
// {item in list: body}.
func flat(nodes []Node) string {
	var b strings.Builder
	for _, n := range nodes {
		switch {
		case n.LoopVar != "":
			b.WriteString("{" + n.LoopVar + " in " + n.List + ": " + flat(n.Body) + "}")
		case n.Print != "":
			b.WriteString("[" + n.Print + "]")
		default:
			b.WriteString(n.Text)
		}
	}
	return b.String()
}

// handler takes a test that's t as true, refuses one asked of never in a
// branch Puppet runs, and keeps the parameter tag it's given.
func handler(params *string) Handler {
	return Handler{
		Params: func(code string) string {
			*params = code
			if code == " bad " {
				return "bad"
			}
			return ""
		},
		Print: func(code string, live bool) (string, string) { return code, "" },
		Test: func(code string, live bool) (bool, string) {
			if code == "never" && live {
				return false, "asked"
			}
			return code == "t", ""
		},
		Each:    func(list, name string, live bool) (string, string, string) { return name, list, "" },
		EndEach: func() {},
	}
}

// OpenVox's trimming, as templates.openvox.json records it: <%- takes
// the spaces and tabs before the tag, -%> those after it and a line
// break, and a comment with #- and -%> the same; nothing else trims.
func TestParse(t *testing.T) {
	for _, c := range []struct{ name, src, want string }{
		{"left", "a  \t<%- if t { %>b<% } %>", "ab"},
		{"left keeps the line", "a\n  <%- if t { %>b<% } %>", "a\nb"},
		{"right", "<% if t { -%> \t\n\nb<% } %>", "\nb"},
		{"right, no line break", "<% if t { -%>  b<% } %>", "b"},
		{"none", "  <% if t { %>  \nb\n<% } %>\n", "    \nb\n\n"},
		{"print", "<%= x -%>  \ny<%= z -%>w", "[x]y[z]w"},
		{"print left", "a <%-= x %>", ""},
		{"comment", "a <%# c %> b\n", "a  b\n"},
		{"comment trims", "a  <%#- c -%>\nb", "ab"},
		{"comment closes", "<%# '%>' %>", "' %>"},
		{"literal", "a <%% b %%> c %%>\n", "a <% b %> c %>\n"},
		{"quoted close", "<%= '%>' %>", "['%>']"},
		{"escaped quote", `<%= 'a\'%>' %>`, `['a\'%>']`},
		{"if", "<% if f { %>a<% } elsif t { %>b<% } elsif never { %>c<% } else { %>d<% } %>", "b"},
		{"else", "<% if f { %>a<% } else { %>b<% } %>", "b"},
		{"unless", "<% unless f { %>a<% } else { %>b<% } %>", "a"},
		{"unless paren", "<% unless(t) { %>a<% } %>", "a"},
		{"dead", "<% if f { %><%= x %><% l.each |$i| { %><%= i %><% } %><% } %>", ""},
		{"each", "<% $l.each |$i| { -%>\n- <%= $i %>\n<% } -%>\n", "{i in $l: - [$i]\n}"},
		{"nested", "<% $a.each |$x| { %><% $b.each |$y| { %>[<% } %><% } %>", "{x in $a: {y in $b: [}}"},
		{"params", "<%# c %>  <%- | String $a | -%>\nb", "b"},
		{"params keep", "<%- | $a | %>\nb", "\nb"},
	} {
		var params string
		got, why := Parse("t.epp", c.src, handler(&params))
		if c.name == "print left" {
			// <%-= is <%- with =, which isn't Puppet that converts.
			if !strings.HasPrefix(why, "has Puppet in a <% %> tag") {
				t.Errorf("%s: %s", c.name, why)
			}
			continue
		}
		if why != "" || flat(got) != c.want {
			t.Errorf("%s: %q, %s; want %q", c.name, flat(got), why, c.want)
		}
		if strings.HasPrefix(c.name, "params") && params != " String $a " && params != " $a " {
			t.Errorf("%s: params %q", c.name, params)
		}
	}
	for src, want := range map[string]string{
		"a\n<% if t { %>":                                 "has an if that doesn't end",
		"<% } %>":                                         "has Puppet in a <% %> tag other than",
		"<% } elsif t { %>":                               "has an elsif outside an if (t.epp line 1)",
		"<% unless t { %><% } elsif t { %>":               "has an elsif outside an if",
		"<% $l.each |$i| { %><% } else { %>":              "has Puppet in a <% %> tag other than",
		"<% if t { %><% } else { %><% } else { %><% } %>": "has Puppet in a <% %> tag other than",
		"<% $x = 1 %>":                                    "has Puppet in a <% %> tag other than",
		"\n<%= x":                                         "has a <% that doesn't close (t.epp line 2)",
		"<%# x":                                           "has a <% that doesn't close",
		"a<%- | $a | %>":                                  "has a parameter tag after text or another tag, which Puppet refuses",
		"\n<%- | $a | %>":                                 "has a parameter tag after text",
		"<%= x %><%- | $a | %>":                           "has a parameter tag after text",
		"<% | $a %>":                                      "has a parameter tag that doesn't end in |",
		"<% | %>":                                         "has a parameter tag that doesn't end in |",
		"<% | bad | %>":                                   "bad (t.epp line 1)",
		"\uFEFFa":                                         "starts with a byte order mark",
		"a\r\n":                                           "has a carriage return",
	} {
		var params string
		if _, why := Parse("t.epp", src, handler(&params)); !strings.HasPrefix(why, want) {
			t.Errorf("%q: %s; want %s", src, why, want)
		}
	}
}

// A Handler's reason ends the parse, with the tag's line.
func TestParseHandlerWhy(t *testing.T) {
	h := Handler{
		Params:  func(string) string { return "" },
		Print:   func(string, bool) (string, string) { return "", "no print" },
		Test:    func(string, bool) (bool, string) { return false, "no test" },
		Each:    func(string, string, bool) (string, string, string) { return "", "", "no each" },
		EndEach: func() {},
	}
	for src, want := range map[string]string{
		"\n<%= x %>":                  "no print (t.epp line 2)",
		"<% if x { %><% } %>":         "no test (t.epp line 1)",
		"<% $l.each |$i| { %><% } %>": "no each (t.epp line 1)",
	} {
		if _, why := Parse("t.epp", src, h); why != want {
			t.Errorf("%q: %s; want %s", src, why, want)
		}
	}
}

// FuzzParse checks Parse returns on any template, never panics, and gives
// nodes or a reason, never both.
func FuzzParse(f *testing.F) {
	for _, s := range []string{
		"a\n  <%- if t { -%>  \nb\n  <% } -%>\nc\n",
		"<%- | String $a, Integer $b = 1 | -%>\n<%= $a %>-<%= $b %>\n",
		"<% $l.each |$x| { -%>\n- <%= $x %>\n<% } -%>\n",
		"<% if f { %>a<% } elsif t { %>b<% } else { %>c<% } %><% unless t { %>d<% } %>",
		"i <%% j %%> k %%> <%# c -%> <%#- d %> <%= '%>' %>",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, src string) {
		var params string
		nodes, why := Parse("t.epp", src, handler(&params))
		if why != "" && nodes != nil {
			t.Fatalf("nodes and a reason: %s", why)
		}
	})
}
