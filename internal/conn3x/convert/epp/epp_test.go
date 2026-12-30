// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package epp

import (
	"strings"
	"testing"
	"time"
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
		// As templates.openvox.json records: a comment passes over %%>,
		// and each run of text has its own %%> written as %>.
		{"comment %%>", "a<%# a %%> b %>c", "ac"},
		{"comment %%%>", "a<%# x %%%> b %>c", "ac"},
		{"literal then %>", "<%%%>", "<%%>"},
		{"text around a comment", "%<%# c %>%>", "%%>"},
		{"literal then %%>", "<%%%%>", "<%%>"},
		{"literal then >", "x<%%>y", "x<%>y"},
		{"three %", "a %%%> b", "a %%> b"},
		{"code comment", "<%= 'x' # c %>\n %> z", "['x' # c %>] z"},
		{"interpolation", `<%= "${'%>'}" %>`, `["${'%>'}"]`},
		{"nested quotes", `<%= "a${"b"}c" %>`, `["a${"b"}c"]`},
		{"interpolated hash", `<%= "${ {'a' => '}'}['a'] }" %>`, `["${ {'a' => '}'}['a'] }"]`},
		{"space in an if", "a<% if t { %> <% } %>b", "a b"},
		{"empty else", "a<% if t { %>x<% } else { %><% } %>b", "axb"},
		{"empty then", "a<% if f { %><% } elsif t { %>y<% } %>b", "ayb"},
		{"empty each", "a<% $l.each |$x| { %><% } %>b", "a{x in $l: }b"},
		// OpenVox takes an empty if with only comments after it.
		{"empty if last", "a<% if t { %><% } %>", "a"},
		{"comment then text", "x\t<%# c %>y", "x\ty"},
		{"print then comment", "<%= x %><%# c %>", "[x]"},
		{"literal then a space", "x<%% ", "x<% "},
		{"empty if alone", "<% if t { %><% } %>", ""},
		{"empty unless last", "a<% unless f { %><% } %>", "a"},
		{"empty if, a comment", "a<% if t { %><% } %><%# c %><%# %%> d %>", "a"},
		{"empty elsif last", "a<% if f { %><% } elsif f { %><% } %>", "a"},
		{"nested quote close", `<%= "${h["%>"]}" %>`, `["${h["%>"]}"]`},
		{"print fills", "<% if t { %><%= x %><% } %>", "[x]"},
		{"if fills", "<% if t { %><% if t { %>x<% } %><% } %>", "x"},
		{"each fills", "<% if t { %><% $l.each |$i| { %>a<% } %><% } %>", "{i in $l: a}"},
	} {
		var params string
		got, why, _ := Parse("t.epp", c.src, handler(&params))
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
		"a<% if t { %><% } %>  <%#- c %>":                 "has an if with nothing in it, and a template that ends in a tag",
		"a<% if t { %><% } %>\t<%# c %>":                  "has an if with nothing in it, and a template that ends in a tag",
		"a<% if t { %><% } %><%%":                         "has an if with nothing in it, and a template that ends in a tag",
		"x<%%":                                            "ends in a comment or <%% after text",
		"x\t<%# c %>":                                     "ends in a comment or <%% after text",
		"<%= x %>  <%# c %>":                              "ends in a comment or <%% after text",
		"x  <%# c %><%# d %>":                             "ends in a comment or <%% after text",
		"<% if t { %><% } else { %><% } %>":               "has an if with nothing in any branch",
		"<% $l.each |$x| { %><% if t { %><% } %><% } %>": "has an if with nothing in any branch",
		"<%= $a =~ /%>/ %>": "has a tag with a / or an @",
		"<%= @(E) %>":       "has a tag with a / or an @",
		"<%= 1 # c %>":      "has a <% that doesn't close",
		`<%= "${x %>`:       "has a <% that doesn't close",
		`<%= "${'x}" %>`:    "has a <% that doesn't close",
		"<%= 'x %>":         "has a <% that doesn't close",
		"a\r\n":             "has a carriage return",
	} {
		var params string
		if _, why, _ := Parse("t.epp", src, handler(&params)); !strings.HasPrefix(why, want) {
			t.Errorf("%q: %s; want %s", src, why, want)
		}
	}
}

// Puppet refuses an if or unless with nothing in it, on or off, at the
// top of the template, as OpenVox did.
func TestParseFatal(t *testing.T) {
	for _, src := range []string{"a<% if t { %><% } %>b", "a<% unless t { %><%# c %><% } %>b", "a<% if f { -%>\n<% } elsif f { %><% } %>b",
		"a<% if t { %><% } %>\n", "a<% if t { %><% } -%>\n", "a<% if t { %><% } %><%# c -%>\n", "a<% if t { %><% } %><% if t { %>x<% } %>", "a<% if t { %><% } %><%= x %>", "a<% if t { %><% } %>  ", "a<% if t { %><% } %> <%# c %> ", "a<% if t { %><% } %><%%x"} {
		var params string
		if _, why, fatal := Parse("t.epp", src, handler(&params)); !fatal || !strings.HasPrefix(why, "has an ") || !strings.Contains(why, " with nothing in it, which Puppet takes as having no effect (t.epp line ") {
			t.Errorf("%q: %v %s", src, fatal, why)
		}
	}
}

// Comments don't make a parse slower than the template's length: eight
// megabytes of them take a fraction of a second, where copying the text
// before each comment again took 7 seconds for one megabyte and would
// take minutes here. The 30-second bound sits far from both.
func TestParseLinear(t *testing.T) {
	src := strings.Repeat("a\n<%#%>", 8<<20/7) + "end"
	var params string
	start := time.Now()
	if nodes, why, _ := Parse("t.epp", src, handler(&params)); why != "" || len(nodes) != 1 {
		t.Fatal(why)
	}
	if d := time.Since(start); d > 30*time.Second {
		t.Errorf("took %s", d)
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
		if _, why, _ := Parse("t.epp", src, h); why != want {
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
		"a<%# a %%> b %>c<%%%>%<%# c %>%><%= 'x' # c %>\n %> z<%= \"${h['%>']}\" %>",
		"a<% if t { %><% } %>b<% if f { %><% } elsif t { %>y<% } else { %><% } %>",
		"a<% if t { %><% } %><%# c %>",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, src string) {
		var params string
		nodes, why, fatal := Parse("t.epp", src, handler(&params))
		if why != "" && nodes != nil || fatal && why == "" {
			t.Fatalf("nodes %v, fatal %v and the reason %q", nodes != nil, fatal, why)
		}
	})
}
