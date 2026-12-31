// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package erb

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

// Erubis's trimming, as Cinc rendered it: a <% %> or <%# %> alone on its
// line, spaces and tabs around it, takes the line; nothing else trims,
// but -%> on a <%= %> takes the spaces and line break after it. A test
// is true when its code is t, and an elsif after a branch taken is
// never asked.
func TestParse(t *testing.T) {
	h := Handler{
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
	for _, c := range []struct{ name, src, want string }{
		{"line", "a\n<% if t %>\nb\n<% end %>\nc\n", "a\nb\nc\n"},
		{"indented", "a\n \t<% if t %> \t\nb\n  <%# c %>\nc\n<% end %>", "a\nb\nc\n"},
		{"start", "  <% if t %>\nb<% end %>", "b"},
		{"mid line", "a <% if t %>b<% end %> c\n", "a b c\n"},
		{"two tags", "<% if t %><% end %>\nb\n", "\nb\n"},
		{"no line break", "a\n  <% if t %>b<% end %>", "a\n  b"},
		{"dash", "<%- if t -%>\nb\n<%- end -%>\n", "b\n"},
		{"print", "<%= x %>  \n<%= y -%>  \nz<%= w -%>v\n", "[x]  \n[y]z[w]v\n"},
		{"print dash", "<%= x %> -%>\n", "[x] -%>\n"},
		{"literal", "  <%% a %%>\n", "  <% a %%>\n"},
		{"comment", "a <%# c %> b\n", "a  b\n"},
		{"false", "<% if f %>\na\n<% elsif t %>\nb\n<% else %>\nc\n<% end %>\n", "b\n"},
		{"taken", "<% if t %>a<% elsif never %>b<% elsif t %>c<% else %>d<% end %>", "a"},
		{"later elsif", "<% if f %>a<% elsif t %>b<% elsif t %>c<% else %>d<% end %>", "b"},
		{"unless", "<% unless f %>a<% else %>b<% end %>", "a"},
		{"dead", "<% if f %><%= x %><% l.each do |i| %><%= i %><% end %><% end %>", ""},
		{"each", "<% l.each do |i| -%>\n- <%= i %>\n<% end -%>\n", "{i in l: - [i]\n}"},
	} {
		got, why := Parse("t.erb", c.src, h)
		if why != "" || flat(got) != c.want {
			t.Errorf("%s: %q, %s; want %q", c.name, flat(got), why, c.want)
		}
	}
	for src, want := range map[string]string{
		"<%== x %>":                            "uses <%==, which escapes HTML (t.erb line 1)",
		"\n<% if t %>":                         "has an if that doesn't end",
		"<% end %>":                            "has Ruby in a <% %> tag other than",
		"<% elsif t %>":                        "has an elsif outside an if",
		"<% x = 1 %>":                          "has Ruby in a <% %> tag other than",
		"\uFEFFa":                              "starts with a byte order mark",
		"a\r\n":                                "has a carriage return",
		"<% unless t %><% elsif t %><% end %>": "has an elsif outside an if",
	} {
		if _, why := Parse("t.erb", src, h); !strings.HasPrefix(why, want) {
			t.Errorf("%q: %s; want %s", src, why, want)
		}
	}
}

// Ruby's ERB with trim_mode '-', as OpenVox's Ruby rendered each: no
// tag takes its line; -%> takes the line break after any tag; <%- takes
// the spaces and tabs before it only from the start of a line; <%%
// writes <% and leaves the rest as text; %%> is %> only in a tag.
func TestParseRuby(t *testing.T) {
	h := testHandler(true)
	for _, c := range []struct{ name, src, want string }{
		{"line", "a\n<% if t %>\nb\n<% end %>\nc\n", "a\n\nb\n\nc\n"},
		{"dash", "a\n<% if t -%>\nb\n<% end -%>\nc\n", "a\nb\nc\n"},
		{"indented", "a\n  <%- if t -%>\nb\n\t <%- end -%>\nc\n", "a\nb\nc\n"},
		{"start", "  <%- if t %>b<% end %>", "b"},
		{"mid line", "a  <%- if t %>b<% end %>\n", "a  b\n"},
		{"after a tag", "<%= x %>  <%- if t %>b<% end %>", "[x]b"},
		{"after a statement", "A<% if t %>\t <%- if t %>b<% end %><% end %>", "Ab"},
		{"after a comment", "<%# c %> <%- if t -%>\nb<% end %>", "b"},
		{"after a literal", "<%%  <%- if t -%>\nb<% end %>", "<%b"},
		{"after a dash", "<%= x -%>  <%- if t %>b<% end %>", "[x]b"},
		{"text then spaces", "<%= x %>a  <%- if t %>b<% end %>", "[x]a  b"},
		{"at the start", "\t<%- if t %>b<% end %>", "b"},
		{"after a trim", "<%= x -%>\n  <%- if t %>b<% end %>", "[x]b"},
		{"print dash", "<%= x -%>\nnext\n<%= y -%>", "[x]next\n[y]"},
		{"print dash spaces", "<%= x -%>  \nz", "[x]  \nz"},
		{"comment dash", "<%# c -%>\nnext\n", "next\n"},
		{"comment", "  <%# c %>\nnext\n", "  \nnext\n"},
		{"comment %%>", "<%# a %%> b %>c", "c"},
		{"literal", "<%% x %> y\n", "<% x %> y\n"},
		{"literal dash", "<%% x -%>\ny\n", "<% x -%>\ny\n"},
		{"literal then a tag", "<%% <%= x %> %>\n", "<% [x] %>\n"},
		{"%%> in text", "a %%> b\n", "a %%> b\n"},
		{"-%> in text", "x -%>\ny\n", "x -%>\ny\n"},
		{"%%> in code", "<%= a %%> b %>", "[a %> b]"},
		{"dash then %%>", "<%= a -%%> %>", "[a -%>]"},
		{"ruby space", "<%=\v x\f %>", "[x]"},
		{"unicode space", "<%=\u00a0x %>", "[\u00a0x]"},
		{"false", "<% if f %>a<% elsif t %>b<% else %>c<% end %>", "b"},
		{"unless", "<% unless f %>u<% else %>v<% end %>", "u"},
		{"each", "<% l.each do |i| -%>\n- <%= i %>\n<% end -%>\n", "{i in l: - [i]\n}"},
		{"end", "<% if t %>x<% end -%>", "x"},
	} {
		got, why := Parse("t.erb", c.src, h)
		if why != "" || flat(got) != c.want {
			t.Errorf("%s: %q, %s; want %q", c.name, flat(got), why, c.want)
		}
	}
	for src, want := range map[string]string{
		"a\n<%= x":                  "has a tag that doesn't end (t.erb line 2)",
		"<%= x %%>":                 "has a tag that doesn't end",
		"\n<% if t %>":              "has an if that doesn't end",
		"<%-# c %>":                 "has Ruby in a <% %> tag other than",
		"<% %>":                     "has Ruby in a <% %> tag other than",
		"\n\n<% x = 1 -%>":          "has Ruby in a <% %> tag other than if, elsif, else, unless, end or a list's each do |item| (t.erb line 3)",
		"<% l.each do |end| %>":     "names a list's item end, a name Ruby reserves (t.erb line 1)",
		"<% l.each do |self| %>":    "names a list's item self, a name Ruby reserves",
		"<% l.each do |_1| %>":      "names a list's item _1, a name Ruby reserves",
		"<% l.each do |_erbout| %>": "names a list's item _erbout",
		"\uFEFFa":                   "starts with a byte order mark",
		"a\r\n":                     "has a carriage return",
		"<%= bad %>":                "bad (t.erb line 1)",
		"<% if bad %><% end %>":     "bad (t.erb line 1)",
	} {
		if _, why := Parse("t.erb", src, h); !strings.HasPrefix(why, want) {
			t.Errorf("%q: %s; want %s", src, why, want)
		}
	}
}

// testHandler prints code, and says "bad" of code that is; a test holds
// when its code is t, and an elsif after a branch taken is never asked.
func testHandler(ruby bool) Handler {
	return Handler{
		Print: func(code string, live bool) (string, string) {
			if code == "bad" {
				return "", "bad"
			}
			return code, ""
		},
		Test: func(code string, live bool) (bool, string) {
			switch {
			case code == "never" && live:
				return false, "asked"
			case code == "bad":
				return false, "bad"
			}
			return code == "t", ""
		},
		Each:    func(list, name string, live bool) (string, string, string) { return name, list, "" },
		EndEach: func() {},
		Ruby:    ruby,
	}
}

// Parse's work is linear in the template, in either mode, however its
// tags nest or however many there are: each tag's line is counted on
// from the tag before, and each node goes where the frame it's in says,
// not where a walk down the stack finds.
func TestParseLinear(t *testing.T) {
	const n = 20_000
	for _, c := range []struct {
		name, src string
	}{
		{"literals", strings.Repeat("<%% %>\n", n)},
		{"comments", strings.Repeat("<%#%>\n", n)},
		{"deep ifs", strings.Repeat("<%if t%>x\n", n) + strings.Repeat("<%end%>", n)},
		{"deep ifs then literals", strings.Repeat("<%if t%>x", n) + strings.Repeat("<%% %>", n) + strings.Repeat("<%end%>", n)},
		{"deep loops", strings.Repeat("<% l.each do |i| %>x\n", 2000) + strings.Repeat("<% end %>", 2000)},
	} {
		for _, ruby := range []bool{false, true} {
			steps := 0
			worked = func(k int) { steps += k }
			_, why := Parse("t.erb", c.src, testHandler(ruby))
			worked = nil
			if why != "" {
				t.Fatalf("%s: %s", c.name, why)
			}
			if steps > 4*len(c.src) {
				t.Errorf("%s, ruby %v: %d steps for %d bytes", c.name, ruby, steps, len(c.src))
			}
		}
	}
}

// FuzzParse checks that Parse returns, never panics, for any template,
// in either mode, and that text with no <% is itself.
func FuzzParse(f *testing.F) {
	for _, s := range []string{
		"a\n<% if t %>\nb\n<% end %>\nc\n", "  <%- if t -%>\n<%= x -%>\n<% end -%>", "<%% <%= x %> %>\n", "a %%> b <%= a %%> b %>",
		"<%# c -%>\n<% l.each do |i| %><%= i %><% end %>", "<% unless f %>u<% else %>v<% end %>", "<%= x", "<%-# c %>\t <%-", "plain\n",
	} {
		f.Add(s, true)
		f.Add(s, false)
	}
	f.Fuzz(func(t *testing.T, src string, ruby bool) {
		nodes, why := Parse("t.erb", src, testHandler(ruby))
		if !strings.Contains(src, "<%") && why == "" && flat(nodes) != src {
			t.Fatalf("%q became %q", src, flat(nodes))
		}
	})
}
