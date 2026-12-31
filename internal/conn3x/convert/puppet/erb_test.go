// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// erbClass is a class a with the variables the ERB cases read, a::p of
// them set per host by Hiera, whose file's content is call.
func erbClass(call string) string {
	return "class a ($p = 'd', $db_password = 'hunter2') {\n" +
		"  $s = 'x'\n  $l = ['x']\n  $f = 1.5\n  $h = { 'k' => 'v', 'password' => 'hunter2' }\n  $m = { 'k' => 1 }\n" +
		"  $keys = ['-----BEGIN RSA PRIVATE KEY-----']\n  $nfc = \"e\u0301\"\n  $ctl = \"a\\u0001\"\n" +
		"  file { '/srv/t': content => " + call + " }\n}\n"
}

// Each reason an ERB template stays for review, with the template's file
// and line where a tag has it, and no secret it reads in what's left of
// the circuit.
func TestConvertClassERBReview(t *testing.T) {
	const tmpl = "template('a/t.erb')"
	for _, c := range []struct {
		name, call, tmpl, why string
	}{
		{"several files", "template('a/t.erb', 'a/t.erb')", "x", "renders 2 templates with one template(), which joins them, where a template step renders one"},
		{"no file", "template()", "x", "calls template with no file, which Puppet refuses"},
		{"computed path", "template(\"a/${s}\")", "x", "renders a template whose path it computes"},
		{"bad path", "template('a/../t.erb')", "x", "isn't a plain path in a module's templates/"},
		{"no module", "template('b/t.erb')", "x", "and b isn't a module on the modulepath"},
		{"missing", "template('a/u.erb')", "x", "isn't a file the converter can read in the module's templates/ by that exact name"},
		{"inline", "inline_template('<%= @s %>')", "x", "calls inline_template, a function the reader doesn't take"},
		{"scope function", tmpl, "\n<%= scope.function_upcase(['x']) %>", "calls function_upcase, a Puppet function called from Ruby, which the converter doesn't translate (templates/a/t.erb line 2)"},
		{"scope function test", tmpl, "<% if scope.function_defined(['x']) %>y<% end %>", "calls function_defined, a Puppet function called from Ruby"},
		{"method", tmpl, "<%= @s.upcase %>", "calls a Ruby method other than each on a list, which the converter doesn't translate exactly (templates/a/t.erb line 1)"},
		{"method on a read", tmpl, "<%= @h['k'].to_s %>", "calls a Ruby method other than each on a list"},
		{"safe navigation", tmpl, "<%= @s&.size %>", "calls a Ruby method other than each on a list"},
		{"method in a test", tmpl, "<% if @l.empty? %>y<% end %>", "calls a Ruby method other than each on a list"},
		{"each with index", tmpl, "<% @l.each_with_index do |i| %><% end %>", "has Ruby in a <% %> tag other than"},
		{"template method", tmpl, "<%= file %>", "calls file, a method of Puppet's templates, which the converter doesn't translate"},
		{"has_variable", tmpl, "<% if has_variable?('s') %>y<% end %>", "has Ruby the converter doesn't translate exactly"},
		{"literal", tmpl, "<%= 'x' %>", "has Ruby the converter doesn't translate exactly, such as an operator or a literal"},
		{"operator", tmpl, "<% if @s && @l %>y<% end %>", "has Ruby the converter doesn't translate exactly"},
		{"symbol key", tmpl, "<%= @h[:k] %>", "has Ruby the converter doesn't translate exactly"},
		{"scope name", tmpl, "<%= scope['A::s'] %>", "reads the variable 'A::s', which isn't a name Puppet gives one"},
		{"unset", tmpl, "<%= @nope %>", "reads $nope, which isn't set in a; it may be a fact or set in site.pp"},
		{"unset by scope", tmpl, "<%= scope['nope'] %>", "reads $nope, which isn't set in a"},
		{"facts", tmpl, "<%= @facts['os']['family'] %>", "reads $facts, which comes from the host"},
		{"top scope", tmpl, "<%= scope['::fqdn'] %>", "reads the top-scope $::fqdn"},
		{"other class", tmpl, "<%= scope.lookupvar('b::v') %>", "reads $b::v from a class that isn't declared before it"},
		{"index a string", tmpl, "<%= @s[0] %>", "reads $s[...], which the converter doesn't read from that value"},
		{"big index", tmpl, "<%= @l[99999999999999999999] %>", "reads an index too big for the converter"},
		{"list", tmpl, "<%= @l %>", eppText},
		{"float", tmpl, "<%= @f %>", eppText},
		{"hash", tmpl, "<%= @m %>", eppText},
		{"float test", tmpl, "<% if @f == 1 %>y<% end %>", "compares a number with a fraction to a whole one"},
		{"big number test", tmpl, "<% if @s == 99999999999999999999 %>y<% end %>", "compares with a number too big for the converter"},
		{"hash each", tmpl, "<% @m.each do |i| %><% end %>", "walks something other than a list"},
		{"pair each", tmpl, "<% @h.each do |k, v| %><% end %>", "has Ruby in a <% %> tag other than"},
		{"item test", tmpl, "<% @l.each do |i| %><% if i %>y<% end %><% end %>", "tests a loop's item other than printing it whole"},
		{"item index", tmpl, "<% @l.each do |i| %><%= i[0] %><% end %>", "prints a loop's item other than printing it whole"},
		{"item walked", tmpl, "<% @l.each do |i| %><% i.each do |j| %><% end %><% end %>", "walks a loop's item other than printing it whole"},
		{"item keyword", tmpl, "<% @l.each do |endfor| %><% end %>", "names a loop's item endfor, which templatefile reads"},
		{"item ruby keyword", tmpl, "<% @l.each do |for| %><% end %>", "names a list's item for, a name Ruby reserves"},
		{"item scope", tmpl, "<% @l.each do |scope| %><%= scope['k'] %><% end %>", "names a loop's item scope, which Puppet's templates read variables by"},
		{"item secret", tmpl, "<% @l.each do |password| %><%= password %><% end %>", "names a loop's item password, which looks like it holds a secret"},
		{"secret name", tmpl, "<%= @db_password %>", "prints a value that holds a secret"},
		{"secret by scope", tmpl, "<%= scope['a::db_password'] %>", "prints a value that holds a secret"},
		{"secret key", tmpl, "<%= @h['password'] %>", "prints a value that holds a secret"},
		{"secret list", tmpl, "<% @keys.each do |i| %><% end %>", "walks a list that holds a secret"},
		{"secret item", tmpl, "<%= @keys[0] %>", "prints a value that holds a secret"},
		{"secret text", tmpl, "-----BEGIN RSA PRIVATE KEY-----\n", "looks like it holds a secret, such as a private key"},
		{"secret split", tmpl, "-----BEGIN RSA <%# c %>PRIVATE KEY-----\nMIIEow\n", "looks like it holds a secret, such as a private key"},
		{"host tested", tmpl, "<% if @p %>y<% end %>", "reads $p, which Hiera sets per host as a::p"},
		{"host indexed", tmpl, "<%= @p[0] %>", "reads $p, which Hiera sets per host as a::p"},
		{"host walked", tmpl, "<% @p.each do |i| %><% end %>", "reads $p, which Hiera sets per host as a::p"},
		{"not NFC", tmpl, "<%= @nfc %>", "prints text that isn't in Unicode NFC"},
		{"control", tmpl, "<%= @ctl %>", "prints a control character"},
		{"not closed", tmpl, "<% if @s %>", "has an if that doesn't end"},
		{"tag not closed", tmpl, "a\n<%= @s", "has a tag that doesn't end (templates/a/t.erb line 2)"},
		{"assignment", tmpl, "<% x = 1 %>", "has Ruby in a <% %> tag other than"},
		{"dash comment", tmpl, "<%-# c %>", "has Ruby in a <% %> tag other than"},
		{"escaping print", tmpl, "<%== @s %>", "has Ruby the converter doesn't translate exactly"},
		{"in a test", "template('a/t.erb') ? { 'x' => 'y', default => 'z' }", "x", "renders a template where the converter reads one only as the whole of a file's content"},
		{"carriage return", tmpl, "a\r\n", "has a carriage return"},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, err := convertRepo(t, map[string]string{
				"hiera.yaml": lookupHiera, "data/nodes/web1.yaml": "a::p: web1\n",
				"modules/a/manifests/init.pp": erbClass(c.call), "modules/a/templates/t.erb": c.tmpl,
			})
			if err != nil {
				t.Fatal(err)
			}
			if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, c.why) {
				t.Fatalf("converted %d, review %+v; want %s", res.Converted, res.Review, c.why)
			}
			if strings.Contains(string(res.HCL)+res.Review[0].Reason, "BEGIN RSA") || strings.Contains(string(res.HCL)+res.Review[0].Reason, "hunter2") {
				t.Errorf("shows a secret:\n%s", res.HCL)
			}
		})
	}
}

// A template() sees the local variables of the class that calls it,
// prints a value Hiera sets per host whole, by @x or scope[], as a var
// that reads host data, and is a .tftpl named for the .erb.
func TestConvertClassERBStep(t *testing.T) {
	res, err := convertRepo(t, map[string]string{
		"hiera.yaml": lookupHiera, "data/nodes/web1.yaml": "a::p: web1\n",
		"modules/a/manifests/init.pp": "class a ($p = 'd') {\n  $local = 'l'\n  $on = true\n" +
			"  file { '/srv/t': content => template('a/t.erb'), mode => '0600' }\n" +
			"  file { '/srv/u': content => template('a/sub/u.conf.erb') }\n}\n",
		"modules/a/templates/t.erb":          "<%= @local %> [<%= @p %>] <%= scope['a::p'] %>\n<% if @on -%>\non\n<% end -%>\n",
		"modules/a/templates/sub/u.conf.erb": "u\n",
	})
	if err != nil || res.Converted != 2 || len(res.Review) != 0 {
		t.Fatalf("%v, converted %d, review %+v", err, res.Converted, res.Review)
	}
	hcl := strings.Join(strings.Fields(string(res.HCL)), " ")
	for _, want := range []string{`source = "${path.module}/templates/a/t.tftpl"`, `source = "${path.module}/templates/a/sub/u.conf.tftpl"`,
		`local = "l"`, `p = lookup(provider::conn3x::hostdata(`, `scope_a_p = lookup(provider::conn3x::hostdata(`, "renders p from a::p in the host data"} {
		if !strings.Contains(hcl, want) {
			t.Errorf("no %s in\n%s", want, hcl)
		}
	}
	if got := string(res.Files["templates/a/t.tftpl"]); got != "${local} [${p}] ${scope_a_p}\non\n" {
		t.Errorf("%q", got)
	}
}

// A value is printed or tested once however many ERB tags read it, and
// what that takes is charged to the class's work as an EPP template's
// is: a megabyte of text in 30,000 tags is quick, and the same template
// rendered 40 times goes to review.
func TestConvertClassERBWork(t *testing.T) {
	long := strings.Repeat("x", 1<<20)
	for _, c := range []struct {
		name, tmpl, why string
		renders         int
	}{
		{"printed", strings.Repeat("<%= @s %>", 30_000), "", 1},
		{"tested", strings.Repeat("<% if @s == 'x' %>y<% end %>", 30_000), "", 1},
		{"in many templates", "<%= @s %>", "renders templates that take more than 16 MB of work", 40},
	} {
		t.Run(c.name, func(t *testing.T) {
			var b strings.Builder
			b.WriteString("class a ($s = '') {\n")
			for i := range c.renders {
				fmt.Fprintf(&b, "  file { '/srv/t%d': content => template('a/t.erb'), mode => '0644' }\n", i)
			}
			b.WriteString("}\n")
			start := time.Now()
			res, err := convertRepo(t, map[string]string{
				"hiera.yaml":                  "version: 5\nhierarchy:\n  - name: c\n    path: common.yaml\n",
				"data/common.yaml":            "a::s: " + long + "\n",
				"modules/a/manifests/init.pp": b.String(), "modules/a/templates/t.erb": c.tmpl,
			})
			if err != nil {
				t.Fatal(err)
			}
			backstop(t, start)
			if c.why == "" && (res.Converted != 1 || len(res.Review) != 0) {
				t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
			}
			if c.why != "" && (len(res.Review) == 0 || !strings.Contains(res.Review[len(res.Review)-1].Reason, c.why)) {
				t.Fatalf("converted %d, review %d", res.Converted, len(res.Review))
			}
		})
	}
}
