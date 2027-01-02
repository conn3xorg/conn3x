// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package pp

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
)

// dump writes a File as one line per statement, each with its line number,
// so a test can say what the reader made of a file at a glance.
func dump(f File) string {
	var b strings.Builder
	stmts(&b, f.Stmts, "")
	for _, r := range f.Refused {
		fmt.Fprintf(&b, "REFUSED %s\n", r)
	}
	return b.String()
}

func stmts(b *strings.Builder, ss []Stmt, indent string) {
	for _, s := range ss {
		fmt.Fprintf(b, "%s%d: ", indent, s.Line)
		stmt(b, s, indent)
		b.WriteString("\n")
	}
}

func stmt(b *strings.Builder, s Stmt, indent string) {
	block := func(body []Stmt) {
		b.WriteString("{\n")
		stmts(b, body, indent+"  ")
		b.WriteString(indent + "}")
	}
	switch s.Kind {
	case Class, Define:
		kw := map[StmtKind]string{Class: "class", Define: "define"}[s.Kind]
		var ps []string
		for _, p := range s.Params {
			t := ""
			if p.Type != nil {
				t = value(*p.Type) + " "
			}
			d := ""
			if p.Default != nil {
				d = " = " + value(*p.Default)
			}
			ps = append(ps, fmt.Sprintf("%d:%s$%s%s", p.Line, t, p.Name, d))
		}
		fmt.Fprintf(b, "%s %s(%s) ", kw, s.Name, strings.Join(ps, ", "))
		for _, r := range s.Refused {
			fmt.Fprintf(b, "[refused %d: %s] ", r.Line, r.Why)
		}
		if s.Parent != "" {
			fmt.Fprintf(b, "inherits %s ", s.Parent)
		}
		block(s.Body)
	case Node:
		fmt.Fprintf(b, "node %s ", values(s.Args))
		block(s.Body)
	case Resource, Defaults:
		fmt.Fprintf(b, "%s {", s.Name)
		for i, body := range s.Bodies {
			if i > 0 {
				b.WriteString(";")
			}
			if s.Kind == Resource {
				fmt.Fprintf(b, " %d:%s:", body.Line, value(body.Title))
			}
			var as []string
			for _, a := range body.Attrs {
				as = append(as, fmt.Sprintf("%s => %s", a.Name, value(a.Value)))
			}
			if len(as) > 0 {
				b.WriteString(" " + strings.Join(as, ", "))
			}
			for _, r := range body.Refused {
				fmt.Fprintf(b, " [refused %d: %s]", r.Line, r.Why)
			}
		}
		b.WriteString(" }")
	case Include:
		fmt.Fprintf(b, "%s(%s)", s.Name, values(s.Args))
	case Assign:
		fmt.Fprintf(b, "$%s = %s", s.Name, value(s.Value))
	case If:
		for i, br := range s.Branches {
			switch {
			case br.Cond == nil:
				fmt.Fprintf(b, " %d:else ", br.Line)
			case i == 0:
				fmt.Fprintf(b, "%s %s ", s.Name, value(*br.Cond))
			default:
				fmt.Fprintf(b, " %d:elsif %s ", br.Line, value(*br.Cond))
			}
			block(br.Body)
		}
	case Case:
		fmt.Fprintf(b, "case %s {\n", value(s.Value))
		for _, br := range s.Branches {
			fmt.Fprintf(b, "%s  %d:%s: ", indent, br.Line, values(br.Matches))
			block2 := indent
			indent += "  "
			block(br.Body)
			indent = block2
			b.WriteString("\n")
		}
		b.WriteString(indent + "}")
	case Chain:
		for i, o := range s.Body {
			if i > 0 {
				fmt.Fprintf(b, " %s ", s.Arrows[i-1])
			}
			stmt(b, o, indent)
		}
	case Ref:
		b.WriteString(value(s.Value))
	case Unknown:
		fmt.Fprintf(b, "UNKNOWN %s", s.Why)
	case Each:
		var ps []string
		for _, p := range s.Params {
			t := ""
			if p.Type != nil {
				t = value(*p.Type) + " "
			}
			ps = append(ps, fmt.Sprintf("%s$%s", t, p.Name))
		}
		fmt.Fprintf(b, "each %s |%s| plain=%v ", value(s.Value), strings.Join(ps, ", "), s.Plain)
		block(s.Body)

	}
}

func values(vs []Value) string {
	var out []string
	for _, v := range vs {
		out = append(out, value(v))
	}
	return strings.Join(out, ", ")
}

func value(v Value) string {
	switch v.Kind {
	case String:
		if v.Bare {
			return v.Str
		}
		if v.Items == nil {
			return fmt.Sprintf("%q", v.Str)
		}
		var b strings.Builder
		b.WriteString(`"`)
		for _, p := range v.Items {
			if p.Kind == String {
				b.WriteString(strings.Trim(fmt.Sprintf("%q", p.Str), `"`))
			} else {
				b.WriteString("${" + value(p) + "}")
			}
		}
		b.WriteString(`"`)
		return b.String()
	case Int:
		return fmt.Sprintf("%s=%d", v.Str, v.Int)
	case Float:
		return fmt.Sprintf("%s=%g", v.Str, v.Float)
	case Bool:
		return fmt.Sprint(v.Bool)
	case Undef:
		return "undef"
	case Default:
		return "default"
	case Array:
		return "[" + values(v.Items) + "]"
	case Hash:
		var kv []string
		for i := range v.Keys {
			kv = append(kv, value(v.Keys[i])+" => "+value(v.Items[i]))
		}
		return "{" + strings.Join(kv, ", ") + "}"
	case Var:
		s := "$" + v.Str
		for _, k := range v.Items {
			s += "[" + value(k) + "]"
		}
		return s
	case Type:
		if v.Items == nil {
			return v.Str
		}
		return v.Str + "[" + values(v.Items) + "]"
	case Regex:
		return "/" + v.Str + "/"
	case Call:
		return v.Str + "(" + values(v.Items) + ")"
	case Selector:
		var kv []string
		for i := range v.Keys {
			kv = append(kv, value(v.Keys[i])+" => "+value(v.Items[i]))
		}
		return "(" + value(*v.Of) + " ? {" + strings.Join(kv, ", ") + "})"
	case Op:
		if len(v.Items) == 1 {
			return "(" + v.Str + value(v.Items[0]) + ")"
		}
		return "(" + value(v.Items[0]) + " " + v.Str + " " + value(v.Items[1]) + ")"
	}
	return fmt.Sprintf("?%d", v.Kind)
}

type readCase struct {
	name, src, want string
}

// readCases are a table per construct the reader takes, then what it
// refuses. Each src is written for these tests.
var readCases = []readCase{
	{"class with typed parameters", `class ntp (
  Array[String] $servers = ['0.pool.ntp.org', '1.pool.ntp.org'],
  Boolean $enable = true,
  Optional[Stdlib::Absolutepath] $keys = undef,
  $plain,
  Integer[0, 65535] $port = 123,
) inherits ntp::params {
  package { 'chrony': ensure => installed }
}
`, `1: class ntp(2:Array[String] $servers = ["0.pool.ntp.org", "1.pool.ntp.org"], 3:Boolean $enable = true, 4:Optional[Stdlib::Absolutepath] $keys = undef, 5:$plain, 6:Integer[0=0, 65535=65535] $port = 123=123) inherits ntp::params {
  8: package { 8:"chrony": ensure => installed }
}
`},
	{"class without parameters", "class base {\n}\nclass ::top::level() { }\n", `1: class base() {
}
3: class top::level() {
}
`},
	{"define", `define app::vhost (String $docroot, Integer $port = 80) {
  file { "/etc/app/${title}.conf":
    ensure  => file,
    content => epp('app/vhost.epp', { 'docroot' => $docroot, 'port' => $port }),
  }
}
app::vhost { 'shop': docroot => '/srv/shop' }
`, `1: define app::vhost(1:String $docroot, 1:Integer $port = 80=80) {
  2: file { 2:"/etc/app/${$title}.conf": ensure => file, content => epp("app/vhost.epp", {"docroot" => $docroot, "port" => $port}) }
}
7: app::vhost { 7:"shop": docroot => "/srv/shop" }
`},
	{"resource titles and bodies", `package { ['git', 'curl']: }
file {
  '/etc/a': ensure => directory, mode => '0755';
  '/etc/b':
    ensure => file,
    owner  => 'root',
    ;
}
service { $svc: ensure => running, enable => true, }
`, `1: package { 1:["git", "curl"]: }
2: file { 3:"/etc/a": ensure => directory, mode => "0755"; 4:"/etc/b": ensure => file, owner => "root" }
9: service { 9:$svc: ensure => running, enable => true }
`},
	{"include, contain and require", `include ntp
include ntp, apache
include('ntp')
contain ntp::install
require ::ntp
include ['a', 'b']
include Class['c']
`, `1: include(ntp)
2: include(ntp, apache)
3: include("ntp")
4: contain(ntp::install)
5: require(::ntp)
6: include(["a", "b"])
7: include(Class["c"])
`},
	{"resource-like class", "class { 'ntp': servers => ['a', 'b'], enable => false }\nclass { ['x', 'y']: }\n",
		`1: class { 1:"ntp": servers => ["a", "b"], enable => false }
2: class { 2:["x", "y"]: }
`},
	{"arrows", `Package['ntp'] -> File['/etc/ntp.conf'] ~> Service['ntpd']
Service['b'] <- Package['b']
Service['c'] <~ File['c']
package { 'nginx': } -> service { 'nginx': ensure => running }
[Package['a'], Package['b']] -> Class['web']
Package['x']
-> Service['x']
`, `1: Package["ntp"] -> File["/etc/ntp.conf"] ~> Service["ntpd"]
2: Service["b"] <- Package["b"]
3: Service["c"] <~ File["c"]
4: package { 4:"nginx": } -> service { 4:"nginx": ensure => running }
5: [Package["a"], Package["b"]] -> Class["web"]
6: Package["x"] -> Service["x"]
`},
	{"metaparameters", `service { 'ntpd':
  require   => Package['ntp'],
  subscribe => [File['/etc/ntp.conf'], File['/etc/ntp/keys']],
  before    => Exec['done'],
  notify    => Service['other'],
}
file { '/etc/x': require => Package['a', 'b'] }
`, `1: service { 1:"ntpd": require => Package["ntp"], subscribe => [File["/etc/ntp.conf"], File["/etc/ntp/keys"]], before => Exec["done"], notify => Service["other"] }
7: file { 7:"/etc/x": require => Package["a", "b"] }
`},
	{"variables and reads", `$pkg = 'chrony'
$family = $facts['os']['family']
$cert = $trusted['certname']
$servers = $ntp::servers
$fqdn = $::fqdn
$first = $servers[0]
`, `1: $pkg = "chrony"
2: $family = $facts["os"]["family"]
3: $cert = $trusted["certname"]
4: $servers = $ntp::servers
5: $fqdn = $::fqdn
6: $first = $servers[0=0]
`},
	{"interpolation", `$a = "${facts['os']['family']}-$x.conf"
$b = "$ntp::servers and ${name}"
$c = "cost: $ 5, $, and \$x"
$d = "${::fqdn}"
`, `1: $a = "${$facts["os"]["family"]}-${$x}.conf"
2: $b = "${$ntp::servers} and ${$name}"
3: $c = "cost: $ 5, $, and $x"
4: $d = "${$::fqdn}"
`},
	{"literals", `$i = [0, 42, -7, 0644, 0x1F, 1.5, -2.5e3, 3e2]
$b = [true, false, undef]
$h = { 'a' => 1, b => [2, 3], 'c' => { 'd' => undef }, }
$s = ['it\'s', 'a\nb\\c', "t\tq\"u\u00e9\u{1F600}\s"]
$e = []
$f = {}
$r = /^db\d+$/
`, `1: $i = [0=0, 42=42, -7=-7, 0644=420, 0x1F=31, 1.5=1.5, -2.5e3=-2500, 3e2=300]
2: $b = [true, false, undef]
3: $h = {"a" => 1=1, b => [2=2, 3=3], "c" => {"d" => undef}}
4: $s = ["it's", "a\\nb\\c", "t\tq\"ué😀 "]
5: $e = []
6: $f = {}
7: $r = /^db\d+$/
`},
	{"comments", "# a comment\npackage { 'a': } # after\n/* a\nblock */ package { 'b': }\n",
		`2: package { 2:"a": }
4: package { 4:"b": }
`},
	{"if, elsif and else", `if $facts['os']['family'] == 'RedHat' {
  package { 'chrony': }
} elsif $facts['os']['family'] != 'Debian' and $x in ['a', 'b'] or !$y {
  package { 'ntp': }
} else {
  package { 'other': }
}
if $facts['os']['name'] =~ /^(Rocky|Alma)/ { }
if ($a or $b) and $c {}
`, `1: if ($facts["os"]["family"] == "RedHat") {
  2: package { 2:"chrony": }
} 3:elsif ((($facts["os"]["family"] != "Debian") and ($x in ["a", "b"])) or (!$y)) {
  4: package { 4:"ntp": }
} 5:else {
  6: package { 6:"other": }
}
8: if ($facts["os"]["name"] =~ /^(Rocky|Alma)/) {
}
9: if (($a or $b) and $c) {
}
`},
	{"unless", "unless $enable { service { 'x': ensure => stopped } } else { }\n",
		`1: unless $enable {
  1: service { 1:"x": ensure => stopped }
} 1:else {
}
`},
	{"case", `case $facts['os']['family'] {
  'RedHat', 'Rocky': { package { 'chrony': } }
  /^Deb/: { }
  default: { include ntp }
}
`, `1: case $facts["os"]["family"] {
  2:"RedHat", "Rocky": {
    2: package { 2:"chrony": }
  }
  3:/^Deb/: {
  }
  4:default: {
    4: include(ntp)
  }
}
`},
	{"selector", `$pkg = $facts['os']['family'] ? {
  'RedHat' => 'chrony',
  /^Deb/   => 'ntp',
  default  => undef,
}
$t = ($x ? { true => 'a', default => 'b' }) == 'a'
`, `1: $pkg = ($facts["os"]["family"] ? {"RedHat" => "chrony", /^Deb/ => "ntp", default => undef})
6: $t = (($x ? {true => "a", default => "b"}) == "a")
`},
	{"nodes", `node 'web1.example.com', /^db\d+$/ {
  include role::web
}
node default {}
`, `1: node "web1.example.com", /^db\d+$/ {
  2: include(role::web)
}
4: node default {
}
`},
	{"resource defaults", "File { mode => '0644', owner => 'root' }\nExec { path => ['/usr/bin', '/bin'] }\n",
		`1: File { mode => "0644", owner => "root" }
2: Exec { path => ["/usr/bin", "/bin"] }
`},
	{"functions in values", `$servers = lookup('ntp::servers', Array[String], 'unique', [])
file { '/etc/a':
  content => template('mod/a.erb'),
  source  => file('mod/a'),
}
`, `1: $servers = lookup("ntp::servers", Array[String], "unique", [])
2: file { 2:"/etc/a": content => template("mod/a.erb"), source => file("mod/a") }
`},
	{"keywords as attribute names", "exec { 'x': command => '/bin/true', unless => '/bin/false', environment => ['A=b'] }\n",
		`1: exec { 1:"x": command => "/bin/true", unless => "/bin/false", environment => ["A=b"] }
`},

	// Refused inside a resource's attributes: only that resource is for
	// review, and its other attributes are still read.
	{"unknown function in an attribute", "file { '/etc/a': ensure => file, content => sprintf('%s', $x), mode => '0644' }\n",
		`1: file { 1:"/etc/a": ensure => file, mode => "0644" [refused 1: content calls sprintf, a function the reader doesn't take] }
REFUSED f.pp:1: content calls sprintf, a function the reader doesn't take
`},
	{"splat", "file { '/etc/a': * => $attrs, ensure => file }\n",
		`1: file { 1:"/etc/a": ensure => file [refused 1: splats a hash of attributes with * =>, which the reader doesn't take] }
REFUSED f.pp:1: splats a hash of attributes with * =>, which the reader doesn't take
`},
	{"plus arrow", "package { 'a': require +> Package['b'] }\n",
		`1: package { 1:"a": [refused 1: adds to require with +>, which the reader doesn't take] }
REFUSED f.pp:1: adds to require with +>, which the reader doesn't take
`},
	{"arithmetic", "service { 'a': timeout => $base + 10 }\n",
		`1: service { 1:"a": [refused 1: timeout uses the operator +, which the reader doesn't take] }
REFUSED f.pp:1: timeout uses the operator +, which the reader doesn't take
`},
	{"twice", "package { 'a': ensure => present, ensure => absent }\n",
		`1: package { 1:"a": ensure => present [refused 1: sets ensure twice] }
REFUSED f.pp:1: sets ensure twice
`},
	{"heredoc", `file { '/etc/motd':
  content => @("END"/L),
    Welcome to ${facts['networking']['fqdn']}
    | END
  mode => '0644',
}
package { 'after': }
`, `1: file { 1:"/etc/motd": mode => "0644" [refused 2: content has a heredoc, which the reader doesn't take yet] }
7: package { 7:"after": }
REFUSED f.pp:2: content has a heredoc, which the reader doesn't take yet
`},
	{"escape", `file { '/a': content => "a\qb" }` + "\n",
		`1: file { 1:"/a": [refused 1: content has a string with the escape "\\q", which Puppet doesn't define] }
REFUSED f.pp:1: content has a string with the escape "\\q", which Puppet doesn't define
`},
	{"hyphenated bare word", "package { 'a': ensure => latest-stable }\n",
		`1: package { 1:"a": [refused 1: ensure has the bare word latest-stable with a hyphen in it; quote it] }
REFUSED f.pp:1: ensure has the bare word latest-stable with a hyphen in it; quote it
`},
	{"interpolated call", `file { '/a': content => "${upcase($x)}", path => "$x[0]" }` + "\n",
		`1: file { 1:"/a": [refused 1: content interpolates something other than a variable, which the reader doesn't take] [refused 1: path has [ right after $x in a string; write ${x[...]}] }
REFUSED f.pp:1: content interpolates something other than a variable, which the reader doesn't take
REFUSED f.pp:1: path has [ right after $x in a string; write ${x[...]}
`},
	{"not-matches and comparison", "package { 'a': ensure => $x !~ /y/, b => $n < 3 }\n",
		`1: package { 1:"a": [refused 1: ensure uses the operator !~, which the reader doesn't take] [refused 1: b uses the operator <, which the reader doesn't take] }
REFUSED f.pp:1: ensure uses the operator !~, which the reader doesn't take
REFUSED f.pp:1: b uses the operator <, which the reader doesn't take
`},
	{"parameter default", "class a (String $x = sprintf('%s', 'y'), $z = 1) { }\n",
		`1: class a(1:$z = 1=1) [refused 1: $x's default calls sprintf, a function the reader doesn't take] {
}
REFUSED f.pp:1: $x's default calls sprintf, a function the reader doesn't take
`},

	// each, by method and as a function, with its lambda's body read.
	{"each", `class pkgs {
  $list.each |$p| {
    package { $p: }
  }
  ['git', 'curl'].each |$p| { package { $p: } }
  each($list) |$p| { }
  package { 'after': }
}
`, `1: class pkgs() {
  2: each $list |$p| plain=false {
    3: package { 3:$p: }
  }
  5: each ["git", "curl"] |$p| plain=false {
    5: package { 5:$p: }
  }
  6: each $list |$p| plain=true {
  }
  7: package { 7:"after": }
}
`},
	{"each's lambda forms", "{ 'k' => 1 }.each |$k, $v| { }\n['a'].each |Integer $i, String $x| { }\n$l.each |$x| { $l.each |$y| { } }\n",
		`1: each {"k" => 1=1} |$k, $v| plain=false {
}
2: each ["a"] |Integer $i, String $x| plain=true {
}
3: each $l |$x| plain=true {
  3: each $l |$y| plain=true {
  }
}
`},
	// A hash first in a block starts a statement; after another, Puppet
	// refuses the file.
	{"hash after a statement", "class a {\n  { 'k' => 1 }.each |$k, $v| { }\n  $x = 1\n  { 'k' => 1 }.each |$k, $v| { }\n}\n",
		"REFUSED f.pp:4: starts a statement with { after another statement, which Puppet refuses as a syntax error\n"},
	// How Hiera classifies a node: an include of what lookup() or
	// hiera_include gives.
	{"classification", "lookup('classes', Array[String], 'unique', []).include\nhiera_include('classes')\ninclude lookup('c')\nlookup('c').include()\n",
		`1: include(lookup("classes", Array[String], "unique", []))
2: include(hiera_include("classes"))
3: include(lookup("c"))
4: UNKNOWN has '(' after a statement on the same line
REFUSED f.pp:4: has '(' after a statement on the same line
`},
	// What the reader doesn't take about an each refuses it whole.
	{"each refused", "$l.each |$x = 1| { }\neach($a, $b) |$x| { }\n$l.each\n$x = $l.each |$y| { }\n$l.each |$x| { } -> File['a']\n$l.map |$x| { }\neach($l) { }\n$l.each |$x = 1, $y| { }\n",
		`1: UNKNOWN $x's default passes a lambda, which the reader doesn't take
2: UNKNOWN calls each with 2 arguments, where the reader takes one
3: UNKNOWN calls the method each, which the reader doesn't take
4: UNKNOWN calls the method each, which the reader doesn't take
5: UNKNOWN relates an each's value, which the reader doesn't take
6: UNKNOWN calls the method map, which the reader doesn't take
7: UNKNOWN expects '|', not '{'
8: UNKNOWN gives the lambda's $x a default, which the reader doesn't take
REFUSED f.pp:1: $x's default passes a lambda, which the reader doesn't take
REFUSED f.pp:2: calls each with 2 arguments, where the reader takes one
REFUSED f.pp:3: calls the method each, which the reader doesn't take
REFUSED f.pp:4: calls the method each, which the reader doesn't take
REFUSED f.pp:5: relates an each's value, which the reader doesn't take
REFUSED f.pp:6: calls the method map, which the reader doesn't take
REFUSED f.pp:7: expects '|', not '{'
REFUSED f.pp:8: gives the lambda's $x a default, which the reader doesn't take
`},
	{"collector", "Package <| tag == 'x' |> -> Service['y']\nUser <<| |>>\n",
		`1: UNKNOWN collects resources with <| |>, which the reader doesn't take
2: UNKNOWN collects resources with <<| |>, which the reader doesn't take
REFUSED f.pp:1: collects resources with <| |>, which the reader doesn't take
REFUSED f.pp:2: collects resources with <<| |>, which the reader doesn't take
`},
	{"virtual and exported", "@user { 'a': }\n@@host { 'b': }\nrealize User['a']\n",
		`1: UNKNOWN declares a virtual resource with @, which the reader doesn't take
2: UNKNOWN declares an exported resource with @@, which the reader doesn't take
3: UNKNOWN calls realize, a function the reader doesn't take
REFUSED f.pp:1: declares a virtual resource with @, which the reader doesn't take
REFUSED f.pp:2: declares an exported resource with @@, which the reader doesn't take
REFUSED f.pp:3: calls realize, a function the reader doesn't take
`},
	{"other functions", "create_resources('user', $users)\nfail('unsupported', 2)\nnotice 'hi'\n$x = generate('/bin/date')\n$d = Deferred('vault', [])\n",
		`1: UNKNOWN calls create_resources, a function the reader doesn't take
2: fail("unsupported", 2=2)
3: UNKNOWN calls notice, a function the reader doesn't take
4: UNKNOWN calls generate, a function the reader doesn't take
5: UNKNOWN calls Deferred as a function, which the reader doesn't take
REFUSED f.pp:1: calls create_resources, a function the reader doesn't take
REFUSED f.pp:3: calls notice, a function the reader doesn't take
REFUSED f.pp:4: calls generate, a function the reader doesn't take
REFUSED f.pp:5: calls Deferred as a function, which the reader doesn't take
`},
	{"override", "Package['a'] { ensure => absent }\n", `1: UNKNOWN overrides Package's attributes, which the reader doesn't take
REFUSED f.pp:1: overrides Package's attributes, which the reader doesn't take
`},
	{"unknown function in a title", "package { sprintf('%s', $x): }\n", `1: UNKNOWN has a title that calls sprintf, a function the reader doesn't take
REFUSED f.pp:1: has a title that calls sprintf, a function the reader doesn't take
`},
	{"default body", "file { default: mode => '0644', owner => 'a'; '/a': ; '/b': owner => 'b' }\n", `1: file { 1:"/a": mode => "0644", owner => "a"; 1:"/b": owner => "b", mode => "0644" }
`},
	{"default body last", "file { '/a': ; default: mode => '0644' }\n", `1: file { 1:"/a": mode => "0644" }
`},
	{"default body refused", "file { default: mode +> '0644'; '/a': }\n", `1: file { 1:"/a": [refused 1: adds to mode with +>, which the reader doesn't take] }
REFUSED f.pp:1: adds to mode with +>, which the reader doesn't take
`},
	{"two default bodies", "file { default: mode => '0644'; default: owner => 'a'; '/a': }\n", `1: UNKNOWN has a second default: body
REFUSED f.pp:1: has a second default: body
`},
	{"nested definition", "class a {\n  class b { }\n  package { 'c': }\n}\n", `1: class a() {
  2: UNKNOWN defines a class inside a block; the reader takes definitions at the top of a file
  3: package { 3:"c": }
}
REFUSED f.pp:2: defines a class inside a block; the reader takes definitions at the top of a file
`},
	{"function and type definitions", "function a::b(String $x) >> String { $x }\ntype A::B = String\n",
		`1: UNKNOWN has the keyword function where a statement goes, which the reader doesn't take
2: UNKNOWN has the keyword type where a statement goes, which the reader doesn't take
REFUSED f.pp:1: has the keyword function where a statement goes, which the reader doesn't take
REFUSED f.pp:2: has the keyword type where a statement goes, which the reader doesn't take
`},
	{"unless with elsif", "unless $a { } elsif $b { }\n", `1: UNKNOWN has elsif after unless, which Puppet doesn't take
REFUSED f.pp:1: has elsif after unless, which Puppet doesn't take
`},
	{"destructuring", "[$a, $b] = [1, 2]\n", `1: UNKNOWN assigns to something other than a variable, which the reader doesn't take
REFUSED f.pp:1: assigns to something other than a variable, which the reader doesn't take
`},
	{"capture", "if $x =~ /(a)/ { $y = $1 }\n", `1: if ($x =~ /(a)/) {
  1: UNKNOWN reads $1, a regex match capture, which the reader doesn't take
}
REFUSED f.pp:1: reads $1, a regex match capture, which the reader doesn't take
`},
	{"capture in a string", "$a = \"v$1\"\n", `1: UNKNOWN interpolates something that reads $1, a regex match capture, which the reader doesn't take
REFUSED f.pp:1: interpolates something that reads $1, a regex match capture, which the reader doesn't take
`},
	{"slice", "$a = $b[1, 2]\n", `1: UNKNOWN slices $b, which the reader doesn't take
REFUSED f.pp:1: slices $b, which the reader doesn't take
`},
	{"lambda on a call", "$a = lookup('x') |$k| { 'd' }\n", `1: UNKNOWN passes a lambda, which the reader doesn't take
REFUSED f.pp:1: passes a lambda, which the reader doesn't take
`},
	{"selector beside an operator", "$a = $x == $y ? { default => 1 }\n", `1: UNKNOWN has a selector beside an operator; put the selector in parentheses
REFUSED f.pp:1: has a selector beside an operator; put the selector in parentheses
`},
	{"two statements on a line", "$a = 1 $b = 2\n", `1: UNKNOWN has $b after a statement on the same line
REFUSED f.pp:1: has $b after a statement on the same line
`},
	{"bare value", "Package['a']\n'x'\n", `1: UNKNOWN has a value where a statement goes
2: UNKNOWN has a value where a statement goes
REFUSED f.pp:1: has a value where a statement goes
REFUSED f.pp:2: has a value where a statement goes
`},
	{"node in a class", "class a { node b { } }\n", `1: class a() {
  1: UNKNOWN defines a node inside a block; the reader takes definitions at the top of a file
}
REFUSED f.pp:1: defines a node inside a block; the reader takes definitions at the top of a file
`},

	// Refused as a whole file: the reader can't tell where its statements
	// are.
	{"unclosed string", "package { 'a: }\n", "REFUSED f.pp:1: has a string with no closing quote\n"},
	{"unclosed brace", "class a {\n  package { 'b': }\n", "REFUSED f.pp:1: has no } to close the { on line 1\n"},
	{"stray brace", "package { 'a': }\n}\n", "REFUSED f.pp:2: has '}' with nothing open\n"},
	{"heredoc with no end", "$a = @(END)\n  text\n", "REFUSED f.pp:1: has a heredoc tagged \"END\" with no end\n"},
	{"unknown character", "$a = 1 ^ 2\n", "REFUSED f.pp:1: has the character \"^\", which the reader doesn't take outside a string\n"},
	{"bad number", "$a = 1.2.3\n", "REFUSED f.pp:1: has the number 1.2.3, which the reader can't read\n"},
	{"byte order mark", "\ufeffinclude a\n", "REFUSED f.pp:1: starts with a byte order mark\n"},
	{"invalid UTF-8", "$a = '\xff'\n", "REFUSED f.pp:1: isn't valid UTF-8\n"},
	{"NUL", "include a\n\x00\n", "REFUSED f.pp:2: has a NUL byte\n"},
	{"deep nesting", "$a = " + strings.Repeat("[", 100) + strings.Repeat("]", 100) + "\n", "REFUSED f.pp:1: nests deeper than 64\n"},
	{"deep interpolation", "$a = " + strings.Repeat(`"${`, 70) + strings.Repeat(`}"`, 70) + "\n", "REFUSED f.pp:1: nests interpolations deeper than 64\n"},

	// One case for each reason left, wherever it lands.
	{"qualified name ending in a digit", "$a = \"$net::1\"\n$b = $net::1\n", `1: UNKNOWN has $net:: and more in a string; write ${net}:: for the variable $net, or name the whole variable in ${}
2: UNKNOWN has $net::1, a name the reader doesn't take
REFUSED f.pp:1: has $net:: and more in a string; write ${net}:: for the variable $net, or name the whole variable in ${}
REFUSED f.pp:2: has $net::1, a name the reader doesn't take
`},
	{"capital after $ in a string", "$a = \"$Foo\"\n", `1: UNKNOWN has $ and a capital letter in a string, which isn't a variable Puppet takes; write \$ for a $
REFUSED f.pp:1: has $ and a capital letter in a string, which isn't a variable Puppet takes; write \$ for a $
`},
	{"splat without =>", "file { '/a': * $x }\n", `1: UNKNOWN expects '=>' after *, not $x
REFUSED f.pp:1: expects '=>' after *, not $x
`},
	{"heredoc then a backslash line break", "$a = [@(E), \"x\\\ny\"]\nE\n", `REFUSED f.pp:1: has a heredoc on a line a string carries on from
`},
	{"negative numbers", "class a (Integer $x = -1, $y = -2 + 0) { }\ncase $x { -1: { } }\n$y = $x ? { -1 => 'a', default => 'b' }\n", `1: class a(1:Integer $x = -1=-1) [refused 1: $y's default uses the operator +, which the reader doesn't take] {
}
2: case $x {
  2:-1=-1: {
  }
}
3: $y = ($x ? {-1=-1 => "a", default => "b"})
REFUSED f.pp:1: $y's default uses the operator +, which the reader doesn't take
`},
	{"bare node name", "node web01 { }\n", `1: UNKNOWN has a node name that isn't a quoted string without interpolation, a regex or default
REFUSED f.pp:1: has a node name that isn't a quoted string without interpolation, a regex or default
`},
	{"class names", "class aB { }\ndefine x::Y { }\nclass Foo { }\n", `1: UNKNOWN names a class aB, which isn't lowercase letters, digits and _ starting with a letter in each part, or is one Puppet reserves
2: UNKNOWN has the name x::Y, whose parts don't all start with the same case
3: UNKNOWN has Foo where the class's name goes
REFUSED f.pp:1: names a class aB, which isn't lowercase letters, digits and _ starting with a letter in each part, or is one Puppet reserves
REFUSED f.pp:2: has the name x::Y, whose parts don't all start with the same case
REFUSED f.pp:3: has Foo where the class's name goes
`},
	{"unknown starts where its statement does", "$a = [\n  sprintf('x'),\n]\n", `1: UNKNOWN calls sprintf, a function the reader doesn't take
REFUSED f.pp:2: calls sprintf, a function the reader doesn't take
`},
	{"heredoc in an interpolation", "$a = \"${ [@(E)\n] }\"\n", `REFUSED f.pp:1: has a heredoc inside an interpolation
`},
	{"unclosed block comment", "include a /* x\n", `REFUSED f.pp:1: has a /* comment with no */
`},
	{"heredoc then a block comment", "$a = @(E) /* x\n */\nE\n", `REFUSED f.pp:1: has a heredoc on a line a comment carries on from
`},
	{"unclosed interpolation", "$a = \"${x", `REFUSED f.pp:1: has a ${ with no } in a string
`},
	{"no variable name", "$a = $ \n", `REFUSED f.pp:1: has a $ with no variable name after it
`},
	{"regex past its line", "if $x =~ /a\n/ { }\n", `REFUSED f.pp:1: has a regex that runs past the end of its line
`},
	{"unclosed regex", "if $x =~ /abc", `REFUSED f.pp:1: has a regex with no closing /
`},
	{"heredoc with no )", "$a = @(E\n", `REFUSED f.pp:1: has a @( heredoc with no ) on its line
`},
	{"empty heredoc tag", "$a = @()\n", `REFUSED f.pp:1: has a heredoc whose tag "" the reader can't read
`},
	{"bad unicode escape", "$a = \"\\u{110000}\"\n", `1: UNKNOWN has a string with the escape "\\u", which Puppet doesn't define
REFUSED f.pp:1: has a string with the escape "\\u", which Puppet doesn't define
`},
	{"else alone", "else { }\n", `1: UNKNOWN has else with no if before it
REFUSED f.pp:1: has else with no if before it
`},
	{"bare word statement", "foo\n", `1: UNKNOWN has the bare word foo where a statement goes
REFUSED f.pp:1: has the bare word foo where a statement goes
`},
	{"underscore name in an interpolation", "$a = \"${_name}-${_x['k']}\"\n", `1: $a = "${$_name}-${$_x["k"]}"
`},
	{"underscore key in an interpolation", "$a = \"${a[_b]}\"\n", "REFUSED f.pp:1: has the character \"_\", which the reader doesn't take outside a string\n"},
	{"what an Unknown may set defaults for", "['a'].each |$t| { File { mode => '0644' } }\nnode default { lookup('classes', Array[String], 'unique').include }\n$c.each |$x| { include $x }\nUser <| |> { shell => '/bin/sh' }\nPackage <| |> -> Service['x']\n$x.each |$y| { Exec['a'] { timeout => 1 } }\nif $facts['os'] { $l.each |$q| { } }\n$m.each |$k| { $h[$k] { } }\n", `1: each ["a"] |$t| plain=false {
  1: File { mode => "0644" }
}
2: node default {
  2: include(lookup("classes", Array[String], "unique"))
}
3: each $c |$x| plain=true {
  3: include($x)
}
4: UNKNOWN collects resources with <| |>, which the reader doesn't take
5: UNKNOWN collects resources with <| |>, which the reader doesn't take
6: each $x |$y| plain=false {
  6: UNKNOWN overrides Exec's attributes, which the reader doesn't take
}
7: if $facts["os"] {
  7: each $l |$q| plain=true {
  }
}
8: each $m |$k| plain=true {
  8: UNKNOWN has a value where a statement goes
}
REFUSED f.pp:4: collects resources with <| |>, which the reader doesn't take
REFUSED f.pp:5: collects resources with <| |>, which the reader doesn't take
REFUSED f.pp:6: overrides Exec's attributes, which the reader doesn't take
REFUSED f.pp:8: has a value where a statement goes
`},
	{"unclosed parameter list", "class a ($x,", "REFUSED f.pp:1: has no ) to close a's parameters\n"},
	{"inherits a name Puppet doesn't take", "class a inherits bC { }\n", `1: UNKNOWN inherits bC, which the reader doesn't take
REFUSED f.pp:1: inherits bC, which the reader doesn't take
`},
	{"reserved class names", "class main { }\nclass a::init { }\n", `1: UNKNOWN names a class main, which isn't lowercase letters, digits and _ starting with a letter in each part, or is one Puppet reserves
2: UNKNOWN names a class a::init, which isn't lowercase letters, digits and _ starting with a letter in each part, or is one Puppet reserves
REFUSED f.pp:1: names a class main, which isn't lowercase letters, digits and _ starting with a letter in each part, or is one Puppet reserves
REFUSED f.pp:2: names a class a::init, which isn't lowercase letters, digits and _ starting with a letter in each part, or is one Puppet reserves
`},
	{"unclosed parameters", "class a ($x", `1: UNKNOWN expects ',' or ')' after a parameter, not the end of the file
REFUSED f.pp:1: expects ',' or ')' after a parameter, not the end of the file
`},
	{"two parameters without a comma", "class a ($x $y) { }\n", `1: class a() [refused 1: expects ',' or ')' after a parameter, not $y] {
}
REFUSED f.pp:1: expects ',' or ')' after a parameter, not $y
`},
	{"define that inherits", "define a inherits b { }\n", `1: UNKNOWN inherits b, which the reader doesn't take
REFUSED f.pp:1: inherits b, which the reader doesn't take
`},
	{"parameter type that isn't a type", "class a (String ? { default => 1 } $x) { }\n", `1: class a() [refused 1: has a parameter type that isn't a type] {
}
REFUSED f.pp:1: has a parameter type that isn't a type
`},
	{"rest parameter", "class a (*$rest) { }\n", `1: class a() [refused 1: has a parameter that captures the rest with *, which only functions and lambdas take] {
}
REFUSED f.pp:1: has a parameter that captures the rest with *, which only functions and lambdas take
`},
	{"string parameter", "class a ('x') { }\n", `1: class a() [refused 1: has a string where a parameter goes] {
}
REFUSED f.pp:1: has a string where a parameter goes
`},
	{"qualified parameter", "class a ($b::c) { }\n", `1: class a() [refused 1: has the parameter $b::c, which isn't a plain name] {
}
REFUSED f.pp:1: has the parameter $b::c, which isn't a plain name
`},
	{"node that inherits", "node 'a' inherits 'b' { }\n", `1: UNKNOWN has a node that inherits, which Puppet no longer takes
REFUSED f.pp:1: has a node that inherits, which Puppet no longer takes
`},
	{"include with nothing", "include()\ninclude\n", `1: UNKNOWN calls include with nothing to include
2: UNKNOWN calls include with nothing to include
REFUSED f.pp:1: calls include with nothing to include
REFUSED f.pp:2: calls include with nothing to include
`},
	{"include with a lambda", "include a |$x| { }\n", `1: UNKNOWN passes a lambda, which the reader doesn't take
REFUSED f.pp:1: passes a lambda, which the reader doesn't take
`},
	{"assign another scope", "$a::b = 1\n", `1: UNKNOWN assigns $a::b, a variable in another scope, which Puppet doesn't allow
REFUSED f.pp:1: assigns $a::b, a variable in another scope, which Puppet doesn't allow
`},
	{"assign a capture", "$1 = 2\n", `1: UNKNOWN assigns $1, a regex match capture
REFUSED f.pp:1: assigns $1, a regex match capture
`},
	{"chained assignment", "$a = $b = 1\n", `1: UNKNOWN chains assignments, which the reader doesn't take
REFUSED f.pp:1: chains assignments, which the reader doesn't take
`},
	{"virtual in a chain", "Package['a'] -> @package { 'b': }\n", `1: UNKNOWN declares a virtual or exported resource, which the reader doesn't take
REFUSED f.pp:1: declares a virtual or exported resource, which the reader doesn't take
`},
	{"no title", "package { }\n", `1: UNKNOWN declares package with no title
REFUSED f.pp:1: declares package with no title
`},
	{"unclosed attributes", "package { 'a': ensure => x,", `REFUSED f.pp:1: has no } to close a resource's attributes
`},
	{"string as attribute name", "package { 'a': 'x' => 1 }\n", `1: UNKNOWN has a string where an attribute's name goes
REFUSED f.pp:1: has a string where an attribute's name goes
`},
	{"no => after attribute", "package { 'a': ensure present }\n", `1: UNKNOWN expects '=>' after ensure, not present
REFUSED f.pp:1: expects '=>' after ensure, not present
`},
	{"two values", "package { 'a': ensure => x y, b => 1 }\n", `1: package { 1:"a": b => 1=1 [refused 1: ensure has y after its value] }
REFUSED f.pp:1: ensure has y after its value
`},
	{"empty access", "$a = $b[]\n", `1: UNKNOWN has [] with nothing in it
REFUSED f.pp:1: has [] with nothing in it
`},
	{"access on a string", "$a = 'x'[0]\n", `1: UNKNOWN reads [] from something other than a variable or a type
REFUSED f.pp:1: reads [] from something other than a variable or a type
`},
	{"selector on a selector", "$a = $x ? { default => 1 } ? { default => 2 }\n", `1: UNKNOWN has a selector on a selector; put the first in parentheses
REFUSED f.pp:1: has a selector on a selector; put the first in parentheses
`},
	{"selector with no cases", "$a = $x ? { }\n", `1: UNKNOWN has a selector with no cases
REFUSED f.pp:1: has a selector with no cases
`},
	{"keyword as a value", "$a = if\n", `1: UNKNOWN has the keyword if where a value goes
REFUSED f.pp:1: has the keyword if where a value goes
`},
	{"lookup without parentheses", "$a = lookup 'x'\n", `1: UNKNOWN calls lookup without parentheses, which the reader doesn't take in a value
REFUSED f.pp:1: calls lookup without parentheses, which the reader doesn't take in a value
`},
	{"splat value", "$a = *$b\n", `1: UNKNOWN splats with *, which the reader doesn't take
REFUSED f.pp:1: splats with *, which the reader doesn't take
`},
	{"punctuation as a value", "$a = )\n", `1: UNKNOWN has ')' where a value goes
REFUSED f.pp:1: has ')' where a value goes
`},
	{"case without a brace", "case $x 'a' { }\n", `1: UNKNOWN expects '{', not a string
REFUSED f.pp:1: expects '{', not a string
`},
	{"unreadable numbers", "$a = 08\n$b = 0x\n", `1: UNKNOWN has the number 08, which the reader can't read
2: UNKNOWN has the number 0x, which the reader can't read
REFUSED f.pp:1: has the number 08, which the reader can't read
REFUSED f.pp:2: has the number 0x, which the reader can't read
`},
	{"empty interpolation", "$a = \"${}\"\n", `1: UNKNOWN has an empty ${} in a string
REFUSED f.pp:1: has an empty ${} in a string
`},
	{"interpolated node name", "node \"a$x\" { }\n", `1: UNKNOWN has a node name that isn't a quoted string without interpolation, a regex or default
REFUSED f.pp:1: has a node name that isn't a quoted string without interpolation, a regex or default
`},
	{"type called as a function", "$a = Integer('3')\n", `1: UNKNOWN calls Integer as a function, which the reader doesn't take
REFUSED f.pp:1: calls Integer as a function, which the reader doesn't take
`},
}

func TestRead(t *testing.T) {
	for _, c := range readCases {
		t.Run(c.name, func(t *testing.T) {
			got := dump(Read("f.pp", c.src))
			if got != c.want {
				t.Errorf("read:\n%s\ngot:\n%s\nwant:\n%s", c.src, got, c.want)
			}
		})
	}
}

// unicodeEscape reads the escapes Puppet defines, and nothing past
// maxEscape bytes, which is all str gives it.
func TestUnicodeEscape(t *testing.T) {
	for _, c := range []struct {
		s    string
		r    rune
		size int
	}{
		{`\u00e9`, 'é', 6}, {`\u00E9x`, 'é', 6}, {`\u{1F600}`, '😀', 9}, {`\u{10FFFF}`, 0x10ffff, 10},
		{`\u{e9}`, 'é', 6}, {`\u{110000}`, 0, 0}, {`\u{d800}`, 0, 0}, {`\u{}`, 0, 0}, {`\u{1F600`, 0, 0},
		{`\u00g9`, 0, 0}, {`\u00`, 0, 0}, {`\u{1F6000000}`[:maxEscape], 0, 0},
	} {
		if r, size := unicodeEscape(c.s); r != c.r || size != c.size {
			t.Errorf("%q: got %q %d, want %q %d", c.s, r, size, c.r, c.size)
		}
	}
}

// A file of many tokens is refused whole, before the reader keeps a
// statement for each.
func TestReadTooManyTokens(t *testing.T) {
	f := Read("f.pp", strings.Repeat("a\n", maxTokens+1))
	if got, want := dump(f), "REFUSED f.pp:100001: has more than 100000 tokens\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestReadTooManyStatements(t *testing.T) {
	f := Read("f.pp", strings.Repeat("a\n", maxStmts+1))
	if got, want := dump(f), "REFUSED f.pp:20001: has more than 20000 statements\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestReadTooLarge(t *testing.T) {
	f := Read("big.pp", strings.Repeat("#", maxSize+1))
	if got, want := dump(f), "REFUSED big.pp:1: is larger than 1048576 bytes\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// Past maxRefusals, the rest are counted on one more line.
func TestReadManyRefusals(t *testing.T) {
	f := Read("f.pp", strings.Repeat("notice 'x'\n", maxRefusals+5))
	if len(f.Refused) != maxRefusals+1 || len(f.Stmts) != maxRefusals+5 {
		t.Fatalf("got %d refusals and %d statements", len(f.Refused), len(f.Stmts))
	}
	if got, want := f.Refused[maxRefusals].String(), "f.pp:101: has 5 more things the reader doesn't take"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// TestPlain checks which statements the reader skips it says are plain,
// unable to declare, override, collect, realize or relate a resource.
func TestPlain(t *testing.T) {
	for _, c := range []struct {
		src   string
		plain bool
	}{
		{"$classes.each |$c| { include $c }\n", true},
		{"if versioncmp($facts['puppetversion'], '7') > 0 { $x.each |$y| { include $y } }\n", true},
		{"$h.each |$k, $v| { if $v == 'x' { include $k } else { contain $k } }\n", true},
		{"['b'].each |$p| { Package[$p] -> Package['a'] }\n", false},
		{"['b'].each |$p| { Package[$p] ~> Service['s'] }\n", false},
		{"$l.each |$p| { exec { $p: notify => Service['s'] } }\n", false},
		{"$l.each |$p| { notify { $p: } }\n", false},
		{"$l.each |$c| { class { $c: ver => 'x' } }\n", false},
		{"$l.each |$t| { File { mode => '0644' } }\n", false},
		{"Service <<| |>> ~> Package['b']\n", false},
		{"User <| |>\n", false},
		{"create_resources('class', $h)\n", false},
		{"ensure_resource('class', 'x', {})\n", false},
		{"ensure_packages(['git'])\n", false},
		{"realize(User['a'])\n", false},
		{"$l.each |$x| { @user { $x: } }\n", false},
		{"lookup('x', Stdlib::Absolutepath)\n", false},
		{"$l.each |$x| { Resource['file', $x] { mode => '0644' } }\n", false},
		{"mymod::setup('x')\n", false},
		{"stdlib::ensure_packages(['a'])\n", false},
		{"call('create_resources', 'class', $h)\n", false},
		{"noop()\n", false},
		{"$h.create_resources_wrapper\n", false},
		{"$l.each |$c| { mymod::declare($c) }\n", false},
		{"$l.each |$c| { mymod::declare $c }\n", false},
		{"$x = \"${create_resources('class', $h)}\"\n", false},
		{"$x = @(EOT)\n  ${create_resources('class', $h)}\n  | EOT\n", false},
		{"Array[String] { a => 1 }\n", false},
		{"$l.each |$c| { tag($c) }\n", false},
		{"lookup('x', Hash, {'strategy' => 'deep'}).each |$k, $v| { include $k }\n", true},
		{"$x = \"${upcase($y)}-${facts['os']['family']}\"\n", true},
		{"notice('x')\n", true},
		{"$l.each |$c| { if defined(Class[$c]) { include $c } }\n", false},
		{"$l.each |$c| { $h = { 'a' => $c } }\n", false},
	} {
		f := Read("f.pp", c.src)
		if len(f.Stmts) != 1 || f.Stmts[0].Kind != Unknown && f.Stmts[0].Kind != Each {
			t.Errorf("%q: read %s", c.src, dump(f))
			continue
		}
		if f.Stmts[0].Plain != c.plain {
			t.Errorf("%q: plain %v, want %v", c.src, f.Stmts[0].Plain, c.plain)
		}
	}
}

// A literal hash key written twice refuses the file, as Puppet does; keys
// that differ in case, that interpolate or that sit in parentheses never
// count as the same.
func TestReadDuplicateKey(t *testing.T) {
	for src, refused := range map[string]bool{
		"$h = {'d' => 1, d => 2}":             true,
		"$h = {1 => 'a', 0x1 => 'b'}":         true,
		"$h = {'d' => 1, 'D' => 2}":           false,
		"$h = {\"${x}\" => 1, \"${x}\" => 2}": false,
		"$h = {'a' => 1, 'b' => {'a' => 2}}":  false,
		"$h = {('a') => 1, 'a' => 2}":         false,
		"$h = {(1) => 1, (1) => 2}":           false,
		"$h = {'a' => 1, 'a'}":                false,
	} {
		f := Read("f.pp", src)
		if got := strings.Contains(dump(f), "more than once in a hash"); got != refused {
			t.Errorf("%s: %s", src, dump(f))
		}
	}
}

// Keys of every literal kind compare as OpenVox 9.5.0 compares them, each
// case as puppet parser validate took or refused it.
func TestReadDuplicateKeyKinds(t *testing.T) {
	for _, c := range []struct {
		src     string
		refused bool
	}{
		{"$h = {1.0 => 1, 1.0 => 2}", true},
		{"$h = {1.0 => 1, 1e0 => 2}", true},
		{"$h = {1.5 => 1, 1.50 => 2}", true},
		{"$h = {1 => 1, 1.0 => 2}", false},
		{"$h = {0.1 => 1, 1e-1 => 2}", true},
		{"$h = {true => 1, true => 2}", true},
		{"$h = {true => 1, false => 2}", false},
		{"$h = {true => 1, 'true' => 2}", false},
		{"$h = {undef => 1, undef => 2}", true},
		{"$h = {default => 1, default => 2}", true},
		{"$h = {/a/ => 1, /a/ => 2}", true},
		{"$h = {/a/ => 1, /b/ => 2}", false},
		{"$h = {/a/ => 1, 'a' => 2}", false},
		{"$h = {String => 1, String => 2}", true},
		{"$h = {String => 1, 'string' => 2}", true},
		{"$h = {String => 1, 'String' => 2}", false},
		{"$h = {String => 1, string => 2}", true},
		{"$h = {String => 1, Integer => 2}", false},
		{"$h = {Foo::Bar => 1, 'foo::bar' => 2}", true},
		{"$h = {[1] => 1, [1] => 2}", true},
		{"$h = {[1] => 1, [2] => 2}", false},
		{"$h = {[1] => 1, ['1'] => 2}", false},
		{"$h = {['a', 1] => 1, [a, 1] => 2}", true},
		{"$h = {[] => 1, [] => 2}", true},
		{"$h = {{a => 1} => 1, {a => 1} => 2}", true},
		{"$h = {{a => 1} => 1, {'a' => 1} => 2}", true},
		{"$h = {{a => 1, b => 2} => 1, {b => 2, a => 1} => 2}", true},
		{"$h = {{} => 1, {} => 2}", true},
		{"$h = {[1.0] => 1, [1e0] => 2}", true},
		{"$h = {-1.0 => 1, -1e0 => 2}", true},
		{"$h = {0.0 => 1, 0.0 => 2}", true},
		{"$h = {0.0 => 1, -0.0 => 2}", true},
		{"$h = {[0.0] => 1, [-0.0] => 2}", true},
		{"$h = {Array[String] => 1, Array[String] => 2}", true},
		{"$h = {Array[String] => 1, Hash[String] => 2}", true},
		{"$h = {Array[String] => 1, ['string'] => 2}", true},
		{"$h = {File['/x'] => 1, ['/x'] => 2}", true},
		{"$h = {Array[String] => 1, Array => 2}", false},
		{"$h = {File[['/a', '/b']] => 1, File[['/a', '/b']] => 2}", false},
		{"$h = {File[['/a', '/b']] => 1, [['/a', '/b']] => 2}", false},
		{"$h = {Array[[1]] => 1, [[1]] => 2}", false},
		{"$h = {Array[[]] => 1, Array[[]] => 2}", false},
		{"$h = {Array[[1], 2] => 1, [[1], 2] => 2}", true},
		{"$h = {'1' => 1, 1 => 2}", false},
		{"$h = {[1] => 1, [1.0] => 2}", false},
		{"$h = {$x[a] => 1, $x[a] => 2}", true},
		{"$h = {$x[a] => 1, $y[a] => 2}", true},
		{"$h = {$x[a] => 1, [a] => 2}", true},
		{"$h = {$x[a] => 1, File[a] => 2}", true},
		{"$h = {$x[a][b] => 1, [b] => 2}", true},
		{"$h = {$x[a] => 1, $x[b] => 2}", false},
		{"$h = {$x[a] => 1, a => 2}", false},
		{"$h = {$x => 1, $x => 2}", false},
		{"$h = {$x[[1]] => 1, $x[[1]] => 2}", false},
	} {
		f := Read("f.pp", c.src)
		if got := strings.Contains(dump(f), "more than once in a hash"); got != c.refused {
			t.Errorf("%s: %s", c.src, dump(f))
		}
	}
}

// A key written twice refuses the file wherever the hash sits, in a
// statement the reader refuses too, as OpenVox 9.5.0 refuses each of these;
// a selector isn't a hash, and OpenVox takes its cases twice. Each case
// is as puppet parser validate took or refused it.
func TestReadDuplicateKeyAnywhere(t *testing.T) {
	for _, c := range []struct {
		src     string
		refused bool
	}{
		{"notice({a => 1, a => 2})", true},
		{"$m = merge({a => 1, a => 2}, {})", true},
		{"$s = inline_epp('x', {a => 1, a => 2})", true},
		{"[1].each |$i| { $h = {a => 1, a => 2} }", true},
		{"$y = [1].map |$i| { {a => 1, a => 2} }", true},
		{"function f() { $h = {a => 1, a => 2} }", true},
		{"type T = Struct[{a => String, a => Integer}]", true},
		{"file { '/a': * => {mode => '1', mode => '2'} }", true},
		{"File <| |> { content => {a => 1, a => 2} }", true},
		{"$h = {} + {a => 1, a => 2}", true},
		{"notice({a => {b => 1, b => 2}})", true},
		{"notice({a => $x.foo, a => 2})", true},
		{"notice({$x.foo => 1, a => 2, a => 3})", true},
		{"notice({$x.foo => 1, $x.foo => 2})", false},
		{"notice({a => 1, b => 2}, {a => 1})", false},
		{"$s = $x ? {a => 1, a => 2}", false},
		{"[1].each |$i| { notice($i) }", false},
		// A lambda's |$k, $v| is skipped with its block, not stopped at.
		{"$h = { b => 0, a => $x.map |$k, $v| { 1 }, b => 1 }", true},
		{"$h = { b => 0, a => $x.map |$k, $v = [1, 2]| { 1 }, b => 1 }", true},
		{"$h = { b => 0, a => $x.map || { 1 }, b => 1 }", true},
		{"$h = { b => 0, a => $x.map |$k, $v| { 1 }, c => 1 }", false},
		{"$h = { b => 0, a => $x.map |$k, $v| { {b => 1} }, c => 1 }", false},
		{"$h = { a => $x.map |$k, $v| { 1 }, b => 1, b => 2 }", true},
		// A lambda in a parameter's default nests its |$q, $r| inside.
		{"$h = { b => 0, a => $x.map |$k = $y.map |$q, $r| { 1 }, $v| { 1 }, b => 1 }", true},
		{"$h = { b => 0, a => $x.map |$k = $y.map || { 1 }, $v| { 1 }, b => 1 }", true},
		{"$h = { b => 0, a => $x.map |$k, $v| >> Integer { 1 }, b => 1 }", true},
		{"$h = { b => 0, a => $x.map |$k = $y.map |$q, $r| { 1 }, $v| { 1 }, c => 1 }", false},
		{"$h = { b => 0, a => $x.map |$k = $y.map |$q, $r| { {b => 1} }, $v| { 1 }, c => 1 }", false},
		// A value it can't read is skipped whole, so pairs inside it never
		// count as the hash's own.
		{"$h = { ensure => present, port => $ssl ? { true => String($p), ensure => 80 } }", false},
		{"$h = { default => 1, c => $x ? { a => foo(1), default => 2 } }", false},
		{"$h = { b => 1, c => $x ? { a => $y.upcase, b => 2 } }", false},
		{"$h = { c => $x ? { a => foo(1), b => 1, b => 2 } }", false},
		{"foo::bar { \"x\": opts => { a => 1, b => $x ? { c => foo(), a => 2 } } }", false},
		{"file { \"/a\": * => { mode => \"1\", owner => $x ? { a => $y.foo, mode => \"2\" } } }", false},
		{"$h = { b => 1, c => [foo(1), b => 2] }", false},
		{"$h = { b => 1, c => lookup(foo(1), b => 2) }", false},
		{"$h = { a => 1, b => Foo[bar(1), a => 2] }", false},
		{"$h = { x => 0, a => [ $y ? { 1 => foo(), x => 1 } ] }", false},
		{"$h = { a => 1, b => [\"${foo(1)}\", a => 2] }", false},
		{"$h = { a => 1, b => [$y + 1, a => 2] }", false},
		{"$h = { a => 1, b => [$y[1, 2], a => 2] }", false},
		{"$h = { a => 1, b => [*$y, a => 2] }", false},
		{"notice({ a => 1, b => [if true { 1 } else { 2 }, a => 2] })", false},
		{"$h = { a => 1, $x ? { b => foo(1), c => 2, a => 3 } => 4 }", false},
		{"$h = { a => 1, b => [@(EOT), a => 2] }\n  x\n  | EOT", false},
	} {
		f := Read("f.pp", c.src)
		if got := strings.Contains(dump(f), "more than once in a hash"); got != c.refused {
			t.Errorf("%s: %s", c.src, dump(f))
		}
	}
}

// A key nested deep stays as long as its text, give or take a few bytes a
// level: OpenVox takes {[[[...1...]]] => 1} 40 deep and a hash key 16 deep.
func TestReadDuplicateKeyNested(t *testing.T) {
	for _, src := range []string{
		"$h = {" + strings.Repeat("[", 40) + "1" + strings.Repeat("]", 40) + " => 1}",
		"$h = {" + strings.Repeat("{", 16) + "1 => 1" + strings.Repeat("} => 1", 15) + "} => 1}",
	} {
		f := Read("f.pp", src)
		if strings.Contains(dump(f), "REFUSED") {
			t.Fatalf("%s: %s", src, dump(f))
		}
		k, ok := literalKey(f.Stmts[0].Value.Keys[0])
		if !ok || len(k) > 20*len(src) {
			t.Errorf("%d-byte key for %d bytes of manifest", len(k), len(src))
		}
	}
}

// An attribute the reader doesn't take runs code when its value calls a
// function that isn't pure, or include, contain or require, which may
// declare classes, as a template does.
func TestRefusalRuns(t *testing.T) {
	f := Read("f.pp", "file { '/a':\n  content => inline_template('x'),\n  mode +> 'x',\n  owner => split('a', 'b'),\n  group => include('y'),\n  backup => \"${inline_epp('z')}\",\n}\n")
	got := map[string]bool{}
	for _, r := range f.Stmts[0].Bodies[0].Refused {
		got[strings.Fields(r.Why)[0]] = r.Runs
	}
	want := map[string]bool{"content": true, "adds": false, "owner": false, "group": true, "backup": true}
	if !maps.Equal(got, want) {
		t.Errorf("runs %v, want %v", got, want)
	}
}

// So does a parameter's default, and a statement, the same way.
func TestRefusalRunsParams(t *testing.T) {
	f := Read("f.pp", "class a ($x = m::f(), $y = split('a', 'b'), $v = hiera_include('c')) {\n  $z = m::g()\n  $w = split('a', 'b')\n}\n")
	var got []bool
	for _, r := range f.Stmts[0].Refused {
		got = append(got, r.Runs)
	}
	for _, r := range f.Refused[len(f.Stmts[0].Refused):] {
		got = append(got, r.Runs)
	}
	if want := []bool{true, false, true, true, false}; !slices.Equal(got, want) {
		t.Errorf("runs %v, want %v", got, want)
	}
}

// Reserved words OpenVox 9.5.0 takes as bare hash keys read as text; the
// others it refuses, and so does the reader. Each case is as puppet parser
// validate took it.
func TestReadKeywordKeys(t *testing.T) {
	for _, c := range []struct {
		src string
		ok  bool
	}{
		{"$h = {type => 1}", true},
		{"$h = {function => 1}", true},
		{"$h = {plan => 1}", true},
		{"$h = {site => 1}", true},
		{"$h = {unit => 1}", true},
		{"$h = {environment => 1}", true},
		{"$h = {regexp => 1}", true},
		{"$h = {component => 1}", true},
		{"$h = {import => 1}", true},
		{"$h = {application => 1}", true},
		{"$h = {consumes => 1}", true},
		{"$h = {produces => 1}", true},
		{"$h = {attr => 1}", false},
		{"$h = {private => 1}", false},
		{"$h = {and => 1}", false},
		{"$h = {or => 1}", false},
		{"$h = {in => 1}", false},
		{"$h = {if => 1}", false},
		{"$h = {else => 1}", false},
		{"$h = {elsif => 1}", false},
		{"$h = {unless => 1}", false},
		{"$h = {case => 1}", false},
		{"$h = {class => 1}", false},
		{"$h = {define => 1}", false},
		{"$h = {node => 1}", false},
		{"$h = {inherits => 1}", false},
		{"$h = {default => 1}", true},
		{"$h = {undef => 1}", true},
		{"$h = {true => 1}", true},
		{"$h = {false => 1}", true},
		{"$h = {type => 1, type => 2}", false},
		{"$h = {type => 1, 'type' => 2}", false},
		{"$h = {site => 1, plan => 2}", true},
	} {
		f := Read("f.pp", c.src)
		if got := !strings.Contains(dump(f), "REFUSED"); got != c.ok {
			t.Errorf("%s: %s", c.src, dump(f))
		}
	}
}
