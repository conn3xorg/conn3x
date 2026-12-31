// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// FuzzConvertClass checks what must hold for any class a: converting it
// returns, never panics, and puts each resource of a catalog Puppet takes
// in the order once, and writes a handler for each one a step notifies.
// The seeds are the fixtures, renamed to a, and the cases' shapes, file,
// user and group resources among them, which read a's files/, lookups of
// a's Hiera data, some set per host, and EPP and ERB templates, the
// template after a ---epp line, which is a/t.epp and a/t.erb both; go
// test -fuzz FuzzConvertClass looks further.
var notified = regexp.MustCompile(`handler\.(\w+)`)

func FuzzConvertClass(f *testing.F) {
	for _, dir := range []string{"testdata/order/modules/order/manifests", "testdata/class/modules/web/manifests", "testdata/jobs/modules/jobs/manifests", "testdata/users/modules/users/manifests", "testdata/dupes/modules/dupes/manifests", "testdata/refresh/modules/refresh/manifests", "testdata/defaults/modules/defaults/manifests", "testdata/defaults/modules/inh/manifests"} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			f.Fatal(err)
		}
		for _, e := range entries {
			b, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				f.Fatal(err)
			}
			src := strings.NewReplacer("order::", "a::", "jobs::", "a::", "users::", "a::", "dupes::", "a::", "refresh::", "a::", "defaults::", "a::", "inh::", "a::", "modules/jobs/", "modules/a/", "class web ", "class a ", "web::", "a::").Replace(string(b))
			f.Add(strings.Replace(src, "class a::"+strings.TrimSuffix(e.Name(), ".pp")+" ", "class a ", 1))
		}
	}
	for _, s := range []string{
		"class a { contain a }\n",
		"class a { require a\n  package { 'x': } -> package { 'y': } <- Package['x'] }\n",
		"class a ($p = 'x', $db_password = 's3cret') {\n  if $p == 'X' { package { $p: ensure => latest } } else { fail('no') }\n  service { \"s-${db_password}\": }\n  a::d { [$p, 'z']: v => $p }\n}\n",
		"class a { $l = [1, 2]\n  case $l[-1] { 2, String: { package { 'two': } } default: { } } }\n",
		"class a {\n  file { '/srv/a': ensure => directory, mode => '0750' }\n  file { '/srv/a/f': content => \"hi\\n\", mode => '0600', validate_cmd => '/bin/check %' }\n  file { '/srv/a/m': source => 'puppet:///modules/a/motd' }\n}\n",
		"class a ($pw = 'x') {\n  group { 'app': gid => '990', system => true }\n  user { 'app': uid => 990, gid => 'app', groups => ['web', 'app'], membership => inclusive, password => $pw, managehome => true, home => '/srv/app' }\n  file { '/srv/app/f': owner => 'app', group => 'app', content => 'x' }\n}\n",
		"class a {\n  user { 'u': ensure => absent, groups => 'g' }\n  group { 'g': members => ['u'] }\n}\n",
		"class a {\n  file { '/x': content => 'x' } ~> exec { 'e': command => '/bin/e', refreshonly => true, unless => '/bin/u' }\n  service { 's': restart => 'systemctl reload s', subscribe => [File['/x'], A::D['i']] }\n  a::d { 'i': } ~> service { 't': ensure => running } -> package { 'p': }\n}\n",
		"class a {\n  file { 'l': path => '/etc/l', ensure => link, target => '/etc/motd' }\n  file { '/etc/old': ensure => absent }\n  file { '/srv/b/x': source => 'puppet:///modules/a/sub/t', owner => 'app' }\n}\n",
		"class a {\n  cron { ['c.1', 'c-1']: command => '/x %', minute => [0, '*/5'], special => 'daily', user => 'app' }\n  host { 'h': ip => '::1', host_aliases => ['a', 'b'], comment => '' }\n}\n",
		"class a {\n  file { '/k': source => 'puppet:///modules/a/motd' }\n  yumrepo { 'r': baseurl => 'https://r/?token=x', gpgkey => 'file:///k', priority => '5', enabled => true }\n  apt::source { 'r': location => 'https://d', release => 'x', repos => ['main', 'c'], key => { name => 'k', content => 'k' } }\n}\n",
		"class a ($p = 'd', $q = 'e', String $r) {\n  file { '/srv/p': content => $p, mode => $q }\n  package { lookup('a::l'): ensure => $r }\n}\n",
		"class a ($q = 'e') {\n  $x = lookup('a::q', String, 'first', 'z')\n  file { '/srv/q': content => $x, ensure => $q }\n  class { 'a::b': }\n  if $q == 'q1' { package { \"${q}\": } }\n}\n",
		"class a {\n  service { 's': ensure => lookup('a::p', undef, undef, 'running'), enable => lookup('a::q') }\n  a::d { 'i': v => lookup('a::p') }\n}\n",
		"class a {\n  vcsrepo { '/srv/x': provider => git, ensure => latest, source => 'git@h:r.git', revision => 'v1', depth => '1', identity => '/k', submodules => false } -> Apt::Source['x']\n  apt::source { 'x': }\n}\n",
		"class a ($p = 'x') {\n  file { '/srv/t': content => epp('a/t.epp', { 'v' => $p, 'l' => ['x', 1] }), mode => '0600' }\n}\n" +
			"---epp\n<%- | $v, $l = [] | -%>\n<%= $v %> <%= $a::p %>\n<% $l.each |$i| { -%>\n<%= $i %>\n<% } -%>\n<% if $l[0] == 'X' { %>y<% } elsif $v { %>z<% } %>\n",
		"class a {\n  file { '/srv/t': content => epp('a/t.epp', { 'v' => 'x', 'l' => [] }) }\n}\n---epp\n<%- | Integer $v, Array[String] $l = epp('a/t.epp') | -%>\n<% if true { %><% } %>",
		"class a {\n  $t = epp('a/t.epp')\n  file { ['/srv/t', '/srv/u']: content => $t }\n  a::d { 'i': v => $t }\n}\n---epp\n  <%# c -%>\n<%- if true { -%>  a<%%b%%>\n<% } %>",
		"class a ($p = 'x') {\n  $l = ['x', 1]\n  $h = { 'k' => '', 'n' => 0 }\n  file { '/srv/t': content => template('a/t.erb'), mode => '0600' }\n}\n" +
			"---epp\n<%= @p %> <%= scope['a::p'] %> <%= scope.lookupvar('p') %>\n<% @l.each do |i| -%>\n<%= i %>\n<% end -%>\n<% if @h['k'] -%>y<% elsif @h[\"n\"] == 0 %>z<% else %>w<% end %>\n",
		"class a {\n  $nothing = undef\n  file { '/srv/t': content => template('a/t.erb') }\n  file { '/srv/u': content => epp('a/t.epp') }\n}\n---epp\n  <%- unless @nothing -%>\n<%% a %%> <%# c -%>\n<% end %><%= @nothing -%>\n",
		"class a ($db_password = 'x') {\n  file { '/srv/t': content => template('a/t.erb', 'a/t.erb') }\n  file { '/srv/u': content => template('a/t.erb') }\n}\n---epp\n<%= @db_password %><%= scope.function_upcase(['x']) %><%= @p.upcase %>",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, src string) {
		dir := t.TempDir()
		src, tmpl, _ := strings.Cut(src, "\n---epp\n")
		for name, s := range map[string]string{"manifests/init.pp": src, "templates/t.epp": tmpl, "templates/t.erb": tmpl, "manifests/d.pp": "define a::d ($v = 'v') { package { \"d-${title}\": ensure => $v } }\n", "files/motd": "hi\n", "files/sub/t": "a\tb\r\n",
			"hiera.yaml": lookupHiera, "data/common.yaml": "a::l: [x, y]\na::r: latest\n", "data/nodes/web1.yaml": "a::p: web1\na::q: q1\na::r: present\n"} {
			p := filepath.Join(dir, "modules", "a", filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		c, err := compileClass(dir, "a", "", nil)
		if err != nil {
			return
		}
		defer c.root.Close()
		if c.failed == "" && len(c.sorted) != len(c.resources) {
			t.Fatalf("sorted %d of %d resources", len(c.sorted), len(c.resources))
		}
		c.write("a")
		for _, m := range notified.FindAllSubmatch(c.res.HCL, -1) {
			if !strings.Contains(string(c.res.HCL), "handler \""+string(m[1])+"\" {") {
				t.Fatalf("a step notifies %s, which isn't written:\n%s", m[1], c.res.HCL)
			}
		}
		// A value Hiera sets per host is read at plan time, never shown.
		shown := string(c.res.HCL)
		for _, b := range c.res.Files {
			shown += string(b)
		}
		for _, is := range append(c.res.Review, c.res.Notes...) {
			shown += is.Task + is.Reason
		}
		if strings.Contains(shown, hostPrefix) {
			t.Fatalf("a stand-in for a host read is shown:\n%s", shown)
		}
	})
}
