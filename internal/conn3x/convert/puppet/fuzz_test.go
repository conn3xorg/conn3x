// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// FuzzConvertClass checks what must hold for any class a: converting it
// returns, never panics, and puts each resource of a catalog Puppet takes
// in the order once. The seeds are the fixtures, renamed to a, and the
// cases' shapes, file resources among them, which read a's files/; go
// test -fuzz FuzzConvertClass looks further.
func FuzzConvertClass(f *testing.F) {
	for _, dir := range []string{"testdata/order/modules/order/manifests", "testdata/class/modules/web/manifests", "testdata/jobs/modules/jobs/manifests"} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			f.Fatal(err)
		}
		for _, e := range entries {
			b, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				f.Fatal(err)
			}
			src := strings.NewReplacer("order::", "a::", "jobs::", "a::", "modules/jobs/", "modules/a/", "class web ", "class a ", "web::", "a::").Replace(string(b))
			f.Add(strings.Replace(src, "class a::"+strings.TrimSuffix(e.Name(), ".pp")+" ", "class a ", 1))
		}
	}
	for _, s := range []string{
		"class a { contain a }\n",
		"class a { require a\n  package { 'x': } -> package { 'y': } <- Package['x'] }\n",
		"class a ($p = 'x', $db_password = 's3cret') {\n  if $p == 'X' { package { $p: ensure => latest } } else { fail('no') }\n  service { \"s-${db_password}\": }\n  a::d { [$p, 'z']: v => $p }\n}\n",
		"class a { $l = [1, 2]\n  case $l[-1] { 2, String: { package { 'two': } } default: { } } }\n",
		"class a {\n  file { '/srv/a': ensure => directory, mode => '0750' }\n  file { '/srv/a/f': content => \"hi\\n\", mode => '0600', validate_cmd => '/bin/check %' }\n  file { '/srv/a/m': source => 'puppet:///modules/a/motd' }\n}\n",
		"class a {\n  file { 'l': path => '/etc/l', ensure => link, target => '/etc/motd' }\n  file { '/etc/old': ensure => absent }\n  file { '/srv/b/x': source => 'puppet:///modules/a/sub/t', owner => 'app' }\n}\n",
		"class a {\n  cron { ['c.1', 'c-1']: command => '/x %', minute => [0, '*/5'], special => 'daily', user => 'app' }\n  host { 'h': ip => '::1', host_aliases => ['a', 'b'], comment => '' }\n}\n",
		"class a {\n  file { '/k': source => 'puppet:///modules/a/motd' }\n  yumrepo { 'r': baseurl => 'https://r/?token=x', gpgkey => 'file:///k', priority => '5', enabled => true }\n  apt::source { 'r': location => 'https://d', release => 'x', repos => ['main', 'c'], key => { name => 'k', content => 'k' } }\n}\n",
		"class a {\n  vcsrepo { '/srv/x': provider => git, ensure => latest, source => 'git@h:r.git', revision => 'v1', depth => '1', identity => '/k', submodules => false } -> Apt::Source['x']\n  apt::source { 'x': }\n}\n",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, src string) {
		dir := t.TempDir()
		for name, s := range map[string]string{"manifests/init.pp": src, "manifests/d.pp": "define a::d ($v = 'v') { package { \"d-${title}\": ensure => $v } }\n", "files/motd": "hi\n", "files/sub/t": "a\tb\r\n"} {
			p := filepath.Join(dir, "modules", "a", filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		c, err := compileClass(dir, "a")
		if err != nil {
			return
		}
		defer c.root.Close()
		if c.failed == "" && len(c.sorted) != len(c.resources) {
			t.Fatalf("sorted %d of %d resources", len(c.sorted), len(c.resources))
		}
		c.write("a")
	})
}
