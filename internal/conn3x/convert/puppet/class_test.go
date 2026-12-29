// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// TestConvertClass converts testdata/class's web class, which has
// packages and services in each form that converts and several that
// don't, and compares the circuit with web.tf.
func TestConvertClass(t *testing.T) {
	res, err := ConvertClass("testdata/class", "web")
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("testdata/class/web.tf")
	if err != nil {
		t.Fatal(err)
	}
	if string(res.HCL) != string(want) {
		t.Errorf("got:\n%s", res.HCL)
	}
	if res.Converted != 9 || len(res.Review) != 6 || len(res.Notes) != 4 || res.Unit != "resource" {
		t.Errorf("converted %d, %d for review, %d notes, counting %ss", res.Converted, len(res.Review), len(res.Notes), res.Unit)
	}
}

var stepLabel = regexp.MustCompile(`step "([^"]+)"`)

// summary is what a conversion made: the steps, then each review and note.
func summary(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for p, src := range files {
		full := filepath.Join(dir, "modules", filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res, err := ConvertClass(dir, "a")
	if err != nil {
		return "error: " + err.Error() + "\n"
	}
	var b strings.Builder
	for _, m := range stepLabel.FindAllStringSubmatch(string(res.HCL), -1) {
		b.WriteString("step " + m[1] + "\n")
	}
	for _, r := range res.Review {
		b.WriteString("review " + r.Task + " " + r.File + ":" + strconv.Itoa(r.Line) + " " + r.Reason + "\n")
	}
	for _, n := range res.Notes {
		b.WriteString("note " + n.Task + " " + n.Reason + "\n")
	}
	return b.String()
}

func TestConvertClassCases(t *testing.T) {
	for _, c := range []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"fail", map[string]string{"a/manifests/init.pp": "class a {\n  package { 'x': }\n  fail('no')\n}\n"},
			"review Class[a] modules/a/manifests/init.pp:3 calls fail: \"no\", so Puppet refuses the catalog\n"},
		{"fail on an unsupported platform", map[string]string{"a/manifests/init.pp": "class a {\n  case $facts['os']['family'] {\n    'RedHat': { package { 'x': } }\n    default: { fail('unsupported') }\n  }\n  package { 'y': }\n}\n"},
			"review Class[a] modules/a/manifests/init.pp:4 calls fail: \"unsupported\" in a case on line 2 whose subject reads $facts, which comes from the host, and convert puppet -class doesn't read facts yet, so on the hosts that take that branch Puppet refuses the whole catalog\n"},
		{"fail in a branch not taken", map[string]string{"a/manifests/init.pp": "class a ($os = 'debian') {\n  case $os {\n    'Debian': { package { 'x': } }\n    default: { fail('unsupported') }\n  }\n}\n"},
			"step package_x\nnote Package[x] takes $a::os from the class's default; Puppet looks it up in Hiera first, which convert puppet -class doesn't read yet\n"},
		{"missing class", map[string]string{"a/manifests/init.pp": "class a { include b }\n"},
			"review Class[a] modules/a/manifests/init.pp:1 declares class b, which isn't in any module on the modulepath, so Puppet refuses the catalog\n"},
		{"no class", map[string]string{"b/manifests/init.pp": "class b { }\n"},
			"error: class a isn't in any module on the modulepath; Puppet looks for it in modules/a/manifests/init.pp\n"},
		{"duplicate", map[string]string{"a/manifests/init.pp": "class a {\n  package { 'x': }\n  package { 'x': }\n}\n"},
			"review Class[a] modules/a/manifests/init.pp:3 declares package[x] a second time, which Puppet refuses; the first is at modules/a/manifests/init.pp line 2\n"},
		{"missing reference", map[string]string{"a/manifests/init.pp": "class a {\n  package { 'x': require => File['/nope'] }\n}\n"},
			"review Class[a] modules/a/manifests/init.pp:2 has a relationship that names File[/nope], which isn't in the catalog, so Puppet refuses the catalog\n"},
		{"reference by name", map[string]string{"a/manifests/init.pp": "class a {\n  service { 'web': ensure => running, require => Package['nginx'] }\n  package { 'nginx-pkg': name => 'nginx' }\n}\n"},
			"step package_nginx_pkg\nstep service_web\n"},
		{"a class for review", map[string]string{
			"a/manifests/init.pp": "class a {\n  package { 'x': }\n  include b\n  service { 'y': ensure => running, require => Class['c'] }\n}\n",
			"b/manifests/init.pp": "class b {\n  package { 'b1': }\n  $list.each |$p| { package { $p: } }\n  include c\n}\n",
			"c/manifests/init.pp": "class c { }\n"},
			"step package_x\nreview Class[b] modules/b/manifests/init.pp:3 calls the method each, which the reader doesn't take; the reader can't say what the class declares, so its 1 resource stays for review\nreview Service[y] modules/a/manifests/init.pp:4 has a relationship that names Class[c], which isn't in the catalog, which a class left for review may declare\n"},
		{"resource defaults", map[string]string{"a/manifests/init.pp": "class a {\n  Package { ensure => latest }\n  package { 'x': }\n  service { 'y': ensure => running }\n}\n"},
			"step service_y\nreview Package[x] modules/a/manifests/init.pp:3 may take attributes from the resource defaults for Package at modules/a/manifests/init.pp line 2, which convert puppet -class doesn't apply yet\n"},
		{"set in each branch", map[string]string{"a/manifests/init.pp": "class a {\n  if $facts['x'] { $p = 'one' } else { $p = 'two' }\n  package { 'x': ensure => $p }\n  package { 'y': }\n}\n"},
			"step package_y\nreview Package[x] modules/a/manifests/init.pp:3 sets ensure to a value that reads $p, which is set in an if on line 2 whose test reads $facts, which comes from the host, and convert puppet -class doesn't read facts yet\n"},
		{"reassign", map[string]string{"a/manifests/init.pp": "class a {\n  $x = 1\n  $x = 2\n}\n"},
			"review Class[a] modules/a/manifests/init.pp:3 assigns $x a second time, which Puppet refuses\n"},
		{"no default", map[string]string{"a/manifests/init.pp": "class a (String $pkg) {\n  package { $pkg: }\n  package { 'y': }\n}\n"},
			"step package_y\nreview Package[?] modules/a/manifests/init.pp:2 has a title that reads $pkg, which is a's parameter $pkg, which has no default, so Puppet takes it from Hiera, which convert puppet -class doesn't read yet, so the converter can't say what it declares\n"},
		{"no default in an attribute", map[string]string{"a/manifests/init.pp": "class a (String $v) {\n  package { 'x': ensure => $v }\n}\n"},
			"review Package[x] modules/a/manifests/init.pp:2 sets ensure to a value that reads $v, which is a's parameter $v, which has no default, so Puppet takes it from Hiera, which convert puppet -class doesn't read yet\n"},
		{"class parameters", map[string]string{
			"a/manifests/init.pp": "class a {\n  class { 'b': pkg => 'given' }\n  package { $b::pkg_copy: }\n}\n",
			"b/manifests/init.pp": "class b (String $pkg = 'default', String $other = \"${pkg}-x\") {\n  $pkg_copy = \"${pkg}-copy\"\n  package { [$pkg, $other]: }\n}\n"},
			"step package_given\nstep package_given_x\nstep package_given_copy\nnote Package[given] takes $b::other from the class's default; Puppet looks it up in Hiera first, which convert puppet -class doesn't read yet\nnote Package[given-x] takes $b::other from the class's default; Puppet looks it up in Hiera first, which convert puppet -class doesn't read yet\n"},
		{"unknown parameter", map[string]string{
			"a/manifests/init.pp": "class a {\n  class { 'b': nope => 1 }\n}\n",
			"b/manifests/init.pp": "class b { }\n"},
			"review Class[a] modules/a/manifests/init.pp:2 sets nope on b, which has no parameter of that name, so Puppet refuses the catalog\n"},
		{"declared twice", map[string]string{
			"a/manifests/init.pp": "class a {\n  include b\n  class { 'b': }\n}\n",
			"b/manifests/init.pp": "class b { }\n"},
			"review Class[a] modules/a/manifests/init.pp:3 declares class b with parameters after it's already declared, which Puppet refuses\n"},
		{"comparisons ignore case", map[string]string{"a/manifests/init.pp": `class a ($os = 'RedHat') {
  if $os == 'redhat' and 'HAT' in $os and $os in ['x', 'REDHAT'] and !($os != 'REDHAT') { package { 'if': } }
  case $os { 'debian': { package { 'no': } } 'REDHAT', 'rocky': { package { 'case': } } }
  package { $os ? { 'redhat' => 'selector', default => 'no2' }: }
  unless $os == 'debian' { package { 'unless': } } else { package { 'no3': } }
  if 1 == 1.0 and '1' != 1 and "" { package { 'truth': } }
}
`},
			"step package_if\nstep package_case\nstep package_selector\nstep package_unless\nstep package_truth\nnote Package[if] takes $a::os from the class's default; Puppet looks it up in Hiera first, which convert puppet -class doesn't read yet\nnote Package[case] takes $a::os from the class's default; Puppet looks it up in Hiera first, which convert puppet -class doesn't read yet\nnote Package[selector] takes $a::os from the class's default; Puppet looks it up in Hiera first, which convert puppet -class doesn't read yet\nnote Package[unless] takes $a::os from the class's default; Puppet looks it up in Hiera first, which convert puppet -class doesn't read yet\n"},
		{"custom type", map[string]string{"a/manifests/init.pp": "class a {\n  apt::source { 'x': location => 'http://deb' }\n}\n"},
			"review Apt::Source[x] modules/a/manifests/init.pp:2 is a apt::source, which is neither one of Puppet's own types nor a defined type in a module on the modulepath; custom types in lib/puppet/type stay for review\n"},
		{"refresh through a class", map[string]string{
			"a/manifests/init.pp": "class a {\n  package { 'x': } ~> Class['b']\n  contain b\n}\n",
			"b/manifests/init.pp": "class b {\n  service { 'y': ensure => running }\n}\n"},
			"step package_x\nreview Service[y] modules/b/manifests/init.pp:2 is refreshed by a relationship at modules/a/manifests/init.pp line 2, and refresh events don't convert yet\n"},
		{"require function", map[string]string{
			"a/manifests/init.pp": "class a {\n  package { 'first': }\n  require b\n}\n",
			"b/manifests/init.pp": "class b {\n  package { 'b': }\n}\n"},
			"step package_b\nstep package_first\n"},
		{"metaparameter", map[string]string{"a/manifests/init.pp": "class a {\n  package { 'x': tag => 'web' }\n  service { 'y': ensure => running, provider => 'init' }\n}\n"},
			"review Package[x] modules/a/manifests/init.pp:2 sets tag, which the converter doesn't convert\nreview Service[y] modules/a/manifests/init.pp:3 sets provider, which the converter doesn't convert\n"},
		{"defined type for review", map[string]string{
			"a/manifests/init.pp":  "class a {\n  b::thing { 'x': }\n  package { 'y': }\n}\n",
			"b/manifests/thing.pp": "define b::thing {\n  package { $title: }\n  create_resources('package', {})\n}\n"},
			"step package_y\nreview B::Thing[x] modules/a/manifests/init.pp:2 is a b::thing, whose definition in modules/b/manifests/thing.pp line 3 calls create_resources, a function the reader doesn't take; the converter can't say what it declares, so its 1 resource stays for review\n"},
		{"file the reader can't read", map[string]string{"a/manifests/init.pp": "class a { package { 'x: } }\n"},
			"review Class[a] modules/a/manifests/init.pp:1 is in modules/a/manifests/init.pp, which the reader can't read: line 1 has a string with no closing quote; the reader can't say what the class declares\n"},
		{"service forms", map[string]string{"a/manifests/init.pp": "class a {\n  service { 'a1': enable => 'true' }\n  service { 'a2': ensure => true, enable => mask }\n  service { 'a3': ensure => stopped, enable => manual }\n  package { 'p': ensure => held }\n}\n"},
			"step service_a1\nreview Service[a2] modules/a/manifests/init.pp:3 has enable => mask with ensure => true, which a masked unit can't be\nreview Service[a3] modules/a/manifests/init.pp:4 has enable => manual, which the converter doesn't convert\nreview Package[p] modules/a/manifests/init.pp:5 has ensure => held, which the converter doesn't convert\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := summary(t, c.files); got != c.want {
				t.Errorf("got:\n%s\nwant:\n%s", got, c.want)
			}
		})
	}
}
