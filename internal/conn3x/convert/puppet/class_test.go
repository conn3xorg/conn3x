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

	"github.com/opentofu/opentofu/internal/conn3x/convert"
)

// TestConvertClass converts testdata/class's web class, which has
// packages, services and a file in each form that converts and several that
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
	if res.Converted != 12 || len(res.Review) != 3 || len(res.Notes) != 7 || res.Unit != "resource" {
		t.Errorf("converted %d, %d for review, %d notes, counting %ss", res.Converted, len(res.Review), len(res.Notes), res.Unit)
	}
}

var stepLabel = regexp.MustCompile(`step "([^"]+)"`)

// summary is what a conversion made: the steps, then each review and note.
func summary(t *testing.T, files map[string]string) string {
	t.Helper()
	res, err := convertFiles(t, files)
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

// convertFiles converts class a of a control repo of files, each under
// modules/ but the main manifest and environment.conf.
func convertFiles(t *testing.T, files map[string]string) (convert.Result, error) {
	t.Helper()
	dir := t.TempDir()
	for p, src := range files {
		full := filepath.Join(dir, "modules", filepath.FromSlash(p))
		if strings.HasPrefix(p, "manifests/") || p == "environment.conf" {
			full = filepath.Join(dir, filepath.FromSlash(p))
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return ConvertClass(dir, "a")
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
			"review Class[a] modules/a/manifests/init.pp:4 calls fail: \"unsupported\" in a case on line 2 whose subject reads $facts, which comes from the host, and only -facts settles it at convert time, so on the hosts that take that branch Puppet refuses the whole catalog\n"},
		{"fail in a branch not taken", map[string]string{"a/manifests/init.pp": "class a ($os = 'debian') {\n  case $os {\n    'Debian': { package { 'x': } }\n    default: { fail('unsupported') }\n  }\n}\n"},
			"step package_x\nnote Package[x] takes $a::os from the class's default; Puppet looks it up in Hiera first, and the control repo has no hiera.yaml for the converter to read\n"},
		{"missing class", map[string]string{"a/manifests/init.pp": "class a { include b }\n"},
			"review Class[a] modules/a/manifests/init.pp:1 declares class b, which isn't in any module on the modulepath, so Puppet refuses the catalog\n"},
		{"no class", map[string]string{"b/manifests/init.pp": "class b { }\n"},
			"error: class a isn't in any module on the modulepath; Puppet looks for it in modules/a/manifests/init.pp\n"},
		{"duplicate", map[string]string{"a/manifests/init.pp": "class a {\n  package { 'x': }\n  package { 'x': }\n}\n"},
			"review Class[a] modules/a/manifests/init.pp:3 declares Package[x] a second time, which Puppet refuses; the first is at modules/a/manifests/init.pp line 2\n"},
		{"missing reference", map[string]string{"a/manifests/init.pp": "class a {\n  package { 'x': require => File['/nope'] }\n}\n"},
			"review Class[a] modules/a/manifests/init.pp:2 has a relationship that names File[/nope], which isn't in the catalog, so Puppet refuses the catalog\n"},
		{"reference by name", map[string]string{"a/manifests/init.pp": "class a {\n  service { 'web': ensure => running, require => Package['nginx'] }\n  package { 'nginx-pkg': name => 'nginx' }\n}\n"},
			"step package_nginx_pkg\nstep service_web\n"},
		{"an each over what the converter can't settle", map[string]string{
			"a/manifests/init.pp": "class a {\n  package { 'x': }\n  include b\n  service { 'y': ensure => running, require => Class['c'] }\n}\n",
			"b/manifests/init.pp": "class b {\n  package { 'b1': }\n  $list.each |$p| { package { $p: } }\n  include c\n}\n",
			"c/manifests/init.pp": "class c { }\n"},
			"step package_x\nstep package_b1\nstep service_y\nreview Package[?] modules/b/manifests/init.pp:3 has a title that reads $p, which is in an each on line 3 over a value that reads $list, which isn't set in b; it may be a fact or set in site.pp, which convert puppet -class doesn't read, so the converter can't say what it declares\n"},
		{"a class for review", map[string]string{
			"a/manifests/init.pp": "class a {\n  package { 'x': }\n  include b\n  service { 'y': ensure => running, require => Class['c'] }\n}\n",
			"b/manifests/init.pp": "class b {\n  package { 'b1': }\n  $list.map |$p| { package { $p: } }\n  include c\n}\n",
			"c/manifests/init.pp": "class c { }\n"},
			"step package_x\nreview Class[b] modules/b/manifests/init.pp:3 calls the method map, which the reader doesn't take; the reader can't say what the class declares, so its 1 resource stays for review\nreview Service[y] modules/a/manifests/init.pp:4 has a relationship that names Class[c], which isn't in the catalog, which a class left for review may declare\n"},
		{"resource defaults", map[string]string{"a/manifests/init.pp": "class a {\n  Package { ensure => latest }\n  package { 'x': }\n  service { 'y': ensure => running }\n}\n"},
			"step package_x\nstep service_y\n"},
		{"defaults in a branch the converter can't settle", map[string]string{"a/manifests/init.pp": "class a {\n  if $facts['x'] { File { mode => '0600' } }\n  file { '/a': content => 'x' }\n}\n"},
			"review File[/a] modules/a/manifests/init.pp:3 takes mode from the resource defaults for File at modules/a/manifests/init.pp line 2, which are in an if on line 2 whose test reads $facts, which comes from the host, and only -facts settles it at convert time\n"},
		{"defaults again after a branch", map[string]string{"a/manifests/init.pp": "class a {\n  if $facts['x'] { File { mode => '0600' } }\n  File { mode => '0640' }\n  file { '/a': content => 'x' }\n}\n"},
			"review File[/a] modules/a/manifests/init.pp:4 takes mode from the resource defaults for File at modules/a/manifests/init.pp line 3, which the resource defaults for File at modules/a/manifests/init.pp line 2 set before, and Puppet refuses the catalog on the hosts that reach both\n"},
		{"defaults in branches on the same fact", map[string]string{"a/manifests/init.pp": "class a {\n  if $facts['os']['family'] == 'Debian' {\n    File { mode => '0600' }\n    if $facts['os']['release']['major'] == '13' { file { '/a': content => 'x' } }\n  }\n  if $facts['os']['family'] == 'Debian' { file { '/b': content => 'x' } }\n}\n"},
			"step file_a\nstep file_b\n"},
		{"a default for a key attribute", map[string]string{"a/manifests/init.pp": "class a {\n  Package { provider => 'gem' }\n  package { 'x': }\n}\n"},
			"review Package[x] modules/a/manifests/init.pp:3 takes provider from the resource defaults for Package at modules/a/manifests/init.pp line 2, and the converter doesn't apply a default to what Puppet holds unique yet\n"},
		{"an unsettled default", map[string]string{"a/manifests/init.pp": "class a {\n  File { mode => $nope }\n  file { '/a': content => 'x' }\n  file { '/b': content => 'x', mode => '0600' }\n}\n"},
			"step file_b\nreview File[/a] modules/a/manifests/init.pp:3 takes mode from the resource defaults for File at modules/a/manifests/init.pp line 2, set to a value that reads $nope, which isn't set in a; it may be a fact or set in site.pp, which convert puppet -class doesn't read\n"},
		{"an undef default", map[string]string{"a/manifests/init.pp": "class a {\n  File { mode => undef }\n  file { '/a': content => 'x' }\n}\n"},
			"review File[/a] modules/a/manifests/init.pp:3 takes mode from the resource defaults for File at modules/a/manifests/init.pp line 2, set to undef, which the converter doesn't follow\n"},
		{"a default the reader doesn't take", map[string]string{"a/manifests/init.pp": "class a {\n  File { mode +> '0600' }\n  file { '/a': content => 'x' }\n}\n"},
			"review File[/a] modules/a/manifests/init.pp:3 takes the resource defaults for File at modules/a/manifests/init.pp line 2, which set an attribute the reader doesn't take: adds to mode with +>, which the reader doesn't take\n"},
		{"a class after an include the converter can't settle", map[string]string{"a/manifests/init.pp": "class a {\n  include $facts['x']\n  include b\n}\n", "b/manifests/init.pp": "class b {\n  file { '/b': content => 'x' }\n}\n"},
			"review include modules/a/manifests/init.pp:2 includes a class that reads $facts, which comes from the host, and only -facts settles it at convert time, so what it declares stays for review\nreview File[/b] modules/b/manifests/init.pp:2 may take resource defaults by dynamic scope from the include at modules/a/manifests/init.pp line 2, left for review, which may declare b first; the converter can't say which\n"},
		{"a class after one left for review with no defaults", map[string]string{"a/manifests/init.pp": "class a {\n  if $facts['x'] { include c }\n  include b\n}\n", "b/manifests/init.pp": "class b {\n  file { '/b': content => 'x' }\n}\n", "c/manifests/init.pp": "class c {\n  include b\n}\n"},
			"step file_b\nreview Class[c] modules/a/manifests/init.pp:2 is declared in an if on line 2 whose test reads $facts, which comes from the host, and only -facts settles it at convert time, so what it declares stays for review\nnote File[/b] Set mode if this file isn't meant to be 0644. The resource sets none, so Puppet leaves the mode of one that's already there, and OpenVox created a new one 0644 under the umask 022 it ran with; this step sets 0644.\n"},
		{"a class after one left for review, under defaults", map[string]string{"a/manifests/init.pp": "class a {\n  include d\n  include b\n}\n", "b/manifests/init.pp": "class b {\n  file { '/b': content => 'x' }\n}\n", "c/manifests/init.pp": "class c {\n  include b\n}\n", "d/manifests/init.pp": "class d {\n  File { mode => '0600' }\n  if $facts['x'] { include c }\n}\n"},
			"review Class[c] modules/d/manifests/init.pp:3 is declared in an if on line 3 whose test reads $facts, which comes from the host, and only -facts settles it at convert time, so what it declares stays for review\nreview File[/b] modules/b/manifests/init.pp:2 may take resource defaults by dynamic scope from Class[c], declared at modules/d/manifests/init.pp line 3 and left for review, which may declare b first; the converter can't say which\n"},
		{"a class after a missing one left for review", map[string]string{"a/manifests/init.pp": "class a {\n  if $facts['x'] { include nope }\n  include b\n}\n", "b/manifests/init.pp": "class b {\n  file { '/b': content => 'x' }\n}\n"},
			"review Class[nope] modules/a/manifests/init.pp:2 is declared in an if on line 2 whose test reads $facts, which comes from the host, and only -facts settles it at convert time, so what it declares stays for review\nreview File[/b] modules/b/manifests/init.pp:2 may take resource defaults by dynamic scope from Class[nope], declared at modules/a/manifests/init.pp line 2 and left for review, which may declare b first; the converter can't say which\n"},
		{"a class after one left for review that includes what it can't name", map[string]string{"a/manifests/init.pp": "class a {\n  if $facts['x'] { include c }\n  include b\n}\n", "b/manifests/init.pp": "class b {\n  file { '/b': content => 'x' }\n}\n", "c/manifests/init.pp": "class c {\n  include $x\n}\n"},
			"review Class[c] modules/a/manifests/init.pp:2 is declared in an if on line 2 whose test reads $facts, which comes from the host, and only -facts settles it at convert time, so what it declares stays for review\nreview File[/b] modules/b/manifests/init.pp:2 may take resource defaults by dynamic scope from Class[c], declared at modules/a/manifests/init.pp line 2 and left for review, which may declare b first; the converter can't say which\n"},
		{"a class after one left for review that includes itself", map[string]string{"a/manifests/init.pp": "class a {\n  if $facts['x'] { include c }\n  include b\n}\n", "b/manifests/init.pp": "class b {\n  file { '/b': content => 'x' }\n}\n", "c/manifests/init.pp": "class c {\n  include c\n  include b\n}\n"},
			"step file_b\nreview Class[c] modules/a/manifests/init.pp:2 is declared in an if on line 2 whose test reads $facts, which comes from the host, and only -facts settles it at convert time, so what it declares stays for review\nnote File[/b] Set mode if this file isn't meant to be 0644. The resource sets none, so Puppet leaves the mode of one that's already there, and OpenVox created a new one 0644 under the umask 022 it ran with; this step sets 0644.\n"},
		{"a class after one left for review that renders a template", map[string]string{"a/manifests/init.pp": "class a {\n  if $facts['x'] { include c }\n  include b\n}\n", "b/manifests/init.pp": "class b {\n  file { '/b': content => 'x' }\n}\n", "c/manifests/init.pp": "class c {\n  $x = template('c/t.erb')\n}\n"},
			"review Class[c] modules/a/manifests/init.pp:2 is declared in an if on line 2 whose test reads $facts, which comes from the host, and only -facts settles it at convert time, so what it declares stays for review\nreview File[/b] modules/b/manifests/init.pp:2 may take resource defaults by dynamic scope from Class[c], declared at modules/a/manifests/init.pp line 2 and left for review, which may declare b first; the converter can't say which\n"},
		{"a class after one left for review that tests a template", map[string]string{"a/manifests/init.pp": "class a {\n  if $facts['x'] { include c }\n  include b\n}\n", "b/manifests/init.pp": "class b {\n  file { '/b': content => 'x' }\n}\n", "c/manifests/init.pp": "class c {\n  if template('c/t.erb') == 'x' { }\n}\n"},
			"review Class[c] modules/a/manifests/init.pp:2 is declared in an if on line 2 whose test reads $facts, which comes from the host, and only -facts settles it at convert time, so what it declares stays for review\nreview File[/b] modules/b/manifests/init.pp:2 may take resource defaults by dynamic scope from Class[c], declared at modules/a/manifests/init.pp line 2 and left for review, which may declare b first; the converter can't say which\n"},
		{"a class after a test on a template the converter can't read", map[string]string{"a/manifests/init.pp": "class a {\n  if template('a/t.erb') == 'x' { }\n  include b\n}\n", "b/manifests/init.pp": "class b {\n  file { '/b': content => 'x' }\n}\n"},
			"review File[/b] modules/b/manifests/init.pp:2 may take resource defaults by dynamic scope from the template at modules/a/manifests/init.pp line 2, which the converter can't read, which may declare b first; the converter can't say which\n"},
		{"a class after a title that renders a template", map[string]string{"a/manifests/init.pp": "class a {\n  file { template('a/t.erb'): }\n  include b\n}\n", "b/manifests/init.pp": "class b {\n  file { '/b': content => 'x' }\n}\n"},
			"review File[?] modules/a/manifests/init.pp:2 has a title that renders a template where the converter reads one only as the whole of a file's content, so the converter can't say what it declares\nreview File[/b] modules/b/manifests/init.pp:2 may take resource defaults by dynamic scope from the template at modules/a/manifests/init.pp line 2, which the converter can't read, which may declare b first; the converter can't say which\n"},
		{"a class after a case on a template", map[string]string{"a/manifests/init.pp": "class a {\n  case template('a/t.erb') {\n    'x': { }\n    default: { }\n  }\n  include b\n}\n", "b/manifests/init.pp": "class b {\n  file { '/b': content => 'x' }\n}\n"},
			"review File[/b] modules/b/manifests/init.pp:2 may take resource defaults by dynamic scope from the template at modules/a/manifests/init.pp line 2, which the converter can't read, which may declare b first; the converter can't say which\n"},
		{"a class after a template that can't declare one", map[string]string{"a/manifests/init.pp": "class a {\n  include c\n  include b\n}\n", "c/manifests/init.pp": "class c {\n  File { mode => '0600' }\n  $l = ['x']\n  file { '/c': content => template('c/t.erb') }\n}\n", "c/templates/t.erb": "<%= @l.join(',') %>", "b/manifests/init.pp": "class b {\n  file { '/b': content => 'x' }\n}\n"},
			"step file_b\nreview File[/c] modules/c/manifests/init.pp:4 sets content to a value that renders the template c/t.erb, which calls a Ruby method other than each on a list, which the converter doesn't translate exactly (templates/c/t.erb line 1)\nnote File[/b] Set mode if this file isn't meant to be 0644. The resource sets none, so Puppet leaves the mode of one that's already there, and OpenVox created a new one 0644 under the umask 022 it ran with; this step sets 0644.\n"},
		{"a class after a template that calls a function", map[string]string{"a/manifests/init.pp": "class a {\n  include c\n  include b\n}\n", "c/manifests/init.pp": "class c {\n  File { mode => '0600' }\n  $l = ['x']\n  file { '/c': content => template('c/t.erb') }\n}\n", "c/templates/t.erb": "<%= @l.join(',') %><%= scope.call_function('include', ['b']) %>", "b/manifests/init.pp": "class b {\n  file { '/b': content => 'x' }\n}\n"},
			"review File[/c] modules/c/manifests/init.pp:4 sets content to a value that renders the template c/t.erb, which calls a Ruby method other than each on a list, which the converter doesn't translate exactly (templates/c/t.erb line 1)\nreview File[/b] modules/b/manifests/init.pp:2 may take resource defaults by dynamic scope from the template at modules/c/manifests/init.pp line 4, which the converter can't read, which may declare b first; the converter can't say which\n"},
		{"a class after defaults that may run code", map[string]string{"a/manifests/init.pp": "class a {\n  Exec { command => inline_template('x') }\n  include b\n}\n", "b/manifests/init.pp": "class b {\n  file { '/b': content => 'x' }\n}\n"},
			"review File[/b] modules/b/manifests/init.pp:2 may take resource defaults by dynamic scope from the resource defaults for Exec at modules/a/manifests/init.pp line 2, whose command may run code the reader doesn't take, which may declare b first; the converter can't say which\n"},
		{"inherits a missing class", map[string]string{"a/manifests/init.pp": "class a inherits b {\n  file { '/a': content => 'x' }\n}\n"},
			"review Class[a] modules/a/manifests/init.pp:1 inherits b, which isn't in any module on the modulepath, so Puppet refuses the catalog\n"},
		{"inherits a class the reader doesn't follow", map[string]string{"a/manifests/init.pp": "class a inherits b {\n  file { '/a': content => 'x' }\n}\n", "b/manifests/init.pp": "class b {\n  ['x'].each |$i| { }\n}\n"},
			"review Class[a] modules/a/manifests/init.pp:1 inherits b, whose body has more than assignments and branches of them; the converter reads inherits only for a params class; the reader can't say what the class declares, so its 1 resource stays for review\n"},
		{"set in each branch", map[string]string{"a/manifests/init.pp": "class a {\n  if $facts['x'] { $p = 'one' } else { $p = 'two' }\n  package { 'x': ensure => $p }\n  package { 'y': }\n}\n"},
			"step package_y\nreview Package[x] modules/a/manifests/init.pp:3 sets ensure to a value that reads $p, which is set in an if on line 2 whose test reads $facts, which comes from the host, and only -facts settles it at convert time\n"},
		{"reassign", map[string]string{"a/manifests/init.pp": "class a {\n  $x = 1\n  $x = 2\n}\n"},
			"review Class[a] modules/a/manifests/init.pp:3 assigns $x a second time, which Puppet refuses\n"},
		{"no default", map[string]string{"a/manifests/init.pp": "class a (String $pkg) {\n  package { $pkg: }\n  package { 'y': }\n}\n"},
			"step package_y\nreview Package[?] modules/a/manifests/init.pp:2 has a title that reads $pkg, which is a's parameter $pkg, which has no default, so Puppet takes it from Hiera, and the control repo has no hiera.yaml for the converter to read, so the converter can't say what it declares\n"},
		{"no default in an attribute", map[string]string{"a/manifests/init.pp": "class a (String $v) {\n  package { 'x': ensure => $v }\n}\n"},
			"review Package[x] modules/a/manifests/init.pp:2 sets ensure to a value that reads $v, which is a's parameter $v, which has no default, so Puppet takes it from Hiera, and the control repo has no hiera.yaml for the converter to read\n"},
		{"class parameters", map[string]string{
			"a/manifests/init.pp": "class a {\n  class { 'b': pkg => 'given' }\n  package { $b::pkg_copy: }\n}\n",
			"b/manifests/init.pp": "class b (String $pkg = 'default', String $other = \"${pkg}-x\") {\n  $pkg_copy = \"${pkg}-copy\"\n  package { [$pkg, $other]: }\n}\n"},
			"step package_given\nstep package_given_x\nstep package_given_copy\nnote Package[given] takes $b::other from the class's default; Puppet looks it up in Hiera first, and the control repo has no hiera.yaml for the converter to read\nnote Package[given-x] takes $b::other from the class's default; Puppet looks it up in Hiera first, and the control repo has no hiera.yaml for the converter to read\n"},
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
			"step package_if\nstep package_case\nstep package_selector\nstep package_unless\nstep package_truth\nnote Package[if] takes $a::os from the class's default; Puppet looks it up in Hiera first, and the control repo has no hiera.yaml for the converter to read\nnote Package[case] takes $a::os from the class's default; Puppet looks it up in Hiera first, and the control repo has no hiera.yaml for the converter to read\nnote Package[selector] takes $a::os from the class's default; Puppet looks it up in Hiera first, and the control repo has no hiera.yaml for the converter to read\nnote Package[unless] takes $a::os from the class's default; Puppet looks it up in Hiera first, and the control repo has no hiera.yaml for the converter to read\n"},
		{"custom type", map[string]string{"a/manifests/init.pp": "class a {\n  foo::bar { 'x': location => 'http://deb' }\n}\n"},
			"review Foo::Bar[x] modules/a/manifests/init.pp:2 is a foo::bar, which is neither one of Puppet's own types nor a defined type in a module on the modulepath; custom types in lib/puppet/type stay for review\n"},
		{"refresh through a class", map[string]string{
			"a/manifests/init.pp": "class a {\n  package { 'x': } ~> Class['b']\n  contain b\n}\n",
			"b/manifests/init.pp": "class b {\n  service { 'y': ensure => running }\n}\n"},
			"step package_x\nstep service_y\nnote Service[y] " + firstHandler + "\nnote Service[y] " + extraRestart + "\n"},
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
		{"a data type or an array as a case option", map[string]string{"a/manifests/init.pp": "class a ($x = 'v') {\n  case $x { String: { package { 'p': } } default: { package { 'q': } } }\n  package { $x ? { Integer => 'i', default => 'd' }: }\n  case $x { ['v', 'w']: { package { 'r': } } }\n}\n"},
			"review Package[?] modules/a/manifests/init.pp:3 has a title that is a selector whose case compares a data type, which the converter doesn't yet, so the converter can't say what it declares\nreview Package[p] modules/a/manifests/init.pp:2 is in a case on line 2 whose option compares a data type, which the converter doesn't yet\nreview Package[q] modules/a/manifests/init.pp:2 is in a case on line 2 whose option compares a data type, which the converter doesn't yet\nreview Package[r] modules/a/manifests/init.pp:4 is in a case on line 4 whose option is an array, which the converter doesn't match yet\n"},
		{"an unmapped fact on the line of a branch on facts", map[string]string{"a/manifests/init.pp": "class a {\n  if $facts['os']['family'] == 'RedHat' { if $facts['kernel'] == 'Windows' { file { '/srv/f/inner': content => 'x' } } }\n}\n"},
			"review File[/srv/f/inner] modules/a/manifests/init.pp:2 is in an if on line 2 whose test reads $facts, which comes from the host, and only -facts settles it at convert time\n"},
		{"a regex on the line of a branch on facts", map[string]string{"a/manifests/init.pp": "class a {\n  if $facts['os']['family'] == 'RedHat' { if $facts['os']['name'] =~ /^Rock/ { file { '/srv/f/inner': content => 'x' } } }\n}\n"},
			"review File[/srv/f/inner] modules/a/manifests/init.pp:2 is in an if on line 2 whose test reads $facts, which comes from the host, and only -facts settles it at convert time\n"},
		{"an ordering on the line of a branch on facts", map[string]string{"a/manifests/init.pp": "class a {\n  if $facts['os']['family'] == 'RedHat' { if $facts['os']['release']['major'] > '9' { file { '/srv/f/inner': content => 'x' } } }\n}\n"},
			"review Class[a] modules/a/manifests/init.pp:2 uses the operator >, which the reader doesn't take; the reader can't say what the class declares\n"},
		{"a list in a variable as a case option", map[string]string{"a/manifests/init.pp": "class a ($x = 'v') {\n  $l = ['v']\n  case $x { $l: { package { 'r': } } }\n}\n"},
			"review Package[r] modules/a/manifests/init.pp:3 is in a case on line 3 whose option is an array, which the converter doesn't match yet\n"},
		{"reads from the end and with keys it can't compare", map[string]string{"a/manifests/init.pp": "class a {\n  $l = ['x', 'y']\n  package { $l[-1]: }\n  $h = { true => 'k' }\n  package { $h[true]: }\n  package { $l[-3]: ensure => absent }\n}\n"},
			"step package_y\nreview Package[?] modules/a/manifests/init.pp:5 has a title that reads $h[...], which reads it with a key the converter doesn't compare, so the converter can't say what it declares\nreview Package[?] modules/a/manifests/init.pp:6 has a title that isn't text or a list of text, so the converter can't say what it declares\n"},
		{"the Hiera note follows a default through variables, defines and class { }", map[string]string{"a/manifests/d.pp": "define a::d ($v, $w = 'dflt') {\n  package { \"d-${title}\": ensure => $v }\n  package { \"d-${w}\": }\n}\n", "a/manifests/init.pp": "class a ($ver = 'latest', $on = true) {\n  $e = $ver\n  package { 'vialocal': ensure => $e }\n  a::d { 'i': v => $ver }\n  class { 'a::sub': v => $ver }\n  if $on { $z = 'zz' }\n  package { \"x-${z}\": }\n}\n", "a/manifests/sub.pp": "class a::sub ($v) {\n  package { 'sub': ensure => $v }\n}\n"},
			"step package_vialocal\nstep package_sub\nstep package_x_zz\nstep package_d_i\nstep package_d_dflt\nnote Package[vialocal] takes $a::ver from the class's default; Puppet looks it up in Hiera first, and the control repo has no hiera.yaml for the converter to read\nnote Package[sub] takes $a::ver from the class's default; Puppet looks it up in Hiera first, and the control repo has no hiera.yaml for the converter to read\nnote Package[x-zz] takes $a::on from the class's default; Puppet looks it up in Hiera first, and the control repo has no hiera.yaml for the converter to read\nnote Package[d-i] takes $a::ver from the class's default; Puppet looks it up in Hiera first, and the control repo has no hiera.yaml for the converter to read\n"},
		{"a chain in a fact branch", map[string]string{"a/manifests/init.pp": "class a {\n  package { 'a': }\n  if $facts['x'] { Package['a'] -> Package['b'] }\n  package { 'b': }\n  package { 'c': }\n}\n"},
			"step package_c\nreview Package[a] modules/a/manifests/init.pp:2 is in a relationship at modules/a/manifests/init.pp line 3 in an if on line 3 whose test reads $facts, which comes from the host, and only -facts settles it at convert time\nreview Package[b] modules/a/manifests/init.pp:4 is in a relationship at modules/a/manifests/init.pp line 3 in an if on line 3 whose test reads $facts, which comes from the host, and only -facts settles it at convert time\n"},
		{"resource defaults in the main manifest", map[string]string{"a/manifests/init.pp": "class a {\n  package { 'x': }\n  service { 'y': ensure => running }\n}\n", "manifests/site.pp": "Package { ensure => latest }\nnode 'w' { Service { enable => true } }\n"},
			"review Package[x] modules/a/manifests/init.pp:2 may be changed by the resource defaults for Package at manifests/site.pp line 1; convert puppet -class doesn't apply those yet\nreview Service[y] modules/a/manifests/init.pp:3 may be changed by the resource defaults for Service at manifests/site.pp line 2; convert puppet -class doesn't apply those yet\n"},
		{"a template rendered in site.pp", map[string]string{"a/manifests/init.pp": "class a {\n  package { 'x': }\n}\n", "manifests/site.pp": "$x = template('a/site.erb')\n"},
			"review Package[x] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 assigns $x what template renders, and a template can declare resources\n"},
		{"an epp rendered in a site.pp node", map[string]string{"a/manifests/init.pp": "class a {\n  package { 'x': }\n}\n", "manifests/site.pp": "node default {\n  $x = { 'k' => [epp('a/site.epp')] }\n}\n"},
			"review Package[x] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 2 assigns $x what epp renders, and a template can declare resources\n"},
		{"lookup and file in site.pp", map[string]string{"a/manifests/init.pp": "class a {\n  package { 'x': }\n}\n", "manifests/site.pp": "$x = lookup('k')\n$y = file('a/f')\n"},
			"step package_x\n"},
		{"a main manifest outside the control repo", map[string]string{"a/manifests/init.pp": "class a {\n  package { 'x': }\n}\n", "environment.conf": "manifest = /etc/puppet/site.pp\n"},
			"review Package[x] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: environment.conf sets the main manifest to /etc/puppet/site.pp, which isn't in the control repo\n"},
		{"case folds A to Z only", map[string]string{"a/manifests/init.pp": "class a {\n  if 'ÄB' == 'äb' { package { 'no': } } else { package { 'yes': } }\n  if 'AB' == 'ab' { package { 'ascii': } }\n}\n"},
			"step package_yes\nstep package_ascii\n"},
		{"classes that contain each other", map[string]string{"a/manifests/b.pp": "class a::b { contain a }\n", "a/manifests/init.pp": "class a { contain a::b }\n"},
			"review Class[a] :0 is in a dependency cycle, Class[A] => Class[A::B] => Class[A], so Puppet refuses the catalog\n"},
		{"a class that requires itself", map[string]string{"a/manifests/init.pp": "class a { require a }\n"},
			"review Class[a] :0 is in a dependency cycle, Class[A] => Class[A] => Class[A], so Puppet refuses the catalog\n"},
		{"a class before itself", map[string]string{"a/manifests/b.pp": "class a::b { }\n", "a/manifests/init.pp": "class a {\n  include a::b\n  Class['a::b'] -> Class['a::b']\n}\n"},
			"review Class[a] :0 is in a dependency cycle, Class[A::B] => Class[A::B] => Class[A::B], so Puppet refuses the catalog\n"},
		{"a main manifest the reader can't read", map[string]string{"a/manifests/init.pp": "class a {\n  package { 'x': }\n}\n", "manifests/site.pp": "Package { ensure => latest\n"},
			"review Package[x] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp can't be read: line 2 has no } to close a resource's attributes\n"},
		{"site.pp layouts that set no defaults", map[string]string{"a/manifests/init.pp": "class a {\n  package { 'x': }\n}\n", "manifests/site.pp": "node default {\n  lookup('classes', Array[String], 'unique').include\n}\nnode 'w' {\n  include $classes\n  ['a', 'b'].each |$c| { include $c }\n  hiera_include('classes')\n}\n"},
			"step package_x\n"},
		{"a refresh of a class doesn't reach past what it contains", map[string]string{
			"a/manifests/init.pp":  "class a {\n  package { 'x': } ~> Class['a::b']\n  contain a::b\n  include a::c\n}\n",
			"a/manifests/b.pp":     "class a::b {\n  contain a::inner\n}\n",
			"a/manifests/inner.pp": "class a::inner {\n  package { 'i': }\n  Class['a::inner'] -> Class['a::c']\n}\n",
			"a/manifests/c.pp":     "class a::c {\n  service { 's': ensure => running }\n}\n",
		},
			"step package_x\nstep package_i\nstep service_s\n"},
		{"a class name Puppet doesn't take", map[string]string{"a/manifests/init.pp": "class a { include 'Bad Name' }\n"},
			"review Class[a] modules/a/manifests/init.pp:1 declares the class \"bad name\", which isn't a name Puppet takes for a class, so Puppet refuses the catalog\n"},
		{"defaults for a defined type in the class", map[string]string{"a/manifests/d.pp": "define a::d ($v = 'present') {\n  package { \"p-${title}\": ensure => $v }\n}\n", "a/manifests/init.pp": "class a {\n  A::D { v => 'latest' }\n  a::d { 'i': }\n  package { 'other': }\n}\n"},
			"step package_other\nreview Package[p-i] modules/a/manifests/d.pp:2 is declared by A::D[i], which may be changed by the resource defaults for A::D at modules/a/manifests/init.pp line 2; convert puppet -class doesn't apply those yet\n"},
		{"defaults for a defined type in site.pp", map[string]string{"a/manifests/d.pp": "define a::d ($v = 'present') {\n  package { \"p-${title}\": ensure => $v }\n}\n", "a/manifests/init.pp": "class a {\n  package { ['a', 'b']: }\n  service { 's': ensure => running }\n  a::d { 'i': }\n}\n", "manifests/site.pp": "A::D { v => 'latest' }\n"},
			"step package_a\nstep package_b\nstep service_s\nreview Package[p-i] modules/a/manifests/d.pp:2 is declared by A::D[i], which may be changed by the resource defaults for A::D at manifests/site.pp line 1; convert puppet -class doesn't apply those yet\n"},
		{"no main manifest", map[string]string{"a/manifests/d.pp": "define a::d ($v = 'present') {\n  package { \"p-${title}\": ensure => $v }\n}\n", "a/manifests/init.pp": "class a ($ver = 'present') {\n  package { ['a', 'b']: }\n  service { 's': ensure => running }\n  a::d { 'i': }\n}\n"},
			"step package_a\nstep package_b\nstep service_s\nstep package_p_i\n"},
		{"a resource default hidden in an each in site.pp", map[string]string{"a/manifests/d.pp": "define a::d ($v = 'present') {\n  package { \"p-${title}\": ensure => $v }\n}\n", "a/manifests/init.pp": "class a ($ver = 'present') {\n  package { ['a', 'b']: }\n  service { 's': ensure => running }\n  a::d { 'i': }\n}\n", "a/manifests/o.pp": "class a::o {\n  package { 'o': }\n}\n", "manifests/site.pp": "['a'].each |$t| {\n  Package { ensure => latest }\n}\n"},
			"review Package[a] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 iterates with each, which the converter follows only in a class or a defined type, in a statement that can declare, override, collect or relate resources\nreview Package[b] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 iterates with each, which the converter follows only in a class or a defined type, in a statement that can declare, override, collect or relate resources\nreview Service[s] modules/a/manifests/init.pp:3 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 iterates with each, which the converter follows only in a class or a defined type, in a statement that can declare, override, collect or relate resources\nreview Package[p-i] modules/a/manifests/d.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 iterates with each, which the converter follows only in a class or a defined type, in a statement that can declare, override, collect or relate resources\n"},
		{"a Resource override hidden in site.pp", map[string]string{"a/manifests/d.pp": "define a::d ($v = 'present') {\n  package { \"p-${title}\": ensure => $v }\n}\n", "a/manifests/init.pp": "class a ($ver = 'present') {\n  package { ['a', 'b']: }\n  service { 's': ensure => running }\n  a::d { 'i': }\n}\n", "a/manifests/o.pp": "class a::o {\n  package { 'o': }\n}\n", "manifests/site.pp": "$t.each |$x| { Resource[$x, 'y'] { tag => 'z' } }\n"},
			"review Package[a] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 iterates with each, which the converter follows only in a class or a defined type, in a statement that can declare, override, collect or relate resources\nreview Package[b] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 iterates with each, which the converter follows only in a class or a defined type, in a statement that can declare, override, collect or relate resources\nreview Service[s] modules/a/manifests/init.pp:3 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 iterates with each, which the converter follows only in a class or a defined type, in a statement that can declare, override, collect or relate resources\nreview Package[p-i] modules/a/manifests/d.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 iterates with each, which the converter follows only in a class or a defined type, in a statement that can declare, override, collect or relate resources\n"},
		{"an override of a defined type in site.pp", map[string]string{"a/manifests/d.pp": "define a::d ($v = 'present') {\n  package { \"p-${title}\": ensure => $v }\n}\n", "a/manifests/init.pp": "class a ($ver = 'present') {\n  package { ['a', 'b']: }\n  service { 's': ensure => running }\n  a::d { 'i': }\n}\n", "a/manifests/o.pp": "class a::o {\n  package { 'o': }\n}\n", "manifests/site.pp": "A::D['i'] { v => 'latest' }\n"},
			"review Package[a] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 overrides A::D's attributes, which the reader doesn't take, in a statement that can declare, override, collect or relate resources\nreview Package[b] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 overrides A::D's attributes, which the reader doesn't take, in a statement that can declare, override, collect or relate resources\nreview Service[s] modules/a/manifests/init.pp:3 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 overrides A::D's attributes, which the reader doesn't take, in a statement that can declare, override, collect or relate resources\nreview Package[p-i] modules/a/manifests/d.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 overrides A::D's attributes, which the reader doesn't take, in a statement that can declare, override, collect or relate resources\n"},
		{"an override of a class in site.pp", map[string]string{"a/manifests/d.pp": "define a::d ($v = 'present') {\n  package { \"p-${title}\": ensure => $v }\n}\n", "a/manifests/init.pp": "class a ($ver = 'present') {\n  package { ['a', 'b']: }\n  service { 's': ensure => running }\n  a::d { 'i': }\n}\n", "a/manifests/o.pp": "class a::o {\n  package { 'o': }\n}\n", "manifests/site.pp": "Class['a'] { noop => true }\n"},
			"review Package[a] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 overrides Class's attributes, which the reader doesn't take, in a statement that can declare, override, collect or relate resources\nreview Package[b] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 overrides Class's attributes, which the reader doesn't take, in a statement that can declare, override, collect or relate resources\nreview Service[s] modules/a/manifests/init.pp:3 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 overrides Class's attributes, which the reader doesn't take, in a statement that can declare, override, collect or relate resources\nreview Package[p-i] modules/a/manifests/d.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 overrides Class's attributes, which the reader doesn't take, in a statement that can declare, override, collect or relate resources\n"},
		{"collectors in a relationship in site.pp", map[string]string{"a/manifests/d.pp": "define a::d ($v = 'present') {\n  package { \"p-${title}\": ensure => $v }\n}\n", "a/manifests/init.pp": "class a ($ver = 'present') {\n  package { ['a', 'b']: }\n  service { 's': ensure => running }\n  a::d { 'i': }\n}\n", "a/manifests/o.pp": "class a::o {\n  package { 'o': }\n}\n", "manifests/site.pp": "Package <| |> -> Service <| |>\n"},
			"review Package[a] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 collects resources with <| |>, which the reader doesn't take, in a statement that can declare, override, collect or relate resources\nreview Package[b] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 collects resources with <| |>, which the reader doesn't take, in a statement that can declare, override, collect or relate resources\nreview Service[s] modules/a/manifests/init.pp:3 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 collects resources with <| |>, which the reader doesn't take, in a statement that can declare, override, collect or relate resources\nreview Package[p-i] modules/a/manifests/d.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 collects resources with <| |>, which the reader doesn't take, in a statement that can declare, override, collect or relate resources\n"},
		{"collectors of one type in site.pp", map[string]string{"a/manifests/d.pp": "define a::d ($v = 'present') {\n  package { \"p-${title}\": ensure => $v }\n}\n", "a/manifests/init.pp": "class a ($ver = 'present') {\n  package { ['a', 'b']: }\n  service { 's': ensure => running }\n  a::d { 'i': }\n}\n", "a/manifests/o.pp": "class a::o {\n  package { 'o': }\n}\n", "manifests/site.pp": "Package <| title == 'b' |> -> Package <| title == 'a' |>\n"},
			"review Package[a] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 collects resources with <| |>, which the reader doesn't take, in a statement that can declare, override, collect or relate resources\nreview Package[b] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 collects resources with <| |>, which the reader doesn't take, in a statement that can declare, override, collect or relate resources\nreview Service[s] modules/a/manifests/init.pp:3 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 collects resources with <| |>, which the reader doesn't take, in a statement that can declare, override, collect or relate resources\nreview Package[p-i] modules/a/manifests/d.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 collects resources with <| |>, which the reader doesn't take, in a statement that can declare, override, collect or relate resources\n"},
		{"collectors that refresh in site.pp", map[string]string{"a/manifests/d.pp": "define a::d ($v = 'present') {\n  package { \"p-${title}\": ensure => $v }\n}\n", "a/manifests/init.pp": "class a ($ver = 'present') {\n  package { ['a', 'b']: }\n  service { 's': ensure => running }\n  a::d { 'i': }\n}\n", "a/manifests/o.pp": "class a::o {\n  package { 'o': }\n}\n", "manifests/site.pp": "Package <| |> ~> Service <| |>\n"},
			"review Package[a] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 collects resources with <| |>, which the reader doesn't take, in a statement that can declare, override, collect or relate resources\nreview Package[b] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 collects resources with <| |>, which the reader doesn't take, in a statement that can declare, override, collect or relate resources\nreview Service[s] modules/a/manifests/init.pp:3 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 collects resources with <| |>, which the reader doesn't take, in a statement that can declare, override, collect or relate resources\nreview Package[p-i] modules/a/manifests/d.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 collects resources with <| |>, which the reader doesn't take, in a statement that can declare, override, collect or relate resources\n"},
		{"an exported collector that refreshes a reference in site.pp", map[string]string{"a/manifests/d.pp": "define a::d ($v = 'present') {\n  package { \"p-${title}\": ensure => $v }\n}\n", "a/manifests/init.pp": "class a ($ver = 'present') {\n  package { ['a', 'b']: }\n  service { 's': ensure => running }\n  a::d { 'i': }\n}\n", "a/manifests/o.pp": "class a::o {\n  package { 'o': }\n}\n", "manifests/site.pp": "Service <<| |>> ~> Package['b']\n"},
			"review Package[a] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 collects resources with <<| |>, which the reader doesn't take, in a statement that can declare, override, collect or relate resources\nreview Package[b] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 collects resources with <<| |>, which the reader doesn't take, in a statement that can declare, override, collect or relate resources\nreview Service[s] modules/a/manifests/init.pp:3 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 collects resources with <<| |>, which the reader doesn't take, in a statement that can declare, override, collect or relate resources\nreview Package[p-i] modules/a/manifests/d.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 collects resources with <<| |>, which the reader doesn't take, in a statement that can declare, override, collect or relate resources\n"},
		{"references in a relationship in site.pp", map[string]string{"a/manifests/d.pp": "define a::d ($v = 'present') {\n  package { \"p-${title}\": ensure => $v }\n}\n", "a/manifests/init.pp": "class a ($ver = 'present') {\n  package { ['a', 'b']: }\n  service { 's': ensure => running }\n  a::d { 'i': }\n}\n", "a/manifests/o.pp": "class a::o {\n  package { 'o': }\n}\n", "manifests/site.pp": "Package['b'] -> Package['a']\nPackage['a'] ~> Service['s']\n"},
			"review Package[a] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 has a relationship at top scope, which convert puppet -class doesn't follow\nreview Package[b] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 has a relationship at top scope, which convert puppet -class doesn't follow\nreview Service[s] modules/a/manifests/init.pp:3 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 has a relationship at top scope, which convert puppet -class doesn't follow\nreview Package[p-i] modules/a/manifests/d.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 has a relationship at top scope, which convert puppet -class doesn't follow\n"},
		{"a relationship with a class in site.pp", map[string]string{"a/manifests/d.pp": "define a::d ($v = 'present') {\n  package { \"p-${title}\": ensure => $v }\n}\n", "a/manifests/init.pp": "class a ($ver = 'present') {\n  package { ['a', 'b']: }\n  service { 's': ensure => running }\n  a::d { 'i': }\n}\n", "a/manifests/o.pp": "class a::o {\n  package { 'o': }\n}\n", "manifests/site.pp": "node default {\n  notify { 'n': before => Class['a'] }\n}\n"},
			"review Package[a] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 2 declares Notify at top scope, which convert puppet -class doesn't follow\nreview Package[b] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 2 declares Notify at top scope, which convert puppet -class doesn't follow\nreview Service[s] modules/a/manifests/init.pp:3 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 2 declares Notify at top scope, which convert puppet -class doesn't follow\nreview Package[p-i] modules/a/manifests/d.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 2 declares Notify at top scope, which convert puppet -class doesn't follow\n"},
		{"a relationship in an each in site.pp", map[string]string{"a/manifests/d.pp": "define a::d ($v = 'present') {\n  package { \"p-${title}\": ensure => $v }\n}\n", "a/manifests/init.pp": "class a ($ver = 'present') {\n  package { ['a', 'b']: }\n  service { 's': ensure => running }\n  a::d { 'i': }\n}\n", "a/manifests/o.pp": "class a::o {\n  package { 'o': }\n}\n", "manifests/site.pp": "['b'].each |$p| { Package[$p] -> Package['a'] }\n"},
			"review Package[a] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 iterates with each, which the converter follows only in a class or a defined type, in a statement that can declare, override, collect or relate resources\nreview Package[b] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 iterates with each, which the converter follows only in a class or a defined type, in a statement that can declare, override, collect or relate resources\nreview Service[s] modules/a/manifests/init.pp:3 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 iterates with each, which the converter follows only in a class or a defined type, in a statement that can declare, override, collect or relate resources\nreview Package[p-i] modules/a/manifests/d.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 iterates with each, which the converter follows only in a class or a defined type, in a statement that can declare, override, collect or relate resources\n"},
		{"a refresh in an each in site.pp", map[string]string{"a/manifests/d.pp": "define a::d ($v = 'present') {\n  package { \"p-${title}\": ensure => $v }\n}\n", "a/manifests/init.pp": "class a ($ver = 'present') {\n  package { ['a', 'b']: }\n  service { 's': ensure => running }\n  a::d { 'i': }\n}\n", "a/manifests/o.pp": "class a::o {\n  package { 'o': }\n}\n", "manifests/site.pp": "['b'].each |$p| { Package[$p] ~> Service['s'] }\n"},
			"review Package[a] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 iterates with each, which the converter follows only in a class or a defined type, in a statement that can declare, override, collect or relate resources\nreview Package[b] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 iterates with each, which the converter follows only in a class or a defined type, in a statement that can declare, override, collect or relate resources\nreview Service[s] modules/a/manifests/init.pp:3 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 iterates with each, which the converter follows only in a class or a defined type, in a statement that can declare, override, collect or relate resources\nreview Package[p-i] modules/a/manifests/d.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 iterates with each, which the converter follows only in a class or a defined type, in a statement that can declare, override, collect or relate resources\n"},
		{"an exec that notifies in an each in site.pp", map[string]string{"a/manifests/d.pp": "define a::d ($v = 'present') {\n  package { \"p-${title}\": ensure => $v }\n}\n", "a/manifests/init.pp": "class a ($ver = 'present') {\n  package { ['a', 'b']: }\n  service { 's': ensure => running }\n  a::d { 'i': }\n}\n", "a/manifests/o.pp": "class a::o {\n  package { 'o': }\n}\n", "manifests/site.pp": "['x'].each |$c| { exec { $c: command => '/bin/true', notify => Service['s'] } }\n"},
			"review Package[a] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 iterates with each, which the converter follows only in a class or a defined type, in a statement that can declare, override, collect or relate resources\nreview Package[b] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 iterates with each, which the converter follows only in a class or a defined type, in a statement that can declare, override, collect or relate resources\nreview Service[s] modules/a/manifests/init.pp:3 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 iterates with each, which the converter follows only in a class or a defined type, in a statement that can declare, override, collect or relate resources\nreview Package[p-i] modules/a/manifests/d.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 iterates with each, which the converter follows only in a class or a defined type, in a statement that can declare, override, collect or relate resources\n"},
		{"a class relationship in a test the reader skips in site.pp", map[string]string{"a/manifests/d.pp": "define a::d ($v = 'present') {\n  package { \"p-${title}\": ensure => $v }\n}\n", "a/manifests/init.pp": "class a ($ver = 'present') {\n  package { ['a', 'b']: }\n  service { 's': ensure => running }\n  a::d { 'i': }\n}\n", "a/manifests/o.pp": "class a::o {\n  package { 'o': }\n}\n", "manifests/site.pp": "if versioncmp($facts['puppetversion'], '7') > 0 { Class['a::o'] -> Class['a'] }\n"},
			"review Package[a] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 calls versioncmp, a function the reader doesn't take, in a statement that can declare, override, collect or relate resources\nreview Package[b] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 calls versioncmp, a function the reader doesn't take, in a statement that can declare, override, collect or relate resources\nreview Service[s] modules/a/manifests/init.pp:3 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 calls versioncmp, a function the reader doesn't take, in a statement that can declare, override, collect or relate resources\nreview Package[p-i] modules/a/manifests/d.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 calls versioncmp, a function the reader doesn't take, in a statement that can declare, override, collect or relate resources\n"},
		{"a resource-like class in site.pp", map[string]string{"a/manifests/d.pp": "define a::d ($v = 'present') {\n  package { \"p-${title}\": ensure => $v }\n}\n", "a/manifests/init.pp": "class a ($ver = 'present') {\n  package { ['a', 'b']: }\n  service { 's': ensure => running }\n  a::d { 'i': }\n}\n", "a/manifests/o.pp": "class a::o {\n  package { 'o': }\n}\n", "manifests/site.pp": "class { 'a': ver => 'latest' }\n"},
			"review Package[a] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 declares Class at top scope, which convert puppet -class doesn't follow\nreview Package[b] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 declares Class at top scope, which convert puppet -class doesn't follow\nreview Service[s] modules/a/manifests/init.pp:3 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 declares Class at top scope, which convert puppet -class doesn't follow\nreview Package[p-i] modules/a/manifests/d.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 declares Class at top scope, which convert puppet -class doesn't follow\n"},
		{"a resource-like class in a node", map[string]string{"a/manifests/d.pp": "define a::d ($v = 'present') {\n  package { \"p-${title}\": ensure => $v }\n}\n", "a/manifests/init.pp": "class a ($ver = 'present') {\n  package { ['a', 'b']: }\n  service { 's': ensure => running }\n  a::d { 'i': }\n}\n", "a/manifests/o.pp": "class a::o {\n  package { 'o': }\n}\n", "manifests/site.pp": "node default {\n  class { 'a': ver => 'latest' }\n}\n"},
			"review Package[a] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 2 declares Class at top scope, which convert puppet -class doesn't follow\nreview Package[b] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 2 declares Class at top scope, which convert puppet -class doesn't follow\nreview Service[s] modules/a/manifests/init.pp:3 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 2 declares Class at top scope, which convert puppet -class doesn't follow\nreview Package[p-i] modules/a/manifests/d.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 2 declares Class at top scope, which convert puppet -class doesn't follow\n"},
		{"a resource-like class with noop", map[string]string{"a/manifests/d.pp": "define a::d ($v = 'present') {\n  package { \"p-${title}\": ensure => $v }\n}\n", "a/manifests/init.pp": "class a ($ver = 'present') {\n  package { ['a', 'b']: }\n  service { 's': ensure => running }\n  a::d { 'i': }\n}\n", "a/manifests/o.pp": "class a::o {\n  package { 'o': }\n}\n", "manifests/site.pp": "class { 'a': noop => true }\n"},
			"review Package[a] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 declares Class at top scope, which convert puppet -class doesn't follow\nreview Package[b] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 declares Class at top scope, which convert puppet -class doesn't follow\nreview Service[s] modules/a/manifests/init.pp:3 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 declares Class at top scope, which convert puppet -class doesn't follow\nreview Package[p-i] modules/a/manifests/d.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 declares Class at top scope, which convert puppet -class doesn't follow\n"},
		{"a resource-like class in a stage", map[string]string{"a/manifests/d.pp": "define a::d ($v = 'present') {\n  package { \"p-${title}\": ensure => $v }\n}\n", "a/manifests/init.pp": "class a ($ver = 'present') {\n  package { ['a', 'b']: }\n  service { 's': ensure => running }\n  a::d { 'i': }\n}\n", "a/manifests/o.pp": "class a::o {\n  package { 'o': }\n}\n", "manifests/site.pp": "class { 'a': stage => 'pre' }\n"},
			"review Package[a] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 declares Class at top scope, which convert puppet -class doesn't follow\nreview Package[b] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 declares Class at top scope, which convert puppet -class doesn't follow\nreview Service[s] modules/a/manifests/init.pp:3 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 declares Class at top scope, which convert puppet -class doesn't follow\nreview Package[p-i] modules/a/manifests/d.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 declares Class at top scope, which convert puppet -class doesn't follow\n"},
		{"resource-like classes in a chain", map[string]string{"a/manifests/d.pp": "define a::d ($v = 'present') {\n  package { \"p-${title}\": ensure => $v }\n}\n", "a/manifests/init.pp": "class a ($ver = 'present') {\n  package { ['a', 'b']: }\n  service { 's': ensure => running }\n  a::d { 'i': }\n}\n", "a/manifests/o.pp": "class a::o {\n  package { 'o': }\n}\n", "manifests/site.pp": "class { 'a::o': } -> class { 'a': }\n"},
			"review Package[a] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 has a relationship at top scope, which convert puppet -class doesn't follow\nreview Package[b] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 has a relationship at top scope, which convert puppet -class doesn't follow\nreview Service[s] modules/a/manifests/init.pp:3 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 has a relationship at top scope, which convert puppet -class doesn't follow\nreview Package[p-i] modules/a/manifests/d.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 has a relationship at top scope, which convert puppet -class doesn't follow\n"},
		{"a resource-like class in an each", map[string]string{"a/manifests/d.pp": "define a::d ($v = 'present') {\n  package { \"p-${title}\": ensure => $v }\n}\n", "a/manifests/init.pp": "class a ($ver = 'present') {\n  package { ['a', 'b']: }\n  service { 's': ensure => running }\n  a::d { 'i': }\n}\n", "a/manifests/o.pp": "class a::o {\n  package { 'o': }\n}\n", "manifests/site.pp": "['a'].each |$c| { class { $c: ver => 'latest' } }\n"},
			"review Package[a] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 iterates with each, which the converter follows only in a class or a defined type, in a statement that can declare, override, collect or relate resources\nreview Package[b] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 iterates with each, which the converter follows only in a class or a defined type, in a statement that can declare, override, collect or relate resources\nreview Service[s] modules/a/manifests/init.pp:3 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 iterates with each, which the converter follows only in a class or a defined type, in a statement that can declare, override, collect or relate resources\nreview Package[p-i] modules/a/manifests/d.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 iterates with each, which the converter follows only in a class or a defined type, in a statement that can declare, override, collect or relate resources\n"},
		{"a resource-like class that requires a resource", map[string]string{"a/manifests/d.pp": "define a::d ($v = 'present') {\n  package { \"p-${title}\": ensure => $v }\n}\n", "a/manifests/init.pp": "class a ($ver = 'present') {\n  package { ['a', 'b']: }\n  service { 's': ensure => running }\n  a::d { 'i': }\n}\n", "a/manifests/o.pp": "class a::o {\n  package { 'o': }\n}\n", "manifests/site.pp": "class { 'a': require => Package['x'] }\n"},
			"review Package[a] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 declares Class at top scope, which convert puppet -class doesn't follow\nreview Package[b] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 declares Class at top scope, which convert puppet -class doesn't follow\nreview Service[s] modules/a/manifests/init.pp:3 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 declares Class at top scope, which convert puppet -class doesn't follow\nreview Package[p-i] modules/a/manifests/d.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 declares Class at top scope, which convert puppet -class doesn't follow\n"},
		{"create_resources in site.pp", map[string]string{"a/manifests/d.pp": "define a::d ($v = 'present') {\n  package { \"p-${title}\": ensure => $v }\n}\n", "a/manifests/init.pp": "class a ($ver = 'present') {\n  package { ['a', 'b']: }\n  service { 's': ensure => running }\n  a::d { 'i': }\n}\n", "a/manifests/o.pp": "class a::o {\n  package { 'o': }\n}\n", "manifests/site.pp": "create_resources('class', { 'a' => { 'ver' => 'latest' } })\n"},
			"review Package[a] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 calls create_resources, a function the reader doesn't take, in a statement that can declare, override, collect or relate resources\nreview Package[b] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 calls create_resources, a function the reader doesn't take, in a statement that can declare, override, collect or relate resources\nreview Service[s] modules/a/manifests/init.pp:3 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 calls create_resources, a function the reader doesn't take, in a statement that can declare, override, collect or relate resources\nreview Package[p-i] modules/a/manifests/d.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 calls create_resources, a function the reader doesn't take, in a statement that can declare, override, collect or relate resources\n"},
		{"ensure_resource in site.pp", map[string]string{"a/manifests/d.pp": "define a::d ($v = 'present') {\n  package { \"p-${title}\": ensure => $v }\n}\n", "a/manifests/init.pp": "class a ($ver = 'present') {\n  package { ['a', 'b']: }\n  service { 's': ensure => running }\n  a::d { 'i': }\n}\n", "a/manifests/o.pp": "class a::o {\n  package { 'o': }\n}\n", "manifests/site.pp": "ensure_resource('class', 'a', { 'ver' => 'latest' })\n"},
			"review Package[a] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 calls ensure_resource, a function the reader doesn't take, in a statement that can declare, override, collect or relate resources\nreview Package[b] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 calls ensure_resource, a function the reader doesn't take, in a statement that can declare, override, collect or relate resources\nreview Service[s] modules/a/manifests/init.pp:3 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 calls ensure_resource, a function the reader doesn't take, in a statement that can declare, override, collect or relate resources\nreview Package[p-i] modules/a/manifests/d.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 calls ensure_resource, a function the reader doesn't take, in a statement that can declare, override, collect or relate resources\n"},
		{"the common site.pp layouts", map[string]string{"a/manifests/d.pp": "define a::d ($v = 'present') {\n  package { \"p-${title}\": ensure => $v }\n}\n", "a/manifests/init.pp": "class a ($ver = 'present') {\n  package { ['a', 'b']: }\n  service { 's': ensure => running }\n  a::d { 'i': }\n}\n", "a/manifests/o.pp": "class a::o {\n  package { 'o': }\n}\n", "manifests/site.pp": "File { backup => false }\nExec { path => ['/usr/bin', '/bin'] }\n$role = lookup('role', String, 'first', 'base')\nnode default {\n  lookup('classes', Array[String], 'unique').include\n  include $classes\n  hiera_include('classes')\n  if $facts['os']['family'] == 'RedHat' { include epel }\n  ['x', 'y'].each |$c| { include $c }\n}\n"},
			"step package_a\nstep package_b\nstep service_s\nstep package_p_i\n"},
		{"a namespaced function in site.pp", map[string]string{"a/manifests/init.pp": "class a {\n  package { 'x': }\n}\n", "manifests/site.pp": "node default {\n  mymod::setup('x')\n}\n"},
			"review Package[x] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 2 calls mymod::setup, a function the reader doesn't take, in a statement that can declare, override, collect or relate resources\n"},
		{"a function the converter doesn't know in an each in site.pp", map[string]string{"a/manifests/init.pp": "class a {\n  package { 'x': }\n}\n", "manifests/site.pp": "$classes.each |$c| {\n  mymod::declare($c)\n}\n"},
			"review Package[x] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 iterates with each, which the converter follows only in a class or a defined type, in a statement that can declare, override, collect or relate resources\n"},
		{"a declaring call in an interpolation in site.pp", map[string]string{"a/manifests/init.pp": "class a {\n  package { 'x': }\n}\n", "manifests/site.pp": "$x = \"${create_resources('class', $h)}\"\n"},
			"review Package[x] modules/a/manifests/init.pp:2 may be changed by what the converter can't follow: the main manifest's manifests/site.pp line 1 interpolates something other than a variable, which the reader doesn't take, in a statement that can declare, override, collect or relate resources\n"},
		{"a lookup with a merge in site.pp", map[string]string{"a/manifests/init.pp": "class a {\n  package { 'x': }\n}\n", "manifests/site.pp": "node default {\n  lookup('classes', {merge => unique}).include\n}\n"},
			"step package_x\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := summary(t, c.files); got != c.want {
				t.Errorf("got:\n%s\nwant:\n%s", got, c.want)
			}
		})
	}
}

// Caps hold a catalog that would take the machine: a define that declares
// itself, text or arrays doubled by assignments, and arrays of references
// on both sides of an arrow.
func TestConvertClassLimits(t *testing.T) {
	list := func(n int, p string) string {
		var b []string
		for i := 0; i < n; i++ {
			b = append(b, "'"+p+strconv.Itoa(i)+"'")
		}
		return strings.Join(b, ", ")
	}
	doubled := func(arr bool) string {
		var b strings.Builder
		b.WriteString("class a {\n  $v0 = 'xxxxxxxxxxxxxxxx'\n")
		if arr {
			b.WriteString("  $v0 = ['x']\n")
		}
		for i := 1; i <= 20; i++ {
			p, n := strconv.Itoa(i-1), strconv.Itoa(i)
			if arr {
				b.WriteString("  $w" + n + " = [$w" + p + ", $w" + p + "]\n")
			} else {
				b.WriteString("  $v" + n + " = \"${v" + p + "}${v" + p + "}\"\n")
			}
		}
		if arr {
			b.WriteString("  package { 'p': ensure => $w20 }\n}\n")
		} else {
			b.WriteString("  package { $v20: }\n}\n")
		}
		return b.String()
	}
	for _, c := range []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"a define that declares itself", map[string]string{"a/manifests/init.pp": "class a { a::d { 'x': } }\n", "a/manifests/d.pp": "define a::d { a::d { \"${title}x\": } }\n"},
			"more than the converter follows"},
		{"doubled text", map[string]string{"a/manifests/init.pp": doubled(false)}, "builds text longer than 1048576 bytes"},
		{"doubled arrays", map[string]string{"a/manifests/init.pp": strings.Replace(doubled(true), "  $v0 = 'xxxxxxxxxxxxxxxx'\n  $v0 = ['x']\n", "  $w0 = ['x']\n", 1)},
			"builds more than 100000 values"},
		{"text doubled in many assignments", map[string]string{"a/manifests/init.pp": "class a {\n  $a = '" + strings.Repeat("x", 100_000) + "'\n" + func() string {
			var b strings.Builder
			for i := 0; i < 200; i++ {
				b.WriteString("  $b" + strconv.Itoa(i) + " = \"${a}${a}\"\n")
			}
			return b.String()
		}() + "}\n"}, "builds more than 16777216 bytes of text in all"},
		{"arrays on both sides of an arrow", map[string]string{"a/manifests/init.pp": "class a {\n  notify { [" + list(1100, "u") + "]: }\n  notify { [" + list(1100, "v") + "]: }\n  Notify[" + list(1100, "u") + "] -> Notify[" + list(1100, "v") + "]\n}\n"},
			"has more than 1000000 relationships"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := summary(t, c.files); !strings.Contains(got, c.want) {
				t.Errorf("got:\n%s\nwant %q", got, c.want)
			}
		})
	}
}

// A value from a variable named like a secret, or that looks like one,
// never reaches the circuit, the report or a reason, and what uses it
// stays for review.
func TestConvertClassSecrets(t *testing.T) {
	for _, src := range []string{
		"class a ($db_password = 'hunter2secret', $api_token = 'tok123secret') {\n  exec { \"mysql -uroot -p${db_password} -e 'x'\": }\n  package { \"pkg-${db_password}\": ensure => $api_token }\n  $copy = $db_password\n  a::d { $copy: }\n  service { 'y': ensure => running, name => \"${api_token}\" }\n}\n",
		"class a ($db_password = 'hunter2secret') {\n  $copy = $db_password\n  package { 'x': require => Package[$copy] }\n}\n",
		"class a ($db_password = 'hunter2secret') {\n  fail(\"bad password ${db_password}\")\n}\n",
		"class a ($db_password = 'hunter2secret') {\n  include \"x_${db_password}\"\n  class { \"y_${db_password}\": }\n  contain [\"z_${db_password}\"]\n}\n",
		"class a {\n  $h = { 'password' => 'hunter2secret' }\n  package { $h['password']: }\n  package { 'q': ensure => 'password=tok123secret' }\n}\n",
	} {
		dir := t.TempDir()
		for p, s := range map[string]string{"a/manifests/init.pp": src, "a/manifests/d.pp": "define a::d { package { \"d-${title}\": } }\n"} {
			full := filepath.Join(dir, "modules", filepath.FromSlash(p))
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(s), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		res, err := ConvertClass(dir, "a")
		if err != nil {
			t.Fatal(err)
		}
		var report strings.Builder
		convert.Report(res, &report, true)
		all := string(res.HCL) + report.String()
		for _, is := range append(res.Review, res.Notes...) {
			all += is.Task + is.Reason
		}
		for _, secret := range []string{"hunter2secret", "tok123secret"} {
			if strings.Contains(all, secret) {
				t.Errorf("%s shows %s:\n%s", src, secret, all)
			}
		}
		if len(res.Review) == 0 {
			t.Errorf("%s left nothing for review", src)
		}
		if res.Converted != 0 {
			t.Errorf("%s converted %d resources:\n%s", src, res.Converted, res.HCL)
		}
	}
}

// A modulepath note is a TODO(convert) line in the circuit as well as in
// the report, and a main manifest that's a link to a directory in the
// control repo is read.
func TestConvertClassCircuitNotes(t *testing.T) {
	dir := t.TempDir()
	for p, s := range map[string]string{
		"modules/a/manifests/init.pp": "class a {\n  package { 'x': }\n}\n",
		"environment.conf":            "modulepath = modules:/opt/elsewhere:$basemodulepath\n",
		"site/site.pp":                "Package { ensure => latest }\n",
	} {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("site", filepath.Join(dir, "manifests")); err != nil {
		t.Skipf("can't make a symlink here: %v", err)
	}
	res, err := ConvertClass(dir, "a")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Notes) != 1 || strings.Count(string(res.HCL), "TODO(convert): modulepath (environment.conf) lists /opt/elsewhere") != 1 {
		t.Errorf("notes %v, circuit:\n%s", res.Notes, res.HCL)
	}
	if len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, "the resource defaults for Package at manifests/site.pp line 1") {
		t.Errorf("review %v", res.Review)
	}
}
