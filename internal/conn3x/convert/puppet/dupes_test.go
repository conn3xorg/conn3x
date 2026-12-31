// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"encoding/json"
	"maps"
	"os"
	"strings"
	"testing"
)

// TestDupesMatchOpenVox holds the catalog to what puppet.gen.sh recorded
// in dupes.openvox.json and, for vcsrepo and apt::source,
// dupes-forge.openvox.json: OpenVox refuses a second resource of each
// type the converter converts by the key of one already declared, as
// dupes.go has it, and takes two execs with one command. So the
// converter writes one step for each resource, never two for one.
func TestDupesMatchOpenVox(t *testing.T) {
	ov := map[string]string{}
	for file, n := range map[string]int{"testdata/dupes.openvox.json": 41, "testdata/dupes-forge.openvox.json": 5} {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var rec map[string]string
		if err := json.Unmarshal(b, &rec); err != nil {
			t.Fatal(err)
		}
		if len(rec) != n {
			t.Fatalf("%s has %d classes", file, len(rec))
		}
		maps.Copy(ov, rec)
	}
	for class, got := range ov {
		t.Run(class, func(t *testing.T) {
			c, err := compileClass("testdata/dupes", class, "", nil)
			if err != nil {
				t.Fatal(err)
			}
			defer c.root.Close()
			switch {
			case got == "ok" && c.failed != "":
				t.Errorf("refused, where OpenVox took it: %s", c.failed)
			case got == "ok" && len(c.sorted) != 2:
				t.Errorf("%d resources", len(c.sorted))
			case got != "ok" && !strings.Contains(c.failed, "which Puppet refuses"):
				t.Errorf("took it, where OpenVox refused it with %q: %q", got, c.failed)
			}
		})
	}
}

// Where Puppet's key isn't one the converter can settle, or the type isn't
// one it converts, two resources by one name aren't refused: each goes on,
// or to review, as on main.
func TestDupesNotRefused(t *testing.T) {
	for _, src := range []string{
		// tidy isn't converted, so both stay for review.
		"class a {\n  tidy { '/srv/x': }\n  tidy { 't2': path => '/srv/x' }\n}\n",
		"class a {\n  tidy { 't2': path => '/srv/x' }\n  tidy { '/srv/x': }\n}\n",
		// An exec's command as another's title, either way round.
		"class a {\n  exec { '/bin/true': creates => '/' }\n  exec { 'a': command => '/bin/true', creates => '/' }\n}\n",
		// A provider the converter can't settle.
		"class a {\n  package { 'foo': ensure => absent }\n  package { 'foo2': name => 'foo', provider => lookup('p') }\n}\n",
		// Package defaults from another class, which may reach it by dynamic scope.
		"class a {\n  include a::b\n  package { 'foo': ensure => absent }\n  package { 'foo2': name => 'foo', provider => 'gem' }\n}\nclass a::b {\n  Package { provider => 'gem' }\n}\n",
		// Defaults in a::b, which may reach a::c's package and not a's.
		"class a {\n  package { 'foo': ensure => absent }\n  include a::b\n}\nclass a::b {\n  Package { provider => 'gem' }\n  include a::c\n}\nclass a::c {\n  package { 'foo2': name => 'foo' }\n}\n",
		// Defaults that set the name.
		"class a {\n  Package { name => 'foo' }\n  package { 'foo': }\n  package { 'bar': provider => 'gem' }\n}\n",
	} {
		t.Run(src, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.MkdirAll(dir+"/modules/a/manifests", 0o755); err != nil {
				t.Fatal(err)
			}
			// Each class a::X after the first goes in X.pp.
			for i, part := range strings.Split(src, "class a::") {
				name, body := "init", part
				if i > 0 {
					name, body = part[:1], "class a::"+part
				}
				if err := os.WriteFile(dir+"/modules/a/manifests/"+name+".pp", []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			c, err := compileClass(dir, "a", "", nil)
			if err != nil {
				t.Fatal(err)
			}
			defer c.root.Close()
			if c.failed != "" || len(c.sorted) != 2 {
				t.Errorf("%d resources, refused: %q", len(c.sorted), c.failed)
			}
		})
	}
}

// A file that sets no path has its title as its path, held unique
// cleaned against the others' paths: file_slash and file_double in
// dupes.openvox.json together.
func TestDupesFileTitleCleaned(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(dir+"/modules/a/manifests", 0o755); err != nil {
		t.Fatal(err)
	}
	src := "class a {\n  file { '/srv//x/': ensure => absent }\n  file { 'b': ensure => absent, path => '/srv/x' }\n}\n"
	if err := os.WriteFile(dir+"/modules/a/manifests/init.pp", []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := compileClass(dir, "a", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.root.Close()
	if !strings.Contains(c.failed, "which Puppet refuses") {
		t.Errorf("took it: %q", c.failed)
	}
}
