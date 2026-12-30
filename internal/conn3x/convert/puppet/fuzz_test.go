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
// cases' shapes; go test -fuzz FuzzConvertClass looks further.
func FuzzConvertClass(f *testing.F) {
	for _, dir := range []string{"testdata/order/modules/order/manifests", "testdata/class/modules/web/manifests"} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			f.Fatal(err)
		}
		for _, e := range entries {
			b, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				f.Fatal(err)
			}
			src := strings.NewReplacer("order::", "a::", "class web ", "class a ", "web::", "a::").Replace(string(b))
			f.Add(strings.Replace(src, "class a::"+strings.TrimSuffix(e.Name(), ".pp")+" ", "class a ", 1))
		}
	}
	for _, s := range []string{
		"class a { contain a }\n",
		"class a { require a\n  package { 'x': } -> package { 'y': } <- Package['x'] }\n",
		"class a ($p = 'x', $db_password = 's3cret') {\n  if $p == 'X' { package { $p: ensure => latest } } else { fail('no') }\n  service { \"s-${db_password}\": }\n  a::d { [$p, 'z']: v => $p }\n}\n",
		"class a { $l = [1, 2]\n  case $l[-1] { 2, String: { package { 'two': } } default: { } } }\n",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, src string) {
		dir := t.TempDir()
		m := filepath.Join(dir, "modules", "a", "manifests")
		if err := os.MkdirAll(m, 0o755); err != nil {
			t.Fatal(err)
		}
		for name, s := range map[string]string{"init.pp": src, "d.pp": "define a::d ($v = 'v') { package { \"d-${title}\": ensure => $v } }\n"} {
			if err := os.WriteFile(filepath.Join(m, name), []byte(s), 0o600); err != nil {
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
