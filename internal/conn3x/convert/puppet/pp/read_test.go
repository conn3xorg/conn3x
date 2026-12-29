// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package pp

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
)

// ReadFile reads only through its root: a symlink in it to a file
// outside isn't followed, one to a file inside is, and neither a
// directory nor a file past maxSize is read.
func TestReadFile(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "secret.pp")
	if err := os.WriteFile(outside, []byte("include secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name, src string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("manifests/init.pp", "class a {\n  package { 'b': }\n}\n")
	write("manifests/big.pp", strings.Repeat("#", maxSize+10))
	if err := os.Symlink(outside, filepath.Join(dir, "manifests", "out.pp")); err != nil {
		t.Skipf("can't make a symlink here: %v", err)
	}
	if err := os.Symlink("init.pp", filepath.Join(dir, "manifests", "in.pp")); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	for _, name := range []string{"manifests/init.pp", "manifests/in.pp"} {
		f, err := ReadFile(root, name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		want := "1: class a() {\n  2: package { 2:\"b\": }\n}\n"
		if got := dump(f); got != want || f.Name != name {
			t.Errorf("%s: got %s %q, want %q", name, f.Name, got, want)
		}
	}
	if _, err := ReadFile(root, "manifests/out.pp"); err == nil {
		t.Error("read a symlink to a file outside the root")
	}
	if _, err := ReadFile(root, "manifests"); !errors.Is(err, convert.ErrNotRegular) {
		t.Errorf("read a directory: %v", err)
	}
	if f, err := ReadFile(root, "manifests/big.pp"); err != nil || dump(f) != "REFUSED manifests/big.pp:1: is larger than 1048576 bytes\n" {
		t.Errorf("read a file past maxSize: %v %q", err, dump(f))
	}
	if _, err := ReadFile(nil, "manifests/init.pp"); !errors.Is(err, ErrNoRoot) {
		t.Errorf("read without a root: %v", err)
	}
}
