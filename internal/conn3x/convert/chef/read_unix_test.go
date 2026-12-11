// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build unix

package chef

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// A cookbook is someone else's code: a link is followed only to a file or
// directory in the cookbook or the cookbook path, as convert salt follows
// one only inside the state tree, and only regular files are read.
func TestLinks(t *testing.T) {
	outside := t.TempDir()
	for p, src := range map[string]string{"hosts": "package 'secret'\n", "attrs/default.rb": "system 'id'\n", "b/metadata.rb": "name 'b'\n"} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(outside, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(outside, p), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name string
		mk   func(path, book string) error
		want string
	}{
		{"file out", func(path, book string) error {
			return os.Symlink(filepath.Join(outside, "hosts"), filepath.Join(book, "recipes", "default.rb"))
		}, "recipes/default.rb: openat recipes/default.rb: path escapes from parent; the converter reads only what's in the cookbook, and follows no link out of it"},
		{"metadata out", func(path, book string) error {
			if err := os.Remove(filepath.Join(book, "metadata.rb")); err != nil {
				return err
			}
			return os.Symlink(filepath.Join(outside, "b", "metadata.rb"), filepath.Join(book, "metadata.rb"))
		}, "metadata.rb: openat metadata.rb: path escapes"},
		{"directory out", func(path, book string) error {
			return os.Symlink(filepath.Join(outside, "attrs"), filepath.Join(book, "attributes"))
		}, "attributes: openat attributes: path escapes"},
		{"library directory out", func(path, book string) error {
			return os.Symlink(outside, filepath.Join(book, "libraries"))
		}, "libraries: openat libraries: path escapes"},
		{"cookbook out", func(path, book string) error {
			if err := os.WriteFile(filepath.Join(book, "metadata.rb"), []byte("name 'a'\ndepends 'b'\n"), 0o644); err != nil {
				return err
			}
			return os.Symlink(filepath.Join(outside, "b"), filepath.Join(path, "b"))
		}, "follows no link out of the cookbook path"},
		{"FIFO", func(path, book string) error {
			return syscall.Mkfifo(filepath.Join(book, "recipes", "default.rb"), 0o644)
		}, "recipes/default.rb isn't a regular file"},
		// A cookbook's files are its own: one linked to a file beside it
		// in the cookbook path is out of it too.
		{"sibling", func(path, book string) error {
			if err := os.WriteFile(filepath.Join(path, "shared.rb"), []byte("package 'git'\n"), 0o644); err != nil {
				return err
			}
			return os.Symlink(filepath.Join(path, "shared.rb"), filepath.Join(book, "recipes", "default.rb"))
		}, "recipes/default.rb: openat recipes/default.rb: path escapes"},
		{"in", func(path, book string) error {
			if err := os.WriteFile(filepath.Join(book, "shared.rb"), []byte("package 'git'\n"), 0o644); err != nil {
				return err
			}
			return os.Symlink(filepath.Join("..", "shared.rb"), filepath.Join(book, "recipes", "default.rb"))
		}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			path := t.TempDir()
			book := filepath.Join(path, "a")
			if err := os.MkdirAll(filepath.Join(book, "recipes"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(book, "metadata.rb"), []byte("name 'a'\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := c.mk(path, book); err != nil {
				t.Fatal(err)
			}
			res, err := Convert(book, "", []string{path})
			if c.want == "" {
				if err != nil || res.Converted != 1 {
					t.Fatalf("%v, converted %d", err, res.Converted)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "secret") {
				t.Fatalf("got %v", err)
			}
		})
	}
}
