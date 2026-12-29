// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build unix

package chef

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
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
		// A dependency may be a link to a directory inside the path.
		{"cookbook in", func(path, book string) error {
			if err := os.WriteFile(filepath.Join(book, "metadata.rb"), []byte("name 'a'\ndepends 'b'\n"), 0o644); err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Join(path, "x"), 0o755); err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(path, "x", "metadata.rb"), []byte("name 'b'\n"), 0o644); err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(book, "recipes", "default.rb"), []byte("package 'git'\n"), 0o644); err != nil {
				return err
			}
			return os.Symlink("x", filepath.Join(path, "b"))
		}, ""},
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

// A FIFO where Chef looks for a directory is an error, not a hang.
func TestFIFODir(t *testing.T) {
	book := filepath.Join(t.TempDir(), "a")
	if err := os.MkdirAll(book, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(book, "metadata.rb"), []byte("name 'a'\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(book, "libraries"), 0o644); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := Convert(book, "", []string{filepath.Dir(book)})
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "libraries isn't a directory") {
			t.Fatalf("got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Convert hung on a FIFO named libraries")
	}
}

// A FIFO in the cookbook path named like a dependency isn't the
// cookbook, and isn't opened.
func TestFIFODep(t *testing.T) {
	path := t.TempDir()
	book := filepath.Join(path, "a")
	if err := os.MkdirAll(book, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(book, "metadata.rb"), []byte("name 'a'\ndepends 'b'\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(path, "b"), 0o644); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := Convert(book, "", []string{path})
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "a depends on the cookbook b, which isn't in") {
			t.Fatalf("got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Convert hung on a FIFO named b")
	}
}

// Chef doesn't descend into a linked recipes/ or other cookbook directory,
// so the run goes to review rather than converting what Chef wouldn't run.
func TestLinkedDir(t *testing.T) {
	for _, d := range []string{"recipes", "attributes", "libraries", "resources", "providers", "definitions", "ohai"} {
		t.Run(d, func(t *testing.T) {
			book := filepath.Join(t.TempDir(), "a")
			if err := os.MkdirAll(filepath.Join(book, "real"), 0o755); err != nil {
				t.Fatal(err)
			}
			for p, src := range map[string]string{"metadata.rb": "name 'a'\n", "real/default.rb": "package 'git'\n"} {
				if err := os.WriteFile(filepath.Join(book, p), []byte(src), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink("real", filepath.Join(book, d)); err != nil {
				t.Fatal(err)
			}
			res, err := Convert(book, "", []string{filepath.Dir(book)})
			if err != nil || res.Converted != 0 || len(res.Review) == 0 || res.Review[0].File != "a/"+d+"/" || !strings.Contains(res.Review[0].Reason, "is a link to a directory, which Chef doesn't look in") {
				t.Fatalf("%v: %+v", err, res)
			}
		})
	}
}

// A cookbook_file's source is read only from a regular file in the
// cookbook: a link out of it, or a FIFO, is no source; a link inside it is.
func TestCookbookFileLinks(t *testing.T) {
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "motd"), []byte("secret\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		mk   func(files string) error
		want string // the reason, or "" when it converts
	}{
		{"file out", func(files string) error {
			return os.Symlink(filepath.Join(outside, "motd"), filepath.Join(files, "default", "motd"))
		}, "has the source motd, which isn't a file in the cookbook's files/"},
		{"files/ out", func(files string) error {
			if err := os.RemoveAll(files); err != nil {
				return err
			}
			return os.Symlink(outside, files)
		}, "has the source motd, which isn't a file in the cookbook's files/"},
		{"FIFO", func(files string) error { return syscall.Mkfifo(filepath.Join(files, "default", "motd"), 0o644) }, "has the source motd, which isn't a file in the cookbook's files/"},
		{"link inside", func(files string) error {
			return os.Symlink("../../metadata.rb", filepath.Join(files, "default", "motd"))
		}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			book := filepath.Join(t.TempDir(), "a")
			if err := os.MkdirAll(filepath.Join(book, "recipes"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(book, "files", "default"), 0o755); err != nil {
				t.Fatal(err)
			}
			for p, src := range map[string]string{"metadata.rb": "name 'a'\n", "recipes/default.rb": "cookbook_file '/etc/motd'\n"} {
				if err := os.WriteFile(filepath.Join(book, p), []byte(src), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if err := c.mk(filepath.Join(book, "files")); err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				res, err := Convert(book, "", []string{filepath.Dir(book)})
				switch {
				case err != nil:
					t.Error(err)
				case c.want == "" && (len(res.Review) != 0 || string(res.Files["files/a/default/motd"]) != "name 'a'\n"):
					t.Errorf("%+v %q", res.Review, res.Files)
				case c.want != "" && (len(res.Review) != 1 || res.Review[0].Reason != c.want || len(res.Files) != 0):
					t.Errorf("%+v", res.Review)
				}
			}()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("Convert hung")
			}
		})
	}
}

// A repository key read from files/ through a link converts when the link
// stays in the cookbook, and stays for review when it leads out of it.
func TestKeyFileLinks(t *testing.T) {
	outside := t.TempDir()
	armored := "-----BEGIN PGP PUBLIC KEY BLOCK-----\nx\n-----END PGP PUBLIC KEY BLOCK-----\n"
	if err := os.WriteFile(filepath.Join(outside, "k.asc"), []byte(armored), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, target, want string }{
		{"inside", "../real.asc", ""},
		{"outside", filepath.Join(outside, "k.asc"), "has the key k.asc, which isn't a file in the cookbook's files/"},
	} {
		t.Run(c.name, func(t *testing.T) {
			book := filepath.Join(t.TempDir(), "a")
			for p, src := range map[string]string{"metadata.rb": "name 'a'\n", "files/real.asc": armored,
				"recipes/default.rb": "apt_repository 'a' do\n  uri 'https://x.example/deb'\n  distribution 'trixie'\n  components ['main']\n  key 'k.asc'\nend\n"} {
				if err := os.MkdirAll(filepath.Dir(filepath.Join(book, p)), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(book, p), []byte(src), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.MkdirAll(filepath.Join(book, "files", "default"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(c.target, filepath.Join(book, "files", "default", "k.asc")); err != nil {
				t.Fatal(err)
			}
			res, err := Convert(book, "", []string{filepath.Dir(book)})
			switch {
			case err != nil:
				t.Fatal(err)
			case c.want == "" && (len(res.Review) != 0 || string(res.Files["files/a/default/k.asc"]) != armored):
				t.Errorf("%+v %q", res.Review, res.Files)
			case c.want != "" && (len(res.Review) != 1 || !strings.HasPrefix(res.Review[0].Reason, c.want) || len(res.Files) != 0):
				t.Errorf("%+v", res.Review)
			}
		})
	}
}

// A role or environment is read only from the repo, as a regular file.
func TestRepoDocFiles(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "x.json")
	if err := os.WriteFile(outside, []byte(`{"run_list": ["recipe[s]"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, file, env string
		mk              func(path string) error
		want            string
	}{
		{"role link out", "roles/r.json", "", func(p string) error { return os.Symlink(outside, p) }, "path escapes from parent"},
		{"role FIFO", "roles/r.rb", "", func(p string) error { return syscall.Mkfifo(p, 0o644) }, "roles/r.rb isn't a regular file"},
		{"environment link out", "environments/e.json", "e", func(p string) error { return os.Symlink(outside, p) }, "path escapes from parent"},
		{"environment FIFO", "environments/e.json", "e", func(p string) error { return syscall.Mkfifo(p, 0o644) }, "environments/e.json isn't a regular file"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir, _ := chefRepoOf(t, "", nil, nil)
			p := filepath.Join(dir, c.file)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := c.mk(p); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				list := "role[r]"
				if c.env != "" {
					list = "recipe[s]"
				}
				_, err := ConvertRepo(dir, list, "", c.env, nil)
				done <- err
			}()
			select {
			case err := <-done:
				if err == nil || !strings.Contains(err.Error(), c.want) {
					t.Errorf("want an error with %q, got %v", c.want, err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("blocked reading the repo")
			}
		})
	}
}

// A node's JSON is someone else's data too: it's read only from the nodes
// directory, as a regular file, and no larger than maxNode.
func TestNodeFiles(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "x.json")
	if err := os.WriteFile(outside, []byte(`{"name": "x"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		mk   func(dir string) error
		want string
	}{
		{"link out", func(dir string) error { return os.Symlink(outside, filepath.Join(dir, "x.json")) }, "path escapes from parent"},
		{"FIFO", func(dir string) error { return syscall.Mkfifo(filepath.Join(dir, "x.json"), 0o644) }, "x.json isn't a regular file"},
		{"too large", func(dir string) error {
			if err := os.WriteFile(filepath.Join(dir, "x.json"), nil, 0o644); err != nil {
				return err
			}
			return os.Truncate(filepath.Join(dir, "x.json"), maxNode+1)
		}, "x.json is larger than 16 MiB"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := c.mk(dir); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				_, err := ConvertRepo("testdata", "", dir, "", nil)
				done <- err
			}()
			select {
			case err := <-done:
				if err == nil || !strings.Contains(err.Error(), c.want) {
					t.Errorf("want an error with %q, got %v", c.want, err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("blocked reading the nodes")
			}
		})
	}
}

// A data bag item that links out of the chef-repo, or is a FIFO, stays
// for review unread.
func TestBagLinks(t *testing.T) {
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "i.json"), []byte(`{"u": "hunter2"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, mk := range map[string]func(b string) error{
		"item link": func(b string) error { return os.Symlink(filepath.Join(outside, "i.json"), filepath.Join(b, "i.json")) },
		"bag link": func(b string) error {
			return errors.Join(os.Remove(b), os.Symlink(outside, b))
		},
		"FIFO": func(b string) error { return syscall.Mkfifo(filepath.Join(b, "i.json"), 0o644) },
	} {
		t.Run(name, func(t *testing.T) {
			dir, _ := chefRepoOf(t, "file '/v' do\n  content data_bag_item('b', 'i')['u']\nend\n", nil, nil)
			b := filepath.Join(dir, "data_bags", "b")
			if err := os.MkdirAll(b, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := mk(b); err != nil {
				t.Fatal(err)
			}
			res, err := ConvertRepo(dir, "recipe[s]", "", "", nil)
			if err != nil {
				t.Fatal(err)
			}
			all, _ := json.Marshal(res)
			if len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, "the converter can't read") || strings.Contains(string(all), "hunter2") {
				t.Errorf("review %+v\n%s", res.Review, res.HCL)
			}
		})
	}
}

// A FIFO where a policy's lock directory or a cookbook's source would be
// is an error, and the converter doesn't wait on it.
func TestPolicyFIFO(t *testing.T) {
	for _, c := range []struct{ name, lock, source, want string }{
		{"lock directory", "fifo/p.lock.json", "s", "isn't a directory the converter reads a lock from"},
		{"source", "p.lock.json", "fifo", "isn't a directory in the chef-repo"},
	} {
		t.Run(c.name, func(t *testing.T) {
			repo := t.TempDir()
			lock := `{"name": "p", "run_list": ["recipe[s]"], "cookbook_locks": {"s": {"version": "1.0.0", "source": "` + c.source + `"}}}`
			if err := os.WriteFile(filepath.Join(repo, "p.lock.json"), []byte(lock), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := syscall.Mkfifo(filepath.Join(repo, "fifo"), 0o644); err != nil {
				t.Fatal(err)
			}
			_, err := ConvertPolicy(repo, filepath.Join(repo, c.lock), "", "prod", nil)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want an error with %q, got %v", c.want, err)
			}
		})
	}
}
