// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build unix

package salt

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// top.sls, the pillar top file, the roster, the master config and the
// grains file are read as find reads an SLS: a FIFO, which would block the
// run, or a file too large, is an error naming why; a link in the state or
// pillar tree is refused, and a link named on the command line followed.
func TestReadOnlyRegularFiles(t *testing.T) {
	big := func(dir, name string, size int64) string {
		p := filepath.Join(dir, name)
		f, err := os.Create(p)
		if err == nil {
			err = f.Truncate(size)
		}
		if err == nil {
			err = f.Close()
		}
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	fifo := func(p string) string {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(p, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	tree := func() (string, string) {
		dir := writeTree(t, map[string]string{"top.sls": "base:\n  '*':\n    - s\n", "s.sls": "x:\n  pkg.installed: []\n", "roster": "web1: 10.0.0.1\n", "master": "roster_defaults:\n  user: deploy\n", "grains.json": `{"web1": {}}`})
		if err := os.Mkdir(filepath.Join(dir, "p"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "p", "top.sls"), []byte("base: {}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		return dir, filepath.Join(dir, "p")
	}
	for name, tc := range map[string]struct {
		set  func(dir, pdir string)
		want string
	}{
		"top.sls FIFO":        {func(dir, _ string) { fifo(filepath.Join(dir, "top.sls")) }, "top.sls isn't a regular file"},
		"pillar top.sls FIFO": {func(_, pdir string) { fifo(filepath.Join(pdir, "top.sls")) }, "top.sls isn't a regular file"},
		"roster FIFO":         {func(dir, _ string) { fifo(filepath.Join(dir, "roster")) }, "roster isn't a regular file"},
		"master FIFO":         {func(dir, _ string) { fifo(filepath.Join(dir, "master")) }, "master isn't a regular file"},
		"grains FIFO":         {func(dir, _ string) { fifo(filepath.Join(dir, "grains.json")) }, "grains.json isn't a regular file"},
		"top.sls link": {func(dir, _ string) {
			if err := os.Rename(filepath.Join(dir, "top.sls"), filepath.Join(dir, "real.sls")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("real.sls", filepath.Join(dir, "top.sls")); err != nil {
				t.Fatal(err)
			}
		}, "top.sls isn't a regular file, such as a link or a FIFO"},
		"roster too large": {func(dir, _ string) { big(dir, "roster", maxSLS+1) }, "roster is larger than 10 MiB"},
		"master too large": {func(dir, _ string) { big(dir, "master", maxSLS+1) }, "master is larger than 10 MiB"},
		"grains too large": {func(dir, _ string) { big(dir, "grains.json", maxGrains+1) }, "grains.json is larger than 64 MiB"},
		// The person named the roster, so a link to a regular file is read.
		"roster link": {func(dir, _ string) {
			if err := os.Rename(filepath.Join(dir, "roster"), filepath.Join(dir, "roster.real")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("roster.real", filepath.Join(dir, "roster")); err != nil {
				t.Fatal(err)
			}
		}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			dir, pdir := tree()
			tc.set(dir, pdir)
			_, err := ConvertTopGrains(dir, filepath.Join(dir, "roster"), pdir, filepath.Join(dir, "master"), filepath.Join(dir, "grains.json"))
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("%v, want none", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("%v, want %q", err, tc.want)
			}
		})
	}
}
