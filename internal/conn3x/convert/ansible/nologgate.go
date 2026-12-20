// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
)

// noLogAnywhere is the coarse gate in front of the per-name secret scan:
// it reports whether no_log, in any case, is in any file under root, the
// playbook's or the role's directory dir, by its raw bytes, so no anchor,
// merge, Jinja or spelling can hide it, or in an ansible.cfg Ansible
// could read: in dir or any directory above it, the converter's working
// directory, ~/.ansible.cfg or /etc/ansible/ansible.cfg; or whether a
// file there can't be read, or ANSIBLE_NO_LOG or ANSIBLE_CONFIG is set in
// the converter's environment. Then every default and play var is
// withheld (#2220 rescan 15).
func noLogAnywhere(root *os.Root, dir string) bool {
	if os.Getenv("ANSIBLE_NO_LOG") != "" || os.Getenv("ANSIBLE_CONFIG") != "" || cfgNoLog(dir) {
		return true
	}
	found := false
	err := fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && d.Name() == ".git" && p != ".":
			return fs.SkipDir // Ansible reads nothing there
		case d.IsDir():
			return nil
		}
		f, err := convert.OpenRegular(root, p) // a link out of root fails too
		if err != nil {
			return err
		}
		defer f.Close()
		if found = hasNoLog(f); found {
			return fs.SkipAll
		}
		return nil
	})
	return found || err != nil
}

// hasNoLog reports whether r holds no_log in any case, or can't be read
// whole.
func hasNoLog(r io.Reader) bool {
	buf := make([]byte, 64<<10)
	var tail []byte
	for {
		n, err := r.Read(buf)
		chunk := bytes.ToLower(append(tail, buf[:n]...))
		if bytes.Contains(chunk, []byte("no_log")) {
			return true
		}
		tail = append([]byte(nil), chunk[max(0, len(chunk)-5):]...)
		if err == io.EOF {
			return false
		} else if err != nil {
			return true
		}
	}
}

// cfgNoLog reports whether an ansible.cfg Ansible could read, run from
// dir, any directory above it or the converter's own, holds no_log or
// can't be read.
func cfgNoLog(dir string) bool {
	var files []string
	if d, err := filepath.Abs(dir); err == nil {
		for ; ; d = filepath.Dir(d) {
			files = append(files, filepath.Join(d, "ansible.cfg"))
			if filepath.Dir(d) == d {
				break
			}
		}
	}
	if wd, err := os.Getwd(); err == nil {
		files = append(files, filepath.Join(wd, "ansible.cfg"))
	}
	if home, err := os.UserHomeDir(); err == nil {
		files = append(files, filepath.Join(home, ".ansible.cfg"))
	}
	for _, f := range append(files, "/etc/ansible/ansible.cfg") {
		r, err := convert.OpenRegular(nil, f)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return true
		}
		found := hasNoLog(r)
		r.Close()
		if found {
			return true
		}
	}
	return false
}
