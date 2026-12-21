// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"gopkg.in/yaml.v3"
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
		case p == ".git":
			return fs.SkipDir // Ansible reads nothing there; a role named .git deeper it does
		case d.IsDir():
			return nil
		}
		f, err := convert.OpenRegular(root, p) // a link out of root fails too
		if err != nil {
			return err
		}
		defer f.Close()
		if found = fileNoLog(f, p); found {
			return fs.SkipAll
		}
		return nil
	})
	return found || err != nil
}

// maxGateYAML is the most of a YAML file the gate parses; a bigger one
// trips it.
const maxGateYAML = 16 << 20

// escapedNoLog is no_log with any letter written as a YAML or JSON escape,
// \x, \u or \U, or broken by a \ line continuation, as Ansible reads a
// double-quoted string; the gate reads every file's raw bytes for it.
var escapedNoLog = func() *regexp.Regexp {
	var b strings.Builder
	b.WriteString("(?i)")
	for _, c := range "no_log" {
		b.WriteString(`(?:\\\r?\n[ \t]*)*(?:` + regexp.QuoteMeta(string(c)) + `|\\(?:x[0-9a-f]{2}|u[0-9a-f]{4}|U[0-9a-f]{8}))`)
	}
	return regexp.MustCompile(b.String())
}()

// fileNoLog reports whether the file at p trips the gate: no_log in its
// bytes, plain or escaped; a Vault-encrypted file, which the gate can't
// read; or, for a YAML or JSON file by its name, one that doesn't parse
// or has a key or value that decodes to hold no_log.
func fileNoLog(f io.Reader, p string) bool {
	switch path.Ext(p) {
	case ".yml", ".yaml", ".json", "":
		b, err := io.ReadAll(io.LimitReader(f, maxGateYAML+1))
		if err != nil || len(b) > maxGateYAML || rawNoLog(b) {
			return true
		}
		dec := yaml.NewDecoder(bytes.NewReader(b))
		for {
			var n yaml.Node
			if err := dec.Decode(&n); err == io.EOF {
				return false
			} else if err != nil || nodeNoLog(&n) {
				return true
			}
		}
	}
	return hasNoLog(f)
}

// rawNoLog reports whether b holds no_log, plain or escaped, or is a
// Vault-encrypted file.
func rawNoLog(b []byte) bool {
	return bytes.HasPrefix(bytes.TrimLeft(b, " \t\r\n"), []byte("$ANSIBLE_VAULT;")) || bytes.Contains(bytes.ToLower(b), []byte("no_log")) || escapedNoLog.Match(b)
}

// nodeNoLog reports whether any scalar under n, a key or a value, decodes
// to hold no_log in any case. It follows no alias: the anchor is walked.
func nodeNoLog(n *yaml.Node) bool {
	if n.Kind == yaml.ScalarNode && strings.Contains(strings.ToLower(n.Value), "no_log") {
		return true
	}
	for _, c := range n.Content {
		if nodeNoLog(c) {
			return true
		}
	}
	return false
}

// hasNoLog reports whether r holds no_log, plain or escaped, or is a
// Vault-encrypted file, or can't be read whole. It reads r in pieces that
// overlap by more than the longest escaped spelling.
func hasNoLog(r io.Reader) bool {
	buf := make([]byte, 64<<10)
	var tail []byte
	for {
		n, err := r.Read(buf)
		chunk := append(tail, buf[:n]...)
		if rawNoLog(chunk) {
			return true
		}
		tail = append([]byte(nil), chunk[max(0, len(chunk)-256):]...)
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
