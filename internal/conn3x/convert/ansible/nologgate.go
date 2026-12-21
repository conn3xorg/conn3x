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
// withheld (#2220 rescan 15). So is a library/, plugins/ or other
// directory of code or a collection, or a .py or .ps1 file (rescan 17).
func noLogAnywhere(root *os.Root, dir string) bool {
	if os.Getenv("ANSIBLE_NO_LOG") != "" || os.Getenv("ANSIBLE_CONFIG") != "" || cfgNoLog(dir) {
		return true
	}
	found := false
	err := fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case p == ".git" && d.IsDir():
			return fs.SkipDir // Ansible reads nothing there; a role named .git deeper it does
		case d.IsDir() && codeDirs[d.Name()], codeExts[strings.ToLower(path.Ext(p))]:
			found = true // code, or a collection, which can set no_log itself
			return fs.SkipAll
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

// maxGateFile is the most of a file the gate reads; a bigger one trips
// it.
const maxGateFile = 16 << 20

// codeDirs and codeExts are a module, plugin or collection Ansible can
// load from the tree, whose code can set no_log in ways no text shows.
var (
	codeDirs = map[string]bool{"library": true, "module_utils": true, "filter_plugins": true, "lookup_plugins": true, "action_plugins": true,
		"callback_plugins": true, "vars_plugins": true, "plugins": true, "collections": true}
	codeExts = map[string]bool{".py": true, ".ps1": true}
)

// escapedNoLog is no_log with any letter written as a YAML or JSON escape,
// \x, \u or \U, or broken by a \ line continuation at any line break
// PyYAML knows, CR, LF, NEL, LS or PS, as Ansible reads a double-quoted
// string; the gate reads every file's raw bytes for it.
var escapedNoLog = func() *regexp.Regexp {
	var b strings.Builder
	b.WriteString("(?i)")
	for _, c := range "no_log" {
		b.WriteString(`(?:\\(?:\r\n|[\r\n\x{85}\x{2028}\x{2029}])[ \t]*)*(?:` + regexp.QuoteMeta(string(c)) + `|\\(?:x[0-9a-f]{2}|u[0-9a-f]{4}|U[0-9a-f]{8}))`)
	}
	return regexp.MustCompile(b.String())
}()

// fileNoLog reports whether the file r at p trips the gate, read whole:
// one too big; no_log in its bytes, plain or escaped; a Vault-encrypted or
// UTF-16 file, which it can't read so; one that parses as YAML, as
// Ansible reads any file it includes whatever its name, with a key or
// value that decodes to hold no_log; or a .yml, .yaml, .json or
// extensionless one that doesn't parse.
func fileNoLog(r io.Reader, p string) bool {
	b, err := io.ReadAll(io.LimitReader(r, maxGateFile+1))
	if err != nil || len(b) > maxGateFile || rawNoLog(b) {
		return true
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	for {
		var n yaml.Node
		if err := dec.Decode(&n); err == io.EOF {
			return false
		} else if err != nil {
			switch strings.ToLower(path.Ext(p)) {
			case ".yml", ".yaml", ".json", "":
				return true
			}
			return false // a template or a binary, read raw above
		} else if nodeNoLog(&n) {
			return true
		}
	}
}

// rawNoLog reports whether b holds no_log, plain or escaped, or is a
// Vault-encrypted or UTF-16 file.
func rawNoLog(b []byte) bool {
	return bytes.HasPrefix(bytes.TrimLeft(b, " \t\r\n"), []byte("$ANSIBLE_VAULT;")) || bytes.HasPrefix(b, []byte{0xfe, 0xff}) || bytes.HasPrefix(b, []byte{0xff, 0xfe}) || bytes.Contains(bytes.ToLower(b), []byte("no_log")) || escapedNoLog.Match(b)
}

// nodeNoLog reports whether any scalar under n, a key or a value, decodes
// to hold no_log in any case, or is !!binary, which hides what it holds. It follows no alias: the anchor is walked.
func nodeNoLog(n *yaml.Node) bool {
	if n.Kind == yaml.ScalarNode && (strings.Contains(strings.ToLower(n.Value), "no_log") || n.Tag == "!!binary") {
		return true
	}
	for _, c := range n.Content {
		if nodeNoLog(c) {
			return true
		}
	}
	return false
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
		found := fileNoLog(r, "ansible.cfg")
		r.Close()
		if found {
			return true
		}
	}
	return false
}
