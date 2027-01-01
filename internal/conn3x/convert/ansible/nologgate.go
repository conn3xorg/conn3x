// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"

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
	if os.Getenv("ANSIBLE_NO_LOG") != "" || os.Getenv("ANSIBLE_CONFIG") != "" || os.Getenv("ANSIBLE_FACTS_MODULES") != "" || cfgNoLog(root, dir) {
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

// isGit reports whether a path's part names .git, in any case, as a
// case-insensitive file system reads .GIT (#2220 rescan 20).
func isGit(part string) bool { return strings.EqualFold(part, ".git") }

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

// gateWords trip the gate however they're spelt: no_log; module_defaults,
// which can give a task an argument its module hides without the task
// naming it (#2220 rescan 19); and facts_modules, as ansible_facts_modules
// or ansible.cfg's facts_modules, which runs fact modules the converter
// can't see when a play gathers facts (#2220 rescan 30), as
// ANSIBLE_FACTS_MODULES in the environment does; and __ansible_vault, a
// Vault value in JSON, whose $ can be written \u0024 (#2220 rescan 39).
var gateWords = []string{"no_log", "module_defaults", "facts_modules", "__ansible_vault"}

// escapedNoLog is a gate word with any letter written as a YAML or JSON escape,
// \x, \u or \U, or broken by a \ line continuation at any line break
// PyYAML knows, CR, LF, NEL, LS or PS, as Ansible reads a double-quoted
// string; the gate reads every file's raw bytes for it.
var escapedNoLog = escapedWords(gateWords)

// escapedWords matches any of words, plain or with letters escaped as
// escapedNoLog describes.
func escapedWords(words []string) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("(?i)")
	for i, w := range words {
		if i > 0 {
			b.WriteString("|")
		}
		for _, c := range w {
			b.WriteString(`(?:\\(?:\r\n|[\r\n\x{85}\x{2028}\x{2029}])[ \t]*)*(?:` + regexp.QuoteMeta(string(c)) + `|\\(?:x[0-9a-f]{2}|u[0-9a-f]{4}|U[0-9a-f]{8}))`)
		}
	}
	return regexp.MustCompile(b.String())
}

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
		} else if nodeNoLog(&n) || mergeTrips(&n, varsFileName(p)) || structAlias(&n, p) || varsTrip(&n, p) {
			return true
		}
	}
}

// varsTrip reports whether a document of vars data, a vars file, a
// role's defaults or vars, group_vars or an inventory, holds a value the
// gate a step passes would trip on, as "--password x" or a URL with a
// token: that's a secret signal as a password argument is (#2220
// rescan 46).
func varsTrip(doc *yaml.Node, p string) bool {
	root := doc
	if root.Kind == yaml.DocumentNode && len(root.Content) > 0 {
		root = root.Content[0]
	}
	if !varsFileName(p) || root.Kind != yaml.MappingNode {
		return false
	}
	return textGate(nodeTexts(root)) != ""
}

// structAlias reports whether a document holds a YAML alias outside pure
// vars data: in a list of plays, tasks or handlers, anywhere but under a
// vars key, or anywhere in a role's meta. The scan doesn't follow one
// there, as tasks: *t or dependencies: *d is (#2220 rescan 40); in vars
// data an alias only ties names, which the graph reads.
func structAlias(doc *yaml.Node, p string) bool {
	root := doc
	if root.Kind == yaml.DocumentNode && len(root.Content) > 0 {
		root = root.Content[0]
	}
	meta := !varsFileName(p)
	if !meta && root.Kind != yaml.SequenceNode {
		return false // a vars file, group_vars or an inventory
	}
	var walk func(n *yaml.Node, depth int) bool
	walk = func(n *yaml.Node, depth int) bool {
		if n == nil || depth > 256 {
			return n != nil
		}
		if n.Kind == yaml.AliasNode {
			return true
		}
		for i, c := range n.Content {
			if !meta && n.Kind == yaml.MappingNode && i%2 == 1 && n.Content[i-1].Value == "vars" {
				continue
			}
			if walk(c, depth+1) {
				return true
			}
		}
		return false
	}
	return walk(root, 0)
}

// rawNoLog reports whether b holds no_log, plain or escaped, or is a
// Vault-encrypted or UTF-16 file, or holds a Vault block anywhere, as an
// inline !vault value does.
func rawNoLog(b []byte) bool {
	return bytes.Contains(bytes.ToUpper(b), []byte("$ANSIBLE_VAULT")) || bytes.HasPrefix(b, []byte{0xfe, 0xff}) || bytes.HasPrefix(b, []byte{0xff, 0xfe}) || escapedNoLog.Match(b)
}

// nodeNoLog reports whether any scalar under n, a key or a value, decodes
// to hold no_log in any case, or is !!binary, which hides what it holds, or has a !vault tag. It follows no alias: the anchor is walked.
func nodeNoLog(n *yaml.Node) bool {
	if strings.Contains(strings.ToLower(n.Tag), "vault") || n.Kind == yaml.ScalarNode && (escapedNoLog.MatchString(n.Value) || n.Tag == "!!binary") {
		return true
	}
	for _, c := range n.Content {
		if nodeNoLog(c) {
			return true
		}
	}
	return false
}

// cfgCode and envCode set where Ansible loads modules, plugins or
// collections from, outside the tree the gate reads, in an ansible.cfg
// or the environment.
var (
	cfgCode = regexp.MustCompile(`(?im)^(?:library|module_utils|[a-z_]*_plugins|collections_paths?|home|fact_caching[a-z_]*|yaml_valid_extensions|(?:inventory_)?ignore_(?:extensions|patterns)|enable_plugins|vars_plugins_enabled|playbook_vars_root|duplicate_dict_key)[=:]`)
	envCode = regexp.MustCompile(`^ANSIBLE_(?:LIBRARY|MODULE_UTILS|[A-Z_]*_PLUGINS|COLLECTIONS_PATHS?|HOME|CACHE_PLUGIN[A-Z_]*|YAML_FILENAME_EXT|INVENTORY_PLUGIN_EXTS|INVENTORY_IGNORE(?:_REGEX)?|INVENTORY_ENABLED|VARS_ENABLED|PLAYBOOK_VARS_ROOT|DUPLICATE_YAML_DICT_KEY)$`)
	// cfgInventory names an inventory, which the converter reads only when
	// it's given one (#2220 rescan 32).
	cfgInventory = regexp.MustCompile(`(?im)^inventory[=:]`)
)

// dropSpace drops every space but a line break from an ansible.cfg before
// cfgCode reads it, as configparser strips any Unicode space around a key
// and its =, form feeds and no-break spaces too; a CR is a line break.
func dropSpace(r rune) rune {
	switch {
	case r == '\r':
		return '\n'
	// Python's str.isspace, which configparser strips by: Go's
	// unicode.IsSpace and the separators U+001C to U+001F.
	case r != '\n' && (unicode.IsSpace(r) || r >= 0x1c && r <= 0x1f):
		return -1
	}
	return r
}

// cfgNoLog reports whether an ansible.cfg Ansible could read, run from
// dir, any directory above it or the converter's own, holds no_log, sets
// a path to modules, plugins or collections, or can't be read, or whether
// the environment sets such a path.
func cfgNoLog(root *os.Root, dir string) bool {
	for _, e := range os.Environ() {
		if k, v, _ := strings.Cut(e, "="); envCode.MatchString(k) && v != "" {
			return true
		}
	}
	return cfgMatch(root, dir, func(b []byte) bool {
		return fileNoLog(bytes.NewReader(b), "ansible.cfg") || cfgCode.MatchString(strings.Map(dropSpace, string(b)))
	})
}

// cfgNamesInventory reports whether an ansible.cfg Ansible could read, run
// from dir, or ANSIBLE_INVENTORY names an inventory, or a cfg can't be
// read.
func cfgNamesInventory(root *os.Root, dir string) bool {
	return os.Getenv("ANSIBLE_INVENTORY") != "" || cfgMatch(root, dir, func(b []byte) bool { return cfgInventory.MatchString(strings.Map(dropSpace, string(b))) })
}

// cfgMatch reports whether match holds for an ansible.cfg Ansible could
// read, run from dir, any directory above it or the converter's own, or
// one of them can't be read. dir's own, the repo's, is read through root,
// which holds dir, so a link out of it counts as one that can't be read,
// whatever is outside (#2551). The others, the directories above, the
// working directory, home and /etc/ansible, are outside the repo on
// purpose: Ansible reads them, so the converter does too.
func cfgMatch(root *os.Root, dir string, match func([]byte) bool) bool {
	hit := func(root *os.Root, f string) bool {
		r, err := convert.OpenRegular(root, f)
		if errors.Is(err, fs.ErrNotExist) {
			return false
		} else if err != nil {
			return true
		}
		b, err := io.ReadAll(io.LimitReader(r, maxGateFile+1))
		r.Close()
		return err != nil || match(b)
	}
	if hit(root, "ansible.cfg") {
		return true
	}
	var files []string
	if d, err := filepath.Abs(dir); err == nil {
		for d != filepath.Dir(d) {
			d = filepath.Dir(d)
			files = append(files, filepath.Join(d, "ansible.cfg"))
		}
	}
	if wd, err := os.Getwd(); err == nil {
		files = append(files, filepath.Join(wd, "ansible.cfg"))
	}
	if home, err := os.UserHomeDir(); err == nil {
		files = append(files, filepath.Join(home, ".ansible.cfg"))
	}
	for _, f := range append(files, "/etc/ansible/ansible.cfg") {
		if hit(nil, f) {
			return true
		}
	}
	return false
}

// managerNames pick the module package or service runs, or the fact
// modules gathering runs; managerRes match each however it's spelt.
var (
	managerNames = []string{"ansible_package_use", "ansible_service_mgr", "ansible_pkg_mgr", "pkg_mgr", "service_mgr", "ansible_facts_modules"}
	managerRes   = func() []*regexp.Regexp {
		var out []*regexp.Regexp
		for _, n := range managerNames {
			out = append(out, escapedWords([]string{n}))
		}
		return out
	}()
)

// managerVars are the managerNames any file under root, an inventory's
// directory, holds, however spelt, all of them if a file can't be read or
// is Vault-encrypted whole, whose names it can't see (#2220 rescan 31).
func managerVars(root *os.Root) []string {
	names := map[string]bool{}
	found := false
	err := fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		f, err := convert.OpenRegular(root, p)
		if err != nil {
			return err
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, maxGateFile+1))
		if err != nil || len(b) > maxGateFile || bytes.HasPrefix(bytes.TrimLeft(b, " \t\r\n"), []byte("$ANSIBLE_VAULT;")) {
			found = true
			return fs.SkipAll
		}
		for i, re := range managerRes {
			if re.Match(b) {
				names[managerNames[i]] = true
			}
		}
		// A merge pairs wouldn't read as PyYAML does, in a vars file, hides
		// names: every one could be set.
		dec := yaml.NewDecoder(bytes.NewReader(b))
		for {
			var n yaml.Node
			if derr := dec.Decode(&n); derr != nil {
				break
			}
			if mergeTrips(&n, true) {
				found = true
				return fs.SkipAll
			}
		}
		return nil
	})
	if found || err != nil {
		return managerNames
	}
	return slices.Sorted(maps.Keys(names))
}

// isMergeKey reports whether a mapping's key k is a YAML merge key: <<
// plain, or any key tagged !!merge, as PyYAML decides it by the tag, or an
// alias to one (#2220 rescan 33).
func isMergeKey(k *yaml.Node) bool {
	k = deref(k)
	return k != nil && k.Kind == yaml.ScalarNode && (k.Tag == "!!merge" || k.Value == "<<" && k.Style == 0)
}

// hasMergeKey reports whether the mapping n, an alias's too, has a merge
// key.
func hasMergeKey(n *yaml.Node) bool {
	n = deref(n)
	if n == nil || n.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if isMergeKey(n.Content[i]) {
			return true
		}
	}
	return false
}

// plainMerge reports whether the mapping n merges only as the converter's
// pairs reads it, the way PyYAML does: one merge key, << untagged and not
// an alias, whose value is a mapping or a list of them, aliases allowed,
// and no key twice in n or in any mapping merged in.
func plainMerge(n *yaml.Node) bool {
	merges := 0
	keys := map[string]bool{}
	var merged []*yaml.Node
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if k.Kind == yaml.AliasNode {
			return false
		}
		if isMergeKey(k) {
			merges++
			if k.Value != "<<" || k.Style&yaml.TaggedStyle != 0 {
				return false
			}
			if d := deref(v); d != nil && d.Kind == yaml.SequenceNode {
				merged = append(merged, d.Content...)
			} else {
				merged = append(merged, v)
			}
			continue
		}
		if keys[k.Value] {
			return false
		}
		keys[k.Value] = true
	}
	for _, m := range merged {
		m = deref(m)
		if m == nil || m.Kind != yaml.MappingNode || hasMergeKey(m) {
			return false
		}
		seen := map[string]bool{}
		for i := 0; i+1 < len(m.Content); i += 2 {
			if m.Content[i].Kind == yaml.AliasNode || seen[m.Content[i].Value] {
				return false
			}
			seen[m.Content[i].Value] = true
		}
	}
	return merges <= 1
}

// mergeTrips reports whether the YAML under n merges in a way the scan
// doesn't read: anything but a plainMerge, or a plainMerge anywhere but a
// vars file's top level or a vars: mapping, where pairs reads it, as a
// task's keywords, a vars_prompt entry or loop_control, read whole, aren't.
// allowed is whether n is such a mapping. It follows no alias: what an
// anchor holds is walked where it's written.
func mergeTrips(n *yaml.Node, allowed bool) bool {
	return mergeTripsIn(n, allowed, false, false)
}

// mergeTripsIn is mergeTrips, where item is whether n is a list's item,
// as a play, a task, a block or a role entry is, whose vars: pairs reads,
// and data whether n lies inside a vars value, where nothing is a keyword
// (#2220 rescan 34).
func mergeTripsIn(n *yaml.Node, allowed, item, data bool) bool {
	switch n.Kind {
	case yaml.DocumentNode:
		for _, c := range n.Content {
			// A vars file's top level: what's under it is data.
			if mergeTripsIn(c, allowed, false, allowed && c.Kind == yaml.MappingNode) {
				return true
			}
		}
	case yaml.SequenceNode:
		for _, c := range n.Content {
			if mergeTripsIn(c, false, !data, data) {
				return true
			}
		}
	case yaml.MappingNode:
		if hasMergeKey(n) && (!allowed || !plainMerge(n)) {
			return true
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind == yaml.AliasNode && isMergeKey(k) {
				return true
			}
			vars := item && !data && k.Value == "vars"
			if mergeTripsIn(n.Content[i+1], vars, false, data || vars) {
				return true
			}
		}
	}
	return false
}

// varsFileName reports whether the file at p could be a vars file, whose
// top-level mapping a plain merge may merge into: one not under meta/,
// whose top level pairs reads as dependencies and argument specs.
func varsFileName(p string) bool {
	return !slices.Contains(strings.Split(filepath.ToSlash(p), "/"), "meta")
}
