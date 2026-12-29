// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unicode"

	shellwords "github.com/mattn/go-shellwords"
	"golang.org/x/text/unicode/norm"
	"gopkg.in/yaml.v3"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"github.com/opentofu/opentofu/internal/conn3x/hostpattern"
	"github.com/opentofu/opentofu/internal/didyoumean"
)

// Inventory is an Ansible inventory: hosts, the groups they're in, and the
// variables set on each.
type Inventory struct {
	// Warnings lists ignored YAML group keys with their source paths.
	Warnings []string

	// linksOut are the group_vars and host_vars paths, the links' own,
	// not read for leading out of the inventory's directory (readVarsDir).
	linksOut []string

	hostVars map[string]map[string]string
	groups   map[string]*groupDef
	// dirGroupVars and dirHostVars are what group_vars/ and host_vars/
	// beside the inventory set, which outrank the inventory file's own.
	dirGroupVars map[string]map[string]string
	dirHostVars  map[string]map[string]string
	order        []string            // hosts in the order the file first names them
	vaultFiles   []string            // group_vars and host_vars files encrypted whole, left unread
	vault        []VaultSecret       // decrypt Ansible Vault data, when any are set
	runScripts   bool                // run executable files as inventory scripts
	dir          string              // the inventory's directory, with its group_vars/ and host_vars/
	defs         []map[string]string // every definition as read, before precedence
	notify       io.Writer           // where to say each script is about to run
	// vaulted are the keys a !vault value sets in each group_vars/<group>
	// and host_vars/<host>, and "" for a file there encrypted whole: only
	// that they're set, never the value (#2423).
	vaulted map[string]map[string]bool
}

type groupDef struct {
	hosts    []string
	children []string
	vars     map[string]string
}

// ReadInventory reads an INI, YAML or JSON inventory file, or a directory
// of them, as ansible -i reads one: every file in it and in the
// directories under it, in name order, adds to one inventory, so a group
// two files name gets the hosts, children and vars of both. As Ansible's
// inventory manager does, it passes over hidden names, group_vars,
// host_vars and vars_plugins, and names ending in one of
// INVENTORY_IGNORE_EXTS' defaults. group_vars/ and host_vars/ are read
// from beside a file, or from inside a directory.
// INI section headers can include a trailing # comment.
// Files with no extension use YAML if the document starts with a mapping.
// A recognizable YAML header also preserves syntax errors in malformed files.
func ReadInventory(path string) (*Inventory, error) {
	return ReadInventoryWithVaultPassword(path, nil)
}

// ReadInventoryWithVaultPassword is ReadInventory with a password for
// Ansible Vault: vars files and inventory files encrypted whole, and
// inline !vault values, are decrypted with it rather than left unset.
// A wrong password is an error that names the file (#1641).
func ReadInventoryWithVaultPassword(path string, password []byte) (*Inventory, error) {
	var secrets []VaultSecret
	if password != nil {
		secrets = []VaultSecret{{Label: "default", Password: password}}
	}
	return ReadInventoryWithVaultSecrets(path, secrets)
}

// ReadInventoryWithVaultSecrets is ReadInventoryWithVaultPassword with any
// number of passwords, tried in order as DecryptVaultWith does (#1847).
func ReadInventoryWithVaultSecrets(path string, secrets []VaultSecret) (*Inventory, error) {
	return readInventory(path, secrets, false, nil)
}

// ReadInventoryRunningScripts is ReadInventoryWithVaultSecrets that also
// runs an executable file, given or inside the directory given, as an
// Ansible inventory script (#1970), writing a line to notify before each. It's for paths someone named on the
// command line, which they trust as they'd trust ansible -i with them; the
// provider's inventory function reads paths from configuration, which can
// come from someone else's module, so it doesn't run scripts. The trust
// covers the path named, not a link in group_vars or host_vars beside it:
// those are read only inside the inventory's directory (readVarsDir).
func ReadInventoryRunningScripts(path string, secrets []VaultSecret, notify io.Writer) (*Inventory, error) {
	return readInventory(path, secrets, true, notify)
}

func readInventory(path string, secrets []VaultSecret, runScripts bool, notify io.Writer) (*Inventory, error) {
	inv, err := readInventoryText(path, secrets, runScripts, notify)
	// An error quotes a host's or a group's name, which can hold a secret,
	// as a URL with a password does: it's redacted as a reason is (#2220
	// rescan 48).
	if err != nil {
		if r := redactedWords(err.Error()); r != err.Error() {
			return nil, redactedError{r, err}
		}
	}
	return inv, err
}

// redactedError is an error whose text is redacted, wrapping the one it
// came from.
type redactedError struct {
	text string
	err  error
}

func (e redactedError) Error() string { return e.text }
func (e redactedError) Unwrap() error { return e.err }

func readInventoryText(path string, secrets []VaultSecret, runScripts bool, notify io.Writer) (*Inventory, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	inv := &Inventory{hostVars: map[string]map[string]string{}, groups: map[string]*groupDef{}, vault: secrets, runScripts: runScripts, notify: notify}
	dir := filepath.Dir(path)
	if info.IsDir() {
		dir = path
	}
	inv.dir = dir
	if info.IsDir() {
		err = inv.readDir(path, map[string]bool{})
	} else {
		err = inv.readFile(path)
	}
	if err != nil {
		return nil, err
	}
	// A group's or a host's name names its group_vars or host_vars file,
	// which a path separator or a dot name would lead out of (#2220
	// rescan 36).
	for _, m := range []map[string]bool{setOf(slices.Collect(maps.Keys(inv.groups))), setOf(slices.Collect(maps.Keys(inv.hostVars)))} {
		for name := range m {
			if strings.ContainsAny(name, `/\`) || name == "." || name == ".." {
				return nil, fmt.Errorf("%s: %q has a path in its name, which would read vars files outside group_vars and host_vars; rename it", path, name)
			}
		}
	}
	// depth follows children up to their parents, so a loop would never end.
	for name := range inv.groups {
		if inv.descends(name, name, map[string]bool{}) {
			return nil, fmt.Errorf("%s: group %q is a child of itself", path, name)
		}
	}
	// The vars beside it are read through os.Root: a repository from
	// someone else could link group_vars/all.yml to any file on this
	// machine, whose values would land in the circuit.
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if inv.dirGroupVars, err = inv.readVarsDir(root, dir, "group_vars"); err != nil {
		return nil, err
	}
	if inv.dirHostVars, err = inv.readVarsDir(root, dir, "host_vars"); err != nil {
		return nil, err
	}
	return inv, nil
}

// inventoryIgnoredExts are ansible-core 2.21's INVENTORY_IGNORE_EXTS
// defaults: REJECT_EXTS, then .orig, .cfg and .retry.
var inventoryIgnoredExts = []string{".pyc", ".pyo", ".swp", ".bak", "~", ".rpm", ".md", ".txt", ".rst", ".orig", ".cfg", ".retry"}

// readDir reads each inventory file under dir into inv, as Ansible's
// inventory manager walks a directory source: sorted, recursing, following
// links as os.path.isdir does, and passing over what it always ignores.
// seen holds the real paths of the directories read so far, so a link back
// up the tree is read once rather than forever.
func (inv *Inventory) readDir(dir string, seen map[string]bool) error {
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return err
	}
	if seen[real] {
		return nil
	}
	seen[real] = true
	entries, err := os.ReadDir(dir) // sorted by name, as Ansible sorts
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") || name == "group_vars" || name == "host_vars" || name == "vars_plugins" ||
			slices.ContainsFunc(inventoryIgnoredExts, func(ext string) bool { return strings.HasSuffix(name, ext) }) {
			continue
		}
		p := filepath.Join(dir, name)
		isDir := e.IsDir()
		if e.Type()&os.ModeSymlink != 0 {
			// A linked shared directory, such as inv/prod/common -> ../common.
			if st, err := os.Stat(p); err == nil {
				isDir = st.IsDir()
			}
		}
		if isDir {
			err = inv.readDir(p, seen)
		} else {
			err = inv.readFile(p)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// readFile reads one inventory file into inv. As Ansible's inventory
// manager tries its script plugin first, an executable file is run when
// inv.runScripts is set, and read as INI or YAML only if the system can't
// execute it (ENOEXEC), so an INI file with an execute bit still reads
// (#1742). Any other failure to start, such as a missing interpreter, is
// the script's error.
func (inv *Inventory) readFile(path string) error {
	if !inv.runScripts || !isScript(path) {
		return inv.readInventoryFile(path)
	}
	err := inv.readScript(path)
	if !errors.Is(err, syscall.ENOEXEC) {
		return err
	}
	if ferr := inv.readInventoryFile(path); ferr != nil {
		return fmt.Errorf("%w; running it as an inventory script: %v", ferr, err)
	}
	return nil
}

// readInventoryFile reads one INI, YAML or JSON inventory file into inv.
func (inv *Inventory) readInventoryFile(path string) error {
	// Ansible's toml plugin reads one, where INI would read it wrong.
	if strings.EqualFold(filepath.Ext(path), ".toml") {
		return fmt.Errorf("%s is a TOML inventory, which the converter doesn't read; list the hosts in an INI or YAML file instead", path)
	}
	src, err := convert.ReadRegular(nil, path)
	if err != nil {
		return err
	}
	if isVault(src) {
		// Ansible reads an inventory file encrypted whole, given the password.
		if len(inv.vault) == 0 {
			return fmt.Errorf("%s is encrypted with Ansible Vault; give its password with -vault-password-file or -vault-id", path)
		}
		if src, err = DecryptVaultWith(src, inv.vault); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}
	// An INI file doesn't go through parse, so the NUL check is repeated here.
	if strings.Contains(string(src), "\x00") {
		return fmt.Errorf("%s has a NUL byte, which the converter doesn't accept anywhere in a file it reads", path)
	}
	if !norm.NFC.IsNormalString(string(src)) {
		return fmt.Errorf("%s %s", path, notNFC)
	}
	ext := filepath.Ext(path)
	switch ext {
	case "", ".yml", ".yaml", ".json":
		// Ansible's yaml plugin reads one document; a file of several it
		// reads as INI, which the converter wouldn't (#2220 rescan 36).
		if docs := yamlDocs(src); docs > 1 || moreDocs(src) {
			return fmt.Errorf("%s has more than one YAML document; an inventory file has one", path)
		}
		var doc yaml.Node
		err = inv.parse(src, &doc)
		// Keep YAML errors when the root or the first group header identifies YAML.
		if ext == "" && (len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode) &&
			(err == nil || !startsYAMLMapping(src)) {
			err = inv.readINI(string(src))
		} else if err == nil && len(doc.Content) != 0 {
			firstWarning := len(inv.Warnings)
			err = inv.readYAML(doc.Content[0])
			warnings := inv.Warnings[firstWarning:]
			slices.Sort(warnings)
			for i := range warnings {
				warnings[i] = path + ": " + warnings[i]
			}
		}
	default:
		err = inv.readINI(string(src))
	}
	if err != nil {
		// Ansible runs an executable file as an inventory script, and only
		// reads it as INI or YAML when that fails. Where Conn3x didn't run
		// it, say why a script didn't read rather than only how it didn't
		// parse.
		if st, serr := os.Stat(path); strings.HasPrefix(string(src), "#!") || (serr == nil && st.Mode()&0o111 != 0) {
			switch {
			case runtime.GOOS == "windows":
				return fmt.Errorf("%s looks like an inventory script, which Conn3x runs on Linux and macOS but not on Windows; list the hosts in an INI or YAML file instead (reading it as one: %w)", path, err)
			case !inv.runScripts:
				return fmt.Errorf("%s looks like an executable inventory script, which only conn3x run -i and conn3x convert ansible -i run; list the hosts in an INI or YAML file instead (reading it as one: %w)", path, err)
			case isScript(path):
				return fmt.Errorf("%s is executable but didn't start as a program, and it doesn't read as an INI or YAML file either: %w", path, err)
			default:
				return fmt.Errorf("%s looks like an inventory script, but it isn't executable, so it was read as an INI or YAML file; run chmod +x on it to run it as a script (reading it: %w)", path, err)
			}
		}
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// startsYAMLMapping recognizes opening syntax that identifies a YAML inventory.
func startsYAMLMapping(src []byte) bool {
	for line := range strings.Lines(strings.TrimPrefix(string(src), "\ufeff")) {
		line = strings.TrimSpace(line)
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		if fields[0] == "---" && (len(fields) == 1 || strings.HasPrefix(fields[1], "#")) {
			continue
		}
		if len(fields) > 1 && (fields[0] == "%YAML" || fields[0] == "%TAG") {
			return true
		}
		if line[0] == '{' {
			return strings.ContainsRune(line, ':')
		}

		key, value, ok := strings.Cut(line, ":")
		key = strings.TrimSpace(key)
		if !ok || key == "" || strings.ContainsAny(key, " \t[]{}=") {
			return false
		}
		if value != "" && value[0] != ' ' && value[0] != '\t' {
			return false
		}
		value = strings.TrimSpace(value)
		return value == "" || strings.ContainsRune("#[{&!", rune(value[0]))
	}
	return false
}

// readVarsDir reads a group_vars or host_vars directory as Ansible does:
// for each name, a file called name, name.yml, name.yaml or name.json, or
// every such file under a directory called name, in lexical order, later
// files winning. Only plain values are kept: a list or a map isn't, and
// neither is a value encrypted with Ansible Vault. A whole encrypted file
// is passed over too, as such a value is, and noted for VaultFiles: the
// usual layout keeps one beside the plain vars, and it shouldn't stop a
// listing, or a run that doesn't need its values (#1641). name is the
// directory in root, the inventory's directory, at top; a file or directory
// in it that's a link out of root, or an absolute link, isn't read, and
// is named in Warnings.
func (inv *Inventory) readVarsDir(root *os.Root, top, name string) (map[string]map[string]string, error) {
	linkOut := func(rel string) {
		p := filepath.Join(top, filepath.FromSlash(rel))
		inv.linksOut = append(inv.linksOut, p)
		inv.Warnings = append(inv.Warnings, fmt.Sprintf("%s is a link out of the inventory's directory, or an absolute link, and the converter follows no link out of it, nor any absolute one, so its variables are left unset", p))
	}
	entries, err := fs.ReadDir(root.FS(), name)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if convert.LinkOut(err) {
		linkOut(name)
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := map[string]map[string]string{}
	dir := name
	vaulted := func(name, k string) {
		if inv.vaulted == nil {
			inv.vaulted = map[string]map[string]bool{}
		}
		if inv.vaulted[dir+"/"+name] == nil {
			inv.vaulted[dir+"/"+name] = map[string]bool{}
		}
		inv.vaulted[dir+"/"+name][k] = true
	}
	add := func(name, rel string) error {
		// By any case, as a case-insensitive file system finds web.YML.
		ext := strings.ToLower(path.Ext(rel))
		if ext != "" && ext != ".yml" && ext != ".yaml" && ext != ".json" {
			return nil
		}
		path := filepath.Join(top, filepath.FromSlash(rel))
		src, err := convert.ReadRegular(root, rel)
		if convert.LinkOut(err) {
			linkOut(rel)
			return nil
		}
		if err != nil {
			return err
		}
		if isVault(src) {
			if len(inv.vault) == 0 {
				inv.vaultFiles = append(inv.vaultFiles, path)
				vaulted(name, "")
				return nil
			}
			if src, err = DecryptVaultWith(src, inv.vault); err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
		}
		var doc yaml.Node
		if err := inv.parse(src, &doc); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if out[name] == nil {
			out[name] = map[string]string{}
		}
		if len(doc.Content) == 0 {
			return nil
		}
		// pairs merges in a YAML merge key's mappings (#2220 rescan 32).
		file := map[string]string{}
		for _, kv := range pairs(doc.Content[0]) {
			if v := deref(kv[1]); v.Kind == yaml.ScalarNode && v.Value != vaultMark {
				out[name][kv[0].Value] = v.Value
				file[kv[0].Value] = v.Value
			} else if v.Kind == yaml.ScalarNode {
				vaulted(name, kv[0].Value)
			} else if v != nil {
				// JSON's vault form, {"__ansible_vault": "..."}, is set too:
				// Ansible's decoder takes any object with that key as one.
				if mapping(v)["__ansible_vault"] != nil {
					vaulted(name, kv[0].Value)
				}
				file[kv[0].Value] = valueText(v) // a list's or a map's text
			}
		}
		inv.defs = append(inv.defs, file) // each file's, whichever wins
		return nil
	}
	for _, e := range entries {
		rel := name + "/" + e.Name()
		if !e.IsDir() {
			if err := add(strings.TrimSuffix(e.Name(), filepath.Ext(e.Name())), rel); err != nil {
				return nil, err
			}
			continue
		}
		var files []string
		_ = fs.WalkDir(root.FS(), rel, func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				files = append(files, p)
			}
			return nil
		})
		sort.Strings(files)
		for _, f := range files {
			if err := add(e.Name(), f); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// LinksOutErr is an error naming each group_vars or host_vars file or
// directory left unread for being a link out of the inventory's
// directory, or an absolute link, or nil when there's none. A run or a
// plan stops on it: the variables left unset could be the login user or
// port, where a conversion only lists them for review.
func (inv *Inventory) LinksOutErr() error {
	if len(inv.linksOut) == 0 {
		return nil
	}
	return fmt.Errorf("%s: a link out of the inventory's directory, or an absolute link, which Conn3x doesn't follow, so its variables would be left unset; make it a relative link inside the inventory's directory, or copy the file in", strings.Join(inv.linksOut, ", "))
}

// isVault reports whether src is an Ansible Vault envelope.
func isVault(src []byte) bool { return strings.HasPrefix(string(src), "$ANSIBLE_VAULT") }

// parse is the converter's parse, but with a vault password it decrypts
// each inline !vault value first, where parse would leave vaultMark.
func (inv *Inventory) parse(src []byte, doc *yaml.Node) error {
	if len(inv.vault) == 0 {
		return parse(src, doc)
	}
	if err := yaml.Unmarshal(src, doc); err != nil {
		return err
	}
	if err := inv.decryptInline(doc); err != nil {
		return err
	}
	return vet(doc)
}

func (inv *Inventory) decryptInline(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode && strings.HasPrefix(n.Tag, "!vault") {
		plain, err := DecryptVaultWith([]byte(n.Value), inv.vault)
		if err != nil {
			return fmt.Errorf("line %d: !vault value: %w", n.Line, err)
		}
		n.Value, n.Tag = string(plain), "!!str"
	}
	for _, c := range n.Content {
		if err := inv.decryptInline(c); err != nil {
			return err
		}
	}
	return nil
}

// VaultFiles are the group_vars and host_vars files encrypted whole with
// Ansible Vault, whose values the inventory leaves unset.
func (inv *Inventory) VaultFiles() []string { return inv.vaultFiles }

// Definitions are every set of variables the inventory defines: each
// host's, each group's, and each group_vars and host_vars file's or
// directory's, before any precedence picks one.
func (inv *Inventory) Definitions() []map[string]string {
	out := slices.Clone(inv.defs)
	for _, h := range slices.Sorted(maps.Keys(inv.hostVars)) {
		out = append(out, inv.hostVars[h])
	}
	for _, g := range slices.Sorted(maps.Keys(inv.groups)) {
		out = append(out, inv.groups[g].vars)
	}
	for _, m := range []map[string]map[string]string{inv.dirGroupVars, inv.dirHostVars} {
		for _, k := range slices.Sorted(maps.Keys(m)) {
			out = append(out, m[k])
		}
	}
	return out
}

// descends reports whether target is below name in the group tree.
func (inv *Inventory) descends(name, target string, seen map[string]bool) bool {
	if seen[name] {
		return false
	}
	seen[name] = true
	for _, c := range inv.groups[name].children {
		if c == target || (inv.groups[c] != nil && inv.descends(c, target, seen)) {
			return true
		}
	}
	return false
}

func (inv *Inventory) group(name string) *groupDef {
	g, ok := inv.groups[name]
	if !ok {
		g = &groupDef{vars: map[string]string{}}
		inv.groups[name] = g
	}
	return g
}

func (inv *Inventory) addHost(group, pattern string, vars map[string]string) error {
	inv.defs = append(inv.defs, maps.Clone(vars))
	pattern, port := splitHostPort(pattern)
	names, err := expandRange(pattern)
	if err != nil {
		return fmt.Errorf("host pattern %q: %w", pattern, err)
	}
	g := inv.group(group)
	for _, name := range names {
		g.hosts = append(g.hosts, name)
		hv, ok := inv.hostVars[name]
		if !ok {
			hv = map[string]string{}
			inv.hostVars[name] = hv
			inv.order = append(inv.order, name)
		}
		// As Ansible's _populate_host_vars does, the port from the pattern
		// is set first and the line's own variables after it.
		if port != "" {
			hv["ansible_port"] = port
		}
		for k, v := range vars {
			hv[k] = v
		}
	}
	return nil
}

// splitHostPort splits a port off a host pattern as Ansible's parse_address
// does with allow_ranges: web2:2222 and web[01:03]:2222 have port 2222, and
// [2001:db8::1]:2222 is the IPv6 address with port 2222. A bare IPv6
// address, a : inside a range and a port that isn't digits (web2:abc) stay
// part of the name.
func splitHostPort(pattern string) (name, port string) {
	i := strings.LastIndex(pattern, ":")
	if i < 0 || i == len(pattern)-1 {
		return pattern, ""
	}
	rest, digits := pattern[:i], pattern[i+1:]
	if strings.Trim(digits, "0123456789") != "" {
		return pattern, ""
	}
	if inner, ok := strings.CutPrefix(rest, "["); ok && strings.HasSuffix(inner, "]") {
		addr := strings.TrimSuffix(inner, "]")
		if ip := net.ParseIP(addr); ip != nil && strings.Contains(addr, ":") {
			return addr, digits
		}
	}
	depth := 0
	for _, r := range rest {
		switch r {
		case '[':
			depth++
		case ']':
			depth--
		case ':':
			if depth == 0 {
				return pattern, ""
			}
		}
	}
	if rest == "" {
		return pattern, ""
	}
	return rest, digits
}

// maxRange is how many hosts one pattern may expand to.
const maxRange = 10000

// expandRange expands a host pattern's ranges as Ansible does:
// web[01:03] is web01, web02 and web03, keeping the leading zeros;
// db-[a:c] is db-a, db-b and db-c; [1:9:2] counts in twos. A name can
// hold several ranges.
func expandRange(pattern string) ([]string, error) {
	open := strings.Index(pattern, "[")
	if open < 0 {
		if strings.Contains(pattern, "]") {
			return nil, fmt.Errorf("a ] without a [")
		}
		return []string{pattern}, nil
	}
	end := strings.Index(pattern[open:], "]")
	if end < 0 {
		return nil, fmt.Errorf("a [ without a ]")
	}
	prefix, spec, rest := pattern[:open], pattern[open+1:open+end], pattern[open+end+1:]
	parts := strings.Split(spec, ":")
	if len(parts) != 2 && len(parts) != 3 {
		return nil, fmt.Errorf("a range is [start:end] or [start:end:step], not [%s]", spec)
	}
	step := 1
	if len(parts) == 3 {
		n, err := strconv.Atoi(parts[2])
		if err != nil || n < 1 {
			return nil, fmt.Errorf("the step in [%s] must be a whole number above 0", spec)
		}
		step = n
	}
	var items []string
	lo, hi := parts[0], parts[1]
	if a, errA := strconv.Atoi(lo); errA == nil {
		b, errB := strconv.Atoi(hi)
		if errB != nil || a > b {
			return nil, fmt.Errorf("[%s] doesn't count up from one number to another", spec)
		}
		if (b-a)/step >= maxRange {
			return nil, fmt.Errorf("[%s] makes more than %d hosts", spec, maxRange)
		}
		for i := a; i <= b; i += step {
			items = append(items, fmt.Sprintf("%0*d", len(lo), i))
		}
	} else {
		if len(lo) != 1 || len(hi) != 1 || lo > hi || !isLetter(lo[0]) || !isLetter(hi[0]) {
			return nil, fmt.Errorf("[%s] isn't a range of numbers or of single letters", spec)
		}
		for c := int(lo[0]); c <= int(hi[0]); c += step {
			items = append(items, string(rune(c)))
		}
	}
	tails, err := expandRange(rest)
	if err != nil {
		return nil, err
	}
	if len(items)*len(tails) > maxRange {
		return nil, fmt.Errorf("it makes more than %d hosts", maxRange)
	}
	var out []string
	for _, it := range items {
		for _, t := range tails {
			out = append(out, prefix+it+t)
		}
	}
	return out, nil
}

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

var iniSectionHeader = regexp.MustCompile(`^\[([^:\]\s]+)(?::(\w+))?\]\s*(?:#.*)?$`)
var iniChildName = regexp.MustCompile(`^([^:\]\s]+)\s*(?:#.*)?$`)

func (inv *Inventory) readINI(src string) error {
	// Ansible's ini plugin splits lines and strips them as Python does, at
	// and of more characters than a line feed and a space: a file with
	// any of them is refused (#2220 rescan 35).
	for i, r := range src {
		if r == '\r' && strings.HasPrefix(src[i:], "\r\n") || r == ' ' || r == '\t' || r == '\n' {
			continue
		}
		if r == '\r' || unicode.IsSpace(r) || r >= 0x1c && r <= 0x1f {
			return fmt.Errorf("line %d has %U, which Ansible reads as a line break or a space where the converter doesn't; use only spaces, tabs and line feeds", strings.Count(src[:i], "\n")+1, r)
		}
	}
	section, kind := "ungrouped", ""
	// As Ansible's ini plugin does, a group is defined by a [name] or
	// [name:children] section anywhere in the file, and a [name:vars]
	// section or a child named for a group the file never defines is an
	// error once the whole file is read.
	defined := map[string]bool{"all": true, "ungrouped": true}
	type groupRef struct {
		line         int
		group, error string
	}
	var refs []groupRef
	sc := bufio.NewScanner(strings.NewReader(src))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if header := iniSectionHeader.FindStringSubmatch(line); header != nil {
			section, kind = header[1], header[2]
			// As Ansible's ini plugin reads it, [name:hosts] is [name].
			if kind == "hosts" {
				kind = ""
			}
			inv.group(section)
			switch kind {
			case "", "children":
				defined[section] = true
			case "vars":
				refs = append(refs, groupRef{n, section, fmt.Sprintf("[%s:vars] is for group %q, which the file doesn't define", section, section)})
			default:
				return fmt.Errorf("line %d: [%s:%s] has unknown kind %q: a section is [name], [name:hosts], [name:vars] or [name:children]", n, section, kind, kind)
			}
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			return fmt.Errorf("line %d: %q isn't a section header: a group name can't hold spaces, %q or %q", n, line, ":", "]")
		}
		switch kind {
		case "vars":
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				return fmt.Errorf("line %d: expected key=value", n)
			}
			inv.group(section).vars[strings.TrimSpace(k)] = unquote(strings.TrimSpace(v))
			inv.defs = append(inv.defs, map[string]string{strings.TrimSpace(k): unquote(strings.TrimSpace(v))})
		case "children":
			matches := iniChildName.FindStringSubmatch(line)
			if matches == nil {
				return fmt.Errorf("line %d: [%s:children] takes one group name a line, not %q", n, section, line)
			}
			inv.group(section).children = append(inv.group(section).children, matches[1])
			inv.group(matches[1])
			refs = append(refs, groupRef{n, matches[1], fmt.Sprintf("[%s:children] names group %q, which the file doesn't define", section, matches[1])})
		case "":
			// A host line splits as a shell would, as Ansible's shlex does,
			// so a quoted value keeps its spaces:
			// ansible_ssh_common_args='-o ProxyCommand="..."'. As with
			// shlex's comments=True, a # that starts a word ends the line.
			p := shellwords.NewParser()
			p.ParseComment = true
			fields, err := p.Parse(line)
			if err != nil {
				return fmt.Errorf("line %d: %w", n, err)
			}
			if len(fields) == 0 {
				continue
			}
			if strings.HasSuffix(strings.TrimSpace(fields[0]), ":") {
				return fmt.Errorf("line %d: invalid host pattern %q supplied, ending in ':' is not allowed, this character is reserved to provide a port", n, fields[0])
			}
			if fields[0] == "---" {
				return fmt.Errorf("line %d: invalid host pattern %q supplied, --- is normally a sign this is a YAML file", n, fields[0])
			}
			vars := map[string]string{}
			for _, kv := range fields[1:] {
				k, v, ok := strings.Cut(kv, "=")
				if !ok {
					return fmt.Errorf("line %d: %q isn't key=value", n, kv)
				}
				vars[k] = v
			}
			if err := inv.addHost(section, fields[0], vars); err != nil {
				return fmt.Errorf("line %d: %w", n, err)
			}
		default:
			return fmt.Errorf("line %d: unknown section kind %q", n, kind)
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	for _, r := range refs {
		if !defined[r.group] {
			return fmt.Errorf("line %d: %s", r.line, r.error)
		}
	}
	return nil
}

func unquote(s string) string {
	length := len(s)
	if length < 2 {
		return s
	}
	if first, last := s[0], s[length-1]; first == last && (first == '\'' || first == '"') {
		return s[1 : length-1]
	}
	return s
}

func isNullYAML(n *yaml.Node) bool {
	return n.Kind == yaml.ScalarNode && n.Tag == "!!null"
}

func yamlNodeKind(n *yaml.Node) string {
	switch n.Kind {
	case yaml.SequenceNode:
		return "a list"
	case yaml.ScalarNode:
		return "a single value"
	default:
		return "not a mapping"
	}
}

func (inv *Inventory) readYAML(root *yaml.Node) error {
	if root != nil {
		if root.Kind == yaml.AliasNode && root.Alias != nil {
			root = root.Alias
		}
		if root.Kind != yaml.MappingNode && !isNullYAML(root) {
			return fmt.Errorf("the top level must be a mapping of group names, such as all:, not %s", yamlNodeKind(root))
		}
	}
	if hasMergeKey(root) {
		return fmt.Errorf("the top level merges in groups with a YAML merge key, which the converter doesn't follow; write the groups out")
	}
	m := mapping(root)
	// A plugin config, such as amazon.aws.aws_ec2's, is a program for
	// Ansible to run, not hosts, so its keys would read as empty groups.
	// Ansible's yaml plugin refuses one the same way.
	if p := m["plugin"]; p != nil && p.Kind == yaml.ScalarNode && !slices.Contains([]string{"", "~", "null", "false", "0"}, p.Value) {
		return fmt.Errorf("this is a config for the %s inventory plugin, not an inventory; Conn3x can't run inventory plugins, so list the hosts in an INI or YAML file instead", p.Value)
	}
	for name, g := range m {
		if err := inv.yamlGroup(name, g); err != nil {
			return err
		}
	}
	return nil
}

func (inv *Inventory) yamlGroup(name string, node *yaml.Node) error {
	if node != nil {
		if node.Kind == yaml.AliasNode && node.Alias != nil {
			node = node.Alias
		}
		if node.Kind != yaml.MappingNode && !isNullYAML(node) {
			inv.Warnings = append(inv.Warnings, fmt.Sprintf("group %q is %s, not a mapping of hosts, vars and children, so it was skipped", name, yamlNodeKind(node)))
			return nil
		}
	}
	if hasMergeKey(node) {
		return fmt.Errorf("group %q merges in keys with a YAML merge key, which the converter doesn't follow; write them out", name)
	}
	g := inv.group(name)
	m := mapping(node)
	keys := []string{"hosts", "vars", "children"}
	for _, key := range slices.Sorted(maps.Keys(m)) {
		if slices.Contains(keys, key) {
			continue
		}
		warning := fmt.Sprintf("group %q has key %q, which was skipped: a group takes hosts, vars and children", name, key)
		if suggestion := didyoumean.NameSuggestion(key, keys); suggestion != "" {
			warning += fmt.Sprintf("; did you mean %q?", suggestion)
		}
		inv.Warnings = append(inv.Warnings, warning)
	}
	hosts, err := yamlGroupEntries(name, "hosts", m["hosts"])
	if err != nil {
		return err
	}
	groupVars, err := yamlGroupEntries(name, "vars", m["vars"])
	if err != nil {
		return err
	}
	children, err := yamlGroupEntries(name, "children", m["children"])
	if err != nil {
		return err
	}
	for host, hv := range hosts {
		vars := map[string]string{}
		def := map[string]string{}
		for _, kv := range pairs(hv) {
			vars[kv[0].Value] = scalar(deref(kv[1]))
			def[kv[0].Value] = valueText(kv[1]) // a map's or list's text ties too
		}
		inv.defs = append(inv.defs, def)
		if err := inv.addHost(name, host, vars); err != nil {
			return err
		}
	}
	for k, v := range groupVars {
		g.vars[k] = scalar(deref(v))
		inv.defs = append(inv.defs, map[string]string{k: valueText(v)})
	}
	for child, cn := range children {
		g.children = append(g.children, child)
		if err := inv.yamlGroup(child, cn); err != nil {
			return err
		}
	}
	return nil
}

// yamlGroupEntries reads a group's hosts, vars or children as Ansible's yaml
// inventory plugin does (_parse_group): a mapping, or one name written as a
// plain string, which under vars is a variable with a null value. An empty
// or null value is nothing; a list is an error.
func yamlGroupEntries(group, key string, n *yaml.Node) (map[string]*yaml.Node, error) {
	if n == nil {
		return nil, nil
	}
	if n.Kind == yaml.AliasNode && n.Alias != nil {
		n = n.Alias
	}
	switch {
	case n.Kind == yaml.MappingNode:
		out := map[string]*yaml.Node{}
		for _, kv := range pairs(n) {
			out[kv[0].Value] = kv[1]
		}
		return out, nil
	case n.Kind == yaml.ScalarNode && (n.Tag == "!!null" || n.Value == ""):
		return nil, nil
	case n.Kind == yaml.ScalarNode:
		return map[string]*yaml.Node{n.Value: nil}, nil
	}
	what := map[string]string{"hosts": "host names", "vars": "variables", "children": "group names"}[key]
	return nil, fmt.Errorf("line %d: group %q: %s must be a mapping of %s, not a list", n.Line, group, key, what)
}

// members collects the hosts in a group and its children.
func (inv *Inventory) members(name string, seen map[string]bool, out map[string]bool) {
	g, ok := inv.groups[name]
	if !ok || seen[name] {
		return
	}
	seen[name] = true
	for _, h := range g.hosts {
		out[h] = true
	}
	for _, c := range g.children {
		inv.members(c, seen, out)
	}
}

func (inv *Inventory) depth(name string) int {
	best := 0
	for parent, g := range inv.groups {
		for _, c := range g.children {
			if c == name && parent != name {
				if d := inv.depth(parent) + 1; d > best {
					best = d
				}
			}
		}
	}
	return best
}

// varsFor resolves a host's variables, in Ansible's order: the inventory
// file's groups from the outermost in, then group_vars/ the same way, then
// the host's own from the file, then host_vars/.
func (inv *Inventory) varsFor(host string) map[string]string {
	type held struct {
		name  string
		depth int
	}
	var groups []held
	for name := range inv.groups {
		in := map[string]bool{}
		inv.members(name, map[string]bool{}, in)
		if in[host] {
			groups = append(groups, held{name, inv.depth(name)})
		}
	}
	sort.Slice(groups, func(i, j int) bool {
		if groups[i].depth != groups[j].depth {
			return groups[i].depth < groups[j].depth
		}
		return groups[i].name < groups[j].name
	})
	out := map[string]string{}
	if all, ok := inv.groups["all"]; ok {
		for k, v := range all.vars {
			out[k] = v
		}
	}
	for _, g := range groups {
		for k, v := range inv.groups[g.name].vars {
			out[k] = v
		}
	}
	// group_vars/ outranks every group's vars in the inventory file, with
	// all first and the deepest group last, as there.
	for k, v := range inv.dirGroupVars["all"] {
		out[k] = v
	}
	for _, g := range groups {
		if g.name == "all" {
			continue
		}
		for k, v := range inv.dirGroupVars[g.name] {
			out[k] = v
		}
	}
	for k, v := range inv.hostVars[host] {
		out[k] = v
	}
	for k, v := range inv.dirHostVars[host] {
		out[k] = v
	}
	return out
}

// Group is the resolved hosts of one group, with their variables.
type Group struct {
	hosts map[string]map[string]string
	// vaulted are the keys a !vault value in a host's group_vars or
	// host_vars sets, and "" when one of those files is encrypted whole.
	vaulted map[string]bool
}

// Group resolves a group by name, including "all"; nil if there's none.
func (inv *Inventory) Group(name string) *Group {
	in := map[string]bool{}
	if name == "all" {
		for h := range inv.hostVars {
			in[h] = true
		}
	} else {
		if _, ok := inv.groups[name]; !ok {
			return nil
		}
		inv.members(name, map[string]bool{}, in)
	}
	g := &Group{hosts: map[string]map[string]string{}}
	for h := range in {
		g.hosts[h] = inv.varsFor(h)
		if len(inv.vaulted) > 0 {
			inv.vaultedFor(g, h)
		}
	}
	return g
}

// hostGroup is one host as a group, for a play whose hosts: names it, as
// Ansible's patterns can (#2428); nil if the inventory has no such host.
func (inv *Inventory) hostGroup(host string) *Group {
	if _, ok := inv.hostVars[host]; !ok {
		return nil
	}
	g := &Group{hosts: map[string]map[string]string{host: inv.varsFor(host)}}
	if len(inv.vaulted) > 0 {
		inv.vaultedFor(g, host)
	}
	return g
}

// patternGroup is the hosts a host pattern, such as h1:h2 or web:&prod,
// selects, resolved as conn3x run resolves one; nil if it selects none.
// ok is false if the pattern is Jinja (#2431) or doesn't parse, where
// Ansible may still select hosts, as "p1,h[" does p1 (#2456).
func (inv *Inventory) patternGroup(raw string) (g *Group, ok bool) {
	if jinjaIn(raw) {
		return nil, false
	}
	pat, err := hostpattern.Parse(raw)
	if err != nil {
		return nil, false
	}
	groups := map[string][]string{}
	for name := range inv.groups {
		in := map[string]bool{}
		inv.members(name, map[string]bool{}, in)
		for h := range in {
			groups[h] = append(groups[h], name)
		}
	}
	pat.Resolve(func(name string) []string {
		if inv.Group(name) == nil { // all too, as conn3x run has it
			return nil
		}
		return inv.Ordered(name)
	})
	g = &Group{hosts: map[string]map[string]string{}}
	for h := range inv.hostVars {
		if pat.MatchIn(h, groups[h]) {
			g.hosts[h] = inv.varsFor(h)
			if len(inv.vaulted) > 0 {
				inv.vaultedFor(g, h)
			}
		}
	}
	if len(g.hosts) == 0 {
		return nil, true // a real empty selection
	}
	return g, true
}

// anyGroup is every key the inventory sets on any group or host, and
// every one Ansible Vault hides, for a play whose hosts can't be
// resolved: only that each is set, never its value (#2438).
func (inv *Inventory) anyGroup() *Group {
	keys := map[string]string{}
	for _, d := range inv.Definitions() {
		for k := range d {
			keys[k] = ""
		}
	}
	g := &Group{hosts: map[string]map[string]string{"": keys}, vaulted: map[string]bool{}}
	for _, m := range inv.vaulted {
		maps.Copy(g.vaulted, m)
	}
	return g
}

// vaultedFor adds to g.vaulted what host's group_vars and host_vars set
// with Ansible Vault.
func (inv *Inventory) vaultedFor(g *Group, host string) {
	if g.vaulted == nil {
		g.vaulted = map[string]bool{}
	}
	names := []string{"group_vars/all", "host_vars/" + host}
	for name := range inv.groups {
		in := map[string]bool{}
		inv.members(name, map[string]bool{}, in)
		if in[host] {
			names = append(names, "group_vars/"+name)
		}
	}
	for _, n := range names {
		maps.Copy(g.vaulted, inv.vaulted[n])
	}
}

// Vaulted reports whether a host's group_vars or host_vars set key with
// a !vault value, or may, in a file encrypted whole.
func (g *Group) Vaulted(key string) (set, may bool) {
	if g == nil {
		return false, false
	}
	return g.vaulted[key], g.vaulted[""]
}

// Encrypted reports whether an inventory value stands for one encrypted
// with Ansible Vault, which can't be read.
func Encrypted(v string) bool { return v == vaultMark }

// CommonVars are the variables every host in the group sets to the same
// plain value, leaving out Ansible's own ansible_* settings.
func (g *Group) CommonVars() map[string]string {
	out := map[string]string{}
	keys := map[string]bool{}
	for _, vars := range g.hosts {
		for k := range vars {
			keys[k] = true
		}
	}
	for k := range keys {
		if strings.HasPrefix(k, "ansible_") {
			continue
		}
		if v, ok := g.Common(k); ok && !Encrypted(v) {
			out[k] = v
		}
	}
	return out
}

// Names lists the group's hosts, sorted.
func (g *Group) Names() []string {
	out := make([]string, 0, len(g.hosts))
	for h := range g.hosts {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// Vars is a host's variables, resolved as Ansible would: groups from the
// outermost in, then the host's own.
func (g *Group) Vars(host string) map[string]string { return g.hosts[host] }

// Ordered is a group's hosts in inventory order, as Ansible counts them for
// a subscript such as webservers[0]: its own hosts, then its children's,
// each once. "all" is every host in the order the file first names it.
func (inv *Inventory) Ordered(name string) []string {
	if name == "all" {
		return slices.Clone(inv.order)
	}
	var out []string
	seen, visited := map[string]bool{}, map[string]bool{}
	var walk func(string)
	walk = func(n string) {
		g, ok := inv.groups[n]
		if !ok || visited[n] {
			return
		}
		visited[n] = true
		for _, h := range g.hosts {
			if !seen[h] {
				seen[h] = true
				out = append(out, h)
			}
		}
		for _, c := range g.children {
			walk(c)
		}
	}
	walk(name)
	return out
}

// GroupNames lists the inventory's groups, sorted.
func (inv *Inventory) GroupNames() []string {
	out := make([]string, 0, len(inv.groups))
	for n := range inv.groups {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Addresses maps each host's name to where to reach it.
func (g *Group) Addresses() map[string]string {
	out := map[string]string{}
	for h, vars := range g.hosts {
		addr := h
		if a := vars["ansible_host"]; a != "" {
			addr = a
		}
		out[h] = addr
	}
	return out
}

// Common returns a variable every host in the group sets to the same value.
func (g *Group) Common(key string) (string, bool) {
	val, first := "", true
	for _, vars := range g.hosts {
		v, ok := vars[key]
		if !ok || (!first && v != val) {
			return "", false
		}
		val, first = v, false
	}
	return val, !first
}

// Values lists the distinct values hosts set for a variable.
func (g *Group) Values(key string) []string {
	seen := map[string]bool{}
	for _, vars := range g.hosts {
		if v, ok := vars[key]; ok {
			seen[v] = true
		}
	}
	out := make([]string, 0, len(seen))
	for v := range seen {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// NewInventory is an empty inventory, for hosts that come from somewhere
// other than an inventory file, such as a configuration's circuits.
func NewInventory() *Inventory {
	return &Inventory{hostVars: map[string]map[string]string{}, groups: map[string]*groupDef{}}
}

// AddHost puts host in group with vars, as a line of an INI inventory would,
// but taking the name as it is, without expanding ranges. A host already
// there keeps the variables it has and gains any new ones.
func (inv *Inventory) AddHost(group, host string, vars map[string]string) {
	g := inv.group(group)
	if !slices.Contains(g.hosts, host) {
		g.hosts = append(g.hosts, host)
	}
	hv, ok := inv.hostVars[host]
	if !ok {
		hv = map[string]string{}
		inv.hostVars[host] = hv
		inv.order = append(inv.order, host)
	}
	for k, v := range vars {
		if _, set := hv[k]; !set {
			hv[k] = v
		}
	}
}

// setOf is the set of names.
func setOf(names []string) map[string]bool {
	m := map[string]bool{}
	for _, n := range names {
		m[n] = true
	}
	return m
}

// yamlDocs counts the YAML documents in src, as far as it parses.
func yamlDocs(src []byte) int {
	dec := yaml.NewDecoder(bytes.NewReader(src))
	n := 0
	for {
		var d yaml.Node
		if dec.Decode(&d) != nil {
			return n
		}
		n++
	}
}

// moreDocs reports whether src ends a YAML document with ... or starts
// another with --- after content, whatever follows parses as: Ansible
// would read the file another way (#2220 rescan 37).
func moreDocs(src []byte) bool {
	content := false
	// Every line break PyYAML knows, not \n alone (#2220 rescan 38).
	lines := strings.FieldsFunc(string(src), func(r rune) bool {
		return r == '\n' || r == '\r' || r == '\u0085' || r == '\u2028' || r == '\u2029'
	})
	for _, line := range lines {
		t := strings.TrimSpace(line)
		switch {
		case t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "%") && !content:
		case t == "..." || strings.HasPrefix(t, "...") && unicode.IsSpace(rune(t[3])):
			return true
		case strings.HasPrefix(t, "---") && content:
			return true
		default:
			content = true
		}
	}
	return false
}
