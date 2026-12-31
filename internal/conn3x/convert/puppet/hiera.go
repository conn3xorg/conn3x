// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

// Package puppet converts Puppet configuration into circuits. A control
// repo's Hiera 5 data becomes a hostdata directory, which reads layered
// data the way Hiera does, so the layers come across as they are and
// Hiera's own lookup runs at plan time (ConvertHiera). A class becomes a
// circuit of its resources, in the order Puppet applies them
// (ConvertClass).
//
// The main manifest, manifests/ or environment.conf's manifest, can
// change any class's resources from top scope, so ConvertClass trusts it
// by an allowlist, and anything not on it leaves every resource for
// review. On it, at top scope or in a node, if, unless or case of them:
// include, contain and require; an assignment, a test or a case on values
// that name no type but a data type and render no template or epp; resource defaults, Type { }, for
// which every resource of that type, and everything a defined type of
// that name declares, stays for review, or every resource for Class { };
// and a statement the reader skips that's plain (pp.Stmt.Plain): only
// names, strings, variables, numbers, the keywords of tests, the
// operators and brackets of values, calls and lambdas, data types not
// followed by {, and calls of functions known to declare and call
// nothing that could, such as lookup, each and include, with => only in
// their arguments, as lookup('classes', Array[String], 'unique').include
// or $classes.each |$c| { include $c } are. Interpolations are read the
// same way. A resource declaration, class { }, a relationship, a
// collector, an override, fail(), a heredoc, and any other function,
// create_resources, call and every namespaced one among them, aren't.
package puppet

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
)

// HieraPlainText is the line the hierarchy file and the help both say: the
// secrets the converter spots are only some.
const HieraPlainText = "The data files here hold every Hiera value the converter didn't take for a secret, in plain text: check them before you commit them, and move any secret it missed to a SOPS-encrypted layer."

// GlobalLayer is the note on Hiera's global layer (#541, question 5): it
// lives on the server, not in the control repo, so it isn't read.
const GlobalLayer = "Hiera's global layer, /etc/puppetlabs/puppet/hiera.yaml on the server, isn't in the control repo and isn't read; it comes before the environment's data, so copy any level of it you rely on into the environment's hiera.yaml and convert again"

// certname is the placeholder trusted.certname becomes.
const certname = "certname"

// hostFacts is the host's conn3x_host data source, as the expressions in
// factVars read it; hierarchy.yaml says to change it to the user's own.
const hostFacts = "data.conn3x_host.facts[each.key]"

// factVars maps the facts a hierarchy may name to an HCL expression that
// gives, from the host's conn3x_host facts, the value Puppet gives the fact,
// in Puppet's spelling (#541, question 6), with H for hostFacts. Each fact becomes the hostdata
// placeholder factVar names. conn3x_host spells its facts its own way, such
// as redhat and rocky, so each expression maps them through an object whose
// keys are the hosts it's right for: any other host fails at plan time,
// since an object has no attribute for its key, rather than fill a wrong
// path. The spellings are Facter's, from OpenVox facter's lib/facter/facts:
//   - os.family is RedHat on its Rhel hierarchy, which Rocky Linux,
//     AlmaLinux, RHEL and Fedora join by ID or ID_LIKE, and Debian on Debian
//     and Ubuntu. On SLES and openSUSE it's Suse, from its Sles hierarchy;
//     elsewhere it's discover_family of ID_LIKE, or ID without it:
//     Archlinux for arch, and Alpine, ID capitalized.
//   - os.name is os-release NAME's first word, both words joined for Red Hat,
//     and for Arch Linux, capitalized: Archlinux. That's openSUSE on Leap
//     and Tumbleweed, and SLES, NAME on SLES 15 and 16.
//   - os.release.full is /etc/debian_version on Debian, such as 13.1, where
//     VERSION_ID is 13, so Debian fails; it's VERSION_ID on Ubuntu, and on
//     the Red Hat family /etc/redhat-release's version, which the same
//     release macro as VERSION_ID writes.
//   - os.release.major is the whole VERSION_ID on Ubuntu, so 24.04, and the
//     part before the first dot elsewhere: of /etc/debian_version on Debian,
//     which is VERSION_ID on a stable release, and of the release on the Red
//     Hat family. A host with no VERSION_ID, such as Debian testing, fails.
//   - os.distro.codename is VERSION_CODENAME on Debian and Ubuntu, but the
//     name in brackets in /etc/redhat-release on the Red Hat family, where
//     os_codename is empty, so the Red Hat family fails.
//   - os.architecture is uname -m, but amd64 for x86_64 on Debian and Ubuntu,
//     i386 for i686, and x64 on Windows; i686 and Windows fail.
//
// A derivative Conn3x reads into a family by ID_LIKE that Facter doesn't can
// differ, and so can one that keeps ID=debian but numbers VERSION_ID its
// own way, since os.release.major reads VERSION_ID for /etc/debian_version. A fact not here leaves its level for review.
var factVars = withHost(map[string]string{
	"os.family":          `{ redhat = "RedHat", debian = "Debian", suse = "Suse", alpine = "Alpine", arch = "Archlinux" }[H.os_family]`,
	"os.name":            `{ almalinux = "AlmaLinux", alpine = "Alpine", arch = "Archlinux", debian = "Debian", fedora = "Fedora", opensuse-leap = "openSUSE", opensuse-tumbleweed = "openSUSE", rhel = "RedHat", rocky = "Rocky", sles = "SLES", ubuntu = "Ubuntu" }[H.os_id]`,
	"os.release.full":    `{ almalinux = H.os_version, fedora = H.os_version, rhel = H.os_version, rocky = H.os_version, ubuntu = H.os_version }[H.os_id]`,
	"os.release.major":   `{ almalinux = split(".", H.os_version)[0], debian = H.os_version, fedora = split(".", H.os_version)[0], rhel = split(".", H.os_version)[0], rocky = split(".", H.os_version)[0], ubuntu = H.os_version }[H.os_version == "" ? "" : H.os_id]`,
	"os.distro.codename": `{ debian = H.os_codename, ubuntu = H.os_codename }[H.os_id]`,
	"os.architecture":    `{ debian = { x86_64 = "amd64", aarch64 = "aarch64" }, redhat = { x86_64 = "x86_64", aarch64 = "aarch64" } }[H.os_family][H.arch]`,
	"processors.count":   "tostring(H.cpus)",
	"networking.ip":      "H.ipv4",
})

// withHost writes hostFacts for H in each expression.
func withHost(m map[string]string) map[string]string {
	for k, v := range m {
		m[k] = strings.ReplaceAll(v, "H.", hostFacts+".")
	}
	return m
}

// factVar is the placeholder fact becomes: {facts_os_family} for
// os.family, a name apart from conn3x_host's own os_family.
func factVar(fact string) string {
	return "facts_" + strings.ReplaceAll(fact, ".", "_")
}

// interp is a Hiera interpolation, %{...}.
var interp = regexp.MustCompile(`%\{([^{}]*)\}`)

// moduleName is what Puppet accepts as a module's directory name.
var moduleName = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

type hiera struct {
	// root is the control repo, read through os.Root so that no link in it
	// leads to a file outside it, which could be anything on the machine.
	root   *os.Root
	res    convert.Result
	lines  []string          // hierarchy.yaml's layers, highest priority first
	vars   map[string]string // placeholder: what fills it
	copied map[string]bool
	// For convert puppet -class: each key's values as copied, by file, the
	// layer each file was copied for, why a key was left out, and the keys
	// lookup_options merge.
	keys    map[string][]setAt
	layerOf map[string]string
	left    map[string]string
	merged  map[string]bool
	// mergeAt is the merge each data file's lookup_options give a key.
	mergeAt map[string][]setAt
	// lists are the placeholders a mapped_paths level fills, one layer
	// for each item, by the fact whose list fills each.
	lists        map[string]string
	pathsMemo    map[string]pathsMemo // linePaths' answers, by line and certname
	unnamedFiles map[string]bool      // files only an item host data can't fill names, so far
	// raw is each key's values that interpolate, by file, as written;
	// hostWhy is why a key that interpolates differs by host, which host
	// data can't hold, but a lookup with the host's facts can read.
	raw     map[string][]setAt
	plain   map[string][]setAt // each key's values that don't interpolate, as copied
	hostWhy map[string]string
	outs    map[string]*outFile // each data file's copy, written once interpolation is done
	ctxs    map[string]*ictx    // the run's interpolation contexts, by host
	work    int                 // what interpolation has cost the run, for maxInterpWork
	pats    map[string]*regexp.Regexp
	// gapAt is how far gap has read the review, and gapWhy what it found.
	gapAt  int
	gapWhy string
	lineOf map[string]int // the line each raw value is at, by file and key
	// unread are the levels left for review whose files the converter
	// could still find, with the keys those set; pending is the keys of
	// the level being converted.
	unread  []unreadLevel
	pending *unreadLevel
	// unreadMemo is each scan's answer, by its datadir, paths, backend
	// and module; unreadFiles and unreadBytes what scans read, run-wide.
	unreadMemo               map[string]*unreadLevel
	unreadFiles, unreadBytes int
	// optsLeft are keys lookup_options give a merge the converter didn't
	// read, and patternOpts whether any lookup_options key is a pattern.
	optsLeft    map[string]bool
	patternOpts bool
	none        bool // no hiera.yaml in the repo or its modules
}

// unreadLevel is a level left for review, at pos in lines: the first file
// of it that sets each key, the keys its lookup_options name, and whether
// every file it may name was read.
type unreadLevel struct {
	pos      int
	name     string
	keys     map[string]string
	opts     map[string]bool
	complete bool
}

// maxUnreadFiles and maxUnreadBytes bound what the run reads of levels
// left for review; past them a level's keys aren't known.
const (
	maxUnreadFiles = 1000
	maxUnreadBytes = 16 << 20
)

// setAt is a key's value in one data file.
type setAt struct {
	file string
	val  any
}

// level is one level of a hiera.yaml hierarchy.
type level struct {
	Name      string   `yaml:"name"`
	Path      string   `yaml:"path"`
	Paths     []string `yaml:"paths"`
	Datadir   string   `yaml:"datadir"`
	DataHash  string   `yaml:"data_hash"`
	LookupKey string   `yaml:"lookup_key"`
	DataDig   string   `yaml:"data_dig"`
	// Only whether these are set matters. A yaml.Node holds them unread:
	// yaml.v3 panics decoding into any a merge of a list or mapping key.
	Glob        yaml.Node `yaml:"glob"`
	Globs       yaml.Node `yaml:"globs"`
	URI         yaml.Node `yaml:"uri"`
	URIs        yaml.Node `yaml:"uris"`
	MappedPaths yaml.Node `yaml:"mapped_paths"`
}

// ConvertHiera reads the Hiera 5 data of the control repo, an environment
// directory, at repo: the environment's hiera.yaml, then the hiera.yaml of
// each module on the environment's modulepath, in the order Hiera reads
// those layers. It returns them as one hostdata directory, in Files by path
// in it: hierarchy.yaml, then each data file at its path in the repo.
func ConvertHiera(repo string) (convert.Result, error) {
	if st, err := os.Stat(repo); err != nil {
		return convert.Result{}, err
	} else if !st.IsDir() {
		return convert.Result{}, fmt.Errorf("%s isn't a directory; give the control repo, an environment directory with hiera.yaml in it", repo)
	}
	root, err := os.OpenRoot(repo)
	if err != nil {
		return convert.Result{}, err
	}
	defer root.Close()
	h, err := loadHiera(root)
	if err != nil {
		return convert.Result{}, err
	}
	if h.none {
		return convert.Result{}, fmt.Errorf("%s has no hiera.yaml, nor has any module on its modulepath; give the control repo, an environment directory with Hiera 5's hiera.yaml in it", repo)
	}
	return h.res, nil
}

// loadHiera converts the Hiera data of the control repo at root, as
// ConvertHiera describes, and keeps what convert puppet -class looks up.
func loadHiera(root *os.Root) (*hiera, error) {
	h := &hiera{root: root, res: convert.Result{Unit: "Hiera key", Files: map[string][]byte{}}, vars: map[string]string{}, copied: map[string]bool{},
		keys: map[string][]setAt{}, layerOf: map[string]string{}, left: map[string]string{}, merged: map[string]bool{}, mergeAt: map[string][]setAt{}, lists: map[string]string{}, pathsMemo: map[string]pathsMemo{}, unnamedFiles: map[string]bool{},
		ctxs: map[string]*ictx{}, pats: map[string]*regexp.Regexp{}, raw: map[string][]setAt{}, plain: map[string][]setAt{}, hostWhy: map[string]string{}, outs: map[string]*outFile{}, lineOf: map[string]int{},
		unreadMemo: map[string]*unreadLevel{}, optsLeft: map[string]bool{}}
	h.res.Notes = append(h.res.Notes, convert.Issue{Task: "global layer", File: "hiera.yaml", Reason: GlobalLayer})
	mods, err := h.modules()
	if err != nil {
		return nil, err
	}
	if _, err := root.Lstat("hiera.yaml"); err == nil {
		err = h.layer("", "")
		if err != nil {
			return nil, err
		}
	} else if len(mods) == 0 {
		h.none = true
		return h, nil
	} else {
		// Without one, Hiera reads no environment data, not even data/common.yaml.
		h.res.Notes = append(h.res.Notes, convert.Issue{Task: "environment layer", File: "hiera.yaml", Reason: "isn't there, so Hiera reads no environment data, and neither does the host data"})
	}
	for _, m := range mods {
		if err := h.layer(m, path.Base(m)); err != nil {
			return nil, err
		}
	}
	for _, r := range slices.Sorted(maps.Keys(h.unnamedFiles)) {
		if !h.copied[r] {
			h.res.Review = append(h.res.Review, convert.Issue{Task: unnamedFile, File: r, Reason: "is named only by an item of a mapped list that host data can't fill, letters, digits and _ . @ - alone, so it isn't copied"})
		}
	}
	h.flagUnread()
	h.fill()
	for _, rel := range slices.Sorted(maps.Keys(h.outs)) {
		if err := h.write(rel, h.outs[rel]); err != nil {
			return nil, err
		}
	}
	if len(h.lines) > 0 {
		h.res.Files[hostdataHierarchy] = h.hierarchy()
	}
	return h, nil
}

const hostdataHierarchy = "hierarchy.yaml"

// hierarchy writes hierarchy.yaml: what fills each placeholder, then the
// layers.
func (h *hiera) hierarchy() []byte {
	var b bytes.Buffer
	b.WriteString("# Hiera's environment and module layers, converted by conn3x convert puppet -hiera.\n# " + HieraPlainText + "\n")
	if len(h.vars)+len(h.lists) > 0 {
		b.WriteString("# Pass these to provider::conn3x::hostdata as vars, with " + hostFacts + " changed to the host's conn3x_host data source:\n")
		for _, k := range slices.Sorted(maps.Keys(h.vars)) {
			fmt.Fprintf(&b, "#   %s: %s\n", k, h.vars[k])
		}
	}
	for _, k := range slices.Sorted(maps.Keys(h.lists)) {
		fmt.Fprintf(&b, "#   %s: the host's facts.%s, a list, one layer for each item, in order, which conn3x_host doesn't read: pass it yourself, [] for none, and numbers and booleans as their text, with tostring\n", k, h.lists[k])
	}
	for _, is := range [][]convert.Issue{h.res.Review, h.res.Notes} {
		for _, i := range is {
			at := i.File
			if i.Line > 0 {
				at += fmt.Sprintf(" line %d", i.Line)
			}
			convertComment(&b, fmt.Sprintf("TODO(convert): %s, %s: %s", at, i.Task, i.Reason))
		}
	}
	b.WriteString("hierarchy:\n")
	for _, l := range h.lines {
		fmt.Fprintf(&b, "  - %s\n", strconv.Quote(l))
	}
	return b.Bytes()
}

// convertComment writes text as one comment line. A key name it quotes
// could hold a line break or another control character, which would end
// the comment or make the file one YAML refuses, so each becomes a space.
func convertComment(b *bytes.Buffer, text string) {
	b.WriteString("# " + strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, text) + "\n")
}

// modules lists the module directories on the environment's modulepath, as
// paths in the repo, that have a hiera.yaml: the first of each name, as
// Puppet takes it.
func (h *hiera) modules() ([]string, error) {
	modulepath := "modules:$basemodulepath"
	conf := "environment.conf"
	b, err := convert.ReadRegular(h.root, conf)
	if convert.LinkOut(err) {
		h.res.Review = append(h.res.Review, convert.Issue{Task: "modulepath", File: conf, Reason: linkOut + ", so the modulepath it may set isn't read, and Puppet's default is taken"})
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok && strings.TrimSpace(k) == "modulepath" {
			modulepath = strings.TrimSpace(v)
		}
	}
	var out []string
	seen := map[string]bool{}
	for _, dir := range strings.Split(modulepath, ":") {
		switch {
		case dir == "":
			continue
		case dir == "$basemodulepath":
			h.res.Notes = append(h.res.Notes, convert.Issue{Task: "modulepath", File: conf, Reason: "the modules in $basemodulepath, such as /etc/puppetlabs/code/modules, aren't in the control repo, so their Hiera data isn't read"})
			continue
		case strings.Contains(dir, "$") || !filepath.IsLocal(dir):
			h.res.Review = append(h.res.Review, convert.Issue{Task: "modulepath", File: conf, Reason: fmt.Sprintf("lists %s, which isn't a directory in the control repo, so its modules' Hiera data isn't read", dir)})
			continue
		}
		entries, err := fs.ReadDir(h.root.FS(), path.Clean(filepath.ToSlash(dir)))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		} else if convert.LinkOut(err) {
			h.res.Review = append(h.res.Review, convert.Issue{Task: "modulepath", File: conf, Reason: fmt.Sprintf("lists %s, which %s, so its modules' Hiera data isn't read", dir, linkOut)})
			continue
		} else if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if !e.IsDir() || !moduleName.MatchString(e.Name()) || seen[e.Name()] {
				continue
			}
			seen[e.Name()] = true
			m := path.Join(filepath.ToSlash(dir), e.Name())
			if _, err := h.root.Lstat(m + "/hiera.yaml"); err == nil {
				out = append(out, m)
			}
		}
	}
	return out, nil
}

// layer converts the hiera.yaml at base in the repo: the environment's when
// mod is empty, else module mod's, whose data Hiera reads only for keys in
// mod's namespace.
func (h *hiera) layer(base, mod string) error {
	conf := path.Join(base, "hiera.yaml")
	b, err := h.read(conf)
	if convert.LinkOut(err) {
		h.res.Review = append(h.res.Review, convert.Issue{Task: "hiera.yaml", File: conf, Reason: linkOut + ", so its layer isn't read"})
		return nil
	} else if err != nil {
		return err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return fmt.Errorf("%s: %w", conf, err)
	}
	var top struct {
		Version          int         `yaml:"version"`
		Defaults         level       `yaml:"defaults"`
		Hierarchy        []yaml.Node `yaml:"hierarchy"`
		DefaultHierarchy []yaml.Node `yaml:"default_hierarchy"`
	}
	if len(doc.Content) > 0 {
		if err := doc.Content[0].Decode(&top); err != nil {
			return fmt.Errorf("%s: %w", conf, err)
		}
	}
	if top.Version != 5 {
		h.res.Review = append(h.res.Review, convert.Issue{Task: "hiera.yaml", File: conf, Reason: fmt.Sprintf("is Hiera version %d; the converter reads version 5 only", top.Version)})
		return nil
	}
	for _, n := range top.DefaultHierarchy {
		h.res.Review = append(h.res.Review, convert.Issue{Task: "default_hierarchy", File: conf, Line: n.Line, Reason: "is read only when no other level has the key, and never merged, which host data has no way to say; this level isn't converted"})
		break
	}
	if len(top.Hierarchy) == 0 {
		// Hiera's own default when hierarchy is left out.
		h.convertLevel(conf, 0, base, mod, top.Defaults, level{Name: "Common", Path: "common.yaml"})
	}
	for _, n := range top.Hierarchy {
		var l level
		if err := n.Decode(&l); err != nil {
			return fmt.Errorf("%s line %d: %w", conf, n.Line, err)
		}
		h.convertLevel(conf, n.Line, base, mod, top.Defaults, l)
	}
	return nil
}

// convertLevel converts one level, or leaves it for review.
func (h *hiera) convertLevel(conf string, line int, base, mod string, defaults, l level) {
	h.pending = nil
	if why := h.level(base, mod, defaults, l); why != "" {
		if u := h.pending; u != nil {
			h.unread = append(h.unread, unreadLevel{pos: len(h.lines), name: l.Name, keys: u.keys, opts: u.opts, complete: u.complete})
			why += "; the host data gives a host on this level each key from the levels it read, and each key its files set that may differ from Puppet's is flagged; a fact value with ../ in it may name a file outside the level's directory, which isn't read"
			if !u.complete {
				why += ", but the converter couldn't read every file it may name, so any other key may differ too"
			}
		}
		h.pending = nil
		h.res.Review = append(h.res.Review, convert.Issue{Task: "level " + strconv.Quote(l.Name), File: conf, Line: line, Reason: why})
	}
}

// level converts one hierarchy level, or says why it can't.
func (h *hiera) level(base, mod string, defaults, l level) string {
	backend, kind := l.DataHash, "data_hash"
	switch {
	case l.LookupKey != "":
		backend, kind = l.LookupKey, "lookup_key"
	case l.DataDig != "":
		backend, kind = l.DataDig, "data_dig"
	case backend == "" && defaults.LookupKey != "":
		backend, kind = defaults.LookupKey, "lookup_key"
	case backend == "" && defaults.DataDig != "":
		backend, kind = defaults.DataDig, "data_dig"
	case backend == "":
		backend = defaults.DataHash
	}
	switch {
	case backend == "eyaml_lookup_key":
		return "reads hiera-eyaml, which the converter can't decrypt; put those values in a SOPS-encrypted layer and read them through the ephemeral conn3x_hostdata into a write-only argument"
	case kind == "data_hash" && (backend == "" || backend == "yaml_data" || backend == "json_data"):
	default:
		return fmt.Sprintf("reads its data with the %s %s, which the converter doesn't read", kind, backend)
	}
	paths := l.Paths
	if l.Path != "" {
		paths = []string{l.Path}
	}
	listVar, listFact := "", ""
	if l.MappedPaths.Kind != 0 {
		var why string
		if paths, listVar, listFact, why = mappedPaths(l.MappedPaths, paths); why != "" {
			return why
		}
	}
	switch {
	case l.Glob.Kind != 0 || l.Globs.Kind != 0:
		return "names its files with glob, which host data doesn't match"
	case l.URI.Kind != 0 || l.URIs.Kind != 0:
		return "names a uri, which isn't a data file"
	case len(paths) == 0:
		return "names no path"
	}
	datadir := l.Datadir
	if datadir == "" {
		datadir = defaults.Datadir
	}
	if datadir == "" {
		datadir = "data"
	}
	if strings.Contains(datadir, "%{") {
		h.pending = &unreadLevel{}
		return "interpolates in its datadir, which the converter doesn't convert"
	}
	dir := path.Join(base, filepath.ToSlash(datadir))
	if !filepath.IsLocal(dir) {
		return fmt.Sprintf("has its data in %s, outside the control repo", datadir)
	}
	var lines []string
	var vars map[string]string
	for _, p := range paths {
		conv, v, why := placeholders(p)
		if why != "" {
			h.pending = h.unreadKeys(dir, paths, backend == "json_data", mod)
			return fmt.Sprintf("names %s, %s", p, why)
		}
		if listVar != "" {
			conv = strings.ReplaceAll(conv, mappedMark, "{"+listVar+"}")
		}
		rel := path.Join(dir, conv)
		if !filepath.IsLocal(rel) || rel == hostdataHierarchy {
			return fmt.Sprintf("names %s, which isn't a file the converter can put in the host data directory", p)
		}
		lines = append(lines, rel)
		if vars == nil {
			vars = map[string]string{}
		}
		for k, s := range v {
			vars[k] = s
		}
	}
	if listVar != "" {
		// copyMatching reads it, for the files an item names.
		h.lists[listVar] = listFact
	}
	for _, rel := range lines {
		if err := h.copyMatching(dir, rel, backend == "json_data", mod); err != nil {
			return err.Error()
		}
	}
	h.lines = append(h.lines, lines...)
	for k, s := range vars {
		h.vars[k] = s
	}
	if listVar != "" {
		h.res.Notes = append(h.res.Notes, convert.Issue{Task: "level " + strconv.Quote(l.Name), File: path.Join(base, "hiera.yaml"),
			Reason: "maps facts." + listFact + " with mapped_paths: host data reads one layer for each item of the list you pass it as vars " + listVar + ", in order, as Hiera does; conn3x_host doesn't read that fact, so pass it from where you keep it"})
	}
	return ""
}

// unnamedFile is the task of a data file only an item of a mapped list
// that host data can't fill names.
const unnamedFile = "data file a mapped item names"

// mappedMark stands in a mapped_paths template for its key until the rest
// of the template is converted: a NUL, which no template may hold.
const mappedMark = "\x00"

// mappedName is a fact a mapped_paths level may walk, and its key.
var mappedName = regexp.MustCompile(`^[a-z_][a-zA-Z0-9_]*(?:\.[a-zA-Z0-9_]+)*$`)

// mappedPaths reads mapped_paths: [facts.LIST, KEY, TEMPLATE], one file for
// each item of the host's LIST, as mapped.openvox.json records, into the
// template with mappedMark for its %{KEY}, the placeholder its list fills,
// and the fact; or says why not.
func mappedPaths(n yaml.Node, paths []string) ([]string, string, string, string) {
	var m []string
	if len(paths) > 0 || n.Decode(&m) != nil || len(m) != 3 {
		return nil, "", "", "names its files with mapped_paths other than one list of a fact, a key and a template"
	}
	fact, ok := strings.CutPrefix(strings.TrimPrefix(m[0], "::"), "facts.")
	key := regexp.MustCompile(`%\{\s*` + regexp.QuoteMeta(m[1]) + `\s*\}`)
	switch {
	case !ok || !mappedName.MatchString(fact):
		return nil, "", "", "maps " + m[0] + ", which isn't a fact; the converter maps a list fact, such as facts.services"
	case m[1] == "facts" || m[1] == "trusted" || m[1] == "server_facts":
		// As mapped.openvox.json records for mapped_shadow and mapped_trusted.
		return nil, "", "", "maps its list into $" + m[1] + ", which OpenVox refuses every lookup for"
	case !mappedName.MatchString(m[1]) || strings.Contains(m[1], "."):
		return nil, "", "", "maps its list into " + m[1] + ", which isn't a plain name"
	case strings.Contains(m[2], mappedMark) || !key.MatchString(m[2]):
		return nil, "", "", "maps its list into a template, " + strconv.Quote(m[2]) + ", that doesn't interpolate %{" + m[1] + "}"
	}
	return []string{key.ReplaceAllLiteralString(m[2], mappedMark)}, "list_" + factVar(fact), fact, ""
}

// unreadKeys reads the data files under dir that paths, a level's the
// converter can't fill, may name on some host, each interpolation in them
// any text, a / too: the first file that sets each key, of module mod's
// namespace when mod is given, and the keys lookup_options name. It's
// incomplete when a file can't be read or the run's budget is spent.
func (h *hiera) unreadKeys(dir string, paths []string, isJSON bool, mod string) *unreadLevel {
	mk, _ := json.Marshal(append([]string{dir, strconv.FormatBool(isJSON), mod}, paths...))
	memo := string(mk)
	if u := h.unreadMemo[memo]; u != nil {
		return u
	}
	// \x01 stands for each interpolation while the path is cleaned, as
	// Hiera reads ./, // and .. in it; QuoteMeta leaves it as it is.
	var alts []string
	outside := false
	for _, p := range paths {
		p = path.Join(dir, interp.ReplaceAllLiteralString(strings.ReplaceAll(p, mappedMark, "%{}"), "\x01"))
		// A path that leaves the datadir with .. names files the walk
		// of it doesn't reach.
		outside = outside || dir != "." && !strings.HasPrefix(p, dir+"/") || !filepath.IsLocal(p)
		alts = append(alts, strings.ReplaceAll(regexp.QuoteMeta(p), "\x01", ".*"))
	}
	match := regexp.MustCompile("^(?:" + strings.Join(alts, "|") + ")$")
	u := &unreadLevel{keys: map[string]string{}, opts: map[string]bool{}, complete: !outside}
	err := fs.WalkDir(h.root.FS(), dir, func(r string, d fs.DirEntry, err error) error {
		switch {
		case errors.Is(err, fs.ErrNotExist) && r == dir:
			return fs.SkipAll
		case err != nil:
			u.complete = false
			return nil
		case d.Type()&fs.ModeSymlink != 0:
			// A link may lead to files the level names, which WalkDir
			// doesn't follow.
			u.complete = false
			return nil
		case d.IsDir() || !match.MatchString(r):
			return nil
		case !d.Type().IsRegular():
			u.complete = false
			return nil
		}
		if h.unreadFiles++; h.unreadFiles > maxUnreadFiles {
			u.complete = false
			return fs.SkipAll
		}
		b, err := h.readBounded(r, maxUnreadBytes-h.unreadBytes)
		h.unreadBytes += len(b)
		switch {
		case errors.Is(err, errTooBig):
			u.complete = false
			return fs.SkipAll
		case err != nil:
			u.complete = false
			return nil
		}
		entries, err := yamlEntries(b)
		if isJSON {
			entries, err = jsonEntries(b)
		}
		if err != nil {
			u.complete = false
			return nil
		}
		for _, e := range entries {
			if mod != "" && e.key != "lookup_options" && !strings.HasPrefix(e.key, mod+"::") {
				continue
			}
			if e.key == "lookup_options" {
				m, ok := e.val.(map[string]any)
				if !ok {
					u.complete = false
				}
				for k := range m {
					u.opts[k] = true
				}
				continue
			}
			if _, ok := u.keys[e.key]; !ok {
				u.keys[e.key] = r
			}
		}
		return nil
	})
	if err != nil {
		u.complete = false
	}
	h.unreadMemo[memo] = u
	return u
}

// flagUnread says of each key a level left for review sets that the host
// data has it from the levels it read, or not at all, where Puppet gives a
// host on that level the level's value; and keeps -class from reading it.
// A key is flagged once, at the first such level.
func (h *hiera) flagUnread() {
	opts := map[string]bool{}
	pattern := h.patternOpts
	for _, u := range h.unread {
		maps.Copy(opts, u.opts)
		for k := range u.opts {
			pattern = pattern || strings.HasPrefix(k, "^")
		}
	}
	flagged := map[string]bool{}
	for _, u := range h.unread {
		for _, key := range slices.Sorted(maps.Keys(u.keys)) {
			if flagged[key] {
				continue
			}
			file := u.keys[key]
			set := append(slices.Clone(h.keys[key]), h.raw[key]...)
			// A level above it that every host reads, one with no
			// placeholder, gives every host its value first, unless
			// lookup_options may merge it.
			covered := false
			for _, a := range set {
				l := h.layerOf[a.file]
				if i := slices.Index(h.lines, l); i >= 0 && i < u.pos && !strings.Contains(l, "{") {
					covered = true
				}
			}
			merges := h.merged[key] || opts[key] || h.optsLeft[key] || pattern
			var why string
			switch {
			case len(set) > 0 && (merges || !covered):
				why = fmt.Sprintf("is set in %s, at level %q, which the converter can't read, so the host data gives a host on that level the value from the levels it read, where Puppet gives it that file's", file, u.name)
			case len(set) == 0 && h.left[key] == "":
				why = fmt.Sprintf("is set in %s, at level %q, which the converter can't read, and at no level it read, so the host data doesn't have it", file, u.name)
			default:
				continue
			}
			flagged[key] = true
			h.leave(key, why)
			h.res.Review = append(h.res.Review, convert.Issue{Task: "key " + key, File: file, Reason: why})
		}
	}
}

// placeholders turns p's Hiera interpolations into hostdata placeholders,
// and says what fills each; or says why it can't.
func placeholders(p string) (string, map[string]string, string) {
	if strings.ContainsAny(interp.ReplaceAllString(p, ""), "{}") {
		return "", nil, "which has a brace host data would read as a placeholder"
	}
	vars := map[string]string{}
	why := ""
	out := interp.ReplaceAllStringFunc(p, func(m string) string {
		name := strings.TrimPrefix(strings.TrimSpace(interp.FindStringSubmatch(m)[1]), "::")
		switch fact, isFact := strings.CutPrefix(name, "facts."); {
		case name == "trusted.certname":
			vars[certname] = "each.key, or what else gives the node's certname, %{trusted.certname}"
			return "{" + certname + "}"
		case isFact && factVars[fact] != "":
			vars[factVar(fact)] = factVars[fact]
			return "{" + factVar(fact) + "}"
		case why == "":
			why = fmt.Sprintf("which interpolates %s, a value the converter can't fill; it fills %%{trusted.certname} and the facts %s", m, strings.Join(slices.Sorted(maps.Keys(factVars)), ", "))
		}
		return m
	})
	return out, vars, why
}

// copyMatching converts each data file under dir whose path in the repo
// matches the layer rel.
func (h *hiera) copyMatching(dir, rel string, isJSON bool, mod string) error {
	match := linePattern(rel)
	// A file an item of a mapped list may name that host data can't, as
	// its name holds a character a placeholder isn't filled with.
	var loose *regexp.Regexp
	for k := range h.lists {
		if strings.Contains(rel, "{"+k+"}") {
			loose = linePattern(strings.ReplaceAll(rel, "{"+k+"}", "\x01"))
			loose = regexp.MustCompile(strings.ReplaceAll(loose.String(), "\x01", `[^/]*`))
		}
	}
	err := fs.WalkDir(h.root.FS(), dir, func(r string, d fs.DirEntry, err error) error {
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return err
		case convert.LinkOut(err):
			h.res.Review = append(h.res.Review, convert.Issue{Task: "data directory", File: r, Reason: linkOut + ", so its data isn't copied"})
			return nil
		case err != nil:
			h.res.Review = append(h.res.Review, convert.Issue{Task: "data directory", File: r, Reason: fmt.Sprintf("can't be read (%s), so its data isn't copied", err)})
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 && !match.MatchString(r) && !h.copied[r] {
			// It may be a directory of data files, which WalkDir doesn't follow.
			h.copied[r] = true
			h.res.Review = append(h.res.Review, convert.Issue{Task: "data directory", File: r, Reason: "is a link, which the converter doesn't follow, so no data under it is copied"})
			return nil
		}
		if !d.IsDir() && r == rel && h.copied[r] {
			// A file a placeholder level matched first, such as common.yaml
			// under %{trusted.certname}.yaml, is every host's at its own.
			h.layerOf[r] = rel
		}
		if !d.IsDir() && !match.MatchString(r) && loose != nil && loose.MatchString(r) && !h.copied[r] {
			// Not copied yet: a later level may name it exactly.
			h.unnamedFiles[r] = true
			return nil
		}
		if d.IsDir() || !match.MatchString(r) || h.copied[r] {
			return nil
		}
		h.copied[r] = true
		h.layerOf[r] = rel
		if !d.Type().IsRegular() {
			h.res.Review = append(h.res.Review, convert.Issue{Task: "data file", File: r, Reason: "isn't a regular file, such as a link, so it isn't copied"})
			return nil
		}
		return h.data(r, isJSON, mod)
	})
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// pattern is linePattern(line), made once.
func (h *hiera) pattern(line string) *regexp.Regexp {
	if h.pats[line] == nil {
		h.pats[line] = linePattern(line)
	}
	return h.pats[line]
}

// linePattern matches the data files the layer rel may name, any value
// hostdata takes filling each placeholder.
func linePattern(rel string) *regexp.Regexp {
	var re strings.Builder
	re.WriteString("^")
	for i, part := range regexp.MustCompile(`\{[A-Za-z_][A-Za-z0-9_]*\}`).Split(rel, -1) {
		if i > 0 {
			re.WriteString(`[A-Za-z0-9_.@-]+`)
		}
		re.WriteString(regexp.QuoteMeta(part))
	}
	re.WriteString("$")
	return regexp.MustCompile(re.String())
}

// linkOut is why a path in the repo isn't read when it, or a directory on
// its way, is a link out of the repo, or an absolute link.
const linkOut = "is a link out of the control repo, or an absolute link, and the converter follows no link out of it, nor any absolute one"

// errTooBig is readBounded's error past its limit.
var errTooBig = errors.New("is past the size the converter reads")

// readBounded reads a regular file in the repo, at most limit bytes of it.
func (h *hiera) readBounded(rel string, limit int) ([]byte, error) {
	f, err := convert.OpenRegular(h.root, rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, int64(max(limit, 0))+1))
	if err == nil && len(b) > limit {
		return b, errTooBig
	}
	return b, err
}

// read reads a file in the repo.
func (h *hiera) read(rel string) ([]byte, error) {
	return convert.ReadRegular(h.root, rel)
}

// entry is one top-level key of a data file.
type entry struct {
	key  string
	val  any
	line int
	why  string
}

// data converts one data file into the result: each key Puppet reads the
// same from the copy, the rest left out and said why.
func (h *hiera) data(rel string, isJSON bool, mod string) error {
	b, err := h.read(rel)
	if err != nil {
		return err
	}
	var entries []entry
	if isJSON {
		entries, err = jsonEntries(b)
	} else {
		entries, err = yamlEntries(b)
	}
	if err != nil {
		h.res.Review = append(h.res.Review, convert.Issue{Task: "data file", File: rel, Reason: fmt.Sprintf("can't be read: %s; none of its keys are copied", err)})
		return nil
	}
	out := map[string]any{}
	keys := 0
	for _, e := range entries {
		task := "key " + e.key
		inNS := mod == "" || strings.HasPrefix(e.key, mod+"::")
		switch {
		case e.why != "":
			h.leave(e.key, "is left out of the host data: "+e.why)
			h.res.Review = append(h.res.Review, convert.Issue{Task: task, File: rel, Line: e.line, Reason: e.why})
		case e.key == "lookup_options" && interpolates(e.val):
			// As interp.openvox.json records for interpopts.
			h.res.Review = append(h.res.Review, convert.Issue{Task: "key lookup_options", File: rel, Line: e.line, Reason: "interpolates, where OpenVox refuses every lookup in the environment as recursive; it's left out"})
		case e.key == "lookup_options":
			if opts := h.lookupOptions(rel, e, mod); len(opts) > 0 {
				out[e.key] = opts
			}
		case !inNS:
			h.res.Notes = append(h.res.Notes, convert.Issue{Task: task, File: rel, Line: e.line, Reason: fmt.Sprintf("is left out: Hiera reads module %s's data only for keys that start with %s::", mod, mod)})
		case interpolates(e.val) && !secretFree(e.key, e.val):
			// Never filled, so no secret reaches a value that reads it.
			h.keep(map[string]any{}, rel, e.line, e.key, e.val, false)
		case interpolates(e.val):
			// Filled once every file is read, as it may look up any key.
			h.raw[e.key] = append(h.raw[e.key], setAt{rel, e.val})
			h.lineOf[rel+"\x00"+e.key] = e.line
		default:
			if h.keep(out, rel, e.line, e.key, e.val, true) {
				keys++
			}
		}
	}
	h.res.Converted += keys
	h.outs[rel] = &outFile{out: out, isJSON: isJSON}
	return nil
}

// outFile is a data file's copy.
type outFile struct {
	out    map[string]any
	isJSON bool
}

// keep copies key's value v from the data file rel into out, without what
// looks like a secret, and says whether any of it is copied.
func (h *hiera) keep(out map[string]any, rel string, line int, key string, v any, written bool) bool {
	var left []string
	kept, ok := convert.WithoutSecrets(map[string]any{key: v}, "", ".", &left)
	copied := ok && len(kept.(map[string]any)) > 0
	if copied {
		out[key] = kept.(map[string]any)[key]
		h.keys[key] = append(h.keys[key], setAt{rel, out[key]})
		if written {
			h.plain[key] = append(h.plain[key], setAt{rel, out[key]})
		}
	}
	if len(left) > 0 {
		h.leave(key, secretKept)
		what := "looks like a secret, so it's left out"
		if len(left) > 1 || left[0] != key {
			what = fmt.Sprintf("has %s, which looks like a secret, left out", strings.Join(left, ", "))
		}
		h.res.Notes = append(h.res.Notes, convert.Issue{Task: "key " + key, File: rel, Line: line, Reason: what + "; put it in a SOPS-encrypted layer and read it through the ephemeral conn3x_hostdata into a write-only argument"})
	}
	return copied
}

// secretFree is whether nothing in key's value v, nor its name, looks
// like a secret.
func secretFree(key string, v any) bool {
	var left []string
	convert.WithoutSecrets(map[string]any{key: v}, "", ".", &left)
	return len(left) == 0
}

// fill fills the interpolations every host's lookup comes to the same in,
// and copies those values; it leaves out the rest, saying why, and keeps
// why a value differs by host for lookups that know the host. Every value
// is filled from the data as written, before any is copied, so the order
// of the keys doesn't matter.
func (h *hiera) fill() {
	c := h.ctxFor(true, "", nil)
	for _, key := range slices.Sorted(maps.Keys(h.raw)) {
		for _, a := range h.raw[key] {
			line := h.lineOf[a.file+"\x00"+key]
			v, why, refuses := h.fillKey(key, a.val, c)
			switch {
			case why == "":
				if h.keep(h.outs[a.file].out, a.file, line, key, v, false) {
					h.res.Converted++
				}
				continue
			case refuses || !strings.Contains(why, "differs by host"):
				h.leave(key, why)
			case h.hostWhy[key] == "":
				h.hostWhy[key] = why
			}
			h.res.Review = append(h.res.Review, convert.Issue{Task: "key " + key, File: a.file, Line: line, Reason: why + "; the key is left out of the host data"})
		}
	}
}

// write writes the copy of the data file rel.
func (h *hiera) write(rel string, f *outFile) error {
	var b []byte
	var err error
	if f.isJSON {
		b, err = json.MarshalIndent(f.out, "", "  ")
		b = append(b, '\n')
	} else {
		var buf bytes.Buffer
		enc := yaml.NewEncoder(&buf)
		enc.SetIndent(2)
		err = enc.Encode(convert.HostdataYAML(f.out))
		b = buf.Bytes()
	}
	if err != nil {
		return err
	}
	h.res.Files[rel] = b
	return nil
}

// lookupOptions keeps the entries of a lookup_options key that host data
// reads the same, and says why it leaves out the rest.
func (h *hiera) lookupOptions(rel string, e entry, mod string) map[string]any {
	m, ok := e.val.(map[string]any)
	if !ok {
		h.res.Review = append(h.res.Review, convert.Issue{Task: "key lookup_options", File: rel, Line: e.line, Reason: "isn't a mapping of keys to options, so it's left out"})
		return nil
	}
	out := map[string]any{}
	for _, k := range slices.Sorted(maps.Keys(m)) {
		task := "lookup_options for " + k
		why := ""
		switch {
		case strings.HasPrefix(k, "^"):
			h.patternOpts = true
			why = "is a pattern, which host data doesn't match keys against"
		case mod != "" && !strings.HasPrefix(k, mod+"::"):
			h.res.Notes = append(h.res.Notes, convert.Issue{Task: task, File: rel, Line: e.line, Reason: fmt.Sprintf("is left out: Hiera reads module %s's data only for keys that start with %s::", mod, mod)})
			continue
		default:
			why = mergeOnly(m[k])
		}
		if why != "" {
			h.optsLeft[k] = true
			h.leave(k, "has lookup_options the converter doesn't read")
			h.res.Review = append(h.res.Review, convert.Issue{Task: task, File: rel, Line: e.line, Reason: why + "; it's left out, so the key merges as first"})
			continue
		}
		out[k] = m[k]
		// mergeOnly took it: { merge: NAME } or { merge: { strategy: NAME } }.
		o := m[k].(map[string]any)["merge"]
		if l, ok := o.(map[string]any); ok {
			o = l["strategy"]
		}
		if o != "first" {
			h.merged[k] = true
		}
		h.mergeAt[k] = append(h.mergeAt[k], setAt{rel, o})
	}
	return out
}

// secretKept is why a value that looks like a secret isn't read from Hiera.
const secretKept = "looks like a secret, or holds one, which the converter keeps out of host data and circuits; put it in a SOPS-encrypted layer and read it through the ephemeral conn3x_hostdata into a write-only argument"

// leave records why key isn't in the host data as Hiera has it, the first
// reason found.
func (h *hiera) leave(key, why string) {
	if h.left[key] == "" {
		h.left[key] = why
	}
}

// mergeOnly says why an option isn't one host data reads: { merge: NAME }
// or { merge: { strategy: NAME } }, NAME first, unique, hash or deep.
func mergeOnly(o any) string {
	m, ok := o.(map[string]any)
	if !ok {
		return "isn't a mapping with merge"
	}
	for k := range m {
		if k != "merge" {
			return fmt.Sprintf("sets %s, which host data doesn't read", k)
		}
	}
	merge := m["merge"]
	if long, ok := merge.(map[string]any); ok {
		for k := range long {
			if k != "strategy" {
				return fmt.Sprintf("sets the merge option %s, which host data doesn't read", k)
			}
		}
		merge = long["strategy"]
	}
	switch merge {
	case "first", "unique", "hash", "deep":
		return ""
	}
	return fmt.Sprintf("merges by %v, which isn't first, unique, hash or deep", merge)
}

// interpolates says whether text in v, keys too, has a %{...}.
func interpolates(v any) bool {
	switch x := v.(type) {
	case string:
		return strings.Contains(x, "%{")
	case []any:
		return slices.ContainsFunc(x, interpolates)
	case map[string]any:
		for k, e := range x {
			if strings.Contains(k, "%{") || interpolates(e) {
				return true
			}
		}
	}
	return false
}

// yamlEntries reads a YAML data file's top-level keys as Hiera's YAML 1.1
// reader does, each with why it can't when the two could read it apart.
func yamlEntries(b []byte) ([]entry, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	if len(doc.Content) == 0 {
		return nil, nil
	}
	top := doc.Content[0]
	if top.Kind != yaml.MappingNode || top.Tag != "!!map" {
		return nil, errors.New("its top isn't a mapping of keys to values")
	}
	var out []entry
	seen := map[string]bool{}
	for i := 0; i+1 < len(top.Content); i += 2 {
		k, v := top.Content[i], top.Content[i+1]
		key, ok := rubyText(k)
		if !ok {
			return nil, fmt.Errorf("line %d has a key Hiera's YAML may not read as text", k.Line)
		}
		e := entry{key: key, line: k.Line}
		if seen[key] {
			e.why = "is set twice in the file"
		} else if e.val, e.why = rubyValue(v); e.why != "" {
			e.why += "; the key is left out"
		}
		seen[key] = true
		out = append(out, e)
	}
	return out, nil
}

var (
	plainInt   = regexp.MustCompile(`^-?(?:0|[1-9][0-9]*)$`)
	plainFloat = regexp.MustCompile(`^-?[0-9]+\.[0-9]+$`)
)

// psychRetyped matches plain scalars Ruby's Psych, which Hiera reads with,
// takes as other than text beyond what convert.Retyped has: numbers with
// commas, as 1,000, 0,7, 0x1,F and 0b1,0, true, false, yes, no, on, off
// and null in any case, as tRuE, and .inf and .nan in any case. It errs
// wide: a key it matches is left out, not read wrong.
var psychRetyped = regexp.MustCompile(`^(?:[-+]?[0-9_,]*,[0-9_,.]*(?:[eE][-+]?[0-9]+)?|[-+]?0[xX][0-9a-fA-F_,]*,[0-9a-fA-F_,]*|[-+]?0[bB][01_,]*,[01_,]*|(?i:true|false|yes|no|on|off|null|[-+]?\.inf|\.nan))$`)

// rubyText gives n's value when Hiera's YAML 1.1 reads it as text too. A
// plain :name may be read as a Ruby symbol.
func rubyText(n *yaml.Node) (string, bool) {
	if n.Kind != yaml.ScalarNode || n.Tag != "!!str" || n.Style == 0 && (convert.Retyped.MatchString(n.Value) || psychRetyped.MatchString(n.Value) || strings.HasPrefix(n.Value, ":")) {
		return "", false
	}
	return n.Value, true
}

// rubyValue reads n the way both YAML 1.1, Hiera's, and hostdata's YAML 1.2
// do: text, whole numbers, decimals, booleans, null, lists and mappings.
// Anything the two could read apart is a reason.
func rubyValue(n *yaml.Node) (any, string) {
	switch n.Kind {
	case yaml.MappingNode:
		if n.Tag != "!!map" {
			break
		}
		out := map[string]any{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, ok := rubyText(n.Content[i])
			if !ok {
				return nil, fmt.Sprintf("has a key Hiera's YAML may not read as text (line %d)", n.Content[i].Line)
			}
			if _, dup := out[k]; dup {
				return nil, fmt.Sprintf("has the key %s twice (line %d)", k, n.Content[i].Line)
			}
			v, why := rubyValue(n.Content[i+1])
			if why != "" {
				return nil, why
			}
			out[k] = v
		}
		return out, ""
	case yaml.SequenceNode:
		if n.Tag != "!!seq" {
			break
		}
		out := []any{}
		for _, e := range n.Content {
			v, why := rubyValue(e)
			if why != "" {
				return nil, why
			}
			out = append(out, v)
		}
		return out, ""
	case yaml.ScalarNode:
		switch {
		case n.Tag == "!!null":
			return nil, ""
		case n.Tag == "!!bool" && (strings.EqualFold(n.Value, "true") || strings.EqualFold(n.Value, "false")):
			return strings.EqualFold(n.Value, "true"), ""
		case n.Tag == "!!int" && plainInt.MatchString(n.Value):
			if i, err := strconv.ParseInt(n.Value, 10, 64); err == nil {
				return i, ""
			}
		case n.Tag == "!!float" && plainFloat.MatchString(n.Value):
			if f, err := strconv.ParseFloat(n.Value, 64); err == nil {
				return f, ""
			}
		default:
			if s, ok := rubyText(n); ok {
				return s, ""
			}
		}
	case yaml.AliasNode:
		return nil, fmt.Sprintf("has an alias, *%s (line %d), which the converter doesn't follow", n.Value, n.Line)
	}
	return nil, fmt.Sprintf("has a value Hiera's YAML may read differently (line %d); quote it if it's text", n.Line)
}

// jsonEntries reads a JSON data file's top-level keys, in the file's order.
func jsonEntries(b []byte) ([]entry, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var top map[string]any
	if err := dec.Decode(&top); err != nil {
		return nil, err
	}
	var out []entry
	for _, k := range slices.Sorted(maps.Keys(top)) {
		v, why := jsonValue(top[k])
		out = append(out, entry{key: k, val: v, why: why})
	}
	return out, nil
}

// jsonValue turns JSON numbers into the int64 and float64 HostdataYAML
// writes.
func jsonValue(v any) (any, string) {
	switch x := v.(type) {
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return i, ""
		}
		if f, err := x.Float64(); err == nil && strings.ContainsAny(string(x), ".eE") {
			return f, ""
		}
		return nil, fmt.Sprintf("has the number %s, which doesn't fit in 64 bits; the key is left out", x)
	case []any:
		for i, e := range x {
			var why string
			if x[i], why = jsonValue(e); why != "" {
				return nil, why
			}
		}
	case map[string]any:
		for k, e := range x {
			var why string
			if x[k], why = jsonValue(e); why != "" {
				return nil, why
			}
		}
	}
	return v, ""
}
