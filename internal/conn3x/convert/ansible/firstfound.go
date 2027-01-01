// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"gopkg.in/yaml.v3"
)

// Roles often load their per-OS values with the first file that exists:
//
//	- include_vars: "{{ item }}"
//	  with_first_found:
//	    - "{{ ansible_facts.distribution }}-{{ ansible_facts.distribution_major_version }}.yml"
//	    - "{{ ansible_facts.distribution }}.yml"
//	    - "{{ ansible_facts.os_family }}.yml"
//	    - "default.yml"
//
// firstFound works out which file each distribution and release Conn3x
// configures would load, as Ansible does, first match wins. When every
// distribution in a family lands on the same file, the values are the
// family's, as for vars/<family>.yml. Otherwise each file is its own entry
// on the axis values are looked up by, and the circuit works out at plan
// which file each host would load (see versionBlocks).

// familyDistributions are the distributions Conn3x configures, by Ansible's
// family and distribution names.
var familyDistributions = map[string][]string{
	"Debian": {"Debian", "Ubuntu"},
	"RedHat": {"RedHat", "Rocky", "AlmaLinux", "Fedora", "CentOS"},
}

// osVersions are the releases of each distribution whose vars files the
// converter reads, as os-release's VERSION_ID gives them.
// shortcut: a fixed list that leaves out releases older than these; a host
// on one fails at plan if the role has a file just for it. Extend it when
// Conn3x supports another release.
var osVersions = map[string][]string{
	"Debian":    {"11", "12", "13"},
	"Ubuntu":    {"20.04", "22.04", "24.04", "26.04"},
	"RedHat":    {"8", "9", "10"},
	"Rocky":     {"8", "9", "10"},
	"AlmaLinux": {"8", "9", "10"},
	"Fedora":    {"40", "41", "42", "43", "44", "45"},
	"CentOS":    {"9", "10"}, // CentOS Stream; Ansible names it CentOS
}

var (
	jinjaExpr        = regexp.MustCompile(`\{\{\s*(.*?)\s*\}\}`)
	distributionName = regexp.MustCompile(`^ansible_(?:facts\.distribution|facts\[["']distribution["']\]|distribution)$`)
	familyName       = regexp.MustCompile(`^` + familyFact + `$`)
	majorName        = regexp.MustCompile(`^(?:` + majorFact + `|ansible_(?:facts\.distribution_version|facts\[["']distribution_version["']\]|distribution_version)\.split\(["']\.["']\)\[0\])$`)
	versionName      = regexp.MustCompile(`^ansible_(?:facts\.distribution_version|facts\[["']distribution_version["']\]|distribution_version)$`)
	quotedPart       = regexp.MustCompile(`^(?:'([^']*)'|"([^"]*)")$`)
)

// A namePart is a piece of a file name: literal text, or a fact the name is built from.
type namePart struct {
	lit  string
	fact string // "distribution", "major", "version" or "family"
}

// nameTemplate reads a with_first_found entry, such as
// "{{ ansible_facts.distribution + '-' + ansible_facts.distribution_major_version }}.yml",
// as segments. false for anything but those facts, quoted text and +.
func nameTemplate(e string) ([]namePart, bool) {
	var segs []namePart
	rest, ok := e, true
	for _, loc := range jinjaExpr.FindAllStringSubmatchIndex(e, -1) {
		segs = append(segs, namePart{lit: e[len(e)-len(rest) : loc[0]]})
		rest = e[loc[1]:]
		for _, part := range strings.Split(e[loc[2]:loc[3]], "+") {
			part = strings.TrimSpace(part)
			switch {
			case distributionName.MatchString(part):
				segs = append(segs, namePart{fact: "distribution"})
			case majorName.MatchString(part):
				segs = append(segs, namePart{fact: "major"})
			case versionName.MatchString(part):
				segs = append(segs, namePart{fact: "version"})
			case familyName.MatchString(part):
				segs = append(segs, namePart{fact: "family"})
			default:
				m := quotedPart.FindStringSubmatch(part)
				if m == nil {
					return nil, false
				}
				segs = append(segs, namePart{lit: m[1] + m[2]})
			}
		}
	}
	segs = append(segs, namePart{lit: rest})
	for _, s := range segs {
		ok = ok && !strings.ContainsAny(s.lit, "{}")
	}
	return segs, ok
}

// fill is the name a template gives a host of distribution d, release v,
// in family fam. osVersions lists only major releases for Debian and the
// Red Hat family, whose distribution_version has a minor version too, so
// there it's a pattern: the converter can't list every minor release.
func fill(segs []namePart, fam, d, v string) (name string, pattern bool) {
	var b strings.Builder
	for _, s := range segs {
		switch s.fact {
		case "":
			b.WriteString(s.lit)
		case "distribution":
			b.WriteString(d)
		case "major":
			b.WriteString(strings.SplitN(v, ".", 2)[0])
		case "family":
			b.WriteString(fam)
		case "version":
			b.WriteString(v)
			if !strings.Contains(v, ".") && d != "Fedora" {
				b.WriteString(".*")
				pattern = true
			}
		}
	}
	return strings.TrimPrefix(b.String(), "vars/"), pattern
}

// firstFoundEntries reads a with_first_found list: its names as templates,
// and whether skip is set. false when the list isn't plain enough to tell.
func firstFoundEntries(n *yaml.Node) ([][]namePart, bool, bool) {
	var entries []string
	skip := false
	add := func(n *yaml.Node) bool {
		switch n.Kind {
		case yaml.ScalarNode:
			entries = append(entries, n.Value)
		case yaml.MappingNode:
			m := mapping(n)
			for k := range m {
				if k != "files" && k != "skip" {
					return false // paths, or something else that changes where it looks
				}
			}
			if b, ok := yamlBool(m["skip"]); ok {
				skip = b
			}
			for _, f := range seq(m["files"]) {
				if f.Kind != yaml.ScalarNode {
					return false
				}
				entries = append(entries, f.Value)
			}
		default:
			return false
		}
		return true
	}
	if n.Kind == yaml.SequenceNode {
		for _, e := range n.Content {
			if !add(e) {
				return nil, false, false
			}
		}
	} else if !add(n) {
		return nil, false, false
	}
	var templates [][]namePart
	for _, e := range entries {
		segs, ok := nameTemplate(e)
		if !ok {
			return nil, false, false
		}
		templates = append(templates, segs)
	}
	return templates, skip, true
}

// firstFile is the first template that names an existing file under vars/
// for release v of distribution d in family fam, or "" for none, for an
// include in a task file in dir. false when a name the converter can't
// fill in exactly could match a file, or the name is found where else
// first_found looks (testdata/role/setfactdef.ansible.json's search),
// which the converter doesn't read values from: the role's own directory,
// the task file's directory and its vars/, a nested task file's tasks/,
// and c.outer's directories and their vars/.
// vars/ comes first in Ansible's order, so a file there wins.
// shortcut: a role converted alone doesn't know its playbook or who runs
// it; the secret scan withholds every name for a candidate that could be
// found there (matchIn), so its values don't reach the output.
func (c *converter) firstFile(templates [][]namePart, dir, fam, d, v string) (string, bool) {
	root, rootDir := c.lookRoot()
	own := func(p string) place { return place{p, root, rootDir} }
	elsewhere := []place{own(c.dir), own(c.path(dir)), own(c.path(path.Join(dir, "vars")))}
	if path.Base(path.Dir(dir)) == "tasks" {
		elsewhere = append(elsewhere, own(c.path(path.Dir(dir)))) // a nested task file's tasks/, as Ansible adds it
	}
	if c.outer != nil {
		for _, p := range c.outer.dirs {
			elsewhere = append(elsewhere, place{p, c.outer.root, c.outer.rootDir}, place{filepath.Join(p, "vars"), c.outer.root, c.outer.rootDir})
		}
	}
	// Every look goes through a root, so a link out of the repo, on the
	// way or at the end, fails instead of being followed; what it holds
	// may be the file, so the include goes to review. Each place is
	// listed once per play and the names answered from that (#2547).
	looks := c.looks()
	for _, segs := range templates {
		name, pattern := fill(segs, fam, d, v)
		if pattern {
			for _, p := range append([]place{own(c.path("vars"))}, elsewhere...) {
				if found, out := looks.glob(p, name); found || out {
					return "", false // whether it loads depends on a minor release the converter doesn't list
				}
			}
			continue
		}
		if file, out := looks.file(own(c.path("vars")), name); file {
			return name, true
		} else if out {
			return "", false
		}
		for _, p := range elsewhere {
			if st, err := looks.self(p); convert.LinkOut(err) || err == nil && st.Mode()&fs.ModeSymlink != 0 {
				return "", false
			}
			if found, out := looks.has(p, name); found || out {
				return "", false
			}
		}
	}
	return "", true
}

// lookMemo is what firstFile has seen of each place, so that a play's
// many roles and names cost a look or two per place, not one per name.
// The zero value is ready.
type lookMemo struct {
	seen map[string]*listing // by root and place
}

// listing is a place, listed once through its root: its own Lstat, and
// its entries' types by name. odd is when the listing can't stand in for
// a look per name, as for a directory that can't be read, so each name is
// looked at as before; out when the way there leaves the root.
type listing struct {
	selfInfo fs.FileInfo
	selfErr  error
	names    map[string]fs.FileMode
	out, odd bool
}

// looks is the play's lookMemo, or under -role this converter's.
func (c *converter) looks() *lookMemo {
	if c.outer != nil {
		return &c.outer.looks
	}
	return &c.looksMemo
}

func (m *lookMemo) at(p place) *listing {
	k := p.rootDir + "\x00" + p.dir
	if l, ok := m.seen[k]; ok {
		return l
	}
	l := &listing{}
	l.selfInfo, l.selfErr = statIn(p.root, p.rootDir, p.dir, true)
	entries, err := readDirIn(p.root, p.rootDir, p.dir)
	switch {
	case convert.LinkOut(err):
		l.out = true
	case err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR):
		l.odd = true
	}
	l.names = map[string]fs.FileMode{}
	for _, e := range entries {
		l.names[e.Name()] = e.Type()
	}
	if m.seen == nil {
		m.seen = map[string]*listing{}
	}
	m.seen[k] = l
	return l
}

// folded is whether an entry other than name itself is name in another
// case. Ansible on a case-insensitive disk, as macOS and Windows have by
// default, would find it, so it may be the file: never one to read, but
// one that sends the include to review.
func (l *listing) folded(name string) bool {
	for n := range l.names {
		if n != name && strings.EqualFold(n, name) {
			return true
		}
	}
	return false
}

// dirAnyCase reports whether rel, below at.dir, is a directory with each
// part in some case, taken from the listings so every disk answers the
// same. A link, or a listing that can't be read, may be one, so counts.
func (m *lookMemo) dirAnyCase(at place, rel string) bool {
	var walk func(dir string, parts []string) bool
	walk = func(dir string, parts []string) bool {
		l := m.at(place{dir, at.root, at.rootDir})
		if l.out || l.odd {
			return true
		}
		for n, mode := range l.names {
			switch {
			case !strings.EqualFold(n, parts[0]):
			case len(parts) == 1:
				if mode.IsDir() || mode&fs.ModeSymlink != 0 {
					return true
				}
			case walk(filepath.Join(dir, n), parts[1:]):
				return true
			}
		}
		return false
	}
	return walk(at.dir, strings.Split(rel, string(filepath.Separator)))
}

// self is statIn's Lstat of p itself.
func (m *lookMemo) self(p place) (fs.FileInfo, error) {
	l := m.at(p)
	return l.selfInfo, l.selfErr
}

// plain is whether name is one entry of a directory, which a listing
// answers; any other is looked at as before.
func plain(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsAny(name, `/\`)
}

// has is whether the Lstat of name in p finds it, or leaves the root.
func (m *lookMemo) has(p place, name string) (found, out bool) {
	switch q, last, at := m.under(p, name); at {
	case partGone:
		return false, false
	case partFolded:
		return true, false // may be there, on a case-insensitive disk
	case partOut:
		return false, true
	case partFound:
		p, name = q, last
	}
	if l := m.at(p); plain(name) && !l.odd {
		_, found = l.names[name]
		return (found || l.folded(name)) && !l.out, l.out
	}
	_, err := statIn(p.root, p.rootDir, filepath.Join(p.dir, name), true)
	return err == nil, convert.LinkOut(err)
}

// file is whether the Stat of name in p finds a file that isn't a
// directory, or leaves the root. A link in the listing is followed with
// a look of its own, through the root.
func (m *lookMemo) file(p place, name string) (file, out bool) {
	switch q, last, at := m.under(p, name); at {
	case partGone:
		return false, false
	case partFolded, partOut:
		return false, true // a folded part may be the way, as for folded
	case partFound:
		p, name = q, last
	}
	if l := m.at(p); plain(name) && !l.odd {
		mode, ok := l.names[name]
		switch {
		case l.out:
			return false, true
		case !ok && l.folded(name):
			return false, true // may be the file, on a case-insensitive disk
		case !ok || mode.IsDir():
			return false, false
		case mode.IsRegular():
			return true, false
		}
	}
	st, err := statIn(p.root, p.rootDir, filepath.Join(p.dir, name), false)
	return err == nil && !st.IsDir(), convert.LinkOut(err)
}

// What under finds of the parts of a name before its last.
const (
	partUnread = iota // one name, or parts a listing can't answer
	partFound
	partGone
	partFolded
	partOut
)

// under is the place that holds the last part of name, a name of more
// than one part such as os/Debian-12.yml, and that part, each part before
// it matched in its listing as a plain name is, so that the disk's case
// rules don't decide what matches (#2549): partFolded when a part is
// there only in another case, partGone when one isn't there, partOut
// when the way leaves the root.
func (m *lookMemo) under(p place, name string) (place, string, int) {
	parts := strings.Split(name, "/")
	if len(parts) < 2 || slices.ContainsFunc(parts, func(s string) bool { return !plain(s) }) {
		return p, name, partUnread
	}
	for _, part := range parts[:len(parts)-1] {
		l := m.at(p)
		switch _, ok := l.names[part]; {
		case l.odd:
			return p, name, partUnread
		case l.out:
			return p, name, partOut
		case !ok && l.folded(part):
			return p, name, partFolded
		case !ok:
			return p, name, partGone
		}
		p = place{filepath.Join(p.dir, part), p.root, p.rootDir}
	}
	return p, parts[len(parts)-1], partFound
}

// glob is globIn of name in p: whether it matches an entry, or the way
// there leaves the root.
func (m *lookMemo) glob(p place, name string) (found, out bool) {
	rel, err := filepath.Rel(p.rootDir, p.dir)
	if l := m.at(p); plain(name) && !l.odd && err == nil && !strings.ContainsAny(filepath.ToSlash(rel), `*?[\`) {
		if l.out {
			return false, true
		}
		for n := range l.names {
			// A match in another case may be the file, as for folded.
			if ok, _ := path.Match(name, n); ok {
				return true, false
			} else if ok, _ := path.Match(strings.ToLower(name), strings.ToLower(n)); ok {
				return true, false
			}
		}
		return false, false
	}
	return globIn(p.root, p.rootDir, filepath.Join(p.dir, name))
}

// outerPlaces is converter.outer: dirs, each looked at through root, which
// holds rootDir.
type outerPlaces struct {
	dirs    []string
	root    *os.Root
	rootDir string
	looks   lookMemo
}

// place is a directory firstFile looks in, and the root it looks through.
type place struct {
	dir     string
	root    *os.Root
	rootDir string
}

// lookRoot is the root this converter's lookups go through and the
// directory it holds: c.dir, opened per look, when c.root is nil, as
// readDir does.
func (c *converter) lookRoot() (*os.Root, string) {
	if c.root == nil {
		return nil, c.dir
	}
	return c.root, c.rootDir
}

// statRoot is statIn of p, a path under c.dir, through c.lookRoot.
func (c *converter) statRoot(p string, lstat bool) (fs.FileInfo, error) {
	root, rootDir := c.lookRoot()
	return statIn(root, rootDir, p, lstat)
}

// inRoot runs look on p, relative to rootDir, through root, opening
// rootDir when root is nil. p outside rootDir fails as a link out does.
func inRoot[T any](root *os.Root, rootDir, p string, look func(*os.Root, string) (T, error)) (T, error) {
	lookCount.Add(1)
	var zero T
	rel, err := filepath.Rel(rootDir, p)
	if err != nil || !filepath.IsLocal(rel) {
		return zero, errEscapes
	}
	if root == nil {
		if root, err = os.OpenRoot(rootDir); err != nil {
			return zero, err
		}
		defer root.Close()
	}
	return look(root, rel)
}

// lookCount counts inRoot's looks, for TestFirstFoundLooksScale.
var lookCount atomic.Int64

// errEscapes is os.Root's error for a path that leaves it, which
// convert.LinkOut knows.
var errEscapes = errors.New("path escapes from parent")

// statIn is os.Stat of p, or os.Lstat when lstat, through root.
func statIn(root *os.Root, rootDir, p string, lstat bool) (fs.FileInfo, error) {
	return inRoot(root, rootDir, p, func(r *os.Root, rel string) (fs.FileInfo, error) {
		if lstat {
			return r.Lstat(rel)
		}
		return r.Stat(rel)
	})
}

// readDirIn is os.ReadDir of p, through root.
func readDirIn(root *os.Root, rootDir, p string) ([]fs.DirEntry, error) {
	return inRoot(root, rootDir, p, func(r *os.Root, rel string) ([]fs.DirEntry, error) {
		return fs.ReadDir(r.FS(), filepath.ToSlash(rel))
	})
}

// globIn is whether pattern, a path under rootDir as filepath.Glob takes,
// matches anything, looked at through root; out when a link on the way
// leads out of rootDir, which filepath.Glob would have followed. Each
// part, a literal one too, is matched in its directory's listing in any
// case, so that the disk's case rules don't decide what matches: a match
// only in another case may be the file, as for folded (#2551). A
// directory that can't be listed may hold it too.
func globIn(root *os.Root, rootDir, pattern string) (found, out bool) {
	rel, err := filepath.Rel(rootDir, pattern)
	if err != nil || !filepath.IsLocal(rel) {
		return false, true
	}
	cands := []string{rootDir}
	for _, part := range strings.Split(filepath.ToSlash(rel), "/") {
		var next []string
		for _, d := range cands {
			entries, err := readDirIn(root, rootDir, d)
			switch {
			case convert.LinkOut(err):
				return false, true
			case err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR):
				return true, false
			}
			for _, e := range entries {
				if ok, _ := path.Match(strings.ToLower(part), strings.ToLower(e.Name())); ok {
					next = append(next, filepath.Join(d, e.Name()))
				}
			}
		}
		cands = next
	}
	for _, p := range cands {
		_, err := statIn(root, rootDir, p, true)
		if convert.LinkOut(err) {
			return false, true
		}
		if err == nil {
			return true, false
		}
	}
	return false, false
}

// versionBlocks is what a circuit whose values come from more than one
// vars file per family needs on top of familyBlocks: the files each host
// loads, worked out at plan from its facts as Ansible's includes would, as
// the key its values are looked up by.
func (c *converter) versionBlocks(incs []varsInclude) string {
	var files []string
	// Through c.root, so that a linked vars/ can't list a directory
	// outside the role.
	entries, _ := c.readDir("vars")
	for _, e := range entries {
		if !e.IsDir() {
			files = append(files, hclString(e.Name()))
		}
	}
	var picks []string
	for _, inc := range incs {
		var cands []string
		for _, segs := range inc.templates {
			var b strings.Builder
			for _, s := range segs {
				if s.fact != "" {
					guard(&b)
				}
				switch s.fact {
				case "":
					b.WriteString(strings.NewReplacer(`\`, `\\`, `"`, `\"`, "${", "$${", "%{", "%%{").Replace(s.lit))
				case "distribution":
					b.WriteString("${local.os_distribution[name]}")
				case "major":
					b.WriteString(`${split(".", data.conn3x_host.facts[name].os_version)[0]}`)
				case "version":
					b.WriteString("${local.os_version[name]}")
				case "family":
					b.WriteString("${local.os_family_name[name]}")
				}
			}
			cands = append(cands, `"`+strings.TrimPrefix(b.String(), "vars/")+`"`)
		}
		pick := fmt.Sprintf("try([for f in [%s] : f if contains(local.vars_files, f)][0], \"\")", strings.Join(cands, ", "))
		if len(inc.when) > 0 {
			var tests []string
			for _, t := range inc.when {
				tests = append(tests, t.hcl())
			}
			pick = fmt.Sprintf("%s ? %s : \"\"", strings.Join(tests, " && "), pick)
		}
		picks = append(picks, pick)
	}
	return fmt.Sprintf(`
# Which of the role's vars files each host loads, worked out from its facts
# as the role's include_vars tasks pick them. Its values are looked up by
# that list. A host whose list the converter didn't read values for, such as
# one on an older release, or one where an include would find no file and
# stop the play, fails at plan where a step looks a value up.
locals {
  os_distribution = { for name, h in var.hosts : name => lookup({
    debian = "Debian", ubuntu = "Ubuntu", rhel = "RedHat", rocky = "Rocky", almalinux = "AlmaLinux", fedora = "Fedora", centos = "CentOS",
  }, try(h.os, data.conn3x_host.facts[name].os_id), "") }
  os_family_name = { for name, h in var.hosts : name => { debian = "Debian", redhat = "RedHat" }[local.os_family[name]] }
  # Ansible's distribution_version has a minor version on Debian, which
  # os-release doesn't.
  os_version = { for name, h in var.hosts : name => (
    local.os_distribution[name] == "Debian" && !strcontains(data.conn3x_host.facts[name].os_version, ".")
    ? "${data.conn3x_host.facts[name].os_version}.0" : data.conn3x_host.facts[name].os_version
  ) }
  vars_files = [%s]
  vars_file = { for name, h in var.hosts : name => "${local.os_family[name]}/${join("+", compact([
    %s,
  ]))}" }
}
`, strings.Join(files, ", "), strings.Join(picks, ",\n    "))
}
