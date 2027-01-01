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
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// An include_vars file the secret scan doesn't read could tie anything.
// Rather than follow each place Ansible looks, a role or play that uses
// include_vars at all has every vars file in its whole tree read: each
// YAML or JSON file, and each one with no extension that reads as a
// mapping, once a conversion. A tree with a link anywhere in it, or too
// big to read, withholds every name. What's left is whether the name can
// leave the tree, and anything that can withholds every name: an absolute
// or outside path, a literal that isn't where Ansible looks first, Jinja
// with a path in its strings or that reads a variable but an OS fact
// (#2262), a name built from the loop variable other
// than {{ item }} itself, a first_found string with a list in it, a vault,
// or extensions: (#2220).

// Caps on the tree read: past either, every name is withheld.
const (
	maxTreeFiles = 5000
	maxTreeBytes = 64 << 20
)

// varsSink is where the vars files an include_vars loads are tied: a
// role's graph, or a play's. Each path is read once.
type varsSink struct {
	add    func(*yaml.Node)
	unread func()
	role   bool // a role's, where {{ role_path }}/ is its root and vars/main is in the graph
	walked bool
	seen   map[string]bool
	added  []*yaml.Node    // every file read
	bad    map[string]bool // read, but not as a vars file
	files  map[string]bool // every file the walk found
}

func newVarsSink(add func(*yaml.Node), unread func(), role bool) *varsSink {
	return &varsSink{add: add, unread: unread, role: role, seen: map[string]bool{}, bad: map[string]bool{}, files: map[string]bool{}}
}

// mainFile reports whether rel is a role's vars/main or defaults/main,
// which the role reads itself, through any link inside it.
func (s *varsSink) mainFile(rel string) bool {
	d, f, _ := strings.Cut(rel, "/")
	return s.role && (d == "vars" || d == "defaults") && slices.Contains([]string{"main", "main.yml", "main.yaml", "main.json"}, f)
}

// varsSink is the role's sink, made once.
func (r *role) varsSink() *varsSink {
	if r.sink == nil {
		r.sink = newVarsSink(func(n *yaml.Node) { r.varNodes = append(r.varNodes, n) }, func() { r.varsUnread = true }, true)
	}
	return r.sink
}

// includeVars ties what the include_vars task t, with args, loads, as the
// rule above reads it. from is the directory of the file it's in.
func (c *converter) includeVars(t, args map[string]*yaml.Node, s *varsSink, from string) {
	c.walkTree(s)
	// What it loads under name: is name's, from every file the walk read.
	defer func() {
		if n := args["name"]; n != nil {
			if n.Kind != yaml.ScalarNode || jinjaIn(n.Value) {
				s.unread()
				return
			}
			s.add(&yaml.Node{Kind: yaml.MappingNode, Content: []*yaml.Node{n, {Kind: yaml.SequenceNode, Content: slices.Clone(s.added)}}})
		}
	}()
	if args["extensions"] != nil {
		s.unread()
		return
	}
	if dir := args["dir"]; dir != nil {
		d := scalar(dir)
		if dir.Kind != yaml.ScalarNode || d == "" || jinjaIn(d) || expands(d) || !c.foundIn(s, from, d, true) {
			s.unread()
		}
		return
	}
	cands, glob, found, ok := varsCandidates(scalar(firstNode(args["file"], args["_raw"])), t)
	if !ok {
		s.unread()
		return
	}
	for _, f := range slices.Compact(slices.Sorted(slices.Values(cands))) {
		if !c.trustedName(f, glob, found, s, from) {
			s.unread()
			return
		}
	}
}

// trustedName reports whether the file f names stays in the tree, which
// walkTree has read. found is for a first_found candidate, which Ansible
// skips when no file has its name.
func (c *converter) trustedName(f string, glob, found bool, s *varsSink, from string) bool {
	if m := rolePath.FindString(f); m != "" && s.role {
		f, from = f[len(m):], "\x00root"
	}
	switch {
	case f == "" || path.IsAbs(f) || filepath.IsAbs(f) || strings.Contains(f, `\`) || dotDot(f) || expands(f):
		return false
	case jinjaIn(f):
		// Only the OS facts Ansible sets may build the name: a variable the
		// user sets, as "{{ site }}.yml" reads, could hold ../ or an
		// absolute path, and an extra var overrides any value the converter
		// reads, so it could load a file outside the tree (#2262). Every file
		// in it the name could match must be a vars file.
		// A with_fileglob pattern under {{ role_path }}/ is the role's own
		// path, which nothing outside can match, so it may match none.
		// The extra var limit stands: the converter can't see one passed at
		// run time, -e ansible_os_family=../../x too, so converted output
		// still needs review.
		segs, ok := nameTemplate(f)
		// The name as Ansible joins it, a fact as a word: '.' + '.' is a
		// .. that no one quoted piece holds.
		var full strings.Builder
		for _, p := range segs {
			if p.fact != "" {
				full.WriteString("x")
				c.factNamed()
			} else {
				full.WriteString(p.lit)
			}
		}
		n := full.String()
		return ok && filepath.IsLocal(n) && !dotDot(n) && !expands(n) && stays(f) && c.matchIn(s, from, f, glob, found)
	case glob:
		return !strings.Contains(path.Clean(f), "..") && c.globIn(s, from, f)
	default:
		return c.foundIn(s, from, f, false)
	}
}

// expands reports whether Ansible would expand the name f to a path the
// converter can't see: a leading ~ to a home directory, $VAR or ${VAR}
// to the environment.
func expands(f string) bool {
	return strings.HasPrefix(f, "~") || strings.Contains(f, "$")
}

// factNames are the variables an include_vars name built from a fact
// reads: set anywhere in the tree, ansible_facts as a map too, the fact
// could hold ../ and the name load a file outside it. connectionVar
// already withholds every value for any ansible_ name but ansible_facts
// the tree sets; the names stay here so this rule doesn't lean on that.
var factNames = []string{"ansible_facts", "ansible_os_family", "ansible_distribution", "ansible_distribution_version", "ansible_distribution_major_version"}

// factNamed notes that an include_vars name trusts a fact, for the tie
// graph to withhold every name if the tree sets one of factNames.
func (c *converter) factNamed() {
	if c.role != nil {
		c.role.factNamed = true
	}
	if c.graph != nil {
		c.graph.factNamed = true
	}
}

// bases are the directories in the tree a relative name is looked for in
// first: beside the file that names it, its vars/, and the role's or the
// playbook's own and vars/. One that's in none of them could be found
// outside the tree.
func bases(from string) []string {
	if from == "\x00root" {
		return []string{"."}
	}
	return slices.Compact([]string{path.Clean(from), path.Join(from, "vars"), ".", "vars"})
}

// foundIn reports whether name, a file or a dir when dir, is in one of
// bases(from), every join of it staying in the tree; a file found is read
// strictly, so one that isn't a vars file withholds.
func (c *converter) foundIn(s *varsSink, from, name string, dir bool) bool {
	found := false
	for _, b := range bases(from) {
		p := path.Join(b, name)
		if !filepath.IsLocal(p) {
			return false
		}
		// One there only in another case withholds, as Ansible on Linux
		// wouldn't find it, whatever the disk (#2553).
		if _, folded := c.exactlyNamed(c.path(p)); folded {
			return false
		}
		st, err := c.statRoot(c.path(p), true) // a link out on the way withholds, as any link does
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil || st.Mode()&fs.ModeSymlink != 0 || st.IsDir() != dir || !dir && !st.Mode().IsRegular():
			return false
		case !dir && (s.bad[p] || !s.seen[p]):
			// Not one walkTree read as a vars file, as one named
			// directly, whatever its extension, has to be.
			if !s.seen[p] {
				s.seen[p] = true
				c.tieVars(p, false, s)
			}
			if s.bad[p] {
				return false
			}
		}
		found = true
	}
	return found
}

// matchIn reports whether the Jinja name f matches a vars file the tree
// walk read in one of bases(from): one that matches none could be found
// outside the tree. Its Jinja matches any text, / too, as a value could
// hold one. Unless f ends in a literal vars file extension, every file it
// matches must be one, as the Jinja could pick any of them, as
// with_fileglob's glob does; a glob under {{ role_path }}/ may match none.
// So may a first_found candidate, optional: Ansible goes on to the next
// one (#2275). It must match no file at all, not just no vars file, and
// be one that can't be found outside the tree: under {{ role_path }}/, in
// a play's own tasks, or in a role a play runs, where the play's scan ties
// every vars file under the playbook. A role converted alone can't see the playbook's
// directory or the roles that run it, where Ansible also looks.
func (c *converter) matchIn(s *varsSink, from, f string, glob, optional bool) bool {
	ext := strings.ToLower(path.Ext(f))
	anyExt := ext != ".yml" && ext != ".yaml" && ext != ".json" || strings.Contains(path.Ext(f), "}")
	found, matched := false, false
	for _, b := range bases(from) {
		re := nameRegexp(path.Join(b, "\x00"), f)
		for rel := range s.files {
			if !re.MatchString(rel) {
				continue
			}
			if matched = true; s.seen[rel] && !s.bad[rel] {
				found = true
			} else if anyExt || glob {
				return false
			}
		}
	}
	return found || glob && from == "\x00root" || optional && !matched && (from == "\x00root" || !s.role || c.outer != nil)
}

// nameRegexp matches the paths base/f names, base ending in a NUL for
// where f starts: f's Jinja is any text, its * and ? a glob's.
func nameRegexp(base, f string) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("^")
	b.WriteString(regexp.QuoteMeta(strings.TrimSuffix(strings.TrimSuffix(base, "\x00"), ".")))
	lit := jinjaPart.Split(f, -1)
	for i, l := range lit {
		if i > 0 {
			b.WriteString(".*")
		}
		for _, r := range l {
			switch r {
			case '*':
				b.WriteString("[^/]*")
			case '?':
				b.WriteString("[^/]")
			default:
				b.WriteString(regexp.QuoteMeta(string(r)))
			}
		}
	}
	b.WriteString("$")
	return regexp.MustCompile(b.String())
}

// globIn reports whether with_fileglob's pattern f, as it is and under
// files/, matches only vars files the tree walk read, and one.
func (c *converter) globIn(s *varsSink, from, f string) bool {
	found := false
	for _, b := range slices.Compact([]string{".", path.Clean(from)}) {
		for _, g := range []string{f, path.Join("files", f)} {
			if !filepath.IsLocal(path.Join(b, g)) {
				return false
			}
			for rel := range s.files {
				if ok, _ := path.Match(path.Join(b, g), rel); !ok {
					continue
				} else if !s.seen[rel] || s.bad[rel] {
					return false
				}
				found = true
			}
		}
	}
	return found
}

// tieVars parses the vars file at rel into s, noting in bad one that
// isn't a mapping, and withholding every name for one that's strict, a
// vault or unreadable.
func (c *converter) tieVars(rel string, strict bool, s *varsSink) {
	if s.mainFile(rel) {
		return // already in the graph
	}
	b, err := c.scan(c.path(rel))
	var doc yaml.Node
	switch {
	case err != nil || isVault(b) || manyDocs(b):
		s.unread() // a second YAML document isn't one the scan reads
	case parse(b, &doc) != nil || len(doc.Content) > 0 && doc.Content[0].Kind != yaml.MappingNode:
		s.bad[rel] = true
		if strict {
			s.unread()
		}
	case len(doc.Content) > 0:
		s.add(doc.Content[0])
		s.added = append(s.added, doc.Content[0])
	}
}

// relTo is p relative to dir, with slashes.
func relTo(dir, p string) string {
	rel, _ := filepath.Rel(dir, p)
	return filepath.ToSlash(rel)
}

// manyDocs reports whether b holds more than one YAML document.
func manyDocs(b []byte) bool {
	d := yaml.NewDecoder(bytes.NewReader(b))
	var n yaml.Node
	return d.Decode(&n) == nil && d.Decode(&n) != io.EOF
}

// walkVars ties every vars file under dir, to any depth, strictly but for
// one with no extension. A link, or a dir that isn't one, withholds.
func (c *converter) walkVars(dir string, s *varsSink) {
	c.walk(dir, s, func(rel string) bool { return true })
}

// walkTree reads, once, every vars file in the whole tree, strictly under
// vars/, as walkVars does there.
func (c *converter) walkTree(s *varsSink) {
	if !s.walked {
		s.walked = true
		c.walk(".", s, func(rel string) bool { return rel == "vars" || strings.HasPrefix(rel, "vars/") })
	}
}

// walk ties each vars file under dir, strictly where strict says, and
// withholds every name for a link, a dir that isn't one, or a tree past
// the caps, or a file with a $ in its path. It notes every regular file
// in files, for matchIn.
func (c *converter) walk(dir string, s *varsSink, strict func(string) bool) {
	top := c.path(dir)
	// The tree's own path expands too, as the link it may be reached by
	// and the path that link leads to.
	abs, err := filepath.Abs(c.path("."))
	resolved, rerr := filepath.EvalSymlinks(abs)
	if err != nil || rerr != nil || strings.Contains(abs, "$") || strings.Contains(resolved, "$") {
		s.unread()
	}
	if st, err := os.Lstat(top); errors.Is(err, fs.ErrNotExist) {
		return
	} else if err != nil || !st.IsDir() {
		s.unread()
		return
	}
	files, size := 0, int64(0)
	_ = filepath.WalkDir(top, func(p string, e fs.DirEntry, err error) error {
		switch {
		case err != nil:
			s.unread()
			return nil
		case p == top:
			return nil
		case e.Type()&fs.ModeSymlink != 0:
			s.unread() // a link, a linked vars/main or defaults/main too
			return nil
		case e.Type().IsRegular() && s.mainFile(relTo(c.path("."), p)):
			return nil
		case e.IsDir():
			return nil
		}
		rel, _ := filepath.Rel(c.path("."), p)
		rel = filepath.ToSlash(rel)
		s.files[rel] = true
		if strings.Contains(rel, "$") {
			// Ansible expands $VAR in the whole path it loads, so a dir:,
			// a glob or a Jinja name that reaches this file could load
			// another, outside the tree too.
			s.unread()
		}
		ext := strings.ToLower(filepath.Ext(p))
		if ext != ".yml" && ext != ".yaml" && ext != ".json" && ext != "" {
			return nil
		}
		info, err := e.Info()
		if files++; err != nil || files > maxTreeFiles {
			s.unread()
			return fs.SkipAll
		}
		if size += info.Size(); size > maxTreeBytes {
			s.unread()
			return fs.SkipAll
		}
		if !s.seen[rel] {
			s.seen[rel] = true
			c.tieVars(rel, ext != "" && strict(rel), s)
		}
		return nil
	})
}

// varsCandidates are the files an include_vars that names file could load,
// as written, with t its task: those of a loop over literal items for
// {{ item }} itself, with_fileglob's patterns, when glob, among them, or of
// a first_found lookup's literal terms or task var, whose files go under
// each of its paths. found is for first_found's terms. ok is false for one
// it can't tell.
func varsCandidates(file string, t map[string]*yaml.Node) (cands []string, glob, found, ok bool) {
	if !jinjaIn(file) {
		return []string{file}, false, false, true
	}
	loopVar := firstOf(scalar(mapping(t["loop_control"])["loop_var"]), "item")
	ff := firstFound.FindStringSubmatch(file)
	var terms []*yaml.Node
	switch {
	case regexp.MustCompile(`^\{\{\s*` + regexp.QuoteMeta(loopVar) + `\s*\}\}$`).MatchString(file):
		loop := deref(firstNode(t["loop"], t["with_items"], t["with_list"], t["with_first_found"]))
		if loop == nil {
			loop, glob = deref(t["with_fileglob"]), true
		}
		if loop == nil || loop.Kind == yaml.ScalarNode {
			return nil, false, false, false
		}
		// Only first_found's own terms are candidates Ansible may skip.
		terms, found = []*yaml.Node{loop}, firstNode(t["loop"], t["with_items"], t["with_list"]) == nil && t["with_first_found"] != nil
	case reads(file, loopVar):
		return nil, false, false, false
	case ff != nil && identifier.MatchString(ff[1]):
		terms, found = []*yaml.Node{mapping(t["vars"])[ff[1]]}, true
	case ff != nil && litList.MatchString(ff[1]):
		for _, q := range quotedLit.FindAllStringSubmatch(ff[1], -1) {
			terms = append(terms, &yaml.Node{Kind: yaml.ScalarNode, Value: q[1] + q[2]})
		}
		found = true
	case ff != nil:
		return nil, false, false, false
	default:
		return []string{file}, false, false, true
	}
	ok = true
	// A first_found string can hold several names, split on , ; or :.
	str := func(n *yaml.Node) (string, bool) {
		n = deref(n)
		if n == nil || n.Kind != yaml.ScalarNode || found && strings.ContainsAny(n.Value, ",;:") {
			return "", false
		}
		return n.Value, true
	}
	var add func(n *yaml.Node)
	add = func(n *yaml.Node) {
		switch n = deref(n); {
		case n != nil && n.Kind == yaml.SequenceNode:
			for _, e := range n.Content {
				add(e)
			}
		case found && n != nil && n.Kind == yaml.MappingNode:
			m := mapping(n)
			files, paths := nodesOf(m["files"]), nodesOf(m["paths"])
			if len(files) == 0 {
				ok = false
			}
			if len(paths) == 0 {
				paths = []*yaml.Node{{Kind: yaml.ScalarNode}}
			}
			for _, f := range files {
				for _, p := range paths {
					fv, fok := str(f)
					pv, pok := str(p)
					ok = ok && fok && pok
					cands = append(cands, path.Join(pv, fv))
				}
			}
		default:
			v, vok := str(n)
			ok = ok && vok
			cands = append(cands, v)
		}
	}
	for _, n := range terms {
		add(n)
	}
	return cands, glob, found, ok
}

// nodesOf is a scalar as one item, or a sequence's items.
func nodesOf(n *yaml.Node) []*yaml.Node {
	if n = deref(n); n != nil && n.Kind == yaml.ScalarNode {
		return []*yaml.Node{n}
	}
	return seq(n)
}

// reads reports whether the Jinja in s reads name.
func reads(s, name string) bool {
	found := false
	jinjaNames(s, false, func(x string) { found = found || x == name })
	return found
}

// stays reports whether a vars file named f with Jinja in it stays in the
// tree, as {{ ansible_os_family }}.yml and vars/{{ x }}-{{ y }}.yml do:
// its text outside the Jinja is more than a path's separators, has no ..
// and no \, and ends as a file the walk reads, and no string inside the
// Jinja holds a /, a \ or a .., as '../files/' ~ x would.
func stays(f string) bool {
	for _, p := range jinjaPart.FindAllString(f, -1) {
		for _, q := range quotedLit.FindAllString(p, -1) {
			if strings.ContainsAny(q, `/\`) || strings.Contains(q, "..") {
				return false
			}
		}
	}
	lit := path.Clean(jinjaPart.ReplaceAllString(f, "\x00"))
	return !path.IsAbs(lit) && !strings.Contains(lit, "..") && !strings.Contains(lit, `\`) && strings.Trim(lit, "\x00/") != "" &&
		!strings.Contains(lit, "{") && slices.Contains([]string{".yml", ".yaml", ".json", ""}, strings.ToLower(path.Ext(lit)))
}

// jinjaIn reports whether s holds Jinja: an expression, a statement or a
// comment, {# too, which Ansible templates as one (#2220 rescan 39).
// dotDot reports whether a path has a .. part: Ansible joins a name to
// each place it looks before it cleans it, which the converter doesn't
// follow (#2220 rescan 38).
func dotDot(s string) bool {
	return slices.Contains(strings.FieldsFunc(s, func(r rune) bool { return r == '/' || r == '\\' }), "..")
}

// underTasks reports whether dir, or one of the n-1 directories above it,
// is named tasks: Ansible then reads a relative path as a role's task
// file would, from another place (#2220 rescan 38).
func underTasks(dir string, n int) bool {
	d, err := filepath.Abs(dir)
	if err != nil {
		return true
	}
	for range n {
		if strings.EqualFold(filepath.Base(d), "tasks") {
			return true
		}
		d = filepath.Dir(d)
	}
	return false
}

func jinjaIn(s string) bool {
	// #jinja2: overrides the delimiters, so [[ x ]] can be Jinja too
	// (#2220 rescan 41); anywhere, as broader than Ansible's own check.
	return strings.Contains(s, "{{") || strings.Contains(s, "{%") || strings.Contains(s, "{#") || strings.Contains(s, "#jinja2:")
}

var (
	firstFound = regexp.MustCompile(`^\{\{\s*(?:lookup|query|q)\(\s*['"](?:ansible\.builtin\.)?first_found['"]\s*,\s*(.*?)\s*\)\s*\}\}$`)
	litList    = regexp.MustCompile(`^\[\s*(?:'[^',;:]*'|"[^",;:]*")(?:\s*,\s*(?:'[^',;:]*'|"[^",;:]*"))*\s*,?\s*\]$`)
	quotedLit  = regexp.MustCompile(`'([^']*)'|"([^"]*)"`)
	rolePath   = regexp.MustCompile(`^\{\{\s*role_path\s*\}\}/`)
)
