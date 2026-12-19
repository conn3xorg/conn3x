// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// An include_vars file the secret scan doesn't read could tie anything, so
// one rule decides what's read: a name is trusted only once it resolves
// to a literal, relative path to a regular file, not a link, that's there
// and parses. Anything else withholds every name: an absolute or outside
// path, a missing file, a link, Jinja left over, a name built from the
// loop variable other than {{ item }} itself, a first_found string with a
// comma or a semicolon, or extensions: set. The one exception is the
// family pattern, {{ ansible_os_family }}.yml and the like, which the
// walk of every place Ansible looks covers (#2220).

// varsSink is where the vars files an include_vars loads are tied: a
// role's graph, or a play's. Each path is read once.
type varsSink struct {
	add    func(*yaml.Node)
	unread func()
	role   bool       // a role's, where {{ role_path }}/ is its root and vars/main is in the graph
	places []string   // where a relative name is looked for
	family []varsWalk // what the walk reads for a name with Jinja left in it
	walked bool
	seen   map[string]bool
}

// varsWalk is a directory the family walk reads, to any depth or not; a
// lenient one skips a file that isn't a mapping, as a task list isn't.
type varsWalk struct {
	dir           string
	deep, lenient bool
}

// varsSink is the role's sink, made once.
func (r *role) varsSink() *varsSink {
	if r.sink == nil {
		r.sink = &varsSink{add: func(n *yaml.Node) { r.varNodes = append(r.varNodes, n) }, unread: func() { r.varsUnread = true }, role: true,
			places: []string{"vars", ".", "tasks", "tasks/vars", "files"},
			family: []varsWalk{{"vars", true, false}, {".", false, true}, {"tasks", false, true}, {"tasks/vars", true, true}, {"files", false, true}},
			seen:   map[string]bool{}}
	}
	return r.sink
}

// includeVars ties what the include_vars task t, with args, loads, as the
// rule above reads it. from is the directory of the file it's in.
func (c *converter) includeVars(t, args map[string]*yaml.Node, s *varsSink, from string) {
	if args["extensions"] != nil {
		s.unread()
		return
	}
	if dir := args["dir"]; dir != nil {
		d := scalar(dir)
		if dir.Kind != yaml.ScalarNode || d == "" || jinjaIn(d) || !filepath.IsLocal(d) {
			s.unread()
			return
		}
		found := false
		for _, p := range s.where(from) {
			if _, err := os.Lstat(c.path(path.Join(p, d))); err == nil {
				found = true
				c.walkVars(path.Join(p, d), true, false, s)
			}
		}
		if !found {
			s.unread()
		}
		return
	}
	cands, glob, ok := varsCandidates(scalar(firstNode(args["file"], args["_raw"])), t)
	if !ok {
		s.unread()
		return
	}
	for _, f := range slices.Compact(slices.Sorted(slices.Values(cands))) {
		c.varsCandidate(f, glob, s, from)
	}
}

// where are the places a relative name is looked for, from the file
// that names it first.
func (s *varsSink) where(from string) []string {
	return slices.Compact(append([]string{path.Clean(from)}, s.places...))
}

// varsCandidate ties the one file f names, or withholds every name.
func (c *converter) varsCandidate(f string, glob bool, s *varsSink, from string) {
	places := s.where(from)
	if m := rolePath.FindString(f); m != "" && s.role {
		f, places = f[len(m):], []string{"."}
	} else if glob && path.Dir(f) == "." {
		f, places = "files/"+f, []string{"."} // with_fileglob's own place
	}
	switch {
	case f == "" || path.IsAbs(f) || filepath.IsAbs(f) || !filepath.IsLocal(f):
		s.unread()
	case jinjaIn(f):
		// shortcut: trusts a Jinja name like "{{ site }}.yml" to stay in vars/, but a value with ../ leaves it; withhold every name to close it.
		if !walkedName(f) {
			s.unread()
			return
		}
		if !s.walked {
			s.walked = true
			for _, w := range s.family {
				c.walkVars(w.dir, w.deep, w.lenient, s)
			}
		}
	case strings.ContainsAny(f, "*?["):
		matched := false
		for _, p := range places {
			ms, _ := filepath.Glob(c.path(path.Join(p, f)))
			for _, m := range ms {
				rel, _ := filepath.Rel(c.path("."), m)
				matched = c.varsFile(filepath.ToSlash(rel), s) || matched
			}
		}
		if !matched {
			s.unread()
		}
	default:
		found := false
		for _, p := range places {
			found = c.varsFile(path.Join(p, f), s) || found
		}
		if !found {
			s.unread()
		}
	}
}

// varsFile ties the vars file at rel, if it's there: it must be a regular
// file and not a link, and parse.
func (c *converter) varsFile(rel string, s *varsSink) bool {
	rel = path.Clean(rel)
	st, err := os.Lstat(c.path(rel))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false
	case s.seen[rel]:
	case err != nil || !st.Mode().IsRegular():
		s.seen[rel] = true
		s.unread()
	default:
		s.seen[rel] = true
		c.tieVars(rel, false, s)
	}
	return true
}

// tieVars parses the vars file at rel into s. A lenient read skips one
// that isn't a mapping; a vaulted one is never read.
func (c *converter) tieVars(rel string, lenient bool, s *varsSink) {
	if s.role && slices.Contains([]string{"vars/main", "vars/main.yml", "vars/main.yaml", "vars/main.json"}, rel) {
		return // already in the graph
	}
	b, err := c.scan(c.path(rel))
	var doc yaml.Node
	switch {
	case err != nil || isVault(b):
		s.unread()
	case parse(b, &doc) != nil || len(doc.Content) > 0 && doc.Content[0].Kind != yaml.MappingNode:
		if !lenient {
			s.unread()
		}
	case len(doc.Content) > 0:
		s.add(doc.Content[0])
	}
}

// walkVars ties every vars file under dir, to any depth when deep: one
// with a vars file's extension, or none and reading as one. A link, or a
// dir that isn't one, withholds every name.
func (c *converter) walkVars(dir string, deep, lenient bool, s *varsSink) {
	key := "\x00walk " + path.Clean(dir)
	if s.seen[key] {
		return
	}
	s.seen[key] = true
	top := c.path(dir)
	if st, err := os.Lstat(top); errors.Is(err, fs.ErrNotExist) {
		return
	} else if err != nil || !st.IsDir() {
		s.unread()
		return
	}
	_ = filepath.WalkDir(top, func(p string, e fs.DirEntry, err error) error {
		switch {
		case err != nil:
			s.unread()
			return nil
		case p == top:
			return nil
		case e.Type()&fs.ModeSymlink != 0:
			s.unread()
			return nil
		case e.IsDir() && !deep:
			return fs.SkipDir
		case e.IsDir():
			return nil
		}
		rel, _ := filepath.Rel(c.path("."), p)
		if rel = filepath.ToSlash(rel); s.seen[rel] {
			return nil
		}
		switch ext := strings.ToLower(filepath.Ext(p)); ext {
		case ".yml", ".yaml", ".json", "":
			s.seen[rel] = true
			c.tieVars(rel, lenient || ext == "", s)
		}
		return nil
	})
}

// varsCandidates are the files an include_vars that names file could load,
// as written, with t its task: those of a loop over literal items for
// {{ item }} itself, with_fileglob's patterns, when glob, among them, or of
// a first_found lookup's literal terms or task var, whose files go under
// each of its paths. ok is false for one it can't tell.
func varsCandidates(file string, t map[string]*yaml.Node) (cands []string, glob, ok bool) {
	if !jinjaIn(file) {
		return []string{file}, false, true
	}
	loopVar := firstOf(scalar(mapping(t["loop_control"])["loop_var"]), "item")
	ff := firstFound.FindStringSubmatch(file)
	var terms []*yaml.Node
	found := false // first_found's terms
	switch {
	case regexp.MustCompile(`^\{\{\s*` + regexp.QuoteMeta(loopVar) + `\s*\}\}$`).MatchString(file):
		loop := deref(firstNode(t["loop"], t["with_items"], t["with_list"], t["with_first_found"]))
		if loop == nil {
			loop, glob = deref(t["with_fileglob"]), true
		}
		if loop == nil || loop.Kind == yaml.ScalarNode {
			return nil, false, false
		}
		terms, found = []*yaml.Node{loop}, t["with_first_found"] != nil
	case reads(file, loopVar):
		return nil, false, false
	case ff != nil && identifier.MatchString(ff[1]):
		terms, found = []*yaml.Node{mapping(t["vars"])[ff[1]]}, true
	case ff != nil && litList.MatchString(ff[1]):
		for _, q := range quotedLit.FindAllStringSubmatch(ff[1], -1) {
			terms = append(terms, &yaml.Node{Kind: yaml.ScalarNode, Value: q[1] + q[2]})
		}
		found = true
	case ff != nil:
		return nil, false, false
	default:
		return []string{file}, false, true
	}
	ok = true
	// A first_found string can hold several names, split on , and ;.
	str := func(n *yaml.Node) (string, bool) {
		n = deref(n)
		if n == nil || n.Kind != yaml.ScalarNode || found && strings.ContainsAny(n.Value, ",;") {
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
	return cands, glob, ok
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

// walkedName reports whether a vars file named f with Jinja in it is one
// the family walk reads: its text outside the Jinja is more than a path's
// separators, has no .. and no / but in a leading vars/, and ends as a
// file the walk reads, as {{ ansible_os_family }}.yml and
// vars/{{ x }}-{{ y }}.yml do.
func walkedName(f string) bool {
	lit := jinjaPart.ReplaceAllString(f, "\x00")
	lit = strings.TrimPrefix(path.Clean(lit), "vars/")
	return !strings.Contains(lit, "..") && !strings.Contains(lit, "/") && strings.Trim(lit, "\x00") != "" && !strings.Contains(lit, "{") &&
		slices.Contains([]string{".yml", ".yaml", ".json", ""}, strings.ToLower(path.Ext(lit)))
}

func jinjaIn(s string) bool { return strings.Contains(s, "{{") || strings.Contains(s, "{%") }

var (
	firstFound = regexp.MustCompile(`^\{\{\s*(?:lookup|query|q)\(\s*['"](?:ansible\.builtin\.)?first_found['"]\s*,\s*(.*?)\s*\)\s*\}\}$`)
	litList    = regexp.MustCompile(`^\[\s*(?:'[^',;]*'|"[^",;]*")(?:\s*,\s*(?:'[^',;]*'|"[^",;]*"))*\s*,?\s*\]$`)
	quotedLit  = regexp.MustCompile(`'([^']*)'|"([^"]*)"`)
	rolePath   = regexp.MustCompile(`^\{\{\s*role_path\s*\}\}/`)
)
