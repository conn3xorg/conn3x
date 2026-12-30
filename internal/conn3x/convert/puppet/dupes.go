// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"path"
	"slices"
	"strings"

	"github.com/opentofu/opentofu/internal/conn3x/convert/puppet/pp"
)

// What OpenVox 9.5.0 did in testdata/dupes.openvox.json is behind this:
// it refuses a second resource with the key of one already declared,
// whether by title or by name =>. A user's, group's, service's, cron's,
// host's, yumrepo's and apt::source's key is its name; a vcsrepo's its
// path as written; a file's its path, cleaned as path.Clean cleans it; a
// package's its name, provider and command, where unset is a value of its
// own, so two providers of one name are two packages. A package takes its
// provider from resource defaults declared before it, not after, and not
// when it sets provider => undef. For all but a package, a key is also
// held unique against the others' titles, as written. A defined type's
// instance by name => is refused as by title. Two execs with one command,
// or one's command as another's title, it takes.
//
// Other types aren't checked. Nor is a resource whose key may come from
// defaults the converter can't place, in another class, which may reach
// it by dynamic scope, or the main manifest: those stay for review, as
// a type with defaults does.

// keyAttrs are the attributes that make up the key of each type the
// converter converts and checks, the namevar first.
var keyAttrs = map[string][]string{
	"user":    {"name"},
	"group":   {"name"},
	"service": {"name"},
	"file":    {"path"},
	"package": {"name", "provider", "command"},
	// The types convert puppet -class converts from #2486, a vcsrepo's
	// path held as written.
	"cron":        {"name"},
	"host":        {"name"},
	"yumrepo":     {"name"},
	"apt::source": {"name"},
	"vcsrepo":     {"path"},
}

// unset stands for an attribute a key has no value for.
const unset = "\x00unset"

// typeDefaults notes resource defaults st for its type, in scope s, or in
// the main manifest when s is nil: each key attribute they set, as a
// plain text value or one the converter can't settle.
func (c *catalog) typeDefaults(st *pp.Stmt, s *scope) {
	typ := strings.ToLower(st.Name)
	if keyAttrs[typ] == nil || len(st.Bodies) == 0 {
		return
	}
	for _, a := range st.Bodies[0].Attrs {
		if !keyAttr(typ, a.Name) {
			continue
		}
		if c.keyDefaults == nil {
			c.keyDefaults = map[string]int{}
		}
		c.keyDefaults[typ]++
		if s == nil {
			continue
		}
		v := unknownKey
		if sv, why := s.settle(a.Value); why == "" && sv.Kind == pp.String {
			v = sv.Str
		}
		if s.keyDefaults == nil {
			s.keyDefaults = map[string]string{}
		}
		s.keyDefaults[typ+"\x00"+a.Name] = v
	}
}

// unknownKey stands for a default the converter can't settle.
const unknownKey = "\x00unknown"

func keyAttr(typ, name string) bool {
	return name == "name" || slices.Contains(keyAttrs[typ], name)
}

// unique refuses the catalog, as Puppet does, when r has the key of a
// resource already declared, and says whether it's in the catalog still.
// A resource whose key the converter can't settle is let be.
func (s *scope) unique(r *resource, unsettled map[string]string, undef map[string]bool) bool {
	attrs := keyAttrs[r.typ]
	if attrs == nil || r.inBranch {
		return true
	}
	c := s.c
	// Defaults elsewhere may reach r by dynamic scope, so its key is known
	// only when every default for one of its key attributes is in its own
	// scope.
	if c.unknownDefaults != "" || c.keyDefaults[r.typ] != s.ownKeyDefaultsOf(r.typ) {
		return true
	}
	key := r.typ
	for i, k := range attrs {
		v, ok := r.attrs[k]
		if !ok && i == 0 {
			// name => sets the namevar too.
			v, ok = r.attrs["name"]
			if _, u := unsettled["name"]; u {
				return true
			}
		}
		if _, u := unsettled[k]; u {
			return true
		}
		val := unset
		switch {
		case ok && v.Kind != pp.String:
			return true
		case ok:
			val = v.Str
		case i == 0 && (s.keyDefaults[r.typ+"\x00"+k] != "" || s.keyDefaults[r.typ+"\x00name"] != ""):
			// Defaults that name it: the converter doesn't follow those.
			return true
		case i == 0:
			val = r.title
		case undef[k]:
		default:
			if d, has := s.keyDefaults[r.typ+"\x00"+k]; has {
				if d == unknownKey {
					return true
				}
				val = d
			}
		}
		if r.typ == "file" && i == 0 {
			val = cleanPath(val)
		}
		key += "\x00" + val
	}
	keys := []string{key}
	if r.typ != "package" {
		// Its title is held unique against the others' names too, as
		// written: OpenVox keeps a file's so when it sets path, and when
		// it doesn't, the title is its path, already in key cleaned.
		keys = append(keys, r.typ+"\x00"+r.title)
	}
	if c.keys == nil {
		c.keys = map[string]*resource{}
	}
	for _, k := range keys {
		if old := c.keys[k]; old != nil && old != r {
			c.fail(r.file, r.line, "declares "+r.ref()+" with the name of "+old.ref()+", which Puppet refuses")
			return false
		}
	}
	for _, k := range keys {
		c.keys[k] = r
	}
	return true
}

// ownKeyDefaultsOf is how many defaults for typ's key attributes s holds.
func (s *scope) ownKeyDefaultsOf(typ string) int {
	n := 0
	for k := range s.keyDefaults {
		if strings.HasPrefix(k, typ+"\x00") {
			n++
		}
	}
	return n
}

// cleanPath is a file's path as Puppet holds it unique: cleaned as
// path.Clean does, so a trailing /, //, /. and /x/.. are gone.
func cleanPath(p string) string {
	if !strings.HasPrefix(p, "/") {
		return p
	}
	return path.Clean(p)
}

// instanceNamed refuses the catalog, as Puppet does, when a defined
// type's instance in has the title or name => of one already declared,
// and says whether it's in the catalog still.
func (c *catalog) instanceNamed(in *instance, branch string) bool {
	if branch != "" {
		return true
	}
	names := []string{in.title}
	if n, ok := in.params["name"]; ok && n.Kind == pp.String {
		names = append(names, n.Str)
	}
	if c.instNames == nil {
		c.instNames = map[string]*instance{}
	}
	for _, n := range names {
		if old := c.instNames[refKey(in.typ, n)]; old != nil && old != in {
			c.fail(in.file, in.line, "declares "+in.ref()+" with the name of "+old.ref()+", which Puppet refuses")
			return false
		}
	}
	for _, n := range names {
		c.instNames[refKey(in.typ, n)] = in
	}
	return true
}
