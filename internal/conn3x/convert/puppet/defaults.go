// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/opentofu/opentofu/internal/conn3x/convert/puppet/pp"
)

// rdefault is one attribute of a type's resource defaults, as its
// statement settled it.
type rdefault struct {
	v      pp.Value
	why    string   // why a resource that takes it stays for review, or ""
	read   []string // the class defaults v read
	at     string   // the statement, for a reason
	file   string
	line   int
	when   string // the hosts that take the branches on facts it's in, or ""
	branch bool   // it's in a branch, on facts or not
}

// setDefaults keeps the resource defaults st sets for typ in s. Puppet
// gives them to each resource of typ declared after them, in s and in
// the scopes s declares from then on; a defined type's instances, which
// Puppet evaluates once the classes are done, take every default their
// declaring scopes set by then. defaults.openvox.json records both.
func (s *scope) setDefaults(st *pp.Stmt, typ, branch string) {
	if len(st.Bodies) == 0 {
		return
	}
	at := "the resource defaults for " + typeName(st.Name) + " at " + s.file + " line " + strconv.Itoa(st.Line)
	if s.rdefs == nil {
		s.rdefs = map[string]map[string]*rdefault{}
	}
	if s.rdefs[typ] == nil {
		s.rdefs[typ] = map[string]*rdefault{}
	}
	s.rdefVer++
	if s.c.seenDefaults == nil {
		s.c.seenDefaults = map[string]bool{}
	}
	s.c.seenDefaults[typ] = true
	mk := func(why string) *rdefault {
		d := &rdefault{at: at, file: s.file, line: st.Line, why: why, branch: branch != ""}
		switch {
		case branch != "" && s.inWhen:
			d.when = s.when
		case branch != "" && d.why == "":
			d.why = "which are " + branch
		}
		return d
	}
	b := &st.Bodies[0]
	if len(b.Refused) > 0 {
		// Under "", which no attribute is named: it reaches every resource.
		s.rdefs[typ][""] = mk("which set an attribute the reader doesn't take: " + b.Refused[0].Why)
	}
	for _, a := range b.Attrs {
		s.c.whole = hostAttr(typ, a.Name)
		v, why, read := s.reads(a.Value)
		if why != "" {
			why = "set to a value that " + why
		}
		d := mk(why)
		d.v, d.read = v, read
		// Two in branches may both hold on a host, which the converter
		// can't rule out from the tests alone.
		if old := s.rdefs[typ][a.Name]; old != nil {
			if !old.branch && !d.branch {
				s.c.fail(s.file, st.Line, "sets the default "+a.Name+" for "+typeName(st.Name)+" a second time in "+s.class+", which Puppet refuses; the first is "+old.at)
				return
			}
			d.why = "which " + old.at + " set before, and Puppet refuses the catalog on the hosts that reach both"
		}
		s.rdefs[typ][a.Name] = d
	}
}

// whenWithin is whether the hosts when holds on are among those within
// holds on: within is "", the same, or one of the tests and joins.
func whenWithin(when, within string) bool {
	return within == "" || when == within || strings.HasPrefix(when, "("+within+") && ")
}

// takeDefaults gives attrs, of a resource of typ declared now in s, the
// resource defaults that reach it, the nearest scope's first, for each
// attribute it doesn't set itself in own: one it sets, even to undef or
// as a relationship, takes no default, as defaults.openvox.json records.
// It returns why the resource stays for review, or "", the class
// defaults those values read, and the relationships they make.
func (s *scope) takeDefaults(typ string, attrs map[string]pp.Value, own []pp.Attr, branch string) (string, []string, []rel) {
	m := s.merged(typ)
	if m == nil {
		return "", nil, nil
	}
	when := ""
	if branch != "" && s.inWhen {
		when = s.when
	}
	taken := map[string]bool{}
	for _, a := range own {
		taken[a.Name] = true
	}
	var why string
	var read []string
	var rels []rel
	for _, k := range m.keys {
		if taken[k] {
			continue
		}
		e := m.at[k]
		d := e.d
		var w string
		switch {
		case e.across:
			w = "may take " + attrName(k) + "from " + d.at + ", which reach it from the scope that declares its class, by dynamic scope; convert puppet -class applies resource defaults only in the class that declares the resource and its defined types' instances"
		case k == "":
			w = "takes " + d.at + ", " + d.why
		case d.why != "":
			w = "takes " + k + " from " + d.at + ", " + d.why
		case !whenWithin(when, d.when):
			w = "takes " + k + " from " + d.at + " only on the hosts that take the branch on facts they're in"
		case keyAttr(typ, k) || k == namevar(typ):
			w = "takes " + k + " from " + d.at + ", and the converter doesn't apply a default to what Puppet holds unique yet"
		case d.v.Kind == pp.Undef:
			w = "takes " + k + " from " + d.at + ", set to undef, which the converter doesn't follow"
		case d.v.Secret:
			w = "takes " + k + " from " + d.at + ", set to a value that holds a secret, which isn't shown"
		}
		if w != "" {
			if why == "" {
				why = w
			}
			continue
		}
		read = append(read, d.read...)
		if ok, out, refresh := relMeta(k); ok {
			r := rel{refresh: refresh, file: d.file, line: d.line, branch: branch}
			if when != "" {
				r.branch, r.when = "", when
			}
			if out {
				r.to = d.v
			} else {
				r.from = d.v
			}
			rels = append(rels, r)
			continue
		}
		if typ == "user" && k == "password" {
			// Only whether it's set is kept, as for the resource's own.
			attrs[k] = pp.Value{Kind: pp.String}
			continue
		}
		attrs[k] = d.v
	}
	return why, read, rels
}

// next is the scope Puppet looks in for resource defaults after s: for a
// class that inherits, the class it inherits, whose own is the scope that
// declared it first, as defaults.openvox.json records; otherwise the
// scope that declared s.
func (s *scope) next() *scope {
	if s.inherits != nil {
		return s.inherits
	}
	return s.up
}

// merged are the resource defaults for typ that reach what s declares,
// by attribute, each the nearest scope's, and whether it reaches across
// a class. They're kept per scope and built again only when s or a scope
// after it has set more, so a deep chain of includes is read once.
type merged struct {
	ver    int
	next   *merged
	at     map[string]reach
	keys   []string
	across bool // every entry reaches across a class
}

type reach struct {
	d      *rdefault
	across bool
}

// defaultWork, when a test sets it, hears how many entries merged builds.
var defaultWork func(n int)

func (s *scope) merged(typ string) *merged {
	var next *merged
	if n := s.next(); n != nil {
		next = n.merged(typ)
	}
	own := s.rdefs[typ]
	if len(own) == 0 && (next == nil || s.define || next.across) {
		return next
	}
	if m := s.mdefs[typ]; m != nil && m.ver == s.rdefVer && m.next == next {
		return m
	}
	m := &merged{ver: s.rdefVer, next: next, at: map[string]reach{}, across: len(own) == 0}
	if next != nil {
		for k, e := range next.at {
			e.across = e.across || !s.define
			m.at[k] = e
		}
	}
	for k, d := range own {
		m.at[k] = reach{d: d}
	}
	m.keys = slices.Sorted(maps.Keys(m.at))
	if defaultWork != nil {
		defaultWork(len(m.at))
	}
	if s.mdefs == nil {
		s.mdefs = map[string]*merged{}
	}
	s.mdefs[typ] = m
	return m
}

// skippedClass is the first class among the scopes Puppet looks in for
// resource defaults from s that was declared after code left for review,
// which may have declared it first, from scopes the converter didn't
// read, or nil.
func (s *scope) skippedClass() *scope {
	for sc := s; sc != nil; sc = sc.next() {
		if !sc.define && sc.afterSkip != "" {
			return sc
		}
	}
	return nil
}

// skip notes what, code left for review that may declare classes, and
// the types body, its statements, may set resource defaults for: "*",
// any, when body is nil or has code the reader doesn't take. Puppet
// would give a class that code declares first its defaults, and those
// of the scopes that declare it.
//
// shortcut: classes body declares are read no further, so defaults in
// them aren't seen; read them when that turns up in practice.
func (c *catalog) skip(what string, body []pp.Stmt) {
	if c.skipped == "" {
		c.skipped = what
	}
	if c.skippedTypes == nil {
		c.skippedTypes = map[string]bool{}
	}
	if body == nil {
		c.skippedTypes["*"] = true
		return
	}
	var walk func([]pp.Stmt)
	walk = func(ss []pp.Stmt) {
		for i := range ss {
			switch st := &ss[i]; st.Kind {
			case pp.Defaults:
				c.skippedTypes[strings.ToLower(strings.TrimPrefix(st.Name, "::"))] = true
			case pp.Unknown:
				c.skippedTypes["*"] = true
			default:
				walk(st.Body)
				for _, b := range st.Branches {
					walk(b.Body)
				}
			}
		}
	}
	walk(body)
}

// skipClass is skip for class name, by its definition when it's found.
func (c *catalog) skipClass(name, what string) {
	def, _, err := c.find(strings.ToLower(strings.TrimPrefix(name, "::")), pp.Class)
	if err != nil || def == nil {
		c.skip(what, nil)
		return
	}
	body := def.Body
	if body == nil {
		body = []pp.Stmt{}
	}
	c.skip(what, body)
}

// attrName is k, an attribute, and a space, or "" for none.
func attrName(k string) string {
	if k == "" {
		return ""
	}
	return k + " "
}

// inherit declares the class def, at p, inherits, from from and by, as
// Puppet declares it first, and returns its scope, or why the class
// that inherits it stays for review. The converter reads inherits for
// the params class pattern only: the parent's body is assignments and
// branches of them, which the child sees as its own variables.
func (c *catalog) inherit(def *pp.Stmt, p string, cond []string, from *container, by *scope) (*scope, string, error) {
	name := strings.ToLower(strings.TrimPrefix(def.Parent, "::"))
	pdef, at, err := c.find(name, pp.Class)
	switch {
	case err != nil:
		return nil, "", err
	case pdef == nil && c.fileWhy(at) != "":
		return nil, "inherits " + name + ", which " + c.fileWhy(at), nil
	case pdef == nil:
		c.fail(p, def.Line, "inherits "+name+", which isn't in any module on the modulepath, so Puppet refuses the catalog")
		return nil, "", nil
	case !paramsOnly(pdef.Body):
		return nil, "inherits " + name + ", whose body has more than assignments and branches of them; the converter reads inherits only for a params class", nil
	}
	k, err := c.declare(name, nil, nil, nil, cond, from, p, def.Line, false, by)
	switch {
	case err != nil:
		return nil, "", err
	case k.review != "" || k.scope == nil:
		return nil, "inherits " + name + ", which stays for review", nil
	}
	return k.scope, "", nil
}

// paramsOnly is whether ss are assignments and branches of them.
func paramsOnly(ss []pp.Stmt) bool {
	for _, st := range ss {
		switch st.Kind {
		case pp.Assign:
		case pp.If, pp.Case:
			for _, b := range st.Branches {
				if !paramsOnly(b.Body) {
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}
