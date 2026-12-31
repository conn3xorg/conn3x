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
	if len(s.rdefs[typ]) == 0 {
		if s.c.firstDefaults == nil {
			s.c.firstDefaults = map[string]int{}
		}
		s.c.firstDefaults[typ]++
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
	s.c.skipRuns(b, at)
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
// defaults those values read, and the relationships they make. The
// first default that reaches across a class settles that it stays for
// review, so the walk stops there, and what it walks is charged to
// maxDefaultWork.
func (s *scope) takeDefaults(typ string, attrs map[string]pp.Value, own []pp.Attr, branch string) (string, []string, []rel) {
	when := ""
	if branch != "" && s.inWhen {
		when = s.when
	}
	var taken map[string]bool
	var why string
	var read []string
	var rels []rel
	across := false
	work := 0
	defer func() {
		s.c.defaultWork += work
		if defaultWork != nil {
			defaultWork(work)
		}
	}()
	for sc, far := s.near(typ); sc != nil; sc, far = sc.next().near(typ) {
		work++
		if s.c.defaultWork+work > maxDefaultWork {
			return "takes resource defaults through more scopes and attributes than the converter follows in a catalog, " + strconv.Itoa(maxDefaultWork>>20) + " Mi steps in all", nil, nil
		}
		across = across || far
		ds := sc.rdefs[typ]
		if taken == nil {
			taken = map[string]bool{}
			for _, a := range own {
				taken[a.Name] = true
			}
		}
		for _, k := range sc.defaultKeys(typ) {
			work++
			if taken[k] {
				continue
			}
			taken[k] = true
			d := ds[k]
			var w string
			switch {
			case across:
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
				if across {
					return why, read, rels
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
		across = across || !sc.define
	}
	return why, read, rels
}

// maxDefaultWork bounds the scopes and default attributes takeDefaults
// walks for a class's resources, so a deep chain of includes with many
// defaults each, under many resources, can't hold the converter.
const maxDefaultWork = 4 << 20

// defaultWork, when a test sets it, hears the work each takeDefaults
// does.
var defaultWork func(n int)

// near is the first scope from s on, as next walks them, with resource
// defaults for typ, and whether the walk to it leaves a class, kept until
// some scope sets its first defaults for typ, so a deep chain of scopes
// without any is walked once, not for each resource.
func (s *scope) near(typ string) (*scope, bool) {
	if s == nil {
		return nil, false
	}
	if len(s.rdefs[typ]) > 0 {
		return s, false
	}
	gen := s.c.firstDefaults[typ]
	if n, ok := s.nears[typ]; ok && n.gen == gen {
		return n.sc, n.far
	}
	s.c.defaultWork++
	if defaultWork != nil {
		defaultWork(1)
	}
	sc, far := s.next().near(typ)
	far = sc != nil && (far || !s.define)
	if s.nears == nil {
		s.nears = map[string]nearDefaults{}
	}
	s.nears[typ] = nearDefaults{gen: gen, sc: sc, far: far}
	return sc, far
}

type nearDefaults struct {
	gen int
	sc  *scope
	far bool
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

// defaultKeys are the attributes of s's defaults for typ, sorted, kept
// until s sets more.
func (s *scope) defaultKeys(typ string) []string {
	if k, ok := s.dkeys[typ]; ok && k.ver == s.rdefVer {
		return k.keys
	}
	keys := slices.Sorted(maps.Keys(s.rdefs[typ]))
	if s.dkeys == nil {
		s.dkeys = map[string]sortedDefaults{}
	}
	s.dkeys[typ] = sortedDefaults{ver: s.rdefVer, keys: keys}
	return keys
}

type sortedDefaults struct {
	ver  int
	keys []string
}

// skippedClass is the first class among the scopes Puppet looks in for
// resource defaults from s that was declared after code left for review,
// which may have declared it first, from scopes the converter didn't
// read, or nil.
func (s *scope) skippedClass() *scope {
	if s == nil {
		return nil
	}
	if !s.define && s.afterSkip != "" {
		return s
	}
	// The scopes next walks never change, so the answer is kept.
	if !s.skipDone {
		if defaultWork != nil {
			defaultWork(1)
		}
		s.skipDone, s.skipFirst = true, s.next().skippedClass()
	}
	return s.skipFirst
}

// skip notes what, code left for review that may declare classes, and
// the types body, its statements, may set resource defaults for, in it
// and in the classes and defined types it declares, followed in turn:
// "*", any, for a body that's nil, code the reader doesn't take, or a
// class or type it can't name or find. Puppet would give a class that
// code declares first its defaults, and those of the scopes declaring it.
func (c *catalog) skip(what string, body []pp.Stmt) {
	if c.skipped == "" {
		c.skipped = what
	}
	if c.skippedTypes == nil {
		c.skippedTypes = map[string]bool{}
	}
	if c.skipSeen == nil {
		c.skipSeen = map[string]bool{}
	}
	if body == nil {
		c.skippedTypes["*"] = true
		return
	}
	c.skipBody(body)
}

// skipBody is skip's walk of ss.
func (c *catalog) skipBody(ss []pp.Stmt) {
	for i := range ss {
		if c.skippedTypes["*"] {
			return
		}
		switch st := &ss[i]; st.Kind {
		case pp.Unknown:
			c.skippedTypes["*"] = true
		case pp.Include:
			if st.Name == "fail" {
				continue
			}
			for _, a := range st.Args {
				names, ok := literalNames(a)
				if !ok {
					c.skippedTypes["*"] = true
					return
				}
				for _, n := range names {
					c.skipDef(n, pp.Class)
				}
			}
		case pp.Resource, pp.Defaults:
			if bodiesRun(st.Bodies) {
				c.skippedTypes["*"] = true
				return
			}
			typ := strings.ToLower(strings.TrimPrefix(st.Name, "::"))
			switch {
			case typ == "class":
				for _, b := range st.Bodies {
					names, ok := literalNames(b.Title)
					if !ok {
						c.skippedTypes["*"] = true
						return
					}
					for _, n := range names {
						c.skipDef(n, pp.Class)
					}
				}
			case st.Kind == pp.Defaults:
				c.skippedTypes[typ] = true
			case !builtin[typ]:
				// A defined type's, or a Forge or custom type's, which
				// sets no defaults; a define of that name may shadow it.
				c.skipDef(typ, pp.Define)
			}
		case pp.Chain:
			c.skipBody(st.Body)
		default:
			// An assignment, a test or a case may render a template.
			vs := []pp.Value{st.Value}
			for _, b := range st.Branches {
				if b.Cond != nil {
					vs = append(vs, *b.Cond)
				}
				vs = append(vs, b.Matches...)
			}
			if renders(vs...) != "" {
				c.skippedTypes["*"] = true
				return
			}
			c.skipBody(st.Body)
			for _, b := range st.Branches {
				c.skipBody(b.Body)
			}
		}
	}
}

// skipDef walks the class or define name, and the class it inherits,
// once each; a class it can't find counts as any.
func (c *catalog) skipDef(name string, kind pp.StmtKind) {
	name = strings.ToLower(strings.TrimPrefix(name, "::"))
	key := strconv.Itoa(int(kind)) + name
	if c.skipSeen[key] {
		return
	}
	c.skipSeen[key] = true
	def, _, err := c.find(name, kind)
	switch {
	case err == nil && def != nil:
		c.skipStmt(def)
		if def.Parent != "" {
			c.skipDef(def.Parent, pp.Class)
		}
	case kind == pp.Class:
		c.skippedTypes["*"] = true
	}
}

// bodiesRun is whether an attribute of bs renders a template, or is one
// the reader doesn't take that may run code: either can declare classes.
func bodiesRun(bs []pp.Body) bool {
	for _, b := range bs {
		for _, r := range b.Refused {
			if r.Runs {
				return true
			}
		}
		for _, a := range b.Attrs {
			if renders(a.Value) != "" {
				return true
			}
		}
	}
	return false
}

// skipRuns is skip for b, as what, when an attribute of it the reader
// doesn't take may run code: a template or a function may declare any
// class, under the defaults that reach it.
func (c *catalog) skipRuns(b *pp.Body, what string) {
	for _, r := range b.Refused {
		if r.Runs {
			c.skip(what+", whose "+strings.Fields(r.Why)[0]+" may run code the reader doesn't take,", nil)
			return
		}
	}
}

// ran is skip for v, which settle couldn't settle for why, when it
// renders a template that may run code, which may declare any class, as
// an EPP or ERB template the converter reads in full can't.
func (s *scope) ran(v pp.Value, why string) {
	if why != "" {
		if f := s.c.declaring(v); f != "" {
			s.c.skip("the "+f+" at "+s.file+" line "+strconv.Itoa(v.Line)+", which the converter can't read,", nil)
		}
	}
}

// skipStmt walks the class or define def: any default of a parameter
// that may run code, as a function or a template may, counts as any.
func (c *catalog) skipStmt(def *pp.Stmt) {
	for _, r := range def.Refused {
		if r.Runs {
			c.skippedTypes["*"] = true
			return
		}
	}
	c.skipBody(def.Body)
}

// literalNames are the names a literal string, or array of them, gives,
// and whether v is one.
func literalNames(v pp.Value) ([]string, bool) {
	switch {
	case v.Kind == pp.String && len(v.Items) == 0:
		return []string{v.Str}, true
	case v.Kind == pp.Array:
		var out []string
		for _, it := range v.Items {
			n, ok := literalNames(it)
			if !ok {
				return nil, false
			}
			out = append(out, n...)
		}
		return out, true
	}
	return nil, false
}

// skipClass is skip for class name, the class it inherits, and what
// they declare.
func (c *catalog) skipClass(name, what string) {
	c.skip(what, []pp.Stmt{})
	c.skipDef(name, pp.Class)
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
