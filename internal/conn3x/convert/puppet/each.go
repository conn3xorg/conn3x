// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"strconv"

	"github.com/opentofu/opentofu/internal/conn3x/convert/puppet/pp"
)

// An each over a value the converter settles runs its lambda once for
// each item, in order, as each.openvox.json records, so its resources
// become steps as if written out one after another. A step's for_each
// would run the items in no order, and lose what refers to one of them,
// as convert chef found for Ruby's each.

// maxEachWork bounds the statements the lambdas of a catalog evaluate,
// one for each statement of a body each time it runs, nested ones too:
// each over each over a long list would otherwise run for ever.
const maxEachWork = 1_000_000

// shadowed is what a lambda's own variable hid of the scope's: its value,
// why it's unsettled, the defaults it read, and whether it's a class
// parameter set from its default.
type shadowed struct {
	v           pp.Value
	why         string
	defs        []string
	hasV, dflt  bool
	hasWhy, has bool
}

// hide makes name the running lambda's own, saving what the scope had.
func (s *scope) hide(name string) {
	if _, ok := s.lambda[name]; ok {
		return
	}
	v, hasV := s.vars[name]
	why, hasWhy := s.why[name]
	defs, has := s.defs[name]
	s.lambda[name] = shadowed{v: v, why: why, defs: defs, hasV: hasV, dflt: s.defaults[name], hasWhy: hasWhy, has: has}
	delete(s.vars, name)
	delete(s.why, name)
	delete(s.defs, name)
	delete(s.defaults, name)
}

// unhide puts back what the running lambda's own variables hid.
func (s *scope) unhide() {
	for name, h := range s.lambda {
		delete(s.vars, name)
		delete(s.why, name)
		delete(s.defs, name)
		delete(s.defaults, name)
		if h.hasV {
			s.vars[name] = h.v
		}
		if h.hasWhy {
			s.why[name] = h.why
		}
		if h.has {
			s.defs[name] = h.defs
		}
		if h.dflt {
			s.defaults[name] = true
		}
	}
}

// each evaluates an each statement in container k.
func (s *scope) each(st *pp.Stmt, k *container, branch string) error {
	if n := len(st.Params); n == 0 || n > 2 {
		s.c.fail(s.file, st.Line, "gives each a lambda with "+plural(n, "parameter")+", where it takes 1 or 2, which Puppet refuses")
		return nil
	}
	var why string
	for _, p := range st.Params {
		if p.Type != nil && !knownType(*p.Type) && why == "" {
			why = "whose $" + p.Name + " has a data type the converter doesn't check, such as one with a size"
		}
	}
	if why == "" && hasDefaults(st.Body) {
		why = "that sets resource defaults, which the converter doesn't follow in a lambda"
	}
	v, vwhy, read := s.reads(st.Value)
	var args [][]pp.Value
	if vwhy == "" {
		args, vwhy = eachArgs(v, len(st.Params))
	}
	if why == "" && vwhy != "" {
		why = "over a value that " + vwhy
	}
	if s.c.eachWork += len(args) * stmtCount(st.Body); why == "" && s.c.eachWork > maxEachWork {
		why = "whose lambdas run more than " + strconv.Itoa(maxEachWork) + " statements in all, more than the converter follows"
	}
	if why != "" {
		// Once, with its parameters unsettled, in no when, as no host is
		// sure to run it: what it declares stays for review.
		if branch == "" || s.inWhen {
			branch = "in an each on line " + strconv.Itoa(st.Line) + " " + why
		}
		args = [][]pp.Value{nil}
		inWhen := s.inWhen
		s.inWhen = false
		defer func() { s.inWhen = inWhen }()
	}
	cond := append(append([]string(nil), s.cond...), read...)
	outer := s.lambda
	defer func() { s.lambda = outer }()
	for _, a := range args {
		s.lambda = map[string]shadowed{}
		for i, p := range st.Params {
			s.hide(p.Name)
			switch {
			case a == nil:
				s.why[p.Name] = "is " + branch
			case p.Type != nil && !typeOK(*p.Type, a[i]):
				s.unhide()
				s.c.fail(s.file, st.Line, "gives each's $"+p.Name+" a value that isn't of its data type, "+p.Type.Str+", which Puppet refuses")
				return nil
			default:
				s.vars[p.Name], s.defs[p.Name] = a[i], cond
			}
		}
		err := s.eval(st.Body, k, branch)
		s.unhide()
		if err != nil || s.c.failed != "" {
			return err
		}
	}
	return nil
}

// eachArgs are what each passes a lambda of n parameters for each item
// of v: the item, or its index and the item; for a hash, a [key, value]
// pair, or the key and the value.
func eachArgs(v pp.Value, n int) ([][]pp.Value, string) {
	var out [][]pp.Value
	switch v.Kind {
	case pp.Array:
		for i, it := range v.Items {
			if n == 1 {
				out = append(out, []pp.Value{it})
			} else {
				out = append(out, []pp.Value{{Kind: pp.Int, Int: int64(i), Str: strconv.Itoa(i)}, it})
			}
		}
	case pp.Hash:
		for i, key := range v.Keys {
			if n == 1 {
				pair := pp.Value{Kind: pp.Array, Items: []pp.Value{key, v.Items[i]}, Secret: key.Secret || v.Items[i].Secret}
				pair.Int = 1 + size(key) + size(v.Items[i])
				out = append(out, []pp.Value{pair})
			} else {
				out = append(out, []pp.Value{key, v.Items[i]})
			}
		}
	default:
		return nil, "isn't a list or a hash, which the converter doesn't walk"
	}
	return out, ""
}

// hasDefaults is whether ss set resource defaults, at any depth.
func hasDefaults(ss []pp.Stmt) bool {
	for i := range ss {
		if ss[i].Kind == pp.Defaults || hasDefaults(ss[i].Body) {
			return true
		}
		for _, b := range ss[i].Branches {
			if hasDefaults(b.Body) {
				return true
			}
		}
	}
	return false
}

// stmtCount is how many statements ss hold, at any depth, at least 1.
func stmtCount(ss []pp.Stmt) int {
	n := 1
	for i := range ss {
		n += stmtCount(ss[i].Body)
		for _, b := range ss[i].Branches {
			n += stmtCount(b.Body)
		}
	}
	return n
}
