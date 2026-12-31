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

// maxEachWork bounds the work the lambdas of a catalog take, by weight,
// each time a body runs, nested ones too: each over each over a long
// list would otherwise run for ever.
const maxEachWork = 4 << 20

// lambda is a lambda's own scope: its parameters and what it assigns,
// which only its own code reads unqualified, before the scope's, and no
// qualified name reaches, as each.openvox.json records for each::qual.
type lambda struct {
	vars map[string]pp.Value
	why  map[string]string
	defs map[string][]string
	up   *lambda
}

// reservedVars are the names OpenVox refuses a lambda parameter, as
// "Attempt to assign to a reserved variable name"; $title and $name it
// takes, as each.openvox.json records.
var reservedVars = map[string]bool{"trusted": true, "facts": true, "server_facts": true}

// each evaluates an each statement in container k.
func (s *scope) each(st *pp.Stmt, k *container, branch string) error {
	if n := len(st.Params); n == 0 || n > 2 {
		s.c.fail(s.file, st.Line, "gives each a lambda with "+plural(n, "parameter")+", where it takes 1 or 2, which Puppet refuses")
		return nil
	}
	for _, p := range st.Params {
		if reservedVars[p.Name] {
			s.c.fail(s.file, st.Line, "names a lambda's parameter $"+p.Name+", a variable Puppet reserves, which Puppet refuses")
			return nil
		}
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
	if why == "" && s.c.eachWork+len(args)*weight(st.Body) > maxEachWork {
		why = "whose lambdas take more work than the converter follows"
	}
	if why != "" {
		// Once, with its parameters unsettled, in no when, as no host is
		// sure to run it: what it declares stays for review.
		if branch == "" || s.inWhen {
			branch = "in an each on line " + strconv.Itoa(st.Line) + " " + why
		}
		args = [][]pp.Value{nil}
		if s.c.eachWork += weight(st.Body); s.c.eachWork > maxEachWork {
			s.c.fail(s.file, st.Line, "has lambdas that take more work than the converter follows")
			return nil
		}
		inWhen := s.inWhen
		s.inWhen = false
		defer func() { s.inWhen = inWhen }()
	}
	cond := append(append([]string(nil), s.cond...), read...)
	s.c.eachWork += len(args) * weight(st.Body)
	outer := s.lam
	s.c.lambdas++
	defer func() { s.lam = outer; s.c.lambdas-- }()
	for _, a := range args {
		// What the body evaluates, such as a template or an in over a
		// long list, is charged as it runs.
		if s.c.eachWork > maxEachWork {
			s.c.fail(s.file, st.Line, "has lambdas that take more work than the converter follows")
			return nil
		}
		s.lam = &lambda{vars: map[string]pp.Value{}, why: map[string]string{}, defs: map[string][]string{}, up: outer}
		for i, p := range st.Params {
			switch {
			case a == nil:
				s.lam.why[p.Name] = "is " + branch
			case p.Type != nil && !typeOK(*p.Type, a[i]):
				s.c.fail(s.file, st.Line, "gives each's $"+p.Name+" a value that isn't of its data type, "+p.Type.Str+", which Puppet refuses")
				return nil
			default:
				s.lam.vars[p.Name], s.lam.defs[p.Name] = a[i], cond
			}
		}
		if err := s.eval(st.Body, k, branch); err != nil || s.c.failed != "" {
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
	// What a secret list or hash holds is as secret as it is.
	mark := func(x pp.Value) pp.Value {
		x.Secret = x.Secret || v.Secret
		return x
	}
	switch v.Kind {
	case pp.Array:
		for i, it := range v.Items {
			if n == 1 {
				out = append(out, []pp.Value{mark(it)})
			} else {
				out = append(out, []pp.Value{{Kind: pp.Int, Int: int64(i), Str: strconv.Itoa(i)}, mark(it)})
			}
		}
	case pp.Hash:
		if v.Sorted {
			return nil, "is a hash from Hiera or facts, whose order the converter doesn't keep"
		}
		for i := range v.Keys {
			key, val := mark(v.Keys[i]), mark(v.Items[i])
			if n == 1 {
				pair := pp.Value{Kind: pp.Array, Items: []pp.Value{key, val}, Secret: key.Secret || val.Secret}
				pair.Int = 1 + size(key) + size(val)
				out = append(out, []pp.Value{pair})
			} else {
				out = append(out, []pp.Value{key, val})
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

// walked charges a lambda's comparison of vs, which walks them.
func (c *catalog) walked(vs ...pp.Value) {
	if c.lambdas > 0 {
		for _, v := range vs {
			c.eachWork += bytesOf(v) // long strings inside a list cost their bytes too
		}
	}
}

// weight is about how much work evaluating ss once takes: a statement
// each, and the bytes of every value in them, nested ones too.
func weight(ss []pp.Stmt) int {
	n := 1
	for i := range ss {
		st := &ss[i]
		n += 1 + bytesOf(st.Value) + weight(st.Body)
		for _, a := range st.Args {
			n += bytesOf(a)
		}
		for _, b := range st.Bodies {
			n += bytesOf(b.Title)
			for _, a := range b.Attrs {
				n += bytesOf(a.Value)
			}
		}
		for _, b := range st.Branches {
			n += weight(b.Body)
			if b.Cond != nil {
				n += bytesOf(*b.Cond)
			}
			for _, m := range b.Matches {
				n += bytesOf(m)
			}
		}
	}
	return n
}
