// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package convert

import (
	"strconv"
	"strings"
)

// Names gives each value a name by a base: the first of base, base_2,
// base_3 and on that's free or already holds the value, and that skip,
// which may be nil, doesn't refuse. That's the name trying each in turn
// finds, without trying each: a template with thousands of values whose
// names share a base would otherwise take that many tries for each.
//
// It knows only the names it gave, so it suits names nothing else
// gives out.
type Names[V comparable] struct {
	of   map[string]V
	byV  map[V][]string // the names holding each value
	runs map[string]*nameRun
}

// nameRun is where a base's names stand: every one below top is taken
// or was refused, and holes are those refused while free, in order,
// which may have been taken since.
type nameRun struct {
	top   int
	holes []int
}

// Name is the name for v by base, which it then holds.
func (n *Names[V]) Name(base string, v V, skip func(string) bool) string {
	if n.of == nil {
		n.of, n.byV, n.runs = map[string]V{}, map[V][]string{}, map[string]*nameRun{}
	}
	r := n.runs[base]
	if r == nil {
		r = &nameRun{top: 1}
		n.runs[base] = r
	}
	ok := func(i int) bool { return skip == nil || !skip(suffixed(base, i)) }
	// The lowest name of base that holds v, or a hole that's still free.
	best := 0
	for _, name := range n.byV[v] {
		if i := indexOf(base, name); i > 0 && (best == 0 || i < best) && ok(i) {
			best = i
		}
	}
	for _, h := range r.holes {
		if best != 0 && h >= best {
			break
		}
		if _, taken := n.of[suffixed(base, h)]; !taken && ok(h) {
			best = h
			break
		}
	}
	// Then on from top, as far as best.
	for ; best == 0 || r.top < best; r.top++ {
		name := suffixed(base, r.top)
		have, taken := n.of[name]
		switch {
		case taken && have != v:
			continue
		case !ok(r.top):
			if !taken {
				r.holes = append(r.holes, r.top)
			}
			continue
		}
		best = r.top
		r.top++
		break
	}
	name := suffixed(base, best)
	if _, taken := n.of[name]; !taken {
		n.of[name] = v
		n.byV[v] = append(n.byV[v], name)
	}
	return name
}

func suffixed(base string, i int) string {
	if i == 1 {
		return base
	}
	return base + "_" + strconv.Itoa(i)
}

// indexOf is i where name is suffixed(base, i), or 0.
func indexOf(base, name string) int {
	if name == base {
		return 1
	}
	rest, ok := strings.CutPrefix(name, base+"_")
	if !ok {
		return 0
	}
	i, err := strconv.Atoi(rest)
	if err != nil || i < 2 || strconv.Itoa(i) != rest {
		return 0
	}
	return i
}
