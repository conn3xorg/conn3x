// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package convert

import (
	"slices"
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
	of map[string]V
	// held is, by base and value, the indexes of base's names that hold
	// the value, lowest first, whichever base gave them: a_2 is a's 2nd
	// as well as a_2's 1st.
	held map[string]map[V][]int
	runs map[string]*nameRun
}

// nameRun is where a base's names stand: every one below top is taken
// or was refused, and holes are those refused while free, in order,
// which may have been taken since.
type nameRun struct {
	top   int
	holes []int
}

// worked, when a test sets it, hears each step Name and Lines take: a
// name tried, or a byte counted.
var worked func(n int)

func work(n int) {
	if worked != nil {
		worked(n)
	}
}

// Name is the name for v by base, which it then holds.
func (n *Names[V]) Name(base string, v V, skip func(string) bool) string {
	if n.of == nil {
		n.of, n.held, n.runs = map[string]V{}, map[string]map[V][]int{}, map[string]*nameRun{}
	}
	r := n.runs[base]
	if r == nil {
		r = &nameRun{top: 1}
		n.runs[base] = r
	}
	ok := func(i int) bool { return skip == nil || !skip(suffixed(base, i)) }
	// The lowest name of base that holds v, or a hole that's still free.
	best := 0
	for _, i := range n.held[base][v] {
		work(1)
		if ok(i) {
			best = i
			break
		}
	}
	for _, h := range r.holes {
		work(1)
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
		work(1)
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
		n.hold(name, 1, v)
		if i := strings.LastIndexByte(name, '_'); i > 0 {
			if k := indexOf(name[:i], name); k > 0 {
				n.hold(name[:i], k, v)
			}
		}
	}
	return name
}

// hold records that base's i-th name holds v.
func (n *Names[V]) hold(base string, i int, v V) {
	if n.held[base] == nil {
		n.held[base] = map[V][]int{}
	}
	is := n.held[base][v]
	at, _ := slices.BinarySearch(is, i)
	n.held[base][v] = slices.Insert(is, at, i)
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

// Lines counts the lines up to a place in a text, from where it last
// counted, as a template's tags come in order: counting from the start
// each time would read the template again for each tag.
type Lines struct{ pos, n int }

// At is the line src[i] is on, counting from 1.
func (l *Lines) At(src string, i int) int {
	if i < l.pos {
		l.pos, l.n = 0, 0
	}
	work(i - l.pos)
	l.n += strings.Count(src[l.pos:i], "\n")
	l.pos = i
	return 1 + l.n
}
