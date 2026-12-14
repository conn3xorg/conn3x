// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package convert

import (
	"slices"
	"strings"
)

// Pending is the handlers notified since the last flush, in the order
// first notified, for a converter that places a flush where its tool runs
// handlers between steps, as Salt's watch and Chef's :immediately do. A
// flush runs every handler notified above it, so one can go only where
// the tool runs all of them.
type Pending[H comparable] []H

// Add records handlers a step notifies.
func (p *Pending[H]) Add(hs ...H) {
	for _, h := range hs {
		if !slices.Contains(*p, h) {
			*p = append(*p, h)
		}
	}
}

// Flush is whether a flush here runs just now, the handlers the tool runs
// at this point: it does when every pending handler is one of them, and
// then nothing is pending after it. Otherwise nothing changes, and early
// are the pending handlers a flush here would run before the tool does.
func (p *Pending[H]) Flush(now ...H) (early []H, ok bool) {
	for _, h := range *p {
		if !slices.Contains(now, h) {
			early = append(early, h)
		}
	}
	if early != nil || len(*p) == 0 {
		return early, false
	}
	*p = nil
	return nil, true
}

// And joins names as "a, b and c".
func And(names []string) string {
	if n := len(names); n > 1 {
		return strings.Join(names[:n-1], ", ") + " and " + names[n-1]
	}
	return strings.Join(names, "")
}
