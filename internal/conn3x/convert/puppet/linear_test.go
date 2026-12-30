// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import "testing"

// TestLinearCatchesQuadratic holds linear itself to telling a quadratic
// shape from a linear one.
func TestLinearCatchesQuadratic(t *testing.T) {
	sink := 0
	quad := func(n int) {
		for i := 0; i < n; i++ {
			for j := 0; j < n; j++ {
				sink += i ^ j
			}
		}
	}
	lin := func(n int) {
		for i := 0; i < n*2000; i++ {
			sink += i
		}
	}
	r := &recorder{}
	linearInto(r, "quad", quad, 3000)
	if !r.failed {
		t.Error("quadratic passed")
	}
	r = &recorder{}
	linearInto(r, "lin", lin, 20000)
	if r.failed {
		t.Error("linear failed:", r.msg)
	}
	_ = sink
}

type recorder struct {
	failed bool
	msg    string
}

func (r *recorder) Errorf(format string, _ ...any) { r.failed = true; r.msg = format }
