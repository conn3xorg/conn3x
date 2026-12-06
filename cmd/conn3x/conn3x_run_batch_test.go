// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"slices"
	"testing"
)

// -batch-size reads as a circuit's batch_size: a comma list gives each
// batch's size in turn, the last repeats, and a percentage is of the
// hosts the pattern matches (#1895).
func TestRunBatches(t *testing.T) {
	for _, c := range []struct {
		size string
		n    int
		want []int
	}{
		{"1,5,50%", 1, []int{1}},
		{"1,5,50%", 7, []int{1, 5, 1}},
		{"1,5,50%", 20, []int{1, 5, 10, 4}},
		{"", 7, []int{7}},
		{"2", 7, []int{2, 2, 2, 1}},
		{"20%", 7, []int{1, 1, 1, 1, 1, 1, 1}}, // 1.4 rounds down to 1
		{"50%", 15, []int{7, 7, 1}},
		{"1%", 3, []int{1, 1, 1}},
	} {
		if got := (runOptions{batchSize: c.size}).batch().Of(c.n); !slices.Equal(got, c.want) {
			t.Errorf("-batch-size %q on %d hosts: got %v, want %v", c.size, c.n, got, c.want)
		}
	}
	b := (runOptions{maxFailures: "10%"}).batch()
	if b.MaxFailures != 0 || b.FailedPercent != 10 {
		t.Errorf("-max-failures 10%%: got %+v", b)
	}
}
