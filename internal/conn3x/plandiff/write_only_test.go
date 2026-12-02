// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package plandiff

import (
	"testing"

	"github.com/opentofu/opentofu/internal/plans"
)

func TestShowWriteOnly(t *testing.T) {
	for name, tc := range map[string]struct {
		action        plans.Action
		before, after any
		replace, want bool
	}{
		"update, unset":            {plans.Update, nil, nil, false, false},
		"update, argument replace": {plans.Update, nil, nil, true, true},
		// A different argument forces replacement; current action is still Update.
		"update, resource replace": {plans.Update, nil, nil, true, true},
		"create, unset":            {plans.Create, nil, nil, false, true},
		"delete, unset":            {plans.Delete, nil, nil, false, true},
		"noop, unset":              {plans.NoOp, nil, nil, false, true},
		"create then delete":       {plans.CreateThenDelete, nil, nil, false, true},
	} {
		if got := ShowWriteOnly(tc.action, tc.before, tc.after, tc.replace); got != tc.want {
			t.Errorf("%s: ShowWriteOnly = %v, want %v", name, got, tc.want)
		}
	}
}
