// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

// Package plandiff decides when a write-only argument should appear in a
// plan. OpenTofu's renderer otherwise prints every write-only argument
// when a step changes, even ones the step never set, as
// "~ name = (write-only attribute)".
package plandiff

import "github.com/opentofu/opentofu/internal/plans"

// ShowWriteOnly reports whether a write-only argument should appear in
// the rendered plan. The plan's before and after values are always null
// (the value is kept out of state), so an in-place update can't tell a
// set argument from an unset one. Showing every such argument is noise:
// a pam_rule update that doesn't set validate still grew a validate
// line. Create, delete and replace still show the argument. replace is
// true when this argument is being replaced, or when any replace path
// exists on the resource (including one forced by another argument),
// even if the differ's current action is still Update.
func ShowWriteOnly(action plans.Action, before, after any, replace bool) bool {
	if replace {
		return true
	}
	if action == plans.Update && before == nil && after == nil {
		return false
	}
	return true
}
