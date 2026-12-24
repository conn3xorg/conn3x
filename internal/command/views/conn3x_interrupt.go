// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package views

import (
	"github.com/opentofu/opentofu/internal/command/format"
	"github.com/opentofu/opentofu/internal/tofu"
)

// conn3xFatalInterruptSaved replaces fatalInterrupt once an apply has saved
// its state after the second interrupt (#2363).
const conn3xFatalInterruptSaved = `
Two interrupts received. Running steps were stopped part way; finished steps are saved to state. Run plan to see what's left.
`

// Conn3xFatalInterrupt reports a second interrupt, given the hooks of an
// operation that has ended (nil if it hasn't). It says the finished steps
// are saved only if a hook, backend/local's stop watch, says the apply
// saved the state after the walk. Otherwise, a walk that outlived the
// wait, a failed persist or an operation other than apply, it keeps
// OpenTofu's warning that data may be lost (#2363).
func Conn3xFatalInterrupt(v Operation, hooks []tofu.Hook) {
	for _, h := range hooks {
		if s, ok := h.(interface{ Conn3xStateSaved() bool }); ok && s.Conn3xStateSaved() {
			conn3xFatalInterruptSavedTo(v)
			return
		}
	}
	v.FatalInterrupt()
}

// conn3xFatalInterruptSavedTo prints conn3xFatalInterruptSaved. Views it
// doesn't know get FatalInterrupt, which never claims the state was saved.
func conn3xFatalInterruptSavedTo(v Operation) {
	switch v := v.(type) {
	case OperationMulti:
		for _, o := range v {
			conn3xFatalInterruptSavedTo(o)
		}
	case *OperationHuman:
		v.view.streams.Eprintln(format.WordWrap(conn3xFatalInterruptSaved, v.view.errorColumns()))
	case *OperationJSON:
		v.view.Log(conn3xFatalInterruptSaved)
	default:
		v.FatalInterrupt()
	}
}
