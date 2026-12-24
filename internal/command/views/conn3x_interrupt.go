// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package views

import "github.com/opentofu/opentofu/internal/command/format"

// conn3xFatalInterruptSaved replaces fatalInterrupt once an apply has saved
// its state after the second interrupt (#2363).
const conn3xFatalInterruptSaved = `
Two interrupts received. Running steps were stopped part way; finished steps are saved to state. Run plan to see what's left.
`

// Conn3xFatalInterruptSaved reports a second interrupt after which the
// state of every finished step was saved. Views it doesn't know get
// FatalInterrupt, which never claims the state was saved.
func Conn3xFatalInterruptSaved(v Operation) {
	switch v := v.(type) {
	case OperationMulti:
		for _, o := range v {
			Conn3xFatalInterruptSaved(o)
		}
	case *OperationHuman:
		v.view.streams.Eprintln(format.WordWrap(conn3xFatalInterruptSaved, v.view.errorColumns()))
	case *OperationJSON:
		v.view.Log(conn3xFatalInterruptSaved)
	default:
		v.FatalInterrupt()
	}
}
