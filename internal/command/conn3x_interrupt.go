// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package command

import (
	"github.com/opentofu/opentofu/internal/backend"
	"github.com/opentofu/opentofu/internal/command/views"
)

// conn3xFatalInterrupt reports a second interrupt once RunOperation has
// stopped waiting for op. It says the finished steps are saved only if op
// ended and a hook of its, backend/local's stop watch, says the apply
// saved the state after the cancel. Otherwise, a walk that outlived the
// wait, a failed persist or an operation other than apply, it keeps
// OpenTofu's warning that data may be lost (#2363).
func conn3xFatalInterrupt(opReq *backend.Operation, op *backend.RunningOperation) {
	select {
	case <-op.Done():
		for _, h := range opReq.Hooks {
			if s, ok := h.(interface{ Conn3xStateSaved() bool }); ok && s.Conn3xStateSaved() {
				views.Conn3xFatalInterruptSaved(opReq.View)
				return
			}
		}
	default: // still running, so opReq.Hooks may still change
	}
	opReq.View.FatalInterrupt()
}
