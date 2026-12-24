// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package command

import (
	"github.com/opentofu/opentofu/internal/backend"
	"github.com/opentofu/opentofu/internal/command/views"
	"github.com/opentofu/opentofu/internal/tofu"
)

// conn3xFatalInterrupt reports a second interrupt once RunOperation has
// stopped waiting for op. Only an operation that ended can say its state
// was saved: one still running keeps OpenTofu's warning (#2363).
func conn3xFatalInterrupt(opReq *backend.Operation, op *backend.RunningOperation) {
	var hooks []tofu.Hook
	select {
	case <-op.Done():
		hooks = opReq.Hooks
	default: // still running, so opReq.Hooks may still change
	}
	views.Conn3xFatalInterrupt(opReq.View, hooks)
}
