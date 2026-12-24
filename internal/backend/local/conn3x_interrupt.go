// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package local

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/opentofu/opentofu/internal/backend"
	"github.com/opentofu/opentofu/internal/tofu"
)

// conn3xApplyGrace bounds how long a cancelled apply waits. It stays under
// the 5 s RunOperation gives the operation after a cancel, leaving time to
// save the state before the process exits.
const conn3xApplyGrace = 3 * time.Second

// conn3xStopWatch notes when tofu.Context.Stop has called every hook's
// Stopping, the StateHook's included.
type conn3xStopWatch struct {
	tofu.NilHook
	stopped chan struct{}
	once    sync.Once
	saved   atomic.Bool // opApply saved the state at the end of the walk
}

// conn3xWatchStop adds a conn3xStopWatch to op's hooks. Added after the
// StateHook, its Stopping runs once the StateHook's has persisted.
func conn3xWatchStop(op *backend.Operation) *conn3xStopWatch {
	w := &conn3xStopWatch{stopped: make(chan struct{})}
	op.Hooks = append(op.Hooks, w)
	return w
}

// Conn3xStateSaved tells RunOperation, once the operation has ended,
// whether opApply saved the state after the walk. False after a cancel
// means await gave up or the persist failed, so the state may not hold
// every finished step (#2363).
func (w *conn3xStopWatch) Conn3xStateSaved() bool { return w.saved.Load() }

func (w *conn3xStopWatch) Stopping() {
	w.once.Do(func() { close(w.stopped) })
}

// await runs once opWait has returned, canceled after a second interrupt.
// It reports whether opApply should go on to save the state.
//
// After a cancel it waits for the apply walk to end. The walk's steps were
// cancelled, so it ends quickly, and saving its state then, as a finished
// apply does, keeps the steps that finished between the two interrupts.
// It gives up, as OpenTofu does at once, after conn3xApplyGrace.
//
// After any interrupt it also waits, within the same bound, for the Stop
// that opWait started to have run the StateHook's Stopping, which
// persists the state. opWait starts it in a goroutine that may not have
// got going yet, and a filesystem state is truncated before it's written,
// so a write of its own after the final one, cut off by the process
// exiting, would leave the file empty (#2338).
func (w *conn3xStopWatch) await(canceled bool, doneCh <-chan struct{}, stopCtx context.Context) bool {
	deadline := time.After(conn3xApplyGrace)
	if canceled {
		select {
		case <-doneCh:
		case <-deadline:
			return false
		}
	}
	if stopCtx.Err() != nil {
		select {
		case <-w.stopped:
		case <-deadline: // opWait didn't start a Stop
		}
	}
	return true
}
