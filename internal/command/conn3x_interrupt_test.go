// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package command

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/opentofu/opentofu/internal/backend"
	"github.com/opentofu/opentofu/internal/command/arguments"
	"github.com/opentofu/opentofu/internal/command/views"
	"github.com/opentofu/opentofu/internal/configs"
	"github.com/opentofu/opentofu/internal/terminal"
)

// opBackend hands RunOperation an operation the test controls.
type opBackend struct {
	backend.Enhanced
	op *backend.RunningOperation
}

func (b opBackend) Operation(context.Context, *backend.Operation) (*backend.RunningOperation, error) {
	return b.op, nil
}

// apply's InterruptibleContext and RunOperation both read ShutdownCh. Two
// interrupts cancel the operation whichever of them takes each (#2338).
func TestRunOperationCountsInterruptTakenByContext(t *testing.T) {
	for name, interrupt := range map[string]func(shutdown chan<- struct{}, taken context.CancelFunc){
		"context takes the first":  func(shutdown chan<- struct{}, taken context.CancelFunc) { taken(); shutdown <- struct{}{} },
		"context takes the second": func(shutdown chan<- struct{}, taken context.CancelFunc) { shutdown <- struct{}{}; taken() },
	} {
		t.Run(name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			shutdown := make(chan struct{})
			m := &Meta{ShutdownCh: shutdown, rootModuleCallCache: &configs.StaticModuleCall{}}
			running, finish := context.WithCancel(context.Background())
			defer finish()
			var stopped, cancelled atomic.Bool
			op := &backend.RunningOperation{Context: running, Stop: func() { stopped.Store(true) }, Cancel: func() { cancelled.Store(true); finish() }}
			ctx, taken := context.WithCancel(context.Background())
			defer taken()
			go interrupt(shutdown, taken)
			streams, done := terminal.StreamsForTesting(t)
			returned := make(chan struct{})
			go func() {
				defer close(returned)
				_, _ = m.RunOperation(ctx, opBackend{op: op}, &backend.Operation{View: views.NewOperation(arguments.ViewHuman, views.NewView(streams))})
			}()
			select {
			case <-returned:
			case <-time.After(5 * time.Second):
				t.Fatal("two interrupts didn't end the operation")
			}
			done(t)
			if !stopped.Load() || !cancelled.Load() {
				t.Fatalf("stopped %v, cancelled %v; want both", stopped.Load(), cancelled.Load())
			}
		})
	}
}
