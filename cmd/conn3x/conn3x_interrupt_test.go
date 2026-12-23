// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"os"
	"testing"
	"time"
)

// The first interrupt is passed on once, every later one twice, so that
// apply's two readers of ShutdownCh can't swallow the hard cancel (#2338).
func TestRelayInterruptsSendsLaterOnesTwice(t *testing.T) {
	signals := make(chan os.Signal, 4)
	out := make(chan struct{})
	go relayInterrupts(signals, out)
	count := func() int {
		n := 0
		for {
			select {
			case <-out:
				n++
			case <-time.After(200 * time.Millisecond):
				return n
			}
		}
	}
	signals <- os.Interrupt
	if n := count(); n != 1 {
		t.Fatalf("the first interrupt was sent %d times, want 1", n)
	}
	signals <- os.Interrupt
	if n := count(); n != 2 {
		t.Fatalf("the second interrupt was sent %d times, want 2", n)
	}
}
