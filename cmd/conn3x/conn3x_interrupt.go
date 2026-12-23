// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package main

import "os"

// relayInterrupts passes each signal on to out, which ShutdownCh reads.
// apply has two readers of ShutdownCh: InterruptibleContext, which takes
// one interrupt and stops the run gracefully, and RunOperation, which
// stops on its first and cancels on its second. Whichever took the first,
// one send per interrupt could leave the hard cancel waiting for a third
// Ctrl-C. From the second interrupt on, each is sent twice, so the second
// Ctrl-C always reaches RunOperation's cancel (#2338). A send nobody
// reads only blocks this goroutine, as one did before.
func relayInterrupts(signals <-chan os.Signal, out chan<- struct{}) {
	for n := 0; ; n++ {
		<-signals
		out <- struct{}{}
		if n > 0 {
			out <- struct{}{}
		}
	}
}
