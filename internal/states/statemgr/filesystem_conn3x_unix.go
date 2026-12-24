// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build !windows

package statemgr

import (
	"log"
	"os"
	"syscall"
)

const conn3xNoFollow = syscall.O_NOFOLLOW

// conn3xSyncDir makes a new or renamed entry in dir durable. A failure only
// costs durability on power loss, never the write, so it is logged.
func conn3xSyncDir(dir string) {
	d, err := os.Open(dir)
	if err == nil {
		err = d.Sync()
		d.Close()
	}
	if err != nil {
		log.Printf("[WARN] statemgr.Filesystem: could not sync directory %s: %s", dir, err)
	}
}
