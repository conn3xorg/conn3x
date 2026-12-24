// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build !windows

package statemgr

import (
	"errors"
	"fmt"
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

// conn3xOwner returns a file's owner. Tests replace it.
var conn3xOwner = func(fi os.FileInfo) (uint32, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}

// conn3xTrust refuses a sidecar another user could have planted or can
// change: it must have the state file's owner or ours, one link, and no
// group or world write.
func conn3xTrust(fi, state os.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("no ownership information")
	}
	euid := uint32(os.Geteuid())
	want := euid
	if state != nil {
		if uid, ok := conn3xOwner(state); ok {
			want = uid
		}
	}
	// Our own files are accepted too, so root under sudo recovers the
	// copies it wrote beside a user's state: only we could write them.
	if uid, ok := conn3xOwner(fi); !ok || (uid != want && uid != euid) {
		return fmt.Errorf("owned by uid %d, not %d", uid, want)
	}
	if uint64(st.Nlink) != 1 {
		return fmt.Errorf("has %d links", st.Nlink)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return errors.New("group- or world-writable")
	}
	return nil
}
