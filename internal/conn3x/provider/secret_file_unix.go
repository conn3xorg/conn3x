// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build !windows

package provider

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// currentUID is the user a secret file must belong to; tests swap it.
var currentUID = os.Getuid

// openSecretFile opens a file holding a password, named by attr in
// errors, and refuses one anyone but this user could have read or changed:
// one with any group or other permission bits, one another user owns, and
// a symlink, as the link could be pointed elsewhere between runs. It
// checks the file it opened, so nothing can swap it before the read.
// ACLs aren't read: a named entry shows in the group bits, as its mask.
func openSecretFile(attr, path string) (*os.File, error) {
	// O_NONBLOCK keeps a FIFO in its place from blocking the open.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, syscall.ELOOP) {
		return nil, fmt.Errorf("%s %s is a symlink, which Conn3x won't read a password through; point %s at the file itself, and chmod 600 %s", attr, path, attr, path)
	}
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", attr, err)
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("reading %s: %w", attr, err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case !fi.Mode().IsRegular():
		err = fmt.Errorf("%s %s isn't a regular file; put the password in one, and chmod 600 %s", attr, path, path)
	case !ok || int(st.Uid) != currentUID():
		err = fmt.Errorf("%s %s belongs to another user, who could change it; Conn3x reads a password only from a file you own: chown it to yourself and chmod 600 %s", attr, path, path)
	case fi.Mode().Perm()&0o077 != 0:
		err = fmt.Errorf("%s %s can be read by others (mode %04o); Conn3x reads a password only from a file just you can read: chmod 600 %s", attr, path, fi.Mode().Perm(), path)
	case fi.Size() > maxSecretFile:
		err = tooBig(attr, path)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
