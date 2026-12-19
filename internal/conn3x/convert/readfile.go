// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package convert

import (
	"errors"
	"io"
	"os"
	"syscall"
)

// ErrNotRegular is why a FIFO, a device or a directory isn't read.
var ErrNotRegular = errors.New("it isn't a regular file")

// OpenRegular opens name, through root when it isn't nil, without waiting,
// and returns it only when it's a regular file: a FIFO or a device would
// otherwise hold the converter (#2220).
func OpenRegular(root *os.Root, name string) (*os.File, error) {
	var f *os.File
	var err error
	if root != nil {
		f, err = root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	} else {
		f, err = os.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	}
	if err != nil {
		return nil, err
	}
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		f.Close()
		return nil, errors.Join(ErrNotRegular, err)
	}
	return f, nil
}

// ReadRegular reads name as OpenRegular opens it.
func ReadRegular(root *os.Root, name string) ([]byte, error) {
	f, err := OpenRegular(root, name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}
