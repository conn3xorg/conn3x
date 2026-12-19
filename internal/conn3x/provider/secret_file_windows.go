// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// openSecretFile opens a file holding a password, named by attr in
// errors, without following a reparse point, and checks what it opened:
// the handle's own attributes, so nothing can be swapped in between.
// Windows keeps who can read a file in its ACL, not in mode bits, and
// reading an ACL well takes more than a check here can promise, so
// restricting it is left to its ACL, and to you.
func openSecretFile(attr, path string) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", attr, err)
	}
	// BACKUP_SEMANTICS lets a directory open too, to be refused by name.
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", attr, &os.PathError{Op: "open", Path: path, Err: err})
	}
	var info windows.ByHandleFileInformation
	if err = windows.GetFileInformationByHandle(h, &info); err != nil {
		err = fmt.Errorf("reading %s: %w", attr, &os.PathError{Op: "stat", Path: path, Err: err})
	} else {
		err = secretFileAttrs(attr, path, info.FileAttributes, int64(info.FileSizeHigh)<<32|int64(info.FileSizeLow))
	}
	if err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}
