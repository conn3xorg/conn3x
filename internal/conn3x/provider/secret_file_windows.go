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
	// The share mode is os.Open's, so a file another program has open for
	// writing can still be read. A path over 260 characters needs nothing
	// more: Foothills read a 414-character one on Windows 11.
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", attr, &os.PathError{Op: "open", Path: path, Err: err})
	}
	// A pipe or a device, such as CON, could block a read; only a file on
	// disk will do, and only it has the information below.
	disk := false
	if t, terr := windows.GetFileType(h); terr == nil {
		disk = t == windows.FILE_TYPE_DISK
	}
	var info windows.ByHandleFileInformation
	if !disk {
		err = secretFileAttrs(attr, path, false, 0, 0)
	} else if ierr := windows.GetFileInformationByHandle(h, &info); ierr != nil {
		err = fmt.Errorf("reading %s: %w", attr, &os.PathError{Op: "stat", Path: path, Err: ierr})
	} else {
		err = secretFileAttrs(attr, path, true, info.FileAttributes, int64(info.FileSizeHigh)<<32|int64(info.FileSizeLow))
	}
	if err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}
