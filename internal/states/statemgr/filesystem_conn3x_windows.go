// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build windows

package statemgr

// O_EXCL maps to CREATE_NEW, which fails on any existing entry, a link
// included, so Windows needs no extra flag.
const conn3xNoFollow = 0

// Windows has no directory fsync; MoveFileEx is called with
// MOVEFILE_WRITE_THROUGH by replacefile.
func conn3xSyncDir(string) {}
