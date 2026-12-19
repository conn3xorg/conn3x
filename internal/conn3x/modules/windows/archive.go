// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package windows

import (
	"context"
	"errors"
	"time"

	"github.com/opentofu/opentofu/internal/conn3x/modules/windows/ps"
)

// Archive is a zip on the host, Src, unpacked into Dest unless Creates
// exists. The entries are checked on the host, by apply_archive.ps1, since
// only the host can read the zip.
type Archive struct {
	Src, Dest, Creates string
	MaxSizeMB          int // most it may unpack to; 0 is DefaultArchiveMaxSizeMB
	MaxEntries         int // most entries it may hold; 0 is DefaultArchiveMaxEntries
}

// The caps on what one zip may unpack, against a zip bomb.
const (
	DefaultArchiveMaxSizeMB  = 4096
	DefaultArchiveMaxEntries = 100000
)

// Validate checks an archive before anything reaches a host.
func (a Archive) Validate() error {
	for _, p := range [][2]string{{"src", a.Src}, {"dest", a.Dest}, {"creates", a.Creates}} {
		if _, err := CleanLocalPath(p[0], p[1]); err != nil {
			return err
		}
	}
	if d, _ := CleanLocalPath("dest", a.Dest); len(d) <= 3 {
		return errors.New("dest must be a folder, not the root of a drive")
	}
	if a.MaxSizeMB < 0 || a.MaxEntries < 0 {
		return errors.New("max_size_mb and max_entries must be positive")
	}
	return nil
}

// ArchiveInSync reports whether Creates exists.
func ArchiveInSync(ctx context.Context, r ps.Runner, a Archive) (bool, error) {
	st, err := ReadPath(ctx, r, a.Creates, nil, false)
	if err != nil {
		return false, err
	}
	return st.Kind != "missing", nil
}

// ApplyArchive unpacks Src into Dest. Every entry is checked before anything
// is written, and nothing is written through a link.
func ApplyArchive(ctx context.Context, r ps.Runner, a Archive, timeout time.Duration) error {
	if err := a.Validate(); err != nil {
		return err
	}
	maxMB, maxEntries := a.MaxSizeMB, a.MaxEntries
	if maxMB == 0 {
		maxMB = DefaultArchiveMaxSizeMB
	}
	if maxEntries == 0 {
		maxEntries = DefaultArchiveMaxEntries
	}
	src, _ := CleanLocalPath("src", a.Src)
	dest, _ := CleanLocalPath("dest", a.Dest)
	_, err := ps.Apply(ctx, r, script("apply_archive.ps1"), map[string]any{
		"src": src, "dest": dest, "max_bytes": int64(maxMB) << 20, "max_entries": maxEntries,
	}, timeout)
	return err
}
