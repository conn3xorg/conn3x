// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package windows

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/opentofu/opentofu/internal/conn3x/modules/windows/ps"
)

var (
	kbID = regexp.MustCompile(`^KB[0-9]{6,8}$`)
	// What a DISM package name is made of, such as
	// Package_for_KB5034439~31bf3856ad364e35~amd64~~20348.2227.1.6.
	dismPackageName = regexp.MustCompile(`^[A-Za-z0-9_.~-]{1,255}$`)
)

// Hotfix is a Windows update from an .msu file, found by its KB number.
// Present needs SHA256 and one of Source, a file already on the host, or URL.
type Hotfix struct {
	KB        string
	Absent    bool
	Source    string
	URL       string
	SHA256    string
	AllowHTTP bool // url may be, or redirect to, plain http
	MaxSizeMB int  // largest download; 0 is DefaultMaxSizeMB
}

// Validate checks a hotfix before anything reaches a host.
func (h Hotfix) Validate() error {
	if !kbID.MatchString(h.KB) {
		return fmt.Errorf("kb %q must be KB and its 6 to 8 digits, such as KB5034439", h.KB)
	}
	if h.Absent {
		return nil
	}
	if (h.Source == "") == (h.URL == "") {
		return errors.New("set exactly one of source and url")
	}
	if h.Source != "" {
		if _, err := CleanLocalPath("source", h.Source); err != nil {
			return err
		}
	}
	if h.URL != "" {
		if err := validDownloadURL(h.URL, h.AllowHTTP); err != nil {
			return err
		}
	}
	if h.MaxSizeMB < 0 || h.MaxSizeMB > 1<<20 {
		return errors.New("max_size_mb must be from 0 to 1048576")
	}
	if !sha256Hex.MatchString(strings.ToLower(h.SHA256)) {
		return errors.New("sha256 must be the .msu's SHA-256, as 64 hex characters")
	}
	return nil
}

// HotfixState is what a host says about a KB.
type HotfixState struct {
	Installed bool     // listed by Win32_QuickFixEngineering, or as an installed DISM package
	Pending   bool     // a DISM package for it waits for a reboot
	Packages  []string // the DISM packages named for it, installed or pending
}

// hasKB reports whether name names kb: the number whole, not the start of a
// longer one, so KB123456 isn't found in KB1234567. ASCII case is ignored.
func hasKB(name, kb string) bool {
	for i := 0; i+len(kb) <= len(name); i++ {
		if !asciiFold(name[i:i+len(kb)], strings.ToLower(kb)) {
			continue
		}
		before := i == 0 || !isAlnum(name[i-1])
		after := i+len(kb) == len(name) || name[i+len(kb)] < '0' || name[i+len(kb)] > '9'
		if before && after {
			return true
		}
	}
	return false
}

func isAlnum(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
}

// hotfixState reads the host's answer for kb: the hotfix IDs Windows lists,
// and the DISM packages whose names hold kb's text, matched here exactly.
func hotfixState(kb string, raw json.RawMessage) (HotfixState, error) {
	var a struct {
		Hotfixes []string `json:"hotfixes"`
		Packages []struct {
			Name  string `json:"name"`
			State string `json:"state"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return HotfixState{}, fmt.Errorf("reading %s: the host's answer wasn't valid", kb)
	}
	var s HotfixState
	for _, id := range a.Hotfixes {
		if strings.EqualFold(strings.TrimSpace(id), kb) {
			s.Installed = true
		}
	}
	for _, p := range a.Packages {
		if !hasKB(p.Name, kb) || !dismPackageName.MatchString(p.Name) {
			continue
		}
		switch p.State {
		case "Installed":
			s.Installed = true
		case "InstallPending":
			s.Installed, s.Pending = true, true
		default:
			continue
		}
		s.Packages = append(s.Packages, p.Name)
	}
	return s, nil
}

// ReadHotfix reports whether kb is installed. It asks both
// Win32_QuickFixEngineering, which Get-HotFix reads, and DISM's package
// list, which has updates the other doesn't.
func ReadHotfix(ctx context.Context, r ps.Runner, kb string) (HotfixState, error) {
	if !kbID.MatchString(kb) {
		return HotfixState{}, fmt.Errorf("kb %q must be KB and its 6 to 8 digits", kb)
	}
	res, err := ps.Read(ctx, r, script("read_hotfix.ps1"), map[string]any{"kb": kb})
	if err != nil {
		return HotfixState{}, err
	}
	return hotfixState(kb, res.Value)
}

// ApplyHotfix installs or removes a hotfix and reports whether Windows wants
// a reboot for it. It never reboots; a reboot it needs is recorded where
// windows_reboot finds it.
func ApplyHotfix(ctx context.Context, r ps.Runner, h Hotfix, timeout time.Duration) (restart bool, err error) {
	if err := h.Validate(); err != nil {
		return false, err
	}
	args := map[string]any{"present": !h.Absent, "kb": h.KB, "wait_ms": installerWait(timeout).Milliseconds()}
	if h.Absent {
		s, err := ReadHotfix(ctx, r, h.KB)
		if err != nil || !s.Installed {
			return false, err
		}
		if len(s.Packages) == 0 {
			return false, fmt.Errorf("%s is installed, but no DISM package is named for it, so Conn3x can't remove it; a cumulative update is listed as Package_for_RollupFix", h.KB)
		}
		args["packages"] = s.Packages
	} else {
		maxMB := h.MaxSizeMB
		if maxMB == 0 {
			maxMB = DefaultMaxSizeMB
		}
		args["source"], args["url"], args["sha256"], args["allow_http"], args["max_bytes"] = h.Source, h.URL, strings.ToLower(h.SHA256), h.AllowHTTP, int64(maxMB)<<20
	}
	res, err := ps.Apply(ctx, r, script("apply_hotfix.ps1"), args, timeout)
	if err != nil {
		return false, err
	}
	var a struct {
		Restart bool `json:"restart"`
	}
	if err := json.Unmarshal(res.Value, &a); err != nil {
		return false, fmt.Errorf("reading the result for %s: %w", h.KB, err)
	}
	return a.Restart, nil
}
