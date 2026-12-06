// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package windows

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"

	"github.com/opentofu/opentofu/internal/conn3x/modules/windows/ps"
)

var pagefileDrive = regexp.MustCompile(`^[A-Za-z]$`)

// Win32_LogicalDisk's DriveType for a local disk.
const fixedDisk = 3

// Pagefile is one drive's page file, and whether Windows manages page files
// itself. Sizes are in MB; 0 and 0 is what Windows calls system managed.
type Pagefile struct {
	Drive                    string // a letter; "" when the step only sets AutomaticManaged
	InitialSize, MaximumSize *int64
	SystemManaged            bool
	AutomaticManaged         *bool
	// RemoveOthers deletes the page file settings on every other drive.
	RemoveOthers bool
}

// Validate checks a page file step before anything reaches a host.
func (p Pagefile) Validate() error {
	sized := p.InitialSize != nil || p.MaximumSize != nil
	if p.Drive == "" {
		if sized || p.SystemManaged || p.RemoveOthers {
			return errors.New("initial_size, maximum_size, system_managed and remove_others need a drive")
		}
		if p.AutomaticManaged == nil {
			return errors.New("set drive, or automatic_managed by itself")
		}
		return nil
	}
	switch {
	case !pagefileDrive.MatchString(p.Drive):
		return fmt.Errorf("drive %q isn't a drive letter, such as \"D\"", p.Drive)
	case p.AutomaticManaged != nil && *p.AutomaticManaged:
		return errors.New("a page file on a drive needs Windows' automatic page file management off: set automatic_managed = false, or leave it unset")
	case p.SystemManaged && sized:
		return errors.New("set system_managed or the sizes, not both")
	case p.SystemManaged:
		return nil
	case p.InitialSize == nil || p.MaximumSize == nil:
		return errors.New("set both initial_size and maximum_size, or system_managed = true")
	case *p.InitialSize < 1 || *p.MaximumSize < *p.InitialSize:
		return fmt.Errorf("initial_size %d and maximum_size %d: initial_size must be at least 1 MB, and maximum_size at least initial_size", *p.InitialSize, *p.MaximumSize)
	case *p.MaximumSize > math.MaxUint32:
		return fmt.Errorf("maximum_size %d is more than %d MB", *p.MaximumSize, uint32(math.MaxUint32))
	}
	return nil
}

func (p Pagefile) drive() string { return strings.ToUpper(p.Drive) }

func (p Pagefile) sizes() (initial, maximum int64) {
	if p.SystemManaged || p.InitialSize == nil || p.MaximumSize == nil {
		return 0, 0
	}
	return *p.InitialSize, *p.MaximumSize
}

// PagefileSetting is one Win32_PageFileSetting, such as C:\pagefile.sys.
type PagefileSetting struct {
	Name        string `json:"name"`
	InitialSize int64  `json:"initial"`
	MaximumSize int64  `json:"maximum"`
}

func onDrive(name, drive string) bool {
	return len(name) >= 2 && strings.EqualFold(name[:2], drive+":")
}

// ActualPagefile is what the host has.
type ActualPagefile struct {
	AutomaticManaged bool
	Settings         []PagefileSetting
	DriveType        int64 // the step's drive's Win32_LogicalDisk DriveType; -1 when there's no such drive
}

// Others is the page file settings on drives other than the step's.
func (p Pagefile) Others(a ActualPagefile) []string {
	var out []string
	if p.Drive == "" {
		return out
	}
	for _, s := range a.Settings {
		if !onDrive(s.Name, p.drive()) {
			out = append(out, s.Name)
		}
	}
	return out
}

// ReadPagefile reads the page file settings, and what kind of drive drive is.
func ReadPagefile(ctx context.Context, r ps.Runner, drive string) (ActualPagefile, error) {
	res, err := ps.Read(ctx, r, script("read_pagefile.ps1"), map[string]any{"drive": strings.ToUpper(drive)})
	if err != nil {
		return ActualPagefile{}, err
	}
	var a struct {
		Automatic *bool             `json:"automatic"`
		Settings  []PagefileSetting `json:"settings"`
		DriveType *int64            `json:"drive_type"`
	}
	if err := json.Unmarshal(res.Value, &a); err != nil || a.Automatic == nil || a.DriveType == nil {
		return ActualPagefile{}, errors.New("reading the page file settings: the host's answer wasn't valid")
	}
	return ActualPagefile{AutomaticManaged: *a.Automatic, Settings: a.Settings, DriveType: *a.DriveType}, nil
}

// PagefileChange is what apply does.
type PagefileChange struct {
	Automatic *bool    // set AutomaticManagedPagefile to this
	Create    bool     // make drive:\pagefile.sys
	Resize    string   // the drive's setting whose sizes change, by name
	Remove    []string // settings on other drives, by name
}

// None reports whether there's nothing to change.
func (c PagefileChange) None() bool {
	return c.Automatic == nil && !c.Create && c.Resize == "" && len(c.Remove) == 0
}

// Plan decides what apply changes, or why it refuses.
func (p Pagefile) Plan(a ActualPagefile) (PagefileChange, error) {
	var c PagefileChange
	if err := p.Validate(); err != nil {
		return c, err
	}
	want := p.AutomaticManaged
	if d := p.drive(); d != "" {
		switch a.DriveType {
		case fixedDisk:
		case -1:
			return c, fmt.Errorf("drive %s: doesn't exist on this host", d)
		default:
			return c, fmt.Errorf("drive %s: isn't a fixed disk (Win32_LogicalDisk DriveType %d), so Conn3x won't put a page file on it", d, a.DriveType)
		}
		// A drive's page file needs automatic management off.
		off := false
		want = &off
		initial, maximum := p.sizes()
		var cur *PagefileSetting
		for i, s := range a.Settings {
			if onDrive(s.Name, d) {
				cur = &a.Settings[i]
				break
			}
		}
		switch {
		case cur == nil:
			c.Create = true
		case cur.InitialSize != initial || cur.MaximumSize != maximum:
			c.Resize = cur.Name
		}
		if p.RemoveOthers {
			c.Remove = p.Others(a)
		}
	}
	if want != nil && *want != a.AutomaticManaged {
		c.Automatic = want
	}
	return c, nil
}

// ApplyPagefile makes the host's page file settings what p describes, and
// reports whether it changed anything. Changes take effect at the next
// restart, which this never does.
func ApplyPagefile(ctx context.Context, r ps.Runner, p Pagefile) (bool, error) {
	a, err := ReadPagefile(ctx, r, p.Drive)
	if err != nil {
		return false, err
	}
	c, err := p.Plan(a)
	if err != nil || c.None() {
		return false, err
	}
	initial, maximum := p.sizes()
	args := map[string]any{"drive": p.drive(), "automatic": nil, "create": c.Create, "resize": c.Resize, "initial": initial, "maximum": maximum, "remove": append([]string{}, c.Remove...)}
	if c.Automatic != nil {
		args["automatic"] = *c.Automatic
	}
	if _, err := ps.Apply(ctx, r, script("apply_pagefile.ps1"), args, 2*time.Minute); err != nil {
		return true, err
	}
	if a, err = ReadPagefile(ctx, r, p.Drive); err != nil {
		return true, err
	}
	if c, err = p.Plan(a); err != nil {
		return true, err
	}
	if !c.None() {
		return true, errors.New("the page file settings aren't as configured after the change")
	}
	return true, nil
}
