// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/conn3x/modules"
	"github.com/opentofu/opentofu/internal/conn3x/modules/file"
	"github.com/opentofu/opentofu/internal/providers"
)

// RollbackTypes are the steps whose backup copy conn3x rollback puts back:
// the ones with backup = true. A template step is a conn3x_file.
var RollbackTypes = []string{"conn3x_file", "conn3x_line", "conn3x_block", "conn3x_ini", "conn3x_replace"}

// editKinds are the edit steps in RollbackTypes.
var editKinds = map[string]editKind{"conn3x_line": lineKind, "conn3x_block": blockKind, "conn3x_ini": iniKind, "conn3x_replace": replaceKind}

// ErrChangedSinceApply is a file that no longer matches what the step's
// last apply left, so putting the copy back would lose that change too.
var ErrChangedSinceApply = errors.New("changed since the apply that made the copy")

// RolledBack says what a rollback did.
type RolledBack struct {
	Path   string // the file put back
	Backup string // the copy it came from
	Saved  string // a copy of the file as it was just before, or ""
}

// Rollback puts the copy a step's backup made back over its file, with
// the copy's mode and owner, through the write an apply uses. It refuses
// a step with no backup_file, and one whose file has changed since the
// apply, unless force. The file as it was is copied beside itself first,
// so force loses nothing.
//
// version and attrs are the step's schema version and attributes as state
// holds them.
func Rollback(ctx context.Context, typeName string, version uint64, attrs []byte, force bool) (RolledBack, error) {
	if !slices.Contains(RollbackTypes, typeName) {
		return RolledBack{}, fmt.Errorf("rollback puts back a file, template, line, block, ini or replace step's backup, and this is a %s", typeName)
	}
	pi, _ := New()
	p := pi.(*Provider)
	defer func() { _ = p.Close(ctx) }()
	up := p.UpgradeResourceState(ctx, providers.UpgradeResourceStateRequest{TypeName: typeName, Version: int64(version), RawStateJSON: attrs})
	if err := up.Diagnostics.Err(); err != nil {
		return RolledBack{}, fmt.Errorf("reading the step from state: %w", err)
	}
	state := up.UpgradedState
	b := state.GetAttr("backup_file")
	if !known(b) {
		return RolledBack{}, errors.New("the step has no backup_file: it has no backup = true, or no apply with backup on has changed the file yet")
	}
	if typeName == "conn3x_file" && !force {
		// State holds the content's hash, and this is the read a refresh,
		// and so drift, compares it with.
		read := p.ReadResource(ctx, providers.ReadResourceRequest{TypeName: typeName, PriorState: state})
		if err := read.Diagnostics.Err(); err != nil {
			return RolledBack{}, err
		}
		if !read.NewState.RawEquals(state) {
			return RolledBack{}, ErrChangedSinceApply
		}
	}
	return putBack(ctx, typeName, state, b.AsString(), force)
}

// putBack copies backup over the step's file. An edit step's state holds
// no hash of the file, so unless force, the file has to be what the step's
// edit makes of the copy: anything else, a hand edit or another step's
// edit since, would be lost with it.
func putBack(ctx context.Context, typeName string, state cty.Value, backup string, force bool) (RolledBack, error) {
	h, err := dialForApply(ctx, state.GetAttr("ssh"))
	if err != nil {
		return RolledBack{}, err
	}
	path := state.GetAttr("path").AsString()
	// An edit step writes, and so copied, the file a link leads to.
	target := path
	if typeName != "conn3x_file" {
		if target, err = editTarget(ctx, h, path); err != nil {
			return RolledBack{}, err
		}
	}
	defer lockHost(h, "edit\x00"+target)()
	var routes []modules.Route
	if target != path {
		routes = append(routes, modules.Follow(path))
	}
	copied, err := file.Read(ctx, h, backup, routes...)
	if err != nil {
		return RolledBack{}, fmt.Errorf("reading the copy %s: %w", backup, err)
	}
	if !copied.Exists {
		return RolledBack{}, fmt.Errorf("the copy %s is gone", backup)
	}
	if k, ok := editKinds[typeName]; ok && !force {
		current, err := file.Read(ctx, h, target, routes...)
		if err != nil {
			return RolledBack{}, err
		}
		edited, err := k.edit(state)(copied.Content)
		if err != nil || file.NeedsChange(wanted(state, copied, edited), current) {
			return RolledBack{}, ErrChangedSinceApply
		}
	}
	d := file.Desired{Path: target, Source: backup, Mode: copied.Mode, Owner: copied.Owner, Group: copied.Group, Backup: true}
	saved, err := file.ApplyBackup(ctx, h, d, routes...)
	if err != nil {
		return RolledBack{}, fmt.Errorf("writing %s: %w", target, err)
	}
	return RolledBack{Path: target, Backup: backup, Saved: saved}, nil
}
