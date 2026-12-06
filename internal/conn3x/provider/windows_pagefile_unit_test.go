// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"strings"
	"sync"
	"testing"

	"github.com/zclconf/go-cty/cty"
)

// pf is one page file setting in read_pagefile.ps1's answer.
func pf(name string, initial, maximum int) map[string]any {
	return map[string]any{"name": name, "initial": initial, "maximum": maximum}
}

func winPagefileAnswer(automatic bool, driveType int, settings ...map[string]any) map[string]any {
	s := []any{}
	for _, x := range settings {
		s = append(s, x)
	}
	return map[string]any{"automatic": automatic, "drive_type": driveType, "settings": s}
}

// winPagefileHost answers read_pagefile.ps1 from set's list in order,
// repeating the last.
func winPagefileHost(t *testing.T) (*winFakeHost, func(...map[string]any)) {
	h := newWinFakeHost(t)
	var mu sync.Mutex
	var answers []map[string]any
	h.onFunc("read_pagefile.ps1", func(map[string]any) (any, string) {
		mu.Lock()
		defer mu.Unlock()
		a := answers[0]
		if len(answers) > 1 {
			answers = answers[1:]
		}
		return a, ""
	})
	h.on("apply_pagefile.ps1", nil)
	return h, func(a ...map[string]any) { mu.Lock(); answers = a; mu.Unlock() }
}

func TestWinPagefileLifecycle(t *testing.T) {
	const typ = "conn3x_windows_pagefile"
	h, set := winPagefileHost(t)
	cfg := h.step(typ, map[string]cty.Value{"drive": cty.StringVal("C"), "initial_size": cty.NumberIntVal(4096), "maximum_size": cty.NumberIntVal(8192)})

	// Automatic management on: apply turns it off and makes C's.
	set(winPagefileAnswer(true, 3), winPagefileAnswer(false, 3, pf(`C:\pagefile.sys`, 4096, 8192)))
	if p := h.plan(typ, cty.NullVal(cfg.Type()), cfg).PlannedState; p.GetAttr("restart_needed").IsKnown() {
		t.Errorf("a new step's restart_needed was planned as %#v", p.GetAttr("restart_needed"))
	}
	state := h.create(typ, cfg)
	if !winSynced(t, state) || !state.GetAttr("restart_needed").True() {
		t.Errorf("state %#v", state)
	}
	sent := h.sent("apply_pagefile.ps1")
	if len(sent) != 1 || sent[0]["automatic"] != false || sent[0]["create"] != true || sent[0]["drive"] != "C" {
		t.Fatalf("apply sent %v", sent)
	}

	// A clean plan keeps restart_needed: the change still waits for a restart.
	if p := h.plan(typ, state, cfg).PlannedState; !p.GetAttr("in_sync").True() || !p.GetAttr("restart_needed").True() {
		t.Errorf("a clean plan: %#v", p)
	}
	// Drift: resized by hand.
	set(winPagefileAnswer(false, 3, pf(`C:\pagefile.sys`, 1024, 1024)))
	r := h.read(typ, state)
	if r.Diagnostics.HasErrors() || winSynced(t, r.NewState) {
		t.Fatalf("drift: %v %#v", r.Diagnostics.Err(), r.NewState)
	}
	if p := h.plan(typ, r.NewState, cfg).PlannedState; p.GetAttr("in_sync").IsKnown() || p.GetAttr("restart_needed").IsKnown() {
		t.Errorf("a plan after drift: %#v", p)
	}
	set(winPagefileAnswer(false, 3, pf(`C:\pagefile.sys`, 1024, 1024)), winPagefileAnswer(false, 3, pf(`C:\pagefile.sys`, 4096, 8192)))
	if a := h.update(typ, r.NewState, cfg); a.Diagnostics.HasErrors() || !winSynced(t, a.NewState) || !a.NewState.GetAttr("restart_needed").True() {
		t.Fatalf("resize: %v %#v", a.Diagnostics.Err(), a.NewState)
	}
	if s := h.sent("apply_pagefile.ps1"); s[len(s)-1]["resize"] != `C:\pagefile.sys` || s[len(s)-1]["create"] != false || s[len(s)-1]["automatic"] != nil {
		t.Errorf("resize sent %v", s[len(s)-1])
	}

	// Removing the step leaves the page files: nothing runs.
	n := len(h.sent("apply_pagefile.ps1"))
	if r := h.destroy(typ, state); r.Diagnostics.HasErrors() || len(h.sent("apply_pagefile.ps1")) != n {
		t.Errorf("destroy: %v, applies %d", r.Diagnostics.Err(), len(h.sent("apply_pagefile.ps1")))
	}

	// A drive that isn't there, or isn't a fixed disk, is refused before
	// anything is written.
	for driveType, want := range map[int]string{-1: "drive C: doesn't exist", 2: "isn't a fixed disk (Win32_LogicalDisk DriveType 2)"} {
		set(winPagefileAnswer(false, driveType))
		if r := h.read(typ, state); winSynced(t, r.NewState) {
			t.Errorf("drive type %d read as in sync", driveType)
		}
		winSysErr(t, winSysApply(h, typ, cfg), want)
		if len(h.sent("apply_pagefile.ps1")) != n {
			t.Errorf("drive type %d: apply ran", driveType)
		}
	}
	for name, attrs := range map[string]map[string]cty.Value{
		"automatic with a drive": {"drive": cty.StringVal("D"), "system_managed": cty.True, "automatic_managed": cty.True},
		"one size":               {"drive": cty.StringVal("D"), "initial_size": cty.NumberIntVal(1)},
		"nothing":                {},
	} {
		if d := resourceTypes[typ].validate(h.step(typ, attrs)); !d.HasErrors() {
			t.Errorf("%s passed validation", name)
		}
	}
}

// remove_others is off by default. Set, the refresh names each page file
// apply would delete, and apply sends exactly those.
func TestWinPagefileRemoveOthers(t *testing.T) {
	const typ = "conn3x_windows_pagefile"
	h, set := winPagefileHost(t)
	others := winPagefileAnswer(false, 3, pf(`C:\pagefile.sys`, 0, 0), pf(`D:\pagefile.sys`, 4096, 8192), pf(`E:\pagefile.sys`, 1024, 1024))
	set(others)
	attrs := map[string]cty.Value{"drive": cty.StringVal("D"), "initial_size": cty.NumberIntVal(4096), "maximum_size": cty.NumberIntVal(8192)}

	// Off: the others are left, and the step is in sync with nothing to do.
	state := h.create(typ, h.step(typ, attrs))
	if !winSynced(t, state) || len(h.sent("apply_pagefile.ps1")) != 0 || state.GetAttr("restart_needed").True() {
		t.Errorf("without remove_others: %#v, applies %v", state, h.sent("apply_pagefile.ps1"))
	}
	if r := h.read(typ, state); !winSynced(t, r.NewState) || len(r.Diagnostics) != 0 {
		t.Errorf("without remove_others, the refresh: %v %#v", r.Diagnostics.ErrWithWarnings(), r.NewState)
	}

	// On: out of sync, with a warning naming each page file to go.
	attrs["remove_others"] = cty.True
	cfg := h.step(typ, attrs)
	vals := state.AsValueMap()
	vals["remove_others"] = cty.True
	r := h.read(typ, cty.ObjectVal(vals))
	if winSynced(t, r.NewState) {
		t.Error("other page files read as in sync with remove_others")
	}
	if w := r.Diagnostics.ErrWithWarnings(); w == nil || !strings.Contains(w.Error(), `remove_others is set, so apply deletes the page file settings C:\pagefile.sys, E:\pagefile.sys`) {
		t.Errorf("the refresh didn't name what remove_others deletes: %v", w)
	}
	set(others, winPagefileAnswer(false, 3, pf(`D:\pagefile.sys`, 4096, 8192)))
	a := h.update(typ, r.NewState, cfg)
	if a.Diagnostics.HasErrors() || !winSynced(t, a.NewState) || !a.NewState.GetAttr("restart_needed").True() {
		t.Fatalf("remove_others apply: %v %#v", a.Diagnostics.Err(), a.NewState)
	}
	s := h.sent("apply_pagefile.ps1")
	if rm, _ := s[len(s)-1]["remove"].([]any); len(s) != 1 || len(rm) != 2 || rm[0] != `C:\pagefile.sys` || rm[1] != `E:\pagefile.sys` || s[len(s)-1]["create"] != false {
		t.Errorf("remove_others sent %v", s)
	}
}

// automatic_managed by itself turns Windows' management back on.
func TestWinPagefileAutomaticOnly(t *testing.T) {
	const typ = "conn3x_windows_pagefile"
	h, set := winPagefileHost(t)
	set(winPagefileAnswer(false, -1, pf(`C:\pagefile.sys`, 4096, 8192)), winPagefileAnswer(true, -1))
	state := h.create(typ, h.step(typ, map[string]cty.Value{"automatic_managed": cty.True}))
	if s := h.sent("apply_pagefile.ps1"); !winSynced(t, state) || len(s) != 1 || s[0]["automatic"] != true || s[0]["drive"] != "" || len(s[0]["remove"].([]any)) != 0 {
		t.Errorf("state %#v, sent %v", state, s)
	}
}
