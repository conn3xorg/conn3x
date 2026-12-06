// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package windows

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func i64(n int64) *int64 { return &n }

// pagefileAnswer is read_pagefile.ps1's answer: automatic management, the
// settings, and the step's drive's type.
func pagefileAnswer(automatic bool, driveType int64, settings ...PagefileSetting) map[string]any {
	if settings == nil {
		settings = []PagefileSetting{}
	}
	return ok(map[string]any{"automatic": automatic, "settings": settings, "drive_type": driveType})
}

var dSized = Pagefile{Drive: "d", InitialSize: i64(4096), MaximumSize: i64(8192)}

func TestReadPagefile(t *testing.T) {
	const answer = `{"automatic":false,"drive_type":3,"settings":[{"name":"C:\\pagefile.sys","initial":0,"maximum":0},{"name":"d:\\pagefile.sys","initial":4096,"maximum":8192}]}`
	var v map[string]any
	if err := json.Unmarshal([]byte(answer), &v); err != nil {
		t.Fatal(err)
	}
	f := &fake{answers: []map[string]any{ok(v)}}
	a, err := ReadPagefile(context.Background(), f, "d")
	want := ActualPagefile{DriveType: 3, Settings: []PagefileSetting{{`C:\pagefile.sys`, 0, 0}, {`d:\pagefile.sys`, 4096, 8192}}}
	if err != nil || !reflect.DeepEqual(a, want) || args(f, 0)["drive"] != "D" {
		t.Errorf("%+v %v, sent %v", a, err, f.sent)
	}
	// No settings at all, as with automatic management on.
	f = &fake{answers: []map[string]any{ok(map[string]any{"automatic": true, "settings": []any{}, "drive_type": -1})}}
	if a, err := ReadPagefile(context.Background(), f, ""); err != nil || !a.AutomaticManaged || len(a.Settings) != 0 || a.DriveType != -1 {
		t.Errorf("%+v %v", a, err)
	}
	for _, bad := range []any{map[string]any{"settings": []any{}, "drive_type": 3}, map[string]any{"automatic": true}, "x"} {
		if _, err := ReadPagefile(context.Background(), &fake{answers: []map[string]any{ok(bad)}}, "D"); err == nil || !strings.Contains(err.Error(), "wasn't valid") {
			t.Errorf("%v: %v", bad, err)
		}
	}
}

func TestPagefileValidate(t *testing.T) {
	on, off := true, false
	for _, p := range []Pagefile{
		dSized,
		{Drive: "C", SystemManaged: true},
		{Drive: "E", SystemManaged: true, AutomaticManaged: &off, RemoveOthers: true},
		{AutomaticManaged: &on},
		{AutomaticManaged: &off},
		{Drive: "D", InitialSize: i64(1), MaximumSize: i64(1)},
	} {
		if err := p.Validate(); err != nil {
			t.Errorf("%+v: %v", p, err)
		}
	}
	for want, p := range map[string]Pagefile{
		"need a drive":                {InitialSize: i64(1), MaximumSize: i64(2)},
		"need a drive ":               {RemoveOthers: true, AutomaticManaged: &off},
		"automatic_managed by itself": {},
		"isn't a drive letter":        {Drive: "DD", SystemManaged: true},
		"isn't a drive letter ":       {Drive: "1", SystemManaged: true},
		"automatic page file":         {Drive: "D", SystemManaged: true, AutomaticManaged: &on},
		"not both":                    {Drive: "D", SystemManaged: true, InitialSize: i64(1)},
		"set both":                    {Drive: "D", InitialSize: i64(1)},
		"set both ":                   {Drive: "D"},
		"at least 1 MB":               {Drive: "D", InitialSize: i64(0), MaximumSize: i64(0)},
		"at least initial_size":       {Drive: "D", InitialSize: i64(8192), MaximumSize: i64(4096)},
		"is more than 4294967295 MB":  {Drive: "D", InitialSize: i64(1), MaximumSize: i64(1 << 32)},
	} {
		if err := p.Validate(); err == nil || !strings.Contains(err.Error(), strings.TrimSpace(want)) {
			t.Errorf("%+v: %v, want %q", p, err, want)
		}
	}
}

func TestPagefilePlan(t *testing.T) {
	on, off := true, false
	c0 := PagefileSetting{`C:\pagefile.sys`, 0, 0}
	d := PagefileSetting{`D:\pagefile.sys`, 4096, 8192}
	e := PagefileSetting{`E:\pagefile.sys`, 1024, 1024}
	for name, c := range map[string]struct {
		p    Pagefile
		a    ActualPagefile
		want PagefileChange
	}{
		"in sync":            {dSized, ActualPagefile{DriveType: 3, Settings: []PagefileSetting{c0, d}}, PagefileChange{}},
		"name in lower case": {dSized, ActualPagefile{DriveType: 3, Settings: []PagefileSetting{{`d:\pagefile.sys`, 4096, 8192}}}, PagefileChange{}},
		"automatic on":       {dSized, ActualPagefile{AutomaticManaged: true, DriveType: 3}, PagefileChange{Automatic: &off, Create: true}},
		"new on the drive":   {dSized, ActualPagefile{DriveType: 3, Settings: []PagefileSetting{c0}}, PagefileChange{Create: true}},
		"resize":             {dSized, ActualPagefile{DriveType: 3, Settings: []PagefileSetting{{`D:\pagefile.sys`, 2048, 8192}}}, PagefileChange{Resize: `D:\pagefile.sys`}},
		"another path":       {dSized, ActualPagefile{DriveType: 3, Settings: []PagefileSetting{{`D:\swap\pagefile.sys`, 1, 1}}}, PagefileChange{Resize: `D:\swap\pagefile.sys`}},
		"to system managed":  {Pagefile{Drive: "D", SystemManaged: true}, ActualPagefile{DriveType: 3, Settings: []PagefileSetting{d}}, PagefileChange{Resize: `D:\pagefile.sys`}},
		"system managed":     {Pagefile{Drive: "C", SystemManaged: true}, ActualPagefile{DriveType: 3, Settings: []PagefileSetting{c0}}, PagefileChange{}},
		// Others are left unless remove_others says otherwise.
		"others kept":    {dSized, ActualPagefile{DriveType: 3, Settings: []PagefileSetting{c0, d, e}}, PagefileChange{}},
		"others removed": {Pagefile{Drive: "D", InitialSize: i64(4096), MaximumSize: i64(8192), RemoveOthers: true}, ActualPagefile{DriveType: 3, Settings: []PagefileSetting{c0, d, e}}, PagefileChange{Remove: []string{c0.Name, e.Name}}},
		"none to remove": {Pagefile{Drive: "D", InitialSize: i64(4096), MaximumSize: i64(8192), RemoveOthers: true}, ActualPagefile{DriveType: 3, Settings: []PagefileSetting{d}}, PagefileChange{}},
		// Automatic management by itself: no drive is looked at.
		"automatic back on": {Pagefile{AutomaticManaged: &on}, ActualPagefile{DriveType: -1, Settings: []PagefileSetting{c0}}, PagefileChange{Automatic: &on}},
		"automatic is on":   {Pagefile{AutomaticManaged: &on}, ActualPagefile{AutomaticManaged: true, DriveType: -1}, PagefileChange{}},
	} {
		got, err := c.p.Plan(c.a)
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %+v %v, want %+v", name, got, err, c.want)
		}
		if got.None() != reflect.DeepEqual(c.want, PagefileChange{}) {
			t.Errorf("%s: None() is %v", name, got.None())
		}
	}
}

// A drive that isn't there or isn't a fixed disk is refused, and so is a
// step that doesn't validate: Plan says why, and ApplyPagefile runs only
// the read.
func TestPagefileRefusals(t *testing.T) {
	on := true
	for name, c := range map[string]struct {
		p         Pagefile
		driveType int64
		want      string
	}{
		"no such drive": {dSized, -1, "drive D: doesn't exist on this host"},
		"removable":     {dSized, 2, "drive D: isn't a fixed disk (Win32_LogicalDisk DriveType 2)"},
		"network":       {dSized, 4, "isn't a fixed disk (Win32_LogicalDisk DriveType 4)"},
		"cd":            {dSized, 5, "isn't a fixed disk"},
		"ram disk":      {dSized, 6, "isn't a fixed disk"},
		"invalid":       {Pagefile{Drive: "D", SystemManaged: true, AutomaticManaged: &on}, 3, "automatic page file management off"},
	} {
		a := ActualPagefile{DriveType: c.driveType}
		if _, err := c.p.Plan(a); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: plan %v, want %q", name, err, c.want)
		}
		f := &fake{answers: []map[string]any{pagefileAnswer(false, c.driveType)}}
		changed, err := ApplyPagefile(context.Background(), f, c.p)
		if err == nil || !strings.Contains(err.Error(), c.want) || changed || len(f.sent) != 1 {
			t.Errorf("%s: apply %v changed %v, %d runs", name, err, changed, len(f.sent))
		}
	}
}

func TestApplyPagefile(t *testing.T) {
	ctx := context.Background()
	c0 := PagefileSetting{`C:\pagefile.sys`, 0, 0}
	d := PagefileSetting{`D:\pagefile.sys`, 4096, 8192}
	// Automatic on and no page file on D: turn it off, create, read back.
	f := &fake{answers: []map[string]any{pagefileAnswer(true, 3), ok(nil), pagefileAnswer(false, 3, d)}}
	changed, err := ApplyPagefile(ctx, f, dSized)
	if err != nil || !changed || len(f.sent) != 3 {
		t.Fatalf("%v changed %v, sent %v", err, changed, f.sent)
	}
	got := args(f, 1)
	if got["drive"] != "D" || got["automatic"] != false || got["create"] != true || got["resize"] != "" || got["initial"] != float64(4096) || got["maximum"] != float64(8192) || len(got["remove"].([]any)) != 0 {
		t.Errorf("apply sent %v", got)
	}
	// The runner's case: D: holds a system-managed page file and C: gets a
	// new one. Without remove_others, nothing names D: for removal.
	cSized := Pagefile{Drive: "C", InitialSize: i64(2048), MaximumSize: i64(4096)}
	d0 := PagefileSetting{`D:\pagefile.sys`, 0, 0}
	f = &fake{answers: []map[string]any{pagefileAnswer(false, 3, d0), ok(nil), pagefileAnswer(false, 3, d0, PagefileSetting{`C:\pagefile.sys`, 2048, 4096})}}
	if _, err := ApplyPagefile(ctx, f, cSized); err != nil {
		t.Fatal(err)
	}
	if got := args(f, 1); got["drive"] != "C" || got["create"] != true || got["resize"] != "" || len(got["remove"].([]any)) != 0 {
		t.Errorf("C: beside D: sent %v", got)
	}
	// In sync: only the read.
	f = &fake{answers: []map[string]any{pagefileAnswer(false, 3, c0, d)}}
	if changed, err := ApplyPagefile(ctx, f, dSized); err != nil || changed || len(f.sent) != 1 {
		t.Errorf("in sync: %v changed %v, %d runs", err, changed, len(f.sent))
	}
	// remove_others sends the other drives' settings by name, and keeps D's.
	p := dSized
	p.RemoveOthers = true
	f = &fake{answers: []map[string]any{pagefileAnswer(false, 3, c0, d), ok(nil), pagefileAnswer(false, 3, d)}}
	if _, err := ApplyPagefile(ctx, f, p); err != nil {
		t.Fatal(err)
	}
	if got := args(f, 1); got["automatic"] != nil || got["create"] != false || !reflect.DeepEqual(got["remove"], []any{c0.Name}) {
		t.Errorf("remove_others sent %v", got)
	}
	// System managed is 0 and 0.
	f = &fake{answers: []map[string]any{pagefileAnswer(false, 3, d), ok(nil), pagefileAnswer(false, 3, PagefileSetting{d.Name, 0, 0})}}
	if _, err := ApplyPagefile(ctx, f, Pagefile{Drive: "D", SystemManaged: true}); err != nil {
		t.Fatal(err)
	}
	if got := args(f, 1); got["resize"] != d.Name || got["initial"] != float64(0) || got["maximum"] != float64(0) {
		t.Errorf("system managed sent %v", got)
	}
	// A change that doesn't stick is an error.
	f = &fake{answers: []map[string]any{pagefileAnswer(false, 3), ok(nil), pagefileAnswer(false, 3)}}
	if _, err := ApplyPagefile(ctx, f, dSized); err == nil || !strings.Contains(err.Error(), "aren't as configured") {
		t.Errorf("a change that didn't stick: %v", err)
	}
}

// The step's own setting, and automatic management, are written before
// remove_others deletes anything, so a failure partway never leaves the
// host with no page file configured.
func TestApplyPagefileRemovesLast(t *testing.T) {
	body := script("apply_pagefile.ps1").Body
	remove := strings.Index(body, "Remove-CimInstance")
	if remove < 0 {
		t.Fatal("no Remove-CimInstance in apply_pagefile.ps1")
	}
	for _, before := range []string{"AutomaticManagedPagefile", "New-CimInstance", "$A.resize"} {
		if i := strings.Index(body, before); i < 0 || i > remove {
			t.Errorf("%s comes after Remove-CimInstance in apply_pagefile.ps1", before)
		}
	}
	if strings.Count(body, "Remove-CimInstance") != 1 {
		t.Error("apply_pagefile.ps1 removes in more than one place")
	}
}
