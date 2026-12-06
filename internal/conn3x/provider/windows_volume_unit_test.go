// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"sync"
	"testing"

	"github.com/zclconf/go-cty/cty"
)

const winVolPart = "{11111111-2222-3333-4444-555555555555}"

func winVolumeDisk(style string, offline bool, parts int) map[string]any {
	return map[string]any{"number": 1, "unique_id": "DATA1", "friendly_name": "Msft Virtual Disk", "partition_style": style, "is_offline": offline, "partitions": parts}
}

// winVolumeRaw is read_volume.ps1's answer for a new disk: offline and RAW.
func winVolumeRaw() map[string]any {
	return map[string]any{"found": 1, "disk": winVolumeDisk("RAW", true, 0), "partitions": []any{},
		"letter": map[string]any{"used": false, "disk": -1, "partition": -1}, "page_files": []any{`C:\pagefile.sys`}}
}

// winVolumeAnswer is the disk formatted with one NTFS partition at letter.
func winVolumeAnswer(letter, label string) map[string]any {
	return map[string]any{"found": 1, "disk": winVolumeDisk("GPT", false, 2),
		"partitions": []any{
			map[string]any{"number": 1, "gpt_type": "{e3c9e316-0b5c-4db8-817d-f92df00215ae}", "guid": "{m}"},
			map[string]any{"number": 2, "drive_letter": letter, "gpt_type": "{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}", "guid": winVolPart,
				"access_paths": []any{letter + `:\`}, "file_system": "NTFS", "label": label},
		},
		"letter": map[string]any{"used": letter == "D", "disk": 1, "partition": 2}, "page_files": []any{`C:\pagefile.sys`}}
}

func TestWinVolumeLifecycle(t *testing.T) {
	const typ = "conn3x_windows_volume"
	h := newWinFakeHost(t)
	var mu sync.Mutex
	answers := []map[string]any{winVolumeRaw(), winVolumeAnswer("D", "Data")}
	set := func(a ...map[string]any) { mu.Lock(); answers = a; mu.Unlock() }
	h.onFunc("read_volume.ps1", func(map[string]any) (any, string) {
		mu.Lock()
		defer mu.Unlock()
		a := answers[0]
		if len(answers) > 1 {
			answers = answers[1:]
		}
		return a, ""
	})
	h.on("apply_volume.ps1", nil)
	cfg := h.step(typ, map[string]cty.Value{"disk_unique_id": cty.StringVal("DATA1"), "drive_letter": cty.StringVal("D"), "label": cty.StringVal("Data")})

	if p := h.plan(typ, cty.NullVal(cfg.Type()), cfg).PlannedState; p.GetAttr("partition_id").IsKnown() || p.GetAttr("disk_id").IsKnown() {
		t.Errorf("a new step knows its partition: %#v", p)
	}
	state := h.create(typ, cfg)
	if !winSynced(t, state) || state.GetAttr("disk_id").AsString() != "DATA1" || state.GetAttr("partition_id").AsString() != winVolPart {
		t.Errorf("state %#v", state)
	}
	sent := h.sent("apply_volume.ps1")
	if len(sent) != 1 || sent[0]["initialize"] != true || sent[0]["create"] != true || sent[0]["online"] != true || sent[0]["file_system"] != "NTFS" || sent[0]["letter"] != "D" {
		t.Fatalf("apply sent %v", sent)
	}

	// A clean plan, then drift: the label changed by hand.
	if p := h.plan(typ, state, cfg).PlannedState; !p.GetAttr("in_sync").True() {
		t.Errorf("a clean plan: %#v", p)
	}
	set(winVolumeAnswer("D", "Old"))
	r := h.read(typ, state)
	if r.Diagnostics.HasErrors() || winSynced(t, r.NewState) {
		t.Fatalf("drift: %v %#v", r.Diagnostics.Err(), r.NewState)
	}
	set(winVolumeAnswer("D", "Old"), winVolumeAnswer("D", "Data"))
	if a := h.update(typ, r.NewState, cfg); a.Diagnostics.HasErrors() || !winSynced(t, a.NewState) {
		t.Fatalf("relabel: %v", a.Diagnostics.Err())
	}
	if s := h.sent("apply_volume.ps1"); s[len(s)-1]["set_label"] != true || s[len(s)-1]["create"] != false {
		t.Errorf("relabel sent %v", s[len(s)-1])
	}

	// A new drive_letter moves the step's own partition.
	moved := h.step(typ, map[string]cty.Value{"disk_unique_id": cty.StringVal("DATA1"), "drive_letter": cty.StringVal("E"), "label": cty.StringVal("Data")})
	set(winVolumeAnswer("D", "Data"), winVolumeAnswer("E", "Data"))
	if a := h.update(typ, state, moved); a.Diagnostics.HasErrors() {
		t.Fatalf("new letter: %v", a.Diagnostics.Err())
	}
	if s := h.sent("apply_volume.ps1"); s[len(s)-1]["set_letter"] != true || s[len(s)-1]["letter"] != "E" || s[len(s)-1]["partition"] != float64(2) {
		t.Errorf("new letter sent %v", s[len(s)-1])
	}

	// Removing the step leaves the disk: nothing runs.
	n := len(h.applied())
	if r := h.destroy(typ, state); r.Diagnostics.HasErrors() || len(h.applied()) != n {
		t.Errorf("destroy: %v, applies %v", r.Diagnostics.Err(), h.applied())
	}

	// The system disk is refused, and nothing runs.
	sys := winVolumeAnswer("C", "Windows")
	sys["disk"] = map[string]any{"number": 0, "unique_id": "OS0", "friendly_name": "Msft Virtual Disk", "partition_style": "GPT", "is_system": true, "is_boot": true, "partitions": 2}
	set(sys)
	n = len(h.applied())
	osStep := h.step(typ, map[string]cty.Value{"disk_number": cty.NumberIntVal(0), "drive_letter": cty.StringVal("D")})
	winSysErr(t, winSysApply(h, typ, osStep), "disk 0 (Msft Virtual Disk) is the system disk. Conn3x won't partition or format it")
	if len(h.applied()) != n {
		t.Errorf("the system disk ran %v", h.applied())
	}
	// A disk that holds a partition the step didn't make is refused too, and
	// a refresh shows it out of sync.
	set(winVolumeAnswer("E", "Backup"))
	winSysErr(t, winSysApply(h, typ, cfg), "is drive E:, not D:, and this step didn't make it")
	other := state.AsValueMap()
	other["partition_id"] = cty.StringVal("{someone-else}")
	if r := h.read(typ, cty.ObjectVal(other)); r.Diagnostics.HasErrors() || winSynced(t, r.NewState) {
		t.Errorf("another partition read %v %#v", r.Diagnostics.Err(), r.NewState)
	}

	for name, attrs := range map[string]map[string]cty.Value{
		"both disks": {"disk_number": cty.NumberIntVal(1), "disk_unique_id": cty.StringVal("DATA1"), "drive_letter": cty.StringVal("D")},
		"no disk":    {"drive_letter": cty.StringVal("D")},
		"system C":   {"disk_number": cty.NumberIntVal(1), "drive_letter": cty.StringVal("C")},
		"exFAT":      {"disk_number": cty.NumberIntVal(1), "drive_letter": cty.StringVal("D"), "file_system": cty.StringVal("exFAT")},
		"ReFS 8192":  {"disk_number": cty.NumberIntVal(1), "drive_letter": cty.StringVal("D"), "file_system": cty.StringVal("ReFS"), "allocation_unit_size": cty.NumberIntVal(8192)},
	} {
		if d := resourceTypes[typ].validate(h.step(typ, attrs)); !d.HasErrors() {
			t.Errorf("%s passed validation", name)
		}
	}
}
