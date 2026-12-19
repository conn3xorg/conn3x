// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"strings"
	"testing"

	"github.com/zclconf/go-cty/cty"
)

func TestWinArchive(t *testing.T) {
	h := newWinFakeHost(t)
	h.on("apply_archive.ps1", map[string]any{"entries": 2})
	winSvcOnApplied(h, "read_path.ps1", "apply_archive.ps1", map[string]any{"kind": "missing"}, map[string]any{"kind": "file"})
	cfg := h.step("conn3x_windows_archive", map[string]cty.Value{
		"src": cty.StringVal(`C:\dl\rg.zip`), "dest": cty.StringVal(`C:\Tools`), "creates": cty.StringVal(`C:\Tools\rg\rg.exe`), "max_entries": cty.NumberIntVal(10),
		"sha256": cty.StringVal(strings.Repeat("AB", 32)),
	})
	state := h.create("conn3x_windows_archive", cfg)
	if !winSynced(t, state) {
		t.Errorf("state = %#v", state)
	}
	got := h.sent("apply_archive.ps1")
	if len(got) != 1 || got[0]["src"] != `C:\dl\rg.zip` || got[0]["dest"] != `C:\Tools` || got[0]["max_entries"] != float64(10) || got[0]["sha256"] != strings.Repeat("ab", 32) || got[0]["creates"] != `C:\Tools\rg\rg.exe` || got[0]["max_bytes"] != float64(4096<<20) {
		t.Fatalf("apply sent %v", got)
	}
	if r := h.sent("read_path.ps1"); r[0]["path"] != `C:\Tools\rg\rg.exe` {
		t.Errorf("read sent %v", r[0])
	}
	// Already unpacked: nothing runs.
	h.create("conn3x_windows_archive", cfg)
	if n := len(h.sent("apply_archive.ps1")); n != 1 {
		t.Errorf("unpacked %d times", n)
	}
	// Removing the step leaves the files.
	if r := h.destroy("conn3x_windows_archive", state); r.Diagnostics.HasErrors() || len(h.applied()) != 1 {
		t.Errorf("destroy ran %v: %v", h.applied(), r.Diagnostics.Err())
	}
}

func TestWinArchiveFailures(t *testing.T) {
	h := newWinFakeHost(t)
	cfg := h.step("conn3x_windows_archive", map[string]cty.Value{"src": cty.StringVal(`C:\a.zip`), "dest": cty.StringVal(`C:\T`), "creates": cty.StringVal(`C:\T\x`)})
	null := cty.NullVal(cfg.Type())
	h.on("read_path.ps1", map[string]any{"kind": "missing"})
	h.on("apply_archive.ps1", map[string]any{})
	if r := h.update("conn3x_windows_archive", null, cfg); !r.Diagnostics.HasErrors() || !strings.Contains(r.Diagnostics.Err().Error(), `creates C:\T\x still doesn't exist`) {
		t.Errorf("creates missing after: %v", r.Diagnostics.Err())
	}
	h.fail("apply_archive.ps1", `the zip's entry "..\\evil.txt" has an empty, . or .. part; nothing was unpacked`)
	if r := h.update("conn3x_windows_archive", null, cfg); !r.Diagnostics.HasErrors() || !strings.Contains(r.Diagnostics.Err().Error(), "nothing was unpacked") {
		t.Errorf("a refused entry: %v", r.Diagnostics.Err())
	}
	r := resourceTypes["conn3x_windows_archive"]
	n := len(h.sent("apply_archive.ps1"))
	for name, a := range map[string]map[string]cty.Value{
		"relative src": {"src": cty.StringVal(`a.zip`), "dest": cty.StringVal(`C:\T`), "creates": cty.StringVal(`C:\T\x`)},
		"root dest":    {"src": cty.StringVal(`C:\a.zip`), "dest": cty.StringVal(`C:\`), "creates": cty.StringVal(`C:\x`)},
		"bad timeout":  {"src": cty.StringVal(`C:\a.zip`), "dest": cty.StringVal(`C:\T`), "creates": cty.StringVal(`C:\T\x`), "timeout": cty.StringVal("soon")},
		"huge cap":     {"src": cty.StringVal(`C:\a.zip`), "dest": cty.StringVal(`C:\T`), "creates": cty.StringVal(`C:\T\x`), "max_size_mb": cty.NumberIntVal(1 << 40)},
		"bad sha256":   {"src": cty.StringVal(`C:\a.zip`), "dest": cty.StringVal(`C:\T`), "creates": cty.StringVal(`C:\T\x`), "sha256": cty.StringVal("x")},
		"negative cap": {"src": cty.StringVal(`C:\a.zip`), "dest": cty.StringVal(`C:\T`), "creates": cty.StringVal(`C:\T\x`), "max_size_mb": cty.NumberIntVal(-1)},
	} {
		c := h.step("conn3x_windows_archive", a)
		if d := r.validate(c); !d.HasErrors() {
			t.Errorf("%s: validated", name)
		}
		if res := h.update("conn3x_windows_archive", null, c); !res.Diagnostics.HasErrors() {
			t.Errorf("%s: applied", name)
		}
	}
	if len(h.sent("apply_archive.ps1")) != n {
		t.Error("a refused step reached the host")
	}
}
