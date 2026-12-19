// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"strings"
	"testing"

	"github.com/zclconf/go-cty/cty"
)

func TestWinHotfixInstall(t *testing.T) {
	h := newWinFakeHost(t)
	h.on("apply_hotfix.ps1", map[string]any{"restart": true})
	pending := map[string]any{"packages": []any{map[string]any{"name": "Package_for_KB5034439~31bf3856ad364e35~amd64~~1.0", "state": "InstallPending"}}}
	winSvcOnApplied(h, "read_hotfix.ps1", "apply_hotfix.ps1", map[string]any{"hotfixes": []string{"KB50344390"}}, pending)
	cfg := h.step("conn3x_windows_hotfix", map[string]cty.Value{
		"kb": cty.StringVal("KB5034439"), "url": cty.StringVal("https://catalog.s.download.windowsupdate.com/x.msu"), "sha256": cty.StringVal(strings.ToUpper(winSvcSHA)),
	})
	state := h.create("conn3x_windows_hotfix", cfg)
	if !winSynced(t, state) || !state.GetAttr("reboot_required").True() {
		t.Errorf("state = %#v", state)
	}
	got := h.sent("apply_hotfix.ps1")
	if len(got) != 1 || got[0]["kb"] != "KB5034439" || got[0]["sha256"] != winSvcSHA || got[0]["present"] != true || got[0]["max_bytes"] != float64(2048<<20) {
		t.Fatalf("apply sent %v", got)
	}
	// Installed: nothing runs, and there's no reboot to want.
	again := h.create("conn3x_windows_hotfix", cfg)
	if n := len(h.sent("apply_hotfix.ps1")); n != 1 || again.GetAttr("reboot_required").True() {
		t.Errorf("an installed hotfix ran %d times", n)
	}
	h.on("read_hotfix.ps1", map[string]any{})
	if r := h.read("conn3x_windows_hotfix", state); winSynced(t, r.NewState) {
		t.Error("a missing hotfix read as in sync")
	}
	// Removing the step leaves the update.
	if r := h.destroy("conn3x_windows_hotfix", state); r.Diagnostics.HasErrors() || len(h.sent("apply_hotfix.ps1")) != 1 {
		t.Errorf("destroy: %v", r.Diagnostics.Err())
	}
}

func TestWinHotfixFailures(t *testing.T) {
	h := newWinFakeHost(t)
	kb := cty.StringVal("KB5034439")
	present := h.step("conn3x_windows_hotfix", map[string]cty.Value{"kb": kb, "source": cty.StringVal(`C:\kb\x.msu`), "sha256": cty.StringVal(winSvcSHA)})
	absent := h.step("conn3x_windows_hotfix", map[string]cty.Value{"kb": kb, "state": cty.StringVal("absent")})
	null := cty.NullVal(present.Type())
	h.on("apply_hotfix.ps1", map[string]any{"restart": false})
	h.on("read_hotfix.ps1", map[string]any{})
	if r := h.update("conn3x_windows_hotfix", null, present); !r.Diagnostics.HasErrors() || !strings.Contains(r.Diagnostics.Err().Error(), "isn't listed as installed") {
		t.Errorf("unlisted after install: %v", r.Diagnostics.Err())
	}
	h.on("read_hotfix.ps1", map[string]any{"packages": []any{map[string]any{"name": "Package_for_KB5034439~x", "state": "Installed"}}})
	if r := h.update("conn3x_windows_hotfix", null, absent); !r.Diagnostics.HasErrors() || !strings.Contains(r.Diagnostics.Err().Error(), "still installed") {
		t.Errorf("listed after removal: %v", r.Diagnostics.Err())
	}
	if got := h.sent("apply_hotfix.ps1"); len(got) != 2 || got[1]["present"] != false || got[1]["packages"].([]any)[0] != "Package_for_KB5034439~x" {
		t.Errorf("apply sent %v", got)
	}
	h.fail("apply_hotfix.ps1", "the update doesn't apply to this host (DISM 0x800F081E); nothing was installed")
	h.on("read_hotfix.ps1", map[string]any{})
	if r := h.update("conn3x_windows_hotfix", null, present); !r.Diagnostics.HasErrors() || !strings.Contains(r.Diagnostics.Err().Error(), "windows_hotfix: KB5034439: the update doesn't apply") {
		t.Errorf("not applicable: %v", r.Diagnostics.Err())
	}
	// Refused settings never reach the host.
	r := resourceTypes["conn3x_windows_hotfix"]
	n := len(h.sent("read_hotfix.ps1"))
	for name, a := range map[string]map[string]cty.Value{
		"short kb":     {"kb": cty.StringVal("KB123"), "state": cty.StringVal("absent")},
		"lower kb":     {"kb": cty.StringVal("kb5034439"), "state": cty.StringVal("absent")},
		"no sha":       {"kb": kb, "url": cty.StringVal("https://e/x.msu")},
		"absent + url": {"kb": kb, "state": cty.StringVal("absent"), "url": cty.StringVal("https://e/x.msu")},
		"bad timeout":  {"kb": kb, "state": cty.StringVal("absent"), "timeout": cty.StringVal("soon")},
		"huge cap":     {"kb": kb, "source": cty.StringVal(`C:\x.msu`), "sha256": cty.StringVal(winSvcSHA), "max_size_mb": cty.NumberIntVal(1 << 40)},
	} {
		c := h.step("conn3x_windows_hotfix", a)
		if d := r.validate(c); !d.HasErrors() {
			t.Errorf("%s: validated", name)
		}
		if name != "absent + url" {
			if res := h.update("conn3x_windows_hotfix", null, c); !res.Diagnostics.HasErrors() {
				t.Errorf("%s: applied", name)
			}
		}
	}
	if len(h.sent("read_hotfix.ps1")) != n {
		t.Error("a refused step reached the host")
	}
}

// A cumulative update installs as Package_for_RollupFix, with no KB in its
// name, and before the reboot Windows' hotfix list may not show it. The
// identities the install carried find it, then and on every refresh, and
// removal removes them.
func TestWinHotfixRollup(t *testing.T) {
	h := newWinFakeHost(t)
	rollup := "Package_for_RollupFix~31bf3856ad364e35~amd64~~20348.2227.1.6"
	h.on("apply_hotfix.ps1", map[string]any{"restart": true, "packages": []string{rollup}})
	listed := map[string]any{"packages": []any{map[string]any{"name": rollup, "state": "InstallPending"}}}
	winSvcOnApplied(h, "read_hotfix.ps1", "apply_hotfix.ps1", map[string]any{}, listed)
	cfg := h.step("conn3x_windows_hotfix", map[string]cty.Value{"kb": cty.StringVal("KB5034439"), "source": cty.StringVal(`C:\kb\x.msu`), "sha256": cty.StringVal(winSvcSHA)})
	state := h.create("conn3x_windows_hotfix", cfg)
	if !winSynced(t, state) || !state.GetAttr("packages").RawEquals(cty.ListVal([]cty.Value{cty.StringVal(rollup)})) {
		t.Fatalf("state = %#v", state)
	}
	if got := h.sent("read_hotfix.ps1"); len(got) != 2 || len(got[0]["ids"].([]any)) != 0 || got[1]["ids"].([]any)[0] != rollup {
		t.Errorf("reads sent %v", got)
	}
	if r := h.read("conn3x_windows_hotfix", state); !winSynced(t, r.NewState) || r.NewState.GetAttr("packages").LengthInt() != 1 {
		t.Errorf("refresh: %#v", r.NewState)
	}
	// Nothing changes: the plan keeps them.
	p := h.plan("conn3x_windows_hotfix", state, cfg).PlannedState
	if !p.GetAttr("packages").RawEquals(state.GetAttr("packages")) {
		t.Errorf("plan: %#v", p.GetAttr("packages"))
	}
	// Removal removes the RollupFix package by its identity.
	absent := h.step("conn3x_windows_hotfix", map[string]cty.Value{"kb": cty.StringVal("KB5034439"), "state": cty.StringVal("absent")})
	h.on("apply_hotfix.ps1", map[string]any{"restart": true})
	h.onFunc("read_hotfix.ps1", func(map[string]any) (any, string) {
		if len(h.sent("apply_hotfix.ps1")) > 1 {
			return map[string]any{}, ""
		}
		return listed, ""
	})
	r := h.update("conn3x_windows_hotfix", state, absent)
	if r.Diagnostics.HasErrors() {
		t.Fatal(r.Diagnostics.Err())
	}
	if got := h.sent("apply_hotfix.ps1"); got[1]["present"] != false || got[1]["packages"].([]any)[0] != rollup {
		t.Errorf("removal sent %v", got[1])
	}
	if !r.NewState.GetAttr("packages").RawEquals(state.GetAttr("packages")) {
		t.Errorf("removal lost the packages: %#v", r.NewState)
	}
}

// A removal that waits for the reboot: Windows' hotfix list still has the
// KB, and the package is UninstallPending. The step is done, wants the
// reboot, and the next apply finds nothing left to do.
func TestWinHotfixRemovalPendingReboot(t *testing.T) {
	h := newWinFakeHost(t)
	pkg := "Package_for_KB5034439~31bf3856ad364e35~amd64~~1.0"
	h.on("apply_hotfix.ps1", map[string]any{"restart": false})
	winSvcOnApplied(h, "read_hotfix.ps1", "apply_hotfix.ps1",
		map[string]any{"hotfixes": []string{"KB5034439"}, "packages": []any{map[string]any{"name": pkg, "state": "Installed"}}},
		map[string]any{"hotfixes": []string{"KB5034439"}, "packages": []any{map[string]any{"name": pkg, "state": "UninstallPending"}}})
	absent := h.step("conn3x_windows_hotfix", map[string]cty.Value{"kb": cty.StringVal("KB5034439"), "state": cty.StringVal("absent")})
	state := h.create("conn3x_windows_hotfix", absent)
	if !winSynced(t, state) || !state.GetAttr("reboot_required").True() {
		t.Errorf("state = %#v", state)
	}
	again := h.create("conn3x_windows_hotfix", absent)
	if n := len(h.sent("apply_hotfix.ps1")); n != 1 || !winSynced(t, again) {
		t.Errorf("the next apply ran DISM %d times", n)
	}
	if r := h.read("conn3x_windows_hotfix", state); !winSynced(t, r.NewState) {
		t.Error("a pending removal read as out of sync")
	}
}

// Removing an update of which only part is still in removes that part.
func TestWinHotfixRemovesWhatsLeft(t *testing.T) {
	h := newWinFakeHost(t)
	a, b := "Package_for_RollupFix~31bf3856ad364e35~amd64~~20348.4529.1.9", "Package_for_Other~31bf3856ad364e35~amd64~~1.0"
	h.on("apply_hotfix.ps1", map[string]any{"restart": true, "packages": []string{a, b}})
	winSvcOnApplied(h, "read_hotfix.ps1", "apply_hotfix.ps1", map[string]any{},
		map[string]any{"packages": []any{map[string]any{"name": a, "state": "InstallPending"}, map[string]any{"name": b, "state": "InstallPending"}}})
	present := h.step("conn3x_windows_hotfix", map[string]cty.Value{"kb": cty.StringVal("KB5071547"), "source": cty.StringVal(`C:\kb\x.msu`), "sha256": cty.StringVal(winSvcSHA)})
	state := h.create("conn3x_windows_hotfix", present)
	// Only a is still in.
	h.onFunc("read_hotfix.ps1", func(map[string]any) (any, string) {
		if len(h.sent("apply_hotfix.ps1")) > 1 {
			return map[string]any{}, ""
		}
		return map[string]any{"packages": []any{map[string]any{"name": a, "state": "Installed"}}}, ""
	})
	h.on("apply_hotfix.ps1", map[string]any{"restart": false})
	absent := h.step("conn3x_windows_hotfix", map[string]cty.Value{"kb": cty.StringVal("KB5071547"), "state": cty.StringVal("absent")})
	if r := h.read("conn3x_windows_hotfix", state); winSynced(t, r.NewState) {
		t.Error("half an update read as all of it")
	}
	// For a removal, the half that's left reads as installed.
	vals := state.AsValueMap()
	vals["state"] = cty.StringVal("absent")
	if r := h.read("conn3x_windows_hotfix", cty.ObjectVal(vals)); winSynced(t, r.NewState) {
		t.Error("half an update read as removed")
	}
	r := h.update("conn3x_windows_hotfix", state, absent)
	if r.Diagnostics.HasErrors() {
		t.Fatal(r.Diagnostics.Err())
	}
	if got := h.sent("apply_hotfix.ps1"); len(got) != 2 || got[1]["present"] != false || len(got[1]["packages"].([]any)) != 1 || got[1]["packages"].([]any)[0] != a {
		t.Errorf("removal sent %v", got)
	}
}
