// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"strings"
	"sync"
	"testing"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh/sshtest"
	"github.com/opentofu/opentofu/internal/providers"
)

const luksType = "conn3x_luks_device"

// luksHost is a host with one disk, /dev/vdb, that keeps every script and
// its stdin.
type luksHost struct {
	mu           sync.Mutex
	luks, open   bool
	gone         bool // the disk isn't there
	key          string
	scripts, ins []string
}

func (l *luksHost) ssh(t *testing.T) map[string]cty.Value {
	s := sshtest.New(t)
	s.SetExec(func(cmd string, stdin []byte) (string, int) {
		l.mu.Lock()
		defer l.mu.Unlock()
		cmd = strings.ReplaceAll(strings.ReplaceAll(cmd, `'\\'`, `\`), `'\''`, "'")
		l.scripts = append(l.scripts, cmd)
		l.ins = append(l.ins, string(stdin))
		switch {
		case strings.Contains(cmd, `put real "$real"`):
			out := "real=/dev/vdb\n"
			if l.gone {
				return out, 0
			}
			out += "block=1\n"
			if l.luks {
				out += "luks=1\nuuid=0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0\nslots=1\n"
			}
			if l.open {
				out += "open=1\nbacking=/dev/vdb\n"
			}
			return out, 0
		case strings.Contains(cmd, "luksFormat"):
			l.luks, l.key = true, string(stdin)
		case strings.Contains(cmd, "cryptsetup open"):
			if string(stdin) != l.key {
				return "No key available with this passphrase.", 2
			}
			l.open = true
		case strings.Contains(cmd, "cryptsetup close"):
			l.open = false
		}
		return "", 0
	})
	return map[string]cty.Value{
		"host":             cty.StringVal(s.Host),
		"port":             cty.NumberIntVal(int64(s.Port)),
		"user":             cty.StringVal("root"),
		"private_key_file": cty.StringVal(s.KeyFile(t)),
		"known_hosts_file": cty.StringVal(s.KnownHosts(t)),
		"agent":            cty.False,
	}
}

func luksStep(host map[string]cty.Value, extra map[string]cty.Value) cty.Value {
	attrs := map[string]cty.Value{"device": cty.StringVal("/dev/vdb"), "name": cty.StringVal("data"), "state": cty.StringVal("opened"), "passphrase_wo": cty.StringVal("s3cret pass")}
	for k, v := range extra {
		attrs[k] = v
	}
	return eosStep(luksType, attrs, host)
}

// The passphrase reaches the host only on stdin, and only for luksFormat
// and open; state and plan never hold it; a new one alone plans nothing;
// removal closes the device and leaves the header.
func TestLUKSDeviceKeepsThePassphraseOutOfArgvAndState(t *testing.T) {
	h := &luksHost{}
	host := h.ssh(t)
	cfg := luksStep(host, nil)
	state, err := unitCreate(t, luksType, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !h.luks || !h.open || h.key != "s3cret pass" {
		t.Fatalf("host %+v", h)
	}
	for i, s := range h.scripts {
		if strings.Contains(s, "s3cret") {
			t.Errorf("script %d holds the passphrase:\n%s", i, s)
		}
		keyed := strings.Contains(s, "luksFormat") || strings.Contains(s, "cryptsetup open")
		if keyed != (h.ins[i] == "s3cret pass") {
			t.Errorf("script %d got stdin %q:\n%s", i, h.ins[i], s)
		}
	}
	if !state.GetAttr("passphrase_wo").IsNull() || strings.Contains(state.GoString(), "s3cret") || !state.GetAttr("in_sync").True() {
		t.Errorf("state %#v", state)
	}

	p, _ := New()
	plan := func(cfg cty.Value) providers.PlanResourceChangeResponse {
		proposed := cfg.AsValueMap()
		proposed["passphrase_wo"] = cty.NullVal(cty.String)
		proposed["id"], proposed["revision"], proposed["in_sync"] = state.GetAttr("id"), state.GetAttr("revision"), state.GetAttr("in_sync")
		resp := p.PlanResourceChange(ctx, providers.PlanResourceChangeRequest{TypeName: luksType, PriorState: state, ProposedNewState: cty.ObjectVal(proposed), Config: cfg})
		if resp.Diagnostics.HasErrors() {
			t.Fatal(resp.Diagnostics.Err())
		}
		if strings.Contains(resp.PlannedState.GoString(), "s3cret") || strings.Contains(resp.PlannedState.GoString(), "other") {
			t.Errorf("the plan holds the passphrase: %#v", resp.PlannedState)
		}
		return resp
	}
	if r := plan(luksStep(host, map[string]cty.Value{"passphrase_wo": cty.StringVal("other")})); !r.PlannedState.RawEquals(state) {
		t.Errorf("a new passphrase planned a change:\n%#v\n%#v", state, r.PlannedState)
	}
	if r := plan(luksStep(host, map[string]cty.Value{"name": cty.StringVal("data2")})); len(r.RequiresReplace) != 1 {
		t.Errorf("a new name replaces: %v", r.RequiresReplace)
	}
	if r := plan(luksStep(host, map[string]cty.Value{"state": cty.StringVal("closed")})); len(r.RequiresReplace) != 0 || r.PlannedState.GetAttr("in_sync").IsKnown() {
		t.Errorf("a new state updates in place: %v %#v", r.RequiresReplace, r.PlannedState)
	}

	resp := p.ApplyResourceChange(ctx, providers.ApplyResourceChangeRequest{TypeName: luksType, PriorState: state, PlannedState: cty.NullVal(state.Type())})
	if resp.Diagnostics.HasErrors() {
		t.Fatal(resp.Diagnostics.Err())
	}
	if h.open || !h.luks {
		t.Errorf("removal left open %v, luks %v", h.open, h.luks)
	}
	for _, s := range h.scripts {
		if strings.Contains(s, "luksErase") {
			t.Errorf("ran luksErase:\n%s", s)
		}
	}
}

func TestLUKSDeviceWrongPassphraseFails(t *testing.T) {
	h := &luksHost{luks: true, key: "right"}
	_, err := unitCreate(t, luksType, luksStep(h.ssh(t), nil))
	if err == nil || !strings.Contains(err.Error(), "the key doesn't open it") || strings.Contains(err.Error(), "s3cret") || h.open {
		t.Errorf("got %v, open %v", err, h.open)
	}
}

func TestLUKSDeviceValidate(t *testing.T) {
	p, _ := New()
	str := cty.StringVal
	null := cty.NullVal(cty.String)
	for name, c := range map[string]struct {
		attrs map[string]cty.Value
		want  string
	}{
		"no key":         {map[string]cty.Value{"passphrase_wo": null}, "set key_file or passphrase_wo"},
		"both":           {map[string]cty.Value{"key_file": str("/root/k")}, "not both"},
		"empty":          {map[string]cty.Value{"passphrase_wo": str("")}, "must not be empty"},
		"newline":        {map[string]cty.Value{"passphrase_wo": str("s3cret\n")}, "newline"},
		"name":           {map[string]cty.Value{"name": str("da ta")}, "/dev/mapper name"},
		"device":         {map[string]cty.Value{"device": str("/dev/vdb;reboot")}, "device path"},
		"key_file colon": {map[string]cty.Value{"passphrase_wo": null, "key_file": str("/root/k:/dev/x")}, "key_file"},
		"state":          {map[string]cty.Value{"state": str("absent")}, "state"},
	} {
		resp := p.ValidateResourceConfig(ctx, providers.ValidateResourceConfigRequest{TypeName: luksType, Config: luksStep(nil, c.attrs)})
		err := resp.Diagnostics.Err()
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", name, err, c.want)
		}
		if err != nil && strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%s: the error holds the passphrase: %v", name, err)
		}
	}
	for name, attrs := range map[string]map[string]cty.Value{
		"passphrase": nil,
		"key file":   {"passphrase_wo": null, "key_file": str("/root/k"), "crypttab": cty.True},
		"ephemeral":  {"passphrase_wo": cty.UnknownVal(cty.String)},
	} {
		if resp := p.ValidateResourceConfig(ctx, providers.ValidateResourceConfigRequest{TypeName: luksType, Config: luksStep(nil, attrs)}); resp.Diagnostics.HasErrors() {
			t.Errorf("%s: %v", name, resp.Diagnostics.Err())
		}
	}
	resp := p.ValidateResourceConfig(ctx, providers.ValidateResourceConfigRequest{TypeName: luksType, Config: luksStep(nil, map[string]cty.Value{"force": cty.True})})
	if len(resp.Diagnostics) != 1 || !strings.Contains(resp.Diagnostics[0].Description().Summary, "force can destroy data") {
		t.Errorf("force: %v", resp.Diagnostics)
	}
}

// The header's UUID is kept in state, survives a refresh with the disk
// gone, and plans no change, for a new state or one from before it.
func TestLUKSDeviceKeepsTheUUIDInState(t *testing.T) {
	const uuid = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
	h := &luksHost{}
	host := h.ssh(t)
	cfg := luksStep(host, nil)
	state, err := unitCreate(t, luksType, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got := state.GetAttr("uuid"); !known(got) || got.AsString() != uuid {
		t.Fatalf("uuid in state: %#v", got)
	}
	if l := luksFrom(state); l.KnownUUID != uuid {
		t.Errorf("luksFrom: %q", l.KnownUUID)
	}
	p, _ := New()
	plan := func(prior cty.Value) providers.PlanResourceChangeResponse {
		proposed := cfg.AsValueMap()
		proposed["passphrase_wo"] = cty.NullVal(cty.String)
		for _, a := range []string{"id", "revision", "in_sync", "uuid"} {
			proposed[a] = prior.GetAttr(a)
		}
		resp := p.PlanResourceChange(ctx, providers.PlanResourceChangeRequest{TypeName: luksType, PriorState: prior, ProposedNewState: cty.ObjectVal(proposed), Config: cfg})
		if resp.Diagnostics.HasErrors() {
			t.Fatal(resp.Diagnostics.Err())
		}
		return resp
	}
	if r := plan(state); !r.PlannedState.RawEquals(state) {
		t.Errorf("an unchanged step planned a change:\n%#v\n%#v", state, r.PlannedState)
	}
	// State from before the attribute: null until a refresh, and no diff.
	vals := state.AsValueMap()
	vals["uuid"] = cty.NullVal(cty.String)
	old := cty.ObjectVal(vals)
	if r := plan(old); !r.PlannedState.RawEquals(old) {
		t.Errorf("old state planned a change:\n%#v\n%#v", old, r.PlannedState)
	}
	if got, err := unitRead(luksType, old); err != nil || got.GetAttr("uuid").AsString() != uuid {
		t.Errorf("a refresh of old state: %v, %#v", err, got.GetAttr("uuid"))
	}
	// With the disk gone, a refresh keeps the last UUID.
	h.mu.Lock()
	h.gone = true
	h.mu.Unlock()
	got, err := unitRead(luksType, state)
	if err != nil || got.GetAttr("uuid").AsString() != uuid || got.GetAttr("in_sync").True() {
		t.Errorf("refresh with the disk gone: %v, %#v", err, got)
	}
	// A step that will apply doesn't know the UUID it will end with.
	if r := plan(got); r.PlannedState.GetAttr("uuid").IsKnown() {
		t.Errorf("an out-of-sync step planned a known uuid: %#v", r.PlannedState)
	}
}
