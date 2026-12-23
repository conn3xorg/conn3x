// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/conn3x/modules/ios"
	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh/sshtest"
	"github.com/opentofu/opentofu/internal/providers"
)

// fakeIOSDevice is an IOS XE device over SSH: show commands on exec
// channels, configuration sessions on a shell, the lines merged into its
// running config as IOS would.
type fakeIOSDevice struct {
	mu      sync.Mutex
	running string
	seen    strings.Builder // every command and session, for leak checks
}

func newFakeIOSDevice(t *testing.T, running string) (*fakeIOSDevice, cty.Value) {
	t.Helper()
	s := sshtest.New(t)
	f := &fakeIOSDevice{running: running}
	s.SetExec(f.run)
	conn := map[string]cty.Value{
		"host":             cty.StringVal(s.Host),
		"port":             cty.NumberIntVal(int64(s.Port)),
		"user":             cty.StringVal("ops"),
		"private_key_file": cty.StringVal(s.KeyFile(t)),
		"known_hosts_file": cty.StringVal(s.KnownHosts(t)),
		"confirm_after":    cty.StringVal("10ms"),
	}
	t.Cleanup(func() { _ = FinishEOS() })
	return f, eosStep("conn3x_ios_commit", nil, conn).GetAttr("ssh")
}

func (f *fakeIOSDevice) run(cmd string, stdin []byte) (string, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seen.WriteString(cmd + "\n" + string(stdin) + "\n")
	switch cmd {
	case "show running-config":
		return "Building configuration...\n\nCurrent configuration : 1 bytes\n" + f.running + "end\n", 0
	case "show archive":
		return "The next archive file will be named unix:conn3x-1\n", 0
	case "show archive config rollback timer":
		return "%No Rollback Confirmed Change pending\n", 0
	case "":
	default:
		return "% Invalid input detected at '^' marker.\n", 0
	}
	var out strings.Builder
	var cmds []string
	for _, l := range strings.Split(string(stdin), "\n") {
		switch {
		case strings.HasPrefix(l, "configure terminal revert timer"):
			out.WriteString("Rollback Confirmed Change: Backing up current running config to unix:conn3x-1\n")
		case l == "configure confirm", l == "configure terminal", l == "end", l == "exit", l == "", strings.HasPrefix(l, "terminal "):
		case l == "show archive config rollback timer":
			out.WriteString("%No Rollback Confirmed Change pending\n")
		case l == "write memory":
			out.WriteString("Building configuration...\n[OK]\n")
		default:
			cmds = append(cmds, l)
		}
	}
	f.running = ios.WithLines(f.running, cmds)
	return out.String(), 0
}

func (f *fakeIOSDevice) config() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.running
}

func iosUserApply(req providers.ApplyResourceChangeRequest) providers.ApplyResourceChangeResponse {
	return applyIOSUser(ctx, req)
}

// ios_user sends a type 9 hash of password_wo, keeps only an HMAC of it,
// plans no change the second time, sees a secret changed by hand, and
// never lets the password out.
func TestIOSUser(t *testing.T) {
	t.Setenv(hmacKeyEnv, strings.Repeat("k", 32))
	const pw, pw2 = "Sup3r-Secret-1", "Sup3r-Secret-2"
	f, conn := newFakeIOSDevice(t, "hostname r1\nusername ops privilege 15 secret 9 $9$opsopsopsopsop$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ\nusername old privilege 1 secret 9 $9$oldoldoldoldol$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ\n")
	step := func(attrs map[string]cty.Value) cty.Value {
		return onSwitch(eosStep("conn3x_ios_user", attrs, nil), conn)
	}
	key := cty.ListVal([]cty.Value{cty.StringVal("ssh-rsa AAAAB3NzaC1yc2EAAAADAQAB alice@laptop")})
	cfg := step(map[string]cty.Value{"name": cty.StringVal("alice"), "privilege": cty.NumberIntVal(15), "password_wo": cty.StringVal(pw), "ssh_keys": key})
	var leaks []string
	leak := func(what string, s string) {
		if strings.Contains(s, pw) || strings.Contains(s, pw2) {
			leaks = append(leaks, what)
		}
	}
	plan := func(prior, cfg cty.Value) providers.PlanResourceChangeResponse {
		r := planIOSUser(providers.PlanResourceChangeRequest{PriorState: prior, ProposedNewState: cfg, Config: cfg})
		leak("plan", fmt.Sprintf("%#v %v", r.PlannedState, r.Diagnostics.Err()))
		return r
	}
	apply := func(prior, planned, cfg cty.Value) providers.ApplyResourceChangeResponse {
		r := applyIOSUser(ctx, providers.ApplyResourceChangeRequest{PriorState: prior, PlannedState: planned, Config: cfg})
		leak("state", fmt.Sprintf("%#v %v", r.NewState, r.Diagnostics.Err()))
		return r
	}
	null := cty.NullVal(cfg.Type())
	p := plan(null, cfg)
	if err := p.Diagnostics.Err(); err != nil {
		t.Fatal(err)
	}
	// Even a planned state that carried the password leaves it out of state.
	planned := p.PlannedState.AsValueMap()
	planned["password_wo"] = cty.StringVal(pw)
	a := applyIOSUser(ctx, providers.ApplyResourceChangeRequest{PriorState: null, PlannedState: cty.ObjectVal(planned), Config: cfg})
	leak("state", fmt.Sprintf("%#v %v", a.NewState, a.Diagnostics.Err()))
	if err := a.Diagnostics.Err(); err != nil {
		t.Fatal(err)
	}
	state := a.NewState
	running := f.config()
	if !strings.Contains(running, "username alice secret 9 $9$") || !strings.Contains(running, "username alice privilege 15") ||
		!strings.Contains(running, "  key-hash ssh-rsa A5613DAC36241BD08D9A5C05A1ED602A") {
		t.Errorf("running:\n%s", running)
	}
	if !state.GetAttr("password_wo").IsNull() || !strings.HasPrefix(state.GetAttr("password_hmac").AsString(), passwordTag) {
		t.Errorf("state: %#v", state)
	}

	// The second time: in sync, and the plan changes nothing.
	read := iosUserKind.read(ctx, providers.ReadResourceRequest{PriorState: state})
	if read.Diagnostics.HasErrors() || !read.NewState.GetAttr("in_sync").True() {
		t.Fatalf("read back: %#v, %v", read.NewState.GetAttr("in_sync"), read.Diagnostics.Err())
	}
	if again := plan(read.NewState, cfg); again.Diagnostics.HasErrors() || !again.PlannedState.RawEquals(read.NewState) {
		t.Errorf("second plan changed something:\n%#v\n%#v", again.PlannedState, read.NewState)
	}

	// A new password plans a change through password_hmac, without the password.
	vals := cfg.AsValueMap()
	vals["password_wo"] = cty.StringVal(pw2)
	cfg2 := cty.ObjectVal(vals)
	p2 := plan(read.NewState, cfg2)
	if p2.PlannedState.GetAttr("password_hmac").RawEquals(state.GetAttr("password_hmac")) {
		t.Error("a new password planned no change")
	}
	before := f.config()
	if a2 := apply(read.NewState, p2.PlannedState, cfg2); a2.Diagnostics.HasErrors() {
		t.Fatal(a2.Diagnostics.Err())
	} else {
		state = a2.NewState
	}
	if f.config() == before {
		t.Error("the new secret never reached the device")
	}

	// A secret changed by hand reads as out of sync.
	f.mu.Lock()
	f.running = ios.WithLines(f.running, []string{"username alice secret 9 $9$byhandbyhandby$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"})
	f.mu.Unlock()
	if read := iosUserKind.read(ctx, providers.ReadResourceRequest{PriorState: state}); read.NewState.GetAttr("in_sync").True() {
		t.Error("a secret changed by hand reads as in sync")
	}

	// Lockouts are refused: demoting, removing or purging the login.
	for name, attrs := range map[string]map[string]cty.Value{
		"demote":  {"name": cty.StringVal("ops"), "privilege": cty.NumberIntVal(1)},
		"absent":  {"name": cty.StringVal("ops"), "state": cty.StringVal("absent")},
		"purge":   {"name": cty.StringVal("alice"), "purge": cty.True, "keep_users": cty.ListValEmpty(cty.String)},
		"view on": {"name": cty.StringVal("ops"), "view": cty.StringVal("netops")},
	} {
		c := step(attrs)
		pl := plan(cty.NullVal(c.Type()), c)
		if err := apply(cty.NullVal(c.Type()), pl.PlannedState, c).Diagnostics.Err(); err == nil || !strings.Contains(err.Error(), "logs in as ops") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if !strings.Contains(f.config(), "username ops privilege 15") {
		t.Errorf("ops changed:\n%s", f.config())
	}
	ops := step(map[string]cty.Value{"name": cty.StringVal("ops")}).AsValueMap()
	ops["on_remove"] = cty.StringVal(onRemoveDelete)
	if err := destroy(iosUserApply, cty.ObjectVal(ops)); err == nil || !strings.Contains(err.Error(), "won't delete that account") {
		t.Errorf("deleting the login: %v", err)
	}

	// Purge keeping ops removes old; removing the step removes alice.
	purge := step(map[string]cty.Value{"name": cty.StringVal("alice"), "purge": cty.True, "keep_users": cty.ListVal([]cty.Value{cty.StringVal("ops")})})
	pl := plan(cty.NullVal(purge.Type()), purge)
	if err := apply(cty.NullVal(purge.Type()), pl.PlannedState, purge).Diagnostics.Err(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(f.config(), "username old") || !strings.Contains(f.config(), "username ops") {
		t.Errorf("after purge:\n%s", f.config())
	}
	if err := destroy(iosUserApply, state); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(f.config(), "alice") {
		t.Errorf("after removal:\n%s", f.config())
	}

	f.mu.Lock()
	leak("device", f.seen.String())
	f.mu.Unlock()
	if leaks != nil {
		t.Errorf("the password reached: %v", leaks)
	}
}
