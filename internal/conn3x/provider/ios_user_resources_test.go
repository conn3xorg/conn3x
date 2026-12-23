// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"bytes"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/zclconf/go-cty/cty"
	gossh "golang.org/x/crypto/ssh"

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
	refuse  string          // a session holding this is refused with ERROR:
}

func newFakeIOSDevice(t *testing.T, running string, edit ...func(map[string]cty.Value)) (*fakeIOSDevice, cty.Value) {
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
	for _, e := range edit {
		e(conn)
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
	if strings.Contains(string(stdin), "configure revert now") {
		return "Rollback Done\n", 0
	}
	if f.refuse != "" && strings.Contains(string(stdin), f.refuse) {
		return "Rollback Confirmed Change: Backing up current running config to unix:conn3x-1\nERROR: Can not have both a user password and a user secret\n", 0
	}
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
	logs := captureLog(t)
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
		!strings.Contains(running, "  key-hash ssh-rsa 162139DCEAC1CE98149D61786C3872BF0CF4F02C53EAF0856397812A2E31F5D2") {
		t.Errorf("running:\n%s", running)
	}
	// State holds the HMAC alone: no password, and no hash.
	if !state.GetAttr("password_wo").IsNull() || !strings.HasPrefix(state.GetAttr("password_hmac").AsString(), passwordTag) || strings.Contains(fmt.Sprintf("%#v", state), "$9$") {
		t.Errorf("state: %#v", state)
	}
	firstHMAC := state.GetAttr("password_hmac")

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
	if h := state.GetAttr("password_hmac"); h.RawEquals(firstHMAC) || !h.RawEquals(p2.PlannedState.GetAttr("password_hmac")) {
		t.Errorf("password_hmac after a new password: %#v, was %#v", h, firstHMAC)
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
	leak("log", logs.String())
	if strings.Contains(logs.String(), "secret 9 $9$") || !strings.Contains(logs.String(), "username alice secret <hidden>") {
		t.Errorf("logs:\n%s", logs.String())
	}
	if leaks != nil {
		t.Errorf("the password reached: %v", leaks)
	}
}

// captureLog collects what the provider logs for the rest of the test.
func captureLog(t *testing.T) *bytes.Buffer {
	var b bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&b)
	t.Cleanup(func() { log.SetOutput(prev) })
	return &b
}

// A refused secret fails the apply, with neither it nor its hash in the
// error or the log; ios_config's lines_wo stay out of the log too.
func TestIOSSecretsStayOutOfLogsAndErrors(t *testing.T) {
	t.Setenv(hmacKeyEnv, strings.Repeat("k", 32))
	logs := captureLog(t)
	const pw, key = "Refused-Pass-1", "TacacsKey-77"
	f, conn := newFakeIOSDevice(t, "hostname r1\nusername ops privilege 15 secret 9 $9$opsopsopsopsop$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ\n")
	f.refuse = "username bob secret 9"
	cfg := onSwitch(eosStep("conn3x_ios_user", map[string]cty.Value{"name": cty.StringVal("bob"), "password_wo": cty.StringVal(pw)}, nil), conn)
	null := cty.NullVal(cfg.Type())
	p := planIOSUser(providers.PlanResourceChangeRequest{PriorState: null, ProposedNewState: cfg, Config: cfg})
	a := applyIOSUser(ctx, providers.ApplyResourceChangeRequest{PriorState: null, PlannedState: p.PlannedState, Config: cfg})
	err := a.Diagnostics.Err()
	if err == nil || !strings.Contains(err.Error(), "Can not have both") {
		t.Fatalf("a refused secret: %v", err)
	}
	if strings.Contains(err.Error(), "$9$") || strings.Contains(err.Error(), pw) {
		t.Errorf("the error holds the secret: %v", err)
	}

	f.refuse = ""
	r := resourceTypes["conn3x_ios_config"]
	c := onSwitch(eosStep("conn3x_ios_config", map[string]cty.Value{
		"lines_wo": cty.ListVal([]cty.Value{cty.StringVal("tacacs-server key " + key)}),
	}, nil), conn)
	cp := r.plan(providers.PlanResourceChangeRequest{PriorState: cty.NullVal(c.Type()), Config: c, ProposedNewState: c})
	if err := r.apply(ctx, providers.ApplyResourceChangeRequest{PriorState: cty.NullVal(c.Type()), PlannedState: cp.PlannedState, Config: c}).Diagnostics.Err(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.config(), "tacacs-server key "+key) {
		t.Fatalf("lines_wo never reached the device:\n%s", f.config())
	}
	if out := logs.String(); strings.Contains(out, key) || strings.Contains(out, pw) || strings.Contains(out, "$9$") || !strings.Contains(out, "tacacs-server key <hidden>") {
		t.Errorf("logs:\n%s", out)
	}
}

// The guards go by the login Conn3x really uses, from ssh_config_file when
// the ssh block has no user, and compare it without case.
func TestIOSUserLoginFromSSHConfig(t *testing.T) {
	sshCfg := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(sshCfg, []byte("Host *\n  User Ops\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, conn := newFakeIOSDevice(t, "hostname r1\nusername ops privilege 15 secret 9 $9$opsopsopsopsop$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ\n", func(c map[string]cty.Value) {
		c["user"] = cty.NullVal(cty.String)
		c["ssh_config_file"] = cty.StringVal(sshCfg)
	})
	for name, attrs := range map[string]map[string]cty.Value{
		"demote": {"name": cty.StringVal("ops"), "privilege": cty.NumberIntVal(1)},
		"absent": {"name": cty.StringVal("OPS"), "state": cty.StringVal("absent")},
		"purge":  {"name": cty.StringVal("alice"), "purge": cty.True},
	} {
		c := onSwitch(eosStep("conn3x_ios_user", attrs, nil), conn)
		p := planIOSUser(providers.PlanResourceChangeRequest{PriorState: cty.NullVal(c.Type()), ProposedNewState: c, Config: c})
		if err := applyIOSUser(ctx, providers.ApplyResourceChangeRequest{PriorState: cty.NullVal(c.Type()), PlannedState: p.PlannedState, Config: c}).Diagnostics.Err(); err == nil || !strings.Contains(err.Error(), "logs in as Ops") {
			t.Errorf("%s: %v", name, err)
		}
	}
	ops := onSwitch(eosStep("conn3x_ios_user", map[string]cty.Value{"name": cty.StringVal("ops"), "on_remove": cty.StringVal(onRemoveDelete)}, nil), conn)
	if err := destroy(iosUserApply, ops); err == nil || !strings.Contains(err.Error(), "won't delete that account") {
		t.Errorf("deleting the login: %v", err)
	}
	if !strings.Contains(f.config(), "username ops privilege 15") {
		t.Errorf("ops changed:\n%s", f.config())
	}
	// With no user anywhere, Conn3x can't tell its login, and deletes nothing.
	vals := ops.AsValueMap()
	sshVals := vals["ssh"].AsValueMap()
	sshVals["ssh_config_file"] = cty.NullVal(cty.String)
	vals["ssh"] = cty.ObjectVal(sshVals)
	vals["name"] = cty.StringVal("alice")
	if err := destroy(iosUserApply, cty.ObjectVal(vals)); err == nil || !strings.Contains(err.Error(), "can't tell which account") {
		t.Errorf("no login: %v", err)
	}
}

// validate runs User.Validate, and apply refuses a password that didn't
// arrive.
func TestIOSUserValidateAndMissingPassword(t *testing.T) {
	t.Setenv(hmacKeyEnv, strings.Repeat("k", 32))
	for name, tc := range map[string]struct {
		attrs map[string]cty.Value
		ok    bool
	}{
		"plain":        {map[string]cty.Value{"name": cty.StringVal("alice"), "privilege": cty.NumberIntVal(15)}, true},
		"privilege 16": {map[string]cty.Value{"name": cty.StringVal("alice"), "privilege": cty.NumberIntVal(16)}, false},
		"bad key":      {map[string]cty.Value{"name": cty.StringVal("alice"), "ssh_keys": cty.ListVal([]cty.Value{cty.StringVal("ssh-rsa !!")})}, false},
		"bad state":    {map[string]cty.Value{"name": cty.StringVal("alice"), "state": cty.StringVal("gone")}, false},
		"absent, pw":   {map[string]cty.Value{"name": cty.StringVal("alice"), "state": cty.StringVal("absent"), "password_wo": cty.StringVal("x")}, false},
	} {
		if diags := validateIOSUser(eosStep("conn3x_ios_user", tc.attrs, nil)); diags.HasErrors() == tc.ok {
			t.Errorf("%s: %v", name, diags.Err())
		}
	}
	_, conn := newFakeIOSDevice(t, "hostname r1\n")
	cfg := onSwitch(eosStep("conn3x_ios_user", map[string]cty.Value{"name": cty.StringVal("alice"), "password_wo": cty.StringVal("Pass-1")}, nil), conn)
	null := cty.NullVal(cfg.Type())
	p := planIOSUser(providers.PlanResourceChangeRequest{PriorState: null, ProposedNewState: cfg, Config: cfg})
	vals := cfg.AsValueMap()
	vals["password_wo"] = cty.NullVal(cty.String)
	err := applyIOSUser(ctx, providers.ApplyResourceChangeRequest{PriorState: null, PlannedState: p.PlannedState, Config: cty.ObjectVal(vals)}).Diagnostics.Err()
	if err == nil || !strings.Contains(err.Error(), "didn't reach the apply") {
		t.Errorf("no password_wo at apply: %v", err)
	}
	// A plan that couldn't know password_hmac leaves it to the apply, which
	// records the one the plan would have.
	planned := p.PlannedState.AsValueMap()
	planned["password_hmac"] = cty.UnknownVal(cty.String)
	a := applyIOSUser(ctx, providers.ApplyResourceChangeRequest{PriorState: null, PlannedState: cty.ObjectVal(planned), Config: cfg})
	if err := a.Diagnostics.Err(); err != nil {
		t.Fatal(err)
	}
	if h := a.NewState.GetAttr("password_hmac"); !known(h) || !h.RawEquals(p.PlannedState.GetAttr("password_hmac")) {
		t.Errorf("password_hmac in new state: %#v", h)
	}
}

// The login account's ssh_keys must keep the key Conn3x logged in with;
// iosLogin learns it from a fresh login, fails closed when it can't, and
// counts enable only with become and a become_password_file.
func TestIOSUserLoginKeys(t *testing.T) {
	f, conn := newFakeIOSDevice(t, "hostname r1\nusername ops privilege 15 secret 9 $9$opsopsopsopsop$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ\n")
	pem, err := os.ReadFile(conn.GetAttr("private_key_file").AsString())
	if err != nil {
		t.Fatal(err)
	}
	signer, err := gossh.ParsePrivateKey(pem)
	if err != nil {
		t.Fatal(err)
	}
	mine := strings.TrimSpace(string(gossh.MarshalAuthorizedKey(signer.PublicKey())))
	other := "ssh-rsa AAAAB3NzaC1yc2EAAAADAQAB other@laptop"
	keys := func(k ...string) cty.Value {
		if len(k) == 0 {
			return cty.ListValEmpty(cty.String)
		}
		var v []cty.Value
		for _, s := range k {
			v = append(v, cty.StringVal(s))
		}
		return cty.ListVal(v)
	}
	run := func(k cty.Value, name ...string) error {
		n := "ops"
		if len(name) > 0 {
			n = name[0]
		}
		c := onSwitch(eosStep("conn3x_ios_user", map[string]cty.Value{"name": cty.StringVal(n), "ssh_keys": k}, nil), conn)
		p := planIOSUser(providers.PlanResourceChangeRequest{PriorState: cty.NullVal(c.Type()), ProposedNewState: c, Config: c})
		return applyIOSUser(ctx, providers.ApplyResourceChangeRequest{PriorState: cty.NullVal(c.Type()), PlannedState: p.PlannedState, Config: c}).Diagnostics.Err()
	}
	for name, k := range map[string]cty.Value{"empty": keys(), "without the login's": keys(other)} {
		if err := run(k); err == nil || !strings.Contains(err.Error(), "which ssh_keys doesn't list") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The login's name in another case is still the login.
	if err := run(keys(), "Ops"); err == nil || !strings.Contains(err.Error(), "which ssh_keys doesn't list") {
		t.Errorf("Ops: %v", err)
	}
	if strings.Contains(f.config(), "pubkey-chain") {
		t.Fatalf("a refused change reached the device:\n%s", f.config())
	}
	if err := run(keys(other, mine)); err != nil {
		t.Fatal(err)
	}
	want, _ := ios.KeyHash(mine)
	if !strings.Contains(f.config(), "  key-hash "+want) {
		t.Errorf("the login's key isn't on the device:\n%s", f.config())
	}

	user := ios.User{Name: "ops", SSHKeys: []string{mine}}
	at := func(edit func(map[string]cty.Value)) cty.Value {
		vals := conn.AsValueMap()
		edit(vals)
		return onSwitch(eosStep("conn3x_ios_user", nil, nil), cty.ObjectVal(vals))
	}
	if l := iosLogin(ctx, at(func(m map[string]cty.Value) { m["port"] = cty.NumberIntVal(1) }), user); !l.KeyUnknown || l.Name != "ops" {
		t.Errorf("a login that fails: %+v", l)
	}
	if l := iosLogin(ctx, at(func(map[string]cty.Value) {}), user); l.Key != want || l.KeyUnknown {
		t.Errorf("the login's key: %+v, want %s", l, want)
	}
	// No key that logged in is a password login only with a password.
	if k, unknown := loginKeyHash(nil, true); k != "" || unknown {
		t.Errorf("password login: %q %v", k, unknown)
	}
	if _, unknown := loginKeyHash(nil, false); !unknown {
		t.Error("no key and no password counted as known")
	}
	if k, unknown := loginKeyHash(signer.PublicKey(), false); k != want || unknown {
		t.Errorf("key login: %q %v", k, unknown)
	}
	// A key type IOS's key-hash doesn't take can't be checked.
	if _, unknown := loginKeyHash(dssKey{}, true); !unknown {
		t.Error("an ssh-dss login key counted as known")
	}
	for name, tc := range map[string]struct {
		become cty.Value
		file   cty.Value
		enable bool
	}{
		"become with a password file":    {cty.True, cty.StringVal("/x/enable"), true},
		"become without a password file": {cty.True, cty.NullVal(cty.String), false},
		"no become":                      {cty.False, cty.NullVal(cty.String), false},
	} {
		v := at(func(m map[string]cty.Value) { m["become"], m["become_password_file"] = tc.become, tc.file })
		if l := iosLogin(ctx, v, ios.User{Name: "ops"}); l.Enable != tc.enable {
			t.Errorf("%s: Enable = %v", name, l.Enable)
		}
	}
}

// dssKey is a login key of a type ios.KeyHash doesn't take.
type dssKey struct{ gossh.PublicKey }

func (dssKey) Type() string    { return "ssh-dss" }
func (dssKey) Marshal() []byte { return []byte("\x00\x00\x00\x07ssh-dss") }

// Before anything is typed, apply refuses a name the device spells in
// another case, which IOS would take as that account, and a secret for an
// account holding a password line, which IOS refuses (IOL-XE 26.02.1).
func TestIOSUserRefusesWhatTheDeviceWouldMerge(t *testing.T) {
	t.Setenv(hmacKeyEnv, strings.Repeat("k", 32))
	const running = "hostname r1\nusername ops privilege 15 secret 9 $9$opsopsopsopsop$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ\nusername admin privilege 15 secret 9 $9$admadmadmadmad$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ\nusername legacy privilege 3 password 7 0822455D0A16\n"
	f, conn := newFakeIOSDevice(t, running)
	for name, tc := range map[string]struct {
		attrs map[string]cty.Value
		want  string
	}{
		"Admin over admin":        {map[string]cty.Value{"name": cty.StringVal("Admin")}, "the device has the account admin"},
		"a secret over password7": {map[string]cty.Value{"name": cty.StringVal("legacy"), "password_wo": cty.StringVal("New-Pass-1")}, "has a password line"},
	} {
		c := onSwitch(eosStep("conn3x_ios_user", tc.attrs, nil), conn)
		p := planIOSUser(providers.PlanResourceChangeRequest{PriorState: cty.NullVal(c.Type()), ProposedNewState: c, Config: c})
		if err := applyIOSUser(ctx, providers.ApplyResourceChangeRequest{PriorState: cty.NullVal(c.Type()), PlannedState: p.PlannedState, Config: c}).Diagnostics.Err(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if f.config() != running {
		t.Errorf("a refused change reached the device:\n%s", f.config())
	}
}
