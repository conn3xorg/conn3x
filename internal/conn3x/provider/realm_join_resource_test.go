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

// realmHost is a host whose domain a test can see: realm list answers from
// domain, join and leave set it, and every script and its stdin are kept.
type realmHost struct {
	mu      sync.Mutex
	domain  string
	scripts []string
	stdins  []string
}

func (r *realmHost) ssh(t *testing.T) map[string]cty.Value {
	s := sshtest.New(t)
	s.SetExec(func(cmd string, stdin []byte) (string, int) {
		r.mu.Lock()
		defer r.mu.Unlock()
		cmd = strings.ReplaceAll(strings.ReplaceAll(cmd, `'\\'`, `\`), `'\''`, "'")
		r.scripts = append(r.scripts, cmd)
		r.stdins = append(r.stdins, string(stdin))
		switch {
		case strings.Contains(cmd, "realm join"):
			if string(stdin) != "s3cret-pw\n" {
				return "realm: Couldn't join realm: Invalid password", 1
			}
			d := cmd[strings.LastIndex(cmd, " '")+2:]
			r.domain = d[:strings.Index(d, "'")]
		case strings.Contains(cmd, "realm leave"):
			r.domain = ""
		case strings.Contains(cmd, "realm list") && r.domain != "":
			return r.domain + "\n  type: kerberos\n  domain-name: " + r.domain + "\n  configured: kerberos-member\n", 0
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

func (r *realmHost) ran(what string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, s := range r.scripts {
		if strings.Contains(s, what) {
			n++
		}
	}
	return n
}

const realmType = "conn3x_realm_join"

func realmStep(host map[string]cty.Value, extra map[string]cty.Value) cty.Value {
	attrs := map[string]cty.Value{"domain": cty.StringVal("ad.example.com"), "username": cty.StringVal("joiner"), "password_wo": cty.StringVal("s3cret-pw")}
	for k, v := range extra {
		attrs[k] = v
	}
	return eosStep(realmType, attrs, host)
}

func realmPlan(t *testing.T, prior, cfg cty.Value) providers.PlanResourceChangeResponse {
	t.Helper()
	p, _ := New()
	proposed := cfg.AsValueMap()
	proposed["password_wo"] = cty.NullVal(cty.String)
	if !prior.IsNull() {
		proposed["id"], proposed["revision"], proposed["in_sync"] = prior.GetAttr("id"), prior.GetAttr("revision"), prior.GetAttr("in_sync")
		if proposed["on_remove"].IsNull() {
			proposed["on_remove"] = prior.GetAttr("on_remove")
		}
	}
	resp := p.PlanResourceChange(ctx, providers.PlanResourceChangeRequest{TypeName: realmType, PriorState: prior, ProposedNewState: cty.ObjectVal(proposed), Config: cfg})
	if resp.Diagnostics.HasErrors() {
		t.Fatalf("plan: %v", resp.Diagnostics.Err())
	}
	return resp
}

// A host joins with the password on stdin only, then plans no change, and a
// second apply doesn't join again.
func TestRealmJoinJoins(t *testing.T) {
	h := &realmHost{}
	host := h.ssh(t)
	state, err := unitCreate(t, realmType, realmStep(host, nil))
	if err != nil {
		t.Fatal(err)
	}
	if h.domain != "ad.example.com" || h.ran("realm join") != 1 || !state.GetAttr("in_sync").True() {
		t.Fatalf("joined %q %d times, state %#v", h.domain, h.ran("realm join"), state)
	}
	for i, s := range h.scripts {
		if strings.Contains(s, "s3cret") {
			t.Errorf("script %d holds the password:\n%s", i, s)
		}
		if !strings.Contains(s, "realm join") && h.stdins[i] != "" {
			t.Errorf("script %d got stdin %q", i, h.stdins[i])
		}
	}
	if !state.GetAttr("password_wo").IsNull() || strings.Contains(state.GoString(), "s3cret") {
		t.Errorf("the password reached state: %#v", state)
	}
	if state, err = unitRead(realmType, state); err != nil || !state.GetAttr("in_sync").True() {
		t.Fatalf("read %#v, %v", state, err)
	}
	plan := realmPlan(t, state, realmStep(host, map[string]cty.Value{"password_wo": cty.StringVal("another")}))
	if !plan.PlannedState.RawEquals(state) || len(plan.RequiresReplace) != 0 {
		t.Errorf("a new password planned a change:\n%#v\n%#v", state, plan.PlannedState)
	}
	if strings.Contains(plan.PlannedState.GoString(), "s3cret") {
		t.Error("the password reached the plan")
	}
	// Drift: someone left by hand. The plan shows it, and the apply joins.
	h.domain = ""
	if state, err = unitRead(realmType, state); err != nil || state.GetAttr("in_sync").True() {
		t.Fatalf("read after leaving %#v, %v", state, err)
	}
	cfg := realmStep(host, nil)
	plan = realmPlan(t, state, cfg)
	p, _ := New()
	if resp := p.ApplyResourceChange(ctx, providers.ApplyResourceChangeRequest{TypeName: realmType, PriorState: state, PlannedState: plan.PlannedState, Config: cfg}); resp.Diagnostics.HasErrors() || h.domain != "ad.example.com" {
		t.Errorf("rejoin: %v, domain %q", resp.Diagnostics.Err(), h.domain)
	}
}

// A wrong password fails without the password in the error.
func TestRealmJoinWrongPassword(t *testing.T) {
	h := &realmHost{}
	_, err := unitCreate(t, realmType, realmStep(h.ssh(t), map[string]cty.Value{"password_wo": cty.StringVal("wrong-s3cret")}))
	if err == nil || !strings.Contains(err.Error(), "Invalid password") || strings.Contains(err.Error(), "s3cret") {
		t.Errorf("got %v", err)
	}
}

// A host in another domain is refused, not moved.
func TestRealmJoinRefusesAnotherDomain(t *testing.T) {
	h := &realmHost{domain: "corp.example.org"}
	_, err := unitCreate(t, realmType, realmStep(h.ssh(t), nil))
	if err == nil || !strings.Contains(err.Error(), "already joined to corp.example.org") || h.ran("realm join") != 0 || h.ran("realm leave") != 0 {
		t.Errorf("got %v, ran %q", err, h.scripts)
	}
}

// A new domain on a joined step plans an update, never a replacement, and
// the apply refuses it without reaching the host.
func TestRealmJoinRefusesANewDomain(t *testing.T) {
	h := &realmHost{}
	host := h.ssh(t)
	state, err := unitCreate(t, realmType, realmStep(host, map[string]cty.Value{"on_remove": cty.StringVal("leave")}))
	if err != nil {
		t.Fatal(err)
	}
	cfg := realmStep(host, map[string]cty.Value{"domain": cty.StringVal("new.example.com"), "on_remove": cty.StringVal("leave")})
	plan := realmPlan(t, state, cfg)
	if len(plan.RequiresReplace) != 0 || !keepsIdentity[realmType] {
		t.Errorf("a new domain replaces: %v, or a new port can", plan.RequiresReplace)
	}
	ran := len(h.scripts)
	p, _ := New()
	resp := p.ApplyResourceChange(ctx, providers.ApplyResourceChangeRequest{TypeName: realmType, PriorState: state, PlannedState: plan.PlannedState, Config: cfg})
	if err := resp.Diagnostics.Err(); err == nil || !strings.Contains(err.Error(), "domain changed from ad.example.com to new.example.com") {
		t.Errorf("got %v", err)
	}
	if len(h.scripts) != ran || h.domain != "ad.example.com" || resp.NewState.GetAttr("domain").AsString() != "ad.example.com" {
		t.Errorf("reached the host: %q, domain %q", h.scripts[ran:], h.domain)
	}
	// A new host is refused the same way.
	cfg = realmStep(host, map[string]cty.Value{"on_remove": cty.StringVal("leave")})
	moved := cfg.AsValueMap()
	ssh := moved["ssh"].AsValueMap()
	ssh["host"] = cty.StringVal("192.0.2.9")
	moved["ssh"] = cty.ObjectVal(ssh)
	if plan := realmPlan(t, state, cty.ObjectVal(moved)); len(plan.RequiresReplace) != 0 {
		t.Errorf("a new host replaces: %v", plan.RequiresReplace)
	} else if err := sameRealm(state, plan.PlannedState); err == nil || !strings.Contains(err.Error(), "another machine") {
		t.Errorf("a new host: %v", err)
	}
}

func TestRealmJoinRemoval(t *testing.T) {
	p, _ := New()
	for _, c := range []struct {
		onRemove string
		want     string
	}{{onRemoveForget, "ad.example.com"}, {onRemoveLeave, ""}} {
		h := &realmHost{}
		state, err := unitCreate(t, realmType, realmStep(h.ssh(t), map[string]cty.Value{"on_remove": cty.StringVal(c.onRemove)}))
		if err != nil {
			t.Fatal(err)
		}
		ran := len(h.scripts)
		resp := p.ApplyResourceChange(ctx, providers.ApplyResourceChangeRequest{TypeName: realmType, PriorState: state, PlannedState: cty.NullVal(state.Type())})
		if resp.Diagnostics.HasErrors() {
			t.Fatal(resp.Diagnostics.Err())
		}
		if h.domain != c.want {
			t.Errorf("on_remove %s left domain %q", c.onRemove, h.domain)
		}
		if c.onRemove == onRemoveForget && len(h.scripts) != ran {
			t.Errorf("forget reached the host: %q", h.scripts[ran:])
		}
		if c.onRemove == onRemoveLeave && (h.ran("realm leave --unattended 'ad.example.com'") != 1 || h.ran("--remove") != 0) {
			t.Errorf("leave ran %q", h.scripts[ran:])
		}
	}
}

func TestRealmJoinValidate(t *testing.T) {
	p, _ := New()
	str := cty.StringVal
	for name, c := range map[string]struct {
		attrs map[string]cty.Value
		want  string
	}{
		"domain":        {map[string]cty.Value{"domain": str("ad;reboot")}, "Invalid domain"},
		"username":      {map[string]cty.Value{"username": str("a b")}, "Invalid username"},
		"ou":            {map[string]cty.Value{"ou": str("OU=a\nb")}, "Invalid ou"},
		"computer_name": {map[string]cty.Value{"computer_name": str("much-too-long-name")}, "Invalid computer_name"},
		"password":      {map[string]cty.Value{"password_wo": str("a\nb")}, "Invalid password_wo"},
		"on_remove":     {map[string]cty.Value{"on_remove": str("delete")}, `on_remove must be "forget" or "leave"`},
	} {
		resp := p.ValidateResourceConfig(ctx, providers.ValidateResourceConfigRequest{TypeName: realmType, Config: realmStep(nil, c.attrs)})
		err := resp.Diagnostics.Err()
		if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "a\nb") && name == "password" {
			t.Errorf("%s: got %v, want %q", name, err, c.want)
		}
	}
	for name, attrs := range map[string]map[string]cty.Value{
		"plain":          nil,
		"everything":     {"ou": str("OU=Linux,DC=ad,DC=example,DC=com"), "computer_name": str("WEB01"), "on_remove": str("leave")},
		"no password":    {"password_wo": cty.NullVal(cty.String)},
		"ephemeral":      {"password_wo": cty.UnknownVal(cty.String)},
		"realm in name":  {"username": str("joiner@CORP.EXAMPLE.COM")},
		"forget":         {"on_remove": str("forget")},
		"shell password": {"password_wo": str(`p@ss;$(id)'"`)},
	} {
		if resp := p.ValidateResourceConfig(ctx, providers.ValidateResourceConfigRequest{TypeName: realmType, Config: realmStep(nil, attrs)}); resp.Diagnostics.HasErrors() {
			t.Errorf("%s: %v", name, resp.Diagnostics.Err())
		}
	}
}
