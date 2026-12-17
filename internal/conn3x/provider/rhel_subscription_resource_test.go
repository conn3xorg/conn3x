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

// rhelHost is a RHEL host whose registration a test can see: identity
// answers from registered, a registration sets it, and every script and
// its stdin are kept.
type rhelHost struct {
	mu         sync.Mutex
	id         string
	registered bool
	scripts    []string
	stdins     []string
}

func (r *rhelHost) ssh(t *testing.T) map[string]cty.Value {
	s := sshtest.New(t)
	s.SetExec(func(cmd string, stdin []byte) (string, int) {
		r.mu.Lock()
		defer r.mu.Unlock()
		cmd = strings.ReplaceAll(strings.ReplaceAll(cmd, `'\\'`, `\`), `'\''`, "'")
		r.scripts = append(r.scripts, cmd)
		r.stdins = append(r.stdins, string(stdin))
		switch {
		case r.id != "rhel":
			return r.id, 3
		case strings.Contains(cmd, "RegisterWithActivationKeys"):
			r.registered = true
		case strings.Contains(cmd, "subscription-manager unregister"):
			r.registered = false
		case strings.Contains(cmd, "subscription-manager identity"):
			if r.registered {
				return "registered\n", 0
			}
			return "unregistered\n", 0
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

func (r *rhelHost) ran(what string) int {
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

const rhelType = "conn3x_rhel_subscription"

func rhelStep(host map[string]cty.Value, extra map[string]cty.Value) cty.Value {
	attrs := map[string]cty.Value{"org_id": cty.StringVal("1234567"), "activation_key_wo": cty.StringVal("s3cret-key")}
	for k, v := range extra {
		attrs[k] = v
	}
	return eosStep(rhelType, attrs, host)
}

func rhelPlan(t *testing.T, prior, cfg cty.Value) providers.PlanResourceChangeResponse {
	t.Helper()
	p, _ := New()
	proposed := cfg.AsValueMap()
	for _, a := range []string{"activation_key_wo", "password_wo"} {
		proposed[a] = cty.NullVal(cty.String)
	}
	if !prior.IsNull() {
		proposed["id"], proposed["revision"], proposed["registered"] = prior.GetAttr("id"), prior.GetAttr("revision"), prior.GetAttr("registered")
		proposed["on_remove"] = prior.GetAttr("on_remove")
	}
	resp := p.PlanResourceChange(ctx, providers.PlanResourceChangeRequest{TypeName: rhelType, PriorState: prior, ProposedNewState: cty.ObjectVal(proposed), Config: cfg})
	if resp.Diagnostics.HasErrors() {
		t.Fatalf("plan: %v", resp.Diagnostics.Err())
	}
	return resp
}

// An unregistered host registers with the key on stdin only, and then plans
// no change; a new key alone doesn't register it again.
func TestRHELSubscriptionRegisters(t *testing.T) {
	h := &rhelHost{id: "rhel"}
	host := h.ssh(t)
	state, err := unitCreate(t, rhelType, rhelStep(host, nil))
	if err != nil {
		t.Fatal(err)
	}
	if h.ran("RegisterWithActivationKeys") != 1 || !state.GetAttr("registered").True() {
		t.Fatalf("registered %d times, state %#v", h.ran("RegisterWithActivationKeys"), state)
	}
	for i, s := range h.scripts {
		if strings.Contains(s, "s3cret-key") {
			t.Errorf("script %d holds the key:\n%s", i, s)
		}
		if strings.Contains(s, "RegisterWithActivationKeys") && !strings.Contains(h.stdins[i], `"s3cret-key"`) {
			t.Errorf("the key wasn't on stdin: %q", h.stdins[i])
		}
		if !strings.Contains(s, "RegisterWithActivationKeys") && h.stdins[i] != "" {
			t.Errorf("script %d got stdin %q", i, h.stdins[i])
		}
	}
	if !state.GetAttr("activation_key_wo").IsNull() || strings.Contains(state.GoString(), "s3cret") {
		t.Errorf("the key reached state: %#v", state)
	}

	state, err = unitRead(rhelType, state)
	if err != nil {
		t.Fatal(err)
	}
	plan := rhelPlan(t, state, rhelStep(host, map[string]cty.Value{"activation_key_wo": cty.StringVal("a-new-key")}))
	if !plan.PlannedState.RawEquals(state) || len(plan.RequiresReplace) != 0 {
		t.Errorf("a new key planned a change:\n%#v\n%#v", state, plan.PlannedState)
	}
}

// A host someone unregistered by hand plans a registration.
func TestRHELSubscriptionDrift(t *testing.T) {
	h := &rhelHost{id: "rhel", registered: true}
	host := h.ssh(t)
	state, err := unitCreate(t, rhelType, rhelStep(host, nil))
	if err != nil {
		t.Fatal(err)
	}
	if h.ran("RegisterWithActivationKeys") != 0 {
		t.Error("registered a registered host")
	}
	h.registered = false
	if state, err = unitRead(rhelType, state); err != nil || state.GetAttr("registered").True() {
		t.Fatalf("read %#v, %v", state, err)
	}
	plan := rhelPlan(t, state, rhelStep(host, nil))
	if plan.PlannedState.RawEquals(state) {
		t.Error("an unregistered host planned no change")
	}
	if plan = rhelPlan(t, state, rhelStep(host, map[string]cty.Value{"org_id": cty.StringVal("7654321")})); len(plan.RequiresReplace) != 1 {
		t.Errorf("a new org replaces: %v", plan.RequiresReplace)
	}
}

func TestRHELSubscriptionNotRHEL(t *testing.T) {
	h := &rhelHost{id: "rocky"}
	host := h.ssh(t)
	_, err := unitCreate(t, rhelType, rhelStep(host, nil))
	if err == nil || !strings.Contains(err.Error(), host["host"].AsString()) || !strings.Contains(err.Error(), `"rocky"`) {
		t.Errorf("got %v", err)
	}
}

func TestRHELSubscriptionRemoval(t *testing.T) {
	h := &rhelHost{id: "rhel", registered: true}
	host := h.ssh(t)
	p, _ := New()
	for _, c := range []struct {
		onRemove string
		want     bool
	}{{onRemoveForget, true}, {onRemoveDelete, false}} {
		state, err := unitCreate(t, rhelType, rhelStep(host, map[string]cty.Value{"on_remove": cty.StringVal(c.onRemove)}))
		if err != nil {
			t.Fatal(err)
		}
		resp := p.ApplyResourceChange(ctx, providers.ApplyResourceChangeRequest{TypeName: rhelType, PriorState: state, PlannedState: cty.NullVal(state.Type())})
		if resp.Diagnostics.HasErrors() {
			t.Fatal(resp.Diagnostics.Err())
		}
		if h.registered != c.want {
			t.Errorf("on_remove %s left registered = %v", c.onRemove, h.registered)
		}
	}
}

func TestRHELSubscriptionValidate(t *testing.T) {
	p, _ := New()
	str := cty.StringVal
	null := cty.NullVal(cty.String)
	for name, c := range map[string]struct {
		attrs map[string]cty.Value
		want  string
	}{
		"nothing":        {map[string]cty.Value{"org_id": null, "activation_key_wo": null}, "set org_id and activation_key_wo"},
		"both":           {map[string]cty.Value{"username": str("u"), "password_wo": str("p")}, "not both"},
		"key, no org":    {map[string]cty.Value{"org_id": null}, "needs org_id"},
		"key with user":  {map[string]cty.Value{"username": str("u")}, "username goes with password_wo"},
		"empty key":      {map[string]cty.Value{"activation_key_wo": str(" , ")}, "holds no key"},
		"password alone": {map[string]cty.Value{"activation_key_wo": null, "password_wo": str("p")}, "needs username"},
		"empty org":      {map[string]cty.Value{"org_id": str("")}, "org_id must not be empty"},
		"on_remove":      {map[string]cty.Value{"on_remove": str("unregister")}, "on_remove must be"},
	} {
		resp := p.ValidateResourceConfig(ctx, providers.ValidateResourceConfigRequest{TypeName: rhelType, Config: rhelStep(nil, c.attrs)})
		if err := resp.Diagnostics.Err(); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", name, err, c.want)
		}
	}
	for name, attrs := range map[string]map[string]cty.Value{
		"key":            nil,
		"password":       {"org_id": null, "activation_key_wo": null, "username": str("u"), "password_wo": str("p")},
		"password, org":  {"activation_key_wo": null, "username": str("u"), "password_wo": str("p")},
		"ephemeral key":  {"activation_key_wo": cty.UnknownVal(cty.String)},
		"remove deletes": {"on_remove": str(onRemoveDelete)},
	} {
		if resp := p.ValidateResourceConfig(ctx, providers.ValidateResourceConfigRequest{TypeName: rhelType, Config: rhelStep(nil, attrs)}); resp.Diagnostics.HasErrors() {
			t.Errorf("%s: %v", name, resp.Diagnostics.Err())
		}
	}
}
