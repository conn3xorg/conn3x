// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zclconf/go-cty/cty"
	gossh "golang.org/x/crypto/ssh"

	"github.com/opentofu/opentofu/internal/providers"
)

const certType = "conn3x_ssh_certificate"

func certSigner(t *testing.T) gossh.Signer {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := gossh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func authLine(k gossh.PublicKey) string {
	return strings.TrimSpace(string(gossh.MarshalAuthorizedKey(k)))
}

// certHost is a CA host: reads answer with its certificate, CA key and the
// host key, and signing makes a certificate as ssh-keygen would for the
// step's settings, a host certificate for web1 valid for 52 weeks.
type certHost struct {
	mu        sync.Mutex
	ca, key   gossh.Signer
	cert      string
	caMode    string
	signed    int
	scripts   []string
	validDays int
}

func (c *certHost) answer(script string) (string, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.scripts = append(c.scripts, script)
	switch {
	case strings.Contains(script, "ssh-keygen -q -s"):
		cert := &gossh.Certificate{Key: c.key.PublicKey(), CertType: gossh.HostCert, KeyId: "web1", ValidPrincipals: []string{"web1"},
			ValidBefore: uint64(time.Now().Add(time.Duration(c.validDays) * 24 * time.Hour).Unix())}
		if err := cert.SignCert(rand.Reader, c.ca); err != nil {
			return err.Error(), 1
		}
		c.cert, c.signed = authLine(cert), c.signed+1
		return "", 0
	case strings.Contains(script, "--conn3x-section--"):
		out := ""
		if c.cert != "" {
			out = "644 root root\n" + c.cert + "\n"
		}
		return out + "--conn3x-section--\n" + c.caMode + "\n" + authLine(c.ca.PublicKey()) + "\n--conn3x-section--\n" + authLine(c.key.PublicKey()) + " root@web1\n--conn3x-section--\n", 0
	}
	return "", 0
}

func certStep(host map[string]cty.Value, extra map[string]cty.Value) cty.Value {
	attrs := map[string]cty.Value{"type": cty.StringVal("host"), "signing_key_path": cty.StringVal("/etc/ssh/host_ca"),
		"public_key_path": cty.StringVal("/etc/ssh/ssh_host_ed25519_key.pub"), "identifier": cty.StringVal("web1"),
		"principals": cty.ListVal([]cty.Value{cty.StringVal("web1")}), "valid_to": cty.StringVal("+52w"), "renew_before": cty.StringVal("4w")}
	for k, v := range extra {
		attrs[k] = v
	}
	return eosStep(certType, attrs, host)
}

func certPlan(t *testing.T, prior, cfg cty.Value) providers.PlanResourceChangeResponse {
	t.Helper()
	p, _ := New()
	proposed := cfg.AsValueMap()
	if !prior.IsNull() {
		for _, a := range []string{"id", "revision", "on_remove", "certificate", "ca_public_key", "ca_fingerprint", "not_after", "in_sync", "path"} {
			if proposed[a].IsNull() {
				proposed[a] = prior.GetAttr(a)
			}
		}
	}
	resp := p.PlanResourceChange(ctx, providers.PlanResourceChangeRequest{TypeName: certType, PriorState: prior, ProposedNewState: cty.ObjectVal(proposed), Config: cfg})
	if resp.Diagnostics.HasErrors() {
		t.Fatalf("plan: %v", resp.Diagnostics.Err())
	}
	return resp
}

func TestSSHCertificateSignsAndRenews(t *testing.T) {
	h := &certHost{ca: certSigner(t), key: certSigner(t), caMode: "600", validDays: 364}
	host := unitHost(t, h.answer)
	cfg := certStep(host, nil)
	state, err := unitCreate(t, certType, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if h.signed != 1 || state.GetAttr("path").AsString() != "/etc/ssh/ssh_host_ed25519_key-cert.pub" || state.GetAttr("certificate").AsString() != h.cert ||
		state.GetAttr("ca_fingerprint").AsString() != gossh.FingerprintSHA256(h.ca.PublicKey()) || state.GetAttr("ca_public_key").AsString() != authLine(h.ca.PublicKey()) || state.GetAttr("not_after").IsNull() {
		t.Fatalf("signed %d times, state %#v", h.signed, state)
	}
	for _, s := range h.scripts {
		if strings.Contains(s, "PRIVATE KEY") {
			t.Errorf("a script holds a private key:\n%s", s)
		}
	}

	state, err = unitRead(certType, state)
	if err != nil || !state.GetAttr("in_sync").True() {
		t.Fatalf("read %#v, %v", state, err)
	}
	if plan := certPlan(t, state, cfg); !plan.PlannedState.RawEquals(state) {
		t.Errorf("a fresh certificate planned a change:\n%#v\n%#v", state, plan.PlannedState)
	}
	for name, extra := range map[string]map[string]cty.Value{
		"principals": {"principals": cty.ListVal([]cty.Value{cty.StringVal("web1"), cty.StringVal("web1.example.com")})},
		"serial":     {"serial": cty.NumberIntVal(2)},
		"valid_to":   {"valid_to": cty.StringVal("+26w")},
		"CA":         {"signing_key_path": cty.StringVal("/etc/ssh/other_ca")},
	} {
		plan := certPlan(t, state, certStep(host, extra))
		if plan.PlannedState.GetAttr("in_sync").IsKnown() || plan.PlannedState.GetAttr("certificate").IsKnown() || len(plan.RequiresReplace) != 0 {
			t.Errorf("%s: no update planned: %#v, replace %v", name, plan.PlannedState, plan.RequiresReplace)
		}
	}
	if plan := certPlan(t, state, certStep(host, map[string]cty.Value{"path": cty.StringVal("/etc/ssh/web1-cert.pub")})); len(plan.RequiresReplace) != 1 {
		t.Errorf("a new path replaces: %v", plan.RequiresReplace)
	}

	// Within renew_before of the end, refresh finds it out of sync.
	h.validDays = 20
	h.answer("ssh-keygen -q -s")
	if state, err = unitRead(certType, state); err != nil || state.GetAttr("in_sync").True() {
		t.Fatalf("a certificate 20 days from its end is in sync: %#v, %v", state, err)
	}
	h.validDays = 364
	p, _ := New()
	plan := certPlan(t, state, cfg)
	resp := p.ApplyResourceChange(ctx, providers.ApplyResourceChangeRequest{TypeName: certType, PriorState: state, PlannedState: plan.PlannedState, Config: cfg})
	if resp.Diagnostics.HasErrors() || h.signed != 3 || !resp.NewState.GetAttr("in_sync").True() {
		t.Errorf("renewing: signed %d, %v", h.signed, resp.Diagnostics.Err())
	}
}

func TestSSHCertificateRefusesAnOpenCAKey(t *testing.T) {
	h := &certHost{ca: certSigner(t), key: certSigner(t), caMode: "644", validDays: 364}
	_, err := unitCreate(t, certType, certStep(unitHost(t, h.answer), nil))
	if err == nil || !strings.Contains(err.Error(), "the CA key /etc/ssh/host_ca has mode 0644") || h.signed != 0 {
		t.Errorf("got %v, signed %d", err, h.signed)
	}
}

func TestSSHCertificatePathWithPublicKey(t *testing.T) {
	key := authLine(certSigner(t).PublicKey())
	cfg := certStep(nil, map[string]cty.Value{"public_key_path": cty.NullVal(cty.String), "public_key": cty.StringVal(key), "path": cty.StringVal("/var/lib/ca/web1-cert.pub")})
	if plan := certPlan(t, cty.NullVal(cfg.Type()), cfg); plan.PlannedState.GetAttr("path").AsString() != "/var/lib/ca/web1-cert.pub" {
		t.Errorf("path %#v", plan.PlannedState.GetAttr("path"))
	}
	// A key another step makes isn't known until it has: the plan waits.
	cfg = certStep(nil, map[string]cty.Value{"public_key_path": cty.NullVal(cty.String), "public_key": cty.UnknownVal(cty.String), "path": cty.StringVal("/var/lib/ca/web1-cert.pub")})
	p, _ := New()
	if v := p.ValidateResourceConfig(ctx, providers.ValidateResourceConfigRequest{TypeName: certType, Config: cfg}); v.Diagnostics.HasErrors() {
		t.Errorf("validate with an unknown key: %v", v.Diagnostics.Err())
	}
	cfg = certStep(nil, map[string]cty.Value{"public_key_path": cty.UnknownVal(cty.String)})
	if plan := certPlan(t, cty.NullVal(cfg.Type()), cfg); plan.PlannedState.GetAttr("path").IsKnown() {
		t.Errorf("path from an unknown public_key_path: %#v", plan.PlannedState.GetAttr("path"))
	}
}

func TestSSHCertificateValidate(t *testing.T) {
	p, _ := New()
	str := cty.StringVal
	for want, extra := range map[string]map[string]cty.Value{
		"set one of public_key_path and public_key": {"public_key": str("ssh-ed25519 AAAA")},
		"path is required with public_key":          {"public_key_path": cty.NullVal(cty.String), "public_key": str(authLine(certSigner(t).PublicKey()))},
		`type "ca"`:                                 {"type": str("ca")},
		"serial -1 must be a whole number":          {"serial": cty.NumberIntVal(-1)},
		"serial 1.5 must be a whole number":         {"serial": cty.NumberFloatVal(1.5)},
		"options are for user certificates":         {"options": cty.ListVal([]cty.Value{str("no-pty")})},
		"renew_before needs a valid_to":             {"valid_to": str("forever")},
		"on_remove must be":                         {"on_remove": str("revoke")},
	} {
		resp := p.ValidateResourceConfig(ctx, providers.ValidateResourceConfigRequest{TypeName: certType, Config: certStep(nil, extra)})
		if err := resp.Diagnostics.Err(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want %q", err, want)
		}
	}
	if resp := p.ValidateResourceConfig(ctx, providers.ValidateResourceConfigRequest{TypeName: certType, Config: certStep(nil, nil)}); resp.Diagnostics.HasErrors() {
		t.Error(resp.Diagnostics.Err())
	}
}
