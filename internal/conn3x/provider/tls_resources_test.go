// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/providers"
)

func TestTLSDHParamsPlanAndValidate(t *testing.T) {
	r := resourceTypes["conn3x_tls_dh_params"]
	cfg := objFor(r.schema(), map[string]cty.Value{"path": cty.StringVal("/etc/ssl/dh.pem")})
	created := r.plan(providers.PlanResourceChangeRequest{PriorState: cty.NullVal(cfg.Type()), ProposedNewState: cfg, Config: cfg}).PlannedState
	if got := created.GetAttr("size"); !got.IsNull() {
		t.Fatalf("unset optional size became %#v", got)
	}
	if got := tlsDHParamsFrom(created).WithDefaults().Size; got != 2048 {
		t.Fatalf("default size = %d, want 2048", got)
	}
	if got := created.GetAttr("id"); !got.RawEquals(cty.StringVal("203.0.113.10:tls_dh_params:/etc/ssl/dh.pem")) {
		t.Fatalf("id = %#v", got)
	}
	prior := withSync(created, true)
	next := objFor(r.schema(), map[string]cty.Value{"path": cty.StringVal("/etc/ssl/dh.pem"), "size": cty.NumberIntVal(4096)})
	resp := r.plan(providers.PlanResourceChangeRequest{PriorState: prior, ProposedNewState: next, Config: next})
	if len(resp.RequiresReplace) != 0 || resp.PlannedState.GetAttr("in_sync").IsKnown() {
		t.Errorf("size change must plan an update: replace %v, in_sync %#v", resp.RequiresReplace, resp.PlannedState.GetAttr("in_sync"))
	}
	defaultAgain := r.plan(providers.PlanResourceChangeRequest{PriorState: withSync(resp.PlannedState, true), ProposedNewState: cfg, Config: cfg})
	if size := defaultAgain.PlannedState.GetAttr("size"); size.IsKnown() && !size.IsNull() {
		t.Errorf("removing explicit size did not restore the default: %#v", size)
	}
	if defaultAgain.PlannedState.GetAttr("in_sync").IsKnown() {
		t.Error("removing explicit size should plan the default size")
	}
	for _, size := range []int64{1024, 2050, 8448} {
		bad := objFor(r.schema(), map[string]cty.Value{"path": cty.StringVal("/etc/ssl/dh.pem"), "size": cty.NumberIntVal(size)})
		if diags := r.validate(bad); !diags.HasErrors() {
			t.Errorf("accepted size %d", size)
		}
	}
	both := objFor(r.schema(), map[string]cty.Value{"path": cty.StringVal("/etc/ssl/dh.pem"), "size": cty.NumberIntVal(3072), "named_group": cty.StringVal("ffdhe3072")})
	if diags := r.validate(both); !diags.HasErrors() {
		t.Error("accepted size together with named_group")
	}
	named := objFor(r.schema(), map[string]cty.Value{"path": cty.StringVal("/etc/ssl/dh.pem"), "named_group": cty.StringVal("ffdhe3072")})
	if diags := r.validate(named); diags.HasErrors() {
		t.Errorf("rejected named_group: %v", diags.Err())
	}
	resp = r.plan(providers.PlanResourceChangeRequest{PriorState: prior, ProposedNewState: named, Config: named})
	if len(resp.RequiresReplace) != 0 || resp.PlannedState.GetAttr("in_sync").IsKnown() {
		t.Errorf("setting named_group must plan an update: replace %v, in_sync %#v", resp.RequiresReplace, resp.PlannedState.GetAttr("in_sync"))
	}
}

const signedType = "conn3x_tls_locally_signed_cert"

// signedHost holds a CA, a request and, once signed, the certificate, as
// openssl made them; readSigned answers a read with them.
type signedHost struct {
	mu                       sync.Mutex
	csr, ca, cert, signedPEM string
	signed                   int
	scripts                  []string
}

var signedMarker = regexp.MustCompile(`--conn3x-[0-9a-f]{24}--`)

func (h *signedHost) answer(script string) (string, int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.scripts = append(h.scripts, script)
	if strings.Contains(script, "openssl x509 -req") {
		h.cert, h.signed = h.signedPEM, h.signed+1
		return "", 0
	}
	m := signedMarker.FindString(script)
	if m == "" {
		return "", 0
	}
	sep, out := "\n"+m+"\n", ""
	if h.cert != "" {
		out = "644 root root\n" + h.cert
	}
	return out + sep + h.csr + sep + h.ca + sep + "600" + sep, 0
}

func signedFixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "modules", "tls", "testdata", "signed", "debian13", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestTLSLocallySignedCertSignsAndRenews(t *testing.T) {
	h := &signedHost{csr: signedFixture(t, "web.csr"), ca: signedFixture(t, "ca.crt"), signedPEM: signedFixture(t, "web.crt")}
	block, _ := pem.Decode([]byte(h.signedPEM))
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	defer func(old func() time.Time) { tlsNow = old }(tlsNow)
	tlsNow = func() time.Time { return cert.NotBefore.Add(time.Hour) }
	host := unitHost(t, h.answer)
	step := func(extra map[string]cty.Value) cty.Value {
		attrs := map[string]cty.Value{"path": cty.StringVal("/etc/ssl/web.crt"), "csr_path": cty.StringVal("/etc/ssl/web.csr"),
			"ca_cert_path": cty.StringVal("/etc/ssl/ca.crt"), "ca_key_path": cty.StringVal("/etc/ssl/ca.key"), "days": cty.NumberIntVal(10), "renew_before_days": cty.NumberIntVal(5)}
		for k, v := range extra {
			attrs[k] = v
		}
		return eosStep(signedType, attrs, host)
	}
	plan := func(prior, cfg cty.Value) providers.PlanResourceChangeResponse {
		t.Helper()
		proposed := cfg.AsValueMap()
		for _, a := range []string{"id", "revision", "on_remove", "cert_pem", "not_after", "in_sync"} {
			if proposed[a].IsNull() {
				proposed[a] = prior.GetAttr(a)
			}
		}
		p, _ := New()
		resp := p.PlanResourceChange(ctx, providers.PlanResourceChangeRequest{TypeName: signedType, PriorState: prior, ProposedNewState: cty.ObjectVal(proposed), Config: cfg})
		if resp.Diagnostics.HasErrors() {
			t.Fatalf("plan: %v", resp.Diagnostics.Err())
		}
		return resp
	}

	cfg := step(nil)
	state, err := unitCreate(t, signedType, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if h.signed != 1 || state.GetAttr("cert_pem").AsString() != h.signedPEM || state.GetAttr("not_after").AsString() != cert.NotAfter.UTC().Format(time.RFC3339) || !state.GetAttr("in_sync").True() {
		t.Fatalf("signed %d times, state %#v", h.signed, state)
	}
	for _, s := range h.scripts {
		if strings.Contains(s, "PRIVATE KEY") {
			t.Errorf("a script holds a private key:\n%s", s)
		}
	}
	if state, err = unitRead(signedType, state); err != nil || !state.GetAttr("in_sync").True() {
		t.Fatalf("read %#v, %v", state, err)
	}
	if p := plan(state, cfg); !p.PlannedState.RawEquals(state) {
		t.Errorf("a fresh certificate planned a change:\n%#v\n%#v", state, p.PlannedState)
	}
	if p := plan(state, step(map[string]cty.Value{"path": cty.StringVal("/etc/ssl/other.crt")})); len(p.RequiresReplace) != 1 {
		t.Errorf("a new path replaces: %v", p.RequiresReplace)
	}

	// A new request on the host: refresh finds the certificate out of
	// sync, and the plan signs it again, in place.
	h.csr = signedFixture(t, "web2.csr")
	if state, err = unitRead(signedType, state); err != nil || state.GetAttr("in_sync").True() {
		t.Fatalf("a certificate for the old request is in sync: %#v, %v", state, err)
	}
	if p := plan(state, cfg); p.PlannedState.GetAttr("cert_pem").IsKnown() || len(p.RequiresReplace) != 0 {
		t.Errorf("no new certificate planned: %#v, replace %v", p.PlannedState, p.RequiresReplace)
	}

	// Inside renew_before_days, likewise.
	h.csr = signedFixture(t, "web.csr")
	tlsNow = func() time.Time { return cert.NotAfter.Add(-4 * 24 * time.Hour) }
	if state, err = unitRead(signedType, state); err != nil || state.GetAttr("in_sync").True() {
		t.Fatalf("4 days left with 5 days' notice is in sync: %#v, %v", state, err)
	}

	r := resourceTypes[signedType]
	for attr, v := range map[string]string{"ca_key_path": "ca.key", "csr_path": "/etc/ssl/web.crt"} {
		if d := r.validate(step(map[string]cty.Value{attr: cty.StringVal(v)})); !d.HasErrors() {
			t.Errorf("%s = %q validated", attr, v)
		}
	}
}
