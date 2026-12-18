// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package tls

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/opentofu/opentofu/internal/conn3x/modules/moduletest"
)

// TestSignedCertOnHost makes a CA, a key and a request, and signs it, with
// the local openssl, as a host would. It needs Linux, for stat -c, and
// openssl.
func TestSignedCertOnHost(t *testing.T) {
	if _, err := exec.LookPath("openssl"); runtime.GOOS != "linux" || err != nil {
		t.Skip("needs Linux and openssl")
	}
	ctx, dir, r, now := context.Background(), t.TempDir(), moduletest.Local{}, time.Now()
	p := func(name string) string { return filepath.Join(dir, name) }
	for _, k := range []string{"ca.key", "web.key"} {
		if err := ApplyKey(ctx, r, Key{Path: p(k), Type: "ecdsa"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := ApplyCert(ctx, r, Cert{Path: p("ca.crt"), KeyPath: p("ca.key"), CommonName: "Test CA", IsCA: true, Days: 3650}, now); err != nil {
		t.Fatal(err)
	}
	csr := CSR{Path: p("web.csr"), KeyPath: p("web.key"), CommonName: "web1.test", DNSNames: []string{"web1.test", "web.test"}, IPs: []string{"10.0.0.5"}}
	if err := ApplyCSR(ctx, r, csr); err != nil {
		t.Fatal(err)
	}
	c := SignedCert{Path: p("certs/web.crt"), CSRPath: p("web.csr"), CACertPath: p("ca.crt"), CAKeyPath: p("ca.key"), Days: 90, RenewDays: 10}
	s, err := ApplySignedCert(ctx, r, c, now)
	if err != nil {
		t.Fatal(err)
	}
	if s.Mode != "0644" || s.Cert.IsCA || strings.Join(s.Cert.DNSNames, ",") != "web1.test,web.test" || s.NotAfter().Sub(now) < 89*24*time.Hour {
		t.Errorf("signed: mode %s, %+v", s.Mode, s.Cert)
	}
	if out, err := exec.Command("openssl", "verify", "-CAfile", p("ca.crt"), c.Path).CombinedOutput(); err != nil {
		t.Errorf("openssl verify: %s %v", out, err)
	}
	if left, _ := filepath.Glob(p("certs/.conn3x.*")); len(left) != 0 {
		t.Errorf("left behind %q", left)
	}
	if got, err := ReadSignedCert(ctx, r, c); err != nil || !c.Matches(got, now) {
		t.Errorf("read back: %+v, %v", got, err)
	}

	// A new request is signed anew; the same one is kept.
	before := s.PEM
	if s, err := ApplySignedCert(ctx, r, c, now); err != nil || s.PEM != before {
		t.Errorf("a matching certificate was signed again: %v", err)
	}
	csr.DNSNames = []string{"web1.test"}
	if err := ApplyCSR(ctx, r, csr); err != nil {
		t.Fatal(err)
	}
	if got, _ := ReadSignedCert(ctx, r, c); c.Matches(got, now) {
		t.Error("a certificate for the old request matched the new one")
	}
	if s, err := ApplySignedCert(ctx, r, c, now); err != nil || strings.Join(s.Cert.DNSNames, ",") != "web1.test" {
		t.Errorf("signed for the new request: %v", err)
	}

	// 300 names, more than argv takes, are signed; and of a file with two
	// requests, the one the read took.
	csr.DNSNames = nil
	for i := range 300 {
		csr.DNSNames = append(csr.DNSNames, "host-"+strconv.Itoa(i)+".a-rather-long-internal-domain.example")
	}
	if err := ApplyCSR(ctx, r, csr); err != nil {
		t.Fatal(err)
	}
	if s, err := ApplySignedCert(ctx, r, c, now); err != nil || len(s.Cert.DNSNames) != 300 {
		t.Fatalf("300 names: %v", err)
	}
	want, err := os.ReadFile(c.CSRPath)
	if err != nil {
		t.Fatal(err)
	}
	csr.DNSNames = []string{"decoy.test"}
	csr.Path = p("decoy.csr")
	if err := ApplyCSR(ctx, r, csr); err != nil {
		t.Fatal(err)
	}
	decoy, err := os.ReadFile(csr.Path)
	if err != nil {
		t.Fatal(err)
	}
	two := strings.ReplaceAll(string(decoy), "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST") + string(want)
	if err := os.WriteFile(c.CSRPath, []byte(two), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(c.Path); err != nil {
		t.Fatal(err)
	}
	if s, err := ApplySignedCert(ctx, r, c, now); err != nil || len(s.Cert.DNSNames) != 300 {
		t.Errorf("two requests in one file: %v", err)
	}

	// A CA key others can read is refused; so is a link at path, and a CA
	// key with a passphrase, without printing the key.
	if err := os.Chmod(p("ca.key"), 0o640); err != nil {
		t.Fatal(err)
	}
	other := c
	other.Path = p("other.crt")
	if _, err := ApplySignedCert(ctx, r, other, now); err == nil || !strings.Contains(err.Error(), "has mode 0640") {
		t.Errorf("a group-readable CA key: %v", err)
	}
	if err := os.Chmod(p("ca.key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(p("elsewhere"), other.Path); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplySignedCert(ctx, r, other, now); err == nil || !strings.Contains(err.Error(), "is a link") {
		t.Errorf("a link at path: %v", err)
	}
	if out, err := exec.Command("openssl", "pkey", "-in", p("ca.key"), "-aes256", "-passout", "pass:secret", "-out", p("ca-enc.key")).CombinedOutput(); err != nil {
		t.Fatalf("%s %v", out, err)
	}
	enc := c
	enc.Path, enc.CAKeyPath = p("enc.crt"), p("ca-enc.key")
	_, err = ApplySignedCert(ctx, r, enc, now)
	if err == nil || !strings.Contains(err.Error(), "must be the unencrypted key") || strings.Contains(err.Error(), "PRIVATE KEY") {
		t.Errorf("an encrypted CA key: %v", err)
	}
	if _, err := os.Stat(enc.Path); err == nil {
		t.Error("an encrypted CA key left a certificate")
	}
}
