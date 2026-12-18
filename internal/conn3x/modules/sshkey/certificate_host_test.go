// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package sshkey

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/opentofu/opentofu/internal/conn3x/modules/moduletest"
)

// TestCertificateOnHost signs with the local ssh-keygen, as a host would.
// It needs Linux, for stat -c, and ssh-keygen.
func TestCertificateOnHost(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); runtime.GOOS != "linux" || err != nil {
		t.Skip("needs Linux and ssh-keygen")
	}
	ctx, dir, r, now := context.Background(), t.TempDir(), moduletest.Local{}, time.Now()
	for _, k := range []string{"ca", "host", "user"} {
		if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", k, "-f", filepath.Join(dir, k)).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v", out, err)
		}
	}
	ca := filepath.Join(dir, "ca")
	host := Certificate{Type: "host", SigningKeyPath: ca, PublicKeyPath: filepath.Join(dir, "host.pub"), Identifier: "web1", Serial: 3,
		Principals: []string{"web1", "web1.example.com"}, ValidFrom: "20260101", ValidTo: "+52w", RenewBefore: "4w"}
	s, err := ApplyCertificate(ctx, r, host, now)
	if err != nil {
		t.Fatal(err)
	}
	if s.Mode != "0644" || !host.Matches(s, now) || s.NotAfter().Sub(now) < 51*7*24*time.Hour {
		t.Errorf("host certificate: %+v", s)
	}
	if _, err := os.Stat(filepath.Join(dir, "host-cert.pub")); err != nil {
		t.Errorf("not at the default path: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".conn3x.*")); len(left) != 0 {
		t.Errorf("left behind %q", left)
	}
	if out, err := exec.Command("ssh-keygen", "-L", "-f", filepath.Join(dir, "host-cert.pub")).CombinedOutput(); err != nil ||
		!strings.Contains(string(out), "host certificate") || !strings.Contains(string(out), "Serial: 3") {
		t.Errorf("ssh-keygen -L: %s %v", out, err)
	}

	pub, err := os.ReadFile(filepath.Join(dir, "user.pub"))
	if err != nil {
		t.Fatal(err)
	}
	user := Certificate{Type: "user", SigningKeyPath: ca, PublicKey: string(pub), Path: filepath.Join(dir, "out", "alice-cert.pub"), Identifier: "alice",
		Principals: []string{"alice"}, ValidTo: "20300101", Options: []string{"no-port-forwarding", "source-address=10.0.0.0/8"}, Mode: "0600"}
	s, err = ApplyCertificate(ctx, r, user, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Cert.Extensions["permit-port-forwarding"]; ok || s.Mode != "0600" || s.Cert.CriticalOptions["source-address"] != "10.0.0.0/8" {
		t.Errorf("user certificate, mode %s: %+v", s.Mode, s.Cert.Permissions)
	}
	if !sameKey(s.CA, mustPub(t, ca+".pub")) {
		t.Errorf("CA key read back as %v", s.CA)
	}

	// A certificate over 16 KB, from a long force-command, reads back whole.
	long := user
	long.Path = filepath.Join(dir, "out", "long-cert.pub")
	long.Options = []string{"force-command=echo " + strings.Repeat("x", 20000)}
	if s, err := ApplyCertificate(ctx, r, long, now); err != nil || len(s.Line) < 20000 {
		t.Errorf("a 20 KB certificate: %d bytes, %v", len(s.Line), err)
	}

	// A CA key reached through a link is judged by the key's own mode.
	link := filepath.Join(dir, "ca-link")
	if err := os.Symlink(ca, link); err != nil {
		t.Fatal(err)
	}
	viaLink := host
	viaLink.SigningKeyPath = link
	if _, err := ApplyCertificate(ctx, r, viaLink, now); err != nil {
		t.Errorf("a linked CA key: %v", err)
	}

	// A link at path is refused, not written through.
	atLink := user
	atLink.Path = filepath.Join(dir, "cert-link")
	if err := os.Symlink(filepath.Join(dir, "elsewhere"), atLink.Path); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyCertificate(ctx, r, atLink, now); err == nil || !strings.Contains(err.Error(), "is a link") {
		t.Errorf("a link at path: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "elsewhere")); err == nil {
		t.Error("wrote through the link")
	}

	// The step refuses a CA key others can get at, whoever signs.
	if err := os.Chmod(ca, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyCertificate(ctx, r, host, now); err == nil || !strings.Contains(err.Error(), "has mode 0640") {
		t.Errorf("group-readable CA key: %v", err)
	}
}

func mustPub(t *testing.T, p string) gossh.PublicKey {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	k, _, _, _, err := gossh.ParseAuthorizedKey(b)
	if err != nil {
		t.Fatal(err)
	}
	return k
}
