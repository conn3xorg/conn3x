// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package sshkey

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

// listing is what ssh-keygen -L printed for a certificate.
type listing struct {
	typ, keyFP, caFP, keyID, serial, valid string
	principals, critical, extensions       []string
}

var listField = regexp.MustCompile(`^\s+([A-Za-z ]+):\s?(.*)$`)

// parseListing reads ssh-keygen -L output: "Name: value" lines, with the
// principals, critical options and extensions indented below their name,
// or "(none)".
func parseListing(t *testing.T, out string) listing {
	t.Helper()
	var l listing
	var list *[]string
	for _, line := range strings.Split(out, "\n")[1:] {
		if m := listField.FindStringSubmatch(line); m != nil && !strings.HasPrefix(line, "                ") {
			list = nil
			v := strings.TrimSpace(m[2])
			switch m[1] {
			case "Type":
				l.typ = v
			case "Public key":
				l.keyFP = strings.Fields(v)[1]
			case "Signing CA":
				l.caFP = strings.Fields(v)[1]
			case "Key ID":
				l.keyID = strings.Trim(v, `"`)
			case "Serial":
				l.serial = v
			case "Valid":
				l.valid = v
			case "Principals":
				list = &l.principals
			case "Critical Options":
				list = &l.critical
			case "Extensions":
				list = &l.extensions
			}
			if list != nil && v != "" {
				*list = append(*list, v) // "(none)"
			}
			continue
		}
		if list != nil && strings.TrimSpace(line) != "" {
			*list = append(*list, strings.TrimSpace(line))
		}
	}
	return l
}

func readFixture(t *testing.T, dir, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// readOutput is what ReadCertificate's script prints for a certificate
// line, a CA public key and the key at public_key_path.
func readOutput(cert, ca, key string) string {
	out := ""
	if cert != "" {
		out = "644 root root\n" + cert + "\n"
	}
	out += certSection + "\n"
	if ca != "" {
		out += "600\n" + ca + "\n"
	}
	return out + certSection + "\n" + key + "\n" + certSection + "\n"
}

// The certificates in testdata/certs were signed by ssh-keygen in Debian 13
// (OpenSSH 10.0p2), Rocky Linux 10 (9.9p1) and Alpine 3.22 (10.0p2), with
// TZ=UTC; each .L file is that ssh-keygen's -L listing of it.
func TestCertificateFixtures(t *testing.T) {
	configs := map[string]Certificate{
		"host": {Type: "host", PublicKeyPath: "/k/host.pub", Identifier: "web1", Serial: 42, Principals: []string{"web1.example.com", "10.0.0.5"},
			ValidFrom: "20260101", ValidTo: "20270101123000"},
		"user": {Type: "user", PublicKeyPath: "/k/user.pub", Identifier: "alice@example.com", Serial: 7, Principals: []string{"root", "alice"},
			ValidTo: "20280101Z", Options: []string{"no-port-forwarding", "force-command=/usr/bin/id", "source-address=10.0.0.0/8,192.168.1.1"}},
		"user2": {Type: "user", PublicKeyPath: "/k/user.pub", Identifier: "alice", Principals: []string{"alice"},
			Options: []string{"clear", "permit-pty", "verify-required", "no-touch-required"}},
	}
	dirs, _ := filepath.Glob(filepath.Join("testdata", "certs", "*"))
	if len(dirs) != 3 {
		t.Fatalf("found %d fixture directories, want 3", len(dirs))
	}
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	for _, dir := range dirs {
		for name, c := range configs {
			t.Run(filepath.Base(dir)+"/"+name, func(t *testing.T) {
				c.SigningKeyPath = "/k/ca"
				keyFile := filepath.Base(c.PublicKeyPath)
				s, err := parseCertificate("/k/x", readOutput(readFixture(t, dir, name+"-cert.pub"), readFixture(t, dir, "ca.pub"), readFixture(t, dir, keyFile)))
				if err != nil || s.Cert == nil {
					t.Fatalf("%+v, %v", s, err)
				}
				l := parseListing(t, readFixture(t, dir, name+"-cert.L"))
				cert := s.Cert
				typ := map[uint32]string{gossh.HostCert: "host", gossh.UserCert: "user"}[cert.CertType]
				if !strings.HasSuffix(l.typ, " "+typ+" certificate") || typ != c.Type {
					t.Errorf("type %s, -L says %q", typ, l.typ)
				}
				if got := gossh.FingerprintSHA256(cert.Key); got != l.keyFP {
					t.Errorf("key %s, -L says %s", got, l.keyFP)
				}
				if got := s.CAFingerprint(); got != l.caFP || gossh.FingerprintSHA256(cert.SignatureKey) != l.caFP {
					t.Errorf("CA %s, -L says %s", got, l.caFP)
				}
				if cert.KeyId != l.keyID || l.serial != "" && cert.Serial != c.Serial {
					t.Errorf("key id %q serial %d, -L says %q %s", cert.KeyId, cert.Serial, l.keyID, l.serial)
				}
				principals := cert.ValidPrincipals
				if len(principals) == 0 {
					principals = []string{"(none)"}
				}
				if !slices.Equal(principals, l.principals) {
					t.Errorf("principals %q, -L says %q", cert.ValidPrincipals, l.principals)
				}
				var crit, ext []string
				for k, v := range cert.CriticalOptions {
					crit = append(crit, strings.TrimSpace(k+" "+v))
				}
				for k := range cert.Extensions {
					ext = append(ext, k)
				}
				for _, pair := range [][2][]string{{crit, l.critical}, {ext, l.extensions}} {
					got, want := slices.Sorted(slices.Values(pair[0])), slices.Sorted(slices.Values(pair[1]))
					if len(got) == 0 {
						got = []string{"(none)"}
					}
					if !slices.Equal(got, want) {
						t.Errorf("got %q, -L says %q", got, want)
					}
				}
				// -L prints the validity in the local time, UTC here.
				valid := "forever"
				from, to := time.Unix(int64(cert.ValidAfter), 0).UTC().Format("2006-01-02T15:04:05"), s.NotAfter().Format("2006-01-02T15:04:05")
				switch {
				case cert.ValidAfter != 0 && !s.NotAfter().IsZero():
					valid = "from " + from + " to " + to
				case cert.ValidAfter != 0:
					valid = "after " + from
				case !s.NotAfter().IsZero():
					valid = "before " + to
				}
				if valid != l.valid {
					t.Errorf("valid %q, -L says %q", valid, l.valid)
				}
				if !c.Matches(s, now) {
					t.Errorf("%+v doesn't match the certificate it describes", c)
				}
			})
		}
	}
}

// signed is a certificate made in Go, as ssh-keygen would make it.
func signed(t *testing.T, ca gossh.Signer, key gossh.PublicKey, edit func(*gossh.Certificate)) string {
	t.Helper()
	c := &gossh.Certificate{Key: key, CertType: gossh.HostCert, KeyId: "web1", ValidPrincipals: []string{"web1"},
		ValidBefore: gossh.CertTimeInfinity, Permissions: gossh.Permissions{CriticalOptions: map[string]string{}, Extensions: map[string]string{}}}
	if edit != nil {
		edit(c)
	}
	if err := c.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(gossh.MarshalAuthorizedKey(c)))
}

func newSigner(t *testing.T) gossh.Signer {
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

func line(k gossh.PublicKey) string { return strings.TrimSpace(string(gossh.MarshalAuthorizedKey(k))) }

func TestCertificateMatches(t *testing.T) {
	ca, other, host := newSigner(t), newSigner(t), newSigner(t)
	now := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	base := Certificate{Type: "host", SigningKeyPath: "/etc/ssh/ca", PublicKey: line(host.PublicKey()), Path: "/etc/ssh/c", Identifier: "web1", Principals: []string{"web1"}}
	read := func(cert string, caKey gossh.PublicKey) CertificateState {
		ca := ""
		if caKey != nil {
			ca = line(caKey)
		}
		s, err := parseCertificate("/etc/ssh/c", readOutput(cert, ca, ""))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if s := read(signed(t, ca, host.PublicKey(), nil), ca.PublicKey()); !base.Matches(s, now) {
		t.Fatalf("the certificate asked for doesn't match")
	}
	plus52w := func(c *gossh.Certificate) { c.ValidBefore = uint64(now.Add(52 * 7 * 24 * time.Hour).Unix()) }
	for name, tc := range map[string]struct {
		c     func(*Certificate)
		cert  func(*gossh.Certificate)
		caKey gossh.PublicKey
		key   gossh.PublicKey
	}{
		"type":         {c: func(c *Certificate) { c.Type = "user" }},
		"identifier":   {c: func(c *Certificate) { c.Identifier = "web2" }},
		"serial":       {c: func(c *Certificate) { c.Serial = 2 }},
		"principals":   {c: func(c *Certificate) { c.Principals = []string{"web1", "web1.example.com"} }},
		"options":      {c: func(c *Certificate) { c.Type = "user"; c.Options = []string{"no-pty"} }, cert: func(c *gossh.Certificate) { c.CertType = gossh.UserCert }},
		"valid_from":   {c: func(c *Certificate) { c.ValidFrom = "20260101" }},
		"valid_to":     {c: func(c *Certificate) { c.ValidTo = "20270101" }},
		"forever":      {cert: plus52w},
		"another CA":   {caKey: other.PublicKey()},
		"another key":  {key: other.PublicKey()},
		"mode":         {c: func(c *Certificate) { c.Mode = "0600" }},
		"owner":        {c: func(c *Certificate) { c.Owner = "deploy" }},
		"expired":      {c: func(c *Certificate) { c.ValidTo = "+52w" }, cert: func(c *gossh.Certificate) { c.ValidBefore = uint64(now.Add(-time.Hour).Unix()) }},
		"renew_before": {c: func(c *Certificate) { c.ValidTo = "+52w"; c.RenewBefore = "4w" }, cert: func(c *gossh.Certificate) { c.ValidBefore = uint64(now.Add(3 * 7 * 24 * time.Hour).Unix()) }},
	} {
		c := base
		if tc.c != nil {
			tc.c(&c)
		}
		key, caKey := host.PublicKey(), ca.PublicKey()
		if tc.key != nil {
			key = tc.key
		}
		if tc.caKey != nil {
			caKey = tc.caKey
		}
		if c.Matches(read(signed(t, ca, key, tc.cert), caKey), now) {
			t.Errorf("%s: a change doesn't sign again", name)
		}
	}
	// What a relative time can't pin matches, until renew_before.
	c := base
	c.ValidFrom, c.ValidTo, c.RenewBefore = "-5m", "+52w", "4w"
	s := read(signed(t, ca, host.PublicKey(), func(x *gossh.Certificate) {
		plus52w(x)
		x.ValidAfter = uint64(now.Add(-5 * time.Minute).Unix())
	}), ca.PublicKey())
	if !c.Matches(s, now) || c.Matches(s, now.Add(49*7*24*time.Hour)) {
		t.Errorf("renew_before 4w of +52w: matches now %v, at week 49 %v", c.Matches(s, now), c.Matches(s, now.Add(49*7*24*time.Hour)))
	}
	if s := read("not a certificate", ca.PublicKey()); s.Cert != nil || !s.Exists || base.Matches(s, now) {
		t.Errorf("a file that isn't a certificate: %+v", s)
	}
	if s := read(signed(t, ca, host.PublicKey(), nil), nil); base.Matches(s, now) {
		t.Errorf("an unreadable CA key matched")
	}
}

func TestCertificateValidate(t *testing.T) {
	ok := Certificate{Type: "host", SigningKeyPath: "/etc/ssh/ca", PublicKeyPath: "/etc/ssh/ssh_host_ed25519_key.pub"}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	if p := ok.WithDefaults().Path; p != "/etc/ssh/ssh_host_ed25519_key-cert.pub" {
		t.Errorf("default path %s", p)
	}
	if p := CertPath("/home/a/id"); p != "/home/a/id-cert.pub" {
		t.Errorf("path without .pub: %s", p)
	}
	good := []func(*Certificate){
		func(c *Certificate) { c.ValidFrom, c.ValidTo = "-5m", "+52w" },
		func(c *Certificate) { c.ValidFrom, c.ValidTo = "20260101", "202701011230" },
		func(c *Certificate) { c.ValidTo, c.RenewBefore = "+52w", "4w" },
		func(c *Certificate) { c.ValidTo, c.RenewBefore = "+1h30m", "30m" },
		func(c *Certificate) {
			c.Type, c.Options = "user", []string{"clear", "PERMIT-PTY", "no-touch-required", "verify-required", "force-command=/bin/true", "source-address=10.0.0.0/8"}
		},
		func(c *Certificate) {
			c.PublicKeyPath, c.PublicKey, c.Path = "", edPub+" web1", "/var/lib/ca/web1-cert.pub"
		},
	}
	for i, edit := range good {
		c := ok
		edit(&c)
		if err := c.Validate(); err != nil {
			t.Errorf("good %d: %v", i, err)
		}
	}
	for want, edit := range map[string]func(*Certificate){
		`type "ca" must be`:                     func(c *Certificate) { c.Type = "ca" },
		"signing_key_path":                      func(c *Certificate) { c.SigningKeyPath = "ca" },
		"set one of public_key_path":            func(c *Certificate) { c.PublicKey = edPub },
		"set one of public_key_path and":        func(c *Certificate) { c.PublicKeyPath = "" },
		"path is required with public_key":      func(c *Certificate) { c.PublicKeyPath, c.PublicKey = "", edPub },
		"public_key: not a public key":          func(c *Certificate) { c.PublicKeyPath, c.PublicKey, c.Path = "", "nope", "/c" },
		"public_key: must be one line":          func(c *Certificate) { c.PublicKeyPath, c.PublicKey, c.Path = "", edPub+"\n"+edPub, "/c" },
		"must be different files":               func(c *Certificate) { c.Path = "/etc/ssh/ca" },
		`principal "a,b"`:                       func(c *Certificate) { c.Principals = []string{"a,b"} },
		`principal ""`:                          func(c *Certificate) { c.Principals = []string{""} },
		"identifier must be one line":           func(c *Certificate) { c.Identifier = "a\nb" },
		`valid_from "forever"`:                  func(c *Certificate) { c.ValidFrom = "forever" },
		`valid_to "always"`:                     func(c *Certificate) { c.ValidTo = "always" },
		"isn't a date":                          func(c *Certificate) { c.ValidTo = "20261399" },
		"before 1970":                           func(c *Certificate) { c.ValidFrom = "19600101" },
		"has already ended":                     func(c *Certificate) { c.ValidTo = "-1d" },
		`"52y" isn't a time`:                    func(c *Certificate) { c.ValidTo = "+52y" },
		"must be before valid_to":               func(c *Certificate) { c.ValidFrom, c.ValidTo = "20270101", "20260101" },
		"renew_before needs a valid_to":         func(c *Certificate) { c.RenewBefore = "1d" },
		"renew_before 52w must be less":         func(c *Certificate) { c.ValidTo, c.RenewBefore = "+52w", "52w" },
		"renew_before: \"soon\"":                func(c *Certificate) { c.ValidTo, c.RenewBefore = "+52w", "soon" },
		"options are for user certificates":     func(c *Certificate) { c.Options = []string{"no-pty"} },
		`option "bogus" isn't one`:              func(c *Certificate) { c.Type, c.Options = "user", []string{"bogus"} },
		`option "force-command=" isn't one`:     func(c *Certificate) { c.Type, c.Options = "user", []string{"force-command="} },
		"options set force-command twice":       func(c *Certificate) { c.Type, c.Options = "user", []string{"force-command=a", "force-command=b"} },
		`option "no-pty=1" isn't one`:           func(c *Certificate) { c.Type, c.Options = "user", []string{"no-pty=1"} },
		"must be one line":                      func(c *Certificate) { c.Type, c.Options = "user", []string{"force-command=a\nb"} },
		`mode "644" must be four octal digits`:  func(c *Certificate) { c.Mode = "644" },
		"public_key_path \"rel.pub\" must be a": func(c *Certificate) { c.PublicKeyPath = "rel.pub" },
	} {
		c := ok
		edit(&c)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q, got %v", want, err)
		}
	}
	cert := Certificate{PublicKey: signed(t, newSigner(t), newSigner(t).PublicKey(), nil)}
	if _, err := certKey(cert.PublicKey); err == nil || !strings.Contains(err.Error(), "already a certificate") {
		t.Errorf("a certificate to sign: %v", err)
	}
}

func TestCertificateArgs(t *testing.T) {
	c := Certificate{Type: "user", Identifier: "it's me", Serial: 9, Principals: []string{"alice", "root"}, ValidFrom: "20260101Z", ValidTo: "+52w",
		Options: []string{"force-command=echo 'hi'"}}.WithDefaults()
	want := `-I 'it'\''s me' -z 9 -n 'alice,root' -V '20260101:+52w' -O 'force-command=echo '\''hi'\'''`
	if got := c.args(); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if got := (Certificate{Type: "host"}).WithDefaults().args(); got != `-I '' -z 0 -h` {
		t.Errorf("defaults: %s", got)
	}
}

// has reports whether the script holds want, as it is or as Guard quotes
// it for a run as another user.
func has(script, want string) bool {
	return strings.Contains(script, want) || strings.Contains(script, strings.ReplaceAll(want, "'", `'\''`))
}

func TestApplyCertificate(t *testing.T) {
	ctx := context.Background()
	ca, host := newSigner(t), newSigner(t)
	now := time.Now()
	c := Certificate{Type: "host", SigningKeyPath: "/etc/ssh/ca", PublicKeyPath: "/etc/ssh/ssh_host_ed25519_key.pub", Identifier: "web1", Principals: []string{"web1"}}
	before := ssh.Result{Stdout: []byte(readOutput("", line(ca.PublicKey()), line(host.PublicKey())+" root@web1\n"))}
	after := ssh.Result{Stdout: []byte(readOutput(signed(t, ca, host.PublicKey(), nil), line(ca.PublicKey()), line(host.PublicKey())))}

	r := &recRunner{results: []ssh.Result{before, {}, after}}
	s, err := ApplyCertificate(ctx, r, c, now)
	if err != nil || s.Cert == nil || s.CAFingerprint() != gossh.FingerprintSHA256(ca.PublicKey()) {
		t.Fatalf("%+v, %v", s, err)
	}
	sign := r.cmds[1]
	for _, want := range []string{"p='/etc/ssh/ssh_host_ed25519_key-cert.pub'", "ca='/etc/ssh/ca'", `TZ=UTC ssh-keygen -q -s "$ca" -I 'web1' -z 0 -h -n 'web1' "$d/key.pub"`, "umask 077", `cat > "$d/key.pub"`} {
		if !has(sign, want) {
			t.Errorf("signing script lacks %s:\n%s", want, sign)
		}
	}
	if !has(r.cmds[0], `ssh-keygen -y -P '' -f "$ca"`) {
		t.Errorf("read doesn't derive the CA's public key:\n%s", r.cmds[0])
	}

	for want, res := range map[string]ssh.Result{
		"there's no CA key at /etc/ssh/ca":            {Stdout: []byte(readOutput("", "", line(host.PublicKey())))},
		"has mode 0644, so others can get at it":      {Stdout: []byte(strings.Replace(string(before.Stdout), "600\n", "644\n", 1))},
		"has mode 0640, so others can get at it":      {Stdout: []byte(strings.Replace(string(before.Stdout), "600\n", "640\n", 1))},
		"has mode 0604, so others can get at it":      {Stdout: []byte(strings.Replace(string(before.Stdout), "600\n", "604\n", 1))},
		`couldn't read the mode of the CA key`:        {Stdout: []byte(strings.Replace(string(before.Stdout), "600\n", "6x0\n", 1))},
		"can't read the CA key /etc/ssh/ca as deploy": {Stdout: []byte(strings.Replace(string(before.Stdout), "600\n"+line(ca.PublicKey())+"\n", "unreadable deploy\n", 1))},
		"a CA key with a passphrase can't sign":       {Stdout: []byte(strings.Replace(string(before.Stdout), line(ca.PublicKey()), "", 1))},
		"there's no public key at /etc/ssh/ssh_host_": {Stdout: []byte(readOutput("", line(ca.PublicKey()), ""))},
		"ssh-keygen isn't installed":                  {ExitCode: 1, Stderr: []byte("ssh-keygen isn't installed")},
	} {
		r := &recRunner{results: []ssh.Result{res}}
		if _, err := ApplyCertificate(ctx, r, c, now); err == nil || !strings.Contains(err.Error(), want) || len(r.cmds) != 1 {
			t.Errorf("want %q, got %v after %d commands", want, err, len(r.cmds))
		}
	}
	r = &recRunner{results: []ssh.Result{before, {ExitCode: 255, Stderr: []byte("Invalid source-address list")}}}
	if _, err := ApplyCertificate(ctx, r, c, now); err == nil || err.Error() != "signing: Invalid source-address list" {
		t.Errorf("signing fails: %v", err)
	}
	r = &recRunner{results: []ssh.Result{before, {}, before}}
	if _, err := ApplyCertificate(ctx, r, c, now); err == nil || !strings.Contains(err.Error(), "doesn't hold the certificate asked for") {
		t.Errorf("read back: %v", err)
	}
	r = &recRunner{}
	if _, err := ApplyCertificate(ctx, r, Certificate{Type: "host"}, now); err == nil || len(r.cmds) != 0 {
		t.Errorf("an invalid certificate reached the host: %v", err)
	}

	// A key given as text goes on stdin, never in the script.
	c.PublicKeyPath, c.PublicKey, c.Path = "", line(host.PublicKey()), "/var/lib/ca/web1-cert.pub"
	r = &recRunner{results: []ssh.Result{{Stdout: []byte(readOutput("", line(ca.PublicKey()), ""))}, {}, after}}
	if _, err := ApplyCertificate(ctx, r, c, now); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(r.cmds[1], line(host.PublicKey())) || string(r.stdins[1]) != line(host.PublicKey())+"\n" {
		t.Errorf("the key to sign: stdin %q", r.stdins[1])
	}
	if strings.Contains(r.cmds[0], "ssh_host_ed25519_key.pub") {
		t.Errorf("read looked for a key file:\n%s", r.cmds[0])
	}
}

func TestParseCertificateErrors(t *testing.T) {
	if _, err := parseCertificate("/c", "garbage"); err == nil || err.Error() != "reading /c: unexpected output" {
		t.Errorf("no sections: %v", err)
	}
	if _, err := parseCertificate("/c", readOutput("x", "", "")[len("644 root root\n"):]); err == nil || !strings.Contains(err.Error(), "unexpected stat output") {
		t.Errorf("bad stat: %v", err)
	}
	// A file that isn't a certificate is never kept, since the line goes
	// to state.
	if s, err := parseCertificate("/c", readOutput("secret-token", "", "")); err != nil || !s.Exists || s.Line != "" || s.Cert != nil {
		t.Errorf("not a certificate: %+v, %v", s, err)
	}
	if s, err := parseCertificate("/c", readOutput("", "", "")+"1798761600\n"); err != nil || !s.Now.Equal(time.Unix(1798761600, 0)) {
		t.Errorf("host clock: %v, %v", s.Now, err)
	}
	s, err := parseCertificate("/c", readOutput("", "", ""))
	if err != nil || s.Exists || s.CAMode != "" || s.Key != nil || s.CAFingerprint() != "" || !s.NotAfter().IsZero() {
		t.Errorf("nothing there: %+v, %v", s, err)
	}
}

// A certificate that names the CA but whose signature doesn't verify
// against the CA's public key reads as out of sync, so it's signed again.
// host-cert-badsig.pub is debian13's host-cert.pub with the last byte of
// its signature flipped.
func TestCertificateBadSignature(t *testing.T) {
	dir := filepath.Join("testdata", "certs", "debian13")
	c := Certificate{Type: "host", SigningKeyPath: "/k/ca", PublicKeyPath: "/k/host.pub", Identifier: "web1", Serial: 42,
		Principals: []string{"web1.example.com", "10.0.0.5"}, ValidFrom: "20260101", ValidTo: "20270101123000"}
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	read := func(name string) CertificateState {
		s, err := parseCertificate("/k/x", readOutput(readFixture(t, dir, name), readFixture(t, dir, "ca.pub"), readFixture(t, dir, "host.pub")))
		if err != nil || s.Cert == nil {
			t.Fatalf("%s: %+v, %v", name, s, err)
		}
		return s
	}
	good, bad := read("host-cert.pub"), read("host-cert-badsig.pub")
	if !c.Matches(good, now) {
		t.Fatal("the real certificate doesn't match")
	}
	if !sameKey(bad.Cert.SignatureKey, bad.CA) || string(bad.Cert.Signature.Blob) == string(good.Cert.Signature.Blob) {
		t.Fatal("the fixture should name the CA and differ only in its signature")
	}
	if c.Matches(bad, now) {
		t.Error("a certificate whose signature doesn't verify matched")
	}
}

// clear, as ssh-keygen applies it, takes verify-required away too, but
// keeps force-command and source-address.
func TestCertificateClearOrder(t *testing.T) {
	p, err := Certificate{Type: "user", Options: []string{"verify-required", "no-touch-required", "force-command=/bin/true", "clear", "permit-pty"}}.permissions()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := p.CriticalOptions["verify-required"]; ok || p.CriticalOptions["force-command"] != "/bin/true" || len(p.Extensions) != 1 || p.Extensions["permit-pty"] != "" {
		t.Errorf("got %+v", p)
	}
}

// The host's clock, when the read has it, decides whether renew_before is
// reached, not the controller's.
func TestCertificateHostClock(t *testing.T) {
	ca, host := newSigner(t), newSigner(t)
	now := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	c := Certificate{Type: "host", SigningKeyPath: "/ca", PublicKey: line(host.PublicKey()), Path: "/c", Principals: []string{"web1"}, Identifier: "web1", ValidTo: "+52w", RenewBefore: "4w"}
	cert := signed(t, ca, host.PublicKey(), func(x *gossh.Certificate) { x.ValidBefore = uint64(now.Add(4*7*24*time.Hour + 10*time.Hour).Unix()) })
	s, err := parseCertificate("/c", readOutput(cert, line(ca.PublicKey()), ""))
	if err != nil || !c.Matches(s, now) {
		t.Fatalf("controller's clock: %v", err)
	}
	s.Now = now.Add(20 * time.Hour)
	if c.Matches(s, now) {
		t.Error("a host clock 20 hours ahead didn't renew")
	}
}

// A host clock that is clearly wrong is ignored for the controller's.
func TestCertificateHostClockSanity(t *testing.T) {
	ca, host := newSigner(t), newSigner(t)
	now := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	c := Certificate{Type: "host", SigningKeyPath: "/ca", PublicKey: line(host.PublicKey()), Path: "/c", Principals: []string{"web1"}, Identifier: "web1", ValidTo: "+52w", RenewBefore: "4w"}
	cert := signed(t, ca, host.PublicKey(), func(x *gossh.Certificate) { x.ValidBefore = uint64(now.Add(10 * 7 * 24 * time.Hour).Unix()) })
	for _, clock := range []string{"0", "-1", "9223372036854775807", "4102444800", "1500000000", "garbage"} {
		s, err := parseCertificate("/c", readOutput(cert, line(ca.PublicKey()), "")+clock+"\n")
		if err != nil {
			t.Fatal(err)
		}
		if !c.Matches(s, now) {
			t.Errorf("host clock %s was trusted", clock)
		}
	}
	// Within a day, the host's clock is used.
	s, _ := parseCertificate("/c", readOutput(cert, line(ca.PublicKey()), "")+strconv.FormatInt(now.Add(23*time.Hour).Unix(), 10)+"\n")
	if !s.Now.Equal(now.Add(23 * time.Hour)) {
		t.Errorf("host clock read as %v", s.Now)
	}
}

// A first line as long as the read cap reads as too large, not as a
// certificate.
func TestCertificateTooLarge(t *testing.T) {
	s, err := parseCertificate("/c", readOutput(strings.Repeat("A", maxLine), "", ""))
	if err != nil || !s.TooLarge || s.Cert != nil || s.Line != "" {
		t.Errorf("%v, %v", s.TooLarge, err)
	}
	if s, _ := parseCertificate("/c", readOutput(strings.Repeat("A", maxLine-1), "", "")); s.TooLarge {
		t.Error("a line under the cap read as too large")
	}
}
