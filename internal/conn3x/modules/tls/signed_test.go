// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package tls

import (
	"context"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

// signedHost answers a tls_locally_signed_cert's reads from its files, and
// a signing with signed, which is then the certificate at path.
type signedHost struct {
	certStat, cert, csr, ca, caKey string
	now                            time.Time
	signed, signedStat             string
	fail                           string
	cmds                           []string
}

var readMarker = regexp.MustCompile(`--conn3x-[0-9a-f]{24}--`)

func (h *signedHost) Run(_ context.Context, cmd string, _ []byte) (ssh.Result, error) {
	h.cmds = append(h.cmds, cmd)
	if strings.Contains(cmd, `tmp=$d/cert`) {
		if h.fail != "" {
			return ssh.Result{ExitCode: 1, Stderr: []byte(h.fail)}, nil
		}
		if strings.Contains(cmd, "openssl x509 -req") {
			h.cert = h.signed
		}
		h.certStat = h.signedStat
		return ssh.Result{}, nil
	}
	m := readMarker.FindString(cmd)
	if m == "" {
		return ssh.Result{}, errors.New("not a read")
	}
	sep := "\n" + m + "\n"
	out := ""
	if h.certStat != "" {
		out = h.certStat + "\n" + h.cert
	}
	out += sep + h.csr + sep + h.ca + sep + h.caKey + sep
	if !h.now.IsZero() {
		out += strconv.FormatInt(h.now.Unix(), 10) + "\n"
	}
	return ssh.Result{Stdout: []byte(out)}, nil
}

// fixtures are openssl's own output on each distribution: a CA, a second
// CA with the same name, a request with DNS and IP names, one with other
// names, one for another key and one with another common name, and a
// certificate for the first
// request from the first CA, valid for 10 days, signed as the step signs.
type fixtures struct{ ca, ca2, csr, csr2, csr3, csr4, cert string }

func loadFixtures(t *testing.T) map[string]fixtures {
	t.Helper()
	dirs, err := filepath.Glob(filepath.Join("testdata", "signed", "*"))
	if err != nil || len(dirs) == 0 {
		t.Fatalf("no fixtures: %v", err)
	}
	read := func(dir, name string) string {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	out := map[string]fixtures{}
	for _, d := range dirs {
		out[filepath.Base(d)] = fixtures{read(d, "ca.crt"), read(d, "ca2.crt"), read(d, "web.csr"), read(d, "web2.csr"), read(d, "web3.csr"), read(d, "web4.csr"), read(d, "web.crt")}
	}
	return out
}

func parsePEM(t *testing.T, s string) []byte {
	t.Helper()
	b, _ := pem.Decode([]byte(s))
	if b == nil {
		t.Fatal("no PEM")
	}
	return b.Bytes
}

// tampered is cert with its signature's last byte changed.
func tampered(t *testing.T, cert string) string {
	t.Helper()
	der := parsePEM(t, cert)
	der[len(der)-1] ^= 0xff
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestSignedCertValidate(t *testing.T) {
	c := SignedCert{Path: "/c", CSRPath: "/r", CACertPath: "/ca", CAKeyPath: "/cak"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if d := c.WithDefaults(); d.Days != 365 || d.RenewDays != 30 || d.Mode != "0644" {
		t.Errorf("defaults: %+v", d)
	}
	for want, bad := range map[string]SignedCert{
		"csr_path":        {Path: "/c", CSRPath: "r", CACertPath: "/ca", CAKeyPath: "/cak"},
		"ca_key_path":     {Path: "/c", CSRPath: "/r", CACertPath: "/ca", CAKeyPath: "/cak\n"},
		"different files": {Path: "/c", CSRPath: "/r", CACertPath: "/ca", CAKeyPath: "/c"},
		"from 1 to 3650":  {Path: "/c", CSRPath: "/r", CACertPath: "/ca", CAKeyPath: "/cak", Days: 4000},
		"less than days":  {Path: "/c", CSRPath: "/r", CACertPath: "/ca", CAKeyPath: "/cak", Days: 10, RenewDays: 10},
		"four octal":      {Path: "/c", CSRPath: "/r", CACertPath: "/ca", CAKeyPath: "/cak", Mode: "644"},
	} {
		if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%+v: %v, want %q", bad, err, want)
		}
	}
}

func TestReadSignedCertFixtures(t *testing.T) {
	ctx := context.Background()
	c := SignedCert{Path: "/c", CSRPath: "/r", CACertPath: "/ca", CAKeyPath: "/cak", Days: 10, RenewDays: 5}
	for distro, f := range loadFixtures(t) {
		t.Run(distro, func(t *testing.T) {
			cert, err := x509.ParseCertificate(parsePEM(t, f.cert))
			if err != nil {
				t.Fatal(err)
			}
			start := cert.NotBefore.Add(time.Hour)
			read := func(h *signedHost) SignedCertState {
				t.Helper()
				s, err := ReadSignedCert(ctx, h, c)
				if err != nil {
					t.Fatal(err)
				}
				return s
			}
			good := signedHost{certStat: "644 root root", cert: f.cert, csr: f.csr, ca: f.ca, caKey: "600"}
			h := good
			s := read(&h)
			if !s.Exists || s.PEM != f.cert || s.CAKeyMode != "0600" || s.CSR == nil || s.CA == nil || !s.CA.IsCA || !c.Matches(s, start) {
				t.Fatalf("the signed certificate doesn't match: %+v", s)
			}
			if len(s.Cert.SerialNumber.Bytes()) != 16 || s.Cert.IsCA || strings.Join(s.Cert.DNSNames, ",") != "web1.test,web.test" || s.Cert.IPAddresses[0].String() != "10.0.0.5" {
				t.Errorf("serial %x, CA %v, names %v %v", s.Cert.SerialNumber, s.Cert.IsCA, s.Cert.DNSNames, s.Cert.IPAddresses)
			}
			if c.Matches(s, cert.NotAfter.Add(-4*24*time.Hour)) {
				t.Error("4 days left with 5 days' notice should renew")
			}
			// The host's clock, when it's sane, decides.
			if s.Now = cert.NotAfter.Add(-4 * 24 * time.Hour); c.Matches(s, s.Now.Add(-time.Hour)) {
				t.Error("the host's clock was ignored")
			}
			if s.Now = cert.NotAfter.Add(-4 * 24 * time.Hour); !c.Matches(s, start) {
				t.Error("a host clock days away was trusted")
			}

			for name, change := range map[string]func(h *signedHost){
				"other names":      func(h *signedHost) { h.csr = f.csr2 },
				"another key":      func(h *signedHost) { h.csr = f.csr3 },
				"another subject":  func(h *signedHost) { h.csr = f.csr4 },
				"another CA":       func(h *signedHost) { h.ca = f.ca2 },
				"a tampered file":  func(h *signedHost) { h.cert = tampered(t, f.cert) },
				"no request":       func(h *signedHost) { h.csr = "" },
				"no CA":            func(h *signedHost) { h.ca = "" },
				"not a cert":       func(h *signedHost) { h.cert = "hello\n" },
				"the mode":         func(h *signedHost) { h.certStat = "600 root root" },
				"the CA as a cert": func(h *signedHost) { h.cert = f.ca },
			} {
				h := good
				change(&h)
				if s := read(&h); c.Matches(s, start) {
					t.Errorf("%s still matches", name)
				}
			}
			if s := read(&signedHost{csr: f.csr, ca: f.ca}); s.Exists || s.Cert != nil || s.CAKeyMode != "" {
				t.Errorf("nothing there: %+v", s)
			}
			if s := read(&signedHost{caKey: "unreadable deploy"}); s.CAKeyUnreadableBy != "deploy" {
				t.Errorf("unreadable CA key: %+v", s)
			}
		})
	}
	// A file that holds a marker of its own can't fake a section.
	h := &signedHost{certStat: "644 root root", cert: "--conn3x-000000000000000000000000--\n", caKey: "600"}
	if s, err := ReadSignedCert(ctx, h, c); err != nil || s.CAKeyMode != "0600" {
		t.Errorf("%+v, %v", s, err)
	}
	if _, err := ReadSignedCert(ctx, &queue{res: []ssh.Result{out("garbage")}}, c); err == nil {
		t.Error("output without sections read")
	}
	if !strings.Contains(h.cmds[0], "head -c 262144") || !strings.Contains(h.cmds[0], "stat -L -c") || strings.Contains(h.cmds[0], "openssl") {
		t.Errorf("the read must be bounded, stat the CA key and never open it:\n%s", h.cmds[0])
	}
}

func TestApplySignedCert(t *testing.T) {
	ctx := context.Background()
	f := loadFixtures(t)["debian13"]
	cert, err := x509.ParseCertificate(parsePEM(t, f.cert))
	if err != nil {
		t.Fatal(err)
	}
	now := cert.NotBefore.Add(time.Hour)
	c := SignedCert{Path: "/etc/ssl/web.crt", CSRPath: "/etc/ssl/web.csr", CACertPath: "/etc/ssl/ca.crt", CAKeyPath: "/etc/ssl/ca.key", Days: 10, RenewDays: 5, Owner: "www"}
	fresh := func() *signedHost {
		return &signedHost{csr: f.csr, ca: f.ca, caKey: "600", signed: f.cert, signedStat: "644 www root"}
	}

	h := fresh()
	s, err := ApplySignedCert(ctx, h, c, now)
	if err != nil {
		t.Fatal(err)
	}
	if s.PEM != f.cert || len(h.cmds) != 3 {
		t.Fatalf("%d commands, %+v", len(h.cmds), s)
	}
	req, _ := x509.ParseCertificateRequest(parsePEM(t, f.csr))
	sign := h.cmds[1]
	for _, want := range []string{
		`openssl x509 -req -in "$csr" -CA "$ca" -CAkey "$cak" -passin pass: -set_serial 0x`, "-days 10 -extfile",
		"subjectAltName = DER:" + hex.EncodeToString(san(req.Extensions).Value), "basicConstraints = critical,CA:FALSE", "authorityKeyIdentifier = keyid,issuer",
		`[ ! -L "$p" ]`, "umask 077", `d=$(mktemp -d "$(dirname -- "$p")/.conn3x.XXXXXX")`, "chmod 0644", "</dev/null",
	} {
		if !strings.Contains(sign, want) {
			t.Errorf("signing lacks %q:\n%s", want, sign)
		}
	}
	h2 := fresh()
	if _, err := ApplySignedCert(ctx, h2, c, now); err != nil {
		t.Fatal(err)
	}
	serial := regexp.MustCompile(`-set_serial (0x[0-9a-f]{32}) `)
	if a, b := serial.FindStringSubmatch(sign), serial.FindStringSubmatch(h2.cmds[1]); a == nil || b == nil || a[1] == b[1] || a[1][2] > '7' {
		t.Errorf("serials %v and %v must be random, positive and 128 bits", a, b)
	}

	// Only the mode differs: the certificate is copied, not signed again.
	h = fresh()
	h.certStat, h.cert = "600 www root", f.cert
	if _, err := ApplySignedCert(ctx, h, c, now); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(h.cmds[1], "openssl x509") || !strings.Contains(h.cmds[1], `cp -- "$p" "$tmp"`) {
		t.Errorf("a matching certificate was signed again:\n%s", h.cmds[1])
	}

	notCA := fresh()
	notCA.ca = f.cert
	for want, h := range map[string]*signedHost{
		"no valid request at /etc/ssl/web.csr":                 {ca: f.ca, caKey: "600"},
		"no certificate at /etc/ssl/ca.crt":                    {csr: f.csr, caKey: "600"},
		"isn't a CA certificate; set is_ca_certificate":        notCA,
		"no CA key at /etc/ssl/ca.key":                         {csr: f.csr, ca: f.ca},
		"can't read the CA key /etc/ssl/ca.key as deploy":      {csr: f.csr, ca: f.ca, caKey: "unreadable deploy"},
		"has mode 0640, so others can get at it":               {csr: f.csr, ca: f.ca, caKey: "640"},
		"couldn't read the mode of the CA key":                 {csr: f.csr, ca: f.ca, caKey: "rw-"},
		"openssl said no":                                      {csr: f.csr, ca: f.ca, caKey: "600", fail: "openssl said no"},
		"doesn't hold the certificate asked for after signing": {csr: f.csr, ca: f.ca2, caKey: "600", signed: f.cert, signedStat: "644 www root"},
	} {
		if _, err := ApplySignedCert(ctx, h, c, now); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v, want %q", err, want)
		}
		if h.fail == "" && h.signed == "" && len(h.cmds) != 1 {
			t.Errorf("%s: ran %d commands, want only the read", want, len(h.cmds))
		}
	}
	if _, err := ApplySignedCert(ctx, &queue{}, SignedCert{Path: "c"}, now); err == nil || !strings.Contains(err.Error(), "path") {
		t.Errorf("invalid: %v", err)
	}
	if _, err := ApplySignedCert(ctx, &queue{err: errors.New("down")}, c, now); err == nil {
		t.Error("read error ignored")
	}
}

func TestExtensionsCopiesOnlyNames(t *testing.T) {
	key := ecKey(t, elliptic.P256())
	request := func(tmpl *x509.CertificateRequest) *x509.CertificateRequest {
		der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
		if err != nil {
			t.Fatal(err)
		}
		r, err := x509.ParseCertificateRequest(der)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if ext := extensions(request(&x509.CertificateRequest{Subject: pkix.Name{CommonName: "a"}})); strings.Contains(ext, "subjectAltName") {
		t.Errorf("no names asked for:\n%s", ext)
	}
	critical := request(&x509.CertificateRequest{ExtraExtensions: []pkix.Extension{
		{Id: oidSAN, Critical: true, Value: []byte{0x30, 0x03, 0x82, 0x01, 'a'}},
		{Id: []int{2, 5, 29, 19}, Critical: true, Value: []byte{0x30, 0x03, 0x01, 0x01, 0xff}}, // CA:TRUE
	}})
	if ext := extensions(critical); !strings.Contains(ext, "subjectAltName = critical,DER:3003820161\n") || strings.Contains(ext, "CA:TRUE") {
		t.Errorf("an empty subject's critical names, and no CA:\n%s", ext)
	}
}
