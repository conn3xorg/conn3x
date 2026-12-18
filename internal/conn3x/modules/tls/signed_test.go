// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package tls

import (
	"context"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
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
	stdins                         []string
}

var readMarker = regexp.MustCompile(`--conn3x-[0-9a-f]{24}--`)

func (h *signedHost) Run(_ context.Context, cmd string, stdin []byte) (ssh.Result, error) {
	// Guard quotes the script; tests read it as sh will.
	h.cmds, h.stdins = append(h.cmds, strings.ReplaceAll(cmd, `'\''`, "'")), append(h.stdins, string(stdin))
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

// tamperedCSR is a request with its self-signature's last byte changed.
func tamperedCSR(t *testing.T, csr string) string {
	t.Helper()
	der := parsePEM(t, csr)
	der[len(der)-1] ^= 0xff
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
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
			// The host's clock, when it's sane, decides: an hour inside the
			// notice by the host, an hour outside it by the controller.
			inside, outside := cert.NotAfter.Add(-5*24*time.Hour+time.Hour), cert.NotAfter.Add(-5*24*time.Hour-time.Hour)
			if !c.Matches(s, outside) {
				t.Fatal("an hour outside the notice should match")
			}
			if s.Now = inside; c.Matches(s, outside) {
				t.Error("the host's clock was ignored")
			}
			if s.Now = inside.Add(-48 * time.Hour); c.Matches(s, inside) {
				t.Error("a host clock two days away was trusted")
			}
			if s.Now = time.Date(2019, 1, 1, 0, 0, 0, 0, time.UTC); !c.Matches(s, outside) {
				t.Error("a host clock before 2020 was trusted")
			}

			for name, change := range map[string]func(h *signedHost){
				"other names":      func(h *signedHost) { h.csr = f.csr2 },
				"another key":      func(h *signedHost) { h.csr = f.csr3 },
				"another subject":  func(h *signedHost) { h.csr = f.csr4 },
				"another CA":       func(h *signedHost) { h.ca = f.ca2 },
				"a tampered file":  func(h *signedHost) { h.cert = tampered(t, f.cert) },
				"a bad request":    func(h *signedHost) { h.csr = tamperedCSR(t, f.csr) },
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
	if !strings.Contains(h.cmds[0], "\nif route_settled \"$csr\" && [ -f \"$csr\" ]; then head -c 262144 -- \"$csr\"; fi\n") || !strings.Contains(h.cmds[0], "stat -L -c") || strings.Contains(h.cmds[0], "openssl") {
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
		`d="$d" awk 'BEGIN { d = ENVIRON["d"] } $0 == "--conn3x-csr--" { f = 1; next } { print > (f ? d "/csr" : d "/ext") }'` + "\n",
		`openssl x509 -req -in "$d/csr" -CA "$ca" -CAkey "$cak" -passin pass: -set_serial 0x`,
		` -days 10 -extfile "$d/ext" -out "$tmp" </dev/null 2>&1 >/dev/null || { echo "openssl couldn't sign`,
		`[ ! -L "$p" ]`, "umask 077", `d=$(mktemp -d "$(dirname -- "$p")/.conn3x.XXXXXX")`, "chmod 0644",
	} {
		if !strings.Contains(sign, want) {
			t.Errorf("signing lacks %q:\n%s", want, sign)
		}
	}
	if strings.Contains(sign, "BEGIN CERTIFICATE REQUEST") || strings.Contains(sign, "subjectAltName") {
		t.Errorf("the request or extensions went in argv:\n%s", sign)
	}
	ext, csrIn, ok := strings.Cut(h.stdins[1], "--conn3x-csr--\n")
	if !ok || csrIn != f.csr || !strings.Contains(ext, "subjectAltName = DER:"+hex.EncodeToString(san(req.Extensions).Value)+"\n") ||
		!strings.Contains(ext, "basicConstraints = critical,CA:FALSE\n") || !strings.Contains(ext, "authorityKeyIdentifier = keyid,issuer\n") {
		t.Errorf("stdin, %v, request %q:\n%s", ok, csrIn, h.stdins[1])
	}

	// A file with two requests: the one Go read is the one signed, not
	// the NEW CERTIFICATE REQUEST openssl would take first.
	h = fresh()
	h.csr = strings.Replace(f.csr2, "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST", 2) + f.csr
	if _, err := ApplySignedCert(ctx, h, c, now); err != nil {
		t.Fatal(err)
	}
	if _, csrIn, _ := strings.Cut(h.stdins[1], "--conn3x-csr--\n"); csrIn != f.csr {
		t.Errorf("signed the wrong request:\n%s", csrIn)
	}

	// 300 names stay out of argv.
	many := &x509.CertificateRequest{Subject: pkix.Name{CommonName: "many"}}
	for i := range 300 {
		many.DNSNames = append(many.DNSNames, "host-"+strconv.Itoa(i)+".a-rather-long-internal-domain.example")
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, many, ecKey(t, elliptic.P256()))
	if err != nil {
		t.Fatal(err)
	}
	h = fresh()
	h.csr, h.signed = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), ""
	_, _ = ApplySignedCert(ctx, h, c, now)
	if len(h.cmds) < 2 || len(h.cmds[1]) > 20000 || len(h.stdins[1]) < 20000 {
		t.Errorf("argv %d bytes, stdin %d bytes, want the names on stdin", len(h.cmds[1]), len(h.stdins[1]))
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

// A certificate from the CA, for the request, matches only with the uses
// this step gives and the request's names as they were asked for.
func TestSignedCertMatchesUses(t *testing.T) {
	caKey, key := ecKey(t, elliptic.P256()), ecKey(t, elliptic.P256())
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(3650 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	sanExt := pkix.Extension{Id: oidSAN, Value: []byte{0x30, 0x0b, 0x82, 0x09, 'w', 'e', 'b', '1', '.', 't', 'e', 's', 't'}}
	request := func(ext pkix.Extension) *x509.CertificateRequest {
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "web1.test"}, ExtraExtensions: []pkix.Extension{ext}}, key)
		if err != nil {
			t.Fatal(err)
		}
		r, _ := x509.ParseCertificateRequest(der)
		return r
	}
	req := request(sanExt)
	sign := func(change func(*x509.Certificate)) *x509.Certificate {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "web1.test"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(90 * 24 * time.Hour),
			BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, ExtraExtensions: []pkix.Extension{sanExt}}
		change(tmpl)
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		cert, _ := x509.ParseCertificate(der)
		return cert
	}
	c := SignedCert{Path: "/c", CSRPath: "/r", CACertPath: "/ca", CAKeyPath: "/cak"}
	state := func(cert *x509.Certificate, req *x509.CertificateRequest) SignedCertState {
		return SignedCertState{Exists: true, Cert: cert, CSR: req, CA: ca, Mode: "0644"}
	}
	if !c.Matches(state(sign(func(*x509.Certificate) {}), req), now) {
		t.Fatal("the certificate this step would sign doesn't match")
	}
	for name, change := range map[string]func(*x509.Certificate){
		"a CA":           func(c *x509.Certificate) { c.IsCA = true },
		"other key uses": func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageDigitalSignature },
		"server only":    func(c *x509.Certificate) { c.ExtKeyUsage = c.ExtKeyUsage[:1] },
		"another use":    func(c *x509.Certificate) { c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 2, 3, 4}} },
		"critical names": func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{{Id: oidSAN, Critical: true, Value: sanExt.Value}}
		},
	} {
		if c.Matches(state(sign(change), req), now) {
			t.Errorf("%s matched", name)
		}
	}
	critical := pkix.Extension{Id: oidSAN, Critical: true, Value: sanExt.Value}
	if !c.Matches(state(sign(func(c *x509.Certificate) { c.ExtraExtensions = []pkix.Extension{critical} }), request(critical)), now) {
		t.Error("critical names asked for and given didn't match")
	}
}
