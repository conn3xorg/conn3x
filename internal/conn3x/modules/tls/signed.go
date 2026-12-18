// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package tls

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/opentofu/opentofu/internal/conn3x/modules"
	"github.com/opentofu/opentofu/internal/conn3x/modules/file"
	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

// SignedCert is a certificate for a request already on the host, signed on
// the host with a CA certificate and key already there.
type SignedCert struct {
	Path, CSRPath, CACertPath, CAKeyPath string
	Days                                 int // valid for, default 365
	RenewDays                            int // renewed this many days before it expires, default 30
	Mode, Owner, Group                   string
}

// WithDefaults fills in the validity, renewal and mode left unset.
func (c SignedCert) WithDefaults() SignedCert {
	d := Cert{Days: c.Days, RenewDays: c.RenewDays, Mode: c.Mode}.WithDefaults()
	c.Days, c.RenewDays, c.Mode = d.Days, d.RenewDays, d.Mode
	return c
}

// Validate checks a SignedCert, with its defaults, before anything reaches
// the host.
func (c SignedCert) Validate() error {
	c = c.WithDefaults()
	paths := map[string]string{"path": c.Path, "csr_path": c.CSRPath, "ca_cert_path": c.CACertPath, "ca_key_path": c.CAKeyPath}
	seen := map[string]bool{}
	for _, label := range []string{"path", "csr_path", "ca_cert_path", "ca_key_path"} {
		if err := absolute(label, paths[label]); err != nil {
			return err
		}
		if seen[paths[label]] {
			return errors.New("path, csr_path, ca_cert_path and ca_key_path must be different files")
		}
		seen[paths[label]] = true
	}
	// The same checks as a self-signed certificate's, with paths it accepts.
	return Cert{Path: "/c", KeyPath: "/k", CommonName: "x", Days: c.Days, RenewDays: c.RenewDays, Mode: c.Mode}.Validate()
}

// SignedCertState is what a read finds: the certificate at Path, the
// request at CSRPath and the CA certificate at CACertPath, each parsed,
// and the CA key's mode. The CA key itself is never read.
type SignedCertState struct {
	Exists             bool
	Cert               *x509.Certificate // nil if Path doesn't hold one
	PEM                string
	Mode, Owner, Group string
	CSR                *x509.CertificateRequest // nil if CSRPath doesn't hold a request signed by its key
	CA                 *x509.Certificate        // nil if CACertPath doesn't hold a certificate
	CAKeyMode          string                   // "" if there's no file at CAKeyPath
	CAKeyUnreadableBy  string                   // the user the read ran as, when it couldn't read the CA key
	Now                time.Time                // the host's clock at the read; zero if it didn't say
}

// NotAfter is when the certificate expires, or the zero time.
func (s SignedCertState) NotAfter() time.Time {
	if s.Cert == nil {
		return time.Time{}
	}
	return s.Cert.NotAfter
}

var oidSAN = asn1.ObjectIdentifier{2, 5, 29, 17}

// san is the request's subject alternative names extension, if it asks for one.
func san(exts []pkix.Extension) *pkix.Extension {
	for i := range exts {
		if exts[i].Id.Equal(oidSAN) {
			return &exts[i]
		}
	}
	return nil
}

// Matches reports whether the host's certificate is c: for the request's
// key, subject and alternative names, signed by the CA certificate, with
// more than renew_before_days left, and the file's mode, owner and group.
func (c SignedCert) Matches(s SignedCertState, now time.Time) bool {
	c = c.WithDefaults()
	// The host's clock decides when its certificate ends, unless it's
	// clearly wrong: before 2020, or a day or more from this one.
	if d := s.Now.Sub(now); s.Now.Year() >= 2020 && d < 24*time.Hour && d > -24*time.Hour {
		now = s.Now
	}
	cert, req, ca := s.Cert, s.CSR, s.CA
	if !s.Exists || cert == nil || req == nil || ca == nil {
		return false
	}
	want, have := san(req.Extensions), san(cert.Extensions)
	sameSAN := want == nil && have == nil || want != nil && have != nil && want.Critical == have.Critical && bytes.Equal(want.Value, have.Value)
	// The uses this step gives, so a certificate from the same CA that
	// is a CA itself, or for other uses, is signed again.
	uses := !cert.IsCA && cert.KeyUsage == x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment &&
		slices.Equal(cert.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}) && len(cert.UnknownExtKeyUsage) == 0
	return uses && sameSAN && bytes.Equal(cert.RawSubjectPublicKeyInfo, req.RawSubjectPublicKeyInfo) && bytes.Equal(cert.RawSubject, req.RawSubject) &&
		bytes.Equal(cert.RawIssuer, ca.RawSubject) && cert.CheckSignatureFrom(ca) == nil &&
		cert.NotAfter.Sub(now) > time.Duration(c.RenewDays)*24*time.Hour &&
		s.Mode == c.Mode && (c.Owner == "" || s.Owner == c.Owner) && (c.Group == "" || s.Group == c.Group)
}

// csrSplit ends the extensions file on a signing's stdin; the request
// follows it.
const csrSplit = "--conn3x-csr--"

// maxPEM bounds what a read takes from each file: a certificate or
// request is a few KB, a CA file with a chain some more.
const maxPEM = 256 << 10

// ReadSignedCert reports the certificate at c.Path, the request at
// c.CSRPath, the CA certificate at c.CACertPath and the CA key's mode. The
// sections are split by a marker made for this read, so a file can't fake one.
func ReadSignedCert(ctx context.Context, r modules.Runner, c SignedCert) (SignedCertState, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return SignedCertState{}, err
	}
	split := "--conn3x-" + hex.EncodeToString(b) + "--"
	script := modules.Settled + fmt.Sprintf(`p=%[1]s
csr=%[2]s
ca=%[3]s
cak=%[4]s
if route_settled "$p" && [ -e "$p" ]; then
  [ -f "$p" ] || { echo "$p is not a regular file" >&2; exit 1; }
  stat -c '%%a %%U %%G' -- "$p"
  head -c %[6]d -- "$p"
fi
printf '\n%[5]s\n'
if route_settled "$csr" && [ -f "$csr" ]; then head -c %[6]d -- "$csr"; fi
printf '\n%[5]s\n'
if route_settled "$ca" && [ -f "$ca" ]; then head -c %[6]d -- "$ca"; fi
printf '\n%[5]s\n'
if route_settled "$cak" && [ -f "$cak" ]; then
  if [ -r "$cak" ]; then stat -L -c '%%a' -- "$cak"; else echo "unreadable $(id -un)"; fi
fi
printf '\n%[5]s\n'
date -u +%%s`, ssh.Quote(c.Path), ssh.Quote(c.CSRPath), ssh.Quote(c.CACertPath), ssh.Quote(c.CAKeyPath), split, maxPEM)
	res, err := r.Run(ctx, modules.Guard(script, modules.Follow(c.Path), modules.Follow(c.CSRPath), modules.Follow(c.CACertPath), modules.Follow(c.CAKeyPath)), nil)
	if err := check(res, err); err != nil {
		return SignedCertState{}, err
	}
	return parseSignedCert(c.Path, string(res.Stdout), split)
}

func parseSignedCert(p, out, split string) (SignedCertState, error) {
	parts := strings.Split(out, "\n"+split+"\n")
	if len(parts) != 5 {
		return SignedCertState{}, fmt.Errorf("reading %s: unexpected output", p)
	}
	var s SignedCertState
	if certPart := strings.TrimSpace(parts[0]); certPart != "" {
		stat, body, _ := strings.Cut(certPart, "\n")
		f := strings.Fields(stat)
		if len(f) != 3 {
			return SignedCertState{}, fmt.Errorf("reading %s: unexpected stat output %q", p, stat)
		}
		s.Exists, s.Mode, s.Owner, s.Group = true, octal(f[0]), f[1], f[2]
		if block := pemBlock(body, "CERTIFICATE"); block != nil {
			if s.Cert, _ = x509.ParseCertificate(block.Bytes); s.Cert != nil {
				s.PEM = string(pem.EncodeToMemory(block))
			}
		}
	}
	if block := pemBlock(parts[1], "CERTIFICATE REQUEST"); block != nil {
		if req, err := x509.ParseCertificateRequest(block.Bytes); err == nil && req.CheckSignature() == nil {
			s.CSR = req
		}
	}
	if block := pemBlock(parts[2], "CERTIFICATE"); block != nil {
		s.CA, _ = x509.ParseCertificate(block.Bytes)
	}
	if mode := strings.TrimSpace(parts[3]); mode != "" {
		if who, ok := strings.CutPrefix(mode, "unreadable "); ok {
			s.CAKeyUnreadableBy, mode = strings.TrimSpace(who), "unreadable"
		}
		s.CAKeyMode = octal(mode)
	}
	if n, err := strconv.ParseInt(strings.TrimSpace(parts[4]), 10, 64); err == nil {
		s.Now = time.Unix(n, 0).UTC()
	}
	return s, nil
}

// pemBlock is the first PEM block of type typ in s, or nil.
func pemBlock(s, typ string) *pem.Block {
	rest := []byte(s)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil || block.Type == typ {
			return block
		}
	}
}

func octal(m string) string { return strings.Repeat("0", max(0, 4-len(m))) + m }

// extensions is the openssl extension file for a certificate of req: a
// server and client certificate, not a CA, as a self-signed one is, with
// the request's alternative names copied byte for byte. Other extensions
// the request asks for, such as CA:TRUE, aren't copied.
func extensions(req *x509.CertificateRequest) string {
	ext := "basicConstraints = critical,CA:FALSE\nkeyUsage = critical,digitalSignature,keyEncipherment\nextendedKeyUsage = serverAuth,clientAuth\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid,issuer\n"
	if e := san(req.Extensions); e != nil {
		// DER: takes the extension's value as hex, which OpenSSL 1.1.1
		// and 3 both read; -copy_extensions is OpenSSL 3's, and copies
		// CA:TRUE too.
		critical := ""
		if e.Critical {
			critical = "critical,"
		}
		ext += "subjectAltName = " + critical + "DER:" + hex.EncodeToString(e.Value) + "\n"
	}
	return ext
}

// serial is a random positive 128-bit serial number, in hex.
func serial() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	b[0] &= 0x7f
	return "0x" + hex.EncodeToString(b), nil
}

// ApplySignedCert signs the request at c.CSRPath with the CA and writes
// the certificate to c.Path, unless the one there already matches, when
// only its mode, owner and group are set. now is when the read decided.
// openssl reads the CA key on the host; Conn3x only names it.
func ApplySignedCert(ctx context.Context, r modules.Runner, c SignedCert, now time.Time) (SignedCertState, error) {
	if err := c.Validate(); err != nil {
		return SignedCertState{}, err
	}
	c = c.WithDefaults()
	have, err := ReadSignedCert(ctx, r, c)
	if err != nil {
		return SignedCertState{}, err
	}
	write, stdin := `cp -- "$p" "$tmp"`, []byte(nil)
	keep := c
	keep.Mode, keep.Owner, keep.Group = have.Mode, have.Owner, have.Group
	if !keep.Matches(have, now) {
		m, modeErr := strconv.ParseUint(have.CAKeyMode, 8, 32)
		switch {
		case have.CSR == nil:
			return SignedCertState{}, fmt.Errorf("there's no valid request at %s; add a tls_csr step before this one", c.CSRPath)
		case have.CA == nil:
			return SignedCertState{}, fmt.Errorf("there's no certificate at %s", c.CACertPath)
		case !have.CA.IsCA:
			return SignedCertState{}, fmt.Errorf("%s isn't a CA certificate; set is_ca_certificate on its tls_self_signed_cert step", c.CACertPath)
		case have.CAKeyMode == "":
			return SignedCertState{}, fmt.Errorf("there's no CA key at %s", c.CAKeyPath)
		case have.CAKeyUnreadableBy != "":
			return SignedCertState{}, fmt.Errorf("can't read the CA key %s as %s: Conn3x signs as the user who owns a directory on the way to path, so keep path where only root can write, such as /etc/pki/tls/certs, and copy the certificate with a file step", c.CAKeyPath, have.CAKeyUnreadableBy)
		case modeErr != nil:
			return SignedCertState{}, fmt.Errorf("couldn't read the mode of the CA key %s: %q", c.CAKeyPath, have.CAKeyMode)
		case m&0o077 != 0:
			return SignedCertState{}, fmt.Errorf("the CA key %s has mode %s, so others can get at it; make it 0600 before signing with it", c.CAKeyPath, have.CAKeyMode)
		}
		sn, err := serial()
		if err != nil {
			return SignedCertState{}, err
		}
		// The request Go read, not the file, is signed, so a file that
		// changed since, or holds two requests, can't sign something else.
		// It and the extensions file come on stdin: in argv, many names
		// would pass the limit on its length. With stdin at /dev/null,
		// openssl fails on a CA key with a passphrase rather than wait for
		// one; -passin pass: answers OpenSSL 3, but 1.1.1 asks anyway.
		stdin = []byte(extensions(have.CSR) + csrSplit + "\n" + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: have.CSR.Raw})))
		write = fmt.Sprintf(`d="$d" awk 'BEGIN { d = ENVIRON["d"] } $0 == "%s" { f = 1; next } { print > (f ? d "/csr" : d "/ext") }'
openssl x509 -req -in "$d/csr" -CA "$ca" -CAkey "$cak" -passin pass: -set_serial %s -days %d -extfile "$d/ext" -out "$tmp" </dev/null 2>&1 >/dev/null || { echo "openssl couldn't sign with the CA key $cak: it must be the unencrypted key of the CA certificate" >&2; exit 1; }`,
			csrSplit, sn, c.Days)
	}
	// Missing directories above path are made 0755, as a file step's are:
	// the certificate is public. Only the one it's signed in is private.
	script := fmt.Sprintf(`set -e
p=%[1]s
ca=%[2]s
cak=%[3]s
[ ! -L "$p" ] || { echo "$p is a link; a certificate goes in a regular file" >&2; exit 1; }
command -v openssl >/dev/null 2>&1 || { echo "openssl isn't installed; add a package step for it first" >&2; exit 1; }
mkdir -p -- "$(dirname -- "$p")"
umask 077
d=$(mktemp -d "$(dirname -- "$p")/.conn3x.XXXXXX")
trap 'rm -rf -- "$d"' EXIT
tmp=$d/cert
%[4]s
chmod %[5]s "$tmp"
%[6]s`+file.SyncFile+`
`+file.Replace+`
trap - EXIT
rm -rf -- "$d"
`+file.SyncDir+`
if command -v restorecon >/dev/null 2>&1; then restorecon -- "$p" 2>/dev/null || true; fi`,
		ssh.Quote(c.Path), ssh.Quote(c.CACertPath), ssh.Quote(c.CAKeyPath), write, c.Mode, file.Ownership(c.Owner, c.Group))
	res, err := r.Run(ctx, modules.GuardWrite(script, modules.Write{Owner: c.Owner, Group: c.Group, Path: c.Path}, modules.Parent(c.Path),
		modules.Follow(c.CACertPath), modules.Follow(c.CAKeyPath)), stdin)
	if err := check(res, err); err != nil {
		return SignedCertState{}, err
	}
	got, err := ReadSignedCert(ctx, r, c)
	if err != nil {
		return SignedCertState{}, err
	}
	if !c.Matches(got, now) {
		return SignedCertState{}, fmt.Errorf("%s doesn't hold the certificate asked for after signing it", c.Path)
	}
	return got, nil
}
