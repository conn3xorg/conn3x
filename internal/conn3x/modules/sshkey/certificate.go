// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package sshkey

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/opentofu/opentofu/internal/conn3x/modules"
	"github.com/opentofu/opentofu/internal/conn3x/modules/file"
	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

// Certificate is an SSH certificate signed on the host with ssh-keygen -s:
// the key at PublicKeyPath, or the key PublicKey holds, signed with the CA
// private key at SigningKeyPath and written to Path. The CA key is only
// ever named, never read: ssh-keygen reads it on the host.
type Certificate struct {
	Type               string // "host" or "user"
	SigningKeyPath     string
	PublicKeyPath      string // the key to sign, on the host; or
	PublicKey          string // the key to sign, as an authorized_keys line
	Path               string // default: PublicKeyPath's, as ssh-keygen names it
	Principals         []string
	ValidFrom, ValidTo string // ssh-keygen -V forms; default "always" and "forever"
	Serial             uint64
	Identifier         string
	Options            []string // user certificates only
	RenewBefore        string   // with a relative ValidTo: sign again this long before it ends
	Mode, Owner, Group string
}

// CertPath is where ssh-keygen -s writes the certificate for the key at p:
// p without .pub, with -cert.pub on the end.
func CertPath(p string) string { return strings.TrimSuffix(p, ".pub") + "-cert.pub" }

// WithDefaults fills in the path, validity and mode left unset.
func (c Certificate) WithDefaults() Certificate {
	if c.Path == "" && c.PublicKeyPath != "" {
		c.Path = CertPath(c.PublicKeyPath)
	}
	if c.ValidFrom == "" {
		c.ValidFrom = "always"
	}
	if c.ValidTo == "" {
		c.ValidTo = "forever"
	}
	if c.Mode == "" {
		c.Mode = "0644"
	}
	return c
}

var (
	certMode   = regexp.MustCompile(`^[0-7]{4}$`)
	absTime    = regexp.MustCompile(`^([0-9]{8}|[0-9]{12}|[0-9]{14})Z?$`)
	spanPart   = regexp.MustCompile(`([0-9]+)([sSmMhHdDwW]?)`)
	spanString = regexp.MustCompile(`^([0-9]+[sSmMhHdDwW]?)+$`)
)

// span reads a time in sshd_config's TIME FORMATS, as ssh-keygen -V's
// relative times and renew_before are written: numbers with s, m, h, d or
// w after them, such as 52w or 1h30m. A bare number is seconds.
func span(s string) (time.Duration, error) {
	if !spanString.MatchString(s) {
		return 0, fmt.Errorf("%q isn't a time such as 30d, 52w or 1h30m", s)
	}
	unit := map[string]time.Duration{"": time.Second, "s": time.Second, "m": time.Minute, "h": time.Hour, "d": 24 * time.Hour, "w": 7 * 24 * time.Hour}
	var d time.Duration
	for _, m := range spanPart.FindAllStringSubmatch(s, -1) {
		n, err := strconv.ParseInt(m[1], 10, 32)
		if err != nil {
			return 0, fmt.Errorf("%q is too long", s)
		}
		d += time.Duration(n) * unit[strings.ToLower(m[2])]
	}
	if d <= 0 || d > 100*365*24*time.Hour {
		return 0, fmt.Errorf("%q must be more than nothing and at most 100 years", s)
	}
	return d, nil
}

// bound is one end of a validity: kind is "always", "forever", "absolute" or
// "relative".
type bound struct {
	kind string
	at   time.Time     // absolute, in UTC
	by   time.Duration // relative, signed
}

// parseBound reads one end of ssh-keygen -V. Absolute times are UTC here,
// and ssh-keygen runs with TZ=UTC, so the host's time zone can't move them.
func parseBound(attr, s string, end bool) (bound, error) {
	switch {
	case s == "always" && !end:
		return bound{kind: "always"}, nil
	case s == "forever" && end:
		return bound{kind: "forever"}, nil
	case absTime.MatchString(s):
		digits := strings.TrimSuffix(s, "Z")
		t, err := time.Parse("20060102150405"[:len(digits)], digits)
		if err != nil {
			return bound{}, fmt.Errorf("%s %q isn't a date: %w", attr, s, err)
		}
		if t.Year() < 1970 {
			return bound{}, fmt.Errorf("%s %q is before 1970", attr, s)
		}
		return bound{kind: "absolute", at: t}, nil
	case strings.HasPrefix(s, "+") || strings.HasPrefix(s, "-"):
		d, err := span(s[1:])
		if err != nil {
			return bound{}, fmt.Errorf("%s: %w", attr, err)
		}
		if s[0] == '-' {
			if end {
				return bound{}, fmt.Errorf("%s %q would make a certificate that has already ended", attr, s)
			}
			d = -d
		}
		return bound{kind: "relative", by: d}, nil
	}
	word := "\"always\""
	if end {
		word = "\"forever\""
	}
	return bound{}, fmt.Errorf("%s %q must be %s, a UTC date as YYYYMMDD, YYYYMMDDHHMM or YYYYMMDDHHMMSS, or a time from signing such as +52w or -5m", attr, s, word)
}

// arg is the bound as ssh-keygen -V takes it.
func (b bound) arg(s string) string {
	if b.kind == "absolute" {
		return strings.TrimSuffix(s, "Z")
	}
	return s
}

// userExtensions are the permit- extensions a user certificate gets unless
// an option takes them away, by the name the no- and permit- options use.
var userExtensions = map[string]string{
	"x11-forwarding": "permit-X11-forwarding", "agent-forwarding": "permit-agent-forwarding",
	"port-forwarding": "permit-port-forwarding", "pty": "permit-pty", "user-rc": "permit-user-rc",
}

// permissions are the critical options and extensions ssh-keygen gives a
// certificate for c's options. A user certificate starts with every permit-
// extension; "clear" takes them away, but not the critical options.
func (c Certificate) permissions() (gossh.Permissions, error) {
	p := gossh.Permissions{CriticalOptions: map[string]string{}, Extensions: map[string]string{}}
	if c.Type != "user" {
		if len(c.Options) > 0 {
			return p, errors.New("options are for user certificates; a host certificate has none")
		}
		return p, nil
	}
	for _, e := range userExtensions {
		p.Extensions[e] = ""
	}
	for _, o := range c.Options {
		name, value, hasValue := strings.Cut(o, "=")
		name = strings.ToLower(name)
		switch {
		case strings.ContainsAny(o, "\x00\r\n"):
			return p, fmt.Errorf("option %q must be one line", o)
		case name == "clear" && !hasValue:
			// ssh-keygen's clear resets every flag, verify-required among
			// them, but keeps force-command and source-address.
			clear(p.Extensions)
			delete(p.CriticalOptions, "verify-required")
		case strings.HasPrefix(name, "no-") && userExtensions[name[3:]] != "" && !hasValue:
			delete(p.Extensions, userExtensions[name[3:]])
		case strings.HasPrefix(name, "permit-") && userExtensions[name[7:]] != "" && !hasValue:
			p.Extensions[userExtensions[name[7:]]] = ""
		case name == "no-touch-required" && !hasValue:
			p.Extensions[name] = ""
		case name == "verify-required" && !hasValue:
			p.CriticalOptions[name] = ""
		case (name == "force-command" || name == "source-address") && hasValue && value != "":
			if _, dup := p.CriticalOptions[name]; dup {
				return p, fmt.Errorf("options set %s twice", name)
			}
			p.CriticalOptions[name] = value
		default:
			return p, fmt.Errorf("option %q isn't one this step signs: use clear, no-x11-forwarding, no-agent-forwarding, no-port-forwarding, no-pty, no-user-rc, their permit- forms, no-touch-required, verify-required, force-command=COMMAND or source-address=ADDRESSES", o)
		}
	}
	return p, nil
}

func cleanAbs(attr, p string) error {
	if !path.IsAbs(p) || path.Clean(p) != p || strings.ContainsAny(p, "\x00\r\n") {
		return fmt.Errorf("%s %q must be a clean absolute path", attr, p)
	}
	return nil
}

// Validate checks a Certificate, with its defaults, before anything reaches
// the host.
func (c Certificate) Validate() error {
	c = c.WithDefaults()
	if c.Type != "host" && c.Type != "user" {
		return fmt.Errorf("type %q must be \"host\" or \"user\"", c.Type)
	}
	if err := cleanAbs("signing_key_path", c.SigningKeyPath); err != nil {
		return err
	}
	switch {
	case (c.PublicKeyPath == "") == (c.PublicKey == ""):
		return errors.New("set one of public_key_path and public_key")
	case c.PublicKeyPath != "":
		if err := cleanAbs("public_key_path", c.PublicKeyPath); err != nil {
			return err
		}
	default:
		if c.Path == "" {
			return errors.New("path is required with public_key: there's no file beside the key to put the certificate")
		}
		if _, err := certKey(c.PublicKey); err != nil {
			return fmt.Errorf("public_key: %w", err)
		}
	}
	if err := cleanAbs("path", c.Path); err != nil {
		return err
	}
	if c.Path == c.SigningKeyPath || c.Path == c.PublicKeyPath || c.PublicKeyPath == c.SigningKeyPath {
		return errors.New("path, signing_key_path and public_key_path must be different files")
	}
	for _, p := range c.Principals {
		if p == "" || strings.ContainsAny(p, ", \t\r\n\x00") {
			return fmt.Errorf("principal %q must be a name without commas or spaces", p)
		}
	}
	if strings.ContainsAny(c.Identifier, "\x00\r\n") {
		return errors.New("identifier must be one line")
	}
	from, err := parseBound("valid_from", c.ValidFrom, false)
	if err != nil {
		return err
	}
	to, err := parseBound("valid_to", c.ValidTo, true)
	if err != nil {
		return err
	}
	if from.kind == "absolute" && to.kind == "absolute" && !from.at.Before(to.at) {
		return fmt.Errorf("valid_from %s must be before valid_to %s", c.ValidFrom, c.ValidTo)
	}
	if c.RenewBefore != "" {
		if to.kind != "relative" {
			// Signing again gives the same end, so it would never catch up.
			return errors.New("renew_before needs a valid_to relative to signing, such as +52w: a fixed or forever end is the same after signing again")
		}
		d, err := span(c.RenewBefore)
		if err != nil {
			return fmt.Errorf("renew_before: %w", err)
		}
		if d >= to.by {
			return fmt.Errorf("renew_before %s must be less than valid_to %s, or every plan would sign it again", c.RenewBefore, c.ValidTo)
		}
	}
	if _, err := c.permissions(); err != nil {
		return err
	}
	if !certMode.MatchString(c.Mode) {
		return fmt.Errorf("mode %q must be four octal digits, like \"0644\"", c.Mode)
	}
	return nil
}

// certKey reads a public key to sign, in authorized_keys form, and refuses
// a certificate.
func certKey(line string) (gossh.PublicKey, error) {
	if strings.ContainsAny(strings.TrimSpace(line), "\r\n") {
		return nil, errors.New("must be one line")
	}
	pub, _, _, _, err := gossh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return nil, fmt.Errorf("not a public key: %w", err)
	}
	if _, ok := pub.(*gossh.Certificate); ok {
		return nil, errors.New("is already a certificate; give the plain public key")
	}
	return pub, nil
}

// CertificateState is what a read finds: the certificate at Path, the CA
// key's public half, and the key to sign at PublicKeyPath.
type CertificateState struct {
	Exists             bool
	Cert               *gossh.Certificate // nil if Path doesn't hold one
	Line               string             // the certificate, as the file has it
	Mode, Owner, Group string
	CAMode             string          // "" if there's no file at SigningKeyPath
	CAUnreadableBy     string          // the user the read ran as, when it couldn't read the CA key
	CA                 gossh.PublicKey // nil unless ssh-keygen read an unencrypted key there
	Key                gossh.PublicKey // the key at PublicKeyPath, nil if there's none
	Now                time.Time       // the host's clock at the read; zero if it didn't say
	TooLarge           bool            // the file at Path has a first line of maxLine bytes or more
}

// CAFingerprint is the CA key's SHA256 fingerprint, as ssh-keygen -l
// prints it, or "" if the read didn't find it.
func (s CertificateState) CAFingerprint() string {
	if s.CA == nil {
		return ""
	}
	return gossh.FingerprintSHA256(s.CA)
}

// CAPublicKey is the CA key's public half, for an @cert-authority line or
// TrustedUserCAKeys, or "" if the read didn't find it.
func (s CertificateState) CAPublicKey() string {
	if s.CA == nil {
		return ""
	}
	return strings.TrimSpace(string(gossh.MarshalAuthorizedKey(s.CA)))
}

// NotAfter is when the certificate ends, or the zero time if it doesn't.
func (s CertificateState) NotAfter() time.Time {
	if s.Cert == nil || s.Cert.ValidBefore == gossh.CertTimeInfinity || s.Cert.ValidBefore > 1<<62 {
		return time.Time{}
	}
	return time.Unix(int64(s.Cert.ValidBefore), 0).UTC()
}

// key is the key c signs: its PublicKey, or what the read found at its
// PublicKeyPath.
func (c Certificate) key(s CertificateState) gossh.PublicKey {
	if c.PublicKey != "" {
		k, _ := certKey(c.PublicKey)
		return k
	}
	return s.Key
}

// signedBy reports whether cert's signature verifies against the CA's
// public key. The signed bytes are the certificate without its signature,
// as x/crypto/ssh's own bytesForSigning makes them.
// shortcut: a FIDO (sk-) CA key's signature fails Verify without the
// user-presence flag CertChecker clears, so such a CA re-signs every
// apply; use CertChecker's skKeyWithoutUP path if one is ever needed.
func signedBy(cert *gossh.Certificate, ca gossh.PublicKey) bool {
	unsigned := *cert
	unsigned.Signature = nil
	b := unsigned.Marshal()
	return cert.Signature != nil && ca.Verify(b[:len(b)-4], cert.Signature) == nil
}

func sameKey(a, b gossh.PublicKey) bool {
	return a != nil && b != nil && string(a.Marshal()) == string(b.Marshal())
}

// Matches reports whether the certificate the host has is c, at now: the
// key, the CA and a signature that verifies against it, type, identifier,
// serial, principals, options and validity, and the file's mode, owner and
// group. A valid_to relative to signing matches until renew_before of it
// is left, or it has ended.
func (c Certificate) Matches(s CertificateState, now time.Time) bool {
	c = c.WithDefaults()
	// The host's clock decides when its certificate ends, unless it's
	// clearly wrong: before 2020, or a day or more from this one.
	if d := s.Now.Sub(now); s.Now.Year() >= 2020 && d < 24*time.Hour && d > -24*time.Hour {
		now = s.Now
	}
	cert := s.Cert
	if !s.Exists || cert == nil || s.CA == nil {
		return false
	}
	want := map[string]uint32{"host": gossh.HostCert, "user": gossh.UserCert}[c.Type]
	perms, err := c.permissions()
	if err != nil || cert.CertType != want || !sameKey(cert.Key, c.key(s)) || !sameKey(cert.SignatureKey, s.CA) || !signedBy(cert, s.CA) ||
		cert.KeyId != c.Identifier || cert.Serial != c.Serial ||
		!maps.Equal(cert.CriticalOptions, perms.CriticalOptions) || !maps.Equal(cert.Extensions, perms.Extensions) {
		return false
	}
	have, wantP := slices.Sorted(slices.Values(cert.ValidPrincipals)), slices.Sorted(slices.Values(c.Principals))
	if !slices.Equal(have, wantP) {
		return false
	}
	from, err1 := parseBound("valid_from", c.ValidFrom, false)
	to, err2 := parseBound("valid_to", c.ValidTo, true)
	if err1 != nil || err2 != nil {
		return false
	}
	switch from.kind {
	case "always":
		if cert.ValidAfter != 0 {
			return false
		}
	case "absolute":
		if cert.ValidAfter != uint64(from.at.Unix()) {
			return false
		}
	}
	switch to.kind {
	case "forever":
		if cert.ValidBefore != gossh.CertTimeInfinity {
			return false
		}
	case "absolute":
		if cert.ValidBefore != uint64(to.at.Unix()) {
			return false
		}
	case "relative":
		renew, _ := span(c.RenewBefore) // 0 when unset: sign again once it has ended
		end := s.NotAfter()
		if end.IsZero() || !now.Add(renew).Before(end) {
			return false
		}
	}
	return s.Mode == c.Mode && (c.Owner == "" || s.Owner == c.Owner) && (c.Group == "" || s.Group == c.Group)
}

const certSection = "--conn3x-section--"

// maxLine bounds what a read takes from a file. A certificate is one line,
// a few KB unless options such as force-command are long; a line that
// reaches the cap reads as too large rather than as a broken certificate.
const maxLine = 1 << 20

// ReadCertificate reports the certificate at c.Path, the public half of
// the CA key, which ssh-keygen derives without printing anything secret,
// and the key at c.PublicKeyPath.
func ReadCertificate(ctx context.Context, r modules.Runner, c Certificate) (CertificateState, error) {
	c = c.WithDefaults()
	script := modules.Settled + fmt.Sprintf(`p=%[1]s
ca=%[2]s
k=%[3]s
command -v ssh-keygen >/dev/null 2>&1 || { echo "ssh-keygen isn't installed; add a package step for openssh-client first" >&2; exit 1; }
if route_settled "$p" && [ -e "$p" ]; then
  [ -f "$p" ] || { echo "$p is not a regular file" >&2; exit 1; }
  stat -c '%%a %%U %%G' -- "$p"
  head -c %[5]d -- "$p" | head -n 1
fi
echo %[4]s
if route_settled "$ca" && [ -f "$ca" ]; then
  if [ -r "$ca" ]; then
    stat -L -c '%%a' -- "$ca"
    ssh-keygen -y -P '' -f "$ca" </dev/null 2>/dev/null | head -n 1 || true
  else
    echo "unreadable $(id -un)"
  fi
fi
echo %[4]s
if [ -n "$k" ] && route_settled "$k" && [ -f "$k" ]; then head -c %[5]d -- "$k" | head -n 1; fi
echo %[4]s
date -u +%%s`,
		ssh.Quote(c.Path), ssh.Quote(c.SigningKeyPath), ssh.Quote(c.PublicKeyPath), certSection, maxLine)
	routes := []modules.Route{modules.Follow(c.Path), modules.Follow(c.SigningKeyPath)}
	if c.PublicKeyPath != "" {
		routes = append(routes, modules.Follow(c.PublicKeyPath))
	}
	res, err := r.Run(ctx, modules.Guard(script, routes...), nil)
	if err := check(res, err); err != nil {
		return CertificateState{}, err
	}
	return parseCertificate(c.Path, string(res.Stdout))
}

func parseCertificate(p, out string) (CertificateState, error) {
	parts := strings.Split(out, certSection+"\n")
	if len(parts) != 4 {
		return CertificateState{}, fmt.Errorf("reading %s: unexpected output", p)
	}
	var s CertificateState
	if certPart := strings.TrimSpace(parts[0]); certPart != "" {
		stat, line, _ := strings.Cut(certPart, "\n")
		f := strings.Fields(stat)
		if len(f) != 3 {
			return CertificateState{}, fmt.Errorf("reading %s: unexpected stat output %q", p, stat)
		}
		s.Exists, s.Mode, s.Owner, s.Group = true, octal(f[0]), f[1], f[2]
		s.TooLarge = len(line) >= maxLine // head -c cut it
		// Only a certificate is kept: path may hold anything, and the
		// line goes to state.
		if pub, _, _, _, err := gossh.ParseAuthorizedKey([]byte(line)); err == nil {
			if s.Cert, _ = pub.(*gossh.Certificate); s.Cert != nil {
				s.Line = strings.TrimSpace(line)
			}
		}
	}
	if caPart := strings.TrimSpace(parts[1]); caPart != "" {
		mode, line, _ := strings.Cut(caPart, "\n")
		if who, ok := strings.CutPrefix(mode, "unreadable "); ok {
			s.CAUnreadableBy = strings.TrimSpace(who)
			mode = "unreadable"
		}
		s.CAMode = octal(strings.TrimSpace(mode))
		if pub, _, _, _, err := gossh.ParseAuthorizedKey([]byte(line)); err == nil {
			s.CA = pub
		}
	}
	if keyPart := strings.TrimSpace(parts[2]); keyPart != "" {
		s.Key, _ = certKey(keyPart)
	}
	if n, err := strconv.ParseInt(strings.TrimSpace(parts[3]), 10, 64); err == nil {
		s.Now = time.Unix(n, 0).UTC()
	}
	return s, nil
}

func octal(m string) string { return strings.Repeat("0", max(0, 4-len(m))) + m }

// args are ssh-keygen -s's options for c, each quoted.
func (c Certificate) args() string {
	a := []string{"-I", ssh.Quote(c.Identifier), "-z", strconv.FormatUint(c.Serial, 10)}
	if c.Type == "host" {
		a = append(a, "-h")
	}
	if len(c.Principals) > 0 {
		a = append(a, "-n", ssh.Quote(strings.Join(c.Principals, ",")))
	}
	if c.ValidFrom != "always" || c.ValidTo != "forever" {
		from, _ := parseBound("valid_from", c.ValidFrom, false)
		to, _ := parseBound("valid_to", c.ValidTo, true)
		a = append(a, "-V", ssh.Quote(from.arg(c.ValidFrom)+":"+to.arg(c.ValidTo)))
	}
	for _, o := range c.Options {
		a = append(a, "-O", ssh.Quote(o))
	}
	return strings.Join(a, " ")
}

// ApplyCertificate signs the key and writes the certificate to c.Path. It
// always signs: the plan decided a new certificate is due. The key to sign
// is written to a directory only the signer can read, beside Path, which
// ssh-keygen writes the certificate into; it's then moved into place.
func ApplyCertificate(ctx context.Context, r modules.Runner, c Certificate, now time.Time) (CertificateState, error) {
	if err := c.Validate(); err != nil {
		return CertificateState{}, err
	}
	c = c.WithDefaults()
	have, err := ReadCertificate(ctx, r, c)
	if err != nil {
		return CertificateState{}, err
	}
	m, modeErr := strconv.ParseUint(have.CAMode, 8, 32)
	switch {
	case have.CAMode == "":
		return CertificateState{}, fmt.Errorf("there's no CA key at %s", c.SigningKeyPath)
	case have.CAUnreadableBy != "":
		return CertificateState{}, fmt.Errorf("can't read the CA key %s as %s: Conn3x signs as the user who owns a directory on the way to path or public_key_path, so keep both where only root can write, such as /var/lib/ssh-ca, and copy the certificate with a file step", c.SigningKeyPath, have.CAUnreadableBy)
	case modeErr != nil:
		return CertificateState{}, fmt.Errorf("couldn't read the mode of the CA key %s: %q", c.SigningKeyPath, have.CAMode)
	case m&0o077 != 0:
		// ssh-keygen refuses this too, but only when its owner signs.
		return CertificateState{}, fmt.Errorf("the CA key %s has mode %s, so others can get at it; make it 0600 before signing with it", c.SigningKeyPath, have.CAMode)
	case have.CA == nil:
		return CertificateState{}, fmt.Errorf("%s isn't an unencrypted SSH private key ssh-keygen can read; a CA key with a passphrase can't sign unattended", c.SigningKeyPath)
	}
	key := c.key(have)
	if key == nil {
		return CertificateState{}, fmt.Errorf("there's no public key at %s", c.PublicKeyPath)
	}
	// Missing directories above path are made 0755, under the session's
	// umask 022, as a file step's are: the certificate is public. Only the
	// one it's signed in is private; mktemp -d makes it 0700.
	script := fmt.Sprintf(`set -e
p=%[1]s
ca=%[2]s
[ ! -L "$p" ] || { echo "$p is a link; a certificate goes in a regular file" >&2; exit 1; }
command -v ssh-keygen >/dev/null 2>&1 || { echo "ssh-keygen isn't installed; add a package step for openssh-client first" >&2; exit 1; }
mkdir -p -- "$(dirname -- "$p")"
umask 077
d=$(mktemp -d "$(dirname -- "$p")/.conn3x.XXXXXX")
trap 'rm -rf -- "$d"' EXIT
cat > "$d/key.pub"
TZ=UTC ssh-keygen -q -s "$ca" %[3]s "$d/key.pub" </dev/null >/dev/null
tmp=$d/key-cert.pub
chmod %[4]s "$tmp"
%[5]s`+file.SyncFile+`
`+file.Replace+`
trap - EXIT
rm -rf -- "$d"
`+file.SyncDir+`
if command -v restorecon >/dev/null 2>&1; then restorecon -- "$p" 2>/dev/null || true; fi`,
		ssh.Quote(c.Path), ssh.Quote(c.SigningKeyPath), c.args(), c.Mode, file.Ownership(c.Owner, c.Group))
	stdin := gossh.MarshalAuthorizedKey(key)
	res, err := r.Run(ctx, modules.GuardWrite(script, modules.Write{Owner: c.Owner, Group: c.Group, Path: c.Path}, modules.Parent(c.Path), modules.Follow(c.SigningKeyPath)), stdin)
	if err := check(res, err); err != nil {
		return CertificateState{}, fmt.Errorf("signing: %w", err)
	}
	got, err := ReadCertificate(ctx, r, c)
	if err != nil {
		return CertificateState{}, err
	}
	if got.TooLarge {
		return CertificateState{}, fmt.Errorf("the certificate at %s is larger than Conn3x reads, %d bytes; shorten its options, such as force-command", c.Path, maxLine)
	}
	if !c.Matches(got, now) {
		return CertificateState{}, fmt.Errorf("%s doesn't hold the certificate asked for after signing it", c.Path)
	}
	return got, nil
}

// DeleteCertificate removes the certificate file.
func DeleteCertificate(ctx context.Context, r modules.Runner, p string) error {
	return file.Delete(ctx, r, p)
}
