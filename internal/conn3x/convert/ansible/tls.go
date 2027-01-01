// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/conn3x/modules/sshkey"
	"github.com/opentofu/opentofu/internal/conn3x/modules/tls"
)

// privateKeyModule converts community.crypto.openssl_privatekey. Ansible's
// default key is RSA 4096, which the step is told, since its own default
// is 3072. A passphrase, a format or a regenerate other than the default
// goes to review, and so does any argument the step has no answer for.
func privateKeyModule(in *input) ([]step, string) {
	in.state("present", "present")
	if r := in.str("regenerate"); r != "" && r != "full_idempotence" && r != "partial_idempotence" {
		return nil, "sets regenerate: " + r + ", and a tls_private_key step always makes a new key when the kind differs and keeps it otherwise"
	}
	attrs := []attr{s("path", in.str("path"))}
	switch typ := cmp.Or(in.str("type"), "RSA"); typ {
	case "RSA":
		bits := 4096
		if v := in.str("size"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || (n != 2048 && n != 3072 && n != 4096) {
				return nil, "sets size " + v + "; a tls_private_key step makes RSA keys of 2048, 3072 or 4096 bits"
			}
			bits = n
		}
		attrs = append(attrs, attr{key: "bits", val: cty.NumberIntVal(int64(bits))})
	case "ECC":
		curve := map[string]string{"secp256r1": "P-256", "secp384r1": "P-384"}[in.str("curve")]
		if curve == "" {
			return nil, "uses an ECC curve other than secp256r1 or secp384r1, the two a tls_private_key step makes"
		}
		attrs = append(attrs, s("type", "ecdsa"), s("curve", curve))
	case "Ed25519":
		attrs = append(attrs, s("type", "ed25519"))
	default:
		return nil, "makes a " + typ + " key; a tls_private_key step makes RSA, ECC (P-256, P-384) and Ed25519 keys"
	}
	if m, ok := in.mode("mode"); ok {
		if !strings.HasSuffix(m.val.AsString(), "0") {
			return nil, "sets mode " + m.val.AsString() + ", which lets anyone read the private key; a tls_private_key step refuses it"
		}
		attrs = append(attrs, m)
	}
	in.ignore("return_content", "backup", "select_crypto_backend")
	return one("tls_private_key", in.owners(attrs))
}

// dhParamsModule converts community.crypto.openssl_dhparam. Ansible defaults
// to 4096 bits; Conn3x's standalone step defaults to 2048, so set it here.
func dhParamsModule(in *input) ([]step, string) {
	in.state("present", "present")
	if in.bool("force", false) {
		return nil, "sets force; a tls_dh_params step keeps valid parameters of the requested size"
	}
	if in.bool("backup", false) {
		return nil, "sets backup; a tls_dh_params step doesn't keep a backup when replacing parameters"
	}
	size := 4096
	if v := in.str("size"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 2048 || n > 8192 || n%256 != 0 {
			return nil, "sets size " + v + "; a tls_dh_params step supports multiples of 256 from 2048 to 8192 bits"
		}
		size = n
	}
	attrs := []attr{s("path", in.str("path")), {key: "size", val: cty.NumberIntVal(int64(size))}}
	if m, ok := in.mode("mode"); ok {
		attrs = append(attrs, m)
	}
	in.ignore("return_content", "backup", "select_crypto_backend", "unsafe_writes")
	return one("tls_dh_params", in.owners(attrs))
}

// csrModule converts community.crypto.openssl_csr for a common name and
// DNS and IP alternative names, the request a tls_csr step makes. Other
// subject fields and extensions go to review, since the request would ask
// for something else.
func csrModule(in *input) ([]step, string) {
	in.state("present", "present")
	attrs := []attr{s("path", in.str("path")), s("key_path", in.str("privatekey_path")), s("common_name", in.str("common_name", "CN"))}
	var dns, ips []cty.Value
	for _, san := range in.list("subject_alt_name") {
		kind, v, _ := strings.Cut(san, ":")
		switch kind {
		case "DNS":
			dns = append(dns, cty.StringVal(v))
		case "IP":
			ips = append(ips, cty.StringVal(v))
		default:
			return nil, "asks for the alternative name " + san + "; a tls_csr step asks for DNS and IP names only"
		}
	}
	// With no alternative names, Ansible asks for the common name as one,
	// unless use_common_name_for_san is false.
	if len(dns) == 0 && len(ips) == 0 && in.bool("use_common_name_for_san", true) {
		dns = append(dns, cty.StringVal(in.str("common_name", "CN")))
	}
	if len(dns) > 0 {
		attrs = append(attrs, attr{key: "dns_names", val: cty.ListVal(dns)})
	}
	if len(ips) > 0 {
		attrs = append(attrs, attr{key: "ip_addresses", val: cty.ListVal(ips)})
	}
	if m, ok := in.mode("mode"); ok {
		attrs = append(attrs, m)
	}
	in.ignore("return_content", "backup", "select_crypto_backend")
	return one("tls_csr", in.owners(attrs))
}

// sshKeypairModule converts community.crypto.openssh_keypair. Ansible's
// default key is RSA 4096, which the step is told, since its own default is
// ed25519. Both write the private key with ssh-keygen, at mode 0600. A
// passphrase, another format or mode, a regenerate other than the default,
// or a DSA key goes to review.
func sshKeypairModule(in *input) ([]step, string) {
	in.state("present", "present")
	if in.has("passphrase") {
		return nil, "sets a passphrase, and an ssh_keypair step makes keys without one"
	}
	if r := in.str("regenerate"); r != "" && r != "partial_idempotence" && r != "full_idempotence" {
		return nil, "sets regenerate: " + r + ", and an ssh_keypair step always makes a new key when the type or bits differ and keeps it otherwise"
	}
	if f := in.str("private_key_format"); f != "" && f != "auto" && f != "ssh" {
		return nil, "sets private_key_format: " + f + "; an ssh_keypair step writes the OpenSSH format ssh-keygen does"
	}
	if m, ok := in.mode("mode"); ok && m.val.AsString() != "0600" {
		return nil, "sets mode " + m.val.AsString() + "; an ssh_keypair step keeps the private key at 0600"
	}
	attrs := []attr{s("path", in.str("path"))}
	typ := cmp.Or(in.str("type"), "rsa")
	bits := map[string]int{"rsa": 4096, "ecdsa": 256}[typ]
	switch typ {
	case "rsa", "ecdsa":
		if v := in.str("size"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil {
				return nil, "sets size " + v + ", which isn't a number"
			}
			bits = n
		}
		if ok := map[string][]int{"rsa": {3072, 4096}, "ecdsa": {256, 384, 521}}[typ]; !slices.Contains(ok, bits) {
			return nil, "makes a " + strconv.Itoa(bits) + "-bit " + typ + " key; an ssh_keypair step makes RSA keys of 3072 or 4096 bits and ECDSA keys of 256, 384 or 521"
		}
		attrs = append(attrs, s("type", typ), attr{key: "bits", val: cty.NumberIntVal(int64(bits))})
	case "ed25519":
		in.ignore("size") // Ansible ignores it for ed25519
		attrs = append(attrs, s("type", "ed25519"))
	default:
		return nil, "makes a " + typ + " key; an ssh_keypair step makes rsa, ecdsa and ed25519 keys"
	}
	if in.bool("force", false) {
		return nil, "sets force, so Ansible makes a new key on every run; an ssh_keypair step keeps the key it made"
	}
	attrs = in.optional(attrs, "comment", "comment")
	in.ignore("force", "backend")
	return one("ssh_keypair", in.owners(attrs))
}

// x509Module converts community.crypto.x509_certificate with provider:
// selfsigned, and with ownca through ownCAModule. Ansible reads the subject and the alternative names from the
// CSR at csr_path, so they come from the play's openssl_csr task that
// writes it, converted as that task is. Its validity defaults to +3650d,
// where the step's is 365 days, so the step is told.
func x509Module(in *input) ([]step, string) {
	in.state("present", "present")
	p := in.str("provider")
	if p == "ownca" {
		return ownCAModule(in)
	}
	if p != "selfsigned" {
		return nil, "uses provider " + cmp.Or(p, "(none)") + "; only provider: selfsigned becomes a tls_self_signed_cert step, and ownca a tls_locally_signed_cert step"
	}
	if in.has("privatekey_passphrase") {
		return nil, "sets privatekey_passphrase, and a tls_self_signed_cert step signs with a key that has none"
	}
	if b := in.str("selfsigned_not_before"); b != "" && b != "+0s" && b != "0" {
		return nil, "sets selfsigned_not_before " + b + ", and a tls_self_signed_cert step is valid from when it's made"
	}
	if in.bool("force", false) {
		return nil, "sets force, so Ansible makes a new certificate on every run; a tls_self_signed_cert step renews only before it expires"
	}
	if d := in.str("selfsigned_digest"); d != "" && d != "sha256" {
		return nil, "sets selfsigned_digest " + d + ", and a tls_self_signed_cert step uses openssl's default digest, sha256 on current openssl"
	}
	days := 3650
	if a := in.str("selfsigned_not_after"); a != "" {
		n, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(a, "+"), "d"))
		if err != nil || !strings.HasPrefix(a, "+") || !strings.HasSuffix(a, "d") || n < 1 || n > 3650 {
			return nil, "sets selfsigned_not_after " + a + "; a tls_self_signed_cert step takes a number of days, from 1 to 3650, as +Nd"
		}
		days = n
	}
	csrPath := in.str("csr_path")
	args, ok := in.csrs[csrPath]
	if !ok {
		return nil, "takes its names from the CSR at " + cmp.Or(csrPath, "csr_path") + ", and no openssl_csr task in this play writes it"
	}
	csr := &input{mod: "openssl_csr", role: in.role, args: args, vars: in.vars, dir: in.dir, root: in.root, rootDir: in.rootDir, looks: in.looks, read: in.read, spent: in.spent, used: map[string]bool{}}
	steps, why := csrModule(csr)
	if why == "" {
		why = csr.problem
	}
	if why != "" {
		return nil, "takes its names from a CSR whose openssl_csr task can't convert: it " + why
	}
	attrs := []attr{s("path", in.str("path")), s("key_path", in.str("privatekey_path")), {key: "days", val: cty.NumberIntVal(int64(days))}}
	for _, a := range steps[0].attrs {
		if a.key == "common_name" || a.key == "dns_names" || a.key == "ip_addresses" {
			attrs = append(attrs, a)
		}
	}
	if m, ok := in.mode("mode"); ok {
		attrs = append(attrs, m)
	}
	in.ignore("csr_path", "provider", "selfsigned_digest", "selfsigned_version", "selfsigned_create_subject_key_identifier", "return_content", "backup", "select_crypto_backend", "force", "ignore_timestamps")
	return one("tls_self_signed_cert", in.owners(attrs))
}

var (
	ansibleDate     = regexp.MustCompile(`^([0-9]{4})-([0-9]{2})-([0-9]{2})(?:[T ]([0-9]{2}):([0-9]{2}):([0-9]{2}))?$`)
	ansibleTimespec = regexp.MustCompile(`^[+-]([0-9]+[wdhms]?)+$`)
)

// sshCertTime turns one of openssh_cert's times into the form an
// ssh_certificate step takes: a date as YYYYMMDD or YYYYMMDDHHMMSS, both
// UTC in each; a timespec and always or forever as they are.
func sshCertTime(v, word string) (string, bool) {
	if m := ansibleDate.FindStringSubmatch(v); m != nil {
		return strings.Join(m[1:], ""), true
	}
	return v, v == word || ansibleTimespec.MatchString(v)
}

// sshCertModule converts community.crypto.openssh_cert. Both sign on the
// host with ssh-keygen; Ansible's default regenerate, partial_idempotence,
// compares less than the step does, and full_idempotence the same. A
// valid_at of +timespec with a valid_to relative to signing is the step's
// renew_before: Ansible signs again when the certificate wouldn't be valid
// then. Signing through an agent or a PKCS#11 token, or a signature
// algorithm other than ssh-keygen's default, goes to review.
func sshCertModule(in *input) ([]step, string) {
	in.state("present", "present")
	if r := in.str("regenerate"); r != "" && r != "partial_idempotence" && r != "full_idempotence" {
		return nil, "sets regenerate: " + r + ", and an ssh_certificate step signs again when a setting, the key or the CA changes, and keeps the certificate otherwise"
	}
	if in.bool("force", false) {
		return nil, "sets force, so Ansible signs a new certificate on every run; an ssh_certificate step signs again only when something changed or it's due"
	}
	if in.bool("use_agent", false) || in.has("pkcs11_provider") {
		return nil, "signs with a CA key in an agent or on a PKCS#11 token, and an ssh_certificate step signs with a key file on the host"
	}
	if a := in.str("signature_algorithm"); a != "" && a != "rsa-sha2-512" {
		return nil, "sets signature_algorithm " + a + "; an ssh_certificate step signs with ssh-keygen's default, rsa-sha2-512 for an RSA CA key"
	}
	typ := in.str("type")
	if typ != "host" && typ != "user" {
		return nil, "sets type " + cmp.Or(typ, "(none)") + "; an ssh_certificate step signs host and user certificates"
	}
	signing, public, path := in.str("signing_key"), in.str("public_key"), in.str("path")
	for arg, v := range map[string]string{"signing_key": signing, "public_key": public, "path": path} {
		if v == "" {
			return nil, "sets no " + arg + ", which an ssh_certificate step needs"
		}
	}
	attrs := []attr{s("type", typ), s("signing_key_path", signing), s("public_key_path", public), s("path", path)}
	for _, arg := range []string{"valid_from", "valid_to"} {
		if in.str(arg) == "" {
			return nil, "sets no " + arg + ", which Ansible's openssh_cert requires with state: present; set valid_from and valid_to"
		}
	}
	from, ok := sshCertTime(in.str("valid_from"), "always")
	if !ok {
		return nil, "sets valid_from " + from + ", which isn't always, a timespec such as -5m, or a date such as 2026-01-01"
	}
	to, ok := sshCertTime(in.str("valid_to"), "forever")
	if !ok || strings.HasPrefix(to, "-") {
		return nil, "sets valid_to " + to + ", which isn't forever, a timespec such as +52w, or a date such as 2027-01-01"
	}
	if from != "" && from != "always" {
		attrs = append(attrs, s("valid_from", from))
	}
	if to != "" && to != "forever" {
		attrs = append(attrs, s("valid_to", to))
	}
	if at := in.str("valid_at"); at != "" {
		if !strings.HasPrefix(at, "+") || !ansibleTimespec.MatchString(at) || !strings.HasPrefix(to, "+") {
			return nil, "sets valid_at " + at + "; an ssh_certificate step takes it as renew_before only as +timespec, with a valid_to such as +52w"
		}
		attrs = append(attrs, s("renew_before", at[1:]))
	}
	options := in.list("options")
	if p := in.list("principals"); len(p) > 0 {
		vals := make([]cty.Value, len(p))
		for i, v := range p {
			vals[i] = cty.StringVal(v)
		}
		attrs = append(attrs, attr{key: "principals", val: cty.ListVal(vals)})
	}
	if v := in.str("serial_number"); v != "" {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			return nil, "sets serial_number " + v + ", which isn't a whole number"
		}
		attrs = append(attrs, attr{key: "serial", val: cty.NumberUIntVal(n)})
	}
	attrs = in.optional(attrs, "identifier", "identifier")
	// What the step itself would refuse, such as a relative signing_key, a
	// path that is the key, a renew_before as long as valid_to or an option
	// it doesn't sign, goes to review here. A path holding a variable is
	// checked as a stand-in.
	literal := func(v, standIn string) string {
		if strings.Contains(v, "\x00") {
			return standIn
		}
		return v
	}
	probe := sshkey.Certificate{Type: typ, SigningKeyPath: literal(signing, "/ca"), PublicKeyPath: literal(public, "/key.pub"), Path: literal(path, "/key-cert.pub"),
		ValidFrom: from, ValidTo: to, Options: options}
	if at := in.str("valid_at"); at != "" {
		probe.RenewBefore = at[1:]
	}
	if !strings.Contains(probe.ValidFrom+probe.ValidTo+probe.RenewBefore+strings.Join(options, ""), "\x00") {
		if err := probe.Validate(); err != nil {
			return nil, "sets what an ssh_certificate step would refuse: " + err.Error()
		}
	}
	if o := options; len(o) > 0 {
		vals := make([]cty.Value, len(o))
		for i, v := range o {
			vals[i] = cty.StringVal(v)
		}
		attrs = append(attrs, attr{key: "options", val: cty.ListVal(vals)})
	}
	if m, ok := in.mode("mode"); ok {
		attrs = append(attrs, m)
	}
	// ignore_timestamps: the step never compares a time relative to signing.
	in.ignore("ignore_timestamps")
	return one("ssh_certificate", in.owners(attrs))
}

// ownCAModule converts community.crypto.x509_certificate with provider:
// ownca: the CSR at csr_path signed with the CA certificate at ownca_path
// and its key at ownca_privatekey_path, as a tls_locally_signed_cert step
// signs it on the host. Ansible's validity defaults to +3650d, where the
// step's is 365 days, so the step is told. A CA key passphrase, which the
// step can't give openssl, a start other than now, another digest or
// version, or key identifiers the step doesn't write go to review.
func ownCAModule(in *input) ([]step, string) {
	if in.has("ownca_privatekey_passphrase") || in.has("privatekey_passphrase") {
		return nil, "sets a key passphrase, and a tls_locally_signed_cert step signs with a CA key that has none"
	}
	if b := in.str("ownca_not_before"); b != "" && b != "+0s" && b != "0" {
		return nil, "sets ownca_not_before " + b + ", and a tls_locally_signed_cert step is valid from when it's signed"
	}
	if in.bool("force", false) {
		return nil, "sets force, so Ansible signs a new certificate on every run; a tls_locally_signed_cert step signs again only when the request or CA changes, or before it expires"
	}
	if d := in.str("ownca_digest"); d != "" && d != "sha256" {
		return nil, "sets ownca_digest " + d + ", and a tls_locally_signed_cert step uses openssl's default digest, sha256 on current openssl"
	}
	if v := in.str("ownca_version"); v != "" && v != "3" {
		return nil, "sets ownca_version " + v + ", and a tls_locally_signed_cert step makes version 3 certificates"
	}
	if v := in.str("ownca_create_subject_key_identifier"); v == "never_create" {
		return nil, "sets ownca_create_subject_key_identifier: never_create, and a tls_locally_signed_cert step always writes one"
	}
	if !in.bool("ownca_create_authority_key_identifier", true) {
		return nil, "sets ownca_create_authority_key_identifier: false, and a tls_locally_signed_cert step always writes one"
	}
	days := 3650
	if a := in.str("ownca_not_after"); a != "" {
		n, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(a, "+"), "d"))
		if err != nil || !strings.HasPrefix(a, "+") || !strings.HasSuffix(a, "d") || n < 1 || n > 3650 {
			return nil, "sets ownca_not_after " + a + "; a tls_locally_signed_cert step takes a number of days, from 1 to 3650, as +Nd"
		}
		days = n
	}
	c := tls.SignedCert{Path: in.str("path"), CSRPath: in.str("csr_path"), CACertPath: in.str("ownca_path"), CAKeyPath: in.str("ownca_privatekey_path"), Days: days}
	for i, v := range []string{c.Path, c.CSRPath, c.CACertPath, c.CAKeyPath} {
		if v == "" {
			return nil, "sets no " + []string{"path", "csr_path", "ownca_path", "ownca_privatekey_path"}[i] + ", which a tls_locally_signed_cert step needs"
		}
	}
	// What the step itself would refuse, such as a relative path or two
	// arguments naming one file, goes to review here. A path holding a
	// variable is checked as a stand-in.
	probe := c
	for i, p := range []*string{&probe.Path, &probe.CSRPath, &probe.CACertPath, &probe.CAKeyPath} {
		if strings.Contains(*p, "\x00") {
			*p = "/conn3x-stand-in-" + strconv.Itoa(i)
		}
	}
	if err := probe.Validate(); err != nil {
		return nil, "sets what a tls_locally_signed_cert step would refuse: " + err.Error()
	}
	attrs := []attr{s("path", c.Path), s("csr_path", c.CSRPath), s("ca_cert_path", c.CACertPath), s("ca_key_path", c.CAKeyPath), {key: "days", val: cty.NumberIntVal(int64(days))}}
	if m, ok := in.mode("mode"); ok {
		attrs = append(attrs, m)
	}
	// Ansible checks the certificate against privatekey_path; the step
	// checks it against the request, which holds the same key's public half.
	in.ignore("provider", "privatekey_path", "ownca_digest", "ownca_version", "ownca_create_subject_key_identifier", "ownca_create_authority_key_identifier",
		"return_content", "backup", "select_crypto_backend", "force", "ignore_timestamps")
	return one("tls_locally_signed_cert", in.owners(attrs))
}
