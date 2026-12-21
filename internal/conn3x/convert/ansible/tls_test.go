// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"fmt"
	"strings"
	"testing"
)

func TestConvertTLS(t *testing.T) {
	for task, wants := range map[string][]string{
		"community.crypto.openssl_privatekey: {path: /etc/pki/web.key}":                                                                  {"tls_private_key {", `path = "/etc/pki/web.key"`, "bits = 4096"},
		"community.crypto.openssl_dhparam: {path: /etc/ssl/dh.pem}":                                                                      {"tls_dh_params {", `path = "/etc/ssl/dh.pem"`, "size = 4096"},
		"community.crypto.openssl_dhparam: {path: /etc/ssl/dh.pem, size: 2048, mode: '0640', owner: root, group: ssl}":                   {"size  = 2048", `mode  = "0640"`, `owner = "root"`, `group = "ssl"`},
		"community.crypto.openssl_privatekey: {path: /k, type: ECC, curve: secp384r1, mode: '0640'}":                                     {`type  = "ecdsa"`, `curve = "P-384"`, `mode  = "0640"`},
		"community.crypto.openssl_privatekey: {path: /k, type: Ed25519, group: nginx}":                                                   {`type  = "ed25519"`, `group = "nginx"`},
		"community.crypto.openssl_csr: {path: /c, privatekey_path: /k, common_name: web1}":                                               {"tls_csr {", `common_name = "web1"`, `dns_names   = ["web1"]`},
		"community.crypto.openssl_csr: {path: /c, privatekey_path: /k, common_name: w, subject_alt_name: ['DNS:a.test', 'IP:10.0.0.1']}": {`dns_names    = ["a.test"]`, `ip_addresses = ["10.0.0.1"]`},
	} {
		res := convertString(t, "- hosts: all\n  tasks:\n    - "+task+"\n")
		if res.Converted != 1 || len(res.Review) != 0 {
			t.Errorf("%s: converted %d, review %+v", task, res.Converted, res.Review)
			continue
		}
		for _, want := range wants {
			if !strings.Contains(string(res.HCL), want) {
				t.Errorf("%s: output lacks %q:\n%s", task, want, res.HCL)
			}
		}
	}
	for task, reason := range map[string]string{
		"community.crypto.openssl_dhparam: {path: /k, force: true}":                                                      "sets force",
		"community.crypto.openssl_dhparam: {path: /k, backup: true}":                                                     "sets backup",
		"community.crypto.openssl_dhparam: {path: /k, size: 1024}":                                                       "sets size",
		"community.crypto.openssl_privatekey: {path: /k, passphrase: '{{ pw }}'}":                                        "passphrase",
		"community.crypto.openssl_privatekey: {path: /k, mode: '0644'}":                                                  "anyone read",
		"community.crypto.openssl_privatekey: {path: /k, size: 1024}":                                                    "2048, 3072 or 4096",
		"community.crypto.openssl_privatekey: {path: /k, regenerate: always}":                                            "regenerate",
		"community.crypto.openssl_privatekey: {path: /k, type: DSA}":                                                     "DSA",
		"community.crypto.openssl_csr: {path: /c, privatekey_path: /k, common_name: w, key_usage: [digitalSignature]}":   "key_usage",
		"community.crypto.openssl_csr: {path: /c, privatekey_path: /k, common_name: w, subject_alt_name: ['email:a@b']}": "email:a@b",
	} {
		res := convertString(t, "- hosts: all\n  tasks:\n    - "+task+"\n")
		if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, reason) {
			t.Errorf("%s: converted %d, review %+v, want %q", task, res.Converted, res.Review, reason)
		}
	}
}

func TestConvertDHParamsWithoutMode(t *testing.T) {
	res := convertString(t, "- hosts: all\n  tasks:\n    - community.crypto.openssl_dhparam: {path: /etc/ssl/dh.pem}\n")
	if res.Converted != 1 || strings.Contains(string(res.HCL), "mode") {
		t.Fatalf("DH parameter task without mode should leave permissions unmanaged: %+v\n%s", res.Review, res.HCL)
	}
}

// A self-signed x509_certificate takes its names from the play's
// openssl_csr task for its csr_path, and Ansible's +3650d default.
func TestConvertX509SelfSigned(t *testing.T) {
	const csr = "    - community.crypto.openssl_csr: {path: /etc/ssl/a.csr, privatekey_path: /etc/ssl/a.key, common_name: web1, subject_alt_name: ['DNS:web1', 'IP:10.0.0.5']}\n"
	cert := func(extra string) string {
		return "    - community.crypto.x509_certificate: {path: /etc/ssl/a.crt, privatekey_path: /etc/ssl/a.key, csr_path: /etc/ssl/a.csr" + extra + "}\n"
	}
	const play = "- hosts: all\n  tasks:\n"

	res := convertString(t, play+csr+cert(", provider: selfsigned"))
	hcl := string(res.HCL)
	if res.Converted != 2 || len(res.Review) != 0 {
		t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
	}
	for _, want := range []string{"tls_self_signed_cert {", `common_name  = "web1"`, `dns_names    = ["web1"]`, `ip_addresses = ["10.0.0.5"]`, "days         = 3650"} {
		if !strings.Contains(hcl, want) {
			t.Errorf("missing %q:\n%s", want, hcl)
		}
	}
	if res := convertString(t, play+csr+cert(", provider: selfsigned, selfsigned_not_after: '+90d'")); !strings.Contains(string(res.HCL), "days         = 90") {
		t.Errorf("+90d:\n%s", res.HCL)
	}

	for playbook, reason := range map[string]string{
		play + cert(", provider: selfsigned"):                                          "no openssl_csr task in this play writes it",
		play + csr + cert(", provider: acme"):                                          "provider acme",
		play + csr + cert(", provider: selfsigned, force: yes"):                        "sets force",
		play + csr + cert(", provider: selfsigned, selfsigned_not_after: '+1y'"):       "takes a number of days",
		play + csr + cert(", provider: selfsigned, privatekey_passphrase: '{{ pw }}'"): "privatekey_passphrase",
		play + csr + cert(", provider: selfsigned, selfsigned_not_before: '-1d'"):      "selfsigned_not_before",
	} {
		var got string
		for _, r := range convertString(t, playbook).Review {
			got += r.Reason
		}
		if !strings.Contains(got, reason) {
			t.Errorf("review %q, want %q, for:\n%s", got, reason, playbook)
		}
	}
}

func TestConvertSSHCert(t *testing.T) {
	for task, wants := range map[string][]string{
		"community.crypto.openssh_cert: {type: host, signing_key: /etc/ssh/ca, public_key: /etc/ssh/ssh_host_ed25519_key.pub, path: /etc/ssh/ssh_host_ed25519_key-cert.pub, valid_from: always, valid_to: forever}": {
			"ssh_certificate {", `type             = "host"`, `signing_key_path = "/etc/ssh/ca"`, `public_key_path  = "/etc/ssh/ssh_host_ed25519_key.pub"`, `path             = "/etc/ssh/ssh_host_ed25519_key-cert.pub"`},
		"openssh_cert: {type: user, signing_key: /ca, public_key: /k.pub, path: /k-cert.pub, valid_from: -5m, valid_to: +52w, valid_at: +4w, principals: [alice, root], serial_number: 7, identifier: alice, options: [no-pty, 'force-command=/bin/true']}": {
			`valid_from       = "-5m"`, `valid_to         = "+52w"`, `renew_before     = "4w"`, `principals       = ["alice", "root"]`, "serial           = 7", `identifier       = "alice"`, `options          = ["no-pty", "force-command=/bin/true"]`},
		"openssh_cert: {type: host, signing_key: /ca, public_key: /k.pub, path: /c, valid_from: '2026-01-01', valid_to: '2027-01-01T12:30:00', mode: '0640', owner: root, regenerate: full_idempotence, ignore_timestamps: true}": {
			`valid_from       = "20260101"`, `valid_to         = "20270101123000"`, `mode             = "0640"`, `owner            = "root"`},
	} {
		res := convertString(t, "- hosts: all\n  tasks:\n    - "+task+"\n")
		if res.Converted != 1 || len(res.Review) != 0 {
			t.Errorf("%s: converted %d, review %+v", task, res.Converted, res.Review)
			continue
		}
		for _, want := range wants {
			if !strings.Contains(string(res.HCL), want) {
				t.Errorf("%s: output lacks %q:\n%s", task, want, res.HCL)
			}
		}
	}
	const base = "community.crypto.openssh_cert: {signing_key: /ca, public_key: /k.pub, path: /c, "
	const host = "type: host, valid_from: always, valid_to: forever, "
	for task, reason := range map[string]string{
		"community.crypto.openssh_cert: {type: host, public_key: /k.pub, path: /c}": "sets no signing_key",
		"community.crypto.openssh_cert: {type: host, signing_key: /ca, path: /c}":   "sets no public_key",
		// Ansible requires both with state: present.
		"community.crypto.openssh_cert: {type: host, signing_key: /ca, public_key: /k.pub, path: /c, valid_to: forever}":                         "sets no valid_from, which Ansible's openssh_cert requires",
		"community.crypto.openssh_cert: {type: host, signing_key: /ca, public_key: /k.pub, path: /c, valid_from: always}":                        "sets no valid_to, which Ansible's openssh_cert requires",
		"community.crypto.openssh_cert: {type: host, signing_key: ca, public_key: /k.pub, path: /c, valid_from: always, valid_to: forever}":      `signing_key_path "ca" must be a clean absolute path`,
		"community.crypto.openssh_cert: {type: host, signing_key: /ca, public_key: /k.pub, path: /k.pub, valid_from: always, valid_to: forever}": "must be different files",
	} {
		res := convertString(t, "- hosts: all\n  tasks:\n    - "+task+"\n")
		if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, reason) {
			t.Errorf("%s: converted %d, review %+v, want %q", task, res.Converted, res.Review, reason)
		}
	}
	for extra, reason := range map[string]string{
		host + "state: absent":                              `state "absent"`,
		host + "regenerate: always":                         "regenerate: always",
		host + "force: true":                                "sets force",
		host + "use_agent: true":                            "in an agent",
		host + "pkcs11_provider: libpkcs11.so":              "PKCS#11",
		host + "signature_algorithm: ssh-rsa":               "signature_algorithm ssh-rsa",
		host + "valid_at: '2027-01-01'":                     "valid_at 2027-01-01",
		host + "serial_number: abc":                         "isn't a whole number",
		host + "options: [no-pty]":                          "options are for user certificates",
		host + "some_future_option: 1":                      "some_future_option",
		"type: ca, valid_from: always, valid_to: forever":   "sets type ca",
		"type: host, valid_from: yesterday, valid_to: +52w": "valid_from yesterday",
		"type: host, valid_from: always, valid_to: -1d":     "valid_to -1d",
		"type: user, valid_from: always, valid_to: +4w, valid_at: +2w, options: [bogus]": `option "bogus"`,
		"type: host, valid_from: always, valid_to: +4w, valid_at: +4w":                   "renew_before 4w must be less than valid_to +4w",
	} {
		task := base + extra + "}"
		res := convertString(t, "- hosts: all\n  tasks:\n    - "+task+"\n")
		if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, reason) {
			t.Errorf("%s: converted %d, review %+v, want %q", extra, res.Converted, res.Review, reason)
		}
	}
}

func TestConvertX509OwnCA(t *testing.T) {
	cert := func(extra string) string {
		return "- hosts: all\n  tasks:\n    - community.crypto.x509_certificate: {path: /etc/ssl/a.crt, csr_path: /etc/ssl/a.csr, provider: ownca, ownca_path: /etc/ca.crt, ownca_privatekey_path: /etc/ca.key" + extra + "}\n"
	}
	for extra, wants := range map[string][]string{
		"": {"tls_locally_signed_cert {", `path         = "/etc/ssl/a.crt"`, `csr_path     = "/etc/ssl/a.csr"`, `ca_cert_path = "/etc/ca.crt"`, `ca_key_path  = "/etc/ca.key"`, "days         = 3650"},
		", ownca_not_after: '+90d', privatekey_path: /etc/ssl/a.key, ownca_digest: sha256, ownca_version: 3, mode: '0640', owner: www": {"days         = 90", `mode         = "0640"`, `owner        = "www"`},
		", ownca_create_subject_key_identifier: always_create, ownca_create_authority_key_identifier: true, ownca_not_before: '+0s'":   {"days         = 3650"},
	} {
		res := convertString(t, cert(extra))
		if res.Converted != 1 || len(res.Review) != 0 {
			t.Errorf("%s: converted %d, review %+v", extra, res.Converted, res.Review)
			continue
		}
		for _, want := range wants {
			if !strings.Contains(string(res.HCL), want) {
				t.Errorf("%s: output lacks %q:\n%s", extra, want, res.HCL)
			}
		}
	}
	for extra, reason := range map[string]string{
		", ownca_privatekey_passphrase: '{{ pw }}'":           "sets a key passphrase",
		", privatekey_passphrase: '{{ pw }}'":                 "sets a key passphrase",
		", ownca_not_after: '+1y'":                            "takes a number of days",
		", ownca_not_after: '+4000d'":                         "takes a number of days",
		", ownca_not_before: '-1d'":                           "ownca_not_before -1d",
		", force: true":                                       "sets force",
		", ownca_digest: sha512":                              "ownca_digest sha512",
		", ownca_version: 1":                                  "ownca_version 1",
		", ownca_create_subject_key_identifier: never_create": "never_create",
		", ownca_create_authority_key_identifier: false":      "ownca_create_authority_key_identifier: false",
		", ownca_content: '-----BEGIN CERTIFICATE-----'":      "ownca_content",
		", some_future_option: 1":                             "some_future_option",
		", ownca_privatekey_path: ca.key":                     `ca_key_path "ca.key" must be an absolute path`,
		", ownca_privatekey_path: /etc/ssl/a.csr":             "must be different files",
	} {
		res := convertString(t, cert(extra))
		var got string
		for _, r := range res.Review {
			got += r.Reason
		}
		if res.Converted != 0 || !strings.Contains(got, reason) {
			t.Errorf("%s: converted %d, review %q, want %q", extra, res.Converted, got, reason)
		}
		if strings.Contains(fmt.Sprintf("%s %+v", res.HCL, res), "hunter2-ca") {
			t.Errorf("%s: the passphrase is in the output:\n%s\n%s", extra, res.HCL, got)
		}
	}
	// Without the CA's paths it isn't an ownca step at all.
	res := convertString(t, "- hosts: all\n  tasks:\n    - community.crypto.x509_certificate: {path: /a.crt, csr_path: /a.csr, provider: ownca}\n")
	if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, "sets no ownca_path") {
		t.Errorf("no CA: %+v", res.Review)
	}
}
