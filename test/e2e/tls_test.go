// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"strings"
	"testing"
)

type tlsVars struct {
	Port, KeyFile, KnownHosts, Type, Group, DHGroup string
	Days, DHSize                                    int
}

// A key and a self-signed certificate made on the host: the next plan is
// clean, a mode changed by hand comes back without a new key, a new type
// makes a new key and certificate, and a certificate inside its renewal
// window is renewed. Then the DH parameters move to the RFC 7919
// ffdhe3072 group, which a TLS server uses and the next plan accepts.
func TestTLSKeyAndCert(t *testing.T) {
	for _, image := range linuxImages {
		t.Run(image, func(t *testing.T) {
			h := startHost(t, image)
			group := "adm"
			if rpmImage(image) {
				group = "wheel"
			}
			w := newWorkdir(t, "tls")
			dhGroup := ""
			write := func(typ string, days, dhSize int) {
				w.writeAs("main.circuit.hcl", tlsVars{h.port, h.keyFile, h.knownHosts, typ, group, dhGroup, days, dhSize})
			}
			write("ecdsa", 365, 2048)
			w.mustConn3x("init", "-no-color")
			w.mustConn3x("apply", "-auto-approve", "-no-color")
			key := func() string { return h.exec("", "sh", "-c", "openssl pkey -in /etc/conn3x-tls/web.key -pubout") }
			dhSize := func() string {
				return strings.TrimSpace(h.exec("", "sh", "-c", "openssl dhparam -in /etc/conn3x-tls/dh.pem -noout -text 2>/dev/null | sed -n '1p'"))
			}
			dhHash := func() string {
				return strings.Fields(h.exec("", "sh", "-c", "sha256sum /etc/conn3x-tls/dh.pem"))[0]
			}
			if got := dhSize(); got != "DH Parameters: (2048 bit)" {
				t.Fatalf("DH parameter size = %q, want 2048 bits", got)
			}
			if got := strings.TrimSpace(h.exec("", "stat", "-c", "%a %G", "/etc/conn3x-tls/dh.pem")); got != "640 "+group {
				t.Fatalf("DH parameter mode and group = %q, want 640 %s", got, group)
			}
			if got := strings.TrimSpace(h.exec("", "stat", "-c", "%a %G", "/etc/conn3x-tls/web.key")); got != "640 "+group {
				t.Fatalf("key file is %q, want 640 %s", got, group)
			}
			if out := h.exec("", "sh", "-c", "openssl x509 -in /etc/conn3x-tls/web.crt -noout -text"); !strings.Contains(out, "DNS:web1.test, DNS:web.test, IP Address:10.0.0.5") || !strings.Contains(out, "CA:FALSE") {
				t.Fatalf("certificate:\n%s", out)
			}
			if out := h.exec("", "sh", "-c", "openssl req -in /etc/conn3x-tls/web.csr -noout -verify -text 2>&1"); !strings.Contains(out, "verify OK") || !strings.Contains(out, "DNS:web1.test") {
				t.Fatalf("request:\n%s", out)
			}
			if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
				t.Fatalf("plan after apply:\n%s", out)
			}
			// 2304 is the next allowed size: safe-prime generation at 3072
			// can outlast the per-command limit on a slow runner (#2133).
			write("ecdsa", 365, 2304)
			if out := w.mustConn3x("plan", "-no-color"); strings.Contains(out, "No changes.") || !strings.Contains(out, "dh_params") {
				t.Fatalf("size change should plan DH parameter regeneration:\n%s", out)
			}
			w.mustConn3x("apply", "-auto-approve", "-no-color")
			if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
				t.Fatalf("plan after changing DH size:\n%s", out)
			}
			if got := dhSize(); got != "DH Parameters: (2304 bit)" {
				t.Fatalf("DH parameter size after update = %q, want 2304 bits", got)
			}
			dhBefore := dhHash()
			h.exec("", "chmod", "0600", "/etc/conn3x-tls/dh.pem")
			w.mustConn3x("apply", "-auto-approve", "-no-color")
			if got := strings.TrimSpace(h.exec("", "stat", "-c", "%a %G", "/etc/conn3x-tls/dh.pem")); got != "640 "+group || dhHash() != dhBefore {
				t.Fatalf("metadata correction changed DH parameters or failed to restore mode/group: stat %q, content unchanged %t", got, dhHash() == dhBefore)
			}

			before := key()
			h.exec("", "chmod", "0644", "/etc/conn3x-tls/web.key")
			w.mustConn3x("apply", "-auto-approve", "-no-color")
			if got := strings.TrimSpace(h.exec("", "stat", "-c", "%a", "/etc/conn3x-tls/web.key")); got != "640" || key() != before {
				t.Fatalf("after a chmod by hand: mode %s, same key %v; want 640 and the same key", got, key() == before)
			}

			write("rsa", 365, 2304)
			w.mustConn3x("apply", "-auto-approve", "-no-color")
			if !strings.Contains(key(), "BEGIN PUBLIC KEY") || key() == before {
				t.Fatal("type = rsa kept the ECDSA key")
			}
			// The certificate was planned before the key changed, so the
			// next plan finds it's for the old key and makes a new one.
			if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "tls__cert") {
				t.Fatalf("plan after the new key should renew the certificate for it:\n%s", out)
			}
			w.mustConn3x("apply", "-auto-approve", "-no-color")
			if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
				t.Fatalf("plan after the certificate was made for the new key:\n%s", out)
			}

			// The same certificate with 5 days left, inside the 10 days'
			// notice: the next plan renews it, and the apply gives it a year.
			h.exec("", "sh", "-c", `openssl req -x509 -new -key /etc/conn3x-tls/web.key -days 5 -subj /CN=web1.test -addext "subjectAltName=DNS:web1.test,DNS:web.test,IP:10.0.0.5" -out /etc/conn3x-tls/web.crt`)
			if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "tls__cert") {
				t.Fatalf("a certificate inside its renewal window should plan a renewal:\n%s", out)
			}
			w.mustConn3x("apply", "-auto-approve", "-no-color")
			if out := h.exec("", "sh", "-c", "openssl x509 -in /etc/conn3x-tls/web.crt -noout -checkend 2592000 && echo renewed"); !strings.Contains(out, "renewed") {
				t.Fatalf("the renewed certificate expires within 30 days: %s", out)
			}

			// A named group replaces the 2304-bit file with RFC 7919's
			// ffdhe3072, the same bytes the host's own openssl writes.
			dhGroup = "ffdhe3072"
			write("rsa", 365, 0)
			if out := w.mustConn3x("plan", "-no-color"); strings.Contains(out, "No changes.") || !strings.Contains(out, "dh_params") {
				t.Fatalf("named_group should plan new DH parameters:\n%s", out)
			}
			w.mustConn3x("apply", "-auto-approve", "-no-color")
			if out := h.exec("", "sh", "-c", "openssl dhparam -in /etc/conn3x-tls/dh.pem -check -noout 2>&1"); !strings.Contains(out, "DH parameters appear to be ok") {
				t.Fatalf("openssl dhparam -check on the ffdhe3072 file:\n%s", out)
			}
			h.exec("", "sh", "-c", "openssl genpkey -genparam -algorithm DH -pkeyopt group:ffdhe3072 | cmp - /etc/conn3x-tls/dh.pem")
			if got := strings.TrimSpace(h.exec("", "stat", "-c", "%a %G", "/etc/conn3x-tls/dh.pem")); got != "640 "+group {
				t.Fatalf("ffdhe3072 file mode and group = %q, want 640 %s", got, group)
			}
			if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
				t.Fatalf("plan after writing ffdhe3072:\n%s", out)
			}
			// -groups X25519 keeps OpenSSL 4.0 from answering with a named
			// group of its own (RFC 7919) instead of the file; s_server's
			// built-in fallback is 2048 bits, so 3072 proves the file was used.
			const port = "18444"
			pid := strings.TrimSpace(h.exec("", "sh", "-c", "openssl s_server -accept 127.0.0.1:"+port+" -cert /etc/conn3x-tls/web.crt -key /etc/conn3x-tls/web.key -dhparam /etc/conn3x-tls/dh.pem -cipher DHE-RSA-AES128-GCM-SHA256 -tls1_2 -www -naccept 1 >/tmp/conn3x-ffdhe-s-server.log 2>&1 & echo $!"))
			t.Cleanup(func() { h.exec("", "sh", "-c", "kill "+pid+" 2>/dev/null || true") })
			out := h.exec("", "sh", "-c", "for i in $(seq 1 30); do out=$(openssl s_client -connect 127.0.0.1:"+port+" -tls1_2 -cipher DHE-RSA-AES128-GCM-SHA256 -groups X25519 -brief </dev/null 2>&1) && { echo \"$out\"; exit 0; }; sleep 1; done; echo \"$out\"; cat /tmp/conn3x-ffdhe-s-server.log; exit 1")
			if !strings.Contains(out, "DHE-RSA-AES128-GCM-SHA256") || !strings.Contains(out, "Temp Key: DH, 3072 bits") {
				t.Fatalf("TLS 1.2 handshake with the ffdhe3072 file:\n%s", out)
			}
			// Without named_group, a named-group file of the right size is
			// valid 3072-bit parameters, so apply keeps it.
			named := dhHash()
			dhGroup = ""
			write("rsa", 365, 3072)
			w.mustConn3x("apply", "-auto-approve", "-no-color")
			if dhHash() != named {
				t.Fatal("size = 3072 regenerated the ffdhe3072 file")
			}
			if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
				t.Fatalf("size = 3072 should accept the ffdhe3072 file:\n%s", out)
			}
		})
	}
}

type tlsCAVars struct {
	Port, KeyFile, KnownHosts, DNSNames string
}

// A CA made with the existing steps signs a request on the host: openssl
// verifies the certificate against the CA, the request's names survive,
// the next plan is clean, a new request is signed again, and so is a
// certificate replaced by hand.
func TestTLSLocallySignedCert(t *testing.T) {
	for _, image := range linuxImages {
		t.Run(image, func(t *testing.T) {
			h := startHost(t, image)
			w := newWorkdir(t, "tls_ca")
			write := func(names string) { w.writeAs("main.circuit.hcl", tlsCAVars{h.port, h.keyFile, h.knownHosts, names}) }
			write(`"web1.test", "web.test"`)
			w.mustConn3x("init", "-no-color")
			w.mustConn3x("apply", "-auto-approve", "-no-color")
			verify := func() {
				t.Helper()
				if out := h.exec("", "sh", "-c", "openssl verify -CAfile /etc/conn3x-ca/ca.crt /etc/conn3x-tls/web.crt 2>&1"); !strings.Contains(out, "web.crt: OK") {
					t.Fatalf("openssl verify:\n%s", out)
				}
			}
			text := func() string {
				return h.exec("", "sh", "-c", "openssl x509 -in /etc/conn3x-tls/web.crt -noout -text")
			}
			verify()
			if out := text(); !strings.Contains(out, "DNS:web1.test, DNS:web.test, IP Address:10.0.0.5") || !strings.Contains(out, "CA:FALSE") || !strings.Contains(out, "Issuer: CN") || !strings.Contains(out, "Conn3x Test CA") {
				t.Fatalf("certificate:\n%s", out)
			}
			if got := strings.TrimSpace(h.exec("", "stat", "-c", "%a", "/etc/conn3x-ca/ca.key")); got != "600" {
				t.Fatalf("CA key mode %s, want 600", got)
			}
			if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
				t.Fatalf("plan after apply:\n%s", out)
			}
			if out := w.mustConn3x("show", "-no-color"); strings.Contains(out, "PRIVATE KEY") {
				t.Fatalf("a private key reached state:\n%s", out)
			}

			// A new request: the certificate was planned before it, so the
			// next plan signs it again, and only it.
			write(`"web1.test", "api.test"`)
			w.mustConn3x("apply", "-auto-approve", "-no-color")
			if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "Plan: 0 to add, 1 to change, 0 to destroy.") || !strings.Contains(out, "tls_ca__web_cert") {
				t.Fatalf("a new request should plan one new certificate:\n%s", out)
			}
			w.mustConn3x("apply", "-auto-approve", "-no-color")
			verify()
			if out := text(); !strings.Contains(out, "DNS:web1.test, DNS:api.test, IP Address:10.0.0.5") {
				t.Fatalf("certificate after the new request:\n%s", out)
			}
			if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
				t.Fatalf("plan after signing the new request:\n%s", out)
			}

			// A certificate replaced by hand, for the same key and names but
			// not from the CA, is signed again.
			h.exec("", "sh", "-c", `openssl req -x509 -new -key /etc/conn3x-tls/web.key -days 30 -subj /CN=web1.test -addext "subjectAltName=DNS:web1.test,DNS:api.test,IP:10.0.0.5" -out /etc/conn3x-tls/web.crt`)
			if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "tls_ca__web_cert") {
				t.Fatalf("a certificate not from the CA should plan a new one:\n%s", out)
			}
			w.mustConn3x("apply", "-auto-approve", "-no-color")
			verify()
		})
	}
}
