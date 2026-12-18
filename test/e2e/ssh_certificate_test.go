// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type sshCertificateVars struct {
	Port, KeyFile, KnownHosts string
	Serial                    int
}

// ssh_certificate signs the box's host key with a CA made on the box, and
// an OpenSSH client whose known_hosts has only an @cert-authority line for
// that CA accepts the box. A user key from an ssh_keypair step is signed
// from its public_key output. A new serial signs again; removal deletes.
func TestSSHCertificate(t *testing.T) {
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("needs the OpenSSH client")
	}
	for _, image := range linuxImages {
		t.Run(image, func(t *testing.T) {
			h := startHost(t, image)
			h.exec("", "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "host-ca", "-f", "/etc/ssh/host_ca")
			caPub := strings.TrimSpace(h.exec("", "sh", "-c", "cut -d' ' -f1,2 /etc/ssh/host_ca.pub"))

			w := newWorkdir(t, "ssh_certificate")
			vars := sshCertificateVars{Port: h.port, KeyFile: h.keyFile, KnownHosts: h.knownHosts, Serial: 1}
			w.writeAs("main.circuit.hcl", vars)
			w.mustConn3x("init", "-no-color")
			w.mustConn3x("apply", "-auto-approve", "-no-color")

			const cert = "/etc/ssh/ssh_host_ed25519_key-cert.pub"
			if got := h.exec("", "ssh-keygen", "-L", "-f", cert); !strings.Contains(got, "host certificate") || !strings.Contains(got, "Serial: 1") || !strings.Contains(got, "127.0.0.1") {
				t.Fatalf("the host certificate:\n%s", got)
			}
			if out := w.mustConn3x("state", "show", "-no-color", `conn3x_ssh_certificate.certs__host_cert["box"]`); !strings.Contains(out, caPub) || strings.Contains(out, "PRIVATE KEY") {
				t.Fatalf("state:\n%s", out)
			}
			user := h.exec("", "ssh-keygen", "-L", "-f", "/var/lib/ssh-ca/deploy-cert.pub")
			if !strings.Contains(user, "user certificate") || !strings.Contains(user, "deploy@box") || !strings.Contains(user, "source-address 10.0.0.0/8") || strings.Contains(user, "permit-port-forwarding") {
				t.Fatalf("the user certificate:\n%s", user)
			}
			if got := strings.TrimSpace(h.exec("", "stat", "-c", "%a", "/var/lib/ssh-ca/deploy-cert.pub")); got != "600" {
				t.Fatalf("user certificate mode %s", got)
			}
			if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
				t.Fatalf("plan after apply:\n%s", out)
			}

			// sshd reads HostCertificate when it starts or reloads.
			h.exec("", "sh", "-c", "for u in sshd ssh; do systemctl is-active -q $u && systemctl reload $u; done; true")
			dir := t.TempDir()
			login := func(caLine string) error {
				kh := filepath.Join(dir, "known_hosts")
				if err := os.WriteFile(kh, []byte("@cert-authority [127.0.0.1]:"+h.port+" "+caLine+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				out, err := exec.Command("ssh", "-F", "/dev/null", "-p", h.port, "-i", h.keyFile, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
					"-o", "UserKnownHostsFile="+kh, "-o", "GlobalKnownHostsFile=/dev/null", "-o", "StrictHostKeyChecking=yes",
					"-o", "HostKeyAlgorithms=ssh-ed25519-cert-v01@openssh.com", "root@127.0.0.1", "true").CombinedOutput()
				if err != nil {
					t.Logf("ssh: %s", out)
				}
				return err
			}
			if err := login(caPub); err != nil {
				t.Fatalf("a known_hosts with only the CA didn't accept the box: %v", err)
			}
			other := strings.TrimSpace(h.exec("", "sh", "-c", "ssh-keygen -q -t ed25519 -N '' -f /tmp/other_ca && cut -d' ' -f1,2 /tmp/other_ca.pub"))
			if login(other) == nil {
				t.Fatal("another CA's @cert-authority line accepted the box")
			}

			vars.Serial = 2
			w.writeAs("main.circuit.hcl", vars)
			w.mustConn3x("apply", "-auto-approve", "-no-color")
			if got := h.exec("", "ssh-keygen", "-L", "-f", cert); !strings.Contains(got, "Serial: 2") {
				t.Fatalf("a new serial didn't sign again:\n%s", got)
			}
			if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
				t.Fatalf("plan after the new serial:\n%s", out)
			}

			w.mustConn3x("destroy", "-auto-approve", "-no-color")
			if got := h.exec("", "sh", "-c", "ls /var/lib/ssh-ca/ 2>&1; true"); strings.Contains(got, "deploy-cert.pub") {
				t.Fatalf("on_remove = \"delete\" left:\n%s", got)
			}
		})
	}
}
