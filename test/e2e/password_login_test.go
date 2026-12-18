// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The vault password and the encrypt_string of deploy's password,
// Deploy-Pass-123, made with ansible-vault 2.21 for this test only.
const (
	loginVaultPassword = "vault-pass-e2e"
	vaultedLogin       = `$ANSIBLE_VAULT;1.1;AES256
          33383731623235393631646538353462356265616235653464653661656132643431363062396339
          6536623033636437366230653463373162383565356133350a363764636263633864326635633532
          36623339623238343736336538306631616539623835616662306132333438336130393639633536
          3339343730366430300a653930386238613263653662346666303561376230636337623336646638
          3034`
)

// A host whose sshd takes a password and has no key for the login: a
// circuit's password_file applies and plans clean again, through the agent
// and sudo, and conn3x run logs in with -password-file and with the
// inventory's ansible_password, plain and vault-encrypted. The password
// never lands in state or in the output, trace logs included.
func TestPasswordLogin(t *testing.T) {
	const password = "Deploy-Pass-123" // addDeploy's
	h := startHost(t, "rocky10")
	addDeploy(h, "", "PasswordAuthentication yes")
	h.exec("", "rm", "/home/deploy/.ssh/authorized_keys")

	w := newWorkdir(t, "password_login")
	// No agent: the key file is all there is, and deploy doesn't take it.
	w.env = append(w.env, "SSH_AUTH_SOCK=", "CONN3X_AGENT=require")
	pwFile := filepath.Join(w.dir, "login.txt")
	if err := os.WriteFile(pwFile, []byte(password+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w.writeAs("main.circuit.hcl", struct{ Port, KeyFile, KnownHosts, PasswordFile string }{h.port, h.keyFile, h.knownHosts, pwFile})
	w.mustConn3x("init", "-no-color")
	w.env = append(w.env, "TF_LOG=trace")
	out := w.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := h.exec("", "cat", "/etc/conn3x-password-login"); got != "in by password\n" {
		t.Fatalf("marker = %q\n%s", got, out)
	}
	if out2 := w.mustConn3x("plan", "-no-color"); !strings.Contains(out2, "No changes.") {
		t.Fatalf("second plan:\n%s", out2)
	}
	state, err := os.ReadFile(filepath.Join(w.dir, "terraform.tfstate"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(state), password) || strings.Contains(out, password) || !strings.Contains(string(state), "login.txt") {
		t.Fatalf("the password is in state or the apply's trace output, or password_file isn't in state")
	}

	// A wrong password fails once, clearly, and isn't sent again.
	wrong := filepath.Join(w.dir, "wrong.txt")
	if err := os.WriteFile(wrong, []byte("Not-The-Password\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	inv := "[box]\nbox ansible_host=127.0.0.1 ansible_port=" + h.port + " ansible_user=deploy\n"
	if err := os.WriteFile(filepath.Join(w.dir, "hosts.ini"), []byte(inv), 0o644); err != nil {
		t.Fatal(err)
	}
	run := func(inventory string, args ...string) (string, int) {
		return w.conn3x(append([]string{"run", "-i", inventory, "-known-hosts-file", h.knownHosts, "box", "-a", "id -un"}, args...)...)
	}
	if out, code := run("hosts.ini", "-password-file", pwFile); code != 0 || !strings.Contains(out, "\n  deploy\n") {
		t.Errorf("-password-file (exit %d):\n%s", code, out)
	}
	if out, code := run("hosts.ini", "-password-file", wrong); code != 4 || !strings.Contains(out, "refused the password") || !strings.Contains(out, "sent once") {
		t.Errorf("a wrong -password-file (exit %d):\n%s", code, out)
	}

	// The inventory's own password, plain and vault-encrypted.
	plain := "[box]\nbox ansible_host=127.0.0.1 ansible_port=" + h.port + " ansible_user=deploy ansible_password=" + password + "\n"
	if err := os.WriteFile(filepath.Join(w.dir, "plain.ini"), []byte(plain), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, code := run("plain.ini"); code != 0 || !strings.Contains(out, "\n  deploy\n") || strings.Contains(out, password) {
		t.Errorf("ansible_password (exit %d):\n%s", code, out)
	}
	vaulted := "all:\n  hosts:\n    box:\n      ansible_host: 127.0.0.1\n      ansible_port: " + h.port +
		"\n      ansible_user: deploy\n      ansible_password: !vault |\n          " + vaultedLogin + "\n"
	vaultFile := filepath.Join(w.dir, "vault.txt")
	if err := os.WriteFile(filepath.Join(w.dir, "vaulted.yml"), []byte(vaulted), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vaultFile, []byte(loginVaultPassword+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, code := run("vaulted.yml", "-vault-password-file", vaultFile); code != 0 || !strings.Contains(out, "\n  deploy\n") || strings.Contains(out, password) {
		t.Errorf("a vault-encrypted ansible_password (exit %d):\n%s", code, out)
	}

	// While /run/nologin exists, sshd with PAM takes the right password,
	// then refuses the account and hangs up. That isn't a refusal.
	h.exec("", "sh", "-c", "sed -i 's/^UsePAM no$/UsePAM yes/' /etc/ssh/sshd_config.d/00-conn3x-test.conf && systemctl restart sshd")
	if out, code := run("hosts.ini", "-password-file", pwFile); code != 0 {
		t.Skipf("password logins through PAM don't work in this container, so the nologin check can't run:\n%s", out)
	}
	h.exec("", "touch", "/run/nologin")
	out, code := run("hosts.ini", "-password-file", pwFile)
	if code != 4 || !strings.Contains(out, "starting up or shutting down") || strings.Contains(out, "refused the password") {
		t.Errorf("with /run/nologin (exit %d):\n%s", code, out)
	}
	h.exec("", "rm", "/run/nologin")
}
