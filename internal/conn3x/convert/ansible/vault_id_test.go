// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// encryptVault is DecryptVault's inverse, for tests only: an AES256 envelope,
// 1.2 with label when label is set. DecryptVault itself is checked against
// envelopes ansible-core made (vault_test.go), so a round trip through it
// is a fair stand-in for ansible-vault.
func encryptVault(t *testing.T, plain, password []byte, label string) []byte {
	t.Helper()
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		t.Fatal(err)
	}
	key, err := pbkdf2.Key(sha256.New, string(password), salt, 10000, 32+32+aes.BlockSize)
	if err != nil {
		t.Fatal(err)
	}
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	padded := append(bytes.Clone(plain), bytes.Repeat([]byte{byte(pad)}, pad)...)
	block, err := aes.NewCipher(key[:32])
	if err != nil {
		t.Fatal(err)
	}
	ciphertext := make([]byte, len(padded))
	cipher.NewCTR(block, key[64:]).XORKeyStream(ciphertext, padded)
	h := hmac.New(sha256.New, key[32:64])
	h.Write(ciphertext)
	inner := hex.EncodeToString(salt) + "\n" + hex.EncodeToString(h.Sum(nil)) + "\n" + hex.EncodeToString(ciphertext)
	body := hex.EncodeToString([]byte(inner))
	header := "$ANSIBLE_VAULT;1.1;AES256"
	if label != "" {
		header = "$ANSIBLE_VAULT;1.2;AES256;" + label
	}
	var out strings.Builder
	out.WriteString(header + "\n")
	for len(body) > 80 {
		out.WriteString(body[:80] + "\n")
		body = body[80:]
	}
	out.WriteString(body + "\n")
	return []byte(out.String())
}

// Every secret is tried in the order given, whatever the label, as
// ansible-core 2.22 does with vault_id_match off; the label only names
// the vault when none opens it (#1847).
func TestDecryptVaultWith(t *testing.T) {
	dev, prod := VaultSecret{"dev", []byte("devpw")}, VaultSecret{"prod", []byte("prodpw")}
	for _, c := range []struct {
		name    string
		env     []byte
		secrets []VaultSecret
	}{
		{"label matches the second", encryptVault(t, []byte("p"), []byte("prodpw"), "prod"), []VaultSecret{dev, prod}},
		{"unlabelled, second fits", encryptVault(t, []byte("p"), []byte("prodpw"), ""), []VaultSecret{dev, prod}},
		{"label nobody gave", encryptVault(t, []byte("p"), []byte("devpw"), "stage"), []VaultSecret{prod, dev}},
		{"label on the wrong password", encryptVault(t, []byte("p"), []byte("devpw"), "prod"), []VaultSecret{prod, dev}},
	} {
		if got, err := DecryptVaultWith(c.env, c.secrets); err != nil || string(got) != "p" {
			t.Errorf("%s: %q, %v", c.name, got, err)
		}
	}
	_, err := DecryptVaultWith(encryptVault(t, []byte("p"), []byte("other"), "stage"), []VaultSecret{dev, prod})
	if !errors.Is(err, errVaultPassword) || !strings.Contains(err.Error(), "none of the vault passwords decrypts it, labelled stage") {
		t.Errorf("no password fits: %v", err)
	}
	// One password keeps the message it had before -vault-id.
	if _, err := DecryptVaultWith(encryptVault(t, []byte("p"), []byte("other"), ""), []VaultSecret{dev}); err == nil || err.Error() != errVaultPassword.Error() {
		t.Errorf("one wrong password: %v", err)
	}
}

// An inventory whose group_vars are encrypted with two passwords reads
// whole with both (#1847).
func TestReadInventoryWithVaultSecrets(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, b []byte) {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("hosts.ini", []byte("[dev]\nd1\n[prod]\np1\n"))
	write("group_vars/dev.yml", encryptVault(t, []byte("db_password: devsecret\n"), []byte("devpw"), "dev"))
	write("group_vars/prod.yml", []byte("db_password: !vault |\n  "+strings.ReplaceAll(strings.TrimSpace(string(encryptVault(t, []byte("prodsecret"), []byte("prodpw"), "prod"))), "\n", "\n  ")+"\n"))
	secrets := []VaultSecret{{"dev", []byte("devpw")}, {"prod", []byte("prodpw")}}
	inv, err := ReadInventoryWithVaultSecrets(filepath.Join(dir, "hosts.ini"), secrets)
	if err != nil {
		t.Fatal(err)
	}
	if d, p := inv.Group("all").Vars("d1")["db_password"], inv.Group("all").Vars("p1")["db_password"]; d != "devsecret" || p != "prodsecret" {
		t.Errorf("dev %q, prod %q", d, p)
	}
	if _, err := ReadInventoryWithVaultSecrets(filepath.Join(dir, "hosts.ini"), secrets[:1]); err == nil || !strings.Contains(err.Error(), "prod.yml") || !strings.Contains(err.Error(), "the vault password doesn't decrypt it") {
		t.Errorf("dev password only: %v", err)
	}
}
