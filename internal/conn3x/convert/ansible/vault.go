// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// errVaultPassword is a vault whose HMAC the password doesn't match, as
// ansible-vault's "Decryption failed".
var errVaultPassword = errors.New("the vault password doesn't decrypt it")

// VaultSecret is one vault password with its vault ID label, as ansible's
// --vault-id label@file gives it. A password given without one, as with
// --vault-password-file, has Ansible's label, "default".
type VaultSecret struct {
	Label    string
	Password []byte
}

// DecryptVaultWith decrypts an envelope with the first of secrets that opens
// it. As ansible-core 2.22 does with vault_id_match off, its default, every
// secret is tried in the order given, whatever label the envelope carries;
// the label only goes into the error when none opens it.
func DecryptVaultWith(envelope []byte, secrets []VaultSecret) ([]byte, error) {
	for _, s := range secrets {
		plain, err := DecryptVault(envelope, s.Password)
		if !errors.Is(err, errVaultPassword) {
			return plain, err
		}
	}
	if len(secrets) == 1 {
		return nil, errVaultPassword
	}
	what := "none of the vault passwords decrypts it"
	if label := vaultLabel(envelope); label != "" {
		what += ", labelled " + label
	}
	return nil, fmt.Errorf("%s: %w", what, errVaultPassword)
}

// vaultLabel is a 1.2 envelope's vault ID label, or "".
func vaultLabel(envelope []byte) string {
	first, _, _ := strings.Cut(strings.TrimSpace(string(envelope)), "\n")
	if header := strings.Split(strings.TrimSpace(first), ";"); len(header) > 3 && strings.TrimSpace(header[1]) == "1.2" {
		return strings.TrimSpace(header[3])
	}
	return ""
}

// DecryptVault decrypts an Ansible Vault 1.1 or 1.2 AES256 envelope, a whole
// file or an inline !vault value, as ansible-core 2.21's VaultAES256 does:
// PBKDF2-SHA256 over 10,000 rounds gives the AES-256 key, the HMAC-SHA256
// key and the CTR counter; the HMAC over the ciphertext is checked first,
// then the plaintext is decrypted and its PKCS7 padding taken off. A 1.2
// vault ID label doesn't change the decryption; DecryptVaultWith uses it.
func DecryptVault(envelope, password []byte) ([]byte, error) {
	lines := strings.Split(strings.TrimSpace(string(envelope)), "\n")
	header := strings.Split(strings.TrimSpace(lines[0]), ";")
	if len(header) < 3 || header[0] != "$ANSIBLE_VAULT" {
		return nil, errors.New("not an Ansible Vault envelope")
	}
	if v := strings.TrimSpace(header[1]); v != "1.1" && v != "1.2" {
		return nil, fmt.Errorf("Ansible Vault format %s isn't supported, only 1.1 and 1.2", v)
	}
	if c := strings.TrimSpace(header[2]); c != "AES256" {
		return nil, fmt.Errorf("Ansible Vault cipher %s isn't supported, only AES256", c)
	}
	var body strings.Builder
	for _, l := range lines[1:] {
		body.WriteString(strings.TrimSpace(l))
	}
	inner, err := hex.DecodeString(body.String())
	if err != nil {
		return nil, fmt.Errorf("Ansible Vault body: %w", err)
	}
	parts := bytes.SplitN(inner, []byte("\n"), 3)
	if len(parts) != 3 {
		return nil, errors.New("Ansible Vault body doesn't hold a salt, an HMAC and a ciphertext")
	}
	salt, err1 := hex.DecodeString(string(parts[0]))
	mac, err2 := hex.DecodeString(string(parts[1]))
	ciphertext, err3 := hex.DecodeString(strings.TrimSpace(string(parts[2])))
	if err := errors.Join(err1, err2, err3); err != nil {
		return nil, fmt.Errorf("Ansible Vault body: %w", err)
	}
	key, err := pbkdf2.Key(sha256.New, string(password), salt, 10000, 32+32+aes.BlockSize)
	if err != nil {
		return nil, err
	}
	h := hmac.New(sha256.New, key[32:64])
	h.Write(ciphertext)
	if !hmac.Equal(h.Sum(nil), mac) {
		return nil, errVaultPassword
	}
	block, err := aes.NewCipher(key[:32])
	if err != nil {
		return nil, err
	}
	plain := make([]byte, len(ciphertext))
	cipher.NewCTR(block, key[64:]).XORKeyStream(plain, ciphertext)
	// PKCS7, over AES's 16-byte blocks.
	n := len(plain)
	if n == 0 || n%aes.BlockSize != 0 || int(plain[n-1]) == 0 || int(plain[n-1]) > aes.BlockSize {
		return nil, errors.New("Ansible Vault plaintext has bad padding")
	}
	pad := int(plain[n-1])
	for _, b := range plain[n-pad:] {
		if int(b) != pad {
			return nil, errors.New("Ansible Vault plaintext has bad padding")
		}
	}
	return plain[:n-pad], nil
}
