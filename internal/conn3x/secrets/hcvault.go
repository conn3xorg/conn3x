// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package secrets

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/openbao/openbao/api/v2"
)

// hcVaultKey is a Vault or OpenBao transit key a SOPS file's data key is
// encrypted to, as getsops/sops stores/stores.go's vaultkey stores it.
type hcVaultKey struct {
	VaultAddress string `yaml:"vault_address"`
	EnginePath   string `yaml:"engine_path"`
	KeyName      string `yaml:"key_name"`
	CreatedAt    string `yaml:"created_at"`
	Enc          string `yaml:"enc"`
}

// vaultName is what a key_name, or one segment of an engine_path, may be.
var vaultName = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// hcVaultDecrypt calls transit decrypt; tests stub it.
var hcVaultDecrypt = vaultTransitDecrypt

// dataKey unwraps the data key with this transit key. An error names the
// key, as sops's ToString does, and what Vault said, never the ciphertext
// or the token.
func (k hcVaultKey) dataKey() ([]byte, error) {
	id := fmt.Sprintf("hc_vault %s/v1/%s/keys/%s", k.VaultAddress, k.EnginePath, k.KeyName)
	// Both come from the file and make up the request path, which the
	// client cleans: a ".." would send the token's write somewhere else.
	if !vaultName.MatchString(k.KeyName) || k.KeyName == "." || k.KeyName == ".." {
		return nil, fmt.Errorf("%s: its key_name must be a plain name, letters, digits, '.', '_' and '-', with no '/' or '..'", id)
	}
	for _, seg := range strings.Split(k.EnginePath, "/") {
		if !vaultName.MatchString(seg) || seg == "." || seg == ".." {
			return nil, fmt.Errorf("%s: its engine_path must be plain names, letters, digits, '.', '_' and '-', joined by single '/', with no '..' or '/' at either end", id)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	key, err := hcVaultDecrypt(ctx, k)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", id, err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("%s: its data key is %d bytes, not 32", id, len(key))
	}
	return key, nil
}

// vaultTransitDecrypt, given an engine_path and key_name dataKey checked,
// decrypts as sops's hcvault does: the client reads
// VAULT_* (or BAO_*) settings from the environment, the file's
// vault_address replaces VAULT_ADDR, vaultAllowed must allow it, the
// token is VAULT_TOKEN or else ~/.vault-token, and enc, the
// transit ciphertext as Vault wrote it, goes to {engine_path}/decrypt/
// {key_name}. The plaintext comes back base64.
func vaultTransitDecrypt(ctx context.Context, k hcVaultKey) ([]byte, error) {
	if err := vaultAllowed(k.VaultAddress); err != nil {
		return nil, err
	}
	cfg := api.DefaultConfig()
	if cfg.Error != nil {
		return nil, fmt.Errorf("reading the Vault settings in the environment: %w", cfg.Error)
	}
	cfg.Address = k.VaultAddress
	client, err := api.NewClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("creating the Vault client: %w", err)
	}
	if client.Token() == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("finding ~/.vault-token: %w", err)
		}
		raw, err := os.ReadFile(filepath.Join(home, ".vault-token"))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("reading ~/.vault-token: %w", err)
		}
		client.SetToken(strings.TrimSpace(string(raw)))
	}
	secret, err := client.Logical().WriteWithContext(ctx, k.EnginePath+"/decrypt/"+k.KeyName, map[string]any{"ciphertext": k.Enc})
	if err != nil {
		var re *api.ResponseError
		if errors.As(err, &re) {
			return nil, fmt.Errorf("Vault answered %d: %s", re.StatusCode, strings.Join(re.Errors, "; "))
		}
		return nil, err
	}
	if secret == nil {
		return nil, errors.New("no plaintext came back from Vault")
	}
	plain, ok := secret.Data["plaintext"].(string)
	if !ok {
		return nil, errors.New("no plaintext came back from Vault")
	}
	key, err := base64.StdEncoding.DecodeString(plain)
	if err != nil {
		return nil, errors.New("the plaintext Vault sent back isn't base64")
	}
	return key, nil
}

// vaultAllowed decides whether the token may go to address, the file's own
// vault_address. With SOPS_HC_VAULT_ALLOWLIST set it's sops's check: "all"
// allows any address, "none" allows none, and otherwise the address must
// start with one of the comma-separated prefixes, each ending in a slash.
// Unset, sops allows any address; Conn3x allows only the server VAULT_ADDR
// (or BAO_ADDR) names, so a file in a pull request can't send a CI run's
// token to a server of its choosing.
func vaultAllowed(address string) error {
	list := os.Getenv("SOPS_HC_VAULT_ALLOWLIST")
	switch list {
	case "":
		addr := api.ReadBaoVariable(api.EnvVaultAddress)
		if addr == "" {
			return fmt.Errorf("Conn3x sends your Vault token only to the server VAULT_ADDR names: set VAULT_ADDR to %s, or list it in SOPS_HC_VAULT_ALLOWLIST", address)
		}
		if !sameServer(address, addr) {
			return fmt.Errorf("it isn't the server VAULT_ADDR names, and Conn3x sends your Vault token only there: set VAULT_ADDR to %s, or list it in SOPS_HC_VAULT_ALLOWLIST", address)
		}
		return nil
	case "all":
		return nil
	case "none":
		return fmt.Errorf("SOPS_HC_VAULT_ALLOWLIST doesn't allow %s", address)
	}
	prefixes := strings.Split(list, ",")
	for i, p := range prefixes {
		if p = strings.TrimSpace(p); p == "" {
			return fmt.Errorf("SOPS_HC_VAULT_ALLOWLIST's entry %d is empty", i+1)
		}
		prefixes[i] = strings.TrimSuffix(p, "/") + "/"
	}
	for _, p := range prefixes {
		if strings.HasPrefix(strings.TrimSuffix(address, "/")+"/", p) {
			return nil
		}
	}
	return fmt.Errorf("SOPS_HC_VAULT_ALLOWLIST doesn't allow %s", address)
}

// sameServer says whether two Vault addresses have the same scheme and
// host:port, a missing port being the scheme's default.
func sameServer(a, b string) bool {
	ua, errA := url.Parse(a)
	ub, errB := url.Parse(b)
	if errA != nil || errB != nil || ua.Host == "" {
		return false
	}
	port := func(u *url.URL) string {
		if p := u.Port(); p != "" {
			return p
		}
		if strings.EqualFold(u.Scheme, "http") {
			return "80"
		}
		return "443"
	}
	return strings.EqualFold(ua.Scheme, ub.Scheme) && strings.EqualFold(ua.Hostname(), ub.Hostname()) && port(ua) == port(ub)
}
