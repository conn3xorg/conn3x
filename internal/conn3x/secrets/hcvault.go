// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package secrets

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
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

// hcVaultDecrypt calls transit decrypt; tests stub it.
var hcVaultDecrypt = vaultTransitDecrypt

// dataKey unwraps the data key with this transit key. An error names the
// key, as sops's ToString does, and what Vault said, never the ciphertext
// or the token.
func (k hcVaultKey) dataKey() ([]byte, error) {
	id := fmt.Sprintf("hc_vault %s/v1/%s/keys/%s", k.VaultAddress, k.EnginePath, k.KeyName)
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

// vaultTransitDecrypt decrypts as sops's hcvault does: the client reads
// VAULT_* (or BAO_*) settings from the environment, the file's
// vault_address replaces VAULT_ADDR, SOPS_HC_VAULT_ALLOWLIST must allow
// it, the token is VAULT_TOKEN or else ~/.vault-token, and enc, the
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
	secret, err := client.Logical().WriteWithContext(ctx, path.Join(k.EnginePath, "decrypt", k.KeyName), map[string]any{"ciphertext": k.Enc})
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

// vaultAllowed is sops's SOPS_HC_VAULT_ALLOWLIST check: unset or "all"
// allows any address, "none" allows none, and otherwise the address must
// start with one of the comma-separated prefixes, each ending in a slash.
func vaultAllowed(address string) error {
	list := os.Getenv("SOPS_HC_VAULT_ALLOWLIST")
	switch list {
	case "", "all":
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
