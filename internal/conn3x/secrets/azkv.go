// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package secrets

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
)

// azureKVKey is an Azure Key Vault key a SOPS file's data key is encrypted
// to, as getsops/sops stores/stores.go's azkvkey stores it.
type azureKVKey struct {
	VaultURL  string `yaml:"vault_url"`
	Name      string `yaml:"name"`
	Version   string `yaml:"version"`
	CreatedAt string `yaml:"created_at"`
	Enc       string `yaml:"enc"`
}

// azureKVDecrypt calls Key Vault Decrypt; tests stub it.
var azureKVDecrypt = azureKeyVaultDecrypt

// dataKey unwraps the data key with this Key Vault key. An error names the
// key, as sops's ToString does, and what Azure said, never the ciphertext.
func (k azureKVKey) dataKey() ([]byte, error) {
	id := fmt.Sprintf("azure_kv %s/keys/%s/%s", k.VaultURL, k.Name, k.Version)
	// sops writes enc as unpadded base64url.
	blob, err := base64.RawURLEncoding.DecodeString(k.Enc)
	if err != nil {
		return nil, fmt.Errorf("%s: its enc isn't base64", id)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	key, err := azureKVDecrypt(ctx, k, blob)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", id, err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("%s: its data key is %d bytes, not 32", id, len(key))
	}
	return key, nil
}

// azureKeyVaultDecrypt decrypts blob as sops's azkv does: azidentity's
// default credential chain, then Decrypt with RSA-OAEP-256 on the key's
// name and version in its vault.
func azureKeyVaultDecrypt(ctx context.Context, k azureKVKey, blob []byte) ([]byte, error) {
	cred, err := azidentity.NewDefaultAzureCredential(nil)
	if err != nil {
		return nil, fmt.Errorf("finding Azure credentials: %w", err)
	}
	client, err := azkeys.NewClient(k.VaultURL, cred, nil)
	if err != nil {
		return nil, fmt.Errorf("creating the Key Vault client: %w", err)
	}
	out, err := client.Decrypt(ctx, k.Name, k.Version, azkeys.KeyOperationParameters{
		Algorithm: to.Ptr(azkeys.EncryptionAlgorithmRSAOAEP256),
		Value:     blob,
	}, nil)
	if err != nil {
		return nil, err
	}
	if out.Result == nil {
		return nil, errors.New("no plaintext came back from Key Vault")
	}
	return out.Result, nil
}
