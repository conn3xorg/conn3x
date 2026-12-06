// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package secrets

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"regexp"
	"time"

	kms "cloud.google.com/go/kms/apiv1"
	"cloud.google.com/go/kms/apiv1/kmspb"
	"golang.org/x/oauth2"
	"google.golang.org/api/option"
)

// gcpKMSKey is a Google Cloud KMS key a SOPS file's data key is encrypted
// to, as getsops/sops stores/stores.go's gcpkmskey stores it.
type gcpKMSKey struct {
	ResourceID string `yaml:"resource_id"`
	CreatedAt  string `yaml:"created_at"`
	Enc        string `yaml:"enc"`
}

// gcpResourceID is the pattern sops's gcpkms newKMSClient checks.
var gcpResourceID = regexp.MustCompile(`^projects/[^/]+/locations/[^/]+/keyRings/[^/]+/cryptoKeys/[^/]+$`)

// gcpKMSDecrypt calls Cloud KMS Decrypt; tests stub it.
var gcpKMSDecrypt = googleKMSDecrypt

// dataKey unwraps the data key with this Cloud KMS key. An error names the
// resource ID and what Google said, never the ciphertext.
func (k gcpKMSKey) dataKey() ([]byte, error) {
	if !gcpResourceID.MatchString(k.ResourceID) {
		return nil, fmt.Errorf("gcp_kms %s: isn't a Cloud KMS key resource ID (projects/P/locations/L/keyRings/R/cryptoKeys/K)", k.ResourceID)
	}
	blob, err := base64.StdEncoding.DecodeString(k.Enc)
	if err != nil {
		return nil, fmt.Errorf("gcp_kms %s: its enc isn't base64", k.ResourceID)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	key, err := gcpKMSDecrypt(ctx, k.ResourceID, blob)
	if err != nil {
		return nil, fmt.Errorf("gcp_kms %s: %w", k.ResourceID, err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("gcp_kms %s: its data key is %d bytes, not 32", k.ResourceID, len(key))
	}
	return key, nil
}

// googleKMSDecrypt decrypts blob as sops's gcpkms does: credentials from
// GOOGLE_CREDENTIALS (a file path, or the JSON itself), else the token in
// GOOGLE_OAUTH_ACCESS_TOKEN, else Application Default Credentials; then
// Decrypt with the key's resource ID.
func googleKMSDecrypt(ctx context.Context, resourceID string, blob []byte) ([]byte, error) {
	var opts []option.ClientOption
	if c := os.Getenv("GOOGLE_CREDENTIALS"); c != "" {
		creds := []byte(c)
		if _, err := os.Stat(c); err == nil {
			if creds, err = os.ReadFile(c); err != nil {
				return nil, fmt.Errorf("reading GOOGLE_CREDENTIALS: %w", err)
			}
		}
		// sops accepts any credential type here; the JSON is the user's own.
		opts = append(opts, option.WithCredentialsJSON(creds)) //nolint:staticcheck // deprecated, kept to match sops
	} else if t := os.Getenv("GOOGLE_OAUTH_ACCESS_TOKEN"); t != "" {
		opts = append(opts, option.WithTokenSource(oauth2.StaticTokenSource(&oauth2.Token{AccessToken: t})))
	}
	client, err := kms.NewKeyManagementClient(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("creating the Cloud KMS client: %w", err)
	}
	defer client.Close()
	out, err := client.Decrypt(ctx, &kmspb.DecryptRequest{Name: resourceID, Ciphertext: blob})
	if err != nil {
		return nil, err
	}
	if out.Plaintext == nil {
		return nil, errors.New("no plaintext came back from Cloud KMS")
	}
	return out.Plaintext, nil
}
