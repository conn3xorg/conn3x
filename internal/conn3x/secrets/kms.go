// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package secrets

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// kmsKey is an AWS KMS key a SOPS file's data key is encrypted to, as
// getsops/sops stores/stores.go stores it.
type kmsKey struct {
	Arn        string            `yaml:"arn"`
	Role       string            `yaml:"role"`
	Context    map[string]string `yaml:"context"`
	Enc        string            `yaml:"enc"`
	AwsProfile string            `yaml:"aws_profile"`
}

// kmsARN is sops's arnRegex: the region is the fourth field.
var kmsARN = regexp.MustCompile(`^arn:aws[\w-]*:kms:(.+):[0-9]+:(key|alias)/.+$`)

// kmsDecrypt calls KMS Decrypt; tests stub it.
var kmsDecrypt = awsKMSDecrypt

// dataKey unwraps the data key with this KMS key. An error names the ARN
// and what AWS said, never the ciphertext.
func (k kmsKey) dataKey() ([]byte, error) {
	m := kmsARN.FindStringSubmatch(k.Arn)
	if m == nil {
		return nil, fmt.Errorf("kms %s: isn't a KMS key ARN", k.Arn)
	}
	blob, err := base64.StdEncoding.DecodeString(k.Enc)
	if err != nil {
		return nil, fmt.Errorf("kms %s: its enc isn't base64", k.Arn)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	key, err := kmsDecrypt(ctx, k, m[1], blob)
	if err != nil {
		return nil, fmt.Errorf("kms %s: %w", k.Arn, err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("kms %s: its data key is %d bytes, not 32", k.Arn, len(key))
	}
	return key, nil
}

// awsKMSDecrypt decrypts blob as sops does: AWS config from the
// environment and shared files, aws_profile's profile when it's set, the
// key's own region, role assumed first when it's set, then Decrypt with
// the key's ARN and encryption context.
func awsKMSDecrypt(ctx context.Context, k kmsKey, region string, blob []byte) ([]byte, error) {
	cfg, err := config.LoadDefaultConfig(ctx, func(o *config.LoadOptions) error {
		o.Region = region
		if k.AwsProfile != "" {
			o.SharedConfigProfile = k.AwsProfile
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("loading AWS config: %w", err)
	}
	if k.Role != "" {
		cfg.Credentials = aws.NewCredentialsCache(stscreds.NewAssumeRoleProvider(sts.NewFromConfig(cfg), k.Role, func(o *stscreds.AssumeRoleOptions) {
			o.RoleSessionName = "conn3x-sops"
		}))
	}
	out, err := kms.NewFromConfig(cfg).Decrypt(ctx, &kms.DecryptInput{KeyId: aws.String(k.Arn), CiphertextBlob: blob, EncryptionContext: k.Context})
	if err != nil {
		return nil, err
	}
	if out.Plaintext == nil {
		return nil, errors.New("KMS returned no plaintext")
	}
	return out.Plaintext, nil
}
