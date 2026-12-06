// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package secrets

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestMain keeps every test off AWS, Google, Azure and Vault: a remote key
// fails at once unless a test stubs kmsDecrypt, gcpKMSDecrypt,
// azureKVDecrypt or hcVaultDecrypt itself.
func TestMain(m *testing.M) {
	kmsDecrypt = noAWS
	gcpKMSDecrypt = noGoogle
	azureKVDecrypt = noAzure
	hcVaultDecrypt = noVault
	os.Exit(m.Run())
}

func noAWS(context.Context, kmsKey, string, []byte) ([]byte, error) {
	return nil, errors.New("tests don't call AWS")
}

// realKey is the fixture's data key, unwrapped with the test age identity.
func realKey(t *testing.T) []byte {
	t.Helper()
	var doc struct {
		Sops metadata `yaml:"sops"`
	}
	if err := yaml.Unmarshal(read(t, "secrets.sops.yaml"), &doc); err != nil {
		t.Fatal(err)
	}
	key, err := ageDataKey(&doc.Sops, ids(t, "test-key.txt"))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// kmsFile is the fixture with its age block swapped for kms entries.
func kmsFile(t *testing.T, kms string, keepAge bool) []byte {
	t.Helper()
	src := string(read(t, "secrets.sops.yaml"))
	block := regexp.MustCompile(`(?s)    age:\n.*?recipient: age1\S+\n`)
	repl := "    kms:\n" + kms
	if keepAge {
		repl = block.FindString(src) + repl
	}
	return []byte(block.ReplaceAllLiteralString(src, repl))
}

// A file encrypted to an AWS KMS key decrypts through KMS, as sops does:
// with the key's region, ARN and encryption context; a key that fails falls
// through to the next; a file with an age recipient too opens with age and
// no AWS call (#1642).
func TestDecryptKMS(t *testing.T) {
	key := realKey(t)
	blob := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	var calls []string
	t.Cleanup(func() { kmsDecrypt = noAWS })
	kmsDecrypt = func(_ context.Context, k kmsKey, region string, b []byte) ([]byte, error) {
		calls = append(calls, k.Arn)
		if region != "eu-west-1" {
			t.Errorf("region %q", region)
		}
		if k.Context["app"] != "web" {
			return nil, errors.New("InvalidCiphertextException: context mismatch")
		}
		if !bytes.Equal(b, []byte("good")) {
			return nil, errors.New("AccessDeniedException: not allowed")
		}
		return key, nil
	}
	good := "        - arn: arn:aws:kms:eu-west-1:111122223333:key/good\n          enc: " + blob("good") + "\n          context:\n            app: web\n"
	denied := "        - arn: arn:aws:kms:eu-west-1:111122223333:key/denied\n          enc: " + blob("nope") + "\n          context:\n            app: web\n"

	got, err := Decrypt(kmsFile(t, denied+good, false), nil)
	if err != nil || got["db_password"] != "hunter2" {
		t.Fatalf("kms: %v, %v", got, err)
	}
	if strings.Join(calls, " ") != "arn:aws:kms:eu-west-1:111122223333:key/denied arn:aws:kms:eu-west-1:111122223333:key/good" {
		t.Errorf("calls %v", calls)
	}

	calls = nil
	if got, err := Decrypt(kmsFile(t, good, true), ids(t, "test-key.txt")); err != nil || got["db_password"] != "hunter2" || len(calls) != 0 {
		t.Errorf("age and kms: %v, %v, kms calls %v", got, err, calls)
	}

	_, err = Decrypt(kmsFile(t, denied, false), nil)
	if err == nil || !strings.Contains(err.Error(), "kms arn:aws:kms:eu-west-1:111122223333:key/denied: AccessDeniedException") || strings.Contains(err.Error(), blob("nope")) {
		t.Errorf("denied: %v", err)
	}
	noContext := "        - arn: arn:aws:kms:eu-west-1:111122223333:key/good\n          enc: " + blob("good") + "\n"
	if _, err := Decrypt(kmsFile(t, noContext, false), nil); err == nil || !strings.Contains(err.Error(), "context mismatch") {
		t.Errorf("context: %v", err)
	}
	badARN := "        - arn: not-an-arn\n          enc: " + blob("good") + "\n"
	if _, err := Decrypt(kmsFile(t, badARN, false), nil); err == nil || !strings.Contains(err.Error(), "isn't a KMS key ARN") {
		t.Errorf("bad ARN: %v", err)
	}
}
