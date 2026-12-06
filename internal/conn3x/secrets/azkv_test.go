// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package secrets

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"regexp"
	"strings"
	"testing"
)

func noAzure(context.Context, azureKVKey, []byte) ([]byte, error) {
	return nil, errors.New("tests don't call Azure")
}

// sopsWith is the fixture with its age block swapped for keys, a block of
// other key entries written by hand as getsops/sops stores/stores.go names
// their fields; keepAge keeps the age block before them.
func sopsWith(t *testing.T, keys string, keepAge bool) []byte {
	t.Helper()
	src := string(read(t, "secrets.sops.yaml"))
	block := regexp.MustCompile(`(?s)    age:\n.*?recipient: age1\S+\n`)
	if keepAge {
		keys = block.FindString(src) + keys
	}
	return []byte(block.ReplaceAllLiteralString(src, keys))
}

func azureEntry(name, enc string) string {
	return "        - vault_url: https://v.vault.azure.net\n          name: " + name + "\n          version: 0123abcd\n          created_at: \"2026-12-06T12:00:00Z\"\n          enc: " + enc + "\n"
}

// A file encrypted to an Azure Key Vault key decrypts through Key Vault
// with the key's vault, name and version; a key that fails falls through
// to the next; a file with an age recipient too opens with age and no
// Azure call; AWS KMS and Google Cloud KMS keys are tried first, whatever
// order the file lists them in, as sops does (#1882).
func TestDecryptAzureKV(t *testing.T) {
	key := realKey(t)
	// sops writes azure_kv enc as unpadded base64url.
	b64 := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	var calls []string
	t.Cleanup(func() { azureKVDecrypt = noAzure; gcpKMSDecrypt = noGoogle })
	azureKVDecrypt = func(_ context.Context, k azureKVKey, b []byte) ([]byte, error) {
		calls = append(calls, k.Name)
		if k.VaultURL != "https://v.vault.azure.net" || k.Version != "0123abcd" {
			t.Errorf("key %+v", k)
		}
		switch {
		case k.Name != "good":
			return nil, errors.New("DELETE https://v.vault.azure.net/keys/denied/0123abcd/decrypt\nRESPONSE 403: 403 Forbidden\nERROR CODE: Forbidden")
		case bytes.Equal(b, []byte("short")):
			return key[:16], nil
		case !bytes.Equal(b, []byte("good")):
			return nil, errors.New("RESPONSE 400: 400 Bad Request\nERROR CODE: BadParameter")
		}
		return key, nil
	}

	got, err := Decrypt(sopsWith(t, "    azure_kv:\n"+azureEntry("denied", b64("good"))+azureEntry("good", b64("good")), false), nil)
	if err != nil || got["db_password"] != "hunter2" {
		t.Fatalf("azure_kv: %v, %v", got, err)
	}
	if strings.Join(calls, " ") != "denied good" {
		t.Errorf("calls %v", calls)
	}

	// Age and azure_kv: either one opens it.
	calls = nil
	file := sopsWith(t, "    azure_kv:\n"+azureEntry("good", b64("good")), true)
	if got, err := Decrypt(file, ids(t, "test-key.txt")); err != nil || got["db_password"] != "hunter2" || len(calls) != 0 {
		t.Errorf("age and azure_kv, age key: %v, %v, calls %v", got, err, calls)
	}
	if got, err := Decrypt(file, nil); err != nil || got["db_password"] != "hunter2" || len(calls) != 1 {
		t.Errorf("age and azure_kv, no age key: %v, %v, calls %v", got, err, calls)
	}

	// Listed first, azure_kv is still tried after kms and gcp_kms.
	calls = nil
	gcpKMSDecrypt = func(context.Context, string, []byte) ([]byte, error) {
		calls = append(calls, "gcp")
		return nil, errors.New("denied")
	}
	mixed := "    azure_kv:\n" + azureEntry("good", b64("good")) +
		"    gcp_kms:\n" + gcpEntry("projects/p/locations/global/keyRings/r/cryptoKeys/k", base64.StdEncoding.EncodeToString([]byte("x"))) +
		"    kms:\n        - arn: arn:aws:kms:eu-west-1:111122223333:key/k\n          enc: eA==\n"
	got, err = Decrypt(sopsWith(t, mixed, false), nil)
	if err != nil || got["db_password"] != "hunter2" || strings.Join(calls, " ") != "gcp good" {
		t.Errorf("kms, gcp_kms and azure_kv: %v, %v, calls %v", got, err, calls)
	}
	gcpKMSDecrypt = func(context.Context, string, []byte) ([]byte, error) { return key, nil }
	calls = nil
	if _, err := Decrypt(sopsWith(t, mixed, false), nil); err != nil || len(calls) != 0 {
		t.Errorf("gcp_kms opens it before azure_kv: %v, calls %v", err, calls)
	}

	const id = "azure_kv https://v.vault.azure.net/keys/"
	for want, entry := range map[string]string{
		id + "denied/0123abcd: DELETE":                 azureEntry("denied", b64("good")),
		id + "good/0123abcd: RESPONSE 400":             azureEntry("good", b64("nope")),
		id + "good/0123abcd: its data key is 16 bytes": azureEntry("good", b64("short")),
		id + "good/0123abcd: its enc isn't base64":     azureEntry("good", "not=base64"),
	} {
		_, err := Decrypt(sopsWith(t, "    azure_kv:\n"+entry, false), nil)
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), b64("nope")) {
			t.Errorf("want %q, got %v", want, err)
		}
	}
}
