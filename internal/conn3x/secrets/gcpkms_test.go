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

func noGoogle(context.Context, string, []byte) ([]byte, error) {
	return nil, errors.New("tests don't call Google")
}

// gcpFile is the fixture with its age block swapped for gcp_kms entries,
// written by hand with the fields getsops/sops stores/stores.go's gcpkmskey
// gives them: resource_id, created_at, enc.
func gcpFile(t *testing.T, entries string, keepAge bool) []byte {
	t.Helper()
	src := string(read(t, "secrets.sops.yaml"))
	block := regexp.MustCompile(`(?s)    age:\n.*?recipient: age1\S+\n`)
	repl := "    gcp_kms:\n" + entries
	if keepAge {
		repl = block.FindString(src) + repl
	}
	return []byte(block.ReplaceAllLiteralString(src, repl))
}

func gcpEntry(id, enc string) string {
	return "        - resource_id: " + id + "\n          created_at: \"2026-12-05T12:00:00Z\"\n          enc: " + enc + "\n"
}

// A file encrypted to a Google Cloud KMS key decrypts through Cloud KMS
// with the key's resource ID; a key that fails falls through to the next;
// a file with an age recipient too opens with age and no Google call; a
// file with an AWS KMS key too tries AWS first, as sops does (#1846).
func TestDecryptGCPKMS(t *testing.T) {
	key := realKey(t)
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	const good = "projects/p/locations/global/keyRings/r/cryptoKeys/good"
	const denied = "projects/p/locations/global/keyRings/r/cryptoKeys/denied"
	var calls []string
	t.Cleanup(func() { gcpKMSDecrypt = noGoogle })
	gcpKMSDecrypt = func(_ context.Context, id string, b []byte) ([]byte, error) {
		calls = append(calls, id)
		if id != good {
			return nil, errors.New("rpc error: code = PermissionDenied desc = Permission 'cloudkms.cryptoKeyVersions.useToDecrypt' denied")
		}
		if bytes.Equal(b, []byte("short")) {
			return key[:16], nil
		}
		if !bytes.Equal(b, []byte("good")) {
			return nil, errors.New("rpc error: code = InvalidArgument desc = Decryption failed")
		}
		return key, nil
	}

	got, err := Decrypt(gcpFile(t, gcpEntry(denied, b64("good"))+gcpEntry(good, b64("good")), false), nil)
	if err != nil || got["db_password"] != "hunter2" {
		t.Fatalf("gcp_kms: %v, %v", got, err)
	}
	if strings.Join(calls, " ") != denied+" "+good {
		t.Errorf("calls %v", calls)
	}

	// Age and gcp_kms: either one opens it.
	calls = nil
	if got, err := Decrypt(gcpFile(t, gcpEntry(good, b64("good")), true), ids(t, "test-key.txt")); err != nil || got["db_password"] != "hunter2" || len(calls) != 0 {
		t.Errorf("age and gcp_kms, age key: %v, %v, calls %v", got, err, calls)
	}
	if got, err := Decrypt(gcpFile(t, gcpEntry(good, b64("good")), true), nil); err != nil || got["db_password"] != "hunter2" || len(calls) != 1 {
		t.Errorf("age and gcp_kms, no age key: %v, %v, calls %v", got, err, calls)
	}

	// AWS KMS is tried before Google Cloud KMS; AWS fails in tests.
	calls = nil
	both := strings.Replace(string(gcpFile(t, gcpEntry(good, b64("good")), false)), "    gcp_kms:\n",
		"    kms:\n        - arn: arn:aws:kms:eu-west-1:111122223333:key/k\n          enc: "+b64("x")+"\n    gcp_kms:\n", 1)
	if got, err := Decrypt([]byte(both), nil); err != nil || got["db_password"] != "hunter2" || len(calls) != 1 {
		t.Errorf("kms and gcp_kms: %v, %v, calls %v", got, err, calls)
	}

	for want, entry := range map[string]string{
		"gcp_kms " + denied + ": rpc error: code = PermissionDenied":    gcpEntry(denied, b64("good")),
		"gcp_kms " + good + ": rpc error: code = InvalidArgument":       gcpEntry(good, b64("nope")),
		"gcp_kms " + good + ": its data key is 16 bytes, not 32":        gcpEntry(good, b64("short")),
		"gcp_kms " + good + ": its enc isn't base64":                    gcpEntry(good, "not-base64"),
		"gcp_kms projects/p/keyRings/r: isn't a Cloud KMS key resource": gcpEntry("projects/p/keyRings/r", b64("good")),
	} {
		_, err := Decrypt(gcpFile(t, entry, false), nil)
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), b64("nope")) {
			t.Errorf("want %q, got %v", want, err)
		}
	}
}
