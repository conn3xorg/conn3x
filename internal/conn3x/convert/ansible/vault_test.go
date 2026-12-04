// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// testdata/vault was made with ansible-core 2.21.3, password "testpw":
// file.yml with ansible-vault encrypt (format 1.1), file12.yml with
// --vault-id prod@ (format 1.2, labelled), both from
// "vault_db_password: s3cret", and inline.yml with
// ansible-vault encrypt_string 'deploy' --name ansible_user.
func TestDecryptVault(t *testing.T) {
	for _, name := range []string{"file.yml", "file12.yml"} {
		src, err := os.ReadFile(filepath.Join("testdata", "vault", name))
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecryptVault(src, []byte("testpw"))
		if err != nil || string(got) != "vault_db_password: s3cret\n" {
			t.Errorf("%s: %q, %v", name, got, err)
		}
		if _, err := DecryptVault(src, []byte("wrong")); !errors.Is(err, errVaultPassword) {
			t.Errorf("%s with the wrong password: %v", name, err)
		}
	}

	src, err := os.ReadFile(filepath.Join("testdata", "vault", "inline.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(src, &doc); err != nil {
		t.Fatal(err)
	}
	v := mapping(doc.Content[0])["ansible_user"]
	if got, err := DecryptVault([]byte(v.Value), []byte("testpw")); err != nil || string(got) != "deploy" {
		t.Errorf("inline: %q, %v", got, err)
	}

	for _, bad := range []string{"", "plain text", "$ANSIBLE_VAULT;1.0;AES256\n00", "$ANSIBLE_VAULT;1.1;AES\n00", "$ANSIBLE_VAULT;1.1;AES256\nzz", "$ANSIBLE_VAULT;1.1;AES256\n" + strings.Repeat("0", 8)} {
		if _, err := DecryptVault([]byte(bad), []byte("testpw")); err == nil {
			t.Errorf("%q decrypted", bad)
		}
	}
}
