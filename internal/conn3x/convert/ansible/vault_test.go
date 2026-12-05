// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// testdata/vault was made with ansible-core 2.21.3, password "testpw":
// file.yml with ansible-vault encrypt (format 1.1), file12.yml with
// --vault-id prod@ (format 1.2, labelled), both from
// "vault_db_password: s3cret", inventory.ini from "[web]\nweb9\n", and
// inline.yml with ansible-vault encrypt_string 'deploy' --name ansible_user.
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

// With the password, an inventory's encrypted vars files, inline !vault
// values and a whole encrypted inventory file are read as Ansible reads
// them; a wrong password names the file (#1641).
func TestReadInventoryWithVaultPassword(t *testing.T) {
	pw := []byte("testpw")
	inv, err := ReadInventoryWithVaultPassword(filepath.Join("testdata", "vaultinv", "inv.ini"), pw)
	if err != nil {
		t.Fatal(err)
	}
	if got := inv.Group("all").Vars("h"); got["vault_db_password"] != "s3cret" || got["ansible_user"] != "deploy" {
		t.Errorf("vars: %v", got)
	}
	if got := inv.VaultFiles(); len(got) != 0 {
		t.Errorf("VaultFiles with the password: %v", got)
	}
	if _, err := ReadInventoryWithVaultPassword(filepath.Join("testdata", "vaultinv", "inv.ini"), []byte("wrong")); err == nil || !strings.Contains(err.Error(), "vault.yml: the vault password doesn't decrypt it") {
		t.Errorf("wrong password: %v", err)
	}

	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join("testdata", "vault", name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	// An inline value in group_vars, as encrypt_string writes it.
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "group_vars"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "hosts.ini"), "web1\n")
	writeFile(t, filepath.Join(dir, "group_vars", "all.yml"), string(read("inline.yml")))
	if inv, err := ReadInventoryWithVaultPassword(filepath.Join(dir, "hosts.ini"), pw); err != nil || inv.Group("all").Vars("web1")["ansible_user"] != "deploy" {
		t.Errorf("inline: %v", err)
	}
	if inv, err := ReadInventory(filepath.Join(dir, "hosts.ini")); err != nil || inv.Group("all").Vars("web1")["ansible_user"] != "" {
		t.Errorf("inline without the password should stay unset: %v", err)
	}
	// A whole inventory file, encrypted: inventory.ini holds [web] web9.
	writeFile(t, filepath.Join(dir, "enc.ini"), string(read("inventory.ini")))
	if inv, err := ReadInventoryWithVaultPassword(filepath.Join(dir, "enc.ini"), pw); err != nil || inv.Group("web") == nil || !slices.Contains(inv.Group("web").Names(), "web9") {
		t.Errorf("an encrypted inventory file: %v", err)
	}
	if _, err := ReadInventory(filepath.Join(dir, "enc.ini")); err == nil || !strings.Contains(err.Error(), "give its password with -vault-password-file or -vault-id") {
		t.Errorf("an encrypted inventory file without the password: %v", err)
	}
}
