// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package secrets

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func noVault(context.Context, hcVaultKey) ([]byte, error) {
	return nil, errors.New("tests don't call Vault")
}

func vaultEntry(address, key, enc string) string {
	return "        - vault_address: " + address + "\n          engine_path: transit\n          key_name: " + key + "\n          created_at: \"2026-12-06T12:00:00Z\"\n          enc: " + enc + "\n"
}

// A file encrypted to a Vault transit key decrypts through Vault with the
// key's address, engine and name; a key that fails falls through to the
// next; a file with an age recipient too opens with age and no Vault call;
// Azure Key Vault keys are tried first, as sops does (#1883).
func TestDecryptHCVault(t *testing.T) {
	key := realKey(t)
	var calls []string
	t.Cleanup(func() { hcVaultDecrypt = noVault; azureKVDecrypt = noAzure })
	hcVaultDecrypt = func(_ context.Context, k hcVaultKey) ([]byte, error) {
		calls = append(calls, k.KeyName)
		switch {
		case k.KeyName != "good":
			return nil, errors.New("Vault answered 403: permission denied")
		case k.Enc == "vault:v1:short":
			return key[:16], nil
		}
		return key, nil
	}
	const addr = "https://vault.example:8200"

	got, err := Decrypt(sopsWith(t, "    hc_vault:\n"+vaultEntry(addr, "denied", "vault:v1:x")+vaultEntry(addr, "good", "vault:v1:x"), false), nil)
	if err != nil || got["db_password"] != "hunter2" || strings.Join(calls, " ") != "denied good" {
		t.Fatalf("hc_vault: %v, %v, calls %v", got, err, calls)
	}

	calls = nil
	file := sopsWith(t, "    hc_vault:\n"+vaultEntry(addr, "good", "vault:v1:x"), true)
	if got, err := Decrypt(file, ids(t, "test-key.txt")); err != nil || got["db_password"] != "hunter2" || len(calls) != 0 {
		t.Errorf("age and hc_vault, age key: %v, %v, calls %v", got, err, calls)
	}
	if got, err := Decrypt(file, nil); err != nil || got["db_password"] != "hunter2" || len(calls) != 1 {
		t.Errorf("age and hc_vault, no age key: %v, %v, calls %v", got, err, calls)
	}

	// Listed first, hc_vault is still tried after azure_kv.
	calls = nil
	azureKVDecrypt = func(context.Context, azureKVKey, []byte) ([]byte, error) {
		calls = append(calls, "azure")
		return nil, errors.New("denied")
	}
	mixed := "    hc_vault:\n" + vaultEntry(addr, "good", "vault:v1:x") + "    azure_kv:\n" + azureEntry("k", "eA")
	if got, err := Decrypt(sopsWith(t, mixed, false), nil); err != nil || got["db_password"] != "hunter2" || strings.Join(calls, " ") != "azure good" {
		t.Errorf("azure_kv and hc_vault: %v, %v, calls %v", got, err, calls)
	}

	const id = "hc_vault " + addr + "/v1/transit/keys/"
	for want, entry := range map[string]string{
		id + "denied: Vault answered 403":             vaultEntry(addr, "denied", "vault:v1:secretblob"),
		id + "good: its data key is 16 bytes, not 32": vaultEntry(addr, "good", "vault:v1:short"),
	} {
		_, err := Decrypt(sopsWith(t, "    hc_vault:\n"+entry, false), nil)
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "secretblob") {
			t.Errorf("want %q, got %v", want, err)
		}
	}
}

// The real client against a transit server over TLS, trusted through
// VAULT_CACERT as the client library reads it: the token goes in the
// X-Vault-Token header, from VAULT_TOKEN or else ~/.vault-token; the path
// is /v1/{engine_path}/decrypt/{key_name}; enc goes as the ciphertext; a
// 403 names the key and neither the token nor the ciphertext; and a
// server that isn't VAULT_ADDR's, or that SOPS_HC_VAULT_ALLOWLIST doesn't
// list when it's set, gets no request.
func TestVaultTransitDecrypt(t *testing.T) {
	key := realKey(t)
	const token, ciphertext = "s.test-token", "vault:v1:c2VjcmV0YmxvYg=="
	requests := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		var body struct{ Ciphertext string }
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("X-Vault-Token") != token {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
			return
		}
		if r.Method != http.MethodPut || r.URL.Path != "/v1/transit/decrypt/sops-key" || body.Ciphertext != ciphertext {
			t.Errorf("request %s %s %q", r.Method, r.URL.Path, body.Ciphertext)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"plaintext": base64.StdEncoding.EncodeToString(key)}})
	}))
	defer srv.Close()

	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	// The client prefers a BAO_ variable, even an empty one, to its VAULT_ twin.
	for _, v := range []string{"BAO_TOKEN", "BAO_CACERT", "BAO_AGENT_ADDR", "VAULT_AGENT_ADDR", "BAO_ADDR", "SOPS_HC_VAULT_ALLOWLIST"} {
		t.Setenv(v, "")
		os.Unsetenv(v)
	}
	t.Setenv("VAULT_CACERT", ca)
	t.Setenv("VAULT_TOKEN", token)
	t.Setenv("VAULT_ADDR", srv.URL+"/") // the same server, written differently
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	t.Cleanup(func() { hcVaultDecrypt = noVault })
	hcVaultDecrypt = vaultTransitDecrypt
	file := func() []byte {
		return sopsWith(t, "    hc_vault:\n"+vaultEntry(srv.URL, "sops-key", ciphertext), false)
	}

	if got, err := Decrypt(file(), nil); err != nil || got["db_password"] != "hunter2" {
		t.Fatalf("VAULT_TOKEN: %v, %v", got, err)
	}

	t.Setenv("VAULT_TOKEN", "")
	if err := os.WriteFile(filepath.Join(dir, ".vault-token"), []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := Decrypt(file(), nil); err != nil || got["db_password"] != "hunter2" {
		t.Errorf("~/.vault-token: %v, %v", got, err)
	}

	t.Setenv("VAULT_TOKEN", "s.wrong-token")
	_, err := Decrypt(file(), nil)
	want := "hc_vault " + srv.URL + "/v1/transit/keys/sops-key: Vault answered 403: permission denied"
	if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "token") || strings.Contains(err.Error(), "c2VjcmV0") {
		t.Errorf("want %q, got %v", want, err)
	}

	t.Setenv("VAULT_TOKEN", token)
	refused := func(name, want string) {
		t.Helper()
		n := requests
		_, err := Decrypt(file(), nil)
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), token) || requests != n {
			t.Errorf("%s: %v, %d requests", name, err, requests-n)
		}
	}
	t.Setenv("VAULT_ADDR", "https://vault.example:8200")
	refused("another VAULT_ADDR", "isn't the server VAULT_ADDR names, and Conn3x sends your Vault token only there: set VAULT_ADDR to "+srv.URL)
	t.Setenv("VAULT_ADDR", "")
	refused("no VAULT_ADDR", "Conn3x sends your Vault token only to the server VAULT_ADDR names: set VAULT_ADDR to "+srv.URL+", or list it in SOPS_HC_VAULT_ALLOWLIST")

	t.Setenv("VAULT_ADDR", "https://vault.example:8200")
	t.Setenv("SOPS_HC_VAULT_ALLOWLIST", "https://vault.example/, https://other.example")
	refused("not listed", "SOPS_HC_VAULT_ALLOWLIST doesn't allow "+srv.URL)
	for _, list := range []string{"all", "https://other.example," + srv.URL} {
		t.Setenv("SOPS_HC_VAULT_ALLOWLIST", list)
		if _, err := Decrypt(file(), nil); err != nil {
			t.Errorf("SOPS_HC_VAULT_ALLOWLIST=%s: %v", list, err)
		}
	}
}

func TestVaultAllowed(t *testing.T) {
	t.Setenv("BAO_ADDR", "")
	os.Unsetenv("BAO_ADDR")
	t.Setenv("VAULT_ADDR", "https://vault.example:443/")
	for list, ok := range map[string]bool{
		"":                          true,
		"all":                       true,
		"none":                      false,
		"https://vault.example":     true,
		"https://vault.example/":    true,
		"https://vault.example.com": false,
		"https://other, ":           false,
		"https://vault.example,,":   false,
	} {
		t.Setenv("SOPS_HC_VAULT_ALLOWLIST", list)
		if err := vaultAllowed("https://vault.example"); (err == nil) != ok {
			t.Errorf("%q: %v", list, err)
		}
	}
	// Unset, only VAULT_ADDR's (or BAO_ADDR's) scheme and host:port pass.
	t.Setenv("SOPS_HC_VAULT_ALLOWLIST", "")
	for addr, ok := range map[string]bool{
		"https://VAULT.example":        true,
		"https://vault.example:443/v1": true,
		"http://vault.example":         false,
		"https://vault.example:8200":   false,
		"https://vault.example.com":    false,
		"vault.example":                false,
	} {
		if err := vaultAllowed(addr); (err == nil) != ok {
			t.Errorf("VAULT_ADDR set, %q: %v", addr, err)
		}
	}
	t.Setenv("BAO_ADDR", "https://bao.example")
	if vaultAllowed("https://bao.example") != nil || vaultAllowed("https://vault.example") == nil {
		t.Error("BAO_ADDR comes before VAULT_ADDR, as the client reads them")
	}

	t.Setenv("SOPS_HC_VAULT_ALLOWLIST", "https://a/,,https://b/")
	if err := vaultAllowed("https://c"); err == nil || !strings.Contains(err.Error(), "entry 2 is empty") {
		t.Errorf("empty entry: %v", err)
	}
}
