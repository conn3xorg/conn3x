// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/opentofu/opentofu/internal/conn3x/modules/ios"
)

// TestIOSUser makes a key-only account and an account with a password on
// an IOS XE device, plans clean, rotates the password, has a view on its
// own login refused, and deletes both accounts. It needs the device
// TestIOSEnable does, with CONN3X_IOS_E2E and CONN3X_IOS_KEY set the same
// way, and skips without them. ops logs in at privilege 1 there and
// reaches 15 through enable, so a step that keeps ops at privilege 1 is
// allowed: become with become_password_file lifts it.
func TestIOSUser(t *testing.T) {
	addr, key := os.Getenv("CONN3X_IOS_E2E"), os.Getenv("CONN3X_IOS_KEY")
	if addr == "" || key == "" {
		t.Skip("set CONN3X_IOS_E2E=host:port and CONN3X_IOS_KEY to run against an IOS XE device")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	known := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(known, []byte(run(t, "ssh-keyscan", "-p", port, "-t", "ed25519,rsa", host)), 0o600); err != nil {
		t.Fatal(err)
	}
	pw := filepath.Join(dir, "enable")
	if err := os.WriteFile(pw, []byte("EnPass1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pub := strings.TrimSpace(run(t, "ssh-keygen", "-y", "-f", key))
	const first, second = "C3x-User-Pass-1st", "C3x-User-Pass-2nd"
	keyHash, err := ios.KeyHash(pub)
	if err != nil {
		t.Fatal(err)
	}
	type vars struct {
		Host, Port, KeyFile, KnownHosts, PasswordFile, PubKey, Password, KeyHash string
		Users, Demote, Case, CaseEntry, CaseKeys, CaseGone                       bool
	}
	v := vars{Host: host, Port: port, KeyFile: key, KnownHosts: known, PasswordFile: pw, PubKey: pub, Password: first, KeyHash: keyHash, Users: true}
	w := newWorkdir(t, "iosuser")
	// Neither password may show in any output or in any file conn3x writes.
	noLeak := func(out string) {
		t.Helper()
		if strings.Contains(out, first) || strings.Contains(out, second) {
			t.Fatalf("a password reached the output:\n%s", out)
		}
		_ = filepath.WalkDir(w.dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || d.Name() == "main.circuit.hcl" {
				return nil
			}
			if b, _ := os.ReadFile(p); strings.Contains(string(b), first) || strings.Contains(string(b), second) {
				t.Errorf("a password reached %s", p)
			}
			return nil
		})
	}
	apply := func() {
		t.Helper()
		w.writeAs("main.circuit.hcl", v)
		noLeak(w.mustConn3x("apply", "-auto-approve", "-no-color"))
		out := w.mustConn3x("plan", "-no-color")
		noLeak(out)
		if !strings.Contains(out, "No changes.") {
			t.Fatalf("plan after apply:\n%s", out)
		}
	}
	w.writeAs("main.circuit.hcl", v)
	w.mustConn3x("init", "-no-color")
	apply()

	// A new password plans a change, and goes in.
	v.Password = second
	w.writeAs("main.circuit.hcl", v)
	if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "password_hmac") {
		t.Fatalf("a new password planned no change:\n%s", out)
	} else {
		noLeak(out)
	}
	apply()

	// A key under a pubkey-chain entry spelled in another case: whether it
	// logs in to the account is recorded, not required. ssh_keys = [] on
	// the account must take it off either way.
	v.Case, v.CaseEntry = true, true
	t.Cleanup(func() {
		// A failure in this phase would leave c3x-case and C3X-CASE on the
		// lab device. A step with state = "absent" removes the account and
		// every spelling's pubkey-chain entry, even when c3x-case never
		// reached state and only ios_config's C3X-CASE line is there.
		if !t.Failed() {
			return
		}
		left := v
		left.Case, left.CaseEntry, left.CaseKeys, left.Demote, left.CaseGone = false, false, false, false, true
		w.writeAs("main.circuit.hcl", left)
		if out, code := w.conn3x("apply", "-auto-approve", "-no-color"); code != 0 {
			t.Logf("cleaning up c3x-case exited %d:\n%s", code, out)
		}
	})
	apply()
	before := sshLogin(t, key, known, host, port, "c3x-case")
	t.Logf("a key under C3X-CASE logs in to c3x-case: %v", before)
	v.CaseEntry, v.CaseKeys = false, true // ios_config forgets; its line stays
	apply()
	if sshLogin(t, key, known, host, port, "c3x-case") {
		t.Errorf("c3x-case still logs in with the key after ssh_keys = [] took C3X-CASE's off")
	}
	v.Case, v.CaseKeys = false, false

	// A view on the login is refused before anything is typed, become or not.
	v.Demote = true
	w.writeAs("main.circuit.hcl", v)
	out, code := w.conn3x("apply", "-auto-approve", "-no-color")
	if code == 0 || !strings.Contains(out, "Conn3x logs in as ops") {
		t.Fatalf("a view on the login exited %d:\n%s", code, out)
	}
	noLeak(out)
	v.Demote = false

	// Removing the steps deletes the accounts, and the plan after is clean.
	v.Users = false
	apply()
}

// sshLogin reports whether user logs in to the device with key.
func sshLogin(t *testing.T, key, known, host, port, user string) bool {
	t.Helper()
	out, err := exec.Command("ssh", "-i", key, "-p", port, "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
		"-o", "UserKnownHostsFile="+known, "-o", "StrictHostKeyChecking=yes", user+"@"+host, "show privilege").CombinedOutput()
	t.Logf("ssh %s@%s: %v\n%s", user, host, err, out)
	return err == nil && strings.Contains(string(out), "privilege level")
}
