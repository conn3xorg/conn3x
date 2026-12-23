// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestIOSEnable logs in to an IOS XE device as ops, a privilege 1 user,
// and reaches privileged mode through enable with become. The image can't
// be redistributed, so CI has none and this test skips there. Set
// CONN3X_IOS_E2E to host:port of the device's SSH (IOL-XE in Cisco Modeling
// Labs, say), and CONN3X_IOS_KEY to a key ops logs in with. The device
// needs, set up by hand:
//
//	enable secret EnPass1
//	username ops privilege 1 secret 0 <anything>
//	ip ssh pubkey-chain / username ops / key-string <the key's .pub>
//	archive / path unix:conn3x (flash:conn3x on hardware)
//	banner motd #
//	Authorised users only.
//	Enter your password:
//	#
//
// The banner reads like enable's prompt, so the run checks Conn3x waits
// for the real one. The circuit adds an exec banner with a line ending in
// "password:" too, which later logins in the test meet after the motd.
// Keep % lines out of the banner: a device refusing something prints
// those.
// It renames the device to c3x-enable and sets the exec banner, and
// leaves both so.
func TestIOSEnable(t *testing.T) {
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
	vars := struct{ Host, Port, KeyFile, KnownHosts, PasswordFile string }{host, port, key, known, pw}
	w := newWorkdir(t, "iosenable")
	w.writeAs("main.circuit.hcl", vars)
	w.mustConn3x("init", "-no-color")
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
		t.Fatalf("plan after apply:\n%s", out)
	}

	// A wrong password is an error that says so, and never shows the
	// password.
	if err := os.WriteFile(pw, []byte("Wrong-Pass\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, code := w.conn3x("plan", "-refresh=true", "-no-color")
	if code == 0 || !strings.Contains(out, "refused the enable password from become_password_file") || strings.Contains(out, "Wrong-Pass") {
		t.Fatalf("plan with a wrong password exited %d:\n%s", code, out)
	}

	// Without a password file, enable's prompt is an error, not a hang.
	// Refresh logs in with the ssh block in state, which still names the
	// file, so the file gets the right secret back first; and plan only
	// refreshes, so it's apply that logs in with the block without it.
	if err := os.WriteFile(pw, []byte("EnPass1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tf := filepath.Join(w.dir, "main.circuit.hcl")
	src, err := os.ReadFile(tf)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tf, []byte(strings.Replace(string(src), "become_password_file = \""+pw+"\"", "", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	out, code = w.conn3x("apply", "-auto-approve", "-no-color")
	if code == 0 || !strings.Contains(out, "enable needs a password: set become_password_file") || strings.Contains(out, "EnPass1") || strings.Contains(out, "Wrong-Pass") {
		t.Fatalf("apply without a password file exited %d:\n%s", code, out)
	}
}
