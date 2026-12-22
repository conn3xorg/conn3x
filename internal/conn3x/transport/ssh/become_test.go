// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ssh

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh/sshtest"
)

func becomeServer(t *testing.T, mode string) (*sshtest.Server, Config) {
	t.Helper()
	s := sshtest.New(t)
	s.FakeSudo(t, mode)
	return s, testConfig(t, s)
}

func TestBecomeWithoutPassword(t *testing.T) {
	_, cfg := becomeServer(t, "nopasswd")
	b := &Become{Client: dial(t, cfg)}
	res, err := b.Run(context.Background(), `printf '%s:' "$SUDO_USER"; cat`, []byte("payload\nline2"))
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Stdout) != "fake:payload\nline2" || res.ExitCode != 0 {
		t.Fatalf("got %q exit %d (stderr %q)", res.Stdout, res.ExitCode, res.Stderr)
	}
}

func TestBecomeWithPasswordKeepsStdinIntact(t *testing.T) {
	_, cfg := becomeServer(t, "password:s3cret")
	b := &Become{Client: dial(t, cfg), Password: []byte("s3cret")}
	for i := 0; i < 2; i++ {
		res, err := b.Run(context.Background(), `printf '%s:' "$SUDO_USER"; cat`, []byte("content without newline"))
		if err != nil {
			t.Fatal(err)
		}
		if string(res.Stdout) != "fake:content without newline" {
			t.Fatalf("run %d: got %q (stderr %q)", i, res.Stdout, res.Stderr)
		}
	}
}

// sudo without secure_path keeps the login user's PATH. A program they put
// first on it must not run as root in place of the real one, with or
// without a password.
func TestBecomeSetsRootPath(t *testing.T) {
	for _, mode := range []string{"nopasswd", "password:s3cret"} {
		s, cfg := becomeServer(t, mode)
		planted := t.TempDir()
		for _, name := range []string{"id", "sed", "env", "sh"} {
			if err := os.WriteFile(filepath.Join(planted, name), []byte("#!/bin/sh\necho planted\n"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		// The last PATH in Env wins; keep the fake sudo's directory on it.
		for _, kv := range s.Env {
			if p, ok := strings.CutPrefix(kv, "PATH="); ok {
				s.Env = append(s.Env, "PATH="+planted+":"+p)
			}
		}
		b := &Become{Client: dial(t, cfg), Password: []byte("s3cret")}
		res, err := b.Run(context.Background(), `printf '%s\n' "$PATH"; id -u; echo x | sed s/x/y/; env echo e; sh -c 'echo z'`, nil)
		if err != nil {
			t.Fatal(err)
		}
		want := RootPath + "\n" + strconv.Itoa(os.Getuid()) + "\ny\ne\nz\n"
		if string(res.Stdout) != want {
			t.Errorf("%s: got %q, want %q (stderr %q)", mode, res.Stdout, want, res.Stderr)
		}
	}
}

// With a password, sudo runs an outer shell that prints the start marker
// before the command's own shell; it sets RootPath first too.
func TestBecomePromptedOuterShellSetsRootPath(t *testing.T) {
	s, cfg := becomeServer(t, "password:s3cret")
	b := &Become{Client: dial(t, cfg), Password: []byte("s3cret")}
	if _, err := b.Run(context.Background(), "true", nil); err != nil {
		t.Fatal(err)
	}
	want := " -- /bin/sh -c '" + RootPrelude + "printf %s "
	for _, c := range s.Commands() {
		if strings.Contains(c, "exec sudo -k -S ") {
			if !strings.Contains(c, want) {
				t.Fatalf("prompted sudo ran %q, want it to start with %q", c, want)
			}
			return
		}
	}
	t.Fatal("no prompted sudo ran")
}

func TestBecomeNeedsPasswordButNoneGiven(t *testing.T) {
	_, cfg := becomeServer(t, "password:s3cret")
	b := &Become{Client: dial(t, cfg)}
	_, err := b.Run(context.Background(), "true", nil)
	if err == nil || !strings.Contains(err.Error(), "become_password_file") {
		t.Fatalf("err = %v, want a hint about become_password_file", err)
	}
}

func TestBecomeWrongPassword(t *testing.T) {
	_, cfg := becomeServer(t, "password:s3cret")
	b := &Become{Client: dial(t, cfg), Password: []byte("nope")}
	_, err := b.Run(context.Background(), "true", nil)
	if err == nil || !strings.Contains(err.Error(), "incorrect") {
		t.Fatalf("err = %v, want an incorrect password error", err)
	}
}

func TestBecomeRequireTTY(t *testing.T) {
	_, cfg := becomeServer(t, "requiretty")
	b := &Become{Client: dial(t, cfg)}
	_, err := b.Run(context.Background(), "true", nil)
	if err == nil || !strings.Contains(err.Error(), "requiretty") {
		t.Fatalf("err = %v, want a requiretty explanation", err)
	}
}

func TestBecomeCommandFailureIsAResult(t *testing.T) {
	_, cfg := becomeServer(t, "nopasswd")
	b := &Become{Client: dial(t, cfg)}
	res, err := b.Run(context.Background(), "echo nope >&2; exit 4", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 4 || !strings.Contains(string(res.Stderr), "nope") {
		t.Fatalf("got exit %d stderr %q", res.ExitCode, res.Stderr)
	}
}

func TestBecomeWrongPasswordNeverSeesCommandInput(t *testing.T) {
	s, cfg := becomeServer(t, "password:s3cret")
	// Record every line the fake sudo is handed as a password.
	log := s.Dir + "/attempts"
	s.Env = append(s.Env, "FAKE_SUDO_LOG="+log)
	b := &Become{Client: dial(t, cfg), Password: []byte("nope")}
	if _, err := b.Run(context.Background(), "cat > /dev/null", []byte("secret file content\n")); err == nil {
		t.Fatal("run with a wrong password succeeded")
	}
	if data, _ := os.ReadFile(log); strings.Contains(string(data), "secret file content") {
		t.Fatalf("command input reached sudo as a password attempt: %q", data)
	}
}

// Cached sudo credentials, shared across sessions as with
// timestamp_type=global, can't turn the password line into command input.
// The probe's "sudo -v" caches them, and a sudo that didn't prompt would
// hand the password to the command, writing it into a file step's file.
func TestBecomeCachedCredentialsKeepStdinIntact(t *testing.T) {
	s, cfg := becomeServer(t, "password:s3cret")
	s.Env = append(s.Env, "FAKE_SUDO_CACHE="+s.Dir+"/timestamp")
	b := &Become{Client: dial(t, cfg), Password: []byte("s3cret")}
	for i := 0; i < 2; i++ {
		res, err := b.Run(context.Background(), "cat", []byte("file content"))
		if err != nil {
			t.Fatal(err)
		}
		if string(res.Stdout) != "file content" {
			t.Fatalf("run %d: command read %q (stderr %q)", i, res.Stdout, res.Stderr)
		}
	}
}

// A probe cut short by its context is tried again by the next Run rather
// than failing every Run after it.
func TestBecomeProbeRetriesAfterCancel(t *testing.T) {
	_, cfg := becomeServer(t, "nopasswd")
	b := &Become{Client: dial(t, cfg)}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := b.Run(ctx, "true", nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled Run = %v, want context.Canceled", err)
	}
	if _, err := b.Run(context.Background(), "true", nil); err != nil {
		t.Fatalf("Run after a cancelled probe = %v", err)
	}
}

// A sudoers rule can ask for a password in general and still let the
// command Run sends start without one. sudo then never reads the password,
// and it must not become the first line of the command's input, which for
// a file step is the first line of the file.
func TestBecomePasswordIsOnlySentToAPrompt(t *testing.T) {
	s, cfg := becomeServer(t, "password:s3cret")
	s.Env = append(s.Env, "FAKE_SUDO_NOPASSWD_RUN=1")
	b := &Become{Client: dial(t, cfg), Password: []byte("s3cret")}
	res, err := b.Run(context.Background(), "cat; echo warned >&2", []byte("file content"))
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Stdout) != "file content" || string(res.Stderr) != "warned\n" {
		t.Fatalf("command read %q, stderr %q", res.Stdout, res.Stderr)
	}
}

// The prompt can arrive in pieces; the password waits for all of it.
func TestBecomeWaitsForTheWholePrompt(t *testing.T) {
	s, cfg := becomeServer(t, "password:s3cret")
	s.Env = append(s.Env, "FAKE_SUDO_SPLIT=1")
	b := &Become{Client: dial(t, cfg), Password: []byte("s3cret")}
	res, err := b.Run(context.Background(), "cat", []byte("file content"))
	if err != nil || string(res.Stdout) != "file content" || len(res.Stderr) != 0 {
		t.Fatalf("got %q, stderr %q, err %v", res.Stdout, res.Stderr, err)
	}
}

// Checking a password must not leave credentials cached for the login
// user's other sessions, which "sudo -v" did on hosts that share them.
func TestBecomeLeavesNoCachedCredentials(t *testing.T) {
	s, cfg := becomeServer(t, "password:s3cret")
	cache := s.Dir + "/timestamp"
	s.Env = append(s.Env, "FAKE_SUDO_CACHE="+cache)
	b := &Become{Client: dial(t, cfg), Password: []byte("s3cret")}
	if _, err := b.Run(context.Background(), "true", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cache); err == nil {
		t.Fatal("sudo credentials were cached")
	}
}

// A command run with a sudo password is held to MaxOutput like any other.
func TestBecomeWithPasswordStopsAtTheOutputLimit(t *testing.T) {
	saved := MaxOutput
	MaxOutput = 64 << 10
	defer func() { MaxOutput = saved }()
	_, cfg := becomeServer(t, "password:s3cret")
	b := &Become{Client: dial(t, cfg), Password: []byte("s3cret")}
	if _, err := b.Run(context.Background(), "head -c 4194304 /dev/zero", nil); err == nil || !strings.Contains(err.Error(), "printed more than") {
		t.Fatalf("a flood of output: err = %v, want the limit named", err)
	}
	res, err := b.Run(context.Background(), "head -c 65536 /dev/zero", nil)
	if err != nil || len(res.Stdout) != MaxOutput {
		t.Fatalf("output at the limit: %d bytes, err = %v", len(res.Stdout), err)
	}
}

// conn3x run has no ssh block, so sudo's password errors name its flag as
// well as the circuit setting.
func TestSudoFailureNamesTheFlag(t *testing.T) {
	for stderr, want := range map[string][]string{
		"sudo: a password is required":       {"set become_password_file in the ssh block", "pass -become-password-file to conn3x run"},
		"sudo: 1 incorrect password attempt": {"become_password_file or -become-password-file", "incorrect password"},
	} {
		err := SudoFailure([]byte(stderr), "web1:22")
		if !errors.Is(err, ErrBecome) {
			t.Fatalf("%q: err = %v, want ErrBecome", stderr, err)
		}
		for _, w := range want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%q: err = %v, want it to say %q", stderr, err, w)
			}
		}
	}
}

func doasServer(t *testing.T, mode string) (*sshtest.Server, Config, string) {
	t.Helper()
	s := sshtest.New(t)
	s.FakeDoas(t, mode)
	log := s.Dir + "/doas-commands"
	s.Env = append(s.Env, "FAKE_DOAS_LOG="+log)
	return s, testConfig(t, s), log
}

func TestBecomeDoas(t *testing.T) {
	_, cfg, log := doasServer(t, "nopass")
	b := &Become{Client: dial(t, cfg), Method: "doas"}
	res, err := b.Run(context.Background(), `printf '%s:' "$DOAS_USER"; cat; exit 3`, []byte("payload\nline2"))
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Stdout) != "fake:payload\nline2" || res.ExitCode != 3 {
		t.Fatalf("got %q exit %d (stderr %q)", res.Stdout, res.ExitCode, res.Stderr)
	}
	data, _ := os.ReadFile(log)
	want := "-n -- /bin/sh -c true\n" +
		"-n -- /bin/sh -c " + RootPrelude + Prelude + `printf '%s:' "$DOAS_USER"; cat; exit 3` + "\n"
	if string(data) != want {
		t.Fatalf("doas ran\n%s\nwant\n%s", data, want)
	}
}

func TestBecomeDoasRefusals(t *testing.T) {
	for mode, want := range map[string]string{
		"password": "permit nopass <user> as root",
		"deny":     "no rule that lets the login user",
	} {
		_, cfg, _ := doasServer(t, mode)
		_, err := (&Become{Client: dial(t, cfg), Method: "doas"}).Run(context.Background(), "true", nil)
		if !errors.Is(err, ErrBecome) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want ErrBecome saying %q", mode, err, want)
		}
	}
}

// doas reads a password only from a terminal, so one is never sent.
func TestBecomeDoasRefusesAPassword(t *testing.T) {
	_, cfg, log := doasServer(t, "nopass")
	_, err := (&Become{Client: dial(t, cfg), Method: "doas", Password: []byte("s3cret")}).Run(context.Background(), "true", nil)
	if !errors.Is(err, ErrBecome) || !strings.Contains(err.Error(), "remove become_password_file") {
		t.Fatalf("err = %v, want ErrBecome refusing the password", err)
	}
	if _, err := os.Stat(log); err == nil {
		t.Fatal("doas ran with a password set")
	}
}

func TestBecomeUnknownMethod(t *testing.T) {
	_, cfg := becomeServer(t, "nopasswd")
	_, err := (&Become{Client: dial(t, cfg), Method: "su"}).Run(context.Background(), "true", nil)
	if !errors.Is(err, ErrBecome) || !strings.Contains(err.Error(), "use sudo or doas") {
		t.Fatalf("err = %v", err)
	}
}
