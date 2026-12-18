// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ssh

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh/sshtest"
)

const testPassword = "Corr3ct-Horse"

// passwordServer counts what a test server was sent: password method
// tries and keyboard-interactive answers.
type passwordServer struct {
	*sshtest.Server
	passwords, answers atomic.Int64
}

// startPasswordServer starts a server that takes testPassword, by the
// password method when password is set, and by keyboard-interactive with
// prompt (echo as given) when prompt isn't empty. keys keeps key logins too.
func startPasswordServer(t *testing.T, password bool, prompt string, echo, keys bool) *passwordServer {
	t.Helper()
	s := &passwordServer{}
	s.Server = sshtest.StartAuth(t, "127.0.0.1:0", sshtest.NewKeys(t), func(c *gossh.ServerConfig) {
		if !keys {
			c.PublicKeyCallback = nil
		}
		if password {
			c.PasswordCallback = func(_ gossh.ConnMetadata, pw []byte) (*gossh.Permissions, error) {
				s.passwords.Add(1)
				if string(pw) == testPassword {
					return nil, nil
				}
				return nil, errors.New("wrong")
			}
		}
		if prompt != "" {
			c.KeyboardInteractiveCallback = func(_ gossh.ConnMetadata, ask gossh.KeyboardInteractiveChallenge) (*gossh.Permissions, error) {
				// A device that asks again after a wrong password.
				for range 3 {
					a, err := ask("", "", []string{prompt}, []bool{echo})
					if err != nil {
						return nil, err
					}
					s.answers.Add(1)
					if len(a) == 1 && a[0] == testPassword {
						return nil, nil
					}
				}
				return nil, errors.New("wrong")
			}
		}
	})
	return s
}

// passwordFrom returns pw as a Config's Password, counting reads.
func passwordFrom(pw string, reads *atomic.Int64) func() ([]byte, error) {
	return func() ([]byte, error) {
		reads.Add(1)
		return []byte(pw), nil
	}
}

func passwordConfig(t *testing.T, s *sshtest.Server, pw string, reads *atomic.Int64) Config {
	return Config{Host: s.Host, Port: s.Port, User: "test", KnownHostsFile: s.KnownHosts(t), Password: passwordFrom(pw, reads), Timeout: 5 * time.Second}
}

func TestPasswordLogin(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "") // no agent: the password alone
	for _, c := range []struct {
		name     string
		password bool
		prompt   string
	}{
		{"password", true, ""},
		{"keyboard-interactive", false, "Password: "},
		{"keyboard-interactive, sshd's wording", false, "(test@web1) Password: "},
		{"keyboard-interactive, a device's wording", false, "test@10.0.0.1's password:"},
		{"both", true, "Password:"},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := startPasswordServer(t, c.password, c.prompt, false, false)
			var reads atomic.Int64
			cl := dial(t, passwordConfig(t, s.Server, testPassword, &reads))
			if res, err := cl.Run(context.Background(), "echo in", nil); err != nil || strings.TrimSpace(string(res.Stdout)) != "in" {
				t.Fatalf("Run = %q, %v", res.Stdout, err)
			}
			if got := s.passwords.Load() + s.answers.Load(); got != 1 || reads.Load() != 1 {
				t.Fatalf("server got the password %d times, read %d times; want 1 each", got, reads.Load())
			}
		})
	}
	// conn3x run's inventory password comes in the context instead.
	s := startPasswordServer(t, true, "", false, false)
	cfg := passwordConfig(t, s.Server, "", nil)
	cfg.Password = nil
	c, err := Dial(WithPassword(context.Background(), []byte(testPassword)), cfg)
	if err != nil {
		t.Fatalf("with the password in the context: %v", err)
	}
	c.Close()
}

// A key that logs in means the password is never read, let alone sent.
func TestPasswordAfterKeys(t *testing.T) {
	s := startPasswordServer(t, true, "Password:", false, true)
	var reads atomic.Int64
	cfg := passwordConfig(t, s.Server, testPassword, &reads)
	cfg.PrivateKey = s.ClientKey
	dial(t, cfg)
	if reads.Load() != 0 || s.passwords.Load() != 0 || s.answers.Load() != 0 {
		t.Fatalf("with a working key: read %d, sent %d, answered %d; want none", reads.Load(), s.passwords.Load(), s.answers.Load())
	}
}

// Prompts that aren't a plain password prompt get no answer: the login
// stops with an error that says why, and the password isn't even read.
func TestPasswordPromptsRefused(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	for _, c := range []struct {
		prompt string
		echo   bool
		want   string
	}{
		{"Password: ", true, "echo on"},
		{"Username: ", true, "echo on"},
		{"Verification code: ", false, "isn't a password prompt"},
		{"Enter PASSCODE: ", false, "isn't a password prompt"},
		{"One-time password (OTP): ", false, "isn't a password prompt"},
		{"Password + token: ", false, "isn't a password prompt"},
		{"New password: ", false, "isn't a password prompt"},
		{"Duo two-factor login", false, "isn't a password prompt"},
		{"Enter response: ", false, "isn't a password prompt"},
	} {
		t.Run(c.prompt, func(t *testing.T) {
			s := startPasswordServer(t, false, c.prompt, c.echo, false)
			var reads atomic.Int64
			_, err := DialWait(context.Background(), passwordConfig(t, s.Server, testPassword, &reads), 5*time.Second)
			if err == nil || !strings.Contains(err.Error(), c.want) || errors.Is(err, ErrPasswordRefused) {
				t.Fatalf("err = %v, want it to say %q", err, c.want)
			}
			if reads.Load() != 0 || s.answers.Load() != 0 || s.Accepts() != 1 {
				t.Fatalf("read %d, answered %d, connected %d times; want 0, 0, 1", reads.Load(), s.answers.Load(), s.Accepts())
			}
		})
	}
	// Two questions in one round, as password-plus-code logins ask.
	s := sshtest.StartAuth(t, "127.0.0.1:0", sshtest.NewKeys(t), func(c *gossh.ServerConfig) {
		c.PublicKeyCallback = nil
		c.KeyboardInteractiveCallback = func(_ gossh.ConnMetadata, ask gossh.KeyboardInteractiveChallenge) (*gossh.Permissions, error) {
			_, err := ask("", "", []string{"Password:", "Password:"}, []bool{false, false})
			return nil, err
		}
	})
	var reads atomic.Int64
	if _, err := Dial(context.Background(), passwordConfig(t, s, testPassword, &reads)); err == nil || !strings.Contains(err.Error(), "2 questions") || reads.Load() != 0 {
		t.Fatalf("two questions: %v, read %d times", err, reads.Load())
	}
}

// A wrong password is sent once, by whichever method comes first, and the
// login fails with an error that says so. Neither DialWait nor a later dial
// sends it again; another password still gets its one try.
func TestWrongPasswordSentOnce(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	for _, c := range []struct {
		name     string
		password bool
		prompt   string
	}{
		{"password", true, ""},
		{"keyboard-interactive", false, "Password:"},
		{"both", true, "Password:"},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := startPasswordServer(t, c.password, c.prompt, false, false)
			sent := func() int64 { return s.passwords.Load() + s.answers.Load() }
			var reads atomic.Int64
			cfg := passwordConfig(t, s.Server, "wrong-"+c.name, &reads)
			_, err := DialWait(context.Background(), cfg, 5*time.Second)
			if !errors.Is(err, ErrPasswordRefused) || !strings.Contains(err.Error(), "sent once") || sent() != 1 || s.Accepts() != 1 {
				t.Fatalf("err = %v; sent %d times over %d connections, want once", err, sent(), s.Accepts())
			}
			if strings.Contains(err.Error(), "wrong-") {
				t.Fatalf("the error holds the password: %v", err)
			}
			_, err = Dial(context.Background(), cfg)
			if !errors.Is(err, ErrPasswordRefused) || !strings.Contains(err.Error(), "won't send it again") || sent() != 1 {
				t.Fatalf("again: err = %v; sent %d times", err, sent())
			}
			dial(t, passwordConfig(t, s.Server, testPassword, &reads))
			if sent() != 2 {
				t.Fatalf("the right password: sent %d times in all, want 2", sent())
			}
		})
	}
}

// A login that times out after the password went is not tried again, as
// a slow TACACS+ server's would otherwise be: the try may have counted.
func TestPasswordNotRetriedAfterTimeout(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	var sent atomic.Int64
	s := sshtest.StartAuth(t, "127.0.0.1:0", sshtest.NewKeys(t), func(c *gossh.ServerConfig) {
		c.PublicKeyCallback = nil
		c.PasswordCallback = func(gossh.ConnMetadata, []byte) (*gossh.Permissions, error) {
			sent.Add(1)
			time.Sleep(time.Second)
			return nil, errors.New("too late")
		}
	})
	var reads atomic.Int64
	cfg := passwordConfig(t, s, "slow-"+t.Name(), &reads)
	cfg.Timeout = 300 * time.Millisecond
	if _, err := DialWait(context.Background(), cfg, 5*time.Second); !errors.Is(err, ErrPasswordRefused) || sent.Load() != 1 || s.Accepts() != 1 {
		t.Fatalf("err = %v; sent %d times over %d connections, want once", err, sent.Load(), s.Accepts())
	}
}

// The host key is checked before any login method, so a host Conn3x can't
// verify never sees the password, which isn't even read.
func TestPasswordNotSentToUnverifiedHost(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	s := startPasswordServer(t, true, "Password:", false, false)
	other := sshtest.New(t) // known_hosts records another host at this address
	var reads atomic.Int64
	cfg := passwordConfig(t, s.Server, testPassword, &reads)
	cfg.KnownHostsFile = knownHostsFor(t)
	cfg.HostKey = string(gossh.MarshalAuthorizedKey(other.HostKey))
	if _, err := Dial(context.Background(), cfg); !errors.Is(err, ErrHostKey) {
		t.Fatalf("a pinned key that doesn't match: %v", err)
	}
	cfg.HostKey = ""
	if _, err := Dial(context.Background(), cfg); !errors.Is(err, ErrHostKey) {
		t.Fatalf("a host known_hosts doesn't have: %v", err)
	}
	if reads.Load() != 0 || s.passwords.Load() != 0 || s.answers.Load() != 0 {
		t.Fatalf("read %d, sent %d, answered %d; want none", reads.Load(), s.passwords.Load(), s.answers.Load())
	}
}

// Through a jump host, only the target gets the password; the jump host
// logs in with a key, and without one the dial fails before the target.
func TestPasswordThroughJumpHost(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	target := startPasswordServer(t, true, "", false, false)
	jump := startPasswordServer(t, true, "Password:", false, true)
	var reads atomic.Int64
	cfg := passwordConfig(t, target.Server, testPassword, &reads)
	cfg.KnownHostsFile = knownHostsFor(t, target.Server, jump.Server)
	cfg.Jumps = []Jump{{Host: jump.Host, Port: jump.Port, User: "test", PrivateKey: jump.ClientKey}}
	c := dial(t, cfg)
	if res, err := c.Run(context.Background(), "echo far", nil); err != nil || strings.TrimSpace(string(res.Stdout)) != "far" {
		t.Fatalf("Run = %q, %v", res.Stdout, err)
	}
	if target.passwords.Load() != 1 || jump.passwords.Load() != 0 || jump.answers.Load() != 0 || jump.Forwards() != 1 {
		t.Fatalf("target got the password %d times, the jump host %d; want 1 and 0", target.passwords.Load(), jump.passwords.Load()+jump.answers.Load())
	}
	for name, key := range map[string][]byte{"no key": nil, "a key it refuses": sshtest.NewKeys(t).ClientKey} {
		cfg.Jumps[0].PrivateKey = key
		if _, err := Dial(context.Background(), cfg); err == nil || jump.passwords.Load()+jump.answers.Load() != 0 || target.passwords.Load() != 1 {
			t.Fatalf("a jump host with %s: %v; jump host got the password %d times", name, err, jump.passwords.Load()+jump.answers.Load())
		}
	}
}
