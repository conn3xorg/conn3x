// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ssh

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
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
		if reads != nil {
			reads.Add(1)
		}
		return []byte(pw), nil
	}
}

func passwordConfig(t *testing.T, s *sshtest.Server, pw string, reads *atomic.Int64) Config {
	return Config{Host: s.Host, Port: s.Port, User: "test", KnownHostsFile: s.KnownHosts(t), Password: passwordFrom(pw, reads), Timeout: 5 * time.Second}
}

func TestPasswordLogin(t *testing.T) {
	resetLogins(t)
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
	resetLogins(t)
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
	resetLogins(t)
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
	if _, err := Dial(context.Background(), passwordConfig(t, s, testPassword, &reads)); err == nil || !strings.Contains(err.Error(), `2 questions at once, "Password:", "Password:"`) || reads.Load() != 0 {
		t.Fatalf("two questions: %v, read %d times", err, reads.Load())
	}
}

// A wrong password is sent once, by whichever method comes first, and the
// login fails with an error that says so. Neither DialWait nor a later dial
// sends it again; another password still gets its one try.
func TestWrongPasswordSentOnce(t *testing.T) {
	resetLogins(t)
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
			start := time.Now()
			_, err := DialWait(context.Background(), cfg, 5*time.Second)
			// A second prompt on the same connection is refused at once,
			// not left to wait on this login's own answer.
			if took := time.Since(start); took > 2*time.Second {
				t.Fatalf("the refusal took %s", took)
			}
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

// A prompt Conn3x refuses after the password went still counts the
// password as refused: no later dial sends it again, and the error says
// it was sent and names the prompt. Both ways a server can get there.
func TestPasswordRefusedThenPrompt(t *testing.T) {
	resetLogins(t)
	t.Setenv("SSH_AUTH_SOCK", "")
	for _, c := range []struct {
		name     string
		password bool // the password method first, then a code
	}{{"password, then a code", true}, {"a password prompt, then a code", false}} {
		t.Run(c.name, func(t *testing.T) {
			var sent atomic.Int64
			s := sshtest.StartAuth(t, "127.0.0.1:0", sshtest.NewKeys(t), func(sc *gossh.ServerConfig) {
				sc.PublicKeyCallback = nil
				if c.password {
					sc.PasswordCallback = func(gossh.ConnMetadata, []byte) (*gossh.Permissions, error) {
						sent.Add(1)
						return nil, errors.New("wrong")
					}
				}
				sc.KeyboardInteractiveCallback = func(_ gossh.ConnMetadata, ask gossh.KeyboardInteractiveChallenge) (*gossh.Permissions, error) {
					if !c.password {
						if a, err := ask("", "", []string{"Password: "}, []bool{false}); err != nil {
							return nil, err
						} else if len(a) == 1 && a[0] != "" {
							sent.Add(1)
						}
					}
					if _, err := ask("", "", []string{"Verification code: "}, []bool{false}); err != nil {
						return nil, err
					}
					return nil, errors.New("wrong")
				}
			})
			var reads atomic.Int64
			cfg := passwordConfig(t, s, "then-a-code", &reads)
			cfg.User = "code-" + strings.Fields(c.name)[0]
			for i := range 4 {
				_, err := Dial(context.Background(), cfg)
				if !errors.Is(err, ErrPasswordRefused) || retryable(err) {
					t.Fatalf("dial %d: %v", i, err)
				}
				if i == 0 && (!strings.Contains(err.Error(), "sent once and refused") || !strings.Contains(err.Error(), `"Verification code: "`)) {
					t.Fatalf("the first error doesn't say the password went and name the prompt: %v", err)
				}
			}
			if sent.Load() != 1 {
				t.Fatalf("the password went %d times over 4 dials, want 1", sent.Load())
			}
		})
	}
}

// One account with one password behind many hosts, as TACACS+ and RADIUS
// put it, gets one try per run: while the first login with it is in
// flight the rest wait, a refusal stops them all without sending, and
// once it's accepted they go on together.
func TestPasswordOneTryPerAccount(t *testing.T) {
	resetLogins(t)
	t.Setenv("SSH_AUTH_SOCK", "")
	var servers []*passwordServer
	for range 20 {
		servers = append(servers, startPasswordServer(t, true, "", false, false))
	}
	sent := func() (n int64) {
		for _, s := range servers {
			n += s.passwords.Load()
		}
		return n
	}
	dialAll := func(pw string) []error {
		errs := make([]error, len(servers))
		var wg sync.WaitGroup
		for i, s := range servers {
			cfg := passwordConfig(t, s.Server, pw, nil)
			cfg.User = "fleet"
			wg.Add(1)
			go func() {
				defer wg.Done()
				c, err := Dial(context.Background(), cfg)
				if err == nil {
					c.Close()
				}
				errs[i] = err
			}()
		}
		wg.Wait()
		return errs
	}
	for i, err := range dialAll("wrong-for-the-fleet") {
		if !errors.Is(err, ErrPasswordRefused) {
			t.Fatalf("host %d with a wrong password: %v", i, err)
		}
	}
	if sent() != 1 {
		t.Fatalf("a wrong password went %d times to 20 hosts on one account, want 1", sent())
	}
	for i, err := range dialAll(testPassword) {
		if err != nil {
			t.Fatalf("host %d with the right password: %v", i, err)
		}
	}
	if sent() != 21 {
		t.Fatalf("sent %d times in all, want 21", sent())
	}
	// A host that refuses a password other hosts took isn't sent it again.
	var refused atomic.Int64
	s := sshtest.StartAuth(t, "127.0.0.1:0", sshtest.NewKeys(t), func(c *gossh.ServerConfig) {
		c.PublicKeyCallback = nil
		c.PasswordCallback = func(gossh.ConnMetadata, []byte) (*gossh.Permissions, error) {
			refused.Add(1)
			return nil, errors.New("no such local user")
		}
	})
	cfg := passwordConfig(t, s, testPassword, nil)
	cfg.User = "fleet"
	for range 3 {
		if _, err := Dial(context.Background(), cfg); !errors.Is(err, ErrPasswordRefused) {
			t.Fatalf("a host that refuses it: %v", err)
		}
	}
	if refused.Load() != 1 {
		t.Fatalf("a host that refused it got it %d times, want 1", refused.Load())
	}
}

// sshd closes the connection without a failure answer when it takes a
// password and the account is refused next, while /run/nologin exists
// during boot and shutdown. That isn't a refusal: on a first contact or
// after the host took the password, a later dial sends it again, as a
// reboot step's polling needs.
func TestPasswordClosedAfterSendIsNoRefusal(t *testing.T) {
	resetLogins(t)
	t.Setenv("SSH_AUTH_SOCK", "")
	var srv atomic.Pointer[sshtest.Server]
	var nologin, wrongNow atomic.Bool
	var sent atomic.Int64
	s := sshtest.StartAuth(t, "127.0.0.1:0", sshtest.NewKeys(t), func(c *gossh.ServerConfig) {
		c.PublicKeyCallback = nil
		c.PasswordCallback = func(m gossh.ConnMetadata, pw []byte) (*gossh.Permissions, error) {
			sent.Add(1)
			if nologin.Load() {
				srv.Load().Drop(m.RemoteAddr())
				return nil, errors.New("closed")
			}
			if string(pw) == testPassword && !wrongNow.Load() {
				return nil, nil
			}
			return nil, errors.New("wrong")
		}
	})
	srv.Store(s)
	cfg := passwordConfig(t, s, testPassword, nil)
	cfg.User = "booting"
	try := func(step string, closed bool) {
		t.Helper()
		nologin.Store(closed)
		c, err := DialWait(context.Background(), cfg, 3*time.Second)
		switch {
		case closed && (err == nil || errors.Is(err, ErrPasswordRefused) || !strings.Contains(err.Error(), "starting up or shutting down")):
			t.Fatalf("%s: %v, want a close that isn't a refusal", step, err)
		case !closed && err != nil:
			t.Fatalf("%s: %v", step, err)
		case err == nil:
			c.Close()
		}
	}
	try("first contact while booting", true)
	try("booted", false)
	try("shutting down", true)
	try("back up", false)
	// A PAM stack with pam_nologin under auth, as Ubuntu's, answers that
	// the right password is wrong. Having taken it, the host isn't
	// believed.
	wrongNow.Store(true)
	if _, err := Dial(context.Background(), cfg); err == nil || errors.Is(err, ErrPasswordRefused) || !strings.Contains(err.Error(), "accepted it earlier in this run") {
		t.Fatalf("answered wrong after taking it: %v", err)
	}
	wrongNow.Store(false)
	try("up again", false)
	if sent.Load() != 6 {
		t.Fatalf("sent %d times over 6 dials, want 6: one each, no retries within a dial", sent.Load())
	}
}

// A host that takes the password and then wants a second factor, as
// AuthenticationMethods password,keyboard-interactive asks, took a right
// password: that isn't a refusal, though Conn3x can't give the factor.
func TestPasswordThenSecondFactor(t *testing.T) {
	resetLogins(t)
	t.Setenv("SSH_AUTH_SOCK", "")
	var sent atomic.Int64
	s := sshtest.StartAuth(t, "127.0.0.1:0", sshtest.NewKeys(t), func(c *gossh.ServerConfig) {
		c.PublicKeyCallback = nil
		c.PasswordCallback = func(gossh.ConnMetadata, []byte) (*gossh.Permissions, error) {
			sent.Add(1)
			return nil, &gossh.PartialSuccessError{Next: gossh.ServerAuthCallbacks{
				KeyboardInteractiveCallback: func(_ gossh.ConnMetadata, ask gossh.KeyboardInteractiveChallenge) (*gossh.Permissions, error) {
					_, err := ask("", "", []string{"Verification code: "}, []bool{false})
					if err == nil {
						err = errors.New("wrong")
					}
					return nil, err
				},
			}}
		}
	})
	cfg := passwordConfig(t, s, testPassword, nil)
	cfg.User = "twofactor"
	for i := range 2 {
		if _, err := Dial(context.Background(), cfg); err == nil || errors.Is(err, ErrPasswordRefused) || !strings.Contains(err.Error(), "Verification code") {
			t.Fatalf("dial %d: %v", i, err)
		}
	}
	if sent.Load() != 2 {
		t.Fatalf("sent %d times, want 2", sent.Load())
	}
}

// Until a host accepts a password, the first refusal stops every other
// host, and says what to do when hosts don't share one password.
func TestPasswordRefusedForEveryHost(t *testing.T) {
	resetLogins(t)
	t.Setenv("SSH_AUTH_SOCK", "")
	a := startPasswordServer(t, true, "", false, false)
	b := startPasswordServer(t, true, "", false, false)
	cfg := func(s *passwordServer) Config {
		c := passwordConfig(t, s.Server, "a-local-password", nil)
		c.User = "localadmin"
		return c
	}
	if _, err := Dial(context.Background(), cfg(a)); !errors.Is(err, ErrPasswordRefused) || !strings.Contains(err.Error(), "to this host or any other") {
		t.Fatalf("the first host: %v", err)
	}
	_, err := Dial(context.Background(), cfg(b))
	if !errors.Is(err, ErrPasswordRefused) || !strings.Contains(err.Error(), "no host has accepted it") || !strings.Contains(err.Error(), "its own password_file") || b.passwords.Load() != 0 {
		t.Fatalf("the second host: %v; sent %d times", err, b.passwords.Load())
	}
}

// sshd at MaxAuthTries disconnects in place of the failure answer, which
// is still the host saying the password was wrong.
func TestPasswordRefusedAtMaxAuthTries(t *testing.T) {
	resetLogins(t)
	t.Setenv("SSH_AUTH_SOCK", "")
	s := sshtest.StartAuth(t, "127.0.0.1:0", sshtest.NewKeys(t), func(c *gossh.ServerConfig) {
		c.PublicKeyCallback = nil
		c.MaxAuthTries = 1
		c.PasswordCallback = func(gossh.ConnMetadata, []byte) (*gossh.Permissions, error) { return nil, errors.New("wrong") }
	})
	cfg := passwordConfig(t, s, "wrong-at-max", nil)
	cfg.User = "maxtries"
	if _, err := Dial(context.Background(), cfg); !errors.Is(err, ErrPasswordRefused) || !strings.Contains(err.Error(), "too many authentication failures") {
		t.Fatalf("err = %v", err)
	}
}

// The second-factor words are looked for in the prompt, not in the user
// or host name sshd or a device puts in front of it.
func TestPasswordPromptNames(t *testing.T) {
	resetLogins(t)
	t.Setenv("SSH_AUTH_SOCK", "")
	for _, prompt := range []string{"admin@code-01's password:", "pin@sw1's password: ", "(token@otp-gw) Password: "} {
		s := startPasswordServer(t, false, prompt, false, false)
		c, err := Dial(context.Background(), passwordConfig(t, s.Server, testPassword, nil))
		if err != nil {
			t.Fatalf("%q: %v", prompt, err)
		}
		c.Close()
	}
	for _, prompt := range []string{"admin@sw1's verification code:", "(admin@sw1) Passcode:"} {
		s := startPasswordServer(t, false, prompt, false, false)
		if _, err := Dial(context.Background(), passwordConfig(t, s.Server, testPassword, nil)); err == nil || !strings.Contains(err.Error(), "isn't a password prompt") {
			t.Fatalf("%q: %v", prompt, err)
		}
	}
}

// A login that times out after the password went is not tried again in
// that DialWait, as a slow TACACS+ server's would otherwise be: the try
// may have counted. Nor is it a refusal: nothing said the password was
// wrong.
func TestPasswordNotRetriedAfterTimeout(t *testing.T) {
	resetLogins(t)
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
	_, err := DialWait(context.Background(), cfg, 5*time.Second)
	if errors.Is(err, ErrPasswordRefused) || !strings.Contains(err.Error(), "without saying whether it was right") || sent.Load() != 1 || s.Accepts() != 1 {
		t.Fatalf("err = %v; sent %d times over %d connections, want once", err, sent.Load(), s.Accepts())
	}
}

// The host key is checked before any login method, so a host Conn3x can't
// verify never sees the password, which isn't even read.
func TestPasswordNotSentToUnverifiedHost(t *testing.T) {
	resetLogins(t)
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
	resetLogins(t)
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

// funcServer is a test server whose password callback answers with
// onPw's error, counting each password it gets; kbd, when set, answers
// keyboard-interactive.
type funcServer struct {
	*sshtest.Server
	sent atomic.Int64
}

func startFuncServer(t *testing.T, onPw func(s *funcServer, m gossh.ConnMetadata) error, kbd func(gossh.KeyboardInteractiveChallenge) error) *funcServer {
	t.Helper()
	f := &funcServer{}
	ready := make(chan struct{})
	f.Server = sshtest.StartAuth(t, "127.0.0.1:0", sshtest.NewKeys(t), func(c *gossh.ServerConfig) {
		c.PublicKeyCallback = nil
		if onPw != nil {
			c.PasswordCallback = func(m gossh.ConnMetadata, _ []byte) (*gossh.Permissions, error) {
				<-ready
				f.sent.Add(1)
				return nil, onPw(f, m)
			}
		}
		if kbd != nil {
			c.KeyboardInteractiveCallback = func(_ gossh.ConnMetadata, ask gossh.KeyboardInteractiveChallenge) (*gossh.Permissions, error) {
				<-ready
				err := kbd(ask)
				if err == nil {
					f.sent.Add(1)
				}
				return nil, err
			}
		}
	})
	close(ready)
	return f
}

func wrongPassword(*funcServer, gossh.ConnMetadata) error { return errors.New("wrong") }
func rightPassword(*funcServer, gossh.ConnMetadata) error { return nil }
func hangUp(s *funcServer, m gossh.ConnMetadata) error {
	s.Drop(m.RemoteAddr())
	return errors.New("closed")
}

func userConfig(t *testing.T, s *sshtest.Server, user, pw string, timeout time.Duration) Config {
	c := passwordConfig(t, s, pw, nil)
	c.User, c.Timeout = user, timeout
	return c
}

// Any failure after the password went is the server's answer unless the
// connection plainly went: here a wrong password, then keyboard-interactive
// failing without a prompt, which x/crypto reports as an unexpected
// message.
func TestPasswordUnexpectedMessageIsRefusal(t *testing.T) {
	resetLogins(t)
	t.Setenv("SSH_AUTH_SOCK", "")
	s := startFuncServer(t, wrongPassword, func(gossh.KeyboardInteractiveChallenge) error { return errors.New("no") })
	for i := range 5 {
		if _, err := Dial(context.Background(), userConfig(t, s.Server, "n2", "n2-wrong", 5*time.Second)); !errors.Is(err, ErrPasswordRefused) {
			t.Fatalf("dial %d: %v", i, err)
		}
	}
	if s.sent.Load() != 1 {
		t.Fatalf("sent %d times over 5 dials, want 1", s.sent.Load())
	}
}

// Logins that end with no answer, or with a refusal from a host that took
// the password before, count as a refusal softCap times in a row: a host
// that hangs up on a wrong password, answers after the timeout, or had its
// password changed mid-run gets it no more often than that.
func TestPasswordSoftCap(t *testing.T) {
	resetLogins(t)
	t.Setenv("SSH_AUTH_SOCK", "")
	slow := func(*funcServer, gossh.ConnMetadata) error {
		time.Sleep(700 * time.Millisecond)
		return errors.New("wrong")
	}
	var changed atomic.Bool
	rotated := func(*funcServer, gossh.ConnMetadata) error {
		if changed.Load() {
			return errors.New("wrong")
		}
		return nil
	}
	for _, c := range []struct {
		name    string
		onPw    func(*funcServer, gossh.ConnMetadata) error
		timeout time.Duration
		took    int64 // sends before the count starts
	}{
		{"hangs up", hangUp, 5 * time.Second, 0},
		{"answers after the timeout", slow, 300 * time.Millisecond, 0},
		{"password changed after an accept", rotated, 5 * time.Second, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			changed.Store(false)
			s := startFuncServer(t, c.onPw, nil)
			cfg := userConfig(t, s.Server, "cap-"+strings.Fields(c.name)[0], "cap-pw", c.timeout)
			if c.took == 1 {
				dial(t, cfg).Close()
				changed.Store(true)
			}
			var err error
			for range 10 {
				_, err = Dial(context.Background(), cfg)
			}
			if got := s.sent.Load() - c.took; got != softCap || !errors.Is(err, ErrPasswordRefused) {
				t.Fatalf("sent %d times over 10 dials, want %d; last: %v", got, softCap, err)
			}
		})
	}
}

// A first host that stalls holds the others only until its answer is
// overdue; then they take its place, on connections given their time back,
// and all log in. A waiter that gives up first can be retried.
func TestPasswordStalledFirstHost(t *testing.T) {
	resetLogins(t)
	t.Setenv("SSH_AUTH_SOCK", "")
	stall := startFuncServer(t, func(*funcServer, gossh.ConnMetadata) error { time.Sleep(3 * time.Second); return nil }, nil)
	var good []*funcServer
	for range 6 {
		good = append(good, startFuncServer(t, func(*funcServer, gossh.ConnMetadata) error { time.Sleep(50 * time.Millisecond); return nil }, nil))
	}
	dialInBackground(t, userConfig(t, stall.Server, "stalled", "stall-pw", time.Second))
	time.Sleep(20 * time.Millisecond)
	var wg sync.WaitGroup
	var ok atomic.Int64
	for _, s := range good {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := DialWait(context.Background(), userConfig(t, s.Server, "stalled", "stall-pw", time.Second), 10*time.Second)
			if err != nil {
				t.Errorf("a good host: %v", err)
				return
			}
			ok.Add(1)
			c.Close()
		}()
	}
	wg.Wait()
	if ok.Load() != 6 {
		t.Fatalf("%d of 6 good hosts logged in", ok.Load())
	}
	if !retryable(waitError{errors.New("still waiting")}) {
		t.Fatal("a waiter that gave up isn't retried")
	}
}

// A login waiting for another's answer stops when its caller's context
// does, and a password that never went says so, not that it was sent.
func TestPasswordWaiterCancelled(t *testing.T) {
	resetLogins(t)
	t.Setenv("SSH_AUTH_SOCK", "")
	slow := startFuncServer(t, func(*funcServer, gossh.ConnMetadata) error { time.Sleep(2 * time.Second); return nil }, nil)
	other := startFuncServer(t, rightPassword, nil)
	dialInBackground(t, userConfig(t, slow.Server, "cancel", "cancel-pw", 5*time.Second))
	time.Sleep(100 * time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	start := time.Now()
	_, err := Dial(ctx, userConfig(t, other.Server, "cancel", "cancel-pw", 5*time.Second))
	if took := time.Since(start); !errors.Is(err, context.Canceled) || took > time.Second || strings.Contains(err.Error(), "was sent") || other.sent.Load() != 0 {
		t.Fatalf("after %s: %v; sent %d", took, err, other.sent.Load())
	}
}

// PAM asks for a code after the password whether it was right or not, so
// a code prompt after it in one exchange can't say whether it was right.
// Before any host accepts the password, that counts towards the account's
// cap: ten such hosts get a wrong one 3 times in all. After an accept, it
// stops only that host.
func TestPasswordPAMCode(t *testing.T) {
	resetLogins(t)
	t.Setenv("SSH_AUTH_SOCK", "")
	var answered atomic.Int64
	pam := func(ask gossh.KeyboardInteractiveChallenge) error {
		if a, err := ask("", "", []string{"Password: "}, []bool{false}); err != nil {
			return err
		} else if len(a) == 1 && a[0] != "" {
			answered.Add(1)
		}
		_, err := ask("", "", []string{"Verification code: "}, []bool{false})
		if err == nil {
			err = errors.New("wrong code")
		}
		return err
	}
	var servers []*funcServer
	for range 10 {
		servers = append(servers, startFuncServer(t, nil, pam))
	}
	for i, s := range servers {
		_, err := Dial(context.Background(), userConfig(t, s.Server, "pam2fa", "pam-wrong", 5*time.Second))
		if !errors.Is(err, ErrPasswordRefused) || i == softCap-1 && !strings.Contains(err.Error(), "asked for a code after the password was sent") {
			t.Fatalf("host %d: %v", i, err)
		}
	}
	if answered.Load() != softCap {
		t.Fatalf("a wrong password went to 10 code-asking hosts %d times, want %d", answered.Load(), softCap)
	}

	// After an accept elsewhere, each such host is stopped alone.
	answered.Store(0)
	dial(t, userConfig(t, startFuncServer(t, rightPassword, nil).Server, "pam2fa", "pam-right", 5*time.Second)).Close()
	for round := range 2 {
		for i, s := range servers[:3] {
			if _, err := Dial(context.Background(), userConfig(t, s.Server, "pam2fa", "pam-right", 5*time.Second)); !errors.Is(err, ErrPasswordRefused) || (round == 0 && !strings.Contains(err.Error(), "stops only this host")) {
				t.Fatalf("round %d, host %d: %v", round, i, err)
			}
		}
	}
	if answered.Load() != 3 {
		t.Fatalf("%d password exchanges over 2 rounds of 3 hosts, want 3: one per host", answered.Load())
	}
}

// A password that never left, because the connection's time ran out
// before it could be written, isn't taken for one that was sent: the error
// says nothing went, and DialWait may try again.
func TestPasswordNeverWritten(t *testing.T) {
	resetLogins(t)
	t.Setenv("SSH_AUTH_SOCK", "")
	s := startFuncServer(t, rightPassword, nil)
	cfg := userConfig(t, s.Server, "unwritten", "unwritten-pw", 300*time.Millisecond)
	cfg.Password = func() ([]byte, error) {
		time.Sleep(500 * time.Millisecond) // a slow secret store
		return []byte("unwritten-pw"), nil
	}
	_, err := Dial(context.Background(), cfg)
	if err == nil || strings.Contains(err.Error(), "was sent") || !retryable(err) || s.sent.Load() != 0 {
		t.Fatalf("err = %v (retryable %v); sent %d", err, err != nil && retryable(err), s.sent.Load())
	}
	// Nor does it keep one of the host's tries.
	sum := sha256.Sum256([]byte("unwritten-pw"))
	logins.Lock()
	pending := hostFor(s.Addr + "\x00unwritten\x00" + string(sum[:])).pending
	logins.Unlock()
	if pending != 0 {
		t.Fatalf("%d tries still held", pending)
	}
}

// Until a host accepts the password, hosts that hang up instead of
// answering share one count: ten devices that drop a wrong password get it
// softCap times in all, not softCap each. The refusal says a host may only
// have been starting up.
func TestPasswordSoftCapAcrossHosts(t *testing.T) {
	resetLogins(t)
	t.Setenv("SSH_AUTH_SOCK", "")
	var servers []*funcServer
	for range 10 {
		servers = append(servers, startFuncServer(t, hangUp, nil))
	}
	var err error
	for range 2 {
		for _, s := range servers {
			_, err = Dial(context.Background(), userConfig(t, s.Server, "dropper", "dropped-pw", 5*time.Second))
		}
	}
	var sent int64
	for _, s := range servers {
		sent += s.sent.Load()
	}
	if sent != softCap || !errors.Is(err, ErrPasswordRefused) || !strings.Contains(err.Error(), "run again once it's up") {
		t.Fatalf("sent %d times to 10 hosts, want %d; last: %v", sent, softCap, err)
	}
}

// A login that gives up waiting for another's answer is retried by
// DialWait, and in the end logs in, without having sent anything while
// it waited.
func TestPasswordWaiterRetried(t *testing.T) {
	resetLogins(t)
	t.Setenv("SSH_AUTH_SOCK", "")
	slow := startFuncServer(t, func(*funcServer, gossh.ConnMetadata) error { time.Sleep(2500 * time.Millisecond); return nil }, nil)
	good := startFuncServer(t, rightPassword, nil)
	dialInBackground(t, userConfig(t, slow.Server, "retried", "retried-pw", 8*time.Second))
	time.Sleep(100 * time.Millisecond)
	c, err := DialWait(context.Background(), userConfig(t, good.Server, "retried", "retried-pw", time.Second), 20*time.Second)
	if err != nil {
		t.Fatalf("DialWait: %v", err)
	}
	c.Close()
	if good.sent.Load() != 1 {
		t.Fatalf("sent %d times, want 1", good.sent.Load())
	}
}

// Behind a jump host the connection to the target is an SSH channel, which
// takes no deadline. A target that takes the password and never answers
// still ends at the timeout, and lets the next login with it go.
func TestPasswordStalledBehindJumpHost(t *testing.T) {
	resetLogins(t)
	t.Setenv("SSH_AUTH_SOCK", "")
	release := make(chan struct{})
	defer close(release)
	stalled := startFuncServer(t, func(*funcServer, gossh.ConnMetadata) error { <-release; return nil }, nil)
	jump := startPasswordServer(t, false, "", false, true)
	good := startFuncServer(t, rightPassword, nil)
	cfg := userConfig(t, stalled.Server, "jumpstall", "jumpstall-pw", time.Second)
	cfg.KnownHostsFile = knownHostsFor(t, stalled.Server, jump.Server)
	cfg.Jumps = []Jump{{Host: jump.Host, Port: jump.Port, User: "test", PrivateKey: jump.ClientKey}}
	ended := make(chan error, 1)
	start := time.Now()
	go func() { _, err := Dial(context.Background(), cfg); ended <- err }()
	select {
	case err := <-ended:
		if err == nil || !strings.Contains(err.Error(), "no login within 1s") {
			t.Fatalf("the stalled dial: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the dial to a stalled target behind a jump host didn't end at its timeout")
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("the stalled dial took %s with a 1s timeout", took)
	}
	c, err := DialWait(context.Background(), userConfig(t, good.Server, "jumpstall", "jumpstall-pw", time.Second), 5*time.Second)
	if err != nil {
		t.Fatalf("a good host after it: %v", err)
	}
	c.Close()
}

// Dials to one host that start together share its softCap tries: after
// an accept, twelve at once with a password since changed send it at most
// softCap times.
func TestPasswordCapHoldsInParallel(t *testing.T) {
	resetLogins(t)
	t.Setenv("SSH_AUTH_SOCK", "")
	var changed atomic.Bool
	s := startFuncServer(t, func(*funcServer, gossh.ConnMetadata) error {
		if changed.Load() {
			return errors.New("wrong")
		}
		return nil
	}, nil)
	cfg := userConfig(t, s.Server, "parallel", "parallel-pw", 5*time.Second)
	dial(t, cfg).Close()
	changed.Store(true)
	var wg sync.WaitGroup
	for range 12 {
		wg.Add(1)
		go func() { defer wg.Done(); _, _ = Dial(context.Background(), cfg) }()
	}
	wg.Wait()
	if got := s.sent.Load() - 1; got > softCap {
		t.Fatalf("sent %d times to 12 parallel dials, want at most %d", got, softCap)
	}
}

// Only a disconnect that plainly says the connection is going for another
// reason is no answer; text a callback quotes can't pass for one.
func TestPasswordNoAnswer(t *testing.T) {
	for text, want := range map[string]bool{
		`ssh: handshake failed: ssh: disconnect, reason 2: "Too many authentication failures"`:                                   false,
		`ssh: handshake failed: ssh: disconnect, reason 2: "bye"`:                                                                false,
		`ssh: handshake failed: ssh: disconnect, reason 14: "No more methods"`:                                                   false,
		`ssh: handshake failed: ssh: disconnect, reason 11: "Login failed"`:                                                      false,
		`ssh: handshake failed: ssh: disconnect, reason 11: "Access denied"`:                                                     false,
		`ssh: handshake failed: ssh: disconnect, reason 11: "Bad credentials"`:                                                   false,
		`ssh: handshake failed: ssh: disconnect, reason 12: "Wrong secret"`:                                                      false,
		`ssh: handshake failed: ssh: disconnect, reason 11: "Bye Bye"`:                                                           true,
		`ssh: handshake failed: ssh: disconnect, reason 10: "connection lost"`:                                                   true,
		`ssh: handshake failed: 10.0.0.1:22 asked "ssh: disconnect, reason 11: x", which isn't a password prompt`:                false,
		`ssh: handshake failed: 10.0.0.1:22 asked "ssh: disconnect, reason 11: "bye""`:                                           false,
		`ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password], no supported methods remain`:     false,
		`ssh: handshake failed: ssh: unexpected message type 51 (expected 60)`:                                                   false,
		`ssh: handshake failed: 10.0.0.1:22 asked "connection reset by peer, use of closed network connection", which isn't one`: false,
	} {
		if got := noAnswer(errors.New(text)); got != want {
			t.Errorf("noAnswer(%s) = %v, want %v", text, got, want)
		}
	}
	for _, err := range []error{io.EOF, fmt.Errorf("ssh: handshake failed: %w", io.EOF), net.ErrClosed, syscall.ECONNRESET, os.ErrDeadlineExceeded} {
		if !noAnswer(err) {
			t.Errorf("noAnswer(%v) = false", err)
		}
	}
}

// Once a host has accepted the password, its hang-ups don't count: a reboot
// whose /run/nologin window lasts 20 s, polled every 5 s, gets in at the
// end, with nothing refused. Its refusals still count; see TestPasswordSoftCap.
func TestPasswordLongNologinAfterAccept(t *testing.T) {
	resetLogins(t)
	t.Setenv("SSH_AUTH_SOCK", "")
	var nologin atomic.Bool
	s := startFuncServer(t, func(s *funcServer, m gossh.ConnMetadata) error {
		if nologin.Load() {
			return hangUp(s, m)
		}
		return nil
	}, nil)
	cfg := userConfig(t, s.Server, "longboot", "longboot-pw", 5*time.Second)
	dial(t, cfg).Close()
	nologin.Store(true)
	for i := range 6 { // shutting down, then 20 s of boot at one poll per 5 s
		if _, err := Dial(context.Background(), cfg); err == nil || errors.Is(err, ErrPasswordRefused) || !strings.Contains(err.Error(), "doesn't count that") {
			t.Fatalf("hang-up %d: %v", i, err)
		}
	}
	nologin.Store(false)
	dial(t, cfg).Close()
	if s.sent.Load() != 8 {
		t.Fatalf("sent %d times, want 8", s.sent.Load())
	}
}

// An accept starts a host's count of refusals again: two, an accept, and
// two more leave it open.
func TestPasswordAcceptResetsCount(t *testing.T) {
	resetLogins(t)
	t.Setenv("SSH_AUTH_SOCK", "")
	var wrongNow atomic.Bool
	s := startFuncServer(t, func(*funcServer, gossh.ConnMetadata) error {
		if wrongNow.Load() {
			return errors.New("wrong")
		}
		return nil
	}, nil)
	cfg := userConfig(t, s.Server, "resets", "resets-pw", 5*time.Second)
	dial(t, cfg).Close()
	for range 2 {
		wrongNow.Store(true)
		for range 2 {
			if _, err := Dial(context.Background(), cfg); err == nil || errors.Is(err, ErrPasswordRefused) {
				t.Fatalf("a refusal after an accept: %v", err)
			}
		}
		wrongNow.Store(false)
		dial(t, cfg).Close()
	}
}

// resetLogins forgets what earlier tests' logins taught the process, so a
// test sees a fresh run, -count=2 included.
// dialInBackground dials cfg in a goroutine that the test waits for when
// it ends, so the dial can't outlive it and race with the next test.
func dialInBackground(t *testing.T, cfg Config) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		if c, err := Dial(context.Background(), cfg); err == nil {
			c.Close()
		}
	}()
	t.Cleanup(func() { <-done })
}

func resetLogins(t *testing.T) {
	t.Helper()
	logins.Lock()
	defer logins.Unlock()
	accounts.Clear()
	clear(hosts)
	clear(accountSoft)
}

// A host that accepted the password and then hangs up on every login for
// quietLimit, with no gap longer than quietGap, is taken to refuse it, so
// a password changed mid-run stops going to it; hang-ups farther apart,
// as a long reboot gives going down and coming up, start the count again.
func TestPasswordQuietLimit(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	clock := time.Now()
	now = func() time.Time { return clock }
	t.Cleanup(func() { now = time.Now })
	var hang atomic.Bool
	s := startFuncServer(t, func(s *funcServer, m gossh.ConnMetadata) error {
		if hang.Load() {
			return hangUp(s, m)
		}
		return nil
	}, nil)
	cfg := userConfig(t, s.Server, "quiet", "quiet-pw", 5*time.Second)
	start := func() {
		resetLogins(t)
		hang.Store(false)
		dial(t, cfg).Close()
		hang.Store(true)
	}
	hangUpAt := func(at time.Duration) error {
		clock = clock.Add(at)
		_, err := Dial(context.Background(), cfg)
		return err
	}

	// Going down at 0, coming up at 16 min, up at 16 min 5 s.
	start()
	for _, step := range []time.Duration{0, 16 * time.Minute} {
		if err := hangUpAt(step); errors.Is(err, ErrPasswordRefused) {
			t.Fatalf("a hang-up %s on: %v", step, err)
		}
	}
	hang.Store(false)
	clock = clock.Add(5 * time.Second)
	if _, err := Dial(context.Background(), cfg); err != nil {
		t.Fatalf("up again after a long reboot: %v", err)
	}

	// Steady hang-ups, as a reboot poll every 5 s and a confirm loop every
	// 2 s make on a password changed mid-run, stop at quietLimit.
	for _, every := range []time.Duration{5 * time.Second, 2 * time.Second} {
		start()
		var took time.Duration
		var err error
		for err = hangUpAt(0); !errors.Is(err, ErrPasswordRefused); err = hangUpAt(every) {
			took += every
			if took > quietLimit+time.Minute {
				t.Fatalf("every %s: still sending after %s: %v", every, took, err)
			}
		}
		if took < quietLimit || !strings.Contains(err.Error(), "no gap of more than 2m0s") {
			t.Fatalf("every %s: refused after %s: %v", every, took, err)
		}
		sent := s.sent.Load()
		if err := hangUpAt(every); !errors.Is(err, ErrPasswordRefused) || s.sent.Load() != sent {
			t.Fatalf("every %s, after the limit: %v; sent again", every, err)
		}
	}

	// An accept starts the count again: two runs of 9 min, an accept
	// between them, are 18 min of hang-ups and no refusal.
	start()
	for half := range 2 {
		for i := range 6 {
			step := 110 * time.Second
			if i == 0 {
				step = 0
			}
			if err := hangUpAt(step); errors.Is(err, ErrPasswordRefused) {
				t.Fatalf("run %d, hang-up %d: %v", half, i, err)
			}
		}
		hang.Store(false)
		dial(t, cfg).Close()
		hang.Store(true)
	}
}

// deadlineConn takes no deadline, as an SSH channel doesn't, and its Close
// waits for release, to hold the timer's function in the middle of firing.
type deadlineConn struct {
	net.Conn
	closed  atomic.Bool
	release chan struct{}
}

func (c *deadlineConn) SetDeadline(time.Time) error { return errors.New("deadline not supported") }
func (c *deadlineConn) Close() error {
	if c.release != nil {
		<-c.release
	}
	c.closed.Store(true)
	return nil
}

// A timer that has started to close the connection when the login ends
// counts as fired, even before it has said so.
func TestHandshakeDeadlineFiring(t *testing.T) {
	c := &deadlineConn{release: make(chan struct{})}
	defer close(c.release)
	d := &handshakeDeadline{conn: c}
	d.set(time.Now())
	time.Sleep(50 * time.Millisecond) // the timer is in Close now
	if !d.stop() {
		t.Fatal("a timer in the middle of closing the connection wasn't counted")
	}
}

// pause holds the timer while a login waits for another's answer, and set
// starts it again, so the wait can't cost the connection.
func TestHandshakeDeadlinePause(t *testing.T) {
	c := &deadlineConn{}
	d := &handshakeDeadline{conn: c}
	d.set(time.Now().Add(30 * time.Millisecond))
	d.pause()
	time.Sleep(80 * time.Millisecond)
	if c.closed.Load() {
		t.Fatal("the paused timer closed the connection")
	}
	d.set(time.Now().Add(time.Second))
	if d.stop() || c.closed.Load() {
		t.Fatal("the timer set again closed the connection")
	}
	// Paused and never set again, it stays stopped.
	d = &handshakeDeadline{conn: c}
	d.set(time.Now().Add(time.Second))
	d.pause()
	if d.stop() {
		t.Fatal("a paused timer counted as fired")
	}
}

// Behind a jump host the connection's deadline is a timer that closes it.
// A login that waits for another's answer past that deadline still gets
// its time back and logs in, with a plain Dial, as confirm and the tunnel
// make: the timer is held while it waits.
func TestPasswordWaiterBehindJumpHost(t *testing.T) {
	resetLogins(t)
	t.Setenv("SSH_AUTH_SOCK", "")
	start := time.Now()
	lead := startFuncServer(t, func(*funcServer, gossh.ConnMetadata) error {
		time.Sleep(time.Until(start.Add(1800 * time.Millisecond)))
		return nil
	}, nil)
	target := startFuncServer(t, rightPassword, nil)
	target.SetDelay(150 * time.Millisecond) // its login reaches the wait late
	jump := startPasswordServer(t, false, "", false, true)
	dialInBackground(t, userConfig(t, lead.Server, "jumpwait", "jumpwait-pw", 5*time.Second))
	time.Sleep(50 * time.Millisecond)
	cfg := userConfig(t, target.Server, "jumpwait", "jumpwait-pw", 1500*time.Millisecond)
	cfg.KnownHostsFile = knownHostsFor(t, target.Server, jump.Server)
	cfg.Jumps = []Jump{{Host: jump.Host, Port: jump.Port, User: "test", PrivateKey: jump.ClientKey}}
	c, err := Dial(context.Background(), cfg)
	if err != nil {
		t.Fatalf("after %s: %v", time.Since(start).Round(time.Millisecond), err)
	}
	c.Close()
	if took := time.Since(start); took < 1500*time.Millisecond {
		t.Logf("it logged in after %s, before its first deadline, so this run didn't test the wait", took)
	}
}

// However a wait for another login's answer ends, by the answer, by
// running out or by the caller giving up, the connection's timer runs
// again: x/crypto may go on to another method, and a stalled host must
// still be cut off.
func TestPasswordWaitRearms(t *testing.T) {
	answered := make(chan struct{})
	close(answered)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for name, c := range map[string]struct {
		ch  <-chan struct{}
		ctx context.Context
	}{
		"answered":  {answered, context.Background()},
		"timed out": {make(chan struct{}), context.Background()},
		"cancelled": {make(chan struct{}), ctx},
	} {
		conn := &deadlineConn{}
		d := &handshakeDeadline{conn: conn}
		d.set(time.Now().Add(time.Hour))
		p := &passwordLogin{ctx: c.ctx, wait: 20 * time.Millisecond, pause: d.pause, extend: func() { d.set(time.Now().Add(30 * time.Millisecond)) }}
		_ = p.await(c.ch, errors.New("late"))
		time.Sleep(100 * time.Millisecond)
		if !conn.closed.Load() || !d.stop() {
			t.Errorf("%s: the timer didn't run again after the wait", name)
		}
	}
}

// After an accept, hang-ups just over quietGap apart each start a run and
// never reach quietLimit, so quietRuns of them refuse the host: a hang-up
// every 2m01s for 2 h is sent the password quietRuns times. Long reboots,
// a run or two each and ending in an accept, still get in, one after
// another.
func TestPasswordQuietRuns(t *testing.T) {
	resetLogins(t)
	t.Setenv("SSH_AUTH_SOCK", "")
	clock := time.Now()
	now = func() time.Time { return clock }
	t.Cleanup(func() { now = time.Now })
	var hang atomic.Bool
	s := startFuncServer(t, func(s *funcServer, m gossh.ConnMetadata) error {
		if hang.Load() {
			return hangUp(s, m)
		}
		return nil
	}, nil)
	cfg := userConfig(t, s.Server, "runs", "runs-pw", 5*time.Second)
	accept := func(what string) {
		t.Helper()
		hang.Store(false)
		if _, err := Dial(context.Background(), cfg); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		hang.Store(true)
	}
	hangUpAt := func(step time.Duration) error {
		clock = clock.Add(step)
		_, err := Dial(context.Background(), cfg)
		return err
	}

	// Two long reboots, each going down and coming up 16 min apart.
	accept("before")
	for reboot := range 2 {
		for _, step := range []time.Duration{time.Hour, 16 * time.Minute} {
			if err := hangUpAt(step); errors.Is(err, ErrPasswordRefused) {
				t.Fatalf("reboot %d: %v", reboot, err)
			}
		}
		clock = clock.Add(5 * time.Second)
		accept(fmt.Sprintf("after reboot %d", reboot))
	}

	// A hang-up every 2m01s, for 2 h.
	sent := s.sent.Load()
	var err error
	for range 60 {
		if err = hangUpAt(quietGap + time.Second); errors.Is(err, ErrPasswordRefused) && s.sent.Load()-sent >= int64(quietRuns) {
			break
		}
	}
	if got := s.sent.Load() - sent; got != int64(quietRuns) || !strings.Contains(err.Error(), "in 5 runs of them") {
		t.Fatalf("hang-ups every 2m01s were sent the password %d times, want %d: %v", got, quietRuns, err)
	}
	for range 10 {
		_ = hangUpAt(quietGap + time.Second)
	}
	if got := s.sent.Load() - sent; got != int64(quietRuns) {
		t.Fatalf("sent %d times after the refusal, want %d in all", got, quietRuns)
	}
}
