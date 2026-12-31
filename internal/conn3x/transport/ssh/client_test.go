// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ssh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh/sshtest"
)

func dial(t *testing.T, cfg Config) *Client {
	t.Helper()
	c, err := Dial(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// Dial closes its connection to the SSH agent once the handshake is done,
// whether it succeeded or not. DialWait dials a booting host dozens of
// times, and every connection left open is held by ssh-agent too.
func TestDialClosesAgentConnection(t *testing.T) {
	s := sshtest.New(t)
	key, err := gossh.ParseRawPrivateKey(s.ClientKey)
	if err != nil {
		t.Fatal(err)
	}
	keyring := agent.NewKeyring()
	if err := keyring.Add(agent.AddedKey{PrivateKey: key}); err != nil {
		t.Fatal(err)
	}
	// t.TempDir paths can be too long for a unix socket on macOS.
	dir, err := os.MkdirTemp("", "agent")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	l, err := net.Listen("unix", filepath.Join(dir, "sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	var open atomic.Int64
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			open.Add(1)
			go func() {
				_ = agent.ServeAgent(keyring, conn)
				conn.Close()
				open.Add(-1)
			}()
		}
	}()
	t.Setenv("SSH_AUTH_SOCK", filepath.Join(dir, "sock"))

	cfg := testConfig(t, s)
	cfg.PrivateKey = nil
	c := dial(t, cfg)
	if _, err := c.Run(context.Background(), "true", nil); err != nil {
		t.Fatal(err)
	}
	refused := cfg
	refused.HostKey, refused.KnownHostsFile = "", filepath.Join(t.TempDir(), "known_hosts")
	if _, err := Dial(context.Background(), refused); err == nil {
		t.Fatal("Dial with no record of the host key succeeded")
	}
	for deadline := time.Now().Add(5 * time.Second); open.Load() != 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d agent connections still open after Dial returned", open.Load())
		}
	}
}

func TestRunCapturesOutputAndExit(t *testing.T) {
	s := sshtest.New(t)
	c := dial(t, testConfig(t, s))
	res, err := c.Run(context.Background(), "printf hi; printf oops >&2; exit 3", nil)
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Stdout) != "hi" || string(res.Stderr) != "oops" || res.ExitCode != 3 {
		t.Fatalf("got stdout %q stderr %q exit %d", res.Stdout, res.Stderr, res.ExitCode)
	}
}

// A command that prints past MaxOutput is killed and reported, and the
// connection still serves the next command.
func TestRunStopsAtTheOutputLimit(t *testing.T) {
	saved := MaxOutput
	MaxOutput = 64 << 10
	defer func() { MaxOutput = saved }()
	s := sshtest.New(t)
	c := dial(t, testConfig(t, s))
	if _, err := c.Run(context.Background(), "head -c 4194304 /dev/zero", nil); err == nil || !strings.Contains(err.Error(), "printed more than") {
		t.Fatalf("a flood of output: err = %v, want the limit named", err)
	}
	if _, err := c.Run(context.Background(), "head -c 4194304 /dev/zero >&2", nil); err == nil || !strings.Contains(err.Error(), "printed more than") {
		t.Fatalf("a flood of errors: err = %v, want the limit named", err)
	}
	res, err := c.Run(context.Background(), "head -c 65536 /dev/zero", nil)
	if err != nil || len(res.Stdout) != MaxOutput {
		t.Fatalf("output at the limit: %d bytes, err = %v", len(res.Stdout), err)
	}
}

func TestRunSetsCLocale(t *testing.T) {
	s := sshtest.New(t)
	c := dial(t, testConfig(t, s))
	res, err := c.Run(context.Background(), `printf %s "$LC_ALL"`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Stdout) != "C" {
		t.Fatalf("LC_ALL = %q, want C", res.Stdout)
	}
}

func TestRunPassesStdin(t *testing.T) {
	s := sshtest.New(t)
	c := dial(t, testConfig(t, s))
	in := []byte("no trailing newline\x00\xff")
	res, err := c.Run(context.Background(), "cat", in)
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Stdout) != string(in) {
		t.Fatalf("stdin round-trip: got %q", res.Stdout)
	}
}

func TestRunReusesOneConnection(t *testing.T) {
	s := sshtest.New(t)
	c := dial(t, testConfig(t, s))
	for i := 0; i < 5; i++ {
		if _, err := c.Run(context.Background(), "true", nil); err != nil {
			t.Fatalf("run %d: %v", i, err)
		}
	}
}

func TestUnknownHostKeyFails(t *testing.T) {
	s := sshtest.New(t)
	cfg := testConfig(t, s)
	empty := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.KnownHostsFile = empty
	_, err := Dial(context.Background(), cfg)
	if !errors.Is(err, ErrHostKey) {
		t.Fatalf("err = %v, want ErrHostKey", err)
	}
	if !strings.Contains(err.Error(), cfg.Host) || !strings.Contains(err.Error(), empty) {
		t.Fatalf("error should name host and file: %v", err)
	}
}

func TestChangedHostKeyFails(t *testing.T) {
	s := sshtest.New(t)
	cfg := testConfig(t, s)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	other, _ := gossh.NewPublicKey(pub)
	path := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(path, []byte(sshtest.KnownHostsLine(s.Addr, other)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.KnownHostsFile = path
	_, err := Dial(context.Background(), cfg)
	if !errors.Is(err, ErrHostKey) || !strings.Contains(err.Error(), "changed") {
		t.Fatalf("err = %v, want a changed-host-key ErrHostKey", err)
	}
}

func TestPinnedHostKey(t *testing.T) {
	s := sshtest.New(t)
	cfg := testConfig(t, s)
	cfg.KnownHostsFile = filepath.Join(t.TempDir(), "does-not-exist")
	cfg.HostKey = string(gossh.MarshalAuthorizedKey(s.HostKey))
	dial(t, cfg)

	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	other, _ := gossh.NewPublicKey(pub)
	cfg.HostKey = string(gossh.MarshalAuthorizedKey(other))
	if _, err := Dial(context.Background(), cfg); !errors.Is(err, ErrHostKey) {
		t.Fatalf("wrong pinned key: err = %v, want ErrHostKey", err)
	}
}

func TestUnreachableTimesOut(t *testing.T) {
	start := time.Now()
	_, err := Dial(context.Background(), Config{Host: "10.255.255.1", Port: 22, User: "x", PrivateKey: []byte("x"), Timeout: time.Second})
	if err == nil {
		t.Fatal("dial to a blackhole address succeeded")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("took %s, want about 1s", time.Since(start))
	}
	if !strings.Contains(err.Error(), "10.255.255.1:22") {
		t.Fatalf("error should name the address: %v", err)
	}
}

func TestCancelStopsRun(t *testing.T) {
	s := sshtest.New(t)
	c := dial(t, testConfig(t, s))
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := c.Run(ctx, "sleep 5", nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("run ignored cancellation, took %s", time.Since(start))
	}
}

func TestStartStreamsWithoutPTY(t *testing.T) {
	s := sshtest.New(t)
	c := dial(t, testConfig(t, s))
	cmd := `head -c 5; [ -t 0 ] || echo no-tty >&2`
	p, err := c.Start(context.Background(), cmd)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if _, err := p.Write([]byte("hello, and more")); err != nil {
		t.Fatal(err)
	}
	out := make([]byte, 5)
	if _, err := io.ReadFull(p, out); err != nil || string(out) != "hello" {
		t.Fatalf("read %q, %v; want hello", out, err)
	}
	if err := p.Wait(); err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if string(p.Stderr()) != "no-tty\n" {
		t.Fatalf("stderr = %q, want no-tty", p.Stderr())
	}
	if got := s.Commands(); len(got) != 1 || got[0] != cmd {
		t.Fatalf("server ran %q, want exactly %q", got, cmd)
	}
}

func TestStartAfterCancel(t *testing.T) {
	s := sshtest.New(t)
	c := dial(t, testConfig(t, s))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.Start(ctx, "true"); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func TestLatencyDelaysEveryWrite(t *testing.T) {
	s := sshtest.New(t)
	c := dial(t, testConfig(t, s))
	s.Latency = 30 * time.Millisecond
	start := time.Now()
	if _, err := c.Run(context.Background(), "true", nil); err != nil {
		t.Fatal(err)
	}
	// A session takes several round trips: open, exec, exit status, close.
	if took := time.Since(start); took < 3*s.Latency {
		t.Fatalf("Run took %s with %s latency per write", took, s.Latency)
	}
}

func TestQuote(t *testing.T) {
	for _, s := range []string{"a b", "it's", "$(touch pwned)", "", "line\nbreak", `back\slash`, "`tick`", "*"} {
		out, err := exec.Command("sh", "-c", "printf %s "+Quote(s)).Output()
		if err != nil {
			t.Fatalf("Quote(%q): %v", s, err)
		}
		if string(out) != s {
			t.Errorf("Quote(%q) round-trips to %q", s, out)
		}
	}
	if _, err := os.Stat("pwned"); err == nil {
		t.Fatal("quoted command substitution executed")
	}
}

func testConfig(t *testing.T, s *sshtest.Server) Config {
	// The become records are keyed by address, and a later test's server can
	// get the same port, so a refusal one test leaves must end with it.
	t.Cleanup(hostAuths.Clear)
	return Config{Host: s.Host, Port: s.Port, User: "test", PrivateKey: s.ClientKey, KnownHostsFile: s.KnownHosts(t)}
}

// runParallel runs n commands at once on c and fails on any error.
func runParallel(t *testing.T, c *Client, n int) {
	t.Helper()
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		go func() {
			res, err := c.Run(context.Background(), "sleep 0.1; echo ok", nil)
			if err == nil && strings.TrimSpace(string(res.Stdout)) != "ok" {
				err = errors.New("output " + string(res.Stdout))
			}
			errs <- err
		}()
	}
	for i := 0; i < n; i++ {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
}

// sshd allows ten sessions per connection by default; more commands than
// that at once must queue, not fail.
func TestRunQueuesBeyondMaxSessions(t *testing.T) {
	s := sshtest.New(t)
	s.MaxSessions = 10
	runParallel(t, dial(t, testConfig(t, s)), 30)
	// The cap is below the server's limit, and a slot comes back only
	// once the server has freed its session, so nothing is ever refused.
	if got := s.Rejections(); got != 0 {
		t.Fatalf("server refused %d sessions under a cap below its limit", got)
	}
}

// A server allowing fewer sessions than the cap still runs everything, and
// each command exactly once. Five commands leave some of the cap's slots
// free when the server starts refusing; twenty fill it.
func TestRunAdaptsToLowerMaxSessions(t *testing.T) {
	for _, n := range []int{5, 20} {
		s := sshtest.New(t)
		s.MaxSessions = 3
		c := dial(t, testConfig(t, s))
		runParallel(t, c, n)
		if got := len(s.Commands()); got != n {
			t.Fatalf("server ran %d commands, want %d", got, n)
		}
		c.mu.Lock()
		limit := c.limit
		c.mu.Unlock()
		if limit != 3 {
			t.Errorf("%d commands: cap ended at %d, want 3", n, limit)
		}
		// Only the opens in flight when the cap was found are refused,
		// each once: past the cap of 8, the rest wait their turn.
		if got, most := s.Rejections(), int64(min(n, defaultMaxSessions)-3); got > most {
			t.Errorf("%d commands: server refused %d sessions, want at most %d", n, got, most)
		}
	}
}

// A session refused for any other reason fails at once, without retrying.
func TestRunRefusedSessionFailsAtOnce(t *testing.T) {
	s := sshtest.New(t)
	s.RejectSessions = gossh.Prohibited
	c := dial(t, testConfig(t, s))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := c.Run(ctx, "true", nil)
	var open *gossh.OpenChannelError
	if !errors.As(err, &open) || open.Reason != gossh.Prohibited {
		t.Fatalf("Run = %v, want the server's refusal", err)
	}
	if got := s.Rejections(); got != 1 {
		t.Fatalf("client tried %d times, want 1", got)
	}
}

// Sessions that end together are given back after one keepalive between
// them, not one each: keepalives that want a reply go out one at a time,
// so one each would free the slots a round trip apart.
func TestSessionsEndingTogetherShareAKeepalive(t *testing.T) {
	s := sshtest.New(t)
	s.SetDelay(20 * time.Millisecond)
	c := dial(t, testConfig(t, s))
	const n = 32
	runParallel(t, c, n)
	// One each would be n. How many share depends on timing: about 12
	// locally, 17 on a CI runner.
	if got := s.Keepalives(); got >= n*3/4 {
		t.Fatalf("%d commands sent %d keepalives, want fewer than %d", n, got, n*3/4)
	}
}

// Alive checks made together share a keepalive. Each refresh read checks
// its pooled connection, and keepalives go out one at a time, so a check
// each would queue a round trip per read behind the others.
func TestAliveChecksTogetherShareAKeepalive(t *testing.T) {
	s := sshtest.New(t)
	s.SetDelay(20 * time.Millisecond)
	c := dial(t, testConfig(t, s))
	before := s.Keepalives()
	const n = 32
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() {
			if !c.Alive() {
				t.Error("Alive = false on a live connection")
			}
		})
	}
	wg.Wait()
	if got := s.Keepalives() - before; got >= n/2 {
		t.Fatalf("%d checks sent %d keepalives, want fewer than %d", n, got, n/2)
	}
}

// A server that stops answering keepalives can't hold slots forever: the
// connection is closed, and commands waiting for a slot fail instead of
// hanging.
func TestUnansweredKeepaliveClosesConnection(t *testing.T) {
	t.Setenv("CONN3X_SSH_MAX_SESSIONS", "1")
	s := sshtest.New(t)
	s.IgnoreKeepalives = true
	c := dial(t, testConfig(t, s))
	c.timeout = 200 * time.Millisecond
	if _, err := c.Run(context.Background(), "true", nil); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := c.Run(ctx, "true", nil); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Run waiting for a slot = %v, want the connection's error", err)
	}
}

// Alive gives up on a server that stops answering, as the slot keepalives
// do, instead of hanging the refresh that asked.
func TestAliveGivesUpOnUnansweredKeepalive(t *testing.T) {
	s := sshtest.New(t)
	s.IgnoreKeepalives = true
	c := dial(t, testConfig(t, s))
	c.timeout = 200 * time.Millisecond
	alive := make(chan bool, 1)
	go func() { alive <- c.Alive() }()
	select {
	case ok := <-alive:
		if ok {
			t.Fatal("Alive = true on a server that never answered")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Alive still waiting for an answer after 5s")
	}
}

// BenchmarkQuickCommandsAtDelay runs 64 quick commands at once on a host
// 50 ms away, so the cap of 8 turns over many times.
func BenchmarkQuickCommandsAtDelay(b *testing.B) {
	s := sshtest.New(b)
	s.SetDelay(50 * time.Millisecond)
	c, err := Dial(context.Background(), Config{Host: s.Host, Port: s.Port, User: "test", PrivateKey: s.ClientKey, KnownHostsFile: s.KnownHosts(b)})
	if err != nil {
		b.Fatal(err)
	}
	defer c.Close()
	for b.Loop() {
		errs := make(chan error, 64)
		for range 64 {
			go func() { _, err := c.Run(context.Background(), "true", nil); errs <- err }()
		}
		for range 64 {
			if err := <-errs; err != nil {
				b.Fatal(err)
			}
		}
	}
}

func TestRunCancelledWhileWaitingForSession(t *testing.T) {
	t.Setenv("CONN3X_SSH_MAX_SESSIONS", "1")
	s := sshtest.New(t)
	c := dial(t, testConfig(t, s))

	holdCtx, release := context.WithCancel(context.Background())
	held := make(chan error, 1)
	go func() { _, err := c.Run(holdCtx, "sleep 30", nil); held <- err }()
	for len(s.Commands()) == 0 {
		time.Sleep(10 * time.Millisecond)
	}

	ctx, cancel := context.WithCancel(context.Background())
	waited := make(chan error, 1)
	go func() { _, err := c.Run(ctx, "echo never", nil); waited <- err }()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case err := <-waited:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("waiting Run = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled Run is still waiting for a session")
	}

	// Cancelling the running command gives its slot back.
	release()
	if err := <-held; !errors.Is(err, context.Canceled) {
		t.Fatalf("held Run = %v", err)
	}
	if _, err := c.Run(context.Background(), "true", nil); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range s.Commands() {
		if strings.Contains(cmd, "never") {
			t.Fatal("the cancelled command ran")
		}
	}
}

// A started process, such as the agent, holds its session until Close.
func TestStartHoldsSessionUntilClose(t *testing.T) {
	t.Setenv("CONN3X_SSH_MAX_SESSIONS", "1")
	s := sshtest.New(t)
	c := dial(t, testConfig(t, s))
	p, err := c.Start(context.Background(), "cat")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := c.Run(ctx, "true", nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Run while the process is open = %v, want a deadline", err)
	}
	p.Close()
	if _, err := c.Run(context.Background(), "true", nil); err != nil {
		t.Fatal(err)
	}
}

// RunRaw sends the command as given: no /bin/sh wrapper, no locale.
func TestRunRawAddsNothingAroundTheCommand(t *testing.T) {
	srv := sshtest.New(t)
	srv.Env = []string{"LC_ALL=kept"}
	c := dial(t, testConfig(t, srv))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, err := c.RunRaw(ctx, `printf '%s' "$LC_ALL"; cat; exit 7`, []byte("in"))
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 7 || string(res.Stdout) != "keptin" {
		t.Fatalf("exit %d, stdout %q", res.ExitCode, res.Stdout)
	}
}

// RunShell starts the login shell, which reads its script from stdin.
func TestRunShellFeedsTheLoginShell(t *testing.T) {
	srv := sshtest.New(t)
	c := dial(t, testConfig(t, srv))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, err := c.RunShell(ctx, []byte("echo one\necho two\nexit 3\n"))
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 3 || string(res.Stdout) != "one\ntwo\n" {
		t.Fatalf("exit %d, stdout %q", res.ExitCode, res.Stdout)
	}
	if _, err := c.RunShell(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "deadline") {
		t.Fatalf("without a deadline: %v", err)
	}
}

func TestRunRawRefusesAContextWithoutADeadline(t *testing.T) {
	srv := sshtest.New(t)
	c := dial(t, testConfig(t, srv))
	if _, err := c.RunRaw(context.Background(), "true", nil); err == nil || !strings.Contains(err.Error(), "deadline") {
		t.Fatalf("err = %v", err)
	}
}

// A command that never ends stops at the deadline and the connection lives on.
func TestRunRawStopsAtTheDeadline(t *testing.T) {
	srv := sshtest.New(t)
	c := dial(t, testConfig(t, srv))
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := c.RunRaw(ctx, "sleep 30", nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("took %s", took)
	}
	if !c.Alive() {
		t.Fatal("the connection died with the command")
	}
}

// What cmd.exe and PowerShell say when handed Run's wrapper, and what a Linux
// host can say that must not be mistaken for it.
func TestWindowsShellRefused(t *testing.T) {
	for _, s := range []string{
		"'LC_ALL' is not recognized as an internal or external command,\r\noperable program or batch file.\r\n",
		"\"LC_ALL\" ist entweder falsch geschrieben oder\r\n",
		"LC_ALL=C : The term 'LC_ALL=C' is not recognized as the name of a cmdlet\r\n",
		"#< CLIXML\r\n<Objs><S S=\"Error\">LC_ALL=C : The term_x000D__x000A_</S></Objs>",
	} {
		if !windowsShellRefused([]byte(s)) {
			t.Errorf("missed %q", s)
		}
	}
	for _, s := range []string{
		"",
		"sh: 1: false: not found\n",
		"bash: warning: setlocale: LC_ALL: cannot change locale (C)\n",
		"perl: warning: Setting locale failed.\nLC_ALL = \"C\"\n",
	} {
		if windowsShellRefused([]byte(s)) {
			t.Errorf("mistook %q", s)
		}
	}
}

// An RSA host key is only ever asked to sign with SHA-2, unless the host
// opts in to the legacy algorithms.
func TestRSAHostKeysNeverSignWithSHA1(t *testing.T) {
	for _, a := range algorithmsFor(gossh.KeyAlgoRSA, false) {
		if a == gossh.KeyAlgoRSA {
			t.Fatalf("%q, the SHA-1 signature, is offered for RSA host keys", a)
		}
	}
	if got := algorithmsFor(gossh.KeyAlgoRSA, true); got[len(got)-1] != gossh.KeyAlgoRSA || got[0] != gossh.KeyAlgoRSASHA512 {
		t.Errorf("legacy: %v, want SHA-2 first and ssh-rsa last", got)
	}
}

// sha1Server is an sshd that speaks only what classic IOS 15 does: an
// ssh-rsa host key signature, SHA-1 key exchange and hmac-sha1. It takes
// any key and closes after the handshake.
func sha1Server(t *testing.T) (addr string, host gossh.PublicKey) {
	t.Helper()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, _ := gossh.NewSignerFromKey(rsaKey)
	sha1Signer, err := gossh.NewSignerWithAlgorithms(signer.(gossh.AlgorithmSigner), []string{gossh.KeyAlgoRSA})
	if err != nil {
		t.Fatal(err)
	}
	cfg := &gossh.ServerConfig{
		Config:            gossh.Config{KeyExchanges: []string{gossh.InsecureKeyExchangeDH14SHA1}, MACs: []string{gossh.HMACSHA1}},
		PublicKeyCallback: func(gossh.ConnMetadata, gossh.PublicKey) (*gossh.Permissions, error) { return nil, nil },
	}
	cfg.AddHostKey(sha1Signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if sc, chans, reqs, err := gossh.NewServerConn(c, cfg); err == nil {
					go gossh.DiscardRequests(reqs)
					for ch := range chans {
						_ = ch.Reject(gossh.Prohibited, "handshake only")
					}
					sc.Close()
				}
			}()
		}
	}()
	return ln.Addr().String(), signer.PublicKey()
}

// A host that speaks only SHA-1 is refused unless it opts in, and then
// only that host gets the SHA-1 algorithms (#864).
func TestLegacyAlgorithmsReachClassicIOS(t *testing.T) {
	addr, hostKey := sha1Server(t)
	host, portText, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portText)
	keys := sshtest.NewKeys(t)
	cfg := Config{Host: host, Port: port, User: "admin", PrivateKey: keys.ClientKey, HostKey: string(gossh.MarshalAuthorizedKey(hostKey)), Timeout: 5 * time.Second}
	if _, err := Dial(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "no common algorithm") {
		t.Fatalf("a SHA-1-only host without the opt-in: err = %v, want no common algorithm", err)
	}
	cfg.LegacyAlgorithms = true
	c, err := Dial(context.Background(), cfg)
	if err != nil {
		t.Fatalf("with legacy_algorithms: %v", err)
	}
	c.Close()
	// Through known_hosts too, not only a pinned key.
	cfg.HostKey = ""
	cfg.KnownHostsFile = filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(cfg.KnownHostsFile, []byte(sshtest.KnownHostsLine(addr, hostKey)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err = Dial(context.Background(), cfg)
	if err != nil {
		t.Fatalf("with legacy_algorithms and known_hosts: %v", err)
	}
	c.Close()
}

// A pinned RSA host_key never asks for the SHA-1 signature either: it used
// to offer the key's type, which for RSA is ssh-rsa.
func TestPinnedRSAKeyOffersSHA2(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	pub, _ := gossh.NewPublicKey(&rsaKey.PublicKey)
	_, algorithms, err := hostKeyCheck(Config{HostKey: string(gossh.MarshalAuthorizedKey(pub))}, "127.0.0.1:22")
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range algorithms {
		if a == gossh.KeyAlgoRSA {
			t.Fatalf("pinned RSA key offers %v", algorithms)
		}
	}
}

// LoginKey is the key the target accepted: the private key when one is
// given, and with an agent, the one key of several that the server let in.
// A key the server turns down is only asked about, never asked to sign.
func TestLoginKeyIsTheKeyThatLoggedIn(t *testing.T) {
	s := sshtest.New(t)
	accepted, err := gossh.ParsePrivateKey(s.ClientKey)
	if err != nil {
		t.Fatal(err)
	}
	same := func(k gossh.PublicKey) bool {
		return k != nil && string(k.Marshal()) == string(accepted.PublicKey().Marshal())
	}
	if c := dial(t, testConfig(t, s)); !same(c.LoginKey()) {
		t.Fatalf("with private_key, LoginKey = %v", c.LoginKey())
	}

	raw, err := gossh.ParseRawPrivateKey(s.ClientKey)
	if err != nil {
		t.Fatal(err)
	}
	_, other, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	keyring := agent.NewKeyring()
	// The key the server doesn't know is offered first.
	for _, k := range []any{other, raw} {
		if err := keyring.Add(agent.AddedKey{PrivateKey: k}); err != nil {
			t.Fatal(err)
		}
	}
	dir, err := os.MkdirTemp("", "agent")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	l, err := net.Listen("unix", filepath.Join(dir, "sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() { _ = agent.ServeAgent(keyring, conn); conn.Close() }()
		}
	}()
	t.Setenv("SSH_AUTH_SOCK", filepath.Join(dir, "sock"))
	cfg := testConfig(t, s)
	cfg.PrivateKey = nil
	if c := dial(t, cfg); !same(c.LoginKey()) {
		t.Fatalf("with the agent, LoginKey = %v, want the key the server accepted", c.LoginKey())
	}
}

// A wrapped RSA key still signs with SHA-2: x/crypto finds that only through
// AlgorithmSigner, and would otherwise offer the SHA-1 signature.
func TestLoginRecordKeepsAlgorithmSigners(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := gossh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	rec := &loginRecord{}
	wrapped, ok := rec.wrap(signer).(gossh.AlgorithmSigner)
	if !ok {
		t.Fatal("the wrapped RSA signer lost SignWithAlgorithm")
	}
	sig, err := wrapped.SignWithAlgorithm(rand.Reader, []byte("data"), gossh.KeyAlgoRSASHA256)
	if err != nil || sig.Format != gossh.KeyAlgoRSASHA256 {
		t.Fatalf("signature %v, %v", sig, err)
	}
	if rec.get() == nil {
		t.Fatal("signing didn't record the key")
	}
}

// Keys log in with no agent, and are tried after PrivateKey, so a wrong
// private_key_file doesn't stop a key that works.
func TestDialTriesKeys(t *testing.T) {
	s := sshtest.New(t)
	t.Setenv("SSH_AUTH_SOCK", "")
	cfg := testConfig(t, s)
	cfg.Keys, cfg.PrivateKey = [][]byte{cfg.PrivateKey}, nil
	if _, err := dial(t, cfg).Run(context.Background(), "true", nil); err != nil {
		t.Fatal(err)
	}

	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := gossh.MarshalPrivateKey(other, "")
	if err != nil {
		t.Fatal(err)
	}
	cfg.PrivateKey = pem.EncodeToMemory(block)
	if _, err := dial(t, cfg).Run(context.Background(), "true", nil); err != nil {
		t.Fatalf("a wrong private key should fall through to Keys: %v", err)
	}

	cfg.Keys = [][]byte{[]byte("not a key")}
	if _, err := Dial(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "provider's private_keys") {
		t.Fatalf("a bad key should say which: %v", err)
	}
}

// DialRemote reaches a TCP service from the host's side of the connection.
func TestDialRemote(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	srv := sshtest.New(t)
	c := dial(t, testConfig(t, srv))
	conn, err := c.DialRemote(context.Background(), echo.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("read %q, %v", buf, err)
	}
	if _, err := c.DialRemote(context.Background(), "127.0.0.1:1"); err == nil || !strings.Contains(err.Error(), "reaching 127.0.0.1:1") {
		t.Errorf("a closed port: %v", err)
	}
}

// A jump host never has more than maxJumpStartups logins in progress; the
// next waits for one to finish, or gives up with its context.
func TestJumpStartupSlots(t *testing.T) {
	addr := "bastion.test:22"
	// The slots are process-wide, and this test ends holding all of them.
	t.Cleanup(func() { jumpStartups.Delete(addr); jumpStartups.Delete("other.test:22") })
	var held []func()
	for range maxJumpStartups {
		release, err := startupSlot(context.Background(), addr)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, release)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := startupSlot(ctx, addr); err == nil {
		t.Fatal("a login past the limit didn't wait")
	}
	if release, err := startupSlot(context.Background(), "other.test:22"); err != nil {
		t.Fatalf("another jump host shares the limit: %v", err)
	} else {
		release()
	}
	got := make(chan error, 1)
	go func() {
		_, err := startupSlot(context.Background(), addr)
		got <- err
	}()
	held[0]()
	select {
	case err := <-got:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("a released slot wasn't handed on")
	}
}
