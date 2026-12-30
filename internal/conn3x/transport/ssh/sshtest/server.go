// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

// Package sshtest runs an in-process SSH server for tests. It executes
// each command with the local sh, so tests exercise real shell behaviour.
package sshtest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Server is an in-process SSH server that runs each exec request with the
// local sh, in its own working directory.
type Server struct {
	Addr      string
	Host      string
	Port      int
	HostKey   gossh.PublicKey
	ClientKey []byte // PEM private key the server accepts
	Dir       string
	// Env is added to the environment of every command the server runs.
	Env []string
	// Latency delays every write the server makes, to stand in for a
	// distant host.
	Latency time.Duration
	// MaxSessions, when set, caps the sessions open at once on one
	// connection. Like sshd's MaxSessions, a session beyond it is rejected
	// with "open failed".
	MaxSessions int
	// RejectSessions, when set, refuses every session with this reason.
	RejectSessions gossh.RejectionReason
	// IgnoreKeepalives leaves keepalive requests unanswered, like a server
	// that has stopped responding.
	IgnoreKeepalives bool
	// NoPTY refuses PTY requests, as sshd does with PermitTTY no.
	NoPTY bool
	// RC runs before every command, in the same shell, as a login
	// shell's rc file does.
	RC string

	mu       sync.Mutex
	commands []string
	delay    time.Duration
	exec     func(command string, stdin []byte) (stdout string, code int)
	// forwardDelay holds each forward this long before it connects, as a
	// remote that drops packets does.
	forwardDelay time.Duration

	conns      sync.Map // client address: its net.Conn, for Drop
	accepts    atomic.Int64
	forwards   atomic.Int64
	rejections atomic.Int64
	keepalives atomic.Int64
}

// SetDelay holds back everything the server sends by d without slowing
// how fast it sends, like a long link rather than a slow one: unlike
// Latency, writes in flight overlap. It applies to connections accepted
// after it is set.
func (s *Server) SetDelay(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.delay = d
}

// SetExec answers every command with f instead of running it in sh, as a
// device with its own CLI would: f gets the command and all of its stdin,
// and returns what to print and the exit status.
func (s *Server) SetExec(f func(command string, stdin []byte) (stdout string, code int)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.exec = f
}

// SetForwardDelay holds each forward d before it connects to its target.
func (s *Server) SetForwardDelay(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.forwardDelay = d
}

// Rejections is how many sessions the server has refused.
func (s *Server) Rejections() int64 { return s.rejections.Load() }

// Keepalives is how many keepalive requests the server has received.
func (s *Server) Keepalives() int64 { return s.keepalives.Load() }

// Commands are the commands the server has run, in order.
func (s *Server) Commands() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.commands)
}

// slowConn delays each write by the server's Latency.
type slowConn struct {
	net.Conn
	s *Server
}

func (c slowConn) Write(b []byte) (int, error) {
	time.Sleep(c.s.Latency)
	return c.Conn.Write(b)
}

// delayConn delivers each write a fixed delay after it is made.
type delayConn struct {
	net.Conn
	d    time.Duration
	q    chan delayed
	stop chan struct{}
	once sync.Once
}

type delayed struct {
	at time.Time
	b  []byte
}

func newDelayConn(conn net.Conn, d time.Duration) *delayConn {
	c := &delayConn{Conn: conn, d: d, q: make(chan delayed, 4096), stop: make(chan struct{})}
	go func() {
		for {
			select {
			case p := <-c.q:
				time.Sleep(time.Until(p.at))
				if _, err := conn.Write(p.b); err != nil {
					_ = c.Close()
				}
			case <-c.stop:
				return
			}
		}
	}()
	return c
}

func (c *delayConn) Write(b []byte) (int, error) {
	select {
	case c.q <- delayed{time.Now().Add(c.d), bytes.Clone(b)}:
		return len(b), nil
	case <-c.stop:
		return 0, net.ErrClosed
	}
}

func (c *delayConn) Close() error {
	c.once.Do(func() { close(c.stop) })
	return c.Conn.Close()
}

// Drop closes the connection from client without a word, as sshd does
// when it takes a password and the account is refused next, while
// /run/nologin exists. Call it from an auth callback with its RemoteAddr.
func (s *Server) Drop(client net.Addr) {
	if c, ok := s.conns.LoadAndDelete(client.String()); ok {
		_ = c.(net.Conn).Close()
	}
}

// Forwards is how many connections the server has forwarded as a jump host.
func (s *Server) Forwards() int64 { return s.forwards.Load() }

// Accepts is how many TCP connections the server has accepted.
func (s *Server) Accepts() int64 { return s.accepts.Load() }

// Keys are the host key and the client key a test server uses. Creating
// them first lets a test know a host's key before the host exists.
type Keys struct {
	Host      gossh.Signer
	ClientKey []byte // PEM private key the server accepts
	client    gossh.PublicKey
}

// NewKeys generates a host key and a client key.
func NewKeys(t testing.TB) Keys {
	t.Helper()
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, err := gossh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	_, clientPriv, _ := ed25519.GenerateKey(rand.Reader)
	clientSigner, _ := gossh.NewSignerFromKey(clientPriv)
	pemBlock, err := gossh.MarshalPrivateKey(clientPriv, "")
	if err != nil {
		t.Fatal(err)
	}
	return Keys{Host: hostSigner, ClientKey: pemEncode(pemBlock), client: clientSigner.PublicKey()}
}

// Sharing returns these keys accepting other's client key instead, for a
// bastion and the hosts behind it that trust the same key.
func (k Keys) Sharing(other Keys) Keys {
	k.ClientKey, k.client = other.ClientKey, other.client
	return k
}

// KnownHosts writes a known_hosts file trusting these keys at addr.
func (k Keys) KnownHosts(t testing.TB, addr string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(path, []byte(KnownHostsLine(addr, k.Host.PublicKey())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// New starts a server on a free port; it stops when the test ends.
func New(t testing.TB) *Server {
	t.Helper()
	return StartWith(t, "127.0.0.1:0", NewKeys(t))
}

// StartWith starts a server on addr with the given keys.
func StartWith(t testing.TB, addr string, keys Keys) *Server {
	t.Helper()
	return StartAuth(t, addr, keys, nil)
}

// StartAuth is StartWith, with auth changing how the server lets clients
// in, such as a password or keyboard-interactive callback, or no key.
func StartAuth(t testing.TB, addr string, keys Keys, auth func(*gossh.ServerConfig)) *Server {
	t.Helper()
	cfg := &gossh.ServerConfig{
		PublicKeyCallback: func(_ gossh.ConnMetadata, key gossh.PublicKey) (*gossh.Permissions, error) {
			if string(key.Marshal()) == string(keys.client.Marshal()) {
				return nil, nil
			}
			return nil, errors.New("unknown key")
		},
	}
	cfg.AddHostKey(keys.Host)
	if auth != nil {
		auth(cfg)
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	host, port := splitAddr(t, ln.Addr().String())
	s := &Server{
		Addr:      ln.Addr().String(),
		Host:      host,
		Port:      port,
		HostKey:   keys.Host.PublicKey(),
		ClientKey: keys.ClientKey,
		Dir:       t.TempDir(),
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.accepts.Add(1)
			s.mu.Lock()
			d := s.delay
			s.mu.Unlock()
			if d > 0 {
				conn = newDelayConn(conn, d)
			}
			s.conns.Store(conn.RemoteAddr().String(), conn)
			go s.serve(slowConn{conn, s}, cfg)
		}
	}()
	return s
}

func (s *Server) serve(conn net.Conn, cfg *gossh.ServerConfig) {
	_, chans, reqs, err := gossh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	var open atomic.Int64 // sessions open on this connection
	var closing sync.Map  // exited sessions' requests -> their free func
	go func() {
		for req := range reqs {
			if req.Type == "keepalive@openssh.com" {
				s.keepalives.Add(1)
				// Like sshd, answer only once every session the client
				// closed before this request is freed.
				closing.Range(func(k, v any) bool {
					if closed(k.(<-chan *gossh.Request)) {
						v.(func())()
					}
					return true
				})
				if s.IgnoreKeepalives {
					continue
				}
			}
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}()
	for ch := range chans {
		if ch.ChannelType() == "direct-tcpip" {
			go s.forward(ch)
			continue
		}
		if ch.ChannelType() != "session" {
			_ = ch.Reject(gossh.UnknownChannelType, "only sessions and forwarding")
			continue
		}
		if s.RejectSessions != 0 {
			s.rejections.Add(1)
			_ = ch.Reject(s.RejectSessions, "administratively prohibited")
			continue
		}
		if s.MaxSessions > 0 && open.Load() >= int64(s.MaxSessions) {
			// What sshd sends when session_open fails at MaxSessions.
			s.rejections.Add(1)
			_ = ch.Reject(gossh.ConnectionFailed, "open failed")
			continue
		}
		channel, requests, err := ch.Accept()
		if err != nil {
			continue
		}
		open.Add(1)
		free := sync.OnceFunc(func() { open.Add(-1); closing.Delete(requests) })
		exited := func() { closing.Store(requests, free) }
		go s.session(channel, requests, exited, free)
	}
}

// closed drains reqs without blocking and reports whether it is closed,
// which happens once the client's close has arrived.
func closed(reqs <-chan *gossh.Request) bool {
	for {
		select {
		case req, ok := <-reqs:
			if !ok {
				return true
			}
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		default:
			return false
		}
	}
}

// forward connects a direct-tcpip channel to its target, the way a jump
// host does for ssh -J.
func (s *Server) forward(nc gossh.NewChannel) {
	var target struct {
		Host       string
		Port       uint32
		OriginHost string
		OriginPort uint32
	}
	if err := gossh.Unmarshal(nc.ExtraData(), &target); err != nil {
		_ = nc.Reject(gossh.ConnectionFailed, "bad forward request")
		return
	}
	s.mu.Lock()
	delay := s.forwardDelay
	s.mu.Unlock()
	time.Sleep(delay)
	conn, err := net.Dial("tcp", net.JoinHostPort(target.Host, strconv.Itoa(int(target.Port))))
	if err != nil {
		_ = nc.Reject(gossh.ConnectionFailed, err.Error())
		return
	}
	ch, reqs, err := nc.Accept()
	if err != nil {
		conn.Close()
		return
	}
	s.forwards.Add(1)
	go gossh.DiscardRequests(reqs)
	// As sshd does: the channel's EOF shuts only the write side towards the
	// target, so a client that half-closes still gets its reply.
	replied := make(chan struct{})
	go func() { _, _ = io.Copy(ch, conn); _ = ch.CloseWrite(); close(replied) }()
	_, _ = io.Copy(conn, ch)
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	<-replied
	conn.Close()
	ch.Close()
}

// session runs one exec request. free gives the session's place under
// MaxSessions back. As with sshd, that happens only once the client's
// close has arrived, and a little after: a session opened at once may be
// refused, but one opened after a keepalive reply never is.
func (s *Server) session(ch gossh.Channel, reqs <-chan *gossh.Request, exited, free func()) {
	defer free()
	defer func() {
		// exited goes first: the client's keepalive can follow its close
		// as soon as ours is sent, and one that finds the session not yet
		// marked would be answered without freeing it.
		exited()
		ch.Close()
		for req := range reqs {
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}()
	// A PTY merges stderr into stdout. There is no real terminal: the
	// command sees FAKE_PTY=1 and reads stdin from a pipe.
	pty := false
	for req := range reqs {
		if req.Type == "pty-req" {
			pty = !s.NoPTY
			_ = req.Reply(pty, nil)
			continue
		}
		if req.Type != "exec" && req.Type != "shell" {
			_ = req.Reply(false, nil)
			continue
		}
		// A shell request has no command: the login shell reads stdin.
		command := ""
		if req.Type == "exec" {
			cmdLen := binary.BigEndian.Uint32(req.Payload[:4])
			command = string(req.Payload[4 : 4+cmdLen])
		}
		_ = req.Reply(true, nil)
		s.mu.Lock()
		s.commands = append(s.commands, command)
		fake := s.exec
		s.mu.Unlock()

		if fake != nil {
			in, _ := io.ReadAll(ch)
			out, code := fake(command, in)
			_, _ = io.WriteString(ch, out)
			status := make([]byte, 4)
			binary.BigEndian.PutUint32(status, uint32(code))
			_, _ = ch.SendRequest("exit-status", false, status)
			return
		}

		cmd := exec.Command("sh", "-c", s.RC+command)
		if req.Type == "shell" {
			cmd = exec.Command("sh")
		}
		cmd.Dir = s.Dir
		cmd.Env = append(os.Environ(), s.Env...)
		if pty {
			cmd.Env = append(cmd.Env, "FAKE_PTY=1")
		}
		// Stdin goes through an os.Pipe so that, as with sshd, the command
		// can exit without waiting for the client to close its stdin.
		stdin, feed, err := os.Pipe()
		if err != nil {
			return
		}
		go func() { _, _ = io.Copy(feed, ch); feed.Close() }()
		cmd.Stdin = stdin
		cmd.Stdout = ch
		cmd.Stderr = ch.Stderr()
		if pty {
			cmd.Stderr = ch
		}
		code := 0
		err = cmd.Run()
		stdin.Close()
		var exit *exec.ExitError
		switch {
		case err == nil:
		case !errors.As(err, &exit):
			code = 255
		case exit.Sys().(syscall.WaitStatus).Signaled():
			// sshd sends exit-signal, which the client reads as 128 plus
			// the signal; this is the same status, sent directly.
			code = 128 + int(exit.Sys().(syscall.WaitStatus).Signal())
		default:
			code = exit.ExitCode()
		}
		status := make([]byte, 4)
		binary.BigEndian.PutUint32(status, uint32(code))
		_, _ = ch.SendRequest("exit-status", false, status)
		return
	}
}

// KnownHosts writes a known_hosts file trusting the server and returns its path.
func (s *Server) KnownHosts(t testing.TB) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "known_hosts")
	line := KnownHostsLine(s.Addr, s.HostKey)
	if err := os.WriteFile(path, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// KeyFile writes the client private key to a file and returns its path.
func (s *Server) KeyFile(t testing.TB) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(path, s.ClientKey, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func splitAddr(t testing.TB, addr string) (string, int) {
	t.Helper()
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	port, err := net.LookupPort("tcp", p)
	if err != nil {
		t.Fatal(err)
	}
	return h, port
}

func pemEncode(b *pem.Block) []byte { return pem.EncodeToMemory(b) }

// KnownHostsLine formats a known_hosts entry for addr.
func KnownHostsLine(addr string, key gossh.PublicKey) string {
	return knownhosts.Line([]string{knownhosts.Normalize(addr)}, key)
}

// fakeSudo behaves like sudo for the modes the tests need, chosen with
// FAKE_SUDO: "nopasswd", "password:<secret>" or "requiretty". It runs the
// command after "--". Like sudo -S, it writes the -p prompt to stderr
// before reading each password attempt; FAKE_SUDO_SPLIT=1 writes the
// prompt in two pieces, a moment apart. FAKE_SUDO_LOG records every line
// it reads as a password. FAKE_SUDO_CACHE names a file standing for cached
// credentials shared by every session, as with timestamp_type=global: once
// a password has been accepted, sudo asks for none unless given -k.
// FAKE_SUDO_NOPASSWD_RUN=1 stands for a sudoers rule that asks for a
// password in general but not for the command being run: "sudo -n true"
// still fails, and the real command starts without a prompt.
const fakeSudoScript = `#!/bin/sh
nonint=0; stdin=0; prompt=; kill=0
while [ $# -gt 0 ]; do
  case "$1" in
    -n) nonint=1; shift ;;
    -S) stdin=1; shift ;;
    -k) kill=1; shift ;;
    -v) validate=1; shift ;;
    -p) prompt=$2; shift 2 ;;
    --) shift; break ;;
    *) break ;;
  esac
done
case "$FAKE_SUDO" in
  requiretty) echo "sudo: sorry, you must have a tty to run sudo" >&2; exit 1 ;;
  nopasswd) ;;
  password:*)
    want=${FAKE_SUDO#password:}
    if [ $kill = 0 ] && [ -n "$FAKE_SUDO_CACHE" ] && [ -e "$FAKE_SUDO_CACHE" ]; then
      [ "${validate:-0}" = 1 ] && exit 0
      SUDO_USER=fake exec "$@"
    fi
    if [ "$FAKE_SUDO_NOPASSWD_RUN" = 1 ] && [ "$3" != true ]; then SUDO_USER=fake exec "$@"; fi
    if [ $nonint = 1 ]; then echo "sudo: a password is required" >&2; exit 1; fi
    # Like real sudo, read up to three password attempts from stdin.
    tries=0
    while [ $tries -lt 3 ]; do
      [ $tries -gt 0 ] && echo "Sorry, try again." >&2
      if [ "$FAKE_SUDO_SPLIT" = 1 ]; then
        half=$((${#prompt} / 2))
        printf '%s' "$prompt" | head -c "$half" >&2; sleep 0.2
        printf '%s' "$prompt" | tail -c "+$((half + 1))" >&2
      else
        printf '%s' "$prompt" >&2
      fi
      IFS= read -r got || break
      [ -n "$FAKE_SUDO_LOG" ] && printf '%s\n' "$got" >> "$FAKE_SUDO_LOG"
      [ "$got" = "$want" ] && break
      tries=$((tries + 1))
    done
    if [ "$got" != "$want" ]; then echo "sudo: $tries incorrect password attempts" >&2; exit 1; fi
    if [ $kill = 0 ] && [ -n "$FAKE_SUDO_CACHE" ]; then : > "$FAKE_SUDO_CACHE"; fi ;;
esac
[ "${validate:-0}" = 1 ] && exit 0
SUDO_USER=fake exec "$@"
`

// FakeSudo puts a fake sudo first on the PATH of every command the server
// runs. mode is "nopasswd", "password:<secret>" or "requiretty".
func (s *Server) FakeSudo(t testing.TB, mode string) {
	t.Helper()
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "sudo"), []byte(fakeSudoScript), 0o755); err != nil {
		t.Fatal(err)
	}
	s.Env = append(s.Env, "PATH="+bin+":"+os.Getenv("PATH"), "FAKE_SUDO="+mode)
}

// fakeDoasScript behaves like OpenDoas: its refusals are OpenDoas's own
// words. FAKE_DOAS_LOG, when set, gets each command line. Without -n, on
// a PTY, it asks for FAKE_DOAS_PASSWORD with OpenDoas's prompt, as
// fakeAsk does. With FAKE_DOAS_DIR set, an accepted password leaves a
// persist record there named for doas's parent, as OpenDoas's are, and
// -L clears the record for its own parent.
const fakeDoasScript = `#!/bin/sh
[ -n "$FAKE_DOAS_LOG" ] && printf '%s\n' "$*" >> "$FAKE_DOAS_LOG"
if [ "$1" = -L ]; then [ -z "$FAKE_DOAS_DIR" ] || rm -f "$FAKE_DOAS_DIR/$PPID-"*; exit 0; fi
if [ "$1" = -n ]; then
  shift
  [ "$1" = -- ] && shift
  case "$FAKE_DOAS" in
    nopass) ;;
    password) echo "doas: Authentication required" >&2; exit 1 ;;
    deny) echo "doas: Operation not permitted" >&2; exit 1 ;;
  esac
  DOAS_USER=fake exec "$@"
fi
[ "$1" = -- ] && shift
[ "$1" = /bin/sh ] && [ "$2" = -c ] || { echo "fake doas: want /bin/sh -c: $*" >&2; exit 1; }
[ "$FAKE_DOAS" = deny ] && { echo "doas: Operation not permitted" >&2; exit 1; }
if [ "$FAKE_DOAS" = password ]; then
  prompt=$(printf '\rdoas (fake@testhost) password: ')
  ` + fakeAsk + `
  [ "$got" = "$FAKE_DOAS_PASSWORD" ] || { echo "doas: Authentication failed" >&2; exit 1; }
  [ -z "$FAKE_DOAS_DIR" ] || : > "$FAKE_DOAS_DIR/$PPID-fake"
fi
shift 2
script=$1; shift
DOAS_USER=fake exec /bin/sh -c '` + fakeStty + `'"$script" "$@"
`

// fakeAsk is the password prompt fake su and doas share. It needs a PTY,
// as they do, prints $prompt (FAKE_ASK_PROMPT overrides it) and reads a
// line, logged to FAKE_ASK_LOG. FAKE_ASK selects a misbehaviour: "junk"
// prints a line, FAKE_ASK_JUNK or "Last login: never", before the
// prompt, "echo" echoes what it read, as a terminal with echo on would,
// "echohang" echoes it and hangs, "again" asks a second time, "hang"
// never asks.
const fakeAsk = `[ "$FAKE_PTY" = 1 ] || { echo "fake: no terminal" >&2; exit 1; }
  case "$FAKE_ASK" in
    hang) sleep 60; exit 1 ;;
    junk) printf '%s\r\n' "${FAKE_ASK_JUNK:-Last login: never}" ;;
  esac
  printf '%s' "${FAKE_ASK_PROMPT:-$prompt}"
  IFS= read -r got || exit 1
  [ -n "$FAKE_ASK_LOG" ] && printf '%s\n' "$got" >> "$FAKE_ASK_LOG"
  case "$FAKE_ASK" in echo|echohang) printf '%s' "$got" ;; esac
  [ "$FAKE_ASK" = echohang ] && { sleep 60; exit 1; }
  printf '\r\n'
  if [ "$FAKE_ASK" = again ]; then printf '%s' "${FAKE_ASK_PROMPT:-$prompt}"; IFS= read -r got || exit 1; fi`

// fakeStty goes in front of the root shell's script: a stty that
// succeeds, since there's no real terminal, or fails with FAKE_STTY=fail.
const fakeStty = `stty() { [ "$FAKE_STTY" != fail ]; }; `

// fakeSuScript behaves like su -s /bin/sh root -c, with root's password
// FAKE_SU_PASSWORD, and fails the way util-linux su does.
const fakeSuScript = `#!/bin/sh
[ -n "$FAKE_SU_LOG" ] && printf '%s\n' "$*" >> "$FAKE_SU_LOG"
[ "$1 $2 $3 $4" = "-s /bin/sh root -c" ] || { echo "fake su: want -s /bin/sh root -c: $*" >&2; exit 1; }
prompt='Password: '
` + fakeAsk + `
[ "$got" = "$FAKE_SU_PASSWORD" ] || { echo "su: Authentication failure"; exit 1; }
exec /bin/sh -c '` + fakeStty + `'"$5"
`

// FakeSu puts a fake su first on the PATH of every command the server
// runs, taking password as root's.
func (s *Server) FakeSu(t testing.TB, password string) {
	t.Helper()
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "su"), []byte(fakeSuScript), 0o755); err != nil {
		t.Fatal(err)
	}
	s.Env = append(s.Env, "PATH="+bin+":"+os.Getenv("PATH"), "FAKE_SU_PASSWORD="+password)
}

// FakeDoas puts a fake doas first on the PATH of every command the server
// runs. mode is "nopass", "password" (a rule without nopass) or "deny"
// (no rule).
func (s *Server) FakeDoas(t testing.TB, mode string) {
	t.Helper()
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "doas"), []byte(fakeDoasScript), 0o755); err != nil {
		t.Fatal(err)
	}
	s.Env = append(s.Env, "PATH="+bin+":"+os.Getenv("PATH"), "FAKE_DOAS="+mode)
}
