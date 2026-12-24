// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

// Package ssh runs commands on managed hosts over one SSH connection per
// host. Host keys are always verified; there is no way to turn that off.
package ssh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	gossh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
	"golang.org/x/sync/singleflight"

	"github.com/opentofu/opentofu/internal/conn3x/transport"
)

// ErrHostKey is wrapped by every host key verification failure.
var ErrHostKey = errors.New("host key verification failed")

// Config describes how to reach and authenticate to a host.
type Config struct {
	Host       string
	Port       int // default 22
	User       string
	PrivateKey []byte // PEM; empty means use the SSH agent (see dialAgent)
	// Keys are more PEM keys to try, after PrivateKey and before the
	// agent: the provider's private_keys, which are never on disk.
	Keys           [][]byte
	HostKey        string // optional pinned key, in authorized_keys format
	KnownHostsFile string // default ~/.ssh/known_hosts when HostKey is empty
	Timeout        time.Duration
	// Jumps are hosts to connect through first, in order, like ssh -J. Each
	// is checked against KnownHostsFile and uses the same key unless it has
	// its own.
	Jumps []Jump
	// LegacyAlgorithms also offers the target, never a jump host, the SHA-1
	// algorithms an old device may need: ssh-rsa host key signatures,
	// diffie-hellman-group14-sha1 and group-exchange-sha1 key exchange, and
	// hmac-sha1. Modern ones still come first. Classic IOS 15 needs it.
	LegacyAlgorithms bool
	// ProxyCommand, when set, carries the connection over a command's
	// stdin and stdout instead of a TCP socket, as OpenSSH's ProxyCommand,
	// with %h, %p and %r expanded. It can't be combined with Jumps.
	ProxyCommand []string
	// Password, when set, returns the target's login password, which is
	// read only when the server still asks for one after the keys, and
	// sent at most once. Jump hosts never get it. Dial clears what it
	// returns as soon as it has the copy x/crypto sends.
	Password func() ([]byte, error)
}

// Jump is a host to connect through on the way to the target.
type Jump struct {
	Host string
	Port int    // default 22
	User string // default the target's user
	// PrivateKey is this hop's own key, PEM; empty means the target's.
	PrivateKey []byte
}

// ParseJump reads a jump host the way ssh -J writes one: [user@]host[:port],
// with IPv6 addresses in brackets.
func ParseJump(s string) (Jump, error) {
	j := Jump{Port: 22}
	rest := s
	if user, host, ok := strings.Cut(s, "@"); ok {
		j.User, rest = user, host
	}
	host, portText, err := net.SplitHostPort(rest)
	if err != nil {
		host, portText = strings.Trim(rest, "[]"), ""
	}
	if portText != "" {
		p, err := strconv.Atoi(portText)
		if err != nil || p < 1 || p > 65535 {
			return Jump{}, fmt.Errorf("jump host %q: port must be between 1 and 65535", s)
		}
		j.Port = p
	}
	if host == "" || strings.ContainsAny(host, " \t/") || (j.User == "" && strings.Contains(s, "@")) {
		return Jump{}, fmt.Errorf("jump host %q must look like [user@]host[:port]", s)
	}
	j.Host = host
	return j, nil
}

// Result is the outcome of one command.
type Result = transport.Result

// Client has every transport interface; another transport may have only Conn.
var _ interface {
	transport.Conn
	transport.Starter
	transport.Dialer
	transport.Shell
} = (*Client)(nil)

// Client is an open connection to one host. It is safe for concurrent use;
// each Run gets its own session on the shared connection. Sessions beyond
// the cap wait their turn rather than fail.
type Client struct {
	addr  string
	conn  *gossh.Client
	jumps []*gossh.Client // the hops in front of conn, outermost first

	slots   chan struct{} // holds a token for each session open
	timeout time.Duration // for a keepalive's reply; see keepalive

	mu       sync.Mutex
	limit    int  // slots still in use; see shrink
	reported int  // the limit last logged
	closed   int  // sessions closed but not yet given back; see done
	pinging  bool // a goroutine is giving them back

	alive singleflight.Group // the keepalive Alive callers share

	// loginKey is the public key the target accepted for this login.
	loginKey gossh.PublicKey

	shells shells // long-lived shells for Run; see shell.go
	// waiting counts sessions waiting for a slot, which a shell that
	// finishes gives up rather than holding it idle.
	waiting atomic.Int32
}

// LoginKey is the public key this connection logged in to the target with,
// or nil when that isn't known.
func (c *Client) LoginKey() gossh.PublicKey { return c.loginKey }

// defaultMaxSessions caps the sessions open at once on one connection.
// sshd's MaxSessions defaults to 10 and refuses the eleventh. 8 keeps two
// spare, for a session that is still closing when the next opens, such as
// one cancelled while its command was being killed. A server set lower is
// found by being refused; see session.
const defaultMaxSessions = 8

// maxSessions is the cap, from CONN3X_SSH_MAX_SESSIONS when that is set.
func maxSessions() int {
	v := os.Getenv("CONN3X_SSH_MAX_SESSIONS")
	if v == "" {
		return defaultMaxSessions
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 1000 {
		log.Printf("[WARN] conn3x: CONN3X_SSH_MAX_SESSIONS=%q is not a number from 1 to 1000; using %d", v, defaultMaxSessions)
		return defaultMaxSessions
	}
	return n
}

// newClient wraps an authenticated connection.
func newClient(addr string, conn *gossh.Client, jumps []*gossh.Client) *Client {
	n := maxSessions()
	return &Client{addr: addr, conn: conn, jumps: jumps, slots: make(chan struct{}, n), timeout: keepaliveTimeout, limit: n, reported: n}
}

// session waits for a free slot and opens a session in it. The caller
// gives it back with c.done.
//
// A server that allows fewer sessions than the cap refuses the open with
// "open failed". The cap for this connection then drops to the sessions
// already open, and the open waits for one of them to finish and tries
// again. Nothing has run yet, so trying again can't run a command twice;
// it stops once the cap is down to one session.
func (c *Client) session(ctx context.Context) (*gossh.Session, error) {
	for {
		// An idle shell is the one holder of a slot that can give it back
		// on demand; without that, a command with stdin could wait for good
		// behind shells nobody is using.
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		select {
		case c.slots <- struct{}{}:
		default:
			// Counted as waiting first, so a shell that finishes from here
			// on gives its slot up (see runInShell), then any shell already
			// idle is closed.
			c.waiting.Add(1)
			c.closeIdleShell()
			err := c.acquire(ctx)
			c.waiting.Add(-1)
			if err != nil {
				return nil, err
			}
		}
		s, err := c.conn.NewSession()
		if err == nil {
			c.mu.Lock()
			if c.limit < c.reported {
				c.reported = c.limit
				log.Printf("[INFO] conn3x: %s refused a session; opening at most %d at once", c.addr, c.limit)
			}
			c.mu.Unlock()
			return s, nil
		}
		if !tooManySessions(err) || !c.shrink() {
			c.release()
			return nil, fmt.Errorf("ssh %s: opening session: %w", c.addr, err)
		}
	}
}

func (c *Client) acquire(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err // select would pick a free slot half the time
	}
	select {
	case c.slots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *Client) release() { <-c.slots }

// keepaliveTimeout is how long a keepalive waits for the server to answer.
// Tests shorten it on their own client's timeout field.
const keepaliveTimeout = 30 * time.Second

// done closes a session and frees its slot once the server has freed it
// too. sshd counts a session against MaxSessions until it has read the
// client's close and cleaned up, so a new session opened at once can be
// refused. A reply to a request sent after the close proves sshd is past
// it; waiting for that happens in the background, so the caller doesn't.
//
// Keepalives that want a reply go out one at a time, so one per session
// would free slots a round trip apart. Instead one keepalive frees every
// session closed before it was sent.
func (c *Client) done(s *gossh.Session) {
	_ = s.Close()
	c.mu.Lock()
	c.closed++
	start := !c.pinging
	c.pinging = true
	c.mu.Unlock()
	if start {
		go c.ping()
	}
}

// ping frees closed sessions' slots, a keepalive round trip at a time,
// until there are none left.
func (c *Client) ping() {
	for {
		c.mu.Lock()
		n := c.closed
		c.closed = 0
		if n == 0 {
			c.pinging = false
			c.mu.Unlock()
			return
		}
		c.mu.Unlock()
		c.keepalive()
		for ; n > 0; n-- {
			c.release()
		}
	}
}

// keepalive waits for the server to answer a keepalive. A server that
// hasn't answered within c.timeout is taken for gone: the connection is
// closed, so the pool dials a new one and commands waiting for a slot
// fail rather than hang. It reports whether the server answered.
func (c *Client) keepalive() bool {
	answered := make(chan error, 1)
	go func() {
		_, _, err := c.conn.SendRequest("keepalive@openssh.com", true, nil)
		answered <- err
	}()
	select {
	case err := <-answered:
		return err == nil
	case <-time.After(c.timeout):
		log.Printf("[WARN] conn3x: %s did not answer a keepalive in %s; closing the connection", c.addr, c.timeout)
		_ = c.Close()
		<-answered
		return false
	}
}

// shrink lowers the cap after the server refused a session: the slot the
// caller holds and every free one go out of use for good, leaving one per
// session still open. It reports false, changing nothing, when the cap is
// already one.
func (c *Client) shrink() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.limit <= 1 {
		return false
	}
	c.limit--
	for free := true; free && c.limit > 1; {
		select {
		case c.slots <- struct{}{}:
			c.limit--
		default:
			free = false
		}
	}
	log.Printf("[DEBUG] conn3x: %s refused a session; opening at most %d at once", c.addr, c.limit)
	return true
}

// tooManySessions recognizes sshd refusing a session at MaxSessions.
func tooManySessions(err error) bool {
	var open *gossh.OpenChannelError
	return errors.As(err, &open) && open.Reason == gossh.ConnectionFailed && open.Message == "open failed"
}

// Dial connects and authenticates, verifying the host key first.
func Dial(ctx context.Context, cfg Config) (*Client, error) {
	if cfg.Port == 0 {
		cfg.Port = 22
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 15 * time.Second
	}
	if len(cfg.ProxyCommand) > 0 && len(cfg.Jumps) > 0 {
		return nil, errors.New("proxy_command and jump hosts can't be combined: each is a way to reach the host; use one")
	}
	if pw, ok := ctx.Value(passwordKey{}).([]byte); ok && cfg.Password == nil {
		cfg.Password = func() ([]byte, error) { return slices.Clone(pw), nil }
	}
	login := &loginRecord{}
	auth, agentConn, err := authMethod(cfg, login)
	var noAgent agentError
	if errors.As(err, &noAgent) && cfg.Password != nil {
		auth, err = nil, nil // the password alone can log in to the target
	}
	if err != nil {
		return nil, fmt.Errorf("ssh %s: %w", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), err)
	}
	if agentConn != nil {
		// Every hop's handshake is over when Dial returns, and nothing
		// after it signs.
		defer agentConn.Close()
	}
	caller := ctx // a wait for another login's answer ends with it, not the timeout
	ctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()

	// Each hop is reached through the one before it; the last is the target.
	hops := make([]Config, 0, len(cfg.Jumps)+1)
	for _, j := range cfg.Jumps {
		hop := Config{Host: j.Host, Port: j.Port, User: j.User, PrivateKey: j.PrivateKey, Keys: cfg.Keys, KnownHostsFile: cfg.KnownHostsFile}
		if hop.Port == 0 {
			hop.Port = 22
		}
		if hop.User == "" {
			hop.User = cfg.User
		}
		hops = append(hops, hop)
	}
	hops = append(hops, cfg)

	var via []*gossh.Client
	closeAll := func() {
		for i := len(via) - 1; i >= 0; i-- {
			via[i].Close()
		}
	}
	for i, hop := range hops {
		addr := net.JoinHostPort(hop.Host, strconv.Itoa(hop.Port))
		hostKeyCallback, algorithms, err := hostKeyCheck(hop, addr)
		if err != nil {
			closeAll()
			return nil, err
		}
		hopAuth := auth
		if i < len(cfg.Jumps) && len(hop.PrivateKey) > 0 {
			// A hop's own key never opens the agent.
			if hopAuth, _, err = authMethod(hop, nil); err != nil {
				closeAll()
				return nil, fmt.Errorf("ssh %s: %w", addr, err)
			}
		}
		var methods []gossh.AuthMethod
		if hopAuth != nil {
			methods = append(methods, hopAuth)
		} else if i < len(cfg.Jumps) {
			closeAll() // a jump host logs in with a key only
			return nil, fmt.Errorf("ssh %s: %w", addr, noAgent)
		}
		// Only the target, the last hop, has a password: keys go first,
		// and x/crypto checks the host key before any method is tried.
		var pw *passwordLogin
		if hop.Password != nil {
			pw = &passwordLogin{ctx: caller, addr: addr, user: hop.User, get: hop.Password, wait: cfg.Timeout}
			methods = append(methods, pw.methods()...)
		}
		release := func() {}
		if i < len(cfg.Jumps) {
			if release, err = startupSlot(ctx, addr); err != nil {
				closeAll()
				return nil, fmt.Errorf("ssh %s: %w", addr, err)
			}
		}
		var raw net.Conn
		var proxy *proxyConn
		switch {
		case len(hop.ProxyCommand) > 0:
			var args []string
			if args, err = ExpandProxyCommand(hop.ProxyCommand, hop.Host, hop.Port, hop.User); err == nil {
				proxy, err = dialProxy(args, addr)
				raw = proxy
			}
		case len(via) == 0:
			raw, err = (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		default:
			raw, err = via[len(via)-1].DialContext(ctx, "tcp", addr)
		}
		if err != nil {
			release()
			closeAll()
			return nil, fmt.Errorf("ssh %s: %w", addr, err)
		}
		deadline, _ := ctx.Deadline()
		hd := &handshakeDeadline{conn: raw}
		hd.set(deadline)
		if pw != nil {
			pw.extend = func() { hd.set(time.Now().Add(cfg.Timeout)) }
			pw.pause = hd.pause
			pw.conn = &countingConn{Conn: raw}
			raw = pw.conn
		}
		clientCfg := &gossh.ClientConfig{
			User:              hop.User,
			Auth:              methods,
			HostKeyCallback:   hostKeyCallback,
			HostKeyAlgorithms: algorithms,
			Timeout:           cfg.Timeout,
		}
		if pw != nil {
			clientCfg.AuthCallback = pw.after
		}
		if hop.LegacyAlgorithms {
			clientCfg.Config = legacyConfig()
			if len(clientCfg.HostKeyAlgorithms) == 0 {
				// Nothing recorded yet: the defaults, plus ssh-rsa.
				clientCfg.HostKeyAlgorithms = append(slices.Clone(gossh.SupportedAlgorithms().HostKeys), gossh.KeyAlgoRSA)
			}
		}
		conn, chans, reqs, err := gossh.NewClientConn(raw, addr, clientCfg)
		release()
		if hd.stop() { // the timer closed the connection
			if err == nil {
				conn.Close()
				err = errors.New("the connection closed")
			}
			err = fmt.Errorf("%w: no login within %s (%v)", os.ErrDeadlineExceeded, cfg.Timeout, err)
		}
		if pw != nil {
			err = pw.done(err)
		}
		if err != nil {
			raw.Close()
			if proxy != nil && proxy.Stderr() != "" {
				err = fmt.Errorf("%w; proxy_command said: %s", err, proxy.Stderr())
			}
			closeAll()
			return nil, fmt.Errorf("ssh %s: %w", addr, err)
		}
		_ = raw.SetDeadline(time.Time{})
		via = append(via, gossh.NewClient(conn, chans, reqs))
	}
	target := via[len(via)-1]
	c := newClient(net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), target, via[:len(via)-1])
	// The target authenticates last, so what signed last is its login key.
	c.loginKey = login.get()
	return c, nil
}

// handshakeDeadline ends a handshake at its deadline. A connection to a
// host behind a jump host is an SSH channel, which takes no deadline, so
// where SetDeadline fails the connection is closed from a timer instead;
// otherwise a host that stalls mid-login would hold the dial for good.
type handshakeDeadline struct {
	conn  net.Conn
	timer *time.Timer // set where conn takes no deadline
	armed bool        // the timer is running
	fired atomic.Bool
}

// set moves the deadline to at. Only the dialing goroutine calls set,
// pause and stop.
func (d *handshakeDeadline) set(at time.Time) {
	if d.conn.SetDeadline(at) == nil {
		return
	}
	d.armed = true
	if d.timer == nil {
		d.timer = time.AfterFunc(time.Until(at), func() {
			_ = d.conn.Close()
			d.fired.Store(true)
		})
		return
	}
	d.timer.Reset(time.Until(at))
}

// pause holds the timer while a login waits for another's answer, which
// has a limit of its own; set starts it again. A deadline that conn takes
// can pass meanwhile, as set moves it on before conn is used again.
func (d *handshakeDeadline) pause() {
	if d.timer != nil && d.armed {
		d.armed = !d.timer.Stop() // false: it has fired, or is firing
	}
}

// stop ends the timer and reports whether it closed, or is closing, the
// connection: a running timer that Stop can't stop has started to fire.
func (d *handshakeDeadline) stop() bool {
	if d.timer != nil && d.armed && !d.timer.Stop() {
		return true
	}
	return d.fired.Load()
}

// maxJumpStartups is how many logins Conn3x has in progress through one
// jump host at once. sshd's MaxStartups refuses unauthenticated connections
// past 10 by default, and every host behind a bastion opens its own
// connection to it, so a fleet at any -parallelism would trip it.
const maxJumpStartups = 8

var jumpStartups sync.Map // address: chan struct{} of maxJumpStartups slots

// startupSlot waits for a free login slot on the jump host at addr. release
// gives it back once the login there is done.
func startupSlot(ctx context.Context, addr string) (release func(), err error) {
	v, _ := jumpStartups.LoadOrStore(addr, make(chan struct{}, maxJumpStartups))
	slots := v.(chan struct{})
	select {
	case slots <- struct{}{}:
		return func() { <-slots }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// hostKeyCheck returns the verification callback and, for known_hosts, the
// key algorithms recorded for this host so the server offers a key we can
// actually check rather than one we have no record of.
func hostKeyCheck(cfg Config, addr string) (gossh.HostKeyCallback, []string, error) {
	if cfg.HostKey != "" {
		pinned, _, _, _, err := gossh.ParseAuthorizedKey([]byte(cfg.HostKey))
		if err != nil {
			return nil, nil, fmt.Errorf("%w: host_key for %s is not a valid public key: %v", ErrHostKey, addr, err)
		}
		return func(_ string, _ net.Addr, key gossh.PublicKey) error {
			if !bytes.Equal(key.Marshal(), pinned.Marshal()) {
				return fmt.Errorf("%w: %s presented a %s key that does not match the pinned host_key", ErrHostKey, addr, key.Type())
			}
			return nil
		}, algorithmsFor(pinned.Type(), cfg.LegacyAlgorithms), nil
	}

	file, check, err := knownHosts(cfg, addr)
	if err != nil {
		return nil, nil, err
	}

	var algorithms []string
	for _, k := range recorded(check, addr) {
		algorithms = append(algorithms, algorithmsFor(k.Type(), cfg.LegacyAlgorithms)...)
	}

	return func(hostname string, remote net.Addr, key gossh.PublicKey) error {
		err := check(hostname, remote, key)
		var ke *knownhosts.KeyError
		switch {
		case err == nil:
			return nil
		case errors.As(err, &ke) && len(ke.Want) == 0:
			return fmt.Errorf("%w: %s is not in %s; verify its key and add it, for example with ssh-keyscan", ErrHostKey, addr, file)
		case errors.As(err, &ke):
			return fmt.Errorf("%w: the host key for %s changed since it was recorded in %s", ErrHostKey, addr, file)
		default:
			return fmt.Errorf("%w: %s: %v", ErrHostKey, addr, err)
		}
	}, algorithms, nil
}

// KnownKeys returns the host keys cfg's target is trusted with: its pinned
// host_key, or the keys its known_hosts file records for its address. None
// means the address isn't recorded.
func KnownKeys(cfg Config) ([]gossh.PublicKey, error) {
	if cfg.Port == 0 {
		cfg.Port = 22
	}
	if cfg.HostKey != "" {
		pinned, _, _, _, err := gossh.ParseAuthorizedKey([]byte(cfg.HostKey))
		if err != nil {
			return nil, err
		}
		return []gossh.PublicKey{pinned}, nil
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	_, check, err := knownHosts(cfg, addr)
	if err != nil {
		return nil, err
	}
	return recorded(check, addr), nil
}

func knownHosts(cfg Config, addr string) (string, gossh.HostKeyCallback, error) {
	file := cfg.KnownHostsFile
	if file == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", nil, fmt.Errorf("%w: no known_hosts file and no home directory: %v", ErrHostKey, err)
		}
		file = filepath.Join(home, ".ssh", "known_hosts")
	}
	check, err := knownhosts.New(file)
	if err != nil {
		return "", nil, fmt.Errorf("%w: cannot read known_hosts file %s for %s: %v", ErrHostKey, file, addr, err)
	}
	return file, check, nil
}

// recorded asks check about a key no host has, so it answers with the keys
// it does have for addr.
func recorded(check gossh.HostKeyCallback, addr string) []gossh.PublicKey {
	var keys []gossh.PublicKey
	var keyErr *knownhosts.KeyError
	if err := check(addr, &net.TCPAddr{IP: net.IPv4zero}, probeKey{}); errors.As(err, &keyErr) {
		for _, k := range keyErr.Want {
			keys = append(keys, k.Key)
		}
	}
	return keys
}

// algorithmsFor lists the signature algorithms a host key type can use. An
// RSA key signs with SHA-2 only: "ssh-rsa" is the SHA-1 signature, which
// OpenSSH has refused by default since 8.8 and every sshd since 7.2 can
// do without. legacy adds it, last.
func algorithmsFor(keyType string, legacy bool) []string {
	if keyType == gossh.KeyAlgoRSA {
		if legacy {
			return []string{gossh.KeyAlgoRSASHA512, gossh.KeyAlgoRSASHA256, gossh.KeyAlgoRSA}
		}
		return []string{gossh.KeyAlgoRSASHA512, gossh.KeyAlgoRSASHA256}
	}
	return []string{keyType}
}

// legacyConfig is the algorithms LegacyAlgorithms adds to the defaults,
// after them, so a host that speaks both still gets the modern ones.
func legacyConfig() gossh.Config {
	def := gossh.SupportedAlgorithms()
	return gossh.Config{
		KeyExchanges: append(slices.Clone(def.KeyExchanges), gossh.InsecureKeyExchangeDH14SHA1, gossh.InsecureKeyExchangeDHGEXSHA1),
		MACs:         append(slices.Clone(def.MACs), gossh.HMACSHA1),
	}
}

// probeKey never matches anything; checking it reveals which keys are known.
type probeKey struct{}

func (probeKey) Type() string                          { return "conn3x-probe" }
func (probeKey) Marshal() []byte                       { return []byte("conn3x-probe") }
func (probeKey) Verify([]byte, *gossh.Signature) error { return errors.New("probe key") }

// authMethod returns how to authenticate as cfg says and, when that is the
// SSH agent, the connection to it. The agent is needed only during the
// handshake, so the caller closes that connection once it is done.
//
// login, when not nil, learns which key logged in: public key
// authentication asks a key to sign only once the server has accepted it,
// so the key that signed is the one the server let in.
func authMethod(cfg Config, login *loginRecord) (gossh.AuthMethod, net.Conn, error) {
	var extra []gossh.Signer
	for _, k := range cfg.Keys {
		signer, err := gossh.ParsePrivateKey(k)
		if err != nil {
			return nil, nil, fmt.Errorf("parsing one of the provider's private_keys: %w", err)
		}
		extra = append(extra, login.wrap(signer))
	}
	if len(cfg.PrivateKey) > 0 {
		signer, err := gossh.ParsePrivateKey(cfg.PrivateKey)
		if err != nil {
			return nil, nil, fmt.Errorf("parsing private_key: %w", err)
		}
		return gossh.PublicKeys(append([]gossh.Signer{login.wrap(signer)}, extra...)...), nil, nil
	}
	conn, err := dialAgent(strings.TrimSpace(os.Getenv("SSH_AUTH_SOCK")))
	if err != nil {
		if len(extra) > 0 {
			return gossh.PublicKeys(extra...), nil, nil // no agent, but keys enough
		}
		return nil, nil, agentError{err}
	}
	agentSigners := agent.NewClient(conn).Signers
	return gossh.PublicKeysCallback(func() ([]gossh.Signer, error) {
		signers, err := agentSigners()
		for i, s := range signers {
			signers[i] = login.wrap(s)
		}
		return append(slices.Clone(extra), signers...), err
	}), conn, nil
}

// loginRecord remembers the last key that signed for a login.
type loginRecord struct {
	mu  sync.Mutex
	key gossh.PublicKey
}

func (l *loginRecord) set(k gossh.PublicKey) {
	l.mu.Lock()
	l.key = k
	l.mu.Unlock()
}

func (l *loginRecord) get() gossh.PublicKey {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.key
}

// wrap returns s, recording into l each time it signs. It keeps the
// interfaces s has: x/crypto picks an RSA key's SHA-2 signature only
// through AlgorithmSigner and MultiAlgorithmSigner, and without them would
// fall back to the SHA-1 one servers now refuse.
func (l *loginRecord) wrap(s gossh.Signer) gossh.Signer {
	if l == nil {
		return s
	}
	base := recordingSigner{Signer: s, login: l}
	switch t := s.(type) {
	case gossh.MultiAlgorithmSigner:
		return recordingMultiSigner{recordingAlgSigner{base, t}, t}
	case gossh.AlgorithmSigner:
		return recordingAlgSigner{base, t}
	}
	return base
}

type recordingSigner struct {
	gossh.Signer
	login *loginRecord
}

func (r recordingSigner) Sign(rand io.Reader, data []byte) (*gossh.Signature, error) {
	sig, err := r.Signer.Sign(rand, data)
	if err == nil {
		r.login.set(r.PublicKey())
	}
	return sig, err
}

type recordingAlgSigner struct {
	recordingSigner
	alg gossh.AlgorithmSigner
}

func (r recordingAlgSigner) SignWithAlgorithm(rand io.Reader, data []byte, algorithm string) (*gossh.Signature, error) {
	sig, err := r.alg.SignWithAlgorithm(rand, data, algorithm)
	if err == nil {
		r.login.set(r.PublicKey())
	}
	return sig, err
}

type recordingMultiSigner struct {
	recordingAlgSigner
	multi gossh.MultiAlgorithmSigner
}

func (r recordingMultiSigner) Algorithms() []string { return r.multi.Algorithms() }

// agentError is a failure to reach the SSH agent. It can wrap a net.Error,
// but waiting for the host won't start an agent, so DialWait doesn't retry it.
type agentError struct{ err error }

func (e agentError) Error() string { return e.err.Error() }
func (e agentError) Unwrap() error { return e.err }

// Prelude starts every command Run and Become.Run hand to /bin/sh. The C
// locale keeps output parseable. umask 022 keeps the login umask out of
// what conn3x creates: pam_umask applies a hardened UMASK 027 from
// /etc/login.defs to every session, root's included, and sudo keeps it,
// so the parents "mkdir -p" made came out 0750 root:root and other users
// couldn't reach what was below them. An explicit mode still wins, and
// mktemp makes its files 0600 whatever the umask.
const Prelude = "export LC_ALL=C; umask 022; "

// RootPath is the PATH every shell become starts as root sets before
// anything else. Without it, a sudoers file with no secure_path, or a doas
// rule with setenv { PATH }, hands root the login user's PATH, and a sed or id the
// login user put in ~/bin would run as root. Every directory in it belongs
// to root: the usual ones, then NixOS's and Guix's system profiles and
// snap's.
const RootPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:" +
	"/run/wrappers/bin:/run/current-system/sw/bin:/nix/var/nix/profiles/default/bin:" +
	"/run/current-system/profile/sbin:/run/current-system/profile/bin:/snap/bin"

// RootPrelude sets RootPath; it goes first in every root shell.
const RootPrelude = "PATH=" + RootPath + "; export PATH; "

// Run executes cmd with /bin/sh in the C locale under umask 022, feeding it
// stdin. A non-zero exit status is reported in Result, not as an error.
func (c *Client) Run(ctx context.Context, cmd string, stdin []byte) (Result, error) {
	if stdin == nil && shellsEnabled() {
		if res, ok, err := c.runInShell(ctx, cmd); ok {
			return res, err
		}
	}
	c.trimShells()
	res, err := c.exec(ctx, "LC_ALL=C exec /bin/sh -c "+LoginQuote(Prelude+cmd), stdin)
	if err == nil {
		c.shells.mu.Lock()
		c.shells.ready = true
		c.shells.mu.Unlock()
	}
	if err == nil && res.ExitCode != 0 && windowsShellRefused(res.Stderr) {
		return res, fmt.Errorf("ssh %s: %w", c.addr, ErrWindowsHost)
	}
	if err == nil && res.ExitCode != 0 && cshRefused(res.Stderr) {
		return res, fmt.Errorf("ssh %s: %w", c.addr, ErrCshLoginShell)
	}
	return res, err
}

// rawGrace is how long past its deadline RunRaw waits for a session to end
// before giving up on the whole connection.
const rawGrace = 10 * time.Second

// RunRaw executes cmd exactly as given, with no shell or locale around it,
// which is what a host without /bin/sh needs. ctx must carry a deadline, and
// RunRaw refuses one without: on Windows a read of stdin can hang, and when it
// does the connection may stop answering too, so even the kill sent at the
// deadline can block. If that happens the connection is closed, and the pool
// dials a new one for the next caller.
func (c *Client) RunRaw(ctx context.Context, cmd string, stdin []byte) (Result, error) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return Result{}, fmt.Errorf("ssh %s: RunRaw needs a context with a deadline", c.addr)
	}
	stop := time.AfterFunc(time.Until(deadline)+rawGrace, func() { _ = c.Close() })
	defer stop.Stop()
	return c.exec(ctx, cmd, stdin)
}

// RunShell is RunRaw with a shell request instead of a command: the login's
// own shell reads stdin, as it does for ssh -T with no command. A Junos CLI
// login needs it, since a command on an exec channel there runs alone and
// stdin goes unread. Its deadline rules are RunRaw's.
func (c *Client) RunShell(ctx context.Context, stdin []byte) (Result, error) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return Result{}, fmt.Errorf("ssh %s: RunShell needs a context with a deadline", c.addr)
	}
	stop := time.AfterFunc(time.Until(deadline)+rawGrace, func() { _ = c.Close() })
	defer stop.Stop()
	return c.start(ctx, stdin, "shell", func(s *gossh.Session) error { return s.Shell() })
}

// exec runs a command line as given in a new session, feeding it stdin.
func (c *Client) exec(ctx context.Context, cmd string, stdin []byte) (Result, error) {
	return c.start(ctx, stdin, "command", func(s *gossh.Session) error { return s.Start(cmd) })
}

// start runs a new session begun by begin, feeding it stdin.
func (c *Client) start(ctx context.Context, stdin []byte, what string, begin func(*gossh.Session) error) (Result, error) {
	session, err := c.session(ctx)
	if err != nil {
		return Result{}, err
	}
	defer c.done(session)

	// A host that prints without end mustn't fill the controller's memory:
	// past MaxOutput the command is killed.
	var over atomic.Bool
	stop := sync.OnceFunc(func() {
		over.Store(true)
		_ = session.Signal(gossh.SIGKILL)
		session.Close()
	})
	stdout, stderr := capped{stop: stop, max: MaxOutput}, capped{stop: stop, max: MaxOutput}
	session.Stdout = &stdout
	session.Stderr = &stderr
	session.Stdin = bytes.NewReader(stdin)

	if err := begin(session); err != nil {
		return Result{}, fmt.Errorf("ssh %s: starting %s: %w", c.addr, what, err)
	}
	done := make(chan error, 1)
	go func() { done <- session.Wait() }()

	select {
	case <-ctx.Done():
		_ = session.Signal(gossh.SIGKILL)
		session.Close()
		return Result{}, ctx.Err()
	case err := <-done:
		if over.Load() {
			return Result{}, c.overOutput()
		}
		res := Result{Stdout: stdout.buf.Bytes(), Stderr: stderr.buf.Bytes()}
		var exitErr *gossh.ExitError
		switch {
		case err == nil:
			return res, nil
		case errors.As(err, &exitErr):
			res.ExitCode = exitErr.ExitStatus()
			return res, nil
		default:
			return res, fmt.Errorf("ssh %s: %w", c.addr, err)
		}
	}
}

// ErrWindowsHost is what Run reports when the host's shell is cmd.exe or
// PowerShell, so nothing written for /bin/sh can run there.
var ErrWindowsHost = errors.New("this is a Windows host, and this step's module only runs on Linux. Use a windows_* step instead")

// windowsCommandNotFound matches how cmd.exe and PowerShell name the first
// word of what Run sends when they can't find it. Message text is localised,
// but the quoted word survives translation.
var windowsCommandNotFound = regexp.MustCompile(`^(?:LC_ALL=C : |['"\x{201c}\x{201e}\x{ab}]LC_ALL['"\x{201d}\x{201c}\x{bb}] )`)

// ErrCshLoginShell is what Run reports when the SSH user's login shell is
// csh or tcsh. sshd hands every command to the login shell first, and
// those take neither the LC_ALL=C in front of it nor a line break inside
// quotes, which most of Conn3x's scripts have (#1126).
var ErrCshLoginShell = errors.New("the SSH user's login shell is csh or tcsh, which can't run Conn3x's commands. Give the user a POSIX shell or fish, such as with chsh -s /bin/sh <user>, or log in as a user that has one")

// cshRefused reports whether stderr is csh or tcsh refusing a command:
// the LC_ALL=C prefix every Run starts with, or, for a script with a line
// break, the quote around it, which they reject before running anything.
// tcsh translates both, so this matches what every translation keeps: the
// prefix's name, which no POSIX shell or fish prints since they take it,
// and, on the first line, three single quotes in a row, its quoting of the
// quote it couldn't match, in a sentence ending in a full stop. Lines
// after it can be other complaints about the same script.
func cshRefused(stderr []byte) bool {
	s := bytes.TrimSpace(stderr)
	if bytes.HasPrefix(s, []byte("LC_ALL=C: ")) {
		return true
	}
	first, _, _ := bytes.Cut(s, []byte("\n"))
	first = bytes.TrimSpace(first)
	return bytes.Contains(first, []byte("'''")) && bytes.HasSuffix(first, []byte("."))
}

// windowsShellRefused reports whether stderr is a Windows shell refusing the
// wrapper around Run's command.
func windowsShellRefused(stderr []byte) bool {
	s := bytes.TrimSpace(stderr)
	if bytes.HasPrefix(s, []byte("#< CLIXML")) { // PowerShell's serialized stderr
		return bytes.Contains(s, []byte("LC_ALL=C"))
	}
	return windowsCommandNotFound.Match(s)
}

// Process is a command started with Start. Reading reads its stdout and
// writing writes its stdin.
type Process struct {
	addr    string
	session *gossh.Session
	done    func() // closes the session and gives its slot back, once
	stdin   io.WriteCloser
	stdout  io.Reader
	stderr  syncBuffer
}

// Start runs cmd as given, without a PTY, and leaves its stdin and stdout
// open for the caller. Unlike Run it adds no shell or locale around cmd.
func (c *Client) Start(ctx context.Context, cmd string) (transport.Process, error) {
	p, err := c.startProcess(ctx, cmd)
	if err != nil {
		return nil, err // not a typed nil in the interface
	}
	return p, nil
}

// StartShell is Start with a shell request instead of a command: the
// login's own shell, such as a network device's CLI, reads stdin as it
// arrives, so the caller can wait for a prompt before it answers.
func (c *Client) StartShell(ctx context.Context) (transport.Process, error) {
	p, err := c.startSession(ctx, "shell", func(s *gossh.Session) error { return s.Shell() })
	if err != nil {
		return nil, err
	}
	return p, nil
}

func (c *Client) startProcess(ctx context.Context, cmd string) (*Process, error) {
	return c.startSession(ctx, "command", func(s *gossh.Session) error { return s.Start(cmd) })
}

func (c *Client) startSession(ctx context.Context, what string, begin func(*gossh.Session) error) (*Process, error) {
	session, err := c.session(ctx)
	if err != nil {
		return nil, err
	}
	p := &Process{addr: c.addr, session: session, done: sync.OnceFunc(func() { c.done(session) })}
	session.Stderr = &p.stderr
	var stdin io.WriteCloser
	if stdin, err = session.StdinPipe(); err == nil {
		p.stdin = &closeOnce{WriteCloser: stdin}
		p.stdout, err = session.StdoutPipe()
	}
	if err == nil {
		err = begin(session)
	}
	if err != nil {
		p.done()
		return nil, fmt.Errorf("ssh %s: starting %s: %w", c.addr, what, err)
	}
	return p, nil
}

func (p *Process) Read(b []byte) (int, error)  { return p.stdout.Read(b) }
func (p *Process) Write(b []byte) (int, error) { return p.stdin.Write(b) }

// Stderr is a snapshot of everything the command has written to stderr so
// far. Nothing signals new output; a caller waiting for some, such as a
// sudo prompt, has to call it again.
func (p *Process) Stderr() []byte { return p.stderr.Bytes() }

// closeOnce closes its writer one time. Whoever writes a command's input
// closes it when done, and so does Process.Close: two closes at once race
// inside the SSH channel.
type closeOnce struct {
	io.WriteCloser
	once sync.Once
	err  error
}

func (c *closeOnce) Close() error {
	c.once.Do(func() { c.err = c.WriteCloser.Close() })
	return c.err
}

// Wait waits for the command to exit. A non-zero exit is an error.
func (p *Process) Wait() error {
	if err := p.session.Wait(); err != nil {
		return fmt.Errorf("ssh %s: %w", p.addr, err)
	}
	return nil
}

// Close ends the command's stdin and the session, freeing its slot.
func (p *Process) Close() error {
	_ = p.stdin.Close()
	err := p.session.Close()
	p.done()
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

// MaxOutput is the most Run and RunRaw keep of a command's standard output,
// and of its standard error. It leaves room for the largest file the agent
// returns, 255 MiB, in base64.
var MaxOutput = 384 << 20

// overOutput is the error for a command killed at MaxOutput.
func (c *Client) overOutput() error {
	return fmt.Errorf("ssh %s: the command printed more than %d MiB, the most conn3x reads from one command on a host", c.addr, MaxOutput>>20)
}

// capped is a buffer that calls stop, once, when a write would take it
// past max, and keeps nothing more. max is MaxOutput as it was when the
// command started: the session's copy goroutines write here, and can run
// after the command's caller has moved on.
type capped struct {
	buf  bytes.Buffer
	stop func()
	max  int
}

func (c *capped) Write(p []byte) (int, error) {
	if c.buf.Len()+len(p) > c.max {
		c.stop()
		return 0, errors.New("output limit reached")
	}
	return c.buf.Write(p)
}

// maxProcessStderr is the most a Process keeps of its command's standard
// error, which is read for a sudo prompt and for what a failure said. A
// refusal can come after a long login banner, so it's well past any real
// one.
const maxProcessStderr = 16 << 20

// syncBuffer is a bytes.Buffer safe to write and read at the same time. It
// keeps the first maxProcessStderr bytes and drops the rest.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if room := maxProcessStderr - b.buf.Len(); room < len(p) {
		b.buf.Write(p[:max(room, 0)])
		return len(p), nil
	}
	return b.buf.Write(p)
}

func (b *syncBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return bytes.Clone(b.buf.Bytes())
}

// Addr is the host and port the client is connected to.
func (c *Client) Addr() string { return c.addr }

// Alive reports whether the connection still answers a keepalive, and
// closes it if no answer comes in time; see keepalive.
// Callers checking at once share one: keepalives go out one at a time, so
// one each would queue a round trip per caller.
func (c *Client) Alive() bool {
	ok, _, _ := c.alive.Do("", func() (any, error) { return c.keepalive(), nil })
	return ok.(bool)
}

// DialRemote opens a TCP connection to addr from the host, over this SSH
// connection (a direct-tcpip channel, as ssh -L uses), so the controller
// reaches what only the host can, such as a database on its loopback.
func (c *Client) DialRemote(ctx context.Context, addr string) (net.Conn, error) {
	conn, err := c.conn.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("ssh %s: reaching %s from the host: %w", c.addr, addr, err)
	}
	return conn, nil
}

// Close ends the connection, and those to any jump hosts.
func (c *Client) Close() error {
	err := c.conn.Close()
	for i := len(c.jumps) - 1; i >= 0; i-- {
		c.jumps[i].Close()
	}
	return err
}

// Quote returns s as one POSIX shell word, safe to splice into a command.
func Quote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// loginQuoter closes the single quotes around each backslash and quote and
// escapes it there, as \\ and \', so neither is ever inside them.
var loginQuoter = strings.NewReplacer(`\`, `'\\'`, `'`, `'\''`)

// LoginQuote is Quote for the line sshd hands to the login shell, which may
// be fish or tcsh rather than a POSIX shell. fish reads \' and \\ as escapes
// inside single quotes, so a quote Quote escaped, nested in a second layer,
// arrives mangled; tcsh takes a backslash in double quotes as it is, so
// double quotes are no way round that. Outside quotes, all three read \\ as
// \ and \' as ', so they read LoginQuote's word as s.
func LoginQuote(s string) string {
	return "'" + loginQuoter.Replace(s) + "'"
}
