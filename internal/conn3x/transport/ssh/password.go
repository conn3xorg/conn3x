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
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

// ErrPasswordRefused is wrapped by a login whose password a host refused,
// and by one Conn3x didn't try because a host already had. DialWait
// doesn't retry it. See passwordLogin for what a refusal stops.
var ErrPasswordRefused = errors.New("the host refused the password")

// passwordError is a login Conn3x stopped itself, such as a prompt it
// won't answer, a password file it can't read, or a connection that closed
// after the password went. Waiting won't change it, so DialWait doesn't
// retry it.
type passwordError struct{ err error }

func (e passwordError) Error() string { return e.err.Error() }
func (e passwordError) Unwrap() error { return e.err }

// waitError is a login that gave up waiting for another login's answer
// before sending anything, which DialWait may try again.
type waitError struct{ error }

type passwordKey struct{}

// WithPassword returns ctx carrying a login password for the dials made
// with it, where the Config has none: conn3x run's inventory password,
// which is held in memory and never written to state.
func WithPassword(ctx context.Context, password []byte) context.Context {
	return context.WithValue(ctx, passwordKey{}, password)
}

// How a login with a password ended.
const (
	unanswered = iota // no answer: the connection closed or timed out
	accepted
	refused
	hostRefused // refused by this host, saying nothing of the others
)

// softCap is how many logins in a row may end without a clear answer, or
// with a refusal from a host that took the password earlier in the run,
// before Conn3x takes them for a refusal. sshd hangs up after taking a
// right password while /run/nologin exists, at shutdown and early in
// boot, and a reboot step polling every 5 s can land in both windows: one
// close on the way down and one or two on the way up, then an accept,
// which starts the count again. A host that hangs up on a wrong password
// gets it this many times at most.
const softCap = 3

// accountLogin is a login with one user and password in this process,
// whose answer every other login with them waits for: one TACACS+ or
// RADIUS account often sits behind every switch, so a wrong password tried
// on twenty at once would be twenty failures towards a lockout. Once
// accepted or refused it stays, for the rest of the run; unanswered, it
// goes, and the next login takes its place.
type accountLogin struct {
	done   chan struct{} // closed once the answer is known
	result int           // read only after done
}

// hostLogin is what this run knows of one host, user and password.
type hostLogin struct {
	accepted, refused bool
	soft              int // logins in a row that ended without a clear answer
}

var (
	// accounts holds an *accountLogin for each user and password hash.
	accounts sync.Map
	// logins guards hosts and accountSoft.
	logins sync.Mutex
	// hosts holds a *hostLogin for each address, user and password hash.
	hosts = map[string]*hostLogin{}
	// accountSoft counts, per user and password hash, logins in a row
	// that ended without a clear answer while no host had accepted it.
	accountSoft = map[string]int{}
)

// passwordLogin offers the target's password, at most once per connection,
// by the password method or as the answer to one keyboard-interactive
// password prompt. x/crypto tries methods one at a time, so it needs no lock.
//
// Across the run, per user and password: until a host accepts it, one host
// at a time is sent it, and the first refusal stops every host, so a wrong
// password costs the account one failed login where hosts answer, and at
// most softCap, counted across every host, where they hang up instead. Which host that is depends
// on the order the dials come in: a host with its own local password that
// happens to be first stops the others until they're given their own
// password_file. Once a host has accepted it, any host may be sent it at
// once, and a refusal stops only the host that refused. A refusal from a
// host that accepted it earlier, and a login that ends with no answer,
// count as a refusal only softCap times in a row: per host, and until a
// host accepts it, per account too, across every host, so devices that
// hang up on a wrong password can't each take their own softCap tries.
// The account-wide count stops only before any accept, so a host that
// reboots mid-run, after the password worked, only meets the per-host one.
//
// A host whose key verified can steer this for the password it is sent:
// refuse a right password, so the others aren't sent it, or accept a
// wrong one, so they are. It already has the password; the gate is there
// against lockouts, not against the hosts.
type passwordLogin struct {
	ctx        context.Context // a wait ends with it
	addr, user string
	get        func() ([]byte, error)
	wait       time.Duration // how long to wait for another login's answer
	extend     func()        // gives the connection its time back after a wait
	conn       *countingConn // tells whether the password was written
	sent       bool          // the password was handed to x/crypto
	mark       int64         // conn's writes before it was
	viaPrompt  bool          // it went as the answer to a prompt
	hostOnly   bool          // a prompt after it, in the same exchange, was refused
	partial    bool          // the server took it but wants more
	account    string        // the user and the password's hash, once read
	lead       *accountLogin // set when this login is the account's answer
	err        error         // why Conn3x stopped the login itself
}

// countingConn counts the writes that put bytes on the connection.
type countingConn struct {
	net.Conn
	writes atomic.Int64
}

func (c *countingConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if n > 0 {
		c.writes.Add(1)
	}
	return n, err
}

func (p *passwordLogin) methods() []gossh.AuthMethod {
	return []gossh.AuthMethod{gossh.PasswordCallback(p.answer), gossh.KeyboardInteractive(p.challenge)}
}

func (p *passwordLogin) host() string { return p.addr + "\x00" + p.account }

// answer reads the password and hands it over, only the first time.
func (p *passwordLogin) answer() (string, error) {
	if p.sent {
		return "", errors.New("the password was already sent on this connection")
	}
	raw, err := p.get()
	if err != nil {
		p.err = err
		return "", err
	}
	sum := sha256.Sum256(raw)
	p.account = p.user + "\x00" + string(sum[:])
	pw := string(raw)
	clear(raw)
	if err := p.claim(); err != nil {
		p.err = err
		return "", err
	}
	p.sent = true
	if p.conn != nil {
		p.mark = p.conn.writes.Load()
	}
	return pw, nil
}

// waysOut is what to do when hosts don't share one password, or one
// answered while it was starting up or shutting down.
const waysOut = "If hosts have different local passwords for %s, give each password its own password_file, in separate circuits, or set ansible_password per host; otherwise fix the password. A host that is starting up or shutting down can answer that a right password is wrong: if it was, run again once it's up."

// claim lets this login send the password, waiting while another login
// with the same user and password is waiting for its answer.
func (p *passwordLogin) claim() error {
	logins.Lock()
	h := hosts[p.host()]
	logins.Unlock()
	if h != nil && h.refused {
		return fmt.Errorf("%w: %s already refused this password for %s in this run, so Conn3x won't send it again", ErrPasswordRefused, p.addr, p.user)
	}
	ctx := p.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	for {
		mine := &accountLogin{done: make(chan struct{})}
		v, loaded := accounts.LoadOrStore(p.account, mine)
		if !loaded {
			p.lead = mine
			return nil
		}
		other := v.(*accountLogin)
		timer := time.NewTimer(p.wait)
		select {
		case <-other.done:
			timer.Stop()
		case <-timer.C:
			return waitError{fmt.Errorf("another login as %s with this password is still waiting for its answer; until a host accepts a password, Conn3x sends it to one host at a time", p.user)}
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		}
		// The connection's deadline ran on while this login waited.
		if p.extend != nil {
			p.extend()
		}
		switch other.result {
		case accepted:
			return nil
		case refused:
			return fmt.Errorf("%w: another host refused this password for %s in this run, and no host has accepted it, so Conn3x won't send it to any host. "+waysOut, ErrPasswordRefused, p.user, p.user)
		}
		// no answer there: try to take its place
	}
}

// after notes, once a method is done, whether the server took the
// password but wants something more, as AuthenticationMethods asks.
func (p *passwordLogin) after(ctx *gossh.ClientAuthContext) (gossh.AuthMethod, error) {
	if p.sent && (slices.Contains(ctx.PartialSuccessMethods, "password") || slices.Contains(ctx.PartialSuccessMethods, "keyboard-interactive")) {
		p.partial = true
	}
	return nil, nil // x/crypto picks the next method as it would anyway
}

// disconnectReason reads the reason code of the SSH disconnect message
// x/crypto reports, "ssh: disconnect, reason 14: ...".
var disconnectReason = regexp.MustCompile(`ssh: disconnect, reason (\d+):`)

// noAnswer reports whether a login failed because the connection went
// rather than because the server answered: EOF, a closed or reset
// connection, a timeout, or a disconnect for any reason but running out of
// login methods. x/crypto returns these from reading or writing a packet;
// anything else after the password went, such as "unable to
// authenticate" or an unexpected message, is the server's answer.
func noAnswer(err error) bool {
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "authentication") {
		return false // "too many authentication failures"
	}
	if m := disconnectReason.FindStringSubmatch(msg); m != nil {
		return m[1] != "14" // SSH_DISCONNECT_NO_MORE_AUTH_METHODS_AVAILABLE
	}
	var ne net.Error
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) || errors.Is(err, os.ErrDeadlineExceeded) ||
		errors.As(err, &ne) && ne.Timeout() ||
		strings.Contains(msg, "connection reset") || strings.Contains(msg, "broken pipe") || strings.Contains(msg, "use of closed network connection")
}

// done records how a login ended, err nil when it succeeded, and explains
// a failure.
func (p *passwordLogin) done(err error) error {
	written := p.sent && (p.conn == nil || p.conn.writes.Load() > p.mark)
	if !written && err != nil {
		if p.lead != nil { // it never went, so it tells nothing
			accounts.CompareAndDelete(p.account, p.lead)
			close(p.lead.done)
		}
		var w waitError
		switch {
		case errors.As(p.err, &w):
			return w.error
		case p.err != nil:
			return passwordError{p.err}
		}
		return err
	}
	result := refused
	switch {
	case err == nil || p.partial:
		result = accepted
	case p.hostOnly:
		result = hostRefused
	case noAnswer(err):
		result = unanswered
	}

	logins.Lock()
	h := hosts[p.host()]
	if h == nil {
		h = &hostLogin{}
		hosts[p.host()] = h
	}
	tookBefore := result == refused && h.accepted
	accountTook := p.lead == nil // waited for an accept, or would have led
	capped := false
	switch {
	case result == accepted:
		h.accepted, h.soft = true, 0
		accountSoft[p.account] = 0
	case result == unanswered || tookBefore:
		h.soft++
		if !accountTook {
			accountSoft[p.account]++
		}
		if h.soft >= softCap {
			h.refused, capped = true, true
		}
		if !accountTook && accountSoft[p.account] >= softCap {
			capped = true
		}
	default: // refused, or refused by this host alone
		h.refused = true
	}
	logins.Unlock()

	if p.lead != nil {
		switch {
		case result == accepted:
			p.lead.result = accepted
		case result == refused || capped:
			p.lead.result = refused
		default:
			p.lead.result = unanswered
			accounts.CompareAndDelete(p.account, p.lead)
		}
		close(p.lead.done)
	}

	then := ""
	if p.err != nil {
		then = ", and then " + p.err.Error()
	}
	switch {
	case err == nil:
		return nil
	case result == accepted && p.err != nil: // but it wanted a second factor
		return passwordError{p.err}
	case result == accepted:
		return passwordError{fmt.Errorf("%s took the password but asked for more, which Conn3x can't give (%v)", p.addr, err)}
	case capped:
		return passwordError{fmt.Errorf("%w for %s: %s ended the login %d times in a row after the password was sent, without accepting it (%v), so Conn3x takes that as a refusal and won't send it again in this run. "+waysOut, ErrPasswordRefused, p.user, p.addr, softCap, err, p.user)}
	case tookBefore:
		return passwordError{fmt.Errorf("%s answered that the password is wrong%s (%v), though it accepted it earlier in this run; it may be starting up or shutting down. Conn3x sends it again only if it accepts it before %d of these in a row", p.addr, then, err, softCap)}
	case result == unanswered:
		return passwordError{fmt.Errorf("%s ended the login after the password was sent, without saying whether it was right%s (%v); it may be starting up or shutting down. Conn3x doesn't send it again in this attempt, and takes %d of these in a row as a refusal", p.addr, then, err, softCap)}
	case result == hostRefused:
		return passwordError{fmt.Errorf("%w for %s: it was sent once and refused%s (%v). A host asks for a code after the password whether it was right or not, so Conn3x stops only this host, and won't send it the password again in this run", ErrPasswordRefused, p.user, then, err)}
	case !accountTook:
		return passwordError{fmt.Errorf("%w for %s: it was sent once and refused%s (%v). Until a host accepts it, Conn3x won't send it again in this run, to this host or any other. "+waysOut, ErrPasswordRefused, p.user, then, err, p.user)}
	}
	return passwordError{fmt.Errorf("%w for %s: it was sent once and refused%s (%v), though another host accepted it in this run. Conn3x won't send it to this host again in this run; if it has its own local password, give it its own password_file", ErrPasswordRefused, p.user, then, err)}
}

// passwordPrompt is a prompt asking for the login's password, as sshd,
// PAM and network devices word it: "Password:", "user@host's password:".
var passwordPrompt = regexp.MustCompile(`(?i)\bpass(word|wd)\b`)

// notPassword is a prompt for something else that mentions a password: a
// one-time code, a second factor, or a new password after expiry.
var notPassword = regexp.MustCompile(`(?i)\b(new|again|retype|re-?enter|confirm|verify|verification|otp|one[- ]?time|passcode|token|code|pin|2fa|mfa|factor|authenticator|duo|yubikey)\b`)

// whose is the user@host part sshd and devices put in front of a prompt,
// "user@host's " or "(user@host) ", which can hold any word at all.
var whose = regexp.MustCompile(`^\s*(\(\S+@\S+\)\s*|\S+@\S+'s\s+)`)

// challenge answers keyboard-interactive: a round with no prompts gets no
// answers, and a round of exactly one prompt that asks for the password,
// with echo off, gets the password. Anything else stops the login, rather
// than send the password where it doesn't belong.
func (p *passwordLogin) challenge(_, _ string, questions []string, echos []bool) ([]string, error) {
	if len(questions) == 0 {
		return nil, nil
	}
	var why error
	prompt := whose.ReplaceAllString(questions[0], "")
	switch {
	case len(questions) > 1:
		why = fmt.Errorf("%s asked %d questions at once; Conn3x answers one password prompt only", p.addr, len(questions))
	case echos[0]:
		why = fmt.Errorf("%s asked %q with echo on; Conn3x never answers a prompt that shows what is typed", p.addr, questions[0])
	case !passwordPrompt.MatchString(prompt) || notPassword.MatchString(prompt):
		why = fmt.Errorf("%s asked %q, which isn't a password prompt, so Conn3x didn't answer it; a one-time code or other second factor can't be given by Conn3x", p.addr, questions[0])
	default:
		pw, err := p.answer()
		if err != nil {
			return nil, err
		}
		p.viaPrompt = true
		return []string{pw}, nil
	}
	// PAM asks for the code after the password whether it was right or not.
	if p.sent && p.viaPrompt {
		p.hostOnly = true
	}
	if p.err == nil { // the first reason is the one to report
		p.err = why
	}
	return nil, why
}
