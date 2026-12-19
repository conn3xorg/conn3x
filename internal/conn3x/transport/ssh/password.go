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

// quietLimit is how long a host that accepted the password may go on
// ending logins with no answer before Conn3x takes that for a refusal:
// longer than a reboot step's 10-minute default, short enough that a
// password changed mid-run, on a host that hangs up on it, stops going out
// every few seconds for an hour. now is for tests.
//
// A run of no-answers ends when quietGap passes without one: a host that
// really hangs up on a changed password is dialled every few seconds, and
// one going down and coming up in a long reboot answers twice, minutes
// apart.
//
// quietRuns caps the runs since the last accept: hang-ups just over
// quietGap apart, as separate steps re-dialling a host whose password
// changed make, each start a run, and would never reach quietLimit. A
// long reboot is one run, or two, going down and coming up, and ends in an
// accept, which starts the count again.
var (
	quietLimit = 15 * time.Minute
	quietGap   = 2 * time.Minute
	quietRuns  = 5
	now        = time.Now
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
	soft              int           // logins in a row that ended without a clear answer
	quietSince        time.Time     // first of the no-answers running now
	quietLast         time.Time     // the latest of them
	quietRuns         int           // runs of them since its last accept
	pending           int           // passwords sent whose answer isn't in yet
	changed           chan struct{} // closed, and replaced, when one comes in
}

// hostFor is the hostLogin for key, made if need be. logins must be held.
func hostFor(key string) *hostLogin {
	h := hosts[key]
	if h == nil {
		h = &hostLogin{changed: make(chan struct{})}
		hosts[key] = h
	}
	return h
}

// settle notes that a password sent to h has its answer, and wakes the
// logins waiting for one. logins must be held.
func (h *hostLogin) settle() {
	h.pending--
	close(h.changed)
	h.changed = make(chan struct{})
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
// count as a refusal only softCap times in a row. Before any host accepts
// the password, both count, across every host, so devices that hang up on
// a wrong password can't each take their own tries. Once a host has
// accepted it, its hang-ups don't count at all, so a reboot gets through
// however long its /run/nologin window, bounded by the caller's deadline;
// its refusals still count, softCap in a row, against a password changed
// mid-run, and after quietLimit its hang-ups are a refusal too. A host that
// takes passwords only by keyboard-interactive answers "wrong" during that
// window, through pam_nologin, so a long boot there with a password login
// fails as refused; a key avoids it.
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
	pause      func()        // holds a timer that would close it meanwhile
	conn       *countingConn // tells whether the password was written
	sent       bool          // the password was handed to x/crypto
	reserved   bool          // it holds one of the host's tries; see reserve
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
	if err := p.reserve(); err != nil {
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
	stopped := hostFor(p.host()).refused
	logins.Unlock()
	if stopped {
		return p.hostRefusedErr()
	}
	for {
		mine := &accountLogin{done: make(chan struct{})}
		v, loaded := accounts.LoadOrStore(p.account, mine)
		if !loaded {
			p.lead = mine
			return nil
		}
		other := v.(*accountLogin)
		if err := p.await(other.done, waitError{fmt.Errorf("another login as %s with this password is still waiting for its answer; until a host accepts a password, Conn3x sends it to one host at a time", p.user)}); err != nil {
			return err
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

func (p *passwordLogin) context() context.Context {
	if p.ctx == nil {
		return context.Background()
	}
	return p.ctx
}

func (p *passwordLogin) hostRefusedErr() error {
	return fmt.Errorf("%w: %s already refused this password for %s in this run, so Conn3x won't send it again", ErrPasswordRefused, p.addr, p.user)
}

// reserve takes one of the host's softCap tries, right before the password
// is written, waiting while the tries left are all in flight: dials that
// passed claim together could otherwise all send it, past the cap.
func (p *passwordLogin) reserve() error {
	for {
		logins.Lock()
		h := hostFor(p.host())
		switch {
		case h.refused:
			logins.Unlock()
			return p.hostRefusedErr()
		case h.soft+h.pending < softCap:
			h.pending++
			p.reserved = true
			logins.Unlock()
			return nil
		}
		changed := h.changed
		logins.Unlock()
		if err := p.await(changed, waitError{fmt.Errorf("other logins to %s as %s with this password are still waiting for their answers", p.addr, p.user)}); err != nil {
			return err
		}
	}
}

// await waits for ch, for p.wait at most, returning late when that runs
// out, or until the caller's context ends. The connection's timer is held
// meanwhile, and however the wait ends it gets its time back: x/crypto may
// try another login method after a wait that failed.
func (p *passwordLogin) await(ch <-chan struct{}, late error) error {
	if p.pause != nil {
		p.pause()
	}
	if p.extend != nil {
		defer p.extend()
	}
	timer := time.NewTimer(p.wait)
	defer timer.Stop()
	select {
	case <-ch:
		return nil
	case <-timer.C:
		return late
	case <-p.context().Done():
		return p.context().Err()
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

// disconnected matches the whole error x/crypto's NewClientConn returns
// for a server's disconnect message, so text a callback quotes can't.
var disconnected = regexp.MustCompile(`\Assh: handshake failed: ssh: disconnect, reason (\d+): (".*")\z`)

// loginWords in a disconnect's text say it is about the login.
var loginWords = regexp.MustCompile(`(?i)pass|login|denied|fail|auth|user|permi|account|lock|credential|secret|wrong`)

// noAnswer reports whether a login failed because the connection went
// rather than because the server answered: EOF, a closed or reset
// connection, or a timeout, as x/crypto reports from reading or writing a
// packet. Of the disconnect reasons in RFC 4253 section 11.1, only 7
// (service not available), 10 (connection lost), 11 (by application) and
// 12 (too many connections) say the connection is going for some other
// reason, and then only when the text says nothing of the login; every
// other disconnect, and every other failure after the password went, such
// as "unable to authenticate" or an unexpected message, is an answer.
func noAnswer(err error) bool {
	if m := disconnected.FindStringSubmatch(err.Error()); m != nil {
		switch m[1] {
		case "7", "10", "11", "12":
			return !loginWords.MatchString(m[2])
		}
		return false
	}
	var ne net.Error
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) || errors.Is(err, os.ErrDeadlineExceeded) ||
		errors.As(err, &ne) && ne.Timeout()
}

// done records how a login ended, err nil when it succeeded, and explains
// a failure.
func (p *passwordLogin) done(err error) error {
	written := p.sent && (p.conn == nil || p.conn.writes.Load() > p.mark)
	if !written && err != nil {
		if p.reserved {
			logins.Lock()
			hostFor(p.host()).settle()
			logins.Unlock()
		}
		if p.lead != nil { // it never went, so it tells nothing
			accounts.CompareAndDelete(p.account, p.lead)
			close(p.lead.done)
		}
		var w waitError
		switch {
		case errors.As(p.err, &w):
			return w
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
	h := hostFor(p.host())
	tookBefore := result == refused && h.accepted
	wasAccepted := h.accepted
	accountTook := p.lead == nil // waited for an accept, or would have led
	capped, quiet := false, false
	switch {
	case result == accepted:
		h.accepted, h.soft, h.quietSince, h.quietLast, h.quietRuns = true, 0, time.Time{}, time.Time{}, 0
		accountSoft[p.account] = 0
	case result == unanswered && wasAccepted:
		// Not counted: the host took this password, and a reboot's
		// /run/nologin window can run long; only for quietLimit, though.
		t := now()
		if h.quietSince.IsZero() || t.Sub(h.quietLast) > quietGap {
			h.quietSince = t // a new run of them
			h.quietRuns++
		}
		h.quietLast = t
		if t.Sub(h.quietSince) >= quietLimit || h.quietRuns >= quietRuns {
			h.refused, capped, quiet = true, true, true
		}
	case result == hostRefused && !accountTook:
		// Can't tell whether the password was right, so before any host
		// accepts it this counts towards the account's cap like a hang-up.
		h.refused = true
		accountSoft[p.account]++
		if accountSoft[p.account] >= softCap {
			capped = true
		}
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
	if p.reserved {
		h.settle()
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
	case quiet:
		return passwordError{fmt.Errorf("%w for %s: %s has ended every login with no answer for %s, with no gap of more than %s, or in %d runs of them, though it accepted the password earlier in this run (%v), so Conn3x takes that as a refusal and won't send it again in this run; if the password changed, update it", ErrPasswordRefused, p.user, p.addr, quietLimit, quietGap, quietRuns, err)}
	case capped && result == hostRefused:
		return passwordError{fmt.Errorf("%w for %s: %s asked for a code after the password was sent%s (%v), so Conn3x can't tell whether the password was right. Until a host accepts a password, that counts as a hang-up does, and %d of them in a row, across every host, are taken as a refusal; it won't be sent again in this run, to any host. Log in with a key to hosts that ask for a code. "+waysOut, ErrPasswordRefused, p.user, p.addr, then, err, softCap, p.user)}
	case capped:
		return passwordError{fmt.Errorf("%w for %s: %s ended the login %d times in a row after the password was sent, without accepting it (%v), so Conn3x takes that as a refusal and won't send it again in this run, to any host: until a host accepts a password, these count across every host. "+waysOut, ErrPasswordRefused, p.user, p.addr, softCap, err, p.user)}
	case tookBefore:
		return passwordError{fmt.Errorf("%s answered that the password is wrong%s (%v), though it accepted it earlier in this run; it may be starting up or shutting down, as a host that takes passwords only by keyboard-interactive answers while it boots, or the password changed. Conn3x sends it again only until %d of these in a row; log in with a key to hosts you reboot", p.addr, then, err, softCap)}
	case result == unanswered && wasAccepted:
		return passwordError{fmt.Errorf("%s ended the login after the password was sent, without saying whether it was right%s (%v); it may be starting up or shutting down. It accepted this password earlier in this run, so Conn3x doesn't count that, but doesn't send it again in this attempt", p.addr, then, err)}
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
		quoted := make([]string, len(questions))
		for i, q := range questions {
			quoted[i] = fmt.Sprintf("%q", q)
		}
		why = fmt.Errorf("%s asked %d questions at once, %s; Conn3x answers one password prompt only", p.addr, len(questions), strings.Join(quoted, ", "))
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
