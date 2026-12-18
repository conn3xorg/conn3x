// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ssh

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

// ErrPasswordRefused is wrapped by a login whose password the host
// answered was wrong, and by one Conn3x didn't try because a host already
// had. DialWait doesn't retry it. See passwordLogin for what a refusal
// stops in the rest of the run.
var ErrPasswordRefused = errors.New("the host refused the password")

// passwordError is a login Conn3x stopped itself, such as a prompt it
// won't answer, a password file it can't read, or a connection that closed
// after the password went. Waiting won't change it, so DialWait doesn't
// retry it.
type passwordError struct{ err error }

func (e passwordError) Error() string { return e.err.Error() }
func (e passwordError) Unwrap() error { return e.err }

type passwordKey struct{}

// WithPassword returns ctx carrying a login password for the dials made
// with it, where the Config has none: conn3x run's inventory password,
// which is held in memory and never written to state.
func WithPassword(ctx context.Context, password []byte) context.Context {
	return context.WithValue(ctx, passwordKey{}, password)
}

// How a login with a password ended.
const (
	unanswered = iota // the connection closed or timed out first
	accepted
	refused
)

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

var (
	// accounts holds an *accountLogin for each user and password hash.
	accounts sync.Map
	// hostLogins holds, for each address, user and password hash, whether
	// that host accepted the password (true) or refused it (false).
	hostLogins sync.Map
)

// passwordLogin offers the target's password, at most once per connection,
// by the password method or as the answer to one keyboard-interactive
// password prompt. x/crypto tries methods one at a time, so it needs no lock.
//
// Across the run, per user and password: until a host accepts it, one host
// at a time is sent it, and the first refusal stops every host, so a wrong
// password costs the account one failed login. Once a host has accepted it,
// any host may be sent it at once, and a refusal stops only the host that
// refused. A host that accepted it is never taken to refuse it later: a
// host starting up or shutting down can answer a right password as wrong.
type passwordLogin struct {
	addr, user string
	get        func() ([]byte, error)
	wait       time.Duration // how long to wait for another login's answer
	extend     func()        // gives the connection its time back after a wait
	sent       bool
	reasked    bool          // the server prompted again after the password went
	partial    bool          // the server took the password but wants more
	account    string        // the user and the password's hash, once read
	lead       *accountLogin // set when this login is the account's answer
	err        error         // why Conn3x stopped the login itself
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
	return pw, nil
}

// waysOut is what to do when hosts don't share one password.
const waysOut = "If hosts have different local passwords for %s, give each password its own password_file, in separate circuits, or set ansible_password per host; otherwise fix the password."

// claim lets this login send the password, waiting while another login
// with the same user and password is waiting for its answer.
func (p *passwordLogin) claim() error {
	if took, ok := hostLogins.Load(p.host()); ok && !took.(bool) {
		return fmt.Errorf("%w: %s already refused this password for %s in this run, so Conn3x won't send it again", ErrPasswordRefused, p.addr, p.user)
	}
	for {
		mine := &accountLogin{done: make(chan struct{})}
		v, loaded := accounts.LoadOrStore(p.account, mine)
		if !loaded {
			p.lead = mine
			return nil
		}
		other := v.(*accountLogin)
		select {
		case <-other.done:
		case <-time.After(p.wait):
			return fmt.Errorf("another login as %s with this password is still waiting for its answer; until a host accepts a password, Conn3x sends it to one host at a time", p.user)
		}
		switch other.result {
		case accepted:
			if p.extend != nil {
				p.extend()
			}
			return nil
		case refused:
			return fmt.Errorf("%w: another host refused this password for %s in this run, and no host has accepted it, so Conn3x won't send it to any host. "+waysOut, ErrPasswordRefused, p.user, p.user)
		}
		// unanswered: try to take its place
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

// answered reports whether the server said the password was wrong, rather
// than going away first. x/crypto ends with "unable to authenticate" only
// when every method it tried got the server's failure answer; a prompt
// after the password went is an answer too; and sshd's disconnect at
// MaxAuthTries comes in place of the failure answer it would have sent.
// A close, EOF or timeout without these is no answer at all: sshd closes
// that way when it takes a password and the account is refused next, as
// during boot or shutdown while /run/nologin exists.
func (p *passwordLogin) answered(err error) bool {
	msg := strings.ToLower(err.Error())
	return p.reasked || strings.Contains(msg, "unable to authenticate") || strings.Contains(msg, "too many authentication failures")
}

// done records how a login ended, err nil when it succeeded, and explains
// a failure.
func (p *passwordLogin) done(err error) error {
	if !p.sent {
		if err != nil && p.err != nil {
			return passwordError{p.err}
		}
		return err
	}
	result := unanswered
	switch {
	case err == nil || p.partial:
		result = accepted
	case p.answered(err):
		result = refused
	}
	took, before := hostLogins.Load(p.host())
	tookBefore := result == refused && before && took.(bool)
	if tookBefore {
		result = unanswered // a right password, answered wrong while booting
	}
	switch result {
	case accepted:
		hostLogins.Store(p.host(), true)
	case refused:
		hostLogins.Store(p.host(), false)
	}
	if p.lead != nil {
		p.lead.result = result
		if result == unanswered {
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
	case tookBefore:
		return passwordError{fmt.Errorf("%s answered that the password is wrong%s (%v), though it accepted it earlier in this run; it may be starting up or shutting down. Conn3x doesn't count that as a refusal, but doesn't send the password again in this attempt", p.addr, then, err)}
	case result == unanswered:
		return passwordError{fmt.Errorf("%s ended the login after the password was sent, without saying whether it was right%s (%v); it may be starting up or shutting down. Conn3x doesn't count that as a refusal, but doesn't send the password again in this attempt", p.addr, then, err)}
	case p.lead == nil:
		return passwordError{fmt.Errorf("%w for %s: it was sent once and refused%s (%v), though another host accepted it in this run. Conn3x won't send it to this host again in this run; if it has its own local password, give it its own password_file", ErrPasswordRefused, p.user, then, err)}
	}
	return passwordError{fmt.Errorf("%w for %s: it was sent once and refused%s (%v). Until a host accepts it, Conn3x won't send it again in this run, to this host or any other, so a wrong password costs the account one failed login. "+waysOut, ErrPasswordRefused, p.user, then, err, p.user)}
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
	if p.sent {
		p.reasked = true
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
		return []string{pw}, nil
	}
	if p.err == nil { // the first reason is the one to report
		p.err = why
	}
	return nil, why
}
