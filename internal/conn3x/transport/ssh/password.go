// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ssh

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"regexp"
	"sync"

	gossh "golang.org/x/crypto/ssh"
)

// ErrPasswordRefused is wrapped by a login that failed after the password
// was sent. DialWait doesn't retry it, and no later dial in this process
// sends the same password to the same login again: on a switch that checks
// logins with TACACS+ or RADIUS, every wrong try counts toward a lockout.
var ErrPasswordRefused = errors.New("the host refused the password")

// passwordError is a login Conn3x stopped itself, such as a prompt it
// won't answer or a password file it can't read. Waiting won't change
// it, so DialWait doesn't retry it.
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

// refusedPasswords holds, for each login a password was refused for, a
// hash of that password. Nothing else is kept.
var refusedPasswords sync.Map

// passwordLogin offers the target's password, at most once per connection,
// by the password method or as the answer to one keyboard-interactive
// password prompt. x/crypto tries methods one at a time, so it needs no lock.
type passwordLogin struct {
	addr, user string
	get        func() ([]byte, error)
	sent       bool
	key        string // the login and the password's hash, once read
	err        error  // why Conn3x stopped the login itself
}

func (p *passwordLogin) methods() []gossh.AuthMethod {
	return []gossh.AuthMethod{gossh.PasswordCallback(p.answer), gossh.KeyboardInteractive(p.challenge)}
}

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
	p.key = p.addr + "\x00" + p.user + "\x00" + string(sum[:])
	pw := string(raw)
	clear(raw)
	if _, refused := refusedPasswords.Load(p.key); refused {
		p.err = fmt.Errorf("%w: %s already refused this password for %s in this run, so Conn3x won't send it again", ErrPasswordRefused, p.addr, p.user)
		return "", p.err
	}
	p.sent = true
	return pw, nil
}

// passwordPrompt is a prompt asking for the login's password, as sshd,
// PAM and network devices word it: "Password:", "user@host's password:".
var passwordPrompt = regexp.MustCompile(`(?i)\bpass(word|wd)\b`)

// notPassword is a prompt for something else that mentions a password: a
// one-time code, a second factor, or a new password after expiry.
var notPassword = regexp.MustCompile(`(?i)\b(new|again|retype|re-?enter|confirm|verify|verification|otp|one[- ]?time|passcode|token|code|pin|2fa|mfa|factor|authenticator|duo|yubikey)\b`)

// challenge answers keyboard-interactive: a round with no prompts gets no
// answers, and a round of exactly one prompt that asks for the password,
// with echo off, gets the password. Anything else stops the login, rather
// than send the password where it doesn't belong.
func (p *passwordLogin) challenge(_, _ string, questions []string, echos []bool) ([]string, error) {
	switch {
	case len(questions) == 0:
		return nil, nil
	case len(questions) > 1:
		p.err = fmt.Errorf("%s asked %d questions at once; Conn3x answers one password prompt only", p.addr, len(questions))
	case echos[0]:
		p.err = fmt.Errorf("%s asked %q with echo on; Conn3x never answers a prompt that shows what is typed", p.addr, questions[0])
	case !passwordPrompt.MatchString(questions[0]) || notPassword.MatchString(questions[0]):
		p.err = fmt.Errorf("%s asked %q, which isn't a password prompt, so Conn3x didn't answer it; a one-time code or other second factor can't be given by Conn3x", p.addr, questions[0])
	default:
		pw, err := p.answer()
		if err != nil {
			return nil, err
		}
		return []string{pw}, nil
	}
	return nil, p.err
}

// failed explains a login that failed: the prompt Conn3x refused or the
// file it couldn't read, or the password refused after one try.
func (p *passwordLogin) failed(err error) error {
	switch {
	case p.err != nil:
		return passwordError{p.err}
	case p.sent:
		refusedPasswords.Store(p.key, true)
		return passwordError{fmt.Errorf("%w for %s (%v); it was sent once and won't be sent again in this run, so a wrong password can't lock the account. Check password_file, or the inventory's ansible_password", ErrPasswordRefused, p.user, err)}
	}
	return err
}
