// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ssh

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

// Become runs commands as root through sudo on top of a Client.
//
// Commands carry data on stdin (file content, for one), so a password must
// never reach a command by mistake. Become first asks whether sudo needs a
// password at all; without one it uses "sudo -n" and sends nothing extra,
// and with one it writes the password to stdin only once "sudo -S" has
// printed its prompt, and the command's input only once the command has
// started.
//
// With Method "doas", Become runs commands through "doas -n" where a
// "permit nopass" rule lets it. Where doas asks for a password, and always
// with Method "su", which asks for root's, the password goes to a terminal,
// as runTerminal describes.
type Become struct {
	Client   *Client
	Password []byte // empty when sudo is NOPASSWD or doas nopass
	Method   string // "sudo" or "", the same thing, "doas" or "su"

	mu        sync.Mutex
	probed    bool
	needsPass bool
	probeErr  error
	terminal  bool // commands go through runTerminal
}

// Run executes cmd as root. A non-zero exit status of the command itself is
// reported in Result; sudo refusing to run it is an error.
func (b *Become) Run(ctx context.Context, cmd string, stdin []byte) (Result, error) {
	if err := b.ready(ctx); err != nil {
		return Result{}, err
	}

	inner := "/bin/sh -c " + Quote(RootPrelude+Prelude+cmd)
	var res Result
	var err error
	if b.terminal {
		return b.runTerminalOnce(ctx, inner, stdin)
	}
	if b.Method == "doas" {
		// doas takes "--" and passes the exit status, stdin and stdout
		// through. OpenDoas sets its own safe PATH, but a rule with
		// setenv { PATH } hands over the login's, so inner sets RootPath.
		res, err = b.Client.Run(ctx, "doas -n -- "+inner, stdin)
		if err == nil && res.ExitCode != 0 {
			if doasErr := DoasFailure(res.Stderr, b.Client.addr); doasErr != nil {
				return res, doasErr
			}
		}
		return res, err
	}
	if b.needsPass {
		res, err = b.runPrompted(ctx, inner, stdin)
	} else {
		res, err = b.Client.Run(ctx, "sudo -n -- "+inner, stdin)
	}
	if err != nil {
		return res, err
	}
	if res.ExitCode != 0 {
		if sudoErr := SudoFailure(res.Stderr, b.Client.addr); sudoErr != nil {
			return res, sudoErr
		}
	}
	return res, nil
}

// promptPoll is how often runPrompted looks at stderr for sudo's prompt
// and the command's start.
const promptPoll = 2 * time.Millisecond

// runPrompted runs inner through "sudo -S" and answers its prompt.
//
// sudo is given a random prompt, and the command prints a second random
// marker to stderr as it starts. The password is written only after the
// prompt, and stdin only after the start marker, so neither can be read by
// the wrong program: a sudoers rule that lets this one command run without
// a password would otherwise leave the password as the command's first line
// of input. A second prompt means sudo rejected the password; the session
// is closed at once, before sudo can read command input as another attempt.
//
// -k makes sudo ignore cached credentials and leave none behind, so a run
// never gives the login user's other sessions a passwordless sudo.
func (b *Become) runPrompted(ctx context.Context, inner string, stdin []byte) (Result, error) {
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return Result{}, err
	}
	prompt := []byte("conn3x-sudo-" + hex.EncodeToString(nonce[:]) + ":")
	started := []byte("conn3x-run-" + hex.EncodeToString(nonce[:]) + ":")
	// sudo's refusals are matched in English.
	p, err := b.Client.startProcess(ctx, "LC_ALL=C exec sudo -k -S -p "+Quote(string(prompt))+" -- /bin/sh -c "+
		LoginQuote(RootPrelude+"printf %s "+Quote(string(started))+" >&2; exec "+inner))
	if err != nil {
		return Result{}, err
	}
	// The input writer below may not have run yet when this returns. The SSH
	// channel can't take its Write and Close's CloseWrite at once, so close
	// the session first, which ends a Write in progress, and wait for it.
	var writing sync.WaitGroup
	defer func() {
		_ = p.session.Close()
		writing.Wait()
		_ = p.Close()
	}()

	type exit struct {
		stdout []byte
		err    error
		over   bool
	}
	done := make(chan exit, 1)
	// Read once, here: the goroutine below can outlive this call when it
	// returns early, and would race with anything that changes MaxOutput.
	limit := MaxOutput
	go func() {
		// The same limit as exec: past it the command is killed.
		out, _ := io.ReadAll(io.LimitReader(p, int64(limit)+1))
		if len(out) > limit {
			_ = p.session.Signal(gossh.SIGKILL)
			_ = p.session.Close()
			done <- exit{over: true}
			return
		}
		done <- exit{stdout: out, err: p.session.Wait()}
	}()

	tick := time.NewTicker(promptPoll)
	defer tick.Stop()
	poll := tick.C
	answered := false
	for {
		select {
		case <-ctx.Done():
			_ = p.session.Signal(gossh.SIGKILL)
			return Result{}, ctx.Err()
		case e := <-done:
			if e.over {
				return Result{}, b.Client.overOutput()
			}
			// What sudo wrote comes before the start marker; the command's
			// own stderr is what follows it.
			stderr := p.Stderr()
			if _, after, ok := bytes.Cut(stderr, started); ok {
				stderr = after
			} else {
				stderr = bytes.ReplaceAll(stderr, prompt, nil)
			}
			res := Result{Stdout: e.stdout, Stderr: stderr}
			var exitErr *gossh.ExitError
			switch {
			case e.err == nil:
				return res, nil
			case errors.As(e.err, &exitErr):
				res.ExitCode = exitErr.ExitStatus()
				return res, nil
			default:
				return res, fmt.Errorf("ssh %s: %w", b.Client.addr, e.err)
			}
		case <-poll:
			seen := p.Stderr()
			switch n := bytes.Count(seen, prompt); {
			case bytes.Contains(seen, started):
				poll = nil
				// The command may exit without reading its input, and a
				// large input may block: neither should hold up the loop.
				writing.Go(func() {
					_, _ = p.stdin.Write(stdin)
					_ = p.stdin.Close()
				})
			case n > 1:
				return Result{}, SudoFailure([]byte("incorrect password"), b.Client.addr)
			case n == 1 && !answered:
				answered = true
				if _, err := p.stdin.Write(append(bytes.Clone(b.Password), '\n')); err != nil {
					return Result{}, fmt.Errorf("ssh %s: sending the sudo password: %w", b.Client.addr, err)
				}
			}
		}
	}
}

// runTerminalOnce is runTerminal, one at a time on a host until this
// password has been accepted there, and never again once a password has
// been sent there and the command didn't start.
func (b *Become) runTerminalOnce(ctx context.Context, inner string, stdin []byte) (Result, error) {
	a := b.hostAuth()
	ok, refused := a.state(b.Password)
	if !ok && refused == nil {
		a.turn.Lock()
		defer a.turn.Unlock()
		_, refused = a.state(b.Password)
	}
	if refused != nil {
		return Result{}, refused
	}
	return b.runTerminal(ctx, a, inner, stdin)
}

// hostAuth is what one run knows of a password on one host, for one login
// user and method, shared by every Become there, pooled or not.
type hostAuth struct {
	// turn holds terminal Runs back until one has had their password
	// accepted, so a wrong one is sent once, not once per parallel step.
	turn sync.Mutex

	mu sync.Mutex
	// accepted is the password the host took, held in memory as Become
	// holds it, so a Run with any other one waits its turn as a first
	// try does, rather than skipping it on another's success.
	accepted []byte
	refused  error // a password was sent and the command didn't start: never again
}

// hostAuths holds a hostAuth for each host, login user and method, for
// the life of the process, which is one run. The host is the address as
// configured, so one reached by IP and by name has two records, and
// one more try. The password is no part of
// the key: two configurations with different passwords for the same
// host, user and method share one record, so a refusal from one blocks
// the other too, which fails closed.
var hostAuths sync.Map

func (b *Become) hostAuth() *hostAuth {
	a, _ := hostAuths.LoadOrStore(hostAuthKey(b.Client.addr, b.Client.conn.User(), b.Method), &hostAuth{})
	return a.(*hostAuth)
}

func hostAuthKey(addr, user, method string) string {
	return addr + "\x00" + user + "\x00" + method
}

// state is whether password is the one the host accepted, and why no
// password may be sent, if one mustn't.
func (a *hostAuth) state(password []byte) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.accepted != nil && subtle.ConstantTimeCompare(a.accepted, password) == 1, a.refused
}

// authed records that password was accepted.
func (a *hostAuth) authed(password []byte) {
	a.mu.Lock()
	a.accepted = bytes.Clone(password)
	a.mu.Unlock()
}

// refuse records that the password must not be sent again, and returns
// the first reason given.
func (a *hostAuth) refuse(err error) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.refused == nil {
		a.refused = err
	}
	return a.refused
}

// Terminal reports whether commands go to root through a terminal: su, or
// doas with a password. It is known once a Run has probed the host.
func (b *Become) Terminal() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.terminal
}

// ready probes sudo on the first Run. The answer holds for the life of the
// connection, except a probe cut short by its context, which the next Run
// tries again.
func (b *Become) ready(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.probed {
		return b.probeErr
	}
	b.probeErr = nil
	b.probe(ctx)
	if err := b.probeErr; errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	b.probed = true
	return b.probeErr
}

// probe learns whether sudo will ask for a password. It asks about
// /bin/sh, the command Run hands sudo, so a NOPASSWD rule for it counts.
func (b *Become) probe(ctx context.Context) {
	switch b.Method {
	case "", "sudo":
	case "doas":
		b.probeDoas(ctx)
		return
	case "su":
		// su always asks for root's password, unless the login is root.
		if len(b.Password) == 0 {
			b.probeErr = fmt.Errorf("%w on %s: su asks for root's password; set become_password_file in the ssh block, or pass -become-password-file to conn3x run", ErrBecome, b.Client.addr)
			return
		}
		b.terminal = true
		return
	default:
		b.probeErr = fmt.Errorf("%w on %s: become_method %q isn't supported; use sudo, doas or su", ErrBecome, b.Client.addr, b.Method)
		return
	}
	res, err := b.Client.Run(ctx, "sudo -n -- /bin/sh -c true", nil)
	switch {
	case err != nil:
		b.probeErr = err
	case res.ExitCode == 0:
		b.needsPass = false
	case bytes.Contains(res.Stderr, []byte("password is required")):
		if len(b.Password) == 0 {
			b.probeErr = SudoFailure(res.Stderr, b.Client.addr)
			return
		}
		b.needsPass = true
	default:
		b.probeErr = SudoFailure(res.Stderr, b.Client.addr)
		if b.probeErr == nil {
			b.probeErr = fmt.Errorf("%w on %s: sudo failed: %s", ErrBecome, b.Client.addr, strings.TrimSpace(string(res.Stderr)))
		}
	}
}

// probeDoas checks whether doas runs /bin/sh, the command Run hands it,
// without a password. Where it wants one and there is one, commands go
// through a terminal; a nopass rule is used as it is, and the password
// is never sent.
//
// Under a "persist" rule, a doas -n that can't authenticate still leaves
// an empty record for the shell that ran it, so that shell clears it with
// doas -L, as runTerminal does. A probe cancelled before doas -L leaves
// that empty record, which vouches for nothing.
func (b *Become) probeDoas(ctx context.Context) {
	res, err := b.Client.Run(ctx, "doas -n -- /bin/sh -c true; rc=$?; doas -L >/dev/null 2>&1; exit $rc", nil)
	switch {
	case err != nil:
		b.probeErr = err
	case res.ExitCode == 0:
	case len(b.Password) > 0 && bytes.Contains(res.Stderr, []byte("doas: Authentication required")):
		b.terminal = true
	case res.ExitCode == 127:
		b.probeErr = fmt.Errorf("%w on %s: doas isn't installed (%s)", ErrBecome, b.Client.addr, strings.TrimSpace(string(res.Stderr)))
	default:
		b.probeErr = DoasFailure(res.Stderr, b.Client.addr)
		if b.probeErr == nil {
			b.probeErr = fmt.Errorf("%w on %s: doas failed: %s", ErrBecome, b.Client.addr, strings.TrimSpace(string(res.Stderr)))
		}
	}
}

// ErrBecome is wrapped by every failure of sudo, doas or su itself.
var ErrBecome = errors.New("become failed")

// SudoFailure recognizes sudo's own refusals in stderr, and is nil for
// anything else.
func SudoFailure(stderr []byte, addr string) error {
	msg := strings.TrimSpace(string(stderr))
	switch {
	case strings.Contains(msg, "incorrect password"):
		return fmt.Errorf("%w on %s: sudo rejected the password from become_password_file or -become-password-file (incorrect password)", ErrBecome, addr)
	case strings.Contains(msg, "must have a tty"):
		return fmt.Errorf("%w on %s: sudo is set to requiretty; allow this user to run sudo without a terminal (Defaults:<user> !requiretty)", ErrBecome, addr)
	case strings.Contains(msg, "is not in the sudoers") || strings.Contains(msg, "not allowed to run sudo"):
		return fmt.Errorf("%w on %s: %s", ErrBecome, addr, msg)
	case strings.Contains(msg, "password is required"):
		return fmt.Errorf("%w on %s: sudo needs a password; set become_password_file in the ssh block, or pass -become-password-file to conn3x run", ErrBecome, addr)
	}
	return nil
}

// DoasFailure recognizes doas's own refusals in stderr, and is nil for
// anything else. These are OpenDoas's words, exit status 1, as checked on
// Alpine 3.22 and Debian 13.
func DoasFailure(stderr []byte, addr string) error {
	msg := strings.TrimSpace(string(stderr))
	switch {
	case strings.Contains(msg, "doas: Authentication required"):
		return fmt.Errorf("%w on %s: doas needs a password; set become_password_file in the ssh block, or pass -become-password-file to conn3x run, or add a \"permit nopass <user> as root\" rule for the login user to /etc/doas.conf", ErrBecome, addr)
	case strings.Contains(msg, "doas: Operation not permitted"):
		return fmt.Errorf("%w on %s: doas has no rule that lets the login user run commands as root; add \"permit nopass <user> as root\" to /etc/doas.conf", ErrBecome, addr)
	}
	return nil
}
