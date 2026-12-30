// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ssh

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"sync"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

// terminalWait bounds how long runTerminal waits for su or doas to ask for
// the password, take it and start the command. A wrong password costs PAM
// a few seconds' delay, well inside it.
var terminalWait = 30 * time.Second

// prompt is how one method asks for its password on a terminal. head is
// the fixed start of the prompt, max its greatest length, and whole
// matches all of it, alone, as the method leaves it waiting for an answer.
type prompt struct {
	head  string
	max   int
	whole *regexp.Regexp
}

// prompts are the methods that read a password from a terminal, as checked
// on Debian 13 and Alpine 3.22. su's is PAM's in the C locale, on
// util-linux and shadow alike, and BusyBox's own. OpenDoas's starts with a
// carriage return and names the login user and the host, with PAM or
// without.
var prompts = map[string]prompt{
	"su":   {"Password: ", len("Password: "), regexp.MustCompile(`^Password: $`)},
	"doas": {"\rdoas (", 700, regexp.MustCompile(`^\rdoas \([^()\r\n]{1,300}@[^()\r\n]{1,300}\) password: $`)},
}

// terminalModes go with the PTY request: no echo from the start, so not
// even a method that forgets to turn it off can echo the password.
var terminalModes = gossh.TerminalModes{gossh.ECHO: 0, gossh.TTY_OP_ISPEED: 38400, gossh.TTY_OP_OSPEED: 38400}

// runTerminal runs inner as root through su or doas, which read the
// password only from a terminal, so the session gets a PTY.
//
// The password is answered once, and only to the method's own prompt:
// the login shell prints a random ready marker just before it starts su
// or doas, and only what follows it counts, so a login banner or an rc
// file printing "Password:" is never answered. What follows must be the
// prompt, whole and alone, or a start of it; anything else ends the run
// unanswered. The root shell turns the terminal raw and echo off, then
// prints a random start marker; from there on nothing is answered, and
// the command's own output, prompts included, is only output. Everything
// before the start marker, where a password could show, is dropped.
//
// A PTY merges stdout and stderr, so the command's stderr goes to a
// temporary file that the root shell prints after an end marker carrying
// its length. The command's input is exactly len(stdin) bytes through
// head -c, so the raw terminal needs no end-of-file.
//
// su caches nothing. A doas "persist" rule records the authentication
// for the login shell that ran doas, so that shell runs "doas -L" once
// doas exits, which clears it: the equivalent of sudo -k.
func (b *Become) runTerminal(ctx context.Context, inner string, stdin []byte) (Result, error) {
	addr := b.Client.addr
	if i := bytes.IndexFunc(b.Password, func(r rune) bool { return r < 0x20 || r == 0x7f }); i >= 0 {
		return Result{}, fmt.Errorf("%w on %s: the password from become_password_file has a control character, which a terminal would act on instead of passing to %s, so Conn3x doesn't send it", ErrBecome, addr, b.Method)
	}
	pr := prompts[b.Method]
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return Result{}, err
	}
	n := hex.EncodeToString(nonce[:])
	ready := []byte("conn3x-auth-" + n + ":")
	started := []byte("conn3x-run-" + n + ":")
	ended := []byte("conn3x-end-" + n + ":")

	input := " </dev/null"
	if len(stdin) > 0 {
		input = ""
		inner = "head -c " + strconv.Itoa(len(stdin)) + " | " + inner
	}
	// Each marker is put together as it's printed, so a host echoing the
	// command line, in an error or with set -x, never prints one.
	root := RootPrelude + `{ stty raw -echo -iexten && e=$(mktemp); } || { printf %s ` + Quote(rootSetupFailed) + `; exit 1; }; trap 'rm -f "$e"' EXIT; ` +
		"printf 'conn3x-run-%s:' " + n + "; " + inner + input + ` 2>"$e"; rc=$?; n=$(wc -c <"$e"); ` +
		"printf 'conn3x-end-%s:%d:' " + n + ` $n; cat "$e"; exit $rc`
	login := "printf 'conn3x-auth-%s:' " + n + "; "
	if b.Method == "su" {
		login += "exec su -s /bin/sh root -c " + Quote(root)
	} else {
		login += "doas -- /bin/sh -c " + Quote(root) + "; rc=$?; doas -L >/dev/null 2>&1; exit $rc"
	}
	// PAM's prompts and refusals are matched in English.
	noPty := errors.New("no terminal")
	p, err := b.Client.startSession(ctx, "command", func(s *gossh.Session) error {
		if s.RequestPty("dumb", 24, 200, terminalModes) != nil {
			return noPty
		}
		return s.Start("LC_ALL=C exec /bin/sh -c " + LoginQuote(login))
	})
	if errors.Is(err, noPty) {
		return Result{}, fmt.Errorf("%w on %s: the host refused a terminal, which %s needs to read the password; allow one for this login (PermitTTY yes in sshd_config, and no no-pty in authorized_keys)", ErrBecome, addr, b.Method)
	}
	if err != nil {
		return Result{}, err
	}
	var writing sync.WaitGroup
	defer func() {
		_ = p.session.Close()
		writing.Wait()
		_ = p.Close()
	}()

	type exit struct {
		err  error
		over bool
	}
	var out ttyOutput
	done := make(chan exit, 1)
	limit := MaxOutput
	go func() {
		var chunk [32 << 10]byte
		for {
			k, err := p.stdout.Read(chunk[:])
			if k > 0 && !out.add(chunk[:k], limit) {
				_ = p.session.Signal(gossh.SIGKILL)
				_ = p.session.Close()
				done <- exit{over: true}
				return
			}
			if err != nil {
				break
			}
		}
		done <- exit{err: p.session.Wait()}
	}()

	// fail ends the session and explains, with the password taken out of
	// whatever the host printed.
	fail := func(why string) error {
		_ = p.session.Signal(gossh.SIGKILL)
		return fmt.Errorf("%w on %s: %s", ErrBecome, addr, b.hide([]byte(why)))
	}
	tick := time.NewTicker(promptPoll)
	defer tick.Stop()
	poll := tick.C
	timeout := time.NewTimer(terminalWait)
	defer timeout.Stop()
	answered, answeredAt := false, 0
	for {
		select {
		case <-ctx.Done():
			_ = p.session.Signal(gossh.SIGKILL)
			return Result{}, ctx.Err()
		case <-timeout.C:
			return Result{}, fail(fmt.Sprintf("%s didn't ask for the password and start the command within %s; the host printed %q", b.Method, terminalWait, after(out.bytes(), ready)))
		case e := <-done:
			if e.over {
				return Result{}, b.Client.overOutput()
			}
			seen := out.bytes()
			_, body, ok := bytes.Cut(seen, started)
			if !ok {
				return Result{}, b.refusedBefore(seen, ready, answered, e.err)
			}
			res, err := splitTerminal(body, ended)
			if err != nil {
				return Result{}, fmt.Errorf("ssh %s: %w", addr, err)
			}
			var exitErr *gossh.ExitError
			switch {
			case e.err == nil:
				return res, nil
			case errors.As(e.err, &exitErr):
				res.ExitCode = exitErr.ExitStatus()
				return res, nil
			default:
				return res, fmt.Errorf("ssh %s: %w", addr, e.err)
			}
		case <-poll:
			seen := out.bytes()
			i := bytes.Index(seen, ready)
			if i < 0 {
				continue
			}
			told := seen[i+len(ready):]
			switch {
			case bytes.Contains(told, started):
				// The root shell has the terminal raw: from here on
				// nothing is answered.
				poll = nil
				timeout.Stop()
				b.authed()
				writing.Go(func() { _, _ = p.stdin.Write(stdin) })
			case answered:
				// One try only: a second prompt means the first answer
				// was wrong, and is never answered.
				again := told[answeredAt:]
				if pr.whole.Match(again[bytes.LastIndexByte(again, '\n')+1:]) {
					return Result{}, b.refuse(fail(b.Method + " asked for the password again, so the one from become_password_file or -become-password-file is wrong; Conn3x tries it once per host, so fix it and run again"))
				}
			case pr.whole.Match(told):
				answered, answeredAt = true, len(told)
				if _, err := p.stdin.Write(append(bytes.Clone(b.Password), '\n')); err != nil {
					return Result{}, fmt.Errorf("ssh %s: sending the %s password: %w", addr, b.Method, err)
				}
			case !partOf(told, pr):
				return Result{}, fail(fmt.Sprintf("%s printed %q where its password prompt should be, so Conn3x didn't answer it", b.Method, told))
			}
		}
	}
}

// rootSetupFailed is what the root shell prints when it can't make the
// terminal raw or the stderr file, so that isn't taken for a refusal.
const rootSetupFailed = "conn3x: the root shell couldn't set up the terminal (stty) or a temporary file (mktemp)"

// partOf reports whether told could still become pr: it is the start of
// its head, or starts with it and is one line short enough to be it.
func partOf(told []byte, pr prompt) bool {
	if len(told) <= len(pr.head) {
		return bytes.HasPrefix([]byte(pr.head), told)
	}
	return bytes.HasPrefix(told, []byte(pr.head)) && len(told) < pr.max && !bytes.ContainsAny(told, "\n")
}

// after is what follows the first marker in seen, or nothing.
func after(seen, marker []byte) []byte {
	if _, a, ok := bytes.Cut(seen, marker); ok {
		return a
	}
	return nil
}

// refusedBefore explains a session that ended before the command started.
// An answered prompt that ended there is a rejected password, remembered
// so no later Run tries it again.
func (b *Become) refusedBefore(seen, ready []byte, answered bool, exitErr error) error {
	told := bytes.TrimSpace(after(seen, ready))
	if bytes.Contains(told, []byte(rootSetupFailed)) {
		return fmt.Errorf("%w on %s: %s accepted the password, but %s", ErrBecome, b.Client.addr, b.Method, rootSetupFailed[len("conn3x: "):])
	}
	if answered {
		why := "it exited"
		if len(told) > 0 {
			why = fmt.Sprintf("it said %q", b.hide(told))
		}
		return b.refuse(fmt.Errorf("%w on %s: %s rejected the password from become_password_file or -become-password-file (%s); Conn3x tries it once per host, so fix it and run again", ErrBecome, b.Client.addr, b.Method, why))
	}
	if b.Method == "doas" {
		if err := DoasFailure(told, b.Client.addr); err != nil {
			return err
		}
	}
	if len(told) == 0 {
		told = bytes.TrimSpace(seen)
	}
	return fmt.Errorf("%w on %s: %s exited before asking for the password (%v): %q", ErrBecome, b.Client.addr, b.Method, exitErr, b.hide(told))
}

// hide takes the password out of what the host printed.
func (b *Become) hide(s []byte) []byte {
	if len(b.Password) == 0 {
		return s
	}
	return bytes.ReplaceAll(s, b.Password, []byte("<hidden>"))
}

// splitTerminal splits what the root shell printed after the start
// marker into the command's stdout and its stderr, which follow the last
// end marker whose length fits.
func splitTerminal(body, ended []byte) (Result, error) {
	for end := len(body); end > 0; {
		i := bytes.LastIndex(body[:end], ended)
		if i < 0 {
			break
		}
		end = i
		rest := body[i+len(ended):]
		digits, stderr, ok := bytes.Cut(rest, []byte(":"))
		if l, err := strconv.Atoi(string(digits)); ok && err == nil && l == len(stderr) {
			return Result{Stdout: body[:i], Stderr: stderr}, nil
		}
	}
	return Result{}, errors.New("the root shell ended before the command's output was all printed")
}

// ttyOutput is what a PTY session has printed so far, safe to add to and
// read at once.
type ttyOutput struct {
	mu  sync.Mutex
	buf []byte
}

// add appends p, and is false, keeping nothing, past limit.
func (o *ttyOutput) add(p []byte, limit int) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.buf)+len(p) > limit {
		return false
	}
	o.buf = append(o.buf, p...)
	return true
}

func (o *ttyOutput) bytes() []byte {
	o.mu.Lock()
	defer o.mu.Unlock()
	return bytes.Clone(o.buf)
}
