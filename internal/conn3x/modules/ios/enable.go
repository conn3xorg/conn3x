// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ios

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"time"

	"github.com/opentofu/opentofu/internal/conn3x/transport"
	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

// Shell is a login whose CLI can be fed a line at a time while its output
// is read. An *ssh.Client is one.
type Shell interface {
	StartShell(ctx context.Context) (transport.Process, error)
}

// Enable is a Device for a login that starts unprivileged: every command
// and script runs in a shell session that types enable first. The password
// goes only after IOS has asked for it with "Password:", never ahead of the
// prompt, where IOS could read it as a command and echo it. A refusal ends
// the session before anything else is typed, so no line of the step is
// ever taken as another password try.
type Enable struct {
	Login    Shell
	Password []byte // nil without become_password_file
}

var (
	// ErrEnableRefused is a wrong password from become_password_file.
	ErrEnableRefused = errors.New("the device refused the enable password from become_password_file")
	// ErrEnableNeedsPassword is enable asking for a password Conn3x hasn't got.
	ErrEnableNeedsPassword = errors.New("enable needs a password: set become_password_file")
)

var (
	// prompt is the CLI's prompt as the last line of the output, such as
	// "r1>" or "9300-sw1#": hostname characters, then > or #. Banner lines
	// can look like one, so it only counts once the output has gone quiet.
	prompt = regexp.MustCompile(`(?:^|\n)[\w.-]+([>#])[ \t]*$`)
	// passwordPrompt and privilegedPrompt are matched only in what IOS
	// printed after enable or the password went, never in the banner.
	passwordPrompt   = regexp.MustCompile(`(?i)password:[ \t]*$`)
	privilegedPrompt = regexp.MustCompile(`(?:^|\n)[\w.-]+#[ \t]*$`)
	userPrompt       = regexp.MustCompile(`(?:^|\n)[\w.-]+>[ \t]*$`)
	// enableRefusal is what IOS prints when enable fails: "% Access denied"
	// (also AAA's), "% Bad secrets" after the last try, "% Error in
	// authentication." from AAA, and "% No password set" on a vty line
	// when the device has no enable secret at all. IOL-XE 26.02.1 in CML
	// gives one try, then "% Access denied" and the > prompt, and runs
	// whatever is typed next as a command; the "asked again" and "Bad
	// secrets" checks are kept for other IOS and AAA builds.
	enableRefusal = regexp.MustCompile(`%\s*(Access denied|Bad secrets|Error in authentication|No password set)`)
)

// promptSettle is how long the output must stay quiet after something that
// looks like a prompt before it's taken for one, so a banner line ending
// in > or # isn't.
var promptSettle = 300 * time.Millisecond

// RunRaw runs cmd, or the script in stdin, in privileged mode. A command
// goes in a script of its own, since enable needs a shell.
func (e Enable) RunRaw(ctx context.Context, cmd string, stdin []byte) (ssh.Result, error) {
	if cmd != "" {
		stdin = script(cmd)
	}
	return e.RunShell(ctx, stdin)
}

// RunShell feeds stdin to the CLI once enable has taken. What comes back
// is the output from then on: the banner and the enable exchange are left
// out, so nothing in them reads as the step's output or a refusal.
func (e Enable) RunShell(ctx context.Context, stdin []byte) (ssh.Result, error) {
	p, err := e.Login.StartShell(ctx)
	if err != nil {
		return ssh.Result{}, err
	}
	defer p.Close()
	stop := context.AfterFunc(ctx, func() { _ = p.Close() }) // unblocks a read at the deadline
	defer stop()

	s := readShell(p, e.Password)
	defer close(s.done)
	out, err := e.session(ctx, s, stdin)
	return ssh.Result{Stdout: hide(out, e.Password), Stderr: hide(p.Stderr(), e.Password)}, err
}

func (e Enable) session(ctx context.Context, s *shellOutput, stdin []byte) ([]byte, error) {
	privileged, err := s.waitPrompt(ctx)
	if err != nil {
		return nil, err
	}
	if !privileged {
		if err := s.enable(ctx, e.Password); err != nil {
			return nil, err
		}
	}
	start := len(s.out)
	if _, err := s.p.Write(stdin); err != nil {
		return nil, s.fail(ctx, err)
	}
	for {
		if _, err := s.next(ctx, 0); errors.Is(err, io.EOF) {
			return s.out[start:], nil
		} else if err != nil {
			return s.out[start:], s.fail(ctx, err)
		}
	}
}

// enable types enable, and the password once IOS asks for it. A refusal,
// or a second ask, ends it there.
func (s *shellOutput) enable(ctx context.Context, password []byte) error {
	if _, err := io.WriteString(s.p, "enable\n"); err != nil {
		return s.fail(ctx, err)
	}
	asked, err := s.waitEnable(ctx, len(s.out), false)
	if err != nil || !asked {
		return err
	}
	if password == nil {
		return ErrEnableNeedsPassword
	}
	mark := len(s.out)
	if _, err := s.p.Write(append(bytes.Clone(password), '\n')); err != nil {
		return s.fail(ctx, err)
	}
	if asked, err = s.waitEnable(ctx, mark, true); err == nil && asked {
		err = ErrEnableRefused // asked again: the password was wrong
	}
	return err
}

// hide keeps the password out of anything that comes back, wherever the
// CLI might print it.
func hide(b, secret []byte) []byte {
	if len(secret) == 0 {
		return b
	}
	return bytes.ReplaceAll(b, secret, []byte("<hidden>"))
}

// Close closes the login.
func (e Enable) Close() error {
	if c, ok := e.Login.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

// shellOutput is what the CLI has printed so far, read as it arrives.
type shellOutput struct {
	p      transport.Process
	out    []byte
	secret []byte
	chunks chan []byte
	err    error // why chunks closed
	done   chan struct{}
}

func readShell(p transport.Process, secret []byte) *shellOutput {
	s := &shellOutput{p: p, secret: secret, chunks: make(chan []byte, 16), done: make(chan struct{})}
	go func() {
		defer close(s.chunks)
		for {
			buf := make([]byte, 32<<10)
			n, err := p.Read(buf)
			if n > 0 {
				select {
				case s.chunks <- buf[:n]:
				case <-s.done:
					return
				}
			}
			if err != nil {
				s.err = err
				return
			}
		}
	}()
	return s
}

// next adds the next piece of output. With quiet set, it gives up and
// returns false when nothing comes for that long. At the end of the output
// it returns the read's error, io.EOF for a session that ended.
func (s *shellOutput) next(ctx context.Context, quiet time.Duration) (bool, error) {
	var timeout <-chan time.Time
	if quiet > 0 {
		t := time.NewTimer(quiet)
		defer t.Stop()
		timeout = t.C
	}
	select {
	case b, ok := <-s.chunks:
		if !ok {
			return false, s.err
		}
		s.out = append(s.out, b...)
		if len(s.out) > ssh.MaxOutput {
			return false, fmt.Errorf("the device printed more than %d MiB", ssh.MaxOutput>>20)
		}
		return true, nil
	case <-timeout:
		return false, nil
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

// waitPrompt reads until the CLI shows its first prompt, and says whether
// it's privileged.
func (s *shellOutput) waitPrompt(ctx context.Context) (bool, error) {
	for {
		quiet := time.Duration(0)
		m := prompt.FindSubmatch(s.out)
		if m != nil {
			quiet = promptSettle
		}
		more, err := s.next(ctx, quiet)
		if err != nil {
			return false, s.fail(ctx, err)
		}
		if !more {
			return string(m[1]) == "#", nil
		}
	}
}

// waitEnable reads until what IOS printed after mark shows how enable
// went: privileged (false), or asking for a password (true).
// With afterPassword, a settled unprivileged prompt is a refusal too: some
// IOS and AAA setups answer a wrong password with the > prompt alone.
func (s *shellOutput) waitEnable(ctx context.Context, mark int, afterPassword bool) (bool, error) {
	quiet := time.Duration(0)
	for {
		more, err := s.next(ctx, quiet)
		if err != nil {
			return false, s.fail(ctx, err)
		}
		if !more {
			return false, ErrEnableRefused // back at > and quiet
		}
		quiet = 0
		tail := s.out[mark:]
		switch m := enableRefusal.FindSubmatch(tail); {
		case m != nil && string(m[1]) == "No password set":
			return false, errors.New(`enable failed: the device has no enable secret ("% No password set"). Set one with "enable secret", or log in as a user with privilege 15`)
		case m != nil:
			return false, ErrEnableRefused
		case passwordPrompt.Match(tail):
			return true, nil
		case privilegedPrompt.Match(tail):
			return false, nil
		case afterPassword && userPrompt.Match(tail):
			quiet = promptSettle
		}
	}
}

func (s *shellOutput) fail(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, io.EOF) {
		return fmt.Errorf("the device ended the session before enable finished: %s", lastLines(string(hide(s.out, s.secret)), 3))
	}
	return err
}
