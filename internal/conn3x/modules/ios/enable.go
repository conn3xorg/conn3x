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
	// privilegedPrompt is a prompt at the end of the output, such as
	// "r2#". It starts with a letter, as a hostname does, so a banner line
	// of #s isn't one.
	privilegedPrompt = regexp.MustCompile(`(?:^|\n)[A-Za-z][^\s#>]*#\s*$`)
	passwordPrompt   = regexp.MustCompile(`(?i)password:\s*$`)
	// enableRefusal is what IOS prints when enable fails: "% Access denied"
	// (also AAA's), "% Bad secrets" after the last try, "% Error in
	// authentication." from AAA, and "% No password set" on a vty line
	// when the device has no enable secret at all.
	enableRefusal = regexp.MustCompile(`%\s*(Access denied|Bad secrets|Error in authentication|No password set)`)
)

// RunRaw runs cmd, or the script in stdin, in privileged mode. A command
// goes in a script of its own, since enable needs a shell.
func (e Enable) RunRaw(ctx context.Context, cmd string, stdin []byte) (ssh.Result, error) {
	if cmd != "" {
		stdin = script(cmd)
	}
	return e.RunShell(ctx, stdin)
}

// RunShell feeds stdin to the CLI once enable has taken.
func (e Enable) RunShell(ctx context.Context, stdin []byte) (ssh.Result, error) {
	p, err := e.Login.StartShell(ctx)
	if err != nil {
		return ssh.Result{}, err
	}
	defer p.Close()
	stop := context.AfterFunc(ctx, func() { _ = p.Close() }) // unblocks a read at the deadline
	defer stop()

	s := &shellOutput{p: p, secret: e.Password}
	res, err := e.session(ctx, s, stdin)
	res.Stdout = hide(res.Stdout, e.Password)
	res.Stderr = hide(p.Stderr(), e.Password)
	return res, err
}

func (e Enable) session(ctx context.Context, s *shellOutput, stdin []byte) (ssh.Result, error) {
	if _, err := io.WriteString(s.p, "enable\n"); err != nil {
		return ssh.Result{}, s.fail(ctx, err)
	}
	asked, err := s.waitEnable(ctx, 0)
	if err == nil && asked {
		if e.Password == nil {
			return ssh.Result{Stdout: s.out}, ErrEnableNeedsPassword
		}
		mark := len(s.out)
		if _, err = s.p.Write(append(bytes.Clone(e.Password), '\n')); err != nil {
			return ssh.Result{Stdout: s.out}, s.fail(ctx, err)
		}
		if asked, err = s.waitEnable(ctx, mark); err == nil && asked {
			err = ErrEnableRefused // asked again: the password was wrong
		}
	}
	if err != nil {
		return ssh.Result{Stdout: s.out}, err
	}
	if _, err := s.p.Write(stdin); err != nil {
		return ssh.Result{Stdout: s.out}, s.fail(ctx, err)
	}
	if err := s.readAll(); err != nil {
		return ssh.Result{Stdout: s.out}, s.fail(ctx, err)
	}
	return ssh.Result{Stdout: s.out}, nil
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

type shellOutput struct {
	p      transport.Process
	out    []byte
	secret []byte
}

func (s *shellOutput) read() error {
	buf := make([]byte, 32<<10)
	n, err := s.p.Read(buf)
	s.out = append(s.out, buf[:n]...)
	if len(s.out) > ssh.MaxOutput {
		return fmt.Errorf("the device printed more than %d MiB", ssh.MaxOutput>>20)
	}
	return err
}

// waitEnable reads until what IOS printed after mark shows how enable
// went: privileged (false), or asking for a password (true).
func (s *shellOutput) waitEnable(ctx context.Context, mark int) (bool, error) {
	for {
		if err := s.read(); err != nil {
			return false, s.fail(ctx, err)
		}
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
		}
	}
}

func (s *shellOutput) readAll() error {
	for {
		if err := s.read(); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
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
