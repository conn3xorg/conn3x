// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ios

import (
	"bufio"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/opentofu/opentofu/internal/conn3x/transport"
)

// enableLogin is an IOS CLI on a shell channel, as a privilege 1 user meets
// it: a banner, the r1> prompt, and enable asking for the secret.
type enableLogin struct {
	secret     string // the enable secret; "" means enable asks for none
	privileged bool   // the login starts at privilege 15
	tries      int    // how many tries IOS gives before refusal; 0 is 3
	refusal    string // what IOS prints after the last wrong try
	noSecret   bool   // a vty login on a device with no enable secret
	echo       bool   // the CLI echoes every line, the password too

	mu    sync.Mutex
	typed []string // every line the CLI read, in every session
	done  chan struct{}
}

func (f *enableLogin) StartShell(context.Context) (transport.Process, error) {
	// Typing doesn't wait for the CLI to read it, as over an SSH channel.
	in := make(chan []byte, 64)
	outR, outW := io.Pipe()
	f.done = make(chan struct{})
	go f.serve(bufio.NewScanner(&chanReader{c: in}), outW)
	return &fakeShell{r: outR, in: in}, nil
}

func (f *enableLogin) serve(in *bufio.Scanner, out *io.PipeWriter) {
	defer close(f.done)
	defer out.Close()
	say := func(s string) bool { _, err := io.WriteString(out, s); return err == nil }
	priv, asking, tries := f.privileged, false, 0
	prompt := func() string {
		if priv {
			return "\r\nr1#"
		}
		return "\r\nr1>"
	}
	if !say("\r\n######## authorised users only ########\r\n" + prompt()) {
		return
	}
	for in.Scan() {
		l := in.Text()
		f.mu.Lock()
		f.typed = append(f.typed, l)
		f.mu.Unlock()
		var reply string
		if f.echo {
			reply = l
		}
		switch {
		case asking && l == f.secret:
			asking, priv = false, true
			reply += prompt()
		case asking:
			tries++
			if max := f.tries; tries < max || (max == 0 && tries < 3) {
				reply += "\r\nPassword: "
			} else {
				asking = false
				reply += "\r\n" + f.refusal + prompt()
			}
		case l == "enable" && !priv && f.noSecret:
			reply += "\r\n% No password set" + prompt()
		case l == "enable" && !priv && f.secret != "":
			asking = true
			reply += "Password: "
		case l == "enable":
			priv = true
			reply += prompt()
		case l == "exit":
			return
		case l == "terminal length 0":
			reply += prompt()
		case l == "show privilege" && priv:
			reply += "\r\nCurrent privilege level is 15" + prompt()
		default:
			reply += "\r\n% Invalid input detected at '^' marker." + prompt()
		}
		if !say(reply) {
			return
		}
	}
}

func (f *enableLogin) lines() []string {
	<-f.done
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.typed
}

type fakeShell struct {
	r    *io.PipeReader
	in   chan []byte
	once sync.Once
}

func (p *fakeShell) Read(b []byte) (int, error) { return p.r.Read(b) }
func (p *fakeShell) Write(b []byte) (int, error) {
	p.in <- append([]byte(nil), b...)
	return len(b), nil
}
func (p *fakeShell) Stderr() []byte { return nil }
func (p *fakeShell) Wait() error    { return nil }
func (p *fakeShell) Close() error {
	p.once.Do(func() { close(p.in) })
	return p.r.Close()
}

type chanReader struct {
	c    chan []byte
	left []byte
}

func (r *chanReader) Read(b []byte) (int, error) {
	if len(r.left) == 0 {
		next, ok := <-r.c
		if !ok {
			return 0, io.EOF
		}
		r.left = next
	}
	n := copy(b, r.left)
	r.left = r.left[n:]
	return n, nil
}

const enSecret = "En-Secret-7319"

func showPrivilege(t *testing.T, login *enableLogin, password []byte) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := Show(ctx, Enable{Login: login, Password: password}, "show privilege")
	if err != nil && errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("hung: %v", err)
	}
	for _, s := range []string{out, errString(err)} {
		if strings.Contains(s, enSecret) {
			t.Fatalf("the secret came back: %q", s)
		}
	}
	return out, err
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestEnableRightPassword(t *testing.T) {
	login := &enableLogin{secret: enSecret}
	out, err := showPrivilege(t, login, []byte(enSecret))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "privilege level is 15") {
		t.Errorf("output %q", out)
	}
	want := "enable|" + enSecret + "|terminal length 0|show privilege|exit"
	if got := strings.Join(login.lines(), "|"); got != want {
		t.Errorf("typed %q, want %q", got, want)
	}
}

func TestEnableAlreadyPrivileged(t *testing.T) {
	login := &enableLogin{secret: enSecret, privileged: true}
	if _, err := showPrivilege(t, login, []byte(enSecret)); err != nil {
		t.Fatal(err)
	}
	for _, l := range login.lines() {
		if l == enSecret {
			t.Error("sent the password at a # prompt")
		}
	}
}

func TestEnableNoPasswordFile(t *testing.T) {
	login := &enableLogin{secret: enSecret}
	_, err := showPrivilege(t, login, nil)
	if !errors.Is(err, ErrEnableNeedsPassword) || !strings.Contains(err.Error(), "set become_password_file") {
		t.Fatalf("err %v", err)
	}
	if got := login.lines(); len(got) != 1 || got[0] != "enable" {
		t.Errorf("typed %q after the prompt", got)
	}

	// Where enable takes no secret, none is needed.
	if _, err := showPrivilege(t, &enableLogin{}, nil); err != nil {
		t.Errorf("no secret anywhere: %v", err)
	}
	// Over a vty, IOS won't enable without one.
	if _, err := showPrivilege(t, &enableLogin{noSecret: true}, nil); err == nil || !strings.Contains(err.Error(), "No password set") {
		t.Errorf("no enable secret on the device: %v", err)
	}
}

func TestEnableWrongPassword(t *testing.T) {
	for name, login := range map[string]*enableLogin{
		"% Access denied": {secret: enSecret, tries: 1, refusal: "% Access denied"},
		"% Bad secrets":   {secret: enSecret, tries: 1, refusal: "% Bad secrets"},
		"asked again":     {secret: enSecret, refusal: "% Bad secrets"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := showPrivilege(t, login, []byte("Wrong-"+enSecret))
			if err == nil {
				t.Fatal("no error")
			}
			if !errors.Is(err, ErrEnableRefused) || !strings.Contains(err.Error(), "refused the enable password") {
				t.Fatalf("err %v", err)
			}
			// One try, and nothing of the step is read as another.
			if got := login.lines(); len(got) != 2 || got[0] != "enable" {
				t.Errorf("typed %d lines: %q", len(got), got)
			}
		})
	}
}

// A CLI that echoes what it reads still never hands the password back;
// showPrivilege fails the test if it's in the output or the error.
func TestEnableHidesAnEchoedPassword(t *testing.T) {
	if _, err := showPrivilege(t, &enableLogin{secret: enSecret, echo: true}, []byte(enSecret)); err != nil {
		t.Fatal(err)
	}
	wrong := &enableLogin{secret: "other", echo: true, tries: 1, refusal: "% Access denied"}
	if _, err := showPrivilege(t, wrong, []byte(enSecret)); !errors.Is(err, ErrEnableRefused) {
		t.Fatal(err)
	}
}
