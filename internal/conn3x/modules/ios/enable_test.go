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
	secret     string        // the enable secret; "" means enable asks for none
	privileged bool          // the login starts at privilege 15
	tries      int           // how many tries IOS gives before refusal; 0 is 3
	refusal    string        // what IOS prints after the last wrong try
	noSecret   bool          // a vty login on a device with no enable secret
	echo       bool          // the CLI echoes every line, the password too
	banner     string        // printed in a read of its own before the prompt; "" is a line of #s
	host       string        // the hostname in the prompt; "" is r1
	hangUp     bool          // the session ends right after the password
	stderr     string        // what the session wrote to stderr
	showSecret bool          // show privilege prints the secret, as a config line might
	quietNo    bool          // a wrong password gets the > prompt back, and nothing else
	afterPass  string        // printed in a read of its own after the right password, before the prompt
	afterWait  time.Duration // the pause after afterPass; 0 is 5ms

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
	return &fakeShell{r: outR, in: in, stderr: f.stderr}, nil
}

func (f *enableLogin) serve(in *bufio.Scanner, out *io.PipeWriter) {
	defer close(f.done)
	defer out.Close()
	say := func(s string) bool { _, err := io.WriteString(out, s); return err == nil }
	priv, asking, tries := f.privileged, false, 0
	host, banner := f.host, f.banner
	if host == "" {
		host = "r1"
	}
	if banner == "" {
		banner = "\r\n######## authorised users only ########\r\n"
	}
	prompt := func() string {
		if priv {
			return "\r\n" + host + "#"
		}
		return "\r\n" + host + ">"
	}
	if !say(banner) {
		return
	}
	time.Sleep(5 * time.Millisecond) // the prompt comes in a read of its own
	if !say(prompt()) {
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
		case asking && f.hangUp:
			_ = say(reply)
			return
		case asking && l == f.secret:
			asking, priv = false, true
			if f.afterPass != "" {
				if !say(reply + f.afterPass) {
					return
				}
				reply = ""
				time.Sleep(max(f.afterWait, 5*time.Millisecond))
			}
			reply += prompt()
		case asking && f.quietNo:
			asking = false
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
			if f.showSecret {
				reply = "\r\nenable password " + f.secret + reply
			}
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
	r      *io.PipeReader
	stderr string

	mu     sync.Mutex
	in     chan []byte
	closed bool
}

func (p *fakeShell) Read(b []byte) (int, error) { return p.r.Read(b) }

// Write can race Close when a deadline fires; once closed, it fails.
func (p *fakeShell) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return 0, io.ErrClosedPipe
	}
	p.in <- append([]byte(nil), b...)
	return len(b), nil
}
func (p *fakeShell) Stderr() []byte { return []byte(p.stderr) }
func (p *fakeShell) Wait() error    { return nil }
func (p *fakeShell) Close() error {
	p.mu.Lock()
	if !p.closed {
		p.closed = true
		close(p.in)
	}
	p.mu.Unlock()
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

func init() { promptSettle = 50 * time.Millisecond }

func showPrivilege(t *testing.T, login *enableLogin, password []byte) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	e := Enable{Login: login, Password: password}
	res, err := e.RunRaw(ctx, "show privilege", nil)
	if err != nil && errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("hung: %v", err)
	}
	out := string(res.Stdout)
	if err == nil {
		if errs := cliErrors(out); errs != nil {
			err = errors.New(strings.Join(errs, "; "))
		}
	}
	for _, s := range []string{out, string(res.Stderr), errString(err)} {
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

// A banner is never read as a prompt: not one that asks for a password at
// a login already at #, and not a line ending in # at a privilege 1 one.
func TestEnableIgnoresTheBanner(t *testing.T) {
	asks := &enableLogin{secret: enSecret, privileged: true, banner: "\r\nAuthorised users: enter your password:"}
	if _, err := showPrivilege(t, asks, []byte(enSecret)); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(asks.lines(), "|"); got != "terminal length 0|show privilege|exit" {
		t.Errorf("typed %q", got)
	}

	hash := &enableLogin{secret: enSecret, banner: "\r\nWelcome#"}
	if _, err := showPrivilege(t, hash, []byte(enSecret)); err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(hash.lines(), "|"), "enable|"+enSecret+"|terminal length 0|show privilege|exit"; got != want {
		t.Errorf("typed %q, want %q", got, want)
	}

	// A % line in the banner isn't a refusal of the step.
	// Nor is one that reads like enable's refusal.
	pct := &enableLogin{secret: enSecret, banner: "\r\n% Unauthorised access is prohibited\r\n% Access denied to anyone else\r\n"}
	if _, err := showPrivilege(t, pct, []byte(enSecret)); err != nil {
		t.Fatal(err)
	}
}

// A hostname may start with a digit.
func TestEnableDigitHostname(t *testing.T) {
	login := &enableLogin{secret: enSecret, host: "9300-sw1"}
	if out, err := showPrivilege(t, login, []byte(enSecret)); err != nil || !strings.Contains(out, "privilege level is 15") {
		t.Fatalf("%q, %v", out, err)
	}
}

// The password stays out of the error when the session ends mid-enable,
// and out of stderr.
func TestEnableHidesThePasswordEverywhere(t *testing.T) {
	_, err := showPrivilege(t, &enableLogin{secret: enSecret, echo: true, hangUp: true}, []byte(enSecret))
	if err == nil || !strings.Contains(err.Error(), "ended the session before enable finished") || !strings.Contains(err.Error(), "<hidden>") {
		t.Fatalf("err %v", err)
	}
	if _, err := showPrivilege(t, &enableLogin{secret: enSecret, stderr: "Password: " + enSecret}, []byte(enSecret)); err != nil {
		t.Fatal(err)
	}
	// Nor in the step's own output, after enable.
	out, err := showPrivilege(t, &enableLogin{secret: enSecret, showSecret: true}, []byte(enSecret))
	if err != nil || !strings.Contains(out, "enable password <hidden>") {
		t.Fatalf("%q, %v", out, err)
	}
}

// Some setups answer a wrong password with the > prompt alone: that's a
// refusal too, and nothing of the step is typed. A > ending output that
// goes on isn't one.
func TestEnableRefusedByAPrompt(t *testing.T) {
	login := &enableLogin{secret: enSecret, quietNo: true}
	if _, err := showPrivilege(t, login, []byte("Wrong-"+enSecret)); !errors.Is(err, ErrEnableRefused) {
		t.Fatalf("err %v", err)
	}
	if got := login.lines(); len(got) != 2 || got[0] != "enable" {
		t.Errorf("typed %q", got)
	}

	ok := &enableLogin{secret: enSecret, echo: true, afterPass: "\r\nWelcome back\r\nops>"}
	if out, err := showPrivilege(t, ok, []byte(enSecret)); err != nil || !strings.Contains(out, "privilege level is 15") {
		t.Fatalf("%q, %v", out, err)
	}
	// Only a whole last line counts, however long the pause after it.
	slow := &enableLogin{secret: enSecret, afterPass: "\r\nlast login: 192.0.2.7 -> r1 (ssh)\r\nvia jump host>", afterWait: 4 * promptSettle}
	if out, err := showPrivilege(t, slow, []byte(enSecret)); err != nil || !strings.Contains(out, "privilege level is 15") {
		t.Fatalf("%q, %v", out, err)
	}
}
