// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ssh

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh/sshtest"
)

const rootPass = "R00t-pass"

// suServer is a host with a fake su taking rootPass, logging the
// passwords it reads to the returned file.
func suServer(t *testing.T, env ...string) (*sshtest.Server, Config, string) {
	t.Helper()
	s := sshtest.New(t)
	s.FakeSu(t, rootPass)
	asked := s.Dir + "/asked"
	s.Env = append(s.Env, append([]string{"FAKE_ASK_LOG=" + asked}, env...)...)
	return s, testConfig(t, s), asked
}

// answers is how many passwords the fake read.
func answers(t *testing.T, log string) int {
	t.Helper()
	data, err := os.ReadFile(log)
	if errors.Is(err, os.ErrNotExist) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Count(string(data), "\n")
}

// noPassword fails the test if the password is anywhere in res or err.
func noPassword(t *testing.T, res Result, err error) {
	t.Helper()
	for what, s := range map[string]string{"stdout": string(res.Stdout), "stderr": string(res.Stderr), "error": errText(err)} {
		if strings.Contains(s, rootPass) {
			t.Errorf("the password is in %s: %q", what, s)
		}
	}
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestBecomeSu(t *testing.T) {
	_, cfg, asked := suServer(t)
	b := &Become{Client: dial(t, cfg), Method: "su", Password: []byte(rootPass)}
	// Input with what a terminal would act on, and a prompt of its own.
	input := []byte("Password: \x03\x04\x1a\r\nline2\x00\xff")
	for i := 0; i < 2; i++ {
		res, err := b.Run(context.Background(), `printf 'out:'; cat; echo err >&2; exit 3`, input)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(res.Stdout, append([]byte("out:"), input...)) || string(res.Stderr) != "err\n" || res.ExitCode != 3 {
			t.Fatalf("run %d: stdout %q stderr %q exit %d", i, res.Stdout, res.Stderr, res.ExitCode)
		}
		noPassword(t, res, err)
	}
	if n := answers(t, asked); n != 2 {
		t.Fatalf("su read %d passwords, want one per run", n)
	}
	res, err := b.Run(context.Background(), "id -u", nil)
	if err != nil || len(res.Stderr) != 0 {
		t.Fatalf("without input: %q %q %v", res.Stdout, res.Stderr, err)
	}
}

func TestBecomeSuNeedsAPassword(t *testing.T) {
	_, cfg, asked := suServer(t)
	_, err := (&Become{Client: dial(t, cfg), Method: "su"}).Run(context.Background(), "true", nil)
	if !errors.Is(err, ErrBecome) || !strings.Contains(err.Error(), "become_password_file") {
		t.Fatalf("err = %v", err)
	}
	if answers(t, asked) != 0 {
		t.Fatal("su ran without a password to give it")
	}
}

// A wrong password is tried once per Become, however many steps run at
// once, and every later Run gets the same error without trying again.
func TestBecomeSuWrongPassword(t *testing.T) {
	for _, ask := range []string{"", "echo"} {
		_, cfg, asked := suServer(t, "FAKE_ASK="+ask)
		b := &Become{Client: dial(t, cfg), Method: "su", Password: []byte("wrong-" + rootPass)}
		var wg sync.WaitGroup
		errs := make([]error, 4)
		for i := range errs {
			wg.Go(func() { _, errs[i] = b.Run(context.Background(), "true", []byte("data")) })
		}
		wg.Wait()
		for _, err := range errs {
			if !errors.Is(err, ErrBecome) || !strings.Contains(err.Error(), "rejected the password") || strings.Contains(err.Error(), "wrong-") {
				t.Fatalf("%q: err = %v", ask, err)
			}
		}
		if n := answers(t, asked); n != 1 {
			t.Fatalf("%q: su was sent the wrong password %d times, want 1", ask, n)
		}
	}
}

// A terminal that echoes the password leaves it in nothing Run returns.
func TestBecomeSuEchoIsDropped(t *testing.T) {
	_, cfg, _ := suServer(t, "FAKE_ASK=echo")
	res, err := (&Become{Client: dial(t, cfg), Method: "su", Password: []byte(rootPass)}).Run(context.Background(), "echo ok", nil)
	if err != nil || string(res.Stdout) != "ok\n" {
		t.Fatalf("%q %v", res.Stdout, err)
	}
	noPassword(t, res, err)
}

// Only su's own prompt is answered: not one an rc file prints before su
// runs, not one the command prints, not text where the prompt should be,
// and not a second prompt.
func TestBecomeSuPromptSafety(t *testing.T) {
	t.Run("rc file", func(t *testing.T) {
		s, cfg, asked := suServer(t)
		s.RC = "printf 'Password: '; "
		res, err := (&Become{Client: dial(t, cfg), Method: "su", Password: []byte(rootPass)}).Run(context.Background(), "echo ok", nil)
		if err != nil || string(res.Stdout) != "ok\n" || answers(t, asked) != 1 {
			t.Fatalf("%q %v, %d answers", res.Stdout, err, answers(t, asked))
		}
	})
	t.Run("command output", func(t *testing.T) {
		_, cfg, asked := suServer(t)
		res, err := (&Become{Client: dial(t, cfg), Method: "su", Password: []byte(rootPass)}).Run(context.Background(), "printf 'Password: '; cat", []byte("in"))
		if err != nil || string(res.Stdout) != "Password: in" || answers(t, asked) != 1 {
			t.Fatalf("%q %v, %d answers", res.Stdout, err, answers(t, asked))
		}
		noPassword(t, res, err)
	})
	for name, env := range map[string]string{
		"junk first":   "FAKE_ASK=junk",
		"other prompt": "FAKE_ASK_PROMPT=Enter PIN: ",
		"near miss":    "FAKE_ASK_PROMPT=Password:  ",
	} {
		t.Run(name, func(t *testing.T) {
			_, cfg, asked := suServer(t, env)
			_, err := (&Become{Client: dial(t, cfg), Method: "su", Password: []byte(rootPass)}).Run(context.Background(), "true", nil)
			if !errors.Is(err, ErrBecome) || !strings.Contains(err.Error(), "didn't answer it") || answers(t, asked) != 0 {
				t.Fatalf("err = %v, %d answers", err, answers(t, asked))
			}
		})
	}
	t.Run("asked again", func(t *testing.T) {
		_, cfg, asked := suServer(t, "FAKE_ASK=again")
		b := &Become{Client: dial(t, cfg), Method: "su", Password: []byte(rootPass)}
		_, err := b.Run(context.Background(), "true", nil)
		if !errors.Is(err, ErrBecome) || !strings.Contains(err.Error(), "asked for the password again") || answers(t, asked) != 1 {
			t.Fatalf("err = %v, %d answers", err, answers(t, asked))
		}
		if _, again := b.Run(context.Background(), "true", nil); again == nil || answers(t, asked) != 1 {
			t.Fatalf("second run: %v, %d answers", again, answers(t, asked))
		}
	})
}

func TestBecomeSuNeverAsks(t *testing.T) {
	old := terminalWait
	terminalWait = 300 * time.Millisecond
	defer func() { terminalWait = old }()
	_, cfg, _ := suServer(t, "FAKE_ASK=hang")
	start := time.Now()
	_, err := (&Become{Client: dial(t, cfg), Method: "su", Password: []byte(rootPass)}).Run(context.Background(), "true", nil)
	if !errors.Is(err, ErrBecome) || !strings.Contains(err.Error(), "didn't start the command") {
		t.Fatalf("err = %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("took %s", d)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	terminalWait = time.Minute
	if _, err := (&Become{Client: dial(t, cfg), Method: "su", Password: []byte(rootPass)}).Run(ctx, "true", nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("with a deadline: %v", err)
	}
}

func TestBecomeSuRefusals(t *testing.T) {
	t.Run("no terminal", func(t *testing.T) {
		s, cfg, asked := suServer(t)
		s.NoPTY = true
		_, err := (&Become{Client: dial(t, cfg), Method: "su", Password: []byte(rootPass)}).Run(context.Background(), "true", nil)
		if !errors.Is(err, ErrBecome) || !strings.Contains(err.Error(), "PermitTTY") || answers(t, asked) != 0 {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("control character", func(t *testing.T) {
		_, cfg, asked := suServer(t)
		_, err := (&Become{Client: dial(t, cfg), Method: "su", Password: []byte("a\x15b")}).Run(context.Background(), "true", nil)
		if !errors.Is(err, ErrBecome) || !strings.Contains(err.Error(), "control character") || answers(t, asked) != 0 {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("stty fails", func(t *testing.T) {
		_, cfg, _ := suServer(t, "FAKE_STTY=fail")
		b := &Become{Client: dial(t, cfg), Method: "su", Password: []byte(rootPass)}
		_, err := b.Run(context.Background(), "cat", []byte("data"))
		if !errors.Is(err, ErrBecome) || !strings.Contains(err.Error(), "stty") || strings.Contains(err.Error(), "rejected") {
			t.Fatalf("err = %v", err)
		}
	})
}

func doasPassServer(t *testing.T) (*sshtest.Server, Config, string, string) {
	t.Helper()
	s, cfg, log := doasServer(t, "password")
	asked := s.Dir + "/asked"
	records := t.TempDir()
	old := doasRecordDirs
	doasRecordDirs = []string{records}
	t.Cleanup(func() { doasRecordDirs = old })
	s.Env = append(s.Env, "FAKE_DOAS_PASSWORD="+rootPass, "FAKE_ASK_LOG="+asked, "FAKE_DOAS_DIR="+records)
	return s, cfg, log, asked
}

// doas with a password goes through a terminal, and "doas -L" clears a
// persist rule's record once doas exits.
func TestBecomeDoasPassword(t *testing.T) {
	_, cfg, log, asked := doasPassServer(t)
	b := &Become{Client: dial(t, cfg), Method: "doas", Password: []byte(rootPass)}
	res, err := b.Run(context.Background(), `printf '%s:' "$DOAS_USER"; cat; echo e >&2; exit 4`, []byte("payload\nline2"))
	if err != nil || string(res.Stdout) != "fake:payload\nline2" || string(res.Stderr) != "e\n" || res.ExitCode != 4 {
		t.Fatalf("got %q %q exit %d, %v", res.Stdout, res.Stderr, res.ExitCode, err)
	}
	noPassword(t, res, err)
	if answers(t, asked) != 1 {
		t.Fatalf("%d answers", answers(t, asked))
	}
	data, _ := os.ReadFile(log)
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 4 || lines[0] != "-n -- /bin/sh -c true" || lines[1] != "-L" || !strings.HasPrefix(lines[2], "-- /bin/sh -c ") || lines[3] != "-L" {
		t.Fatalf("doas ran\n%s", data)
	}
	if left := records(t); len(left) != 0 {
		t.Fatalf("persist records stayed: %v", left)
	}

	b2 := &Become{Client: dial(t, cfg), Method: "doas", Password: []byte("wrong")}
	_, err = b2.Run(context.Background(), "true", nil)
	if !errors.Is(err, ErrBecome) || !strings.Contains(err.Error(), "doas rejected the password") || !strings.Contains(err.Error(), "Authentication failed") {
		t.Fatalf("wrong password: %v", err)
	}
}

// A nopass rule is used as it is: the password is never sent.
func TestBecomeDoasNopassKeepsThePassword(t *testing.T) {
	s, cfg, log := doasServer(t, "nopass")
	asked := s.Dir + "/asked"
	s.Env = append(s.Env, "FAKE_ASK_LOG="+asked)
	b := &Become{Client: dial(t, cfg), Method: "doas", Password: []byte(rootPass)}
	if res, err := b.Run(context.Background(), "cat", []byte("x")); err != nil || string(res.Stdout) != "x" {
		t.Fatalf("%q %v", res.Stdout, err)
	}
	data, _ := os.ReadFile(log)
	if strings.Contains(string(data), "-- /bin/sh -c "+RootPrelude) && !strings.Contains(string(data), "-n -- /bin/sh -c "+RootPrelude) || answers(t, asked) != 0 || b.Terminal() {
		t.Fatalf("doas ran\n%s", data)
	}
}

func TestSplitTerminal(t *testing.T) {
	end := []byte("E:")
	for body, want := range map[string][2]string{
		"outE:3:3:err":            {"out", "err"},
		"E:0:0:":                  {"", ""},
		"E:9:1:xE:9:1:abcE:16:0:": {"E:9:1:xE:9:1:abc", ""},
		// A forged marker at the tail of stderr doesn't move the split.
		"oE:1:9:errE:0:0:": {"o", "errE:0:0:"},
	} {
		res, err := splitTerminal([]byte(body), end)
		if err != nil || string(res.Stdout) != want[0] || string(res.Stderr) != want[1] {
			t.Errorf("%q: %q %q %v", body, res.Stdout, res.Stderr, err)
		}
	}
	for _, body := range []string{"cut offE:7:9:abc", "E:-0:0:", "E: 0:0:", "oE:01:0:", "E:0:6:E:6:0:", ""} {
		if _, err := splitTerminal([]byte(body), end); err == nil {
			t.Errorf("%q split", body)
		}
	}
}

func TestPartOfPrompt(t *testing.T) {
	pr := prompts["doas"]
	for told, want := range map[string]bool{
		"":                                    true,
		"\rdo":                                true,
		"\rdoas (u@h) pass":                   true,
		"\rdoas (u@h)\nPassword: ":            false,
		"Password: ":                          false,
		"x":                                   false,
		"\rdoas (" + strings.Repeat("a", 800): false,
	} {
		if got := partOf([]byte(told), pr); got != want {
			t.Errorf("%q: %v", told, got)
		}
	}
	if partOf([]byte("Password:  "), prompts["su"]) {
		t.Error("su prompt with more after it")
	}
	if !prompts["doas"].whole.MatchString("\rdoas (deploy@box-1.example) password: ") || prompts["doas"].whole.MatchString("\rdoas (deploy@box) password: x") {
		t.Error("doas prompt")
	}
}

// records lists the fake doas's persist records.
func records(t *testing.T) []string {
	t.Helper()
	left, err := filepath.Glob(doasRecordDirs[0] + "/*")
	if err != nil {
		t.Fatal(err)
	}
	return left
}

// The password never shows in an error, however it would be escaped,
// on each path that quotes what the host printed.
func TestBecomeTerminalHidesThePassword(t *testing.T) {
	old := terminalWait
	terminalWait = 500 * time.Millisecond
	defer func() { terminalWait = old }()
	for _, pw := range []string{`pa"ss\word`, "pä$$wörd€", "p'a\\x41`s"} {
		for name, env := range map[string][]string{
			"timeout":        {"FAKE_ASK=echohang"},
			"rejected, echo": {"FAKE_ASK=echo"},
			"junk":           {"FAKE_ASK=junk", "FAKE_ASK_JUNK=" + pw},
			"no prompt":      {"FAKE_ASK=hang"},
		} {
			s := sshtest.New(t)
			s.FakeSu(t, "right-"+pw)
			s.Env = append(s.Env, env...)
			if name == "junk" || name == "no prompt" {
				s.RC = "printf '%s' " + Quote(pw) + "; "
			}
			_, err := (&Become{Client: dial(t, testConfig(t, s)), Method: "su", Password: []byte(pw)}).Run(context.Background(), "true", nil)
			if err == nil {
				t.Fatalf("%s %q: no error", name, pw)
			}
			for _, shown := range []string{pw, strconv.Quote(pw), strings.Trim(strconv.Quote(pw), `"`)} {
				if strings.Contains(err.Error(), shown) {
					t.Errorf("%s %q: the password is in %q", name, pw, err)
				}
			}
		}
	}
	// A control character is refused, and not shown either.
	_, cfg, _ := suServer(t)
	_, err := (&Become{Client: dial(t, cfg), Method: "su", Password: []byte("a\tb\x01")}).Run(context.Background(), "true", nil)
	if err == nil || strings.Contains(err.Error(), "a\tb") || strings.Contains(err.Error(), `a\tb`) {
		t.Fatalf("control character: %v", err)
	}
}

// Once the password has been sent, a run that times out or is cancelled
// before the command starts leaves the host refused: no later Run, in
// parallel or after, sends it again.
func TestBecomeTerminalSendsOnceWhateverEnds(t *testing.T) {
	old := terminalWait
	defer func() { terminalWait = old }()
	for _, cancel := range []bool{false, true} {
		terminalWait = 400 * time.Millisecond
		if cancel {
			terminalWait = time.Minute
		}
		_, cfg, asked := suServer(t, "FAKE_ASK=echohang")
		c := dial(t, cfg)
		var wg sync.WaitGroup
		errs := make([]error, 5)
		for i := range 4 {
			wg.Go(func() {
				ctx, stop := context.WithTimeout(context.Background(), time.Minute)
				if cancel {
					ctx, stop = context.WithTimeout(context.Background(), 400*time.Millisecond)
				}
				defer stop()
				_, errs[i] = (&Become{Client: c, Method: "su", Password: []byte(rootPass)}).Run(ctx, "true", nil)
			})
		}
		wg.Wait()
		_, errs[4] = (&Become{Client: dial(t, cfg), Method: "su", Password: []byte(rootPass)}).Run(context.Background(), "true", nil)
		if n := answers(t, asked); n != 1 {
			t.Fatalf("cancel %v: the password was sent %d times, want 1", cancel, n)
		}
		for i, err := range errs {
			if err == nil {
				t.Fatalf("cancel %v, run %d: no error", cancel, i)
			}
		}
		if !strings.Contains(errs[4].Error(), "doesn't send it to this host again") && !strings.Contains(errs[4].Error(), "didn't start the command") {
			t.Fatalf("cancel %v: the later run said %v", cancel, errs[4])
		}
	}
}

// A cancelled run, and one that times out, through doas with a persist
// rule leave no record: the root shell deletes it before the command.
func TestBecomeDoasCancelLeavesNoRecord(t *testing.T) {
	for _, d := range []time.Duration{500 * time.Millisecond} {
		_, cfg, _, _ := doasPassServer(t)
		ctx, stop := context.WithTimeout(context.Background(), d)
		_, err := (&Become{Client: dial(t, cfg), Method: "doas", Password: []byte(rootPass)}).Run(ctx, "sleep 30", nil)
		stop()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v", err)
		}
		time.Sleep(200 * time.Millisecond)
		if left := records(t); len(left) != 0 {
			t.Fatalf("persist records stayed: %v", left)
		}
	}
}

// The nonces never reach a command line, where any local user could read
// them, and a forged end marker in the command's own stderr is only
// stderr.
func TestBecomeTerminalMarkers(t *testing.T) {
	s, cfg, _ := suServer(t)
	log := s.Dir + "/su-args"
	s.Env = append(s.Env, "FAKE_SU_LOG="+log)
	res, err := (&Become{Client: dial(t, cfg), Method: "su", Password: []byte(rootPass)}).Run(context.Background(),
		`printf out; printf 'conn3x-end-0123456789abcdef:0:3:err' >&2; printf 'conn3x-end-0123456789abcdef:3:0:'`, nil)
	if err != nil || string(res.Stdout) != "outconn3x-end-0123456789abcdef:3:0:" || string(res.Stderr) != "conn3x-end-0123456789abcdef:0:3:err" {
		t.Fatalf("%q %q %v", res.Stdout, res.Stderr, err)
	}
	args, _ := os.ReadFile(log)
	hexRun := regexp.MustCompile(`[0-9a-f]{16}`)
	for _, c := range append(s.Commands(), string(args)) {
		if m := hexRun.FindString(strings.ReplaceAll(c, "0123456789abcdef", "")); m != "" {
			t.Fatalf("a nonce-like %s in a command line:\n%s", m, c)
		}
	}
}

func FuzzSplitTerminal(f *testing.F) {
	end := []byte("conn3x-end-n:")
	f.Add([]byte("outconn3x-end-n:3:3:err"))
	f.Add([]byte("conn3x-end-n:0:0:"))
	f.Add([]byte("aconn3x-end-n:1:14:conn3x-end-n:"))
	f.Fuzz(func(t *testing.T, body []byte) {
		res, err := splitTerminal(body, end)
		if err != nil {
			return
		}
		// What it splits must put back together as the root shell printed it.
		again := append(append(bytes.Clone(res.Stdout), end...), []byte(strconv.Itoa(len(res.Stdout))+":"+strconv.Itoa(len(res.Stderr))+":")...)
		if !bytes.Equal(append(again, res.Stderr...), body) {
			t.Fatalf("%q split into %q and %q", body, res.Stdout, res.Stderr)
		}
	})
}

func FuzzPrompt(f *testing.F) {
	for _, s := range []string{"Password: ", "\rdoas (u@h) password: ", "Pass", "\rdoas (a@b)\nPassword: ", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, told string) {
		for m, pr := range prompts {
			whole := pr.whole.MatchString(told)
			if whole && (strings.Contains(told, "\n") || len(told) > pr.max || !strings.HasPrefix(told, pr.head) || !strings.HasSuffix(told, "assword: ")) {
				t.Fatalf("%s: %q taken for the prompt", m, told)
			}
			if whole && !partOf([]byte(told), pr) && len(told) < pr.max {
				t.Fatalf("%s: %q matches but isn't part of it", m, told)
			}
		}
	})
}

// The refusal record is the host's, login user's and method's, whatever
// the password: one refused blocks another, and the key holds nothing
// of either.
func TestBecomeTerminalRecordIgnoresThePassword(t *testing.T) {
	_, cfg, asked := suServer(t)
	c := dial(t, cfg)
	right := &Become{Client: c, Method: "su", Password: []byte(rootPass)}
	wrong := &Become{Client: c, Method: "su", Password: []byte("wrong-" + rootPass)}
	if right.hostAuth() != wrong.hostAuth() {
		t.Fatal("two passwords got two records")
	}
	if _, err := wrong.Run(context.Background(), "true", nil); err == nil {
		t.Fatal("the wrong password worked")
	}
	if _, err := right.Run(context.Background(), "true", nil); err == nil || answers(t, asked) != 1 {
		t.Fatalf("after a refusal: %v, %d answers", err, answers(t, asked))
	}
	hostAuths.Range(func(k, _ any) bool {
		if strings.Contains(k.(string), rootPass) {
			t.Errorf("a key holds the password: %q", k)
		}
		return true
	})
}

// An accepted password doesn't let a different one skip its turn: after
// a right Run, six wrong ones in parallel send theirs once between them.
func TestBecomeTerminalOtherPasswordWaitsItsTurn(t *testing.T) {
	_, cfg, asked := suServer(t)
	c := dial(t, cfg)
	if _, err := (&Become{Client: c, Method: "su", Password: []byte(rootPass)}).Run(context.Background(), "true", nil); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			if _, err := (&Become{Client: c, Method: "su", Password: []byte("wrong")}).Run(context.Background(), "true", nil); err == nil {
				t.Error("the wrong password worked")
			}
		})
	}
	wg.Wait()
	if n := answers(t, asked); n != 2 {
		t.Fatalf("su read %d passwords, want the right one and one wrong one", n)
	}
	// The refusal fails closed, for the right password too.
	if _, err := (&Become{Client: c, Method: "su", Password: []byte(rootPass)}).Run(context.Background(), "true", nil); err == nil || answers(t, asked) != 2 {
		t.Fatalf("after the refusal: %v, %d answers", err, answers(t, asked))
	}
}

// A test's become records end with it: the next test's server may get the
// same port, and a refusal left behind would answer for it (#2496).
func TestBecomeRecordsEndWithTheTest(t *testing.T) {
	var key string
	t.Run("leaves a record", func(t *testing.T) {
		_, cfg, _ := suServer(t)
		c := dial(t, cfg)
		(&Become{Client: c, Method: "su", Password: []byte(rootPass)}).hostAuth()
		key = hostAuthKey(c.addr, c.conn.User(), "su")
		if _, ok := hostAuths.Load(key); !ok {
			t.Fatal("no record")
		}
	})
	if _, ok := hostAuths.Load(key); ok {
		t.Errorf("the record for %q outlived its test", key)
	}
}
