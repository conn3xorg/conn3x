// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ssh

import (
	"bytes"
	"context"
	"errors"
	"os"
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
	if !errors.Is(err, ErrBecome) || !strings.Contains(err.Error(), "didn't ask for the password") {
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
	s.Env = append(s.Env, "FAKE_DOAS_PASSWORD="+rootPass, "FAKE_ASK_LOG="+asked, "FAKE_DOAS_PERSIST="+s.Dir+"/persist")
	return s, cfg, log, asked
}

// doas with a password goes through a terminal, and "doas -L" clears a
// persist rule's record once doas exits.
func TestBecomeDoasPassword(t *testing.T) {
	s, cfg, log, asked := doasPassServer(t)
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
	if _, err := os.Stat(s.Dir + "/persist"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the persist record stayed: %v", err)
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
		"outE:3:err":           {"out", "err"},
		"E:5:xE:3:errE:4:E:1:": {"E:5:xE:3:err", "E:1:"},
		"o E:0:":               {"o ", ""},
	} {
		res, err := splitTerminal([]byte(body), end)
		if err != nil || string(res.Stdout) != want[0] || string(res.Stderr) != want[1] {
			t.Errorf("%q: %q %q %v", body, res.Stdout, res.Stderr, err)
		}
	}
	if _, err := splitTerminal([]byte("cut offE:9:abc"), end); err == nil {
		t.Error("a short stderr split")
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
