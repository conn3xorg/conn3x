// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package rhsm

import (
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

// fakeRunner answers each script with the first reply whose key it
// contains, and records what ran and what went in on stdin.
type fakeRunner struct {
	replies [][2]string // contains, then stdout; "!" fails with the rest on stderr, "3" is a non-RHEL ID
	cmds    []string
	stdins  [][]byte
}

func (f *fakeRunner) Run(_ context.Context, cmd string, stdin []byte) (ssh.Result, error) {
	f.cmds = append(f.cmds, cmd)
	f.stdins = append(f.stdins, stdin)
	for _, r := range f.replies {
		if !strings.Contains(cmd, r[0]) {
			continue
		}
		if msg, ok := strings.CutPrefix(r[1], "!"); ok {
			return ssh.Result{Stderr: []byte(msg), ExitCode: 1}, nil
		}
		if id, ok := strings.CutPrefix(r[1], "3"); ok {
			return ssh.Result{Stdout: []byte(id), ExitCode: 3}, nil
		}
		return ssh.Result{Stdout: []byte(r[1])}, nil
	}
	return ssh.Result{}, nil
}

var ctx = context.Background()

func TestValidate(t *testing.T) {
	for _, good := range []Credentials{
		{OrgID: "1234567", ActivationKeys: []string{"web"}},
		{Username: "u", Password: "p"},
		{OrgID: "1234567", Username: "u", Password: "p"},
	} {
		if err := good.Validate(); err != nil {
			t.Errorf("%+v: %v", good, err)
		}
	}
	for name, bad := range map[string]Credentials{
		"nothing":       {},
		"key, no org":   {ActivationKeys: []string{"web"}},
		"both":          {OrgID: "1", ActivationKeys: []string{"web"}, Username: "u", Password: "p"},
		"no password":   {Username: "u"},
		"password only": {Password: "p"},
	} {
		if err := bad.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if got := Keys(" web, ,db "); !slices.Equal(got, []string{"web", "db"}) {
		t.Errorf("Keys = %q", got)
	}
}

func TestRegistered(t *testing.T) {
	for out, want := range map[string]bool{"registered\n": true, "unregistered\n": false} {
		r := &fakeRunner{replies: [][2]string{{"subscription-manager identity", out}}}
		got, err := Registered(ctx, r)
		if err != nil || got != want {
			t.Errorf("%q: %v, %v", out, got, err)
		}
		if !strings.Contains(r.cmds[0], `[ "$id" != rhel ]`) {
			t.Errorf("read doesn't check the distribution:\n%s", r.cmds[0])
		}
	}
	r := &fakeRunner{replies: [][2]string{{"identity", "!Unable to read consumer identity"}}}
	if _, err := Registered(ctx, r); err == nil || !strings.Contains(err.Error(), "Unable to read consumer identity") {
		t.Errorf("a failing identity: %v", err)
	}
}

func TestNotRHEL(t *testing.T) {
	r := &fakeRunner{replies: [][2]string{{"os-release", "3rocky"}}}
	_, err := Registered(ctx, r)
	var nr *NotRHELError
	if !errors.As(err, &nr) || nr.ID != "rocky" || !strings.Contains(err.Error(), `"rocky"`) {
		t.Fatalf("got %v", err)
	}
	if err := Register(ctx, r, Credentials{OrgID: "1", ActivationKeys: []string{"k"}}); !errors.As(err, &nr) {
		t.Errorf("register on rocky: %v", err)
	}
}

// The key and password reach the host only on stdin: never in the script,
// so never in argv, and never in an error.
func TestRegisterKeepsSecretsOnStdin(t *testing.T) {
	for _, c := range []Credentials{
		{OrgID: "1234567", ActivationKeys: []string{"s3cret-key", "other-key"}},
		{OrgID: "1234567", Username: "admin", Password: "s3cret-pw"},
	} {
		secrets := append([]string{c.Password}, c.ActivationKeys...)
		r := &fakeRunner{replies: [][2]string{{"platform-python", "!registering: the key s3cret-key or s3cret-pw was refused"}}}
		err := Register(ctx, r, c)
		if err == nil {
			t.Fatal("no error")
		}
		for _, s := range secrets {
			if s != "" && strings.Contains(err.Error(), s) {
				t.Errorf("error repeats a secret: %v", err)
			}
		}
		if len(r.cmds) != 1 {
			t.Fatalf("ran %d scripts", len(r.cmds))
		}
		for _, s := range secrets {
			if s != "" && strings.Contains(r.cmds[0], s) {
				t.Errorf("the script holds %q:\n%s", s, r.cmds[0])
			}
		}
		var got struct {
			Org, Username, Password string
			Keys                    []string
		}
		if err := json.Unmarshal(r.stdins[0], &got); err != nil {
			t.Fatal(err)
		}
		if got.Org != c.OrgID || got.Password != c.Password || got.Username != c.Username || !slices.Equal(got.Keys, c.ActivationKeys) {
			t.Errorf("stdin = %s", r.stdins[0])
		}
		for _, want := range []string{"RegisterWithActivationKeys", "subscription-manager refresh", "Stop"} {
			if !strings.Contains(r.cmds[0], want) {
				t.Errorf("script lacks %s", want)
			}
		}
	}
	r := &fakeRunner{}
	if err := Register(ctx, r, Credentials{ActivationKeys: []string{"k"}}); err == nil || len(r.cmds) != 0 {
		t.Errorf("invalid credentials: %v, ran %q", err, r.cmds)
	}
}

func TestUnregister(t *testing.T) {
	r := &fakeRunner{replies: [][2]string{{"subscription-manager identity", "registered"}}}
	if err := Unregister(ctx, r); err != nil {
		t.Fatal(err)
	}
	if len(r.cmds) != 2 || !strings.Contains(r.cmds[1], "subscription-manager unregister") {
		t.Errorf("ran %q", r.cmds)
	}
	r = &fakeRunner{replies: [][2]string{{"subscription-manager identity", "unregistered"}}}
	if err := Unregister(ctx, r); err != nil || len(r.cmds) != 1 {
		t.Errorf("unregistered host: %v, ran %d", err, len(r.cmds))
	}
}

// The Python script parses, and turns bad input away with its own message,
// before it imports dbus, so a host's python3 can run this part.
func TestRegisterScriptRuns(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("no python3")
	}
	for _, in := range []string{"not json", "[1, 2]", `"x"`} {
		cmd := exec.Command(py, "-c", registerPy)
		cmd.Stdin = strings.NewReader(in)
		out, err := cmd.CombinedOutput()
		if err == nil || strings.TrimSpace(string(out)) != "conn3x: the registration details on stdin are not valid JSON" {
			t.Errorf("%q: %v: %s", in, err, out)
		}
	}
}

// Every spelling of a secret goes, the longest first, so one key that
// holds another isn't left half shown.
func TestScrubbedForms(t *testing.T) {
	for _, c := range []struct{ msg, want string }{
		{"key web-prod-9f3a refused", "key *** refused"},
		{`body {"k":"pa\"ss"}`, `body {"k":"***"}`},
		{"GET /x?activation_keys=a%2Bb", "GET /x?activation_keys=***"},
		{`args ('pa\\ss',)`, `args ('***',)`},
	} {
		if got := scrubbed(c.msg, []string{"web", "web-prod-9f3a", `pa"ss`, "a+b", `pa\ss`}); got != c.want {
			t.Errorf("%q: got %q, want %q", c.msg, got, c.want)
		}
	}
}

func TestValidateRefusesNUL(t *testing.T) {
	if err := (Credentials{Username: "a\x00b", Password: "p"}).Validate(); err == nil || strings.Contains(err.Error(), "a\x00b") {
		t.Errorf("NUL: %v", err)
	}
}
