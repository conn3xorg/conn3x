// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package realm

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

const (
	secret = "s3cret pw;$(touch pwned)'\""
	domain = "ad.example.com"
)

var ctx = context.Background()

// stubHost runs the real scripts with /bin/sh, where realm, sssd, adcli
// and id are stubs and nothing else is on PATH, so a missing tool is
// missing. realm keeps its arguments, environment and stdin in files, and
// its configured realms in list.
type stubHost struct {
	dir string
	env []string
}

func (h *stubHost) Run(ctx context.Context, cmd string, stdin []byte) (ssh.Result, error) {
	c := exec.CommandContext(ctx, "/bin/sh", "-c", cmd)
	c.Env = append([]string{"PATH=" + h.dir, "STUB_DIR=" + h.dir}, h.env...)
	c.Stdin = bytes.NewReader(stdin)
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	err := c.Run()
	res := ssh.Result{Stdout: out.Bytes(), Stderr: errb.Bytes()}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		res.ExitCode = exit.ExitCode()
		return res, nil
	}
	return res, err
}

var stubs = map[string]string{
	"id":    `echo "${STUB_UID:-0}"`,
	"sssd":  `exit 0`,
	"adcli": `exit 0`,
	"realm": `printf '%s\n' "$*" >> "$STUB_DIR/argv"
env >> "$STUB_DIR/env"
case $1 in
list)
  [ -z "${STUB_LIST_ERR:-}" ] || { echo "$STUB_LIST_ERR" >&2; exit 1; }
  if [ -n "${STUB_LIST:-}" ]; then printf '%s\n' "$STUB_LIST"; else cat "$STUB_DIR/list" 2>/dev/null; fi
  exit 0 ;;
join)
  pw=$(cat)
  printf '%s' "$pw" > "$STUB_DIR/stdin"
  [ "$pw" = "$STUB_PASSWORD" ] || { echo "realm: Couldn't join realm: Invalid password for joiner: $pw" >&2; exit 1; }
  eval "d=\${$#}"
  [ -n "${STUB_JOIN_SILENT:-}" ] || printf '%s\n  domain-name: %s\n  configured: kerberos-member\n' "$d" "$d" > "$STUB_DIR/list" ;;
leave)
  [ -n "${STUB_LEAVE_SILENT:-}" ] || : > "$STUB_DIR/list" ;;
esac`,
}

func newStubHost(t *testing.T, missing ...string) *stubHost {
	t.Helper()
	dir := t.TempDir()
	for _, tool := range []string{"sh", "cat", "env"} {
		p, err := exec.LookPath(tool)
		if err != nil {
			t.Skipf("no %s here", tool)
		}
		if err := os.Symlink(p, filepath.Join(dir, tool)); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range stubs {
		if !strings.Contains(" "+strings.Join(missing, " ")+" ", " "+name+" ") {
			if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	return &stubHost{dir: dir, env: []string{"STUB_PASSWORD=" + secret}}
}

func (h *stubHost) file(name string) string {
	b, _ := os.ReadFile(filepath.Join(h.dir, name))
	return string(b)
}

func (h *stubHost) joined() bool { return strings.Contains(h.file("argv"), "join ") }

var join = Join{Domain: domain, Username: "joiner", OU: "OU=Linux,DC=ad,DC=example,DC=com", ComputerName: "WEB01"}

// The password goes on stdin, and nowhere else: not in realm's arguments
// or environment, and not in an error.
func TestJoinPasswordOnlyOnStdin(t *testing.T) {
	h := newStubHost(t)
	did, err := Apply(ctx, h, join, secret)
	if err != nil || !did {
		t.Fatalf("join: %v, %v", did, err)
	}
	if h.file("stdin") != secret {
		t.Errorf("realm read %q on stdin", h.file("stdin"))
	}
	if strings.Contains(h.file("argv"), "s3cret") || strings.Contains(h.file("env"), "s3cret") {
		t.Errorf("the password reached argv or the environment:\n%s\n%s", h.file("argv"), h.file("env"))
	}
	want := "join --unattended --user=joiner --computer-ou=OU=Linux,DC=ad,DC=example,DC=com --computer-name=WEB01 ad.example.com"
	if !strings.Contains(h.file("argv"), want+"\n") {
		t.Errorf("realm ran with:\n%s", h.file("argv"))
	}
	if _, err := os.Stat(filepath.Join(h.dir, "pwned")); err == nil {
		t.Error("the password ran as a command")
	}

	h = newStubHost(t)
	_, err = Apply(ctx, h, join, "wrong "+secret)
	if err == nil || !strings.Contains(err.Error(), "Invalid password") || strings.Contains(err.Error(), "s3cret") {
		t.Errorf("a wrong password: %v", err)
	}
}

// Already a member: nothing runs but realm list, and no password is needed.
func TestJoinedIsANoOp(t *testing.T) {
	for _, list := range []string{joinedList, "AD.EXAMPLE.COM\n  configured: kerberos-member"} {
		h := newStubHost(t)
		h.env = append(h.env, "STUB_LIST="+list)
		if did, err := Apply(ctx, h, join, ""); err != nil || did || h.joined() {
			t.Errorf("%q: joined %v, %v, ran %q", list, did, err, h.file("argv"))
		}
	}
}

// Nothing that fails or can't be read is ever taken as not joined, and a
// host in another domain is refused: realm join never runs.
func TestJoinFailsClosed(t *testing.T) {
	for name, c := range map[string]struct {
		env     []string
		missing []string
		want    string
	}{
		"no realm":            {missing: []string{"realm"}, want: "install the realmd package"},
		"no sssd":             {missing: []string{"sssd"}, want: "sssd (package sssd)"},
		"no adcli":            {missing: []string{"adcli"}, want: "adcli (package adcli)"},
		"no sssd nor adcli":   {missing: []string{"sssd", "adcli"}, want: "lacks: sssd (package sssd) adcli (package adcli)"},
		"not root":            {env: []string{"STUB_UID=1000"}, want: "realm needs root"},
		"realm list fails":    {env: []string{"STUB_LIST_ERR=realm: Couldn't connect to realm service"}, want: "Couldn't connect to realm service"},
		"garbage":             {env: []string{"STUB_LIST=Error: org.freedesktop.DBus.Error.ServiceUnknown"}, want: "isn't a realm name"},
		"no configured line":  {env: []string{"STUB_LIST=ad.example.com\n  type: kerberos"}, want: "didn't say whether"},
		"another domain":      {env: []string{"STUB_LIST=corp.example.org\n  domain-name: corp.example.org\n  configured: kerberos-member"}, want: "already joined to corp.example.org"},
		"join without effect": {env: []string{"STUB_JOIN_SILENT=1"}, want: "doesn't show ad.example.com"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newStubHost(t, c.missing...)
			h.env = append(h.env, c.env...)
			did, err := Apply(ctx, h, join, secret)
			if err == nil || did || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "s3cret") {
				t.Errorf("got %v, %v; want %q", did, err, c.want)
			}
			if name != "join without effect" && name != "no sssd" && name != "no adcli" && name != "no sssd nor adcli" && name != "not root" && h.joined() {
				t.Errorf("realm join ran:\n%s", h.file("argv"))
			}
		})
	}
	// The tool checks come before realm join, in the same script.
	for _, missing := range []string{"sssd", "adcli"} {
		h := newStubHost(t, missing)
		if _, err := Apply(ctx, h, join, secret); err == nil || h.joined() {
			t.Errorf("without %s: %v, ran %q", missing, err, h.file("argv"))
		}
	}
	h := newStubHost(t)
	h.env = append(h.env, "STUB_UID=1000")
	if _, err := Apply(ctx, h, join, secret); err == nil || h.joined() {
		t.Errorf("not root: %v, ran %q", err, h.file("argv"))
	}
	// A Join that doesn't check out never reaches the host.
	h = newStubHost(t)
	bad := join
	bad.Username = "joiner --remove"
	if _, err := Apply(ctx, h, bad, secret); err == nil || !strings.Contains(err.Error(), "username") || h.file("argv") != "" {
		t.Errorf("a bad username: %v, ran %q", err, h.file("argv"))
	}
	// No password, nothing to join with.
	h = newStubHost(t)
	if _, err := Apply(ctx, h, join, ""); err == nil || !strings.Contains(err.Error(), "password_wo") || h.joined() {
		t.Errorf("no password: %v, ran %q", err, h.file("argv"))
	}
}

func TestLeave(t *testing.T) {
	h := newStubHost(t)
	if _, err := Apply(ctx, h, join, secret); err != nil {
		t.Fatal(err)
	}
	if err := Leave(ctx, h, domain); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.file("argv"), "leave --unattended ad.example.com\n") || strings.Contains(h.file("argv"), "--remove") {
		t.Errorf("realm ran with:\n%s", h.file("argv"))
	}
	if ok, err := In(ctx, h, domain); err != nil || ok {
		t.Errorf("still in %s: %v, %v", domain, ok, err)
	}
	// Not a member, or a member of another domain: leave never runs.
	for _, list := range []string{"", "corp.example.org\n  configured: kerberos-member"} {
		h := newStubHost(t)
		h.env = append(h.env, "STUB_LIST="+list)
		if err := Leave(ctx, h, domain); err != nil || strings.Contains(h.file("argv"), "leave") {
			t.Errorf("%q: %v, ran %q", list, err, h.file("argv"))
		}
	}
	// A leave that didn't take is an error.
	h = newStubHost(t)
	if _, err := Apply(ctx, h, join, secret); err != nil {
		t.Fatal(err)
	}
	h.env = append(h.env, "STUB_LEAVE_SILENT=1")
	if err := Leave(ctx, h, domain); err == nil || !strings.Contains(err.Error(), "still shows") {
		t.Errorf("a leave without effect: %v", err)
	}
	// A list that fails stops it too.
	h = newStubHost(t)
	h.env = append(h.env, "STUB_LIST_ERR=no dbus")
	if err := Leave(ctx, h, domain); err == nil || strings.Contains(h.file("argv"), "leave") {
		t.Errorf("failed list: %v, ran %q", err, h.file("argv"))
	}
}
