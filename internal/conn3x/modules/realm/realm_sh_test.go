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
	// systemctl and busctl answer as realmd that's static and running,
	// unless STUB_ENABLED or STUB_BUSCTL_RC say otherwise.
	"systemctl": `echo "${STUB_ENABLED:-static}"`,
	"busctl": `[ "${STUB_BUSCTL_RC:-0}" = 0 ] || { echo "Call failed: Could not activate remote peer 'org.freedesktop.realmd': activation request failed: unit is masked" >&2; exit "$STUB_BUSCTL_RC"; }
echo "v ao 0"`,
	"gdbus": `exit "${STUB_GDBUS_RC:-0}"`,
	"klist": `[ "${STUB_KLIST_RC:-0}" = 0 ] || { echo "klist: Bad format in keytab" >&2; exit 1; }
printf 'Keytab name: FILE:%s\nKVNO Principal\n---- --------------------\n' "$2"
for p in ${STUB_KEYTAB:-}; do printf '   2 %s\n' "$p"; done`,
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
	// The evidence script reads /etc from here: empty, unless a test
	// writes to it.
	old := etcRoot
	etcRoot = t.TempDir()
	t.Cleanup(func() { etcRoot = old })
	for _, tool := range []string{"sh", "cat", "env", "sed", "awk"} {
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

// etc writes a file under the evidence script's /etc.
func etc(t *testing.T, name, content string) {
	t.Helper()
	p := filepath.Join(etcRoot, "etc", name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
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
		"no realm":               {missing: []string{"realm"}, want: "install the realmd package"},
		"no sssd":                {missing: []string{"sssd"}, want: "sssd (package sssd)"},
		"no adcli":               {missing: []string{"adcli"}, want: "adcli (package adcli)"},
		"realmd masked":          {env: []string{"STUB_ENABLED=masked"}, want: "realmd is masked"},
		"realmd unanswering":     {env: []string{"STUB_BUSCTL_RC=1"}, want: "realmd did not answer on D-Bus"},
		"no busctl, gdbus fails": {missing: []string{"busctl"}, env: []string{"STUB_GDBUS_RC=1"}, want: "realmd did not answer"},
		"no busctl nor gdbus":    {missing: []string{"busctl", "gdbus"}, want: "neither busctl nor gdbus"},
		"no sssd nor adcli":      {missing: []string{"sssd", "adcli"}, want: "lacks: sssd (package sssd) adcli (package adcli)"},
		"not root":               {env: []string{"STUB_UID=1000"}, want: "realm needs root"},
		"realm list fails":       {env: []string{"STUB_LIST_ERR=realm: Couldn't connect to realm service"}, want: "Couldn't connect to realm service"},
		"garbage":                {env: []string{"STUB_LIST=Error: org.freedesktop.DBus.Error.ServiceUnknown"}, want: "isn't a realm name"},
		"no configured line":     {env: []string{"STUB_LIST=ad.example.com\n  type: kerberos"}, want: "didn't say whether"},
		"another domain":         {env: []string{"STUB_LIST=corp.example.org\n  domain-name: corp.example.org\n  configured: kerberos-member"}, want: "already joined to corp.example.org"},
		"join without effect":    {env: []string{"STUB_JOIN_SILENT=1"}, want: "doesn't show ad.example.com"},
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
	// gdbus stands in for busctl.
	h = newStubHost(t, "busctl")
	if did, err := Apply(ctx, h, join, secret); err != nil || !did {
		t.Errorf("with gdbus only: %v, %v", did, err)
	}
}

// A host realm list shows in no domain, but that something else joined,
// is refused; evidence of the same domain, or none, isn't.
func TestJoinRefusesADomainRealmCantSee(t *testing.T) {
	for name, c := range map[string]struct {
		files map[string]string
		env   []string
		want  string
	}{
		"keytab for another realm": {map[string]string{"krb5.keytab": "x"}, []string{"STUB_KEYTAB=WEB01$@CORP.EXAMPLE.ORG host/web01@CORP.EXAMPLE.ORG"}, "/etc/krb5.keytab has keys for realm CORP.EXAMPLE.ORG"},
		"sssd ldap domain":         {map[string]string{"sssd/sssd.conf": "[sssd]\nservices = nss\n[domain/default]\nid_provider = ldap\n"}, nil, "[domain/default]"},
		"sssd conf.d":              {map[string]string{"sssd/conf.d/corp.conf": "  [domain/corp.example.org]  \n"}, nil, "[domain/corp.example.org]"},
		"smb ads":                  {map[string]string{"samba/smb.conf": "[global]\n  Security = ADS\n  realm = CORP.EXAMPLE.ORG\n"}, nil, "security = ads with realm corp.example.org"},
		"smb ads, no realm":        {map[string]string{"samba/smb.conf": "[global]\nsecurity=ads\n"}, nil, "security = ads with realm"},
		"unreadable keytab":        {map[string]string{"krb5.keytab": "x"}, []string{"STUB_KLIST_RC=1"}, "klist -k /etc/krb5.keytab failed"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newStubHost(t)
			h.env = append(h.env, c.env...)
			for f, body := range c.files {
				etc(t, f, body)
			}
			if did, err := Apply(ctx, h, join, secret); err == nil || did || !strings.Contains(err.Error(), c.want) || h.joined() {
				t.Errorf("got %v, %v, ran %q; want %q", did, err, h.file("argv"), c.want)
			}
		})
	}
	h := newStubHost(t)
	h.env = append(h.env, "STUB_KEYTAB=WEB01$@AD.EXAMPLE.COM")
	etc(t, "krb5.keytab", "x")
	etc(t, "sssd/sssd.conf", "[domain/AD.example.com]\n")
	etc(t, "samba/smb.conf", "security = user\nrealm = CORP.EXAMPLE.ORG\n")
	if did, err := Apply(ctx, h, join, secret); err != nil || !did {
		t.Errorf("evidence of the same domain only: %v, %v", did, err)
	}
	// klist missing: the keytab can't be read, which is no evidence.
	h = newStubHost(t, "klist")
	etc(t, "krb5.keytab", "x")
	if did, err := Apply(ctx, h, join, secret); err != nil || !did {
		t.Errorf("a keytab without klist: %v, %v", did, err)
	}
}

func TestOtherDomainsRefusesGarbage(t *testing.T) {
	if got, err := otherDomains("keytab AD.EXAMPLE.COM\nsomething else\n", "ad.example.com"); err == nil {
		t.Errorf("read as %q", got)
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
