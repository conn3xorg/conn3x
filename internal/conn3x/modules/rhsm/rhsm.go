// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

// Package rhsm registers a Red Hat Enterprise Linux host with Red Hat
// Subscription Management, so dnf gets its repositories.
package rhsm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/opentofu/opentofu/internal/conn3x/modules"
	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

// Credentials are what registering takes: an organization with activation
// keys, or a username and password, with the organization optional.
type Credentials struct {
	OrgID          string
	ActivationKeys []string
	Username       string
	Password       string
}

// Keys splits an activation key argument as subscription-manager's
// --activationkey does: several keys go comma-separated.
func Keys(s string) []string {
	var keys []string
	for _, k := range strings.Split(s, ",") {
		if k = strings.TrimSpace(k); k != "" {
			keys = append(keys, k)
		}
	}
	return keys
}

// Validate checks Credentials before anything runs on a host. Its errors
// never repeat a key or password.
func (c Credentials) Validate() error {
	switch {
	case len(c.ActivationKeys) > 0 && (c.Username != "" || c.Password != ""):
		return errors.New("register with activation keys or with a username and password, not both")
	case len(c.ActivationKeys) > 0 && c.OrgID == "":
		return errors.New("registering with activation keys needs org_id")
	case len(c.ActivationKeys) == 0 && (c.Username == "" || c.Password == ""):
		return errors.New("registering needs org_id and activation_key_wo, or username and password_wo")
	}
	for _, s := range append([]string{c.OrgID, c.Username, c.Password}, c.ActivationKeys...) {
		if strings.ContainsRune(s, 0) {
			return errors.New("org_id, username, activation_key_wo and password_wo can't hold a NUL")
		}
	}
	return nil
}

// NotRHELError is a host whose os-release ID isn't rhel.
type NotRHELError struct{ ID string }

func (e *NotRHELError) Error() string {
	return fmt.Sprintf("its os-release ID is %q, not \"rhel\": only Red Hat Enterprise Linux registers with Red Hat Subscription Management, and CentOS Stream, Rocky Linux, AlmaLinux and Fedora have their own repositories", e.ID)
}

// notRHEL is the exit code the preamble gives a host that isn't RHEL, with
// its ID on stdout.
const notRHEL = 3

// preamble stops on a host that isn't RHEL, without root or without
// subscription-manager. It reads nothing from stdin.
const preamble = `id=$(. /etc/os-release 2>/dev/null && printf %s "$ID") || true
if [ "$id" != rhel ]; then printf %s "$id"; exit 3; fi
[ "$(id -u)" = 0 ] || { echo "subscription-manager needs root: log in as root, or set become = true in the ssh block" >&2; exit 1; }
command -v subscription-manager >/dev/null 2>&1 || { echo "subscription-manager is not installed; RHEL's default install has it" >&2; exit 1; }
`

// readScript prints registered or unregistered. identity exits 0 on a
// registered host and 1 with "not yet registered" on one that isn't.
const readScript = preamble + `out=$(LC_ALL=C subscription-manager identity 2>&1) && { echo registered; exit 0; }
case $out in *"not yet registered"*) echo unregistered; exit 0 ;; esac
printf '%s\n' "$out" >&2
exit 1
`

// registerPy registers through rhsm-service's D-Bus API, the only way that
// takes the key or password from somewhere other than the command line:
// subscription-manager register has no option to read either from a file
// or stdin (checked in subscription-manager 1.29.55 on RHEL 9 and 1.30.16
// on RHEL 10), so --activationkey or --password would put it in ps.
// RegisterServer.Start opens a private bus, which takes the registration
// call; Stop closes it. The details come as JSON on stdin, so neither this
// script nor any argv holds a secret. Errors are scrubbed of them too.
// Names and signatures are rhsmlib/dbus/constants.py's and
// rhsmlib/dbus/objects/register.py's.
const registerPy = `import json, logging, sys, urllib.parse
# dbus-python logs the arguments of a call it cannot send.
logging.disable(logging.CRITICAL)
try:
    d = json.load(sys.stdin)
    if not isinstance(d, dict):
        raise ValueError
except Exception:
    sys.exit("conn3x: the registration details on stdin are not valid JSON")
secrets = []
for s in [d.get("password")] + (d.get("keys") or []):
    if isinstance(s, str) and s:
        secrets += [s, json.dumps(s)[1:-1], repr(s)[1:-1], urllib.parse.quote(s, safe=""), urllib.parse.quote_plus(s)]
secrets.sort(key=len, reverse=True)
srv = ("com.redhat.RHSM1", "/com/redhat/RHSM1/RegisterServer", "com.redhat.RHSM1.RegisterServer")
reg = (None, "/com/redhat/RHSM1/Register", "com.redhat.RHSM1.Register")
try:
    import dbus, dbus.connection
    bus = dbus.SystemBus()
    addr = bus.call_blocking(*srv, "Start", "s", ("",))
    try:
        c = dbus.connection.Connection(addr)
        if d.get("keys"):
            c.call_blocking(*reg, "RegisterWithActivationKeys", "sasa{sv}a{sv}s", (d["org"], d["keys"], {}, {}, ""), timeout=600)
        else:
            c.call_blocking(*reg, "Register", "sssa{sv}a{sv}s", (d["org"], d["username"], d["password"], {}, {}, ""), timeout=600)
        c.close()
    finally:
        bus.call_blocking(*srv, "Stop", "s", ("",))
except Exception as e:
    m = (e.get_dbus_message() if hasattr(e, "get_dbus_message") else "") or str(e) or type(e).__name__
    try:
        w = json.loads(m)["message"]  # rhsm-service wraps its errors in JSON
        if isinstance(w, str):
            m = w
    except Exception:
        pass
    for s in secrets:
        m = m.replace(s, "***")
    sys.exit("registering: " + m)
`

// registerScript runs registerPy with the platform Python, which has the
// dbus module rhsm-service itself uses, then refreshes so redhat.repo is
// written before the next step.
var registerScript = preamble + `py=/usr/libexec/platform-python
[ -x "$py" ] || py=$(command -v python3) || { echo "found no python3 to talk to rhsm-service with" >&2; exit 1; }
"$py" -c ` + ssh.Quote(registerPy) + `
subscription-manager refresh >/dev/null
`

const unregisterScript = preamble + `subscription-manager unregister >/dev/null
`

func run(ctx context.Context, r modules.Runner, script string, stdin []byte, scrub []string) (string, error) {
	res, err := r.Run(ctx, "set -e\n"+script, stdin)
	if err != nil {
		return "", err
	}
	switch res.ExitCode {
	case 0:
		return string(res.Stdout), nil
	case notRHEL:
		return "", &NotRHELError{ID: strings.TrimSpace(string(res.Stdout))}
	}
	return "", errors.New(scrubbed(strings.TrimSpace(string(res.Stderr)), scrub))
}

// scrubbed takes each secret out of msg as it is and as JSON, Python's
// repr and a URL would spell it, longest first, so a key that holds a
// shorter one isn't left half shown.
func scrubbed(msg string, secrets []string) string {
	var forms []string
	for _, s := range secrets {
		j, _ := json.Marshal(s)
		forms = append(forms, s, string(j[1:len(j)-1]), strings.ReplaceAll(s, `\`, `\\`), url.QueryEscape(s), url.PathEscape(s))
	}
	slices.SortFunc(forms, func(a, b string) int { return len(b) - len(a) })
	for _, f := range forms {
		if f != "" {
			msg = strings.ReplaceAll(msg, f, "***")
		}
	}
	return msg
}

// Registered reports whether the host is registered.
func Registered(ctx context.Context, r modules.Runner) (bool, error) {
	out, err := run(ctx, r, readScript, nil, nil)
	if err != nil {
		return false, err
	}
	switch strings.TrimSpace(out) {
	case "registered":
		return true, nil
	case "unregistered":
		return false, nil
	}
	return false, fmt.Errorf("subscription-manager identity printed %q", out)
}

// Register registers the host and refreshes its repositories. The
// credentials reach the host only on stdin.
func Register(ctx context.Context, r modules.Runner, c Credentials) error {
	if err := c.Validate(); err != nil {
		return err
	}
	stdin, err := json.Marshal(map[string]any{"org": c.OrgID, "keys": c.ActivationKeys, "username": c.Username, "password": c.Password})
	if err != nil {
		return err
	}
	// Empty strings are left out: replacing "" would mark every rune.
	scrub := slices.DeleteFunc(append([]string{c.Password}, c.ActivationKeys...), func(s string) bool { return s == "" })
	_, err = run(ctx, r, registerScript, stdin, scrub)
	return err
}

// Unregister unregisters the host, if it's registered.
func Unregister(ctx context.Context, r modules.Runner) error {
	ok, err := Registered(ctx, r)
	if err != nil || !ok {
		return err
	}
	_, err = run(ctx, r, unregisterScript, nil, nil)
	return err
}
