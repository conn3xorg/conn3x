// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

// Package realm joins a Linux host to an Active Directory domain with
// realmd, which also sets up sssd, nsswitch and PAM, so domain accounts
// can log in.
package realm

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/opentofu/opentofu/internal/conn3x/modules"
	"github.com/opentofu/opentofu/internal/conn3x/modules/windows"
	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

// Join is the domain a host should be in, and what joining it takes.
type Join struct {
	Domain       string // DNS name of the domain, such as ad.example.com
	Username     string // account that may join computers, such as joiner or joiner@AD.EXAMPLE.COM
	OU           string // distinguished name of the OU for the computer account; "" for the domain's default
	ComputerName string // NetBIOS name for the computer account; "" lets realmd derive it from the hostname
}

var (
	// samName is a strict sAMAccountName: no spaces, quotes or shell
	// metacharacters, though AD allows some.
	samName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	// dnPart is one RDN, such as OU=Linux Servers, with no escapes, quotes
	// or shell metacharacters.
	dnPart     = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]*=[A-Za-z0-9._-]([A-Za-z0-9 ._-]*[A-Za-z0-9._-])?$`)
	netbios    = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,13}[A-Za-z0-9])?$`)
	allDigits  = regexp.MustCompile(`^[0-9]+$`)
	realmTitle = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]*$`)
	listKey    = regexp.MustCompile(`^[a-z][a-z-]*$`)
)

// Check validates a Join, naming the attribute at fault. Every value ends
// up quoted in a shell script, but none may hold what a shell or realm's
// option parser would read as more than a value.
func (j Join) Check() (attr string, err error) {
	if err := windows.ValidateDomainName("domain", j.Domain); err != nil {
		return "domain", err
	}
	// realm adds @ and the Kerberos realm to a bare name; a name with its
	// own realm, for an account in another domain, is used as it is.
	name, krbRealm, hasRealm := strings.Cut(j.Username, "@")
	if !samName.MatchString(name) || hasRealm && windows.ValidateDomainName("username", krbRealm) != nil {
		return "username", fmt.Errorf("username %q must be an account name, such as joiner, or one with its Kerberos realm, such as joiner@AD.EXAMPLE.COM: letters, digits, dots, hyphens and underscores", j.Username)
	}
	if j.OU != "" {
		ok := len(j.OU) <= 1024
		for _, p := range strings.Split(j.OU, ",") {
			ok = ok && dnPart.MatchString(p)
		}
		if !ok {
			return "ou", fmt.Errorf("ou %q must be a distinguished name such as OU=Linux,DC=ad,DC=example,DC=com: comma-separated name=value parts of letters, digits, spaces, dots, hyphens and underscores, with no escapes", j.OU)
		}
	}
	if j.ComputerName != "" && (!netbios.MatchString(j.ComputerName) || allDigits.MatchString(j.ComputerName)) {
		return "computer_name", fmt.Errorf("computer_name %q must be a NetBIOS name: 1 to 15 letters, digits and hyphens, not all digits, and no hyphen at either end", j.ComputerName)
	}
	return "", nil
}

// CheckPassword refuses a password realm can't take on stdin, where it
// reads one line.
func CheckPassword(p string) error {
	if p == "" || strings.ContainsAny(p, "\x00\r\n") {
		return errors.New("password_wo must not be empty or hold a NUL or line break")
	}
	return nil
}

// ParseList reads realm list's output: a line with each configured realm's
// name, then its details indented, "key: value". It returns the domains
// the host is a member of. Anything it doesn't recognise is an error, so a
// changed format is never read as no domain.
func ParseList(out string) ([]string, error) {
	type entry struct{ name, domain, configured string }
	var all []*entry
	for _, line := range strings.Split(out, "\n") {
		switch {
		case line == "":
		case strings.HasPrefix(line, "  "):
			k, v, ok := strings.Cut(strings.TrimPrefix(line, "  "), ": ")
			if !ok || !listKey.MatchString(k) || len(all) == 0 {
				return nil, fmt.Errorf("realm list printed %q, which isn't a realm's detail", line)
			}
			switch e := all[len(all)-1]; k {
			case "domain-name":
				e.domain = v
			case "configured":
				e.configured = v
			}
		case realmTitle.MatchString(line):
			all = append(all, &entry{name: line})
		default:
			return nil, fmt.Errorf("realm list printed %q, which isn't a realm name", line)
		}
	}
	var joined []string
	for _, e := range all {
		switch e.configured {
		case "no":
		case "kerberos-member":
			d := e.domain
			if d == "" {
				d = e.name
			}
			joined = append(joined, d)
		case "":
			return nil, fmt.Errorf("realm list didn't say whether %s is configured", e.name)
		default:
			return nil, fmt.Errorf("realm list says %s is configured as %q, which Conn3x doesn't know", e.name, e.configured)
		}
	}
	return joined, nil
}

const needRealm = `command -v realm >/dev/null 2>&1 || { echo "realm is not installed: install the realmd package first, with a package step" >&2; exit 1; }
`

const needRoot = `[ "$(id -u)" = 0 ] || { echo "realm needs root: log in as root, or set become = true in the ssh block" >&2; exit 1; }
`

// needTools names each tool a join needs that the host lacks, and its
// package, before anything changes.
const needTools = needRoot + `missing=
for t in realm:realmd sssd:sssd adcli:adcli; do
  command -v "${t%%:*}" >/dev/null 2>&1 || [ -x "/usr/sbin/${t%%:*}" ] || missing="$missing ${t%%:*} (package ${t#*:})"
done
[ -z "$missing" ] || { echo "joining a domain needs tools this host lacks:$missing; install them with a package step first" >&2; exit 1; }
`

// realmdAnswers proves realmd is there to ask: on Rocky Linux 10, realm
// list prints nothing and exits 0 when realmd is masked, as when it
// knows no realm, since GLib's proxy ignores a service it can't start.
const realmdAnswers = `if command -v systemctl >/dev/null 2>&1; then
  case $(systemctl is-enabled realmd 2>/dev/null) in masked*) echo "realmd is masked, so realm list can't say which domain this host is in: unmask it with systemctl unmask realmd" >&2; exit 1 ;; esac
fi
if command -v busctl >/dev/null 2>&1; then
  out=$(busctl --system call org.freedesktop.realmd /org/freedesktop/realmd org.freedesktop.DBus.Properties Get ss org.freedesktop.realmd.Provider Realms 2>&1)
elif command -v gdbus >/dev/null 2>&1; then
  out=$(gdbus call --system --dest org.freedesktop.realmd --object-path /org/freedesktop/realmd --method org.freedesktop.DBus.Properties.Get org.freedesktop.realmd.Provider Realms 2>&1)
else
  echo "neither busctl nor gdbus is installed, so there's no way to check realmd answers before trusting realm list" >&2; exit 1
fi || { printf 'realmd did not answer on D-Bus, so realm list can not be trusted: %s\n' "$out" >&2; exit 1; }
`

const listScript = needRealm + realmdAnswers + `LC_ALL=C realm list
`

// etcRoot is where the evidence script looks for /etc; tests point it at
// a directory of their own.
var etcRoot = ""

// evidenceScript prints what shows this host in a domain that realm list
// can't see, one "kind value" line each: the realms in the host keytab's
// principals, sssd's [domain/...] sections, and Samba's security and
// realm. A file that isn't there is no evidence; one that can't be read,
// or a keytab with no MIT klist to read it, is an error.
func evidenceScript() string {
	return needRoot + "r=" + ssh.Quote(etcRoot) + `
if [ -s "$r/etc/krb5.keytab" ]; then
  command -v klist >/dev/null 2>&1 || { echo "/etc/krb5.keytab holds keys, and klist isn't installed to say which realm they're for: install krb5-workstation (Rocky Linux, Fedora) or krb5-user (Debian, Ubuntu)" >&2; exit 1; }
  out=$(LC_ALL=C klist -k "$r/etc/krb5.keytab" 2>&1) || { printf 'klist -k /etc/krb5.keytab failed. Heimdal'"'"'s klist has no -k; MIT'"'"'s, in krb5-workstation or krb5-user, does: %s\n' "$out" >&2; exit 1; }
  case $out in *"KVNO Principal"*) ;; *) printf 'klist -k /etc/krb5.keytab printed no key list Conn3x knows: %s\n' "$out" >&2; exit 1 ;; esac
  printf '%s\n' "$out" | sed -n 's/^ *[0-9][0-9]* .*@\([^@ ]*\)$/keytab \1/p'
fi
for f in "$r/etc/sssd/sssd.conf" "$r"/etc/sssd/conf.d/*.conf; do
  [ -f "$f" ] || continue
  sed -n 's/^[[:space:]]*\[domain\/\([^]]*\)\][[:space:]]*$/sssd \1/p' "$f" || exit 1
done
f="$r/etc/samba/smb.conf"
if [ -f "$f" ] && command -v testparm >/dev/null 2>&1; then
  sec=$(testparm -s --parameter-name=security "$f" 2>/dev/null) && realm=$(testparm -s --parameter-name=realm "$f" 2>/dev/null) ||
    { printf 'testparm failed to read smb.conf: %s\n' "$(testparm -s "$f" 2>&1 >/dev/null)" >&2; exit 1; }
  case $sec in [Aa][Dd][Ss]) echo "smbads $realm" ;; [Dd][Oo][Mm][Aa][Ii][Nn]) echo "smbdomain $realm" ;; esac
elif [ -f "$f" ]; then
  awk '
function rd(f, d,   line, l, p) {
  inside[f] = 1
  while ((getline line < f) > 0) {
    l = tolower(line); sub(/\r$/, "", l); gsub(/[ \t]/, "", l)
    if (l ~ /^include=/) {
      p = substr(line, index(line, "=") + 1); sub(/^[ \t]+/, "", p); sub(/[ \t\r]+$/, "", p)
      if (p !~ /^\// || p ~ /%/ || d >= 8 || p in inside) print "smbinclude " p; else rd(p, d + 1)
    } else if (l == "security=ads" || l == "security=domain") s = substr(l, 10)
    else if (l ~ /^realm=/) v = substr(l, 7)
  }
  close(f); delete inside[f]
}
BEGIN {rd(ARGV[1], 0); if (s != "") print "smb" s " " v}' "$f" || exit 1
fi
`
}

// otherDomains reads evidenceScript's output, and names each domain it
// shows other than domain. Samba's security = domain is an NT4-style
// membership with no realm to compare, so it always counts, as ads with
// no realm does. Without testparm, an smb.conf include that isn't a plain
// absolute path, includes itself, or nests deeper than 8, is an error: what it pulls in
// can't be checked. A missing include is skipped, as Samba skips it.
func otherDomains(out, domain string) ([]string, error) {
	var found []string
	for _, line := range strings.Split(out, "\n") {
		if line == "" {
			continue
		}
		kind, v, _ := strings.Cut(line, " ")
		var what string
		switch kind {
		case "keytab":
			what = "/etc/krb5.keytab has keys for realm " + v
		case "sssd":
			what = "sssd.conf has a [domain/" + v + "] section"
		case "smbads":
			what = "smb.conf has security = ads with realm " + v
			if v == "" {
				what = "smb.conf has security = ads and no realm"
			}
		case "smbdomain":
			what, v = "smb.conf has security = domain", ""
		case "smbinclude":
			return nil, fmt.Errorf("smb.conf includes %s, which Conn3x can't follow without testparm, since it isn't a plain absolute path, or loops or nests too deep: install samba-common-tools (Rocky Linux, Fedora) or samba-common-bin (Debian, Ubuntu) so Samba reads it itself", v)
		default:
			return nil, fmt.Errorf("the check for other domains printed %q", line)
		}
		if !strings.EqualFold(v, domain) && !slices.Contains(found, what) {
			found = append(found, what)
		}
	}
	return found, nil
}

func run(ctx context.Context, r modules.Runner, script string, stdin []byte, secret string) (string, error) {
	res, err := r.Run(ctx, script, stdin)
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		msg := strings.TrimSpace(string(res.Stderr))
		if msg == "" {
			msg = strings.TrimSpace(string(res.Stdout))
		}
		if msg == "" {
			msg = fmt.Sprintf("exit status %d", res.ExitCode)
		}
		if secret != "" {
			msg = strings.ReplaceAll(msg, secret, "***")
		}
		return "", errors.New(msg)
	}
	return string(res.Stdout), nil
}

// Joined returns the domains the host is a member of. An error is never
// read as none.
func Joined(ctx context.Context, r modules.Runner) ([]string, error) {
	out, err := run(ctx, r, listScript, nil, "")
	if err != nil {
		return nil, fmt.Errorf("reading the host's domains with realm list: %w", err)
	}
	return ParseList(out)
}

func member(domains []string, domain string) bool {
	for _, d := range domains {
		if strings.EqualFold(d, domain) {
			return true
		}
	}
	return false
}

// In reports whether the host is a member of domain.
func In(ctx context.Context, r modules.Runner, domain string) (bool, error) {
	ds, err := Joined(ctx, r)
	return member(ds, domain), err
}

// joinScript runs realm join with every value quoted. --unattended
// refuses to prompt on a terminal; with stdin not one, realm reads the
// password as a line from it.
func joinScript(j Join) string {
	cmd := "LC_ALL=C realm join --unattended --user=" + ssh.Quote(j.Username)
	if j.OU != "" {
		cmd += " --computer-ou=" + ssh.Quote(j.OU)
	}
	if j.ComputerName != "" {
		cmd += " --computer-name=" + ssh.Quote(j.ComputerName)
	}
	return needTools + cmd + " " + ssh.Quote(j.Domain) + "\n"
}

// Apply joins the host to j.Domain, unless it's a member already. A host
// in another domain is refused, never moved. The password reaches the host
// only on stdin, and errors have it blanked. It reports whether it joined.
func Apply(ctx context.Context, r modules.Runner, j Join, password string) (bool, error) {
	if attr, err := j.Check(); err != nil {
		return false, fmt.Errorf("%s: %w", attr, err)
	}
	ds, err := Joined(ctx, r)
	if err != nil {
		return false, err
	}
	if member(ds, j.Domain) {
		return false, nil
	}
	if len(ds) > 0 {
		return false, fmt.Errorf("this host is already joined to %s. Conn3x never takes a host out of a domain to join another, so it won't join %s: run realm leave on the host first if it should move", strings.Join(ds, ", "), j.Domain)
	}
	// realmd sees only what it joined: a join by hand with adcli, or
	// sssd's ldap provider, leaves realm list empty.
	out, err := run(ctx, r, evidenceScript(), nil, "")
	if err != nil {
		return false, fmt.Errorf("checking for another domain before joining %s: %w", j.Domain, err)
	}
	others, err := otherDomains(out, j.Domain)
	if err != nil {
		return false, err
	}
	if len(others) > 0 {
		return false, fmt.Errorf("realm list shows no domain, but this host looks joined to another one: %s. Conn3x won't join %s over it: leave that domain, or remove what's left of it, first", strings.Join(others, "; "), j.Domain)
	}
	if err := CheckPassword(password); err != nil {
		return false, fmt.Errorf("joining %s: %w", j.Domain, err)
	}
	if _, err := run(ctx, r, joinScript(j), []byte(password+"\n"), password); err != nil {
		return false, fmt.Errorf("joining %s: %w", j.Domain, err)
	}
	ok, err := In(ctx, r, j.Domain)
	if err == nil && !ok {
		err = fmt.Errorf("realm join reported success, but realm list doesn't show %s", j.Domain)
	}
	return err == nil, err
}

// Leave takes the host out of domain with realm leave, if it's a member.
// That changes only this host's configuration: the computer account stays
// in the domain.
func Leave(ctx context.Context, r modules.Runner, domain string) error {
	if err := windows.ValidateDomainName("domain", domain); err != nil {
		return err
	}
	ok, err := In(ctx, r, domain)
	if err != nil || !ok {
		return err
	}
	if _, err := run(ctx, r, needRoot+needRealm+"LC_ALL=C realm leave --unattended "+ssh.Quote(domain)+"\n", nil, ""); err != nil {
		return fmt.Errorf("leaving %s: %w", domain, err)
	}
	if ok, err = In(ctx, r, domain); err == nil && ok {
		err = fmt.Errorf("realm leave reported success, but realm list still shows %s", domain)
	}
	return err
}
