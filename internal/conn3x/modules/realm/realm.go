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

const listScript = needRealm + `LC_ALL=C realm list
`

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
