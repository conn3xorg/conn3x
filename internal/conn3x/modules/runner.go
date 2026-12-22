// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

// Package modules holds the host modules: each one reads the current state
// of something on a host, says whether it differs from what is wanted, and
// changes it.
package modules

import (
	"context"
	"fmt"
	"strings"

	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

// Runner runs a shell command on a host. *ssh.Client satisfies it.
type Runner interface {
	Run(ctx context.Context, cmd string, stdin []byte) (ssh.Result, error)
}

// A Runner may also implement FileReader or UnitReader to answer a read
// without a shell command. Either returns an error wrapping
// errors.ErrUnsupported when it can't answer exactly as the shell would;
// the module then runs its shell command instead. Any other error is the
// answer, and the shell is not tried.

// FileStat is a path as file.Read's shell command sees it.
type FileStat struct {
	Exists  bool   // the path exists, or is a symlink, even a dangling one
	Regular bool   // it is a regular file, following symlinks
	Mode    uint32 // the path's own permission bits, with setuid, setgid and sticky, as stat %a
	Owner   string // the path's own owner and group, by name
	Group   string
	Content []byte // what reading it gives, following symlinks
}

// FileReader reads a file natively.
type FileReader interface {
	ReadFile(ctx context.Context, path string) (FileStat, error)
}

// UnitReader reads a systemd unit's properties natively, as
// "systemctl show -p" prints them (booleans as yes and no).
type UnitReader interface {
	ReadUnit(ctx context.Context, unit string) (map[string]string, error)
}

// AsUser wraps a shell script so it runs as user rather than as whoever is
// connected. The path work below is under the user's own home, which the
// user controls, so doing it as root would let the user redirect it with a
// symlink and have root read or take ownership of a file elsewhere. Running
// as the user instead means the kernel checks the user's own permissions on
// every path, so following a link the user planted grants nothing they
// couldn't already reach, and no root-owned path is ever touched. The whole
// script runs in one drop, so there is no root-then-user window to race.
//
// runuser is in util-linux on every supported distro and runs the command
// directly, so it works even for an account whose shell is nologin; su is
// only a fallback, and is given sh with -s for the same reason. When
// Conn3x is already connected as the user, neither is needed or available
// without root, so the script runs as is. sh, runuser and su are run by
// their full path, as lookTool finds them, so the switch works on a host
// that keeps them elsewhere, as NixOS and Guix do.
//
// The user's run starts from a clean environment: only userEnvKeep passes,
// and PATH is reset to safePath, inside the script too, since su's PAM
// session sets its own on Ubuntu. Otherwise the caller's LD_PRELOAD,
// OPENSSL_CONF, GIT_SSH_COMMAND, CC or TMPDIR would load code into, or
// steer, everything the user runs. A step's own environment, such as a
// command's, is exported inside script, so it still arrives.
func AsUser(user, script string) string {
	q := ssh.Quote(user)
	inner := ssh.Quote("PATH=" + safePath + "; export PATH\n" + script)
	return callerEnvArgs("*", userEnvKeep) + lookTool() + fmt.Sprintf(`sh=$(look sh) || { echo "sh is not installed" >&2; exit 1; }
if [ "$(id -u)" = "$(id -u -- %[1]s 2>/dev/null)" ]; then
  exec env "$@" PATH=%[3]s "$sh" -c %[2]s
elif runuser=$(look runuser); then
  exec env "$@" PATH=%[3]s "$runuser" -u %[1]s -- "$sh" -c %[2]s
elif su=$(look su); then
  exec env "$@" PATH=%[3]s "$su" -s "$sh" -- %[1]s -c %[2]s
fi
echo "neither runuser nor su is installed" >&2
exit 1`, q, inner, safePath)
}

// lookTool is the shell function look, which prints the full path of the
// executable file named $1 in toolPath or, failing that, the caller's
// PATH, skipping relative directories. toolPath comes first so the
// caller's PATH can't swap in its own sh; the caller's is only a fallback,
// for hosts such as NixOS. command -v won't do: a busybox built standalone
// answers with its own applets, and runs its own su for one.
func lookTool() string {
	return `look() {
  p=` + toolPath + `:$PATH IFS=:
  for d in $p; do
    case $d in /*) [ -f "$d/$1" ] && [ -x "$d/$1" ] && { printf '%s\n' "$d/$1"; return 0; } ;; esac
  done
  return 1
}
`
}

// toolPath is where lookTool looks first. Tests hide the host's tools by
// changing it.
var toolPath = safePath

// safePath is the PATH a run as another user gets: the system directories,
// and /snap/bin, which Ubuntu puts on every session's PATH.
const safePath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin"

// userEnvKeep is all of the caller's environment a run as another user
// keeps, as callerEnvArgs matches it: who and where the user is (runuser
// sets these for the user anyway), the locale, the terminal, the proxy
// settings and the certificates, which are the admin's network setup, and
// the pip and npm index settings, since an admin's mirror moving to the
// public index is a dependency-confusion risk.
var userEnvKeep = "home|user|logname|shell|lang|language|lc-*|term|" +
	"http-proxy|https-proxy|no-proxy|all-proxy|" +
	"ssl-cert-file|ssl-cert-dir|requests-ca-bundle|curl-ca-bundle|node-extra-ca-certs|" +
	pipKeep + "|" + npmKeep

// WithoutCallerEnv wraps script so it runs without the variables of the
// connecting session's environment that drop matches, other than those keep
// matches. A variable there could point a tool somewhere else, or, as
// NODE_OPTIONS or RUBYOPT can, load code into it. AsUser already keeps only
// its allow-list; the tool steps wrap their scripts in this too, so the
// drop holds whatever runs them. drop and keep are shell case patterns, matched against each name lowercased with - for _, since
// pip and npm read their names in any case and with either. bash as sh and
// busybox pass on names such as PIP_INDEX-URL that unset can't remove, so
// the script is run again through env -u, one name per word, with no eval:
// names come from env one line each, up to the first =. A multi-line value
// can only name more variables to drop. If env, sed or tr is missing the
// list can't be built, so it stops rather than run with the caller's.
func WithoutCallerEnv(script, drop, keep string) string {
	return callerEnvArgs(drop, keep) + lookTool() + `sh=$(look sh) || { echo "sh is not installed" >&2; exit 1; }
exec env "$@" "$sh" -c ` + ssh.Quote(script) + "\n"
}

// callerEnvArgs is the shell that sets "$@" to env's -u options for the
// names WithoutCallerEnv drops, as it describes.
func callerEnvArgs(drop, keep string) string {
	keepLine := ""
	if keep != "" {
		keepLine = "  case $k in " + keep + ") continue ;; esac\n"
	}
	return `set -f
for c in env sed tr; do
  command -v $c >/dev/null 2>&1 || { echo "$c is not installed, so the caller's environment can't be cleared" >&2; exit 1; }
done
IFS='
'
set --
for n in $(env | sed -n 's/^\([^=]*\)=.*/\1/p'); do
  k=$(printf '%s' "$n" | tr 'A-Z_' 'a-z-')
` + keepLine + `  case $k in ` + drop + `) set -- "$@" -u "$n" ;; esac
done
`
}

// WithoutCallerPythonEnv drops what the caller's environment says to pip,
// pipx or Python about where things go or which configuration to read:
// every PIPX_ variable, every PIP_ variable but the index, trust and proxy
// settings, the PYTHON path variables, VIRTUAL_ENV and the XDG directories.
// The index settings stay: an admin's mirror moving to public PyPI is a
// dependency-confusion risk, and it breaks a host with no other way out.
// pip also reads them with -- in front, as PIP_--INDEX_URL.
func WithoutCallerPythonEnv(script string) string {
	return WithoutCallerEnv(script, "pip-*|pipx-*|pythonpath|pythonhome|pythonstartup|pythonuserbase|pythonpycacheprefix|virtual-env|xdg-*", pipKeep)
}

// pipKeep is pip's index, trust and proxy settings, as WithoutCallerEnv
// matches them.
var pipKeep = func() string {
	var keep []string
	for _, k := range []string{"index-url", "extra-index-url", "trusted-host", "find-links", "no-index", "cert", "client-cert", "proxy"} {
		keep = append(keep, "pip-"+k, "pip---"+k)
	}
	return strings.Join(keep, "|")
}()

// WithoutCallerRubyEnv drops the caller's GEM_, BUNDLE_, RUBY and XDG
// variables, which would move where gem installs or reads its
// configuration, or, as RUBYOPT, RUBYLIB and RUBYGEMS_GEMDEPS can, load
// code into it. gem takes its sources only from its configuration, so
// nothing of the caller's is kept but what it doesn't drop, such as the
// proxy and SSL_CERT_FILE.
func WithoutCallerRubyEnv(script string) string {
	return WithoutCallerEnv(script, "gem-*|gemrc|ruby*|bundle-*|xdg-*", "")
}

// WithoutCallerNodeEnv drops the caller's npm_config_ variables, which npm
// reads in any case, PREFIX, DESTDIR, the XDG directories and every NODE_
// variable, which would move where npm installs or reads its
// configuration, or, as NODE_OPTIONS can, load code into it. The registry,
// its credentials, certificate and proxy settings stay, and
// NODE_EXTRA_CA_CERTS: an admin's mirror moving to the public registry is
// a dependency-confusion risk.
func WithoutCallerNodeEnv(script string) string {
	return WithoutCallerEnv(script, "npm-config-*|node-*|prefix|destdir|xdg-*", npmKeep+"|node-extra-ca-certs")
}

// npmKeep is npm's registry, credential, certificate and proxy settings.
const npmKeep = "npm-config-registry|npm-config-@*:registry|npm-config-//*|npm-config-ca|npm-config-cafile|npm-config-cert|npm-config-key|" +
	"npm-config-strict-ssl|npm-config-proxy|npm-config-https-proxy|npm-config-noproxy"
