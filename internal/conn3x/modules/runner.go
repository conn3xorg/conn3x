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
// directly, so it works even for an account whose shell is nologin; su,
// which goes through the login shell, is only a fallback. When Conn3x is
// already connected as the user, neither is needed or available without
// root, so the script runs as is.
func AsUser(user, script string) string {
	q := ssh.Quote(user)
	inner := ssh.Quote(script)
	return fmt.Sprintf(`if [ "$(id -u)" = "$(id -u -- %[1]s 2>/dev/null)" ]; then
  sh -c %[2]s
elif command -v runuser >/dev/null 2>&1; then
  runuser -u %[1]s -- sh -c %[2]s
else
  su -- %[1]s -c %[2]s
fi`, q, inner)
}

// WithoutCallerEnv wraps script so it runs without the variables of the
// connecting session's environment that drop matches, other than those keep
// matches. AsUser keeps the caller's environment, so without this a
// variable there could point another user's tool somewhere else, or, as
// NODE_OPTIONS or RUBYOPT can, load code into it. drop and keep are shell
// case patterns, matched against each name lowercased with - for _, since
// pip and npm read their names in any case and with either. bash as sh and
// busybox pass on names such as PIP_INDEX-URL that unset can't remove, so
// the script is run again through env -u, one name per word, with no eval:
// names come from env one line each, up to the first =. A multi-line value
// can only name more variables to drop. If env, sed or tr is missing the
// list can't be built, so it stops rather than run with the caller's.
func WithoutCallerEnv(script, drop, keep string) string {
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
exec env "$@" sh -c ` + ssh.Quote(script) + "\n"
}

// WithoutCallerPythonEnv drops what the caller's environment says to pip,
// pipx or Python about where things go or which configuration to read:
// every PIPX_ variable, every PIP_ variable but the index, trust and proxy
// settings, the PYTHON path variables, VIRTUAL_ENV and the XDG directories.
// The index settings stay: an admin's mirror moving to public PyPI is a
// dependency-confusion risk, and it breaks a host with no other way out.
// pip also reads them with -- in front, as PIP_--INDEX_URL.
func WithoutCallerPythonEnv(script string) string {
	var keep []string
	for _, k := range []string{"index-url", "extra-index-url", "trusted-host", "find-links", "no-index", "cert", "client-cert", "proxy"} {
		keep = append(keep, "pip-"+k, "pip---"+k)
	}
	return WithoutCallerEnv(script, "pip-*|pipx-*|pythonpath|pythonhome|pythonstartup|pythonuserbase|pythonpycacheprefix|virtual-env|xdg-*", strings.Join(keep, "|"))
}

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
	return WithoutCallerEnv(script, "npm-config-*|node-*|prefix|destdir|xdg-*",
		"npm-config-registry|npm-config-@*:registry|npm-config-//*|npm-config-ca|npm-config-cafile|npm-config-cert|npm-config-key|"+
			"npm-config-strict-ssl|npm-config-proxy|npm-config-https-proxy|npm-config-noproxy|node-extra-ca-certs")
}
