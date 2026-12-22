// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

// Package pipx installs Python command-line tools with pipx, each in its own
// virtual environment in one user's home.
package pipx

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"github.com/opentofu/opentofu/internal/conn3x/modules"
	"github.com/opentofu/opentofu/internal/conn3x/modules/pip"
	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

// State is what should be true of the package.
type State string

const (
	Present State = "present"
	Absent  State = "absent"
	Latest  State = "latest"
)

// Desired describes the package as it should be.
type Desired struct {
	Name    string
	User    string // whose pipx; empty means whoever is connected
	State   State
	Version string // optional, with Present
}

// Actual describes the package as it is.
type Actual struct {
	Installed bool
	Version   string
	Candidate string   // what an upgrade would install, only read for Latest
	venv      string   // pipx's name for the package's venv
	pipArgs   []string // the pip arguments pipx installed it with, and upgrades it with
}

// Validate checks a Desired before anything runs on a host.
func (d Desired) Validate() error {
	if !pip.ValidName(d.Name) {
		return pip.Invalid("name", "package name %q must be a plain name, such as black, with no version, extras, URL or path", d.Name)
	}
	switch d.State {
	case Present, Latest, Absent:
	default:
		return pip.Invalid("state", "state must be %q, %q or %q, not %q", Present, Absent, Latest, d.State)
	}
	if d.Version != "" {
		if d.State != Present {
			return pip.Invalid("version", "version only applies when state is \"present\"")
		}
		if !pip.ExactVersion(d.Version) {
			return pip.Invalid("version", "version %q must be one exact version, such as 24.10.0", d.Version)
		}
	}
	return nil
}

// NeedsChange says whether the host differs from what is wanted.
func NeedsChange(d Desired, a Actual) bool {
	switch d.State {
	case Absent:
		return a.Installed
	case Latest:
		return !a.Installed || (a.Candidate != "" && a.Candidate != a.Version)
	}
	return !a.Installed || (d.Version != "" && !pip.SameVersion(d.Version, a.Version))
}

// script runs body as d.User, or whoever is connected, with HOME set to
// theirs, since pipx keeps everything under it. LANGUAGE and LC_ALL keep
// pipx's messages in English. As another user, what the connecting
// session's environment says to pipx and pip is dropped, so a PIPX_HOME
// set there can't point the user's pipx somewhere else.
func (d Desired) script(body string) string {
	s := `set -e
cd /
HOME=$(getent passwd "$(id -u)" | cut -d: -f6); export HOME
LANGUAGE=; LC_ALL=C; export LANGUAGE LC_ALL
command -v pipx >/dev/null 2>&1 || { echo "pipx is not installed; put a package step for pipx first" >&2; exit 1; }
` + body
	if d.User != "" {
		return modules.AsUser(d.User, modules.WithoutCallerPythonEnv(s))
	}
	return s
}

func (d Desired) run(ctx context.Context, r modules.Runner, body string) (string, error) {
	res, err := r.Run(ctx, d.script(body), nil)
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		return "", fmt.Errorf("%s", strings.TrimSpace(string(res.Stderr)))
	}
	return string(res.Stdout), nil
}

// parseList finds name in the output of pipx list --json. The schema is the
// same in pipx 1.1 (Debian 12), 1.4 (Ubuntu 24.04) and 1.7 (Debian 13): one
// entry per venv, keyed by the venv's name. A venv installed with --suffix
// is another copy of the package, not this one.
func parseList(out, name string) (Actual, error) {
	var list struct {
		Venvs map[string]struct {
			Metadata struct {
				MainPackage struct {
					Package        string   `json:"package"`
					PackageVersion string   `json:"package_version"`
					Suffix         string   `json:"suffix"`
					PipArgs        []string `json:"pip_args"`
				} `json:"main_package"`
			} `json:"metadata"`
		} `json:"venvs"`
	}
	if err := json.Unmarshal([]byte(out), &list); err != nil {
		return Actual{}, fmt.Errorf("reading pipx's list: %w", err)
	}
	for venv, v := range list.Venvs {
		p := v.Metadata.MainPackage
		if p.Suffix == "" && pip.Normalize(p.Package) == pip.Normalize(name) {
			// The venv's name goes back to pipx on a command line.
			if !pip.ValidName(venv) {
				return Actual{}, fmt.Errorf("pipx lists %s in a venv named %q, which isn't a plain name", name, venv)
			}
			return Actual{Installed: true, Version: p.PackageVersion, venv: venv, pipArgs: p.PipArgs}, nil
		}
	}
	return Actual{}, nil
}

func (d Desired) list(ctx context.Context, r modules.Runner) (Actual, error) {
	out, err := d.run(ctx, r, "pipx list --json")
	if err != nil {
		return Actual{}, err
	}
	return parseList(out, d.Name)
}

// Read reports what pipx has installed for the user.
func Read(ctx context.Context, r modules.Runner, d Desired) (Actual, error) {
	if err := d.Validate(); err != nil {
		return Actual{}, err
	}
	a, err := d.list(ctx, r)
	if err != nil || d.State != Latest || !a.Installed {
		return a, err
	}
	a.Candidate, err = candidate(ctx, r, d, a)
	return a, err
}

// candidate asks the package's own venv, as the pip step does, what an
// upgrade would install, so a plan sees a new release without changing
// anything. pipx venvs share one pip, which pipx keeps current. It passes
// on the pip arguments pipx stored at install, which pipx upgrade uses too,
// so both ask the same index.
func candidate(ctx context.Context, r modules.Runner, d Desired, a Actual) (string, error) {
	args, err := indexArgs(a.pipArgs)
	if err != nil {
		return "", fmt.Errorf("pipx installed %s with %w", d.Name, err)
	}
	out, err := d.run(ctx, r, fmt.Sprintf(`venvs=$(pipx environment --value PIPX_LOCAL_VENVS)
"$venvs"/%s/bin/python -I -m pip install --disable-pip-version-check --no-input --quiet --dry-run --upgrade --no-deps --report -%s %s`, ssh.Quote(a.venv), args, ssh.Quote(d.Name)))
	if err != nil {
		return "", fmt.Errorf("asking pip in pipx's venv for the newest version: %w", err)
	}
	var report struct {
		Install []struct {
			Metadata struct{ Version string } `json:"metadata"`
		} `json:"install"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		return "", fmt.Errorf("reading pip's report: %w", err)
	}
	if len(report.Install) == 0 {
		return a.Version, nil
	}
	return report.Install[0].Metadata.Version, nil
}

// indexArgs turns pipx's stored pip arguments into shell words for the
// candidate check. They come from the host, so only the options that choose
// where packages come from, how pip reaches them, and which releases count,
// are passed on, each value as its own quoted word. Options that change
// only output, caching or patience are left out: -v would mix logs into the
// report. --prefer-binary is passed on, since it can make pip pick an older
// wheel over a newer source-only release, as pipx upgrade will. Anything else, such as --report or -r, is refused by name rather
// than dropped, since a check that ignored it could pick a different
// release than pipx upgrade.
func indexArgs(args []string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(args); i++ {
		flag, val, joined := args[i], "", false
		if strings.HasPrefix(flag, "--") {
			flag, val, joined = strings.Cut(flag, "=")
		}
		pass := true
		switch {
		case quietOrVerbose.MatchString(args[i]), !joined && (flag == "--quiet" || flag == "--verbose" || flag == "--no-cache-dir" || flag == "--disable-pip-version-check"):
			continue
		case !joined && (flag == "--pre" || flag == "--no-index" || flag == "--prefer-binary"):
			b.WriteString(" " + flag)
			continue
		case flag == "--timeout":
			pass = false
		case flag == "--index-url", flag == "-i", flag == "--extra-index-url", flag == "--trusted-host", flag == "--no-binary", flag == "--only-binary", flag == "--find-links",
			flag == "--proxy", flag == "--cert", flag == "--client-cert":
		default:
			return "", fmt.Errorf("pip argument %q, which the latest check won't pass on", args[i])
		}
		if !joined {
			if i+1 == len(args) {
				return "", fmt.Errorf("pip argument %q with no value", args[i])
			}
			i++
			val = args[i]
		}
		if val == "" || strings.HasPrefix(val, "-") || strings.ContainsFunc(val, unicode.IsControl) {
			return "", fmt.Errorf("pip argument %s %q, which the latest check won't pass on", flag, val)
		}
		if pass {
			b.WriteString(" " + flag + " " + ssh.Quote(val))
		}
	}
	return b.String(), nil
}

var quietOrVerbose = regexp.MustCompile(`^-(q+|v+)$`)

// Owner is whose pipx d acts on: d.User, or the account commands run as
// when it's unset, so the two spellings of one user name one pipx.
func Owner(ctx context.Context, r modules.Runner, d Desired) (string, error) {
	if d.User != "" {
		return d.User, nil
	}
	res, err := r.Run(ctx, "id -un", nil)
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		return "", fmt.Errorf("reading who commands run as: %s", strings.TrimSpace(string(res.Stderr)))
	}
	return strings.TrimSpace(string(res.Stdout)), nil
}

// command is what makes the host match a, or "" when it already does. pipx
// install leaves an installed package alone and exits 0, so a different pin
// takes --force.
func command(d Desired, a Actual) string {
	spec := d.Name
	if d.Version != "" {
		spec += "==" + d.Version
	}
	switch {
	case d.State == Absent:
		if a.Installed {
			return "pipx uninstall " + ssh.Quote(a.venv)
		}
	case !a.Installed:
		return "pipx install " + ssh.Quote(spec)
	case d.State == Latest:
		return "pipx upgrade " + ssh.Quote(a.venv)
	case NeedsChange(d, a):
		return "pipx install --force " + ssh.Quote(spec)
	}
	return ""
}

// Apply makes the host match.
func Apply(ctx context.Context, r modules.Runner, d Desired) error {
	if err := d.Validate(); err != nil {
		return err
	}
	a, err := d.list(ctx, r)
	if err != nil {
		return err
	}
	if cmd := command(d, a); cmd != "" {
		_, err = d.run(ctx, r, cmd)
	}
	return err
}
