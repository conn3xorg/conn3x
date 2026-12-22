// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

// Package gem installs Ruby gems with the host's own gem command, for every
// user or into one user's home.
package gem

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/opentofu/opentofu/internal/conn3x/modules"
	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

// State is what should be true of the gem.
type State string

const (
	Present State = "present"
	Absent  State = "absent"
	Latest  State = "latest"
)

// Desired describes the gem as it should be.
type Desired struct {
	Name        string
	UserInstall bool   // into the running user's home, not the system gem directory
	User        string // who runs gem, with UserInstall; empty means whoever is connected
	State       State
	Version     string // optional, with Present or Absent
}

// Actual describes the gem as it is. gem keeps versions side by side.
type Actual struct {
	Versions  []string // newest first, as gem list prints them
	Candidate string   // the source's newest version, only read for Latest
}

var (
	// A name gem accepts, starting with a letter or digit so it can't be read as a flag.
	namePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	// One version as Gem::Version writes it. A requirement such as ~> 1.0 isn't a pin this module can compare.
	versionPattern = regexp.MustCompile(`^[0-9]+(\.[0-9A-Za-z]+)*$`)
	segments       = regexp.MustCompile(`[0-9]+|[A-Za-z]+`)
)

// Validate checks a Desired before anything runs on a host.
func (d Desired) Validate() error {
	if !namePattern.MatchString(d.Name) {
		return fmt.Errorf("gem name %q must be a plain name, such as rake, with no version, path or flag", d.Name)
	}
	switch d.State {
	case Present, Latest, Absent:
	default:
		return fmt.Errorf("state must be %q, %q or %q, not %q", Present, Absent, Latest, d.State)
	}
	if d.Version != "" {
		if d.State == Latest {
			return errors.New("version doesn't apply when state is \"latest\"")
		}
		if !versionPattern.MatchString(d.Version) {
			return fmt.Errorf("version %q must be one exact version, such as 13.2.1", d.Version)
		}
	}
	if d.User != "" && !d.UserInstall {
		return errors.New("user only applies with user_install = true; a system-wide install runs as the connecting user")
	}
	return nil
}

// canonical is a version as Gem::Version compares it: 1.0 equals 1.0.0, and
// 1.0.a equals 1.0a. Trailing zeros go from the release and the pre-release
// part alike.
func canonical(v string) string {
	var release, pre []string
	for _, s := range segments.FindAllString(v, -1) {
		if n, err := strconv.ParseUint(s, 10, 64); err == nil {
			s = strconv.FormatUint(n, 10)
		}
		if pre != nil || (s[0] < '0' || s[0] > '9') {
			pre = append(pre, s)
		} else {
			release = append(release, s)
		}
	}
	trim := func(p []string) []string {
		for len(p) > 0 && p[len(p)-1] == "0" {
			p = p[:len(p)-1]
		}
		return p
	}
	return strings.Join(append(trim(release), trim(pre)...), ".")
}

// Has reports whether version is one of those installed, or, for an empty
// version, whether any is.
func (a Actual) Has(version string) bool {
	if version == "" {
		return len(a.Versions) > 0
	}
	for _, v := range a.Versions {
		if canonical(v) == canonical(version) {
			return true
		}
	}
	return false
}

// Reported is the installed version that answers d: the pinned one, the
// candidate for Latest, or else the newest. Empty when none is installed.
func (a Actual) Reported(d Desired) string {
	for _, want := range []string{d.Version, a.Candidate} {
		for _, v := range a.Versions {
			if want != "" && canonical(v) == canonical(want) {
				return v
			}
		}
	}
	if len(a.Versions) > 0 {
		return a.Versions[0]
	}
	return ""
}

// NeedsChange says whether the host differs from what is wanted.
func NeedsChange(d Desired, a Actual) bool {
	switch d.State {
	case Absent:
		return a.Has(d.Version)
	case Latest:
		return !a.Has("") || (a.Candidate != "" && !a.Has(a.Candidate))
	}
	return !a.Has(d.Version)
}

// script runs body as d.User, or whoever is connected, with HOME set to
// theirs, which is where gem puts a user install. As d.User it runs without
// the caller's settings for gem and Ruby.
func (d Desired) script(body string) string {
	s := `set -e
cd /
HOME=$(getent passwd "$(id -u)" | cut -d: -f6); export HOME
command -v gem >/dev/null 2>&1 || { echo "gem is not installed; put a package step for ruby (Debian, Ubuntu) or rubygems (Rocky, Fedora) first" >&2; exit 1; }
` + body
	if d.User != "" {
		return modules.AsUser(d.User, modules.WithoutCallerRubyEnv(s))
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

// versions reads the versions in gem list's line for name, such as
// "rake (13.2.1, default: 13.0.6)" or "nokogiri (1.18.0 x86_64-linux)".
func versions(out, name string) []string {
	var vs []string
	for _, line := range strings.Split(out, "\n") {
		inner, ok := strings.CutPrefix(strings.TrimSpace(line), name+" (")
		if !ok || !strings.HasSuffix(inner, ")") {
			continue
		}
		for _, v := range strings.Split(strings.TrimSuffix(inner, ")"), ", ") {
			if f := strings.Fields(strings.TrimPrefix(v, "default: ")); len(f) > 0 {
				vs = append(vs, f[0])
			}
		}
	}
	return vs
}

// Read reports the versions gem can see, in the system's gem directories and
// the running user's own, as gem list does.
func Read(ctx context.Context, r modules.Runner, d Desired) (Actual, error) {
	if err := d.Validate(); err != nil {
		return Actual{}, err
	}
	q := ssh.Quote(d.Name)
	out, err := d.run(ctx, r, "gem list --norc --local --exact "+q)
	if err != nil {
		return Actual{}, err
	}
	a := Actual{Versions: versions(out, d.Name)}
	if d.State == Latest && len(a.Versions) > 0 {
		out, err := d.run(ctx, r, "gem list --norc --remote --exact "+q)
		if err != nil {
			return a, fmt.Errorf("asking the gem source for the newest version: %w", err)
		}
		if vs := versions(out, d.Name); len(vs) > 0 {
			a.Candidate = vs[0]
		} else {
			return a, fmt.Errorf("the gem source has no gem named %s", d.Name)
		}
	}
	return a, nil
}

// Apply makes the host match.
func Apply(ctx context.Context, r modules.Runner, d Desired) error {
	if err := d.Validate(); err != nil {
		return err
	}
	where := "--no-user-install"
	if d.UserInstall {
		where = "--user-install"
	}
	version := ""
	if d.Version != "" {
		version = " --version " + ssh.Quote(d.Version)
	}
	var body string
	switch d.State {
	case Absent:
		if version == "" {
			version = " --all"
		}
		// --executables removes the gem's commands without asking.
		body = fmt.Sprintf("gem uninstall --norc --executables %s%s %s", where, version, ssh.Quote(d.Name))
	default:
		body = fmt.Sprintf("gem install --norc --no-document %s%s %s", where, version, ssh.Quote(d.Name))
	}
	_, err := d.run(ctx, r, body)
	return err
}
