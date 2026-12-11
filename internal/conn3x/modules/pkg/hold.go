// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package pkg

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/opentofu/opentofu/internal/conn3x/modules"
	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

// Hold is whether a package's updates are held back: apt-mark hold on the
// Debian family, dnf versionlock on the Red Hat family.
type Hold struct {
	Name string
	Held bool
}

// Validate checks a Hold before anything runs on a host.
func (h Hold) Validate() error {
	if !namePattern.MatchString(h.Name) {
		return fmt.Errorf("package name %q is not valid", h.Name)
	}
	return nil
}

// versionlockHint is for dnf 4 without its plugin, which says "No such
// command: versionlock".
const versionlockHint = "dnf versionlock isn't on this host: install python3-dnf-plugin-versionlock, for example with a package step before this one"

// dnf 4 lists a lock as name-epoch:version-release.*, dnf 5 as
// "Package name: name".
var (
	dnf4Lock = regexp.MustCompile(`^(.+)-[0-9]+:[^-]+-[^-]+\.\*$`)
	dnf5Lock = regexp.MustCompile(`^Package name: (\S+)$`)
)

// errAPKHold is the answer on Alpine, where a pin is how a version is held.
var errAPKHold = errors.New("package_hold doesn't manage Alpine: set version on the package step instead, which apk keeps as a pin in /etc/apk/world")

// errPacmanHold is the answer on Arch Linux, whose holds are pacman.conf lines.
var errPacmanHold = errors.New("package_hold doesn't manage Arch Linux: pacman holds a package back with an IgnorePkg line in /etc/pacman.conf, which a line step keeps")

// holdRefused is the answer for a family package_hold doesn't manage, or nil.
func holdRefused(family Family) error {
	switch family {
	case APK:
		return errAPKHold
	case Pacman:
		return errPacmanHold
	}
	return nil
}

// ReadHold reports whether the package is held.
func ReadHold(ctx context.Context, r modules.Runner, family Family, name string) (bool, error) {
	if err := holdRefused(family); err != nil {
		return false, err
	}
	cmd := "apt-mark showhold"
	switch family {
	case RPM:
		cmd = "dnf -q versionlock list"
	case SUSE:
		cmd = "zypper -n -q locks"
	}
	res, err := r.Run(ctx, cmd, nil)
	if err != nil {
		return false, err
	}
	if res.ExitCode != 0 {
		return false, holdError(family, string(res.Stderr)+string(res.Stdout), res.ExitCode)
	}
	return heldIn(family, string(res.Stdout), name), nil
}

func heldIn(family Family, out, name string) bool {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if family == Deb {
			if line == name {
				return true
			}
			continue
		}
		if family == SUSE {
			// zypper locks prints "1 | name | package | (any) | comment".
			if f := strings.Split(line, "|"); len(f) >= 3 && strings.TrimSpace(f[1]) == name && strings.TrimSpace(f[2]) == "package" {
				return true
			}
			continue
		}
		for _, re := range []*regexp.Regexp{dnf4Lock, dnf5Lock} {
			if m := re.FindStringSubmatch(line); m != nil && m[1] == name {
				return true
			}
		}
	}
	return false
}

func holdError(family Family, out string, code int) error {
	if family == RPM && strings.Contains(out, "No such command") {
		return fmt.Errorf("%s", versionlockHint)
	}
	return fmt.Errorf("%s (exit status %d)", strings.TrimSpace(out), code)
}

// ApplyHold holds or releases the package. A hold needs the package
// installed: apt-mark would hold one apt merely knows of, and dnf would
// lock each version it has available, none of them chosen.
func ApplyHold(ctx context.Context, r modules.Runner, family Family, h Hold) error {
	if err := h.Validate(); err != nil {
		return err
	}
	if err := holdRefused(family); err != nil {
		return err
	}
	if h.Held {
		a, err := Read(ctx, r, family, h.Name, false)
		if err != nil {
			return err
		}
		if !a.Installed {
			return fmt.Errorf("%s isn't installed, so there's no version to hold: install it first, with a package step before this one", h.Name)
		}
	}
	var cmd string
	switch {
	case family == Deb && h.Held:
		cmd = "apt-mark hold "
	case family == Deb:
		cmd = "apt-mark unhold "
	case family == SUSE && h.Held:
		cmd = "zypper -n -q addlock "
	case family == SUSE:
		cmd = "zypper -n -q removelock "
	case h.Held:
		cmd = "dnf -q versionlock add "
	default:
		cmd = "dnf -q versionlock delete "
	}
	err := Run(ctx, r, cmd+ssh.Quote(h.Name))
	if err != nil && family == RPM && strings.Contains(err.Error(), "No such command") {
		return fmt.Errorf("%s", versionlockHint)
	}
	if err != nil {
		return err
	}
	// dnf versionlock exits 0 when it finds no package by that name, as
	// with a typo, so only the list says whether the hold took.
	held, err := ReadHold(ctx, r, family, h.Name)
	if err != nil {
		return err
	}
	if held != h.Held {
		return fmt.Errorf("%s%s exited 0, but the hold didn't change; check that the package exists", cmd, h.Name)
	}
	return nil
}
