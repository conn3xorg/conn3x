// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

// Package repo adds third-party package repositories: a dnf or zypper .repo
// file or a deb822 .sources file, each with its signing key beside it.
package repo

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/opentofu/opentofu/internal/conn3x/modules"
	"github.com/opentofu/opentofu/internal/conn3x/modules/file"
	"github.com/opentofu/opentofu/internal/conn3x/modules/pkg"
	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

var (
	repoName = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	aptWord  = regexp.MustCompile(`^[A-Za-z0-9_./-]+$`)
)

// Repo is a package repository and the key its packages are signed with.
type Repo struct {
	Name, URL, Key     string
	Suites, Components []string // apt only; components default to main
	Priority           int      // dnf and zypper only; 0 leaves their default, 99
}

// Validate checks a Repo for the host's package manager family.
func (r Repo) Validate(family pkg.Family) error {
	if !repoName.MatchString(r.Name) {
		return fmt.Errorf("name %q may only use letters, digits, ., - and _", r.Name)
	}
	if !strings.HasPrefix(r.URL, "https://") && !strings.HasPrefix(r.URL, "http://") || strings.ContainsAny(r.URL, " \t\r\n") {
		return fmt.Errorf("url %q must be an http or https URL without spaces", r.URL)
	}
	if !strings.Contains(r.Key, "-----BEGIN PGP PUBLIC KEY BLOCK-----") {
		return errors.New("key must be an ASCII-armored public key (-----BEGIN PGP PUBLIC KEY BLOCK-----)")
	}
	if r.Priority < 0 {
		return fmt.Errorf("priority %d must be 1 or more, the lowest number winning", r.Priority)
	}
	if family != pkg.Deb {
		return nil
	}
	if r.Priority != 0 {
		return errors.New("priority is for dnf and zypper; apt ranks repositories by pinning in /etc/apt/preferences.d, which a file step writes")
	}
	if len(r.Suites) == 0 {
		return errors.New("suites is required on Debian and Ubuntu, such as [\"noble\"]")
	}
	for _, w := range append(append([]string{}, r.Suites...), r.Components...) {
		if !aptWord.MatchString(w) {
			return fmt.Errorf("%q is not a valid suite or component", w)
		}
	}
	return nil
}

// errAlpine is the answer on Alpine, whose repositories are lines in a file.
var errAlpine = errors.New("repository and package_sources don't manage Alpine: its repositories are lines in /etc/apk/repositories, which a line step keeps")

// errArch is the answer on Arch Linux, whose repositories are sections of
// pacman.conf.
var errArch = errors.New("repository and package_sources don't manage Arch Linux: its repositories are sections of /etc/pacman.conf, which a block step keeps")

// alpine refuses a family whose repositories this package doesn't write.
func alpine(family pkg.Family) error {
	switch family {
	case pkg.APK:
		return errAlpine
	case pkg.Pacman:
		return errArch
	}
	return nil
}

// keyPath is where the Red Hat family and SUSE get the repository's key.
func (r Repo) keyPath() string { return "/etc/pki/rpm-gpg/RPM-GPG-KEY-conn3x-" + r.Name }

// Files returns the files the repository needs, by path, and none on
// Alpine or Arch Linux, which keep no repository files of this kind.
func (r Repo) Files(family pkg.Family) map[string]string {
	if family == pkg.APK || family == pkg.Pacman {
		return nil
	}
	if family == pkg.RPM || family == pkg.SUSE {
		dir, extra := "/etc/yum.repos.d/", ""
		if family == pkg.SUSE {
			dir, extra = "/etc/zypp/repos.d/", "autorefresh=1\n"
		}
		body := fmt.Sprintf("# Managed by Conn3x.\n[%s]\nname=%s\nbaseurl=%s\nenabled=1\n%sgpgcheck=1\ngpgkey=file://%s\n",
			r.Name, r.Name, r.URL, extra, r.keyPath())
		if family == pkg.SUSE {
			body += "type=rpm-md\n"
		}
		if r.Priority != 0 {
			body += fmt.Sprintf("priority=%d\n", r.Priority)
		}
		return map[string]string{r.keyPath(): r.Key, dir + r.Name + ".repo": body}
	}
	keyPath := "/etc/apt/keyrings/conn3x-" + r.Name + ".asc"
	src := fmt.Sprintf("# Managed by Conn3x.\nTypes: deb\nURIs: %s\nSuites: %s\n", r.URL, strings.Join(r.Suites, " "))
	// A flat repository, whose suite is a path such as ./, has no components.
	if len(r.Suites) == 0 || !strings.HasSuffix(r.Suites[0], "/") {
		components := r.Components
		if len(components) == 0 {
			components = []string{"main"}
		}
		src += "Components: " + strings.Join(components, " ") + "\n"
	}
	return map[string]string{
		keyPath: r.Key,
		"/etc/apt/sources.list.d/" + r.Name + ".sources": src + "Signed-By: " + keyPath + "\n",
	}
}

// InSync reports whether every file the repository needs is in place.
func InSync(ctx context.Context, h modules.Runner, family pkg.Family, r Repo) (bool, error) {
	if err := alpine(family); err != nil {
		return false, err
	}
	for path, want := range r.Files(family) {
		a, err := file.Read(ctx, h, path)
		if err != nil {
			return false, err
		}
		if !a.Exists || a.Content != want {
			return false, nil
		}
	}
	return true, nil
}

// Apply writes the files, then refreshes apt's package lists, or on SUSE
// imports the key and refreshes the repository, so the next package step
// can install from it. A refresh that fails puts the files back as they
// were, so the next plan sees the repository out of sync and tries again.
func Apply(ctx context.Context, h modules.Runner, family pkg.Family, r Repo) error {
	if err := alpine(family); err != nil {
		return err
	}
	if err := r.Validate(family); err != nil {
		return err
	}
	files := r.Files(family)
	before := make(map[string]file.Actual, len(files))
	for path := range files {
		a, err := file.Read(ctx, h, path)
		if err != nil {
			return err
		}
		before[path] = a
	}
	for path, content := range files {
		if res, err := h.Run(ctx, "mkdir -p -m 0755 "+ssh.Quote(filepath.Dir(path)), nil); err != nil {
			return err
		} else if res.ExitCode != 0 {
			return fmt.Errorf("creating %s: %s", filepath.Dir(path), strings.TrimSpace(string(res.Stderr)))
		}
		if err := file.Apply(ctx, h, file.Desired{Path: path, Content: content, Mode: "0644", Owner: "root", Group: "root"}); err != nil {
			return err
		}
	}
	var err error
	if family == pkg.SUSE {
		err = zypperRefresh(ctx, h, r)
	} else {
		err = refresh(ctx, h, family)
	}
	if err != nil {
		if rbErr := rollback(ctx, h, before); rbErr != nil {
			return errors.Join(err, fmt.Errorf("putting the repository's files back: %w", rbErr))
		}
		return fmt.Errorf("%w\nthe repository's files are back as they were before this apply", err)
	}
	return nil
}

// rollback removes the files that weren't there before and writes back the
// content, mode and owner of those that were.
func rollback(ctx context.Context, h modules.Runner, before map[string]file.Actual) error {
	for path, a := range before {
		var err error
		if a.Exists {
			err = file.Apply(ctx, h, file.Desired{Path: path, Content: a.Content, Mode: a.Mode, Owner: a.Owner, Group: a.Group})
		} else {
			err = file.Delete(ctx, h, path)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// zypperRefresh imports the key into rpm's keyring, which zypper checks
// signatures against, and refreshes the repository. Importing a key rpm
// already has changes nothing.
func zypperRefresh(ctx context.Context, h modules.Runner, r Repo) error {
	for _, cmd := range []string{"rpm --import " + ssh.Quote(r.keyPath()), "zypper --non-interactive refresh " + ssh.Quote(r.Name)} {
		res, err := h.Run(ctx, cmd, nil)
		if err != nil {
			return err
		}
		if res.ExitCode != 0 {
			return fmt.Errorf("%s: %s", cmd, strings.TrimSpace(string(res.Stderr)+"\n"+string(res.Stdout)))
		}
	}
	return nil
}

// Delete removes the files and refreshes apt's package lists.
func Delete(ctx context.Context, h modules.Runner, family pkg.Family, r Repo) error {
	if err := alpine(family); err != nil {
		return err
	}
	for path := range r.Files(family) {
		if err := file.Delete(ctx, h, path); err != nil {
			return err
		}
	}
	return refresh(ctx, h, family)
}

func refresh(ctx context.Context, h modules.Runner, family pkg.Family) error {
	if family != pkg.Deb {
		return nil // dnf reads new repositories on its next run
	}
	if err := pkg.UpdateLists(ctx, h); err != nil {
		return fmt.Errorf("apt-get update: %w", err)
	}
	return nil
}
