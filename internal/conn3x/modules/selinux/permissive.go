// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package selinux

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/opentofu/opentofu/internal/conn3x/modules"
	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

var domainName = regexp.MustCompile(`^[A-Za-z0-9_]+_t$`)

// ValidateDomain checks an SELinux domain's name, such as httpd_t.
func ValidateDomain(d string) error {
	if !domainName.MatchString(d) {
		return fmt.Errorf("domain %q must be an SELinux domain: letters, digits and _, ending in _t, such as httpd_t", d)
	}
	return nil
}

// ReadPermissive returns whether SELinux is on, and whether domain is in
// the host's customized permissive list. Domains the policy itself makes
// permissive don't count.
func ReadPermissive(ctx context.Context, r modules.Runner, domain string) (enabled, permissive bool, err error) {
	res, err := r.Run(ctx, fmt.Sprintf("%s\n%s\nsemanage permissive -l", skipDisabled, semanage), nil)
	if err := check(res, err); err != nil {
		return false, false, err
	}
	if strings.TrimSpace(string(res.Stdout)) == "disabled" {
		return false, false, nil
	}
	return true, slices.Contains(customizedPermissive(string(res.Stdout)), domain), nil
}

// customizedPermissive lists the domains under "Customized Permissive
// Types" in "semanage permissive -l" output, which has no -C. The builtin
// section comes first; either is left out when empty.
func customizedPermissive(out string) []string {
	var domains []string
	in := false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasSuffix(line, "Permissive Types"):
			in = line == "Customized Permissive Types"
		case in && line != "":
			domains = append(domains, line)
		}
	}
	return domains
}

// ApplyPermissive makes domain permissive. On a host without SELinux it
// does nothing.
func ApplyPermissive(ctx context.Context, r modules.Runner, domain string) error {
	if err := ValidateDomain(domain); err != nil {
		return err
	}
	res, err := r.Run(ctx, fmt.Sprintf("%s\n%s\nsemanage permissive -a %s", skipDisabled, semanage, ssh.Quote(domain)), nil)
	return check(res, err)
}

// DeletePermissive takes domain off the customized list, if it's there:
// semanage permissive -d fails on a domain that isn't.
func DeletePermissive(ctx context.Context, r modules.Runner, domain string) error {
	if err := ValidateDomain(domain); err != nil {
		return err
	}
	on, permissive, err := ReadPermissive(ctx, r, domain)
	if err != nil || !on || !permissive {
		return err
	}
	res, err := r.Run(ctx, fmt.Sprintf("%s\n%s\nsemanage permissive -d %s", skipDisabled, semanage, ssh.Quote(domain)), nil)
	return check(res, err)
}
