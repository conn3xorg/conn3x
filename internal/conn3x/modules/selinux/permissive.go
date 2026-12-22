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
	// semanage names the module permissive_<domain> and splits on
	// "permissive_" to read it back, so such a domain never reads in sync.
	if strings.Contains(d, "permissive_") {
		return fmt.Errorf("domain %q can't contain \"permissive_\": semanage can't read it back", d)
	}
	return nil
}

// ReadPermissive returns whether SELinux is on, and whether domain is in
// the host's customized permissive list. Domains the policy itself makes
// permissive don't count. LANGUAGE= keeps semanage's messages in English:
// gettext reads LANGUAGE before LC_ALL.
func ReadPermissive(ctx context.Context, r modules.Runner, domain string) (enabled, permissive bool, err error) {
	res, err := r.Run(ctx, fmt.Sprintf("%s\n%s\nLANGUAGE= semanage permissive -E", skipDisabled, semanage), nil)
	if err := check(res, err); err != nil {
		return false, false, err
	}
	if strings.TrimSpace(string(res.Stdout)) == "disabled" {
		return false, false, nil
	}
	return true, slices.Contains(customizedPermissive(string(res.Stdout)), domain), nil
}

// customizedPermissive lists the domains in "semanage permissive -E"
// output, one "permissive -a <domain>" line each. -E prints only the
// customized list, with no headers to be translated; builtin domains never
// appear.
func customizedPermissive(out string) []string {
	var domains []string
	for _, line := range strings.Split(out, "\n") {
		if d, ok := strings.CutPrefix(strings.TrimSpace(line), "permissive -a "); ok {
			domains = append(domains, d)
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
	res, err := r.Run(ctx, fmt.Sprintf("%s\n%s\nLANGUAGE= semanage permissive -a %s", skipDisabled, semanage, ssh.Quote(domain)), nil)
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
	res, err := r.Run(ctx, fmt.Sprintf("%s\n%s\nLANGUAGE= semanage permissive -d %s", skipDisabled, semanage, ssh.Quote(domain)), nil)
	return check(res, err)
}
