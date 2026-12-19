// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package selinux

import (
	"context"
	"fmt"
	"strings"

	"github.com/opentofu/opentofu/internal/conn3x/modules"
	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

// Permissive names one SELinux domain whose permissive state Conn3x manages.
type Permissive struct {
	Domain string
}

// Validate checks a domain before anything reaches the host.
func (p Permissive) Validate() error {
	if !domainIdent.MatchString(p.Domain) {
		return fmt.Errorf("domain %q must contain only letters, digits and underscores and end in _t", p.Domain)
	}
	return nil
}

// ReadPermissive reports whether SELinux is on and whether Domain is
// permissive, either by policy or by a local semanage customization.
func ReadPermissive(ctx context.Context, r modules.Runner, p Permissive) (enabled, permissive bool, err error) {
	if err := p.Validate(); err != nil {
		return false, false, err
	}
	enabled, permissive, _, err = readPermissive(ctx, r, p.Domain)
	return enabled, permissive, err
}

// readPermissive reads both sections: policy-defined permissive domains are
// already in the desired state, but only customized domains can be deleted.
func readPermissive(ctx context.Context, r modules.Runner, domain string) (enabled, permissive, customized bool, err error) {
	res, err := r.Run(ctx, fmt.Sprintf("%s\n%s\nsemanage permissive -l", skipDisabled, semanage), nil)
	if err := check(res, err); err != nil {
		return false, false, false, err
	}
	if strings.TrimSpace(string(res.Stdout)) == "disabled" {
		return false, false, false, nil
	}
	permissiveDomains, customizedDomains := parsePermissive(string(res.Stdout))
	return true, permissiveDomains[domain] || customizedDomains[domain], customizedDomains[domain], nil
}

// parsePermissive returns policy-defined and customized domain names from
// semanage permissive -l. Only customized domains can be removed with -d.
func parsePermissive(out string) (builtin, customized map[string]bool) {
	builtin = make(map[string]bool)
	customized = make(map[string]bool)
	section := ""
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch line {
		case "Builtin Permissive Types":
			section = "builtin"
			continue
		case "Customized Permissive Types":
			section = "customized"
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 1 || !domainIdent.MatchString(fields[0]) {
			continue
		}
		switch section {
		case "builtin":
			builtin[fields[0]] = true
		case "customized":
			customized[fields[0]] = true
		}
	}
	return builtin, customized
}

// ApplyPermissive adds Domain when it is not already permissive. On a host
// without SELinux it does nothing, matching selinux_port.
func ApplyPermissive(ctx context.Context, r modules.Runner, p Permissive, desired bool) error {
	if err := p.Validate(); err != nil {
		return err
	}
	enabled, permissive, customized, err := readPermissive(ctx, r, p.Domain)
	if err != nil || !enabled {
		return err
	}
	if desired {
		if permissive {
			return nil
		}
		res, err := r.Run(ctx, fmt.Sprintf("%s\n%s\nsemanage permissive -a %s", skipDisabled, semanage, ssh.Quote(p.Domain)), nil)
		return check(res, err)
	}
	if !customized {
		if permissive {
			return fmt.Errorf("domain %q is permissive by policy and cannot be made enforcing with semanage permissive -d", p.Domain)
		}
		return nil
	}
	res, err := r.Run(ctx, fmt.Sprintf("%s\n%s\nsemanage permissive -d %s", skipDisabled, semanage, ssh.Quote(p.Domain)), nil)
	return check(res, err)
}

// DeletePermissive removes Domain's local permissive customization, if any.
// Policy-defined permissive domains cannot be removed with semanage -d.
func DeletePermissive(ctx context.Context, r modules.Runner, p Permissive) error {
	if err := p.Validate(); err != nil {
		return err
	}
	_, _, customized, err := readPermissive(ctx, r, p.Domain)
	if err != nil || !customized {
		return err
	}
	res, err := r.Run(ctx, fmt.Sprintf("%s\n%s\nsemanage permissive -d %s", skipDisabled, semanage, ssh.Quote(p.Domain)), nil)
	return check(res, err)
}
