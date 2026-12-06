// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package windows

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/opentofu/opentofu/internal/conn3x/modules/windows/ps"
)

// A subcategory's name, such as Logon or Anmelden, or its GUID. No control
// character or double quote.
var auditSubcategory = regexp.MustCompile(`^[\p{L}\p{N} '/_.(){}-]{1,100}$`)

var auditGUID = regexp.MustCompile(`^\{?([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})\}?$`)

// auditSubcategories maps each documented English subcategory name to its
// GUID, which is the same in every language and Windows version. Source:
// [MS-GPAC] 2.2.1.2, "Subcategory and SubcategoryGUID",
// https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpac/77878370-0712-47cd-997d-b07053429f6d
// Names are keyed by auditName. A subcategory missing here, such as one
// newer than the spec, still resolves by its name in the host's language.
var auditSubcategories = func() map[string]string {
	m := map[string]string{}
	for name, n := range map[string]string{
		"Security State Change": "9210", "Security System Extension": "9211", "System Integrity": "9212", "IPsec Driver": "9213", "Other System Events": "9214",
		"Logon": "9215", "Logoff": "9216", "Account Lockout": "9217", "IPsec Main Mode": "9218", "IPsec Quick Mode": "9219", "IPsec Extended Mode": "921A",
		"Special Logon": "921B", "Other Logon/Logoff Events": "921C", "Network Policy Server": "9243", "User/Device Claims": "9247", "Group Membership": "9249",
		"File System": "921D", "Registry": "921E", "Kernel Object": "921F", "SAM": "9220", "Certification Services": "9221", "Application Generated": "9222",
		"Handle Manipulation": "9223", "File Share": "9224", "Filtering Platform Packet Drop": "9225", "Filtering Platform Connection": "9226",
		"Other Object Access Events": "9227", "Detailed File Share": "9244", "Removable Storage": "9245", "Central Access Policy Staging": "9246",
		"Sensitive Privilege Use": "9228", "Non Sensitive Privilege Use": "9229", "Other Privilege Use Events": "922A",
		"Process Creation": "922B", "Process Termination": "922C", "DPAPI Activity": "922D", "RPC Events": "922E", "PNP Activity": "9248",
		"Audit Policy Change": "922F", "Authentication Policy Change": "9230", "Authorization Policy Change": "9231", "MPSSVC Rule-Level Policy Change": "9232",
		"Filtering Platform Policy Change": "9233", "Other Policy Change Events": "9234",
		"User Account Management": "9235", "Computer Account Management": "9236", "Security Group Management": "9237", "Distribution Group Management": "9238",
		"Application Group Management": "9239", "Other Account Management Events": "923A",
		"Directory Service Access": "923B", "Directory Service Changes": "923C", "Directory Service Replication": "923D", "Detailed Directory Service Replication": "923E",
		"Credential Validation": "923F", "Kerberos Service Ticket Operations": "9240", "Other Account Logon Events": "9241", "Kerberos Authentication Service": "9242",
	} {
		m[auditName(name)] = "{0CCE" + n + "-69AE-11D9-BED3-505054503030}"
	}
	return m
}()

// auditName folds a name for matching: case and spaces aside, so auditpol's
// "User / Device Claims" is the spec's "User/Device Claims".
func auditName(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(s), ""))
}

// auditGUIDOf is the GUID a subcategory names without asking the host: a
// GUID, with or without braces, or a documented English name. "" otherwise.
func auditGUIDOf(s string) string {
	if m := auditGUID.FindStringSubmatch(s); m != nil {
		return "{" + strings.ToUpper(m[1]) + "}"
	}
	return auditSubcategories[auditName(s)]
}

// AuditPolicy is one advanced audit policy subcategory's setting. Nil leaves
// success or failure auditing as it is.
type AuditPolicy struct {
	Subcategory      string
	Success, Failure *bool
}

// Validate checks an audit policy step before anything reaches a host.
func (p AuditPolicy) Validate() error {
	if !auditSubcategory.MatchString(p.Subcategory) {
		return fmt.Errorf("%q isn't an audit policy subcategory's name or GUID, such as Logon or {0CCE9215-69AE-11D9-BED3-505054503030}", p.Subcategory)
	}
	if p.Success == nil && p.Failure == nil {
		return errors.New("set at least one of success and failure")
	}
	return nil
}

// ActualAuditPolicy is a subcategory's setting on the host.
type ActualAuditPolicy struct {
	GUID             string
	Success, Failure bool
}

// The audit API's AuditingInformation flags (ntsecapi.h).
const (
	auditSuccess = 0x1 // POLICY_AUDIT_EVENT_SUCCESS
	auditFailure = 0x2 // POLICY_AUDIT_EVENT_FAILURE
	auditNone    = 0x4 // POLICY_AUDIT_EVENT_NONE; 0 would leave it unchanged
)

// ResolveAuditSubcategory turns a name or GUID into the GUID: without the
// host for a GUID or a documented English name, otherwise by the names the
// host lists in its own language.
func ResolveAuditSubcategory(ctx context.Context, r ps.Runner, subcategory string) (string, error) {
	if g := auditGUIDOf(subcategory); g != "" {
		return g, nil
	}
	if !auditSubcategory.MatchString(subcategory) {
		return "", fmt.Errorf("%q isn't an audit policy subcategory's name or GUID", subcategory)
	}
	res, err := ps.Read(ctx, r, script("read_audit_policy.ps1"), map[string]any{"list": true, "guid": ""})
	if err != nil {
		return "", err
	}
	var a struct {
		Subcategories []string `json:"subcategories"`
	}
	if err := json.Unmarshal(res.Value, &a); err != nil {
		return "", errors.New("listing audit policy subcategories: the host's answer wasn't valid")
	}
	want := auditName(subcategory)
	for _, line := range a.Subcategories {
		guid, name, ok := strings.Cut(line, "\t")
		if ok && auditName(name) == want {
			if g := auditGUIDOf(guid); g != "" {
				return g, nil
			}
		}
	}
	return "", fmt.Errorf("the host has no audit policy subcategory named %q; give its English name, its name in the host's language, or its GUID", subcategory)
}

// ReadAuditPolicy reads one subcategory, by its GUID or its name.
func ReadAuditPolicy(ctx context.Context, r ps.Runner, subcategory string) (ActualAuditPolicy, error) {
	guid, err := ResolveAuditSubcategory(ctx, r, subcategory)
	if err != nil {
		return ActualAuditPolicy{}, err
	}
	res, err := ps.Read(ctx, r, script("read_audit_policy.ps1"), map[string]any{"list": false, "guid": guid})
	if err != nil {
		return ActualAuditPolicy{}, err
	}
	var a struct {
		Flags *uint32 `json:"flags"`
	}
	if err := json.Unmarshal(res.Value, &a); err != nil || a.Flags == nil {
		return ActualAuditPolicy{}, fmt.Errorf("reading audit policy %s: the host's answer wasn't valid", subcategory)
	}
	return ActualAuditPolicy{GUID: guid, Success: *a.Flags&auditSuccess != 0, Failure: *a.Flags&auditFailure != 0}, nil
}

// Matches reports whether the subcategory has every setting p sets.
func (p AuditPolicy) Matches(a ActualAuditPolicy) bool {
	return (p.Success == nil || *p.Success == a.Success) && (p.Failure == nil || *p.Failure == a.Failure)
}

// auditFlags is the whole setting to write: what p sets, and the rest as a
// has it.
func (p AuditPolicy) auditFlags(a ActualAuditPolicy) uint32 {
	success, failure := a.Success, a.Failure
	if p.Success != nil {
		success = *p.Success
	}
	if p.Failure != nil {
		failure = *p.Failure
	}
	var f uint32
	if success {
		f |= auditSuccess
	}
	if failure {
		f |= auditFailure
	}
	if f == 0 {
		return auditNone
	}
	return f
}

// ApplyAuditPolicy sets what p sets on the subcategory with this GUID, and
// leaves the other setting as the host has it.
func ApplyAuditPolicy(ctx context.Context, r ps.Runner, p AuditPolicy, guid string) error {
	if err := p.Validate(); err != nil {
		return err
	}
	g := auditGUID.FindStringSubmatch(guid)
	if g == nil {
		return fmt.Errorf("audit policy %s: %q isn't a GUID", p.Subcategory, guid)
	}
	guid = "{" + strings.ToUpper(g[1]) + "}"
	a := ActualAuditPolicy{GUID: guid}
	if p.Success == nil || p.Failure == nil {
		var err error
		if a, err = ReadAuditPolicy(ctx, r, guid); err != nil {
			return err
		}
	}
	_, err := ps.Apply(ctx, r, script("apply_audit_policy.ps1"), map[string]any{"guid": guid, "flags": p.auditFlags(a)}, 2*time.Minute)
	return err
}
