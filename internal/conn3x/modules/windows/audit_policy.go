// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package windows

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/opentofu/opentofu/internal/conn3x/modules/windows/ps"
)

// A subcategory's name in the host's language, such as Logon or Anmelden, or
// its GUID. No double quote or control character, since it goes to
// auditpol.exe as one argument.
var auditSubcategory = regexp.MustCompile(`^[\p{L}\p{N} '/_.(){}-]{1,100}$`)

var auditGUID = regexp.MustCompile(`^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$`)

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

// auditpol prints the inclusion setting in the host's language. Each is
// [success, failure].
var auditSettings = map[string][2]bool{
	"no auditing":         {false, false},
	"success":             {true, false},
	"failure":             {false, true},
	"success and failure": {true, true},
	"keine überwachung":   {false, false},
	"erfolg":              {true, false},
	"fehler":              {false, true},
	"erfolg und fehler":   {true, true},
}

// parseAuditPolicy reads the row of auditpol /get /subcategory:X /r. Its
// header and setting are in the host's language, so the row is found by its
// GUID, and the inclusion setting is the column after it.
func parseAuditPolicy(out string) (ActualAuditPolicy, error) {
	r := csv.NewReader(strings.NewReader(out))
	r.FieldsPerRecord = -1
	records, err := r.ReadAll()
	if err != nil {
		return ActualAuditPolicy{}, fmt.Errorf("auditpol's CSV: %w", err)
	}
	for _, rec := range records {
		for i, f := range rec {
			if !auditGUID.MatchString(strings.TrimSpace(f)) || i+1 >= len(rec) {
				continue
			}
			setting := strings.TrimSpace(rec[i+1])
			s, ok := auditSettings[strings.ToLower(setting)]
			if !ok {
				// shortcut: English and German only, add a language when a host shows one.
				return ActualAuditPolicy{}, fmt.Errorf("auditpol gave the setting %q, which Conn3x doesn't know in this host's language", setting)
			}
			return ActualAuditPolicy{GUID: strings.ToUpper(strings.TrimSpace(f)), Success: s[0], Failure: s[1]}, nil
		}
	}
	return ActualAuditPolicy{}, fmt.Errorf("auditpol's answer had no subcategory in it: %q", out)
}

// ReadAuditPolicy reads one subcategory, by its GUID or its name in the
// host's language.
func ReadAuditPolicy(ctx context.Context, r ps.Runner, subcategory string) (ActualAuditPolicy, error) {
	if !auditSubcategory.MatchString(subcategory) {
		return ActualAuditPolicy{}, fmt.Errorf("%q isn't an audit policy subcategory's name or GUID", subcategory)
	}
	res, err := ps.Read(ctx, r, script("read_audit_policy.ps1"), map[string]any{"subcategory": subcategory})
	if err != nil {
		return ActualAuditPolicy{}, err
	}
	var a struct {
		Code int    `json:"code"`
		Text string `json:"text"`
	}
	if err := json.Unmarshal(res.Value, &a); err != nil {
		return ActualAuditPolicy{}, fmt.Errorf("reading audit policy %s: the host's answer wasn't valid", subcategory)
	}
	if a.Code != 0 {
		return ActualAuditPolicy{}, fmt.Errorf("reading audit policy %s: auditpol exited %d: %s; give the subcategory's name in the host's language, or its GUID", subcategory, a.Code, strings.TrimSpace(a.Text))
	}
	act, err := parseAuditPolicy(a.Text)
	if err != nil {
		return ActualAuditPolicy{}, fmt.Errorf("reading audit policy %s: %w", subcategory, err)
	}
	return act, nil
}

// Matches reports whether the subcategory has every setting p sets.
func (p AuditPolicy) Matches(a ActualAuditPolicy) bool {
	return (p.Success == nil || *p.Success == a.Success) && (p.Failure == nil || *p.Failure == a.Failure)
}

// ApplyAuditPolicy sets what p sets on the subcategory with this GUID, and
// nothing else.
func ApplyAuditPolicy(ctx context.Context, r ps.Runner, p AuditPolicy, guid string) error {
	if err := p.Validate(); err != nil {
		return err
	}
	if !auditGUID.MatchString(guid) {
		return fmt.Errorf("audit policy %s: the host gave %q as its GUID", p.Subcategory, guid)
	}
	flag := func(b *bool) string {
		switch {
		case b == nil:
			return ""
		case *b:
			return "enable"
		}
		return "disable"
	}
	_, err := ps.Apply(ctx, r, script("apply_audit_policy.ps1"), map[string]any{"guid": guid, "success": flag(p.Success), "failure": flag(p.Failure)}, 2*time.Minute)
	return err
}
