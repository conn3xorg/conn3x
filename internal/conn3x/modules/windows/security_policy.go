// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package windows

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/opentofu/opentofu/internal/conn3x/modules/windows/ps"
)

// SecurityPolicy is one key of the local security policy, as secedit
// exports it with /areas SECURITYPOLICY: a section such as System Access or
// Registry Values, a key in it, and the value as secedit prints it, such as
// 14, "Guest" or 4,1.
type SecurityPolicy struct {
	Section, Key, Value string
}

// Validate checks a policy key before anything reaches a host. Whether the
// host's policy has the section is for ReadSecurityPolicy to say.
func (p SecurityPolicy) Validate() error {
	for what, v := range map[string]string{"section": p.Section, "key": p.Key, "value": p.Value} {
		if strings.TrimSpace(v) == "" {
			return fmt.Errorf("%s is empty", what)
		}
		if v != strings.TrimSpace(v) || strings.ContainsFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return fmt.Errorf("%s %q starts or ends with a space, or has a control character", what, v)
		}
	}
	switch {
	case strings.EqualFold(p.Section, "Privilege Rights"):
		return errors.New("Privilege Rights is the user rights: use windows_user_right, which sets them through LSA, by SID")
	case strings.EqualFold(p.Section, "Unicode"), strings.EqualFold(p.Section, "Version"):
		return fmt.Errorf("[%s] describes secedit's file, not a policy", p.Section)
	case strings.ContainsAny(p.Section, "[]"):
		return fmt.Errorf("section %q has a bracket", p.Section)
	case strings.ContainsAny(p.Key, "=[]") || strings.HasPrefix(p.Key, ";"):
		return fmt.Errorf("key %q has =, a bracket or a leading ;", p.Key)
	}
	return nil
}

// ActualSecurityPolicy is the key as the host's policy has it. Section and
// Key are spelled as secedit spells them; Key is the configured one when the
// section doesn't have it.
type ActualSecurityPolicy struct {
	Section, Key, Value string
	Exists              bool
}

// Matches reports whether the host has the configured value. Values compare
// as Ansible's win_security_policy compares them: one pair of quotes around
// the whole value doesn't count, and numbers compare as numbers.
func (p SecurityPolicy) Matches(a ActualSecurityPolicy) bool {
	return a.Exists && secpolValue(p.Value) == secpolValue(a.Value)
}

func secpolValue(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		v = v[1 : len(v)-1]
	}
	if v != "" && strings.Trim(v, "0123456789") == "" {
		if v = strings.TrimLeft(v, "0"); v == "" {
			v = "0"
		}
	}
	return v
}

// iniSection is one [section] of secedit's file, keys in file order.
type iniSection struct {
	Name string
	Keys [][2]string // name, value
}

// parseSecedit reads the file secedit /export writes: UTF-16 LE with a BOM,
// CRLF, key = value. Without a UTF-16 BOM it's taken as UTF-8, as secedit
// writes when /cfg already exists without one.
func parseSecedit(b []byte) ([]iniSection, error) {
	var text string
	switch {
	case bytes.HasPrefix(b, []byte{0xFF, 0xFE}):
		if len(b)%2 != 0 {
			return nil, errors.New("secedit's file has an odd number of bytes for UTF-16")
		}
		u := make([]uint16, 0, len(b)/2-1)
		for i := 2; i < len(b); i += 2 {
			u = append(u, binary.LittleEndian.Uint16(b[i:]))
		}
		text = string(utf16.Decode(u))
	default:
		text = string(bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF}))
	}
	var out []iniSection
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || strings.HasPrefix(line, ";"):
		case strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]"):
			out = append(out, iniSection{Name: strings.TrimSpace(line[1 : len(line)-1])})
		case len(out) > 0:
			if k, v, ok := strings.Cut(line, "="); ok {
				out[len(out)-1].Keys = append(out[len(out)-1].Keys, [2]string{strings.TrimSpace(k), strings.TrimSpace(v)})
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("secedit's file has no sections")
	}
	return out, nil
}

// lookup finds the key, ignoring case as Ansible's hashtables do. A section
// the policy doesn't have is an error, as it is in Ansible.
func (p SecurityPolicy) lookup(ini []iniSection) (ActualSecurityPolicy, error) {
	for _, s := range ini {
		if !strings.EqualFold(s.Name, p.Section) {
			continue
		}
		for _, kv := range s.Keys {
			if strings.EqualFold(kv[0], p.Key) {
				return ActualSecurityPolicy{Section: s.Name, Key: kv[0], Value: kv[1], Exists: true}, nil
			}
		}
		return ActualSecurityPolicy{Section: s.Name, Key: p.Key}, nil
	}
	var names []string
	for _, s := range ini {
		if !strings.EqualFold(s.Name, "Unicode") && !strings.EqualFold(s.Name, "Version") {
			names = append(names, s.Name)
		}
	}
	return ActualSecurityPolicy{}, fmt.Errorf("the local security policy has no [%s] section; it has %s", p.Section, strings.Join(names, ", "))
}

// ReadSecurityPolicy exports the policy with secedit and finds the key.
func ReadSecurityPolicy(ctx context.Context, r ps.Runner, p SecurityPolicy) (ActualSecurityPolicy, error) {
	res, err := ps.Read(ctx, r, script("read_security_policy.ps1"), nil)
	if err != nil {
		return ActualSecurityPolicy{}, err
	}
	var enc string
	if err := json.Unmarshal(res.Value, &enc); err != nil || enc == "" {
		return ActualSecurityPolicy{}, errors.New("reading the local security policy: the host's answer wasn't valid")
	}
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return ActualSecurityPolicy{}, errors.New("reading the local security policy: the host's answer wasn't valid")
	}
	ini, err := parseSecedit(raw)
	if err != nil {
		return ActualSecurityPolicy{}, fmt.Errorf("reading the local security policy: %w", err)
	}
	return p.lookup(ini)
}

// securityPolicyINF is the file secedit /configure takes to set one key:
// UTF-16 LE with a BOM and CRLF, as secedit writes its own. a spells the
// section and key as the host does.
func securityPolicyINF(p SecurityPolicy, a ActualSecurityPolicy) []byte {
	text := "[Unicode]\r\nUnicode=yes\r\n[Version]\r\nsignature=\"$CHICAGO$\"\r\nRevision=1\r\n[" + a.Section + "]\r\n" + a.Key + " = " + p.Value + "\r\n"
	out := []byte{0xFF, 0xFE}
	for _, c := range utf16.Encode([]rune(text)) {
		out = binary.LittleEndian.AppendUint16(out, c)
	}
	return out
}

// ApplySecurityPolicy sets the key with secedit /configure. secedit
// doesn't fail on a key it doesn't know, so the caller reads it back.
func ApplySecurityPolicy(ctx context.Context, r ps.Runner, p SecurityPolicy, a ActualSecurityPolicy) error {
	if err := p.Validate(); err != nil {
		return err
	}
	if a.Section == "" {
		return fmt.Errorf("the local security policy has no [%s] section", p.Section)
	}
	_, err := ps.Apply(ctx, r, script("apply_security_policy.ps1"), map[string]any{"inf": base64.StdEncoding.EncodeToString(securityPolicyINF(p, a))}, 2*time.Minute)
	return err
}
