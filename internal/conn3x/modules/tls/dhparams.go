// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package tls

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/opentofu/opentofu/internal/conn3x/modules"
	"github.com/opentofu/opentofu/internal/conn3x/modules/file"
	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

var dhParamsSize = regexp.MustCompile(`^\s*DH Parameters: \(([0-9]+) bit\)$`)

// DHParams is a Diffie-Hellman parameter file generated on the host.
type DHParams struct {
	Path               string
	Size               int
	NamedGroup         string // an RFC 7919 group such as "ffdhe3072"; excludes Size
	Mode, Owner, Group string
}

func (d DHParams) WithDefaults() DHParams {
	if d.NamedGroup != "" {
		d.Size, _ = strconv.Atoi(strings.TrimPrefix(d.NamedGroup, "ffdhe"))
	}
	if d.Size == 0 {
		d.Size = 2048
	}
	return d
}

func (d DHParams) Validate() error {
	if d.NamedGroup != "" {
		if d.Size != 0 {
			return fmt.Errorf("set size or named_group, not both: named_group %q fixes the size", d.NamedGroup)
		}
		if _, ok := ffdhePrimes[d.NamedGroup]; !ok {
			return fmt.Errorf("named_group %q must be one of ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144 or ffdhe8192", d.NamedGroup)
		}
	}
	d = d.WithDefaults()
	if err := absolute("path", d.Path); err != nil {
		return err
	}
	if d.Size < 2048 || d.Size > 8192 || d.Size%256 != 0 {
		return fmt.Errorf("size %d must be a multiple of 256 from 2048 to 8192 bits", d.Size)
	}
	if d.Mode != "" && !modeOctal.MatchString(d.Mode) {
		return fmt.Errorf("mode %q must be four octal digits, like \"0644\"", d.Mode)
	}
	return nil
}

type DHParamsState struct {
	Exists             bool
	Size               int
	NamedGroup         string // the RFC 7919 group whose p and g the file holds, or ""
	Mode, Owner, Group string
}

// paramsMatch reports whether the file's parameters are the requested ones.
// With NamedGroup, p and g must be that group's. Without it, any valid
// parameters of the requested size do, so a named-group file of that size is
// accepted: files written before named_group existed keep planning in sync.
func (d DHParams) paramsMatch(s DHParamsState) bool {
	if d.NamedGroup != "" {
		return s.NamedGroup == d.NamedGroup
	}
	return s.Size == d.Size
}

func (d DHParams) Matches(s DHParamsState) bool {
	d = d.WithDefaults()
	return s.Exists && d.paramsMatch(s) && (d.Mode == "" || s.Mode == d.Mode) &&
		(d.Owner == "" || s.Owner == d.Owner) && (d.Group == "" || s.Group == d.Group)
}

// ReadDHParams reads the file's size from openssl's first text line and
// checks the PEM openssl prints after it with dhParams. Files OpenSSL cannot
// parse, and weak parameters, are reported as existing with size zero, so
// apply can replace them with valid parameters.
func ReadDHParams(ctx context.Context, r modules.Runner, p string) (DHParamsState, error) {
	script := modules.Settled + fmt.Sprintf(`p=%s
route_settled "$p" || exit 0
[ -e "$p" ] || exit 0
[ -f "$p" ] || { echo "$p is not a regular file" >&2; exit 1; }
stat -c '%%a %%U %%G' -- "$p"
command -v openssl >/dev/null 2>&1 || { echo "openssl isn't installed; add a package step for it first" >&2; exit 1; }
openssl dhparam -in "$p" -text 2>/dev/null || true`, ssh.Quote(p))
	res, err := r.Run(ctx, modules.Guard(script, modules.Follow(p)), nil)
	if err := check(res, err); err != nil {
		return DHParamsState{}, err
	}
	out := string(res.Stdout)
	if strings.TrimSpace(out) == "" {
		return DHParamsState{}, nil
	}
	first, rest, _ := strings.Cut(out, "\n")
	f := strings.Fields(first)
	if len(f) != 3 {
		return DHParamsState{}, fmt.Errorf("reading %s: unexpected stat output %q", p, first)
	}
	s := DHParamsState{Exists: true, Mode: strings.Repeat("0", max(0, 4-len(f[0]))) + f[0], Owner: f[1], Group: f[2]}
	line, _, _ := strings.Cut(rest, "\n")
	if m := dhParamsSize.FindStringSubmatch(line); m != nil {
		// Weak parameters read as size zero, like unreadable ones, so apply
		// replaces them whatever was asked for.
		if group, ok := dhParams([]byte(rest)); ok {
			s.Size, _ = strconv.Atoi(m[1])
			s.NamedGroup = group
		}
	}
	return s, nil
}

func ApplyDHParams(ctx context.Context, r modules.Runner, d DHParams) error {
	if err := d.Validate(); err != nil {
		return err
	}
	d = d.WithDefaults()
	have, err := ReadDHParams(ctx, r, d.Path)
	if err != nil {
		return err
	}
	write := fmt.Sprintf(`openssl dhparam -out "$tmp" %d 2>&1 >/dev/null`, d.Size)
	mode := d.Mode
	if mode == "" {
		mode = "0644"
		if have.Exists {
			mode = have.Mode
		}
	}
	switch {
	case have.Exists && d.paramsMatch(have):
		write = `cp -- "$p" "$tmp"`
	case d.NamedGroup != "":
		// Conn3x writes the RFC bytes itself: OpenSSL 1.1.1 has no group: pkeyopt.
		write = `printf '%s' ` + ssh.Quote(ffdhePEM(d.NamedGroup)) + ` >"$tmp"`
	}
	script := fmt.Sprintf(`set -e
umask 077
p=%[1]s
[ ! -L "$p" ] || { echo "$p is a link; DH parameters go in a regular file" >&2; exit 1; }
command -v openssl >/dev/null 2>&1 || { echo "openssl isn't installed; add a package step for it first" >&2; exit 1; }
mkdir -p -- "$(dirname -- "$p")"
tmp=$(mktemp "$(dirname -- "$p")/.conn3x.XXXXXX")
trap 'rm -f -- "$tmp"' EXIT
%[2]s
chmod %[3]s "$tmp"
%[4]s`+file.SyncFile+`
`+file.Replace+`
trap - EXIT
`+file.SyncDir+`
if command -v restorecon >/dev/null 2>&1; then restorecon -- "$p" 2>/dev/null || true; fi`,
		ssh.Quote(d.Path), write, mode, file.Ownership(d.Owner, d.Group))
	res, err := r.Run(ctx, modules.GuardWrite(script, modules.Write{Owner: d.Owner, Group: d.Group, Path: d.Path}, modules.Parent(d.Path)), nil)
	if err := check(res, err); err != nil {
		return err
	}
	got, err := ReadDHParams(ctx, r, d.Path)
	if err != nil {
		return err
	}
	if !d.Matches(got) {
		want := fmt.Sprintf("%d-bit DH parameters", d.Size)
		if d.NamedGroup != "" {
			want = d.NamedGroup + " parameters"
		}
		return fmt.Errorf("%s doesn't hold the requested %s after writing it: found %d bits, mode %s, owner %s:%s", d.Path, want, got.Size, got.Mode, got.Owner, got.Group)
	}
	return nil
}

func DeleteDHParams(ctx context.Context, r modules.Runner, p string) error {
	return file.Delete(ctx, r, p)
}
