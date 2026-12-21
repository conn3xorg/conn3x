// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

// Package system sets host-wide basics: kernel parameters, the hostname and
// the time zone.
package system

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/opentofu/opentofu/internal/conn3x/modules"
	"github.com/opentofu/opentofu/internal/conn3x/modules/file"
	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

var sysctlKey = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*([./][A-Za-z0-9_-]+)+$`)

// Sysctl is one kernel parameter, kept in its own file in /etc/sysctl.d.
type Sysctl struct{ Key, Value string }

// Validate checks a Sysctl before anything is written.
func (s Sysctl) Validate() error {
	if !sysctlKey.MatchString(s.Key) {
		return fmt.Errorf("name %q is not a sysctl key such as net.ipv4.ip_forward", s.Key)
	}
	if strings.TrimSpace(s.Value) == "" {
		return errors.New("value must not be empty")
	}
	if strings.ContainsAny(s.Value, "\r\n") {
		return errors.New("value must be a single line")
	}
	return nil
}

// Path is the drop-in file that keeps the setting across reboots. A / in a
// key (an interface name such as eth0/100) is not allowed in a file name.
func (s Sysctl) Path() string {
	return "/etc/sysctl.d/90-conn3x-" + strings.ReplaceAll(s.Key, "/", "_") + ".conf"
}

// Content renders the drop-in file.
func (s Sysctl) Content() string {
	return fmt.Sprintf("# Managed by Conn3x.\n%s = %s\n", s.Key, normalize(s.Value))
}

// Matches reports whether live, as printed by sysctl -n, is the wanted value.
func (s Sysctl) Matches(live string) bool { return normalize(live) == normalize(s.Value) }

func normalize(v string) string { return strings.Join(strings.Fields(v), " ") }

// ReadSysctl returns the live value of a key.
func ReadSysctl(ctx context.Context, r modules.Runner, key string) (string, error) {
	res, err := r.Run(ctx, "sysctl -n -- "+ssh.Quote(key), nil)
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		return "", fmt.Errorf("sysctl %s: %s", key, strings.TrimSpace(string(res.Stderr)))
	}
	return string(res.Stdout), nil
}

// ApplySysctl writes the drop-in file and loads it into the running kernel.
// Some minimal images, such as Rocky Linux's ubi-init, have no /etc/sysctl.d,
// so it is created first. Some sysctl builds, such as Ubuntu 24.04's, exit 0
// when the kernel refuses a key, so the running value is read back after.
func ApplySysctl(ctx context.Context, r modules.Runner, s Sysctl) error {
	if err := s.Validate(); err != nil {
		return err
	}
	if res, err := r.Run(ctx, "mkdir -p -m 0755 /etc/sysctl.d", nil); err != nil {
		return err
	} else if res.ExitCode != 0 {
		return fmt.Errorf("creating /etc/sysctl.d: %s", strings.TrimSpace(string(res.Stderr)))
	}
	if err := file.Apply(ctx, r, file.Desired{Path: s.Path(), Content: s.Content(), Mode: "0644", Owner: "root", Group: "root"}); err != nil {
		return err
	}
	if err := check(r.Run(ctx, "sysctl -p "+ssh.Quote(s.Path()), nil)); err != nil {
		return err
	}
	live, err := ReadSysctl(ctx, r, s.Key)
	if err != nil {
		return err
	}
	if !s.Matches(live) {
		return fmt.Errorf("the kernel kept %q after loading %s; the key may be read-only on this host, as in a container", normalize(live), s.Path())
	}
	return nil
}

var hostLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// ValidateHostname checks a name against RFC 1123 and Linux's 64-byte limit.
func ValidateHostname(name string) error {
	if name == "" || len(name) > 64 {
		return fmt.Errorf("hostname %q must be 1 to 64 characters", name)
	}
	for _, label := range strings.Split(name, ".") {
		if !hostLabel.MatchString(label) {
			return fmt.Errorf("hostname %q may only use letters, digits and inner hyphens between dots", name)
		}
	}
	return nil
}

// ReadHostname returns the name in /etc/hostname and the running kernel's.
func ReadHostname(ctx context.Context, r modules.Runner) (static, live string, err error) {
	res, err := r.Run(ctx, "cat /etc/hostname 2>/dev/null; echo; uname -n", nil)
	if err != nil {
		return "", "", err
	}
	lines := strings.Split(strings.TrimSpace(string(res.Stdout)), "\n")
	return strings.TrimSpace(lines[0]), strings.TrimSpace(lines[len(lines)-1]), nil
}

// ApplyHostname sets the hostname now and across reboots.
func ApplyHostname(ctx context.Context, r modules.Runner, name string) error {
	if err := ValidateHostname(name); err != nil {
		return err
	}
	return check(r.Run(ctx, "hostnamectl set-hostname "+ssh.Quote(name), nil))
}

var zoneName = regexp.MustCompile(`^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+)*$`)

// ValidateTimezone checks the shape of an IANA zone name such as Europe/Dublin.
func ValidateTimezone(zone string) error {
	if !zoneName.MatchString(zone) {
		return fmt.Errorf("time zone %q is not an IANA name such as Europe/Dublin or UTC", zone)
	}
	return nil
}

// ReadTimezone returns the zone /etc/localtime points at, or "" if none.
func ReadTimezone(ctx context.Context, r modules.Runner) (string, error) {
	res, err := r.Run(ctx, "readlink /etc/localtime", nil)
	if err != nil {
		return "", err
	}
	return zoneFromLink(string(res.Stdout)), nil
}

func zoneFromLink(link string) string {
	link = strings.TrimSpace(link)
	if i := strings.Index(link, "zoneinfo/"); i >= 0 {
		return link[i+len("zoneinfo/"):]
	}
	return link
}

// ApplyTimezone points /etc/localtime at the zone. It uses timedatectl where
// systemd-timedated runs, and links the file itself where it does not.
func ApplyTimezone(ctx context.Context, r modules.Runner, zone string) error {
	if err := ValidateTimezone(zone); err != nil {
		return err
	}
	q := ssh.Quote(zone)
	script := fmt.Sprintf(`test -f /usr/share/zoneinfo/%[1]s || { echo "unknown time zone %[1]s; is the tzdata package installed?" >&2; exit 1; }
timedatectl set-timezone %[1]s 2>/dev/null || ln -sfn /usr/share/zoneinfo/%[1]s /etc/localtime || exit 1
if [ -f /etc/timezone ]; then echo %[1]s > /etc/timezone; fi`, q)
	return check(r.Run(ctx, script, nil))
}

var localeName = regexp.MustCompile(`^(C|POSIX|C\.[A-Za-z0-9-]+|[a-z]{2,3}(_[A-Z]{2})?(\.[A-Za-z0-9-]+)?(@[a-z]+)?)$`)

// ValidateLocale checks the shape of a locale name such as en_US.UTF-8.
func ValidateLocale(name string) error {
	if !localeName.MatchString(name) {
		return fmt.Errorf("locale %q is not a name such as en_US.UTF-8 or C.UTF-8", name)
	}
	return nil
}

// NormalizeLocale spells a locale the way locale -a does, so en_US.UTF-8
// and en_US.utf8 compare equal.
func NormalizeLocale(name string) string {
	base, enc, ok := strings.Cut(name, ".")
	if !ok {
		return name
	}
	mod := ""
	if i := strings.Index(enc, "@"); i >= 0 {
		enc, mod = enc[:i], enc[i:]
	}
	return base + "." + strings.ToLower(strings.ReplaceAll(enc, "-", "")) + mod
}

// ReadLocale returns the system's LANG from the file ApplyLocale writes:
// /etc/default/locale where update-locale exists (Debian family), else
// /etc/locale.conf. It returns "" if LANG isn't set.
func ReadLocale(ctx context.Context, r modules.Runner) (string, error) {
	res, err := r.Run(ctx, "if command -v update-locale >/dev/null 2>&1; then cat /etc/default/locale; else cat /etc/locale.conf; fi 2>/dev/null; true", nil)
	if err != nil {
		return "", err
	}
	return langFrom(string(res.Stdout)), nil
}

func langFrom(conf string) string {
	for _, line := range strings.Split(conf, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "LANG="); ok {
			return strings.Trim(v, `"'`)
		}
	}
	return ""
}

// ApplyLocale sets the system's LANG. A locale that isn't installed is
// generated where locale-gen exists (Debian, Ubuntu): it's enabled in
// /etc/locale.gen and built alone with localedef, so other compiled locales
// stay. On the Red Hat family it needs its glibc-langpack package first.
func ApplyLocale(ctx context.Context, r modules.Runner, name string) error {
	if err := ValidateLocale(name); err != nil {
		return err
	}
	script := fmt.Sprintf(`set -e
want=%[1]s
have() { locale -a 2>/dev/null | sed 's/\.utf-*8/.utf8/I' | grep -qix -- "$(printf '%%s' "$want" | sed 's/\.utf-*8/.utf8/I')"; }
if ! have; then
  if command -v locale-gen >/dev/null 2>&1; then
    if [ -f /etc/locale.gen ]; then
      grep -q "^[# ]*$want " /etc/locale.gen && sed -i "s/^[# ]*\($want \)/\1/" /etc/locale.gen || echo "$want UTF-8" >> /etc/locale.gen
      # Build just this locale, the way locale-gen builds each line. A bare
      # locale-gen deletes every compiled locale locale.gen doesn't list,
      # such as ones made with localedef or from locales-all (#2272).
      charset=$(sed -n "s/^$want[[:space:]][[:space:]]*\([^[:space:]]*\).*/\1/p" /etc/locale.gen | head -n 1)
      # locale-gen skips a line with no charset; building one would silently give ASCII.
      if [ -z "$charset" ]; then echo "/etc/locale.gen names $want with no charset; add one, such as UTF-8" >&2; exit 1; fi
      base=${want%%%%.*}; base=${base%%%%@*}
      at=${want#*@}; if [ "$at" = "$want" ]; then at=; else at="@$at"; fi
      if [ -e "/usr/local/share/i18n/locales/$want" ]; then input="/usr/local/share/i18n/locales/$want"
      elif [ -e "/usr/share/i18n/locales/$want" ]; then input=$want
      elif [ -e "/usr/local/share/i18n/locales/$base$at" ]; then input="/usr/local/share/i18n/locales/$base$at"
      else input=$base$at; fi
      alias=; if [ -r /usr/share/locale/locale.alias ]; then alias=/usr/share/locale/locale.alias; fi
      # -c and || : as locale-gen does: localedef exits non-zero on warnings; have() below decides.
      # Newer locale-gen sets I18NPATH so a custom locale can copy another from /usr/local.
      i18n=; if [ -d /usr/local/share/i18n/locales ]; then i18n=/usr/local/share/i18n/; fi
      ${i18n:+env I18NPATH="$i18n"} localedef -i "$input" -c -f "$charset" ${alias:+-A "$alias"} "$want" >/dev/null || :
    else
      locale-gen "$want" >/dev/null
    fi
  fi
fi
if ! have; then
  lang=${want%%%%_*}
  echo "locale $want isn't installed; on the Red Hat family add a package step for glibc-langpack-$lang first" >&2
  exit 1
fi
if command -v update-locale >/dev/null 2>&1; then
  update-locale LANG="$want"
elif localectl set-locale LANG="$want" 2>/dev/null; then
  :
else
  printf 'LANG=%%s
' "$want" > /etc/locale.conf
fi`, ssh.Quote(name))
	return check(r.Run(ctx, script, nil))
}

func check(res ssh.Result, err error) error {
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return errors.New(strings.TrimSpace(string(res.Stderr) + string(res.Stdout)))
	}
	return nil
}
