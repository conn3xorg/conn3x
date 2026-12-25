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
	"slices"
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

// LocaleGen is one locale generated on the host without changing LANG.
type LocaleGen struct {
	Name   string
	Absent bool
}

// Validate checks a LocaleGen before anything runs on the host.
func (g LocaleGen) Validate() error {
	return ValidateLocale(g.Name)
}

// LocaleListHas reports whether output from locale -a lists name, comparing
// encodings the way locale -a spells them (for example de_DE.utf8 matches
// de_DE.UTF-8).
func LocaleListHas(output, name string) bool {
	want := NormalizeLocale(name)
	for _, line := range strings.Split(output, "\n") {
		if line = strings.TrimSpace(line); line != "" && NormalizeLocale(line) == want {
			return true
		}
	}
	return false
}

// ReadLocaleGen reports whether locale -a lists name on the host.
func ReadLocaleGen(ctx context.Context, r modules.Runner, name string) (bool, error) {
	if err := ValidateLocale(name); err != nil {
		return false, err
	}
	res, err := r.Run(ctx, "locale -a", nil)
	if err != nil {
		return false, err
	}
	if res.ExitCode != 0 {
		return false, fmt.Errorf("locale -a: %s", strings.TrimSpace(string(res.Stderr)))
	}
	return LocaleListHas(string(res.Stdout), name), nil
}

const localeGenPath = "/etc/locale.gen"

// ErrNoLocaleGen is returned when a host has no locale-gen command, as on
// the Red Hat family where locales come from glibc-langpack-* packages.
var ErrNoLocaleGen = errors.New("locale-gen isn't installed")

// ErrBuiltinLocale is returned when trying to remove a locale glibc always
// ships (C, POSIX, C.UTF-8).
var ErrBuiltinLocale = errors.New("locale is built in")

// isBuiltinLocale reports whether name is a locale glibc always ships and
// can't be removed by locale_gen.
func isBuiltinLocale(name string) bool {
	switch NormalizeLocale(name) {
	case "C", "POSIX", "C.utf8":
		return true
	}
	return false
}

// localeLang returns the language prefix of a locale name, such as "de" from
// "de_DE.UTF-8", used to name the glibc-langpack-* package on Red Hat hosts.
func localeLang(name string) string {
	if i := strings.IndexAny(name, "_.@"); i >= 0 {
		return name[:i]
	}
	return name
}

// localeCharset returns the charset column to append to /etc/locale.gen when
// name isn't listed there yet.
func localeCharset(name string) string {
	_, enc, ok := strings.Cut(name, ".")
	if !ok {
		return "UTF-8"
	}
	if i := strings.Index(enc, "@"); i >= 0 {
		enc = enc[:i]
	}
	if enc == "" {
		return "UTF-8"
	}
	return enc
}

// localeGenLineNames returns the normalized locale names a /etc/locale.gen
// or supported.d entry generates. A line without a codeset in its first column
// (such as "de_DE ISO-8859-1" or "de_DE@euro ISO-8859-15") produces both the
// bare name and the name with the charset column inserted.
func localeGenLineNames(fields []string) []string {
	if len(fields) == 0 || len(fields) > 2 {
		return nil
	}
	first := NormalizeLocale(fields[0])
	if len(fields) == 2 && !strings.Contains(fields[0], ".") {
		base, mod, hasMod := strings.Cut(fields[0], "@")
		withEnc := base + "." + fields[1]
		if hasMod {
			withEnc += "@" + mod
		}
		if second := NormalizeLocale(withEnc); second != first {
			return []string{first, second}
		}
	}
	return []string{first}
}

// enabledLocaleNames returns every normalized locale name enabled by active
// lines in a locale.gen-formatted file.
func enabledLocaleNames(content string) map[string]bool {
	out := map[string]bool{}
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimLeft(line, " \t")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		for _, n := range localeGenLineNames(strings.Fields(trimmed)) {
			out[n] = true
		}
	}
	return out
}

// editLocaleGen enables (absent=false) or comments out (absent=true) name in
// the contents of /etc/locale.gen, returning the updated text, whether
// anything changed, and (when absent is true) the normalized locale names
// covered by the lines that were commented out.
func editLocaleGen(content, name string, absent bool) (string, bool, []string) {
	raw := strings.TrimSuffix(content, "\n")
	var lines []string
	if raw != "" {
		lines = strings.Split(raw, "\n")
	}
	want := NormalizeLocale(name)

	if absent {
		changed := false
		var matched []string
		for i, line := range lines {
			trimmed := strings.TrimLeft(line, " \t")
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			fields := strings.Fields(trimmed)
			names := localeGenLineNames(fields)
			if slices.Contains(names, want) {
				lines[i] = "# " + trimmed
				changed = true
				matched = append(matched, names...)
			}
		}
		if !changed {
			return content, false, nil
		}
		return strings.Join(lines, "\n") + "\n", true, matched
	}

	commentIdx := -1
	commentBody := ""
	for i, line := range lines {
		trimmed := strings.TrimLeft(line, " \t")
		if trimmed == "" {
			continue
		}
		if !strings.HasPrefix(trimmed, "#") {
			if slices.Contains(localeGenLineNames(strings.Fields(trimmed)), want) {
				return content, false, nil
			}
			continue
		}
		if commentIdx >= 0 {
			continue
		}
		body := strings.TrimLeft(strings.TrimPrefix(trimmed, "#"), " \t")
		fields := strings.Fields(body)
		// Commented locale entries always carry "<locale> <charset>"; prose
		// comments with more words are skipped.
		if len(fields) == 2 && slices.Contains(localeGenLineNames(fields), want) {
			commentIdx = i
			commentBody = body
		}
	}
	if commentIdx >= 0 {
		lines[commentIdx] = commentBody
	} else {
		lines = append(lines, name+" "+localeCharset(name))
	}
	return strings.Join(lines, "\n") + "\n", true, nil
}

const supportedDFileMarker = "===CONN3X_FILE=== "

// readSupportedD reads regular, non-symlink files under
// /var/lib/locales/supported.d without modifying them.
func readSupportedD(ctx context.Context, r modules.Runner) ([]struct{ path, content string }, error) {
	script := fmt.Sprintf(`if [ -d /var/lib/locales/supported.d ]; then
  for f in /var/lib/locales/supported.d/*; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    printf '%s%%s\n' "$f"
    cat "$f"
    printf '\n'
  done
fi`, supportedDFileMarker)
	res, err := r.Run(ctx, script, nil)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("reading /var/lib/locales/supported.d: %s", strings.TrimSpace(string(res.Stderr)))
	}
	var files []struct{ path, content string }
	var curPath string
	var curLines []string
	flush := func() {
		if curPath != "" {
			files = append(files, struct{ path, content string }{curPath, strings.Join(curLines, "\n")})
		}
	}
	for _, line := range strings.Split(string(res.Stdout), "\n") {
		if p, ok := strings.CutPrefix(line, supportedDFileMarker); ok {
			flush()
			curPath = p
			curLines = nil
			continue
		}
		if curPath != "" {
			curLines = append(curLines, line)
		}
	}
	flush()
	return files, nil
}

// owningPackage returns the package that owns path according to dpkg-query
// or rpm, or "" if the path isn't owned by any package.
func owningPackage(ctx context.Context, r modules.Runner, path string) string {
	script := fmt.Sprintf(`if command -v dpkg-query >/dev/null 2>&1; then
  dpkg-query -S %[1]s 2>/dev/null || true
elif command -v rpm >/dev/null 2>&1; then
  rpm -qf --qf '%%{NAME}\n' %[1]s 2>/dev/null || true
fi`, ssh.Quote(path))
	res, err := r.Run(ctx, script, nil)
	if err != nil || res.ExitCode != 0 {
		return ""
	}
	line := strings.TrimSpace(strings.Split(strings.TrimSpace(string(res.Stdout)), "\n")[0])
	if line == "" {
		return ""
	}
	if pkg, _, ok := strings.Cut(line, ":"); ok {
		return strings.TrimSpace(pkg)
	}
	return line
}

// listLocaleArchive returns the entries stored in /usr/lib/locale/locale-archive,
// or nil if no archive file exists.
func listLocaleArchive(ctx context.Context, r modules.Runner) ([]string, error) {
	res, err := r.Run(ctx, "if [ -f /usr/lib/locale/locale-archive ]; then localedef --list-archive; fi", nil)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("localedef --list-archive: %s", strings.TrimSpace(string(res.Stderr)))
	}
	var out []string
	for _, line := range strings.Split(string(res.Stdout), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out, nil
}

// listLocaleDirs returns non-symlink directory names directly under /usr/lib/locale.
func listLocaleDirs(ctx context.Context, r modules.Runner) ([]string, error) {
	res, err := r.Run(ctx, `if [ -d /usr/lib/locale ]; then
  for d in /usr/lib/locale/*; do
    [ -d "$d" ] && [ ! -L "$d" ] || continue
    printf '%s\n' "${d#/usr/lib/locale/}"
  done
fi`, nil)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("listing /usr/lib/locale: %s", strings.TrimSpace(string(res.Stderr)))
	}
	var out []string
	for _, line := range strings.Split(string(res.Stdout), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out, nil
}

// activeLocaleCharset returns the charset column of the first active line in
// content matching name. When the line names the locale with no charset, it
// returns ("", true).
func activeLocaleCharset(content, name string) (string, bool) {
	want := NormalizeLocale(name)
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimLeft(line, " \t")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		if slices.Contains(localeGenLineNames(fields), want) {
			if len(fields) < 2 {
				return "", true
			}
			return fields[1], true
		}
	}
	return "", false
}

// buildSingleLocale compiles one locale with localedef, mirroring Debian's
// per-entry locale-gen logic so unrelated compiled locales stay intact (#2272).
func buildSingleLocale(ctx context.Context, r modules.Runner, name, charset string) error {
	script := fmt.Sprintf(`set -e
want=%s
charset=%s
base=${want%%%%.*}; base=${base%%%%@*}
at=${want#*@}; if [ "$at" = "$want" ]; then at=; else at="@$at"; fi
if [ -e "/usr/local/share/i18n/locales/$want" ]; then input="/usr/local/share/i18n/locales/$want"
elif [ -e "/usr/share/i18n/locales/$want" ]; then input=$want
elif [ -e "/usr/local/share/i18n/locales/$base$at" ]; then input="/usr/local/share/i18n/locales/$base$at"
else input=$base$at; fi
alias=; if [ -r /usr/share/locale/locale.alias ]; then alias=/usr/share/locale/locale.alias; fi
# -c and || : as locale-gen does: localedef exits non-zero on warnings; locale -a below decides.
# Newer locale-gen sets I18NPATH so a custom locale can copy another from /usr/local.
i18n=; if [ -d /usr/local/share/i18n/locales ]; then i18n=/usr/local/share/i18n/; fi
${i18n:+env I18NPATH="$i18n"} localedef -i "$input" -c -f "$charset" ${alias:+-A "$alias"} "$want" >/dev/null || :`,
		ssh.Quote(name), ssh.Quote(charset))
	return check(r.Run(ctx, script, nil))
}

// ApplyLocaleGen generates name on the host, or removes it when Absent is
// true. On Debian and Ubuntu, generating enables the locale in /etc/locale.gen
// and builds just that locale with localedef so unrelated compiled locales
// stay intact; removing comments it out in /etc/locale.gen (even when not
// currently compiled, so a later full locale-gen won't rebuild it) and deletes
// only that locale with localedef --delete-from-archive. Built-in locales
// fail with ErrBuiltinLocale, and package-owned locales fail without touching
// package files. On the Red Hat family there is no locale-gen, so it fails
// with ErrNoLocaleGen naming the glibc-langpack-* package to manage with a
// package step instead.
func ApplyLocaleGen(ctx context.Context, r modules.Runner, g LocaleGen) error {
	if err := g.Validate(); err != nil {
		return err
	}
	have, err := ReadLocaleGen(ctx, r, g.Name)
	if err != nil {
		return err
	}
	if !g.Absent && have {
		return nil
	}
	if g.Absent && isBuiltinLocale(g.Name) {
		if !have {
			return nil
		}
		return fmt.Errorf("locale %s is built in and can't be removed (%w)", g.Name, ErrBuiltinLocale)
	}

	res, err := r.Run(ctx, "if [ -L /etc/locale.gen ]; then echo symlink; else command -v locale-gen || true; fi", nil)
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return errors.New(strings.TrimSpace(string(res.Stderr) + string(res.Stdout)))
	}
	localeGenBin := strings.TrimSpace(string(res.Stdout))
	if localeGenBin == "symlink" {
		return errors.New("/etc/locale.gen is a symbolic link; refusing to overwrite it")
	}
	if localeGenBin == "" {
		if g.Absent && !have {
			return nil
		}
		if isBuiltinLocale(g.Name) {
			return fmt.Errorf("locale %s isn't installed (%w)", g.Name, ErrNoLocaleGen)
		}
		lang := localeLang(g.Name)
		if g.Absent {
			return fmt.Errorf("locale %s can't be removed (%w); on the Red Hat family remove glibc-langpack-%s with a package step instead", g.Name, ErrNoLocaleGen, lang)
		}
		return fmt.Errorf("locale %s isn't installed (%w); on the Red Hat family add a package step for glibc-langpack-%s first, or on Debian and Ubuntu install the locales package", g.Name, ErrNoLocaleGen, lang)
	}

	a, err := file.Read(ctx, r, localeGenPath)
	if err != nil {
		return err
	}
	mode, owner, group := a.Mode, a.Owner, a.Group
	if mode == "" {
		mode = "0644"
	}
	if owner == "" {
		owner = "root"
	}
	if group == "" {
		group = "root"
	}

	if g.Absent {
		if !have {
			if a.Exists {
				if updated, changed, _ := editLocaleGen(a.Content, g.Name, true); changed {
					return file.Apply(ctx, r, file.Desired{Path: localeGenPath, Content: updated, Mode: mode, Owner: owner, Group: group})
				}
			}
			return nil
		}
		return removeLocaleGen(ctx, r, g.Name, a, mode, owner, group)
	}

	updated, changed, _ := editLocaleGen(a.Content, g.Name, false)
	charset, found := activeLocaleCharset(updated, g.Name)
	if !found || charset == "" {
		return fmt.Errorf("/etc/locale.gen names %s with no charset; add one, such as UTF-8", g.Name)
	}
	wrote := false
	if changed || !a.Exists {
		if err := file.Apply(ctx, r, file.Desired{Path: localeGenPath, Content: updated, Mode: mode, Owner: owner, Group: group}); err != nil {
			return err
		}
		wrote = true
	}
	restore := func() {
		if !wrote {
			return
		}
		if a.Exists {
			_ = file.Apply(ctx, r, file.Desired{Path: localeGenPath, Content: a.Content, Mode: mode, Owner: owner, Group: group})
		} else {
			_ = file.Delete(ctx, r, localeGenPath)
		}
	}

	if err := buildSingleLocale(ctx, r, g.Name, charset); err != nil {
		restore()
		return err
	}

	// localedef exits non-zero on warnings (tolerated above), so read
	// locale -a back to confirm the locale was actually built.
	have, err = ReadLocaleGen(ctx, r, g.Name)
	if err != nil {
		restore()
		return err
	}
	if !have {
		restore()
		return fmt.Errorf("locale %s still isn't listed by locale -a after running localedef; check that it is listed in /usr/share/i18n/SUPPORTED", g.Name)
	}
	return nil
}

// removeLocaleGen removes a single locale without rebuilding locale-archive or
// touching package-owned files in /var/lib/locales/supported.d or
// /usr/lib/locale/.
func removeLocaleGen(ctx context.Context, r modules.Runner, name string, a file.Actual, mode, owner, group string) error {
	want := NormalizeLocale(name)

	// Refuse locales enabled in /var/lib/locales/supported.d/* (owned by Ubuntu
	// language-pack-* packages) rather than editing package-owned files.
	supported, err := readSupportedD(ctx, r)
	if err != nil {
		return err
	}
	for _, sf := range supported {
		if enabledLocaleNames(sf.content)[want] {
			if pkg := owningPackage(ctx, r, sf.path); pkg != "" {
				return fmt.Errorf("locale %s is provided by package %s (%s); remove that package with a package step instead", name, pkg, sf.path)
			}
			return fmt.Errorf("locale %s is enabled in %s; remove it there instead", name, sf.path)
		}
	}

	var updated string
	var changed bool
	var matched []string
	if a.Exists {
		updated, changed, matched = editLocaleGen(a.Content, name, true)
	}
	targets := map[string]bool{want: true}
	for _, m := range matched {
		targets[m] = true
	}

	// Refuse package-owned directories under /usr/lib/locale/ (such as
	// locales-all) before making any changes.
	dirs, err := listLocaleDirs(ctx, r)
	if err != nil {
		return err
	}
	var unownedDirs []string
	for _, d := range dirs {
		if !targets[NormalizeLocale(d)] || isBuiltinLocale(d) {
			continue
		}
		if strings.ContainsAny(d, "/\r\n") || d == "." || d == ".." {
			continue
		}
		dirPath := "/usr/lib/locale/" + d
		if pkg := owningPackage(ctx, r, dirPath); pkg != "" {
			return fmt.Errorf("locale %s is provided by package %s (%s); remove that package with a package step instead", name, pkg, dirPath)
		}
		unownedDirs = append(unownedDirs, dirPath)
	}

	archiveEntries, err := listLocaleArchive(ctx, r)
	if err != nil {
		return err
	}
	var toDelete []string
	for _, e := range archiveEntries {
		if targets[NormalizeLocale(e)] && !isBuiltinLocale(e) {
			toDelete = append(toDelete, e)
		}
	}

	if a.Exists && changed {
		if err := file.Apply(ctx, r, file.Desired{Path: localeGenPath, Content: updated, Mode: mode, Owner: owner, Group: group}); err != nil {
			return err
		}
	}
	restore := func() {
		if a.Exists && changed {
			_ = file.Apply(ctx, r, file.Desired{Path: localeGenPath, Content: a.Content, Mode: mode, Owner: owner, Group: group})
		}
	}

	if len(toDelete) > 0 {
		quoted := make([]string, len(toDelete))
		for i, e := range toDelete {
			quoted[i] = ssh.Quote(e)
		}
		if err := check(r.Run(ctx, "localedef --delete-from-archive "+strings.Join(quoted, " "), nil)); err != nil {
			restore()
			return err
		}
	}
	if len(unownedDirs) > 0 {
		quoted := make([]string, len(unownedDirs))
		for i, p := range unownedDirs {
			quoted[i] = ssh.Quote(p)
		}
		if err := check(r.Run(ctx, "rm -rf -- "+strings.Join(quoted, " "), nil)); err != nil {
			restore()
			return err
		}
	}

	have, err := ReadLocaleGen(ctx, r, name)
	if err != nil {
		restore()
		return err
	}
	if have {
		restore()
		return fmt.Errorf("locale %s is still listed by locale -a after removal; it may be built in or provided by a package", name)
	}
	return nil
}

// ApplyLocale sets the system's LANG. A locale that isn't installed is
// generated where locale-gen exists (Debian, Ubuntu): it's enabled in
// /etc/locale.gen and built alone with localedef, so other compiled locales
// stay. On the Red Hat family it needs its glibc-langpack package first.
func ApplyLocale(ctx context.Context, r modules.Runner, name string) error {
	if err := ApplyLocaleGen(ctx, r, LocaleGen{Name: name}); err != nil {
		return err
	}
	script := fmt.Sprintf(`set -e
want=%[1]s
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
