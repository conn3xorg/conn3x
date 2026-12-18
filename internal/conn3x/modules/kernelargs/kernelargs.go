// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

// Package kernelargs owns some of a host's kernel boot arguments: on the
// Red Hat family in every boot entry through grubby, on Debian and Ubuntu
// in GRUB_CMDLINE_LINUX.
package kernelargs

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

// Spec is the arguments a step owns: Args with these values, "" for a bare
// flag such as quiet, and Remove gone. Arguments it doesn't name are left
// as they are.
type Spec struct {
	Args   map[string]string
	Remove []string
}

// nameRE is a kernel parameter's name: module.param and the like. A
// leading - would read as an option to grubby.
var nameRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)

// valueRE keeps out what the tools below mishandle, on top of spaces,
// quotes, newlines, $ and backticks: grubby echoes arguments unquoted, so
// * ? [ would glob, and writes them through sed, where & and \ are
// special.
var valueRE = regexp.MustCompile(`^[A-Za-z0-9_.,:/=+@%~-]*$`)

// Validate checks a Spec before anything runs on a host.
func (s Spec) Validate() error {
	if len(s.Args) == 0 && len(s.Remove) == 0 {
		return errors.New("set args, remove or both")
	}
	for _, n := range s.names() {
		if !nameRE.MatchString(n) {
			return fmt.Errorf("%q isn't a kernel parameter name: use letters, digits, _, . and -, not starting with . or -", n)
		}
	}
	for n, v := range s.Args {
		if i := strings.IndexFunc(v, func(r rune) bool { return !valueRE.MatchString(string(r)) }); i >= 0 {
			return fmt.Errorf("%s's value %q holds %q: a value may hold letters, digits and _ . , : / = + @ %% ~ -, so no spaces, quotes, $, backticks or shell patterns", n, v, []rune(v[i:])[0])
		}
		if slices.Contains(s.Remove, n) {
			return fmt.Errorf("%s is in both args and remove", n)
		}
	}
	return nil
}

func (s Spec) names() []string {
	var ns []string
	for n := range s.Args {
		ns = append(ns, n)
	}
	slices.Sort(ns)
	return append(ns, s.Remove...)
}

func render(n, v string) string {
	if v == "" {
		return n
	}
	return n + "=" + v
}

func key(tok string) string {
	k, _, _ := strings.Cut(tok, "=")
	return k
}

// Satisfied reports whether a command line has every owned argument, each
// time it appears, with its value, and none of the removed ones.
func (s Spec) Satisfied(tokens []string) bool {
	seen := map[string]bool{}
	for _, t := range tokens {
		k := key(t)
		if slices.Contains(s.Remove, k) {
			return false
		}
		if v, ok := s.Args[k]; ok {
			if t != render(k, v) {
				return false
			}
			seen[k] = true
		}
	}
	return len(seen) == len(s.Args)
}

// Update is tokens with s applied as grubby applies it: a removed name and
// every other value of an owned one go; an owned argument takes the place
// of the first one with its name, or is added at the end.
func (s Spec) Update(tokens []string) []string {
	out := []string{}
	placed := map[string]bool{}
	for _, t := range tokens {
		k := key(t)
		v, owned := s.Args[k]
		switch {
		case slices.Contains(s.Remove, k):
		case owned && !placed[k]:
			out = append(out, render(k, v))
			placed[k] = true
		case !owned:
			out = append(out, t)
		}
	}
	for _, n := range s.names()[:len(s.Args)] {
		if !placed[n] {
			out = append(out, render(n, s.Args[n]))
		}
	}
	return out
}

// Family is how a host's boot arguments are kept.
type Family string

const (
	RedHat Family = "redhat"
	Debian Family = "debian"
)

// Line is one command line the next boot, or a later kernel, takes.
type Line struct {
	Where  string
	Tokens []string
}

// Host is what Read found.
type Host struct {
	Family  Family
	Running []string // /proc/cmdline
	// Configured are the lines that must hold the arguments: each boot
	// entry, /etc/kernel/cmdline and a set GRUB_CMDLINE_LINUX on the Red
	// Hat family; GRUB_CMDLINE_LINUX on Debian.
	Configured []Line
	Entries    int  // boot entries grubby listed
	DefaultSet bool // /etc/default/grub exists
	Mkconfig   string
}

// InSync reports whether every configured line has s.
func (h Host) InSync(s Spec) bool {
	return h.firstMissing(s) == "" && len(h.Configured) > 0 && (h.Family != RedHat || h.Entries > 0)
}

func (h Host) firstMissing(s Spec) string {
	for _, l := range h.Configured {
		if !s.Satisfied(l.Tokens) {
			return l.Where
		}
	}
	return ""
}

// RebootRequired reports whether the running kernel lacks s.
func (h Host) RebootRequired(s Spec) bool { return !s.Satisfied(h.Running) }

const unsupported = 3

// preamble sets fam, or stops on a host Conn3x can't manage boot arguments
// on, printing its ID. Boot entries are root's alone: as anyone else
// grubby lists none and still exits 0.
const preamble = `fam=
. /etc/os-release 2>/dev/null || true
for i in ${ID:-} ${ID_LIKE:-}; do
  case $i in
    rhel|fedora|centos|rocky|almalinux|ol) fam=redhat; break ;;
    debian|ubuntu) fam=debian; break ;;
  esac
done
[ -n "$fam" ] || { printf %s "${ID:-}"; exit 3; }
[ "$(id -u)" = 0 ] || { echo "boot arguments are root's to read and change: log in as root, or set become = true in the ssh block" >&2; exit 1; }
if [ $fam = redhat ]; then
  command -v grubby >/dev/null 2>&1 || { echo "grubby is not installed; install it with a package step first" >&2; exit 1; }
fi
`

// readScript prints one line each, with a tag: the family, the running
// command line, grubby's entries, and what /etc/kernel/cmdline and
// GRUB_CMDLINE_LINUX hold. GRUB_CMDLINE_LINUX is read the way the tool
// that uses it does: grubby sources /etc/default/grub, grub-mkconfig that
// and then /etc/default/grub.d/*.cfg.
const readScript = preamble + `echo "f $fam"
printf 'p %s\n' "$(tr '\n' ' ' < /proc/cmdline)"
if [ $fam = redhat ]; then
  grubby --info=ALL 2>/dev/null | sed 's/^/g /'
  if [ -f /etc/kernel/cmdline ]; then l=; IFS= read -r l < /etc/kernel/cmdline || true; printf 'k %s\n' "$l"; fi
  if [ -f /etc/default/grub ]; then printf 'd %s\n' "$(. /etc/default/grub >/dev/null 2>&1; printf %s "$GRUB_CMDLINE_LINUX" | tr '\n' ' ')"; fi
else
  if [ -f /etc/default/grub ]; then
    printf 'd %s\n' "$(. /etc/default/grub >/dev/null 2>&1; for x in /etc/default/grub.d/*.cfg; do [ -e "$x" ] && . "$x" >/dev/null 2>&1; done; printf %s "$GRUB_CMDLINE_LINUX" | tr '\n' ' ')"
  fi
  if command -v update-grub >/dev/null 2>&1; then echo "m update-grub"; elif command -v grub-mkconfig >/dev/null 2>&1; then echo "m grub-mkconfig"; fi
fi
`

// UnsupportedError is a host outside the Red Hat family and Debian.
type UnsupportedError struct{ ID string }

func (e *UnsupportedError) Error() string {
	return fmt.Sprintf("its os-release ID is %q: Conn3x sets boot arguments on the Red Hat family, with grubby, and on Debian and Ubuntu, with GRUB", e.ID)
}

func run(ctx context.Context, r modules.Runner, script string) (string, error) {
	res, err := r.Run(ctx, "set -e\n"+script, nil)
	if err != nil {
		return "", err
	}
	switch res.ExitCode {
	case 0:
		return string(res.Stdout), nil
	case unsupported:
		return "", &UnsupportedError{ID: strings.TrimSpace(string(res.Stdout))}
	}
	return "", errors.New(strings.TrimSpace(string(res.Stderr)))
}

// Read reads the running and configured command lines.
func Read(ctx context.Context, r modules.Runner) (Host, error) {
	out, err := run(ctx, r, readScript)
	if err != nil {
		return Host{}, err
	}
	return parse(out)
}

func parse(out string) (Host, error) {
	var h Host
	entry := -1
	for _, line := range strings.Split(out, "\n") {
		tag, rest, _ := strings.Cut(line, " ")
		switch tag {
		case "f":
			h.Family = Family(rest)
		case "p":
			h.Running = strings.Fields(rest)
		case "k":
			h.Configured = append(h.Configured, Line{"/etc/kernel/cmdline", strings.Fields(rest)})
		case "d":
			h.DefaultSet = true
			// grubby leaves an empty GRUB_CMDLINE_LINUX alone.
			if h.Family == Debian || strings.TrimSpace(rest) != "" {
				h.Configured = append(h.Configured, Line{"GRUB_CMDLINE_LINUX in /etc/default/grub", strings.Fields(rest)})
			}
		case "m":
			h.Mkconfig = rest
		case "g":
			// grubby --info prints root= on a line of its own.
			k, v, _ := strings.Cut(rest, "=")
			v = strings.TrimSuffix(strings.TrimPrefix(v, `"`), `"`)
			switch k {
			case "index":
				h.Entries++
				entry = len(h.Configured)
				h.Configured = append(h.Configured, Line{Where: "boot entry " + v})
			case "kernel":
				if entry >= 0 {
					h.Configured[entry].Where += " (" + v + ")"
				}
			case "args", "root":
				if entry < 0 {
					continue
				}
				if k == "root" {
					v = "root=" + v
				}
				h.Configured[entry].Tokens = append(h.Configured[entry].Tokens, strings.Fields(v)...)
			}
		}
	}
	if h.Family != RedHat && h.Family != Debian {
		return Host{}, fmt.Errorf("reading the boot arguments printed %q", out)
	}
	if h.Family == RedHat {
		if !slices.ContainsFunc(h.Configured, func(l Line) bool { return l.Where == "/etc/kernel/cmdline" }) {
			// grubby writes it, and new kernels take their arguments from it.
			h.Configured = append(h.Configured, Line{"/etc/kernel/cmdline, which is missing", nil})
		}
	}
	return h, nil
}

const defaultGrub = "/etc/default/grub"

// Apply makes the host's configured command lines hold s and returns what
// it then reads. The running kernel keeps its own until a reboot.
func Apply(ctx context.Context, r modules.Runner, s Spec) (Host, error) {
	if err := s.Validate(); err != nil {
		return Host{}, err
	}
	h, err := Read(ctx, r)
	if err != nil || h.InSync(s) {
		return h, err
	}
	switch h.Family {
	case RedHat:
		if h.Entries == 0 {
			return Host{}, errors.New("grubby found no boot entries in /boot/loader/entries: install a kernel first")
		}
		cmd := "grubby --update-kernel=ALL"
		var add []string
		for _, n := range s.names()[:len(s.Args)] {
			add = append(add, render(n, s.Args[n]))
		}
		if len(add) > 0 {
			cmd += " " + ssh.Quote("--args="+strings.Join(add, " "))
		}
		if len(s.Remove) > 0 {
			cmd += " " + ssh.Quote("--remove-args="+strings.Join(s.Remove, " "))
		}
		// grubby matches names as sed regexps, so a . in one also matches
		// any character: removing a.b removes aXb too. Validate keeps
		// every other regexp character out.
		// grubby exits 0 on most failures; the read below is the check.
		if _, err := run(ctx, r, preamble+cmd+" >/dev/null\n"); err != nil {
			return Host{}, fmt.Errorf("grubby: %w", err)
		}
	case Debian:
		if err := applyDebian(ctx, r, h, s); err != nil {
			return Host{}, err
		}
	}
	h, err = Read(ctx, r)
	if err != nil {
		return Host{}, err
	}
	if w := h.firstMissing(s); w != "" {
		hint := "grubby reported success"
		if h.Family == Debian {
			hint = "Conn3x set it in /etc/default/grub, so a file in /etc/default/grub.d may set GRUB_CMDLINE_LINUX again"
		}
		return Host{}, fmt.Errorf("%s still doesn't have the arguments after the change: %s", w, hint)
	}
	return h, nil
}

func applyDebian(ctx context.Context, r modules.Runner, h Host, s Spec) error {
	if !h.DefaultSet {
		return errors.New("/etc/default/grub doesn't exist: GRUB isn't installed, or this host boots another way")
	}
	if h.Mkconfig == "" {
		return errors.New("neither update-grub nor grub-mkconfig is installed, so the GRUB menu can't be written again")
	}
	a, err := file.Read(ctx, r, defaultGrub)
	if err != nil {
		return err
	}
	next, err := EditDefaultGrub(a.Content, s)
	if err != nil {
		return err
	}
	d := file.Desired{Path: defaultGrub, Content: next, Mode: a.Mode, Owner: a.Owner, Group: a.Group}
	if next != a.Content {
		if err := file.Apply(ctx, r, d); err != nil {
			return err
		}
	}
	mk := "update-grub"
	if h.Mkconfig == "grub-mkconfig" {
		mk = "grub-mkconfig -o /boot/grub/grub.cfg"
	}
	if _, err := run(ctx, r, mk+" >/dev/null\n"); err != nil {
		return mkconfigFailed(ctx, r, d, a, mk, err)
	}
	return nil
}

// mkconfigFailed puts /etc/default/grub back, so the file never says what
// the GRUB menu doesn't.
func mkconfigFailed(ctx context.Context, r modules.Runner, d file.Desired, a file.Actual, mk string, err error) error {
	if d.Content == a.Content {
		return fmt.Errorf("%s: %w", mk, err)
	}
	d.Content = a.Content
	if rerr := file.Apply(ctx, r, d); rerr != nil {
		return fmt.Errorf("%s: %w; putting /etc/default/grub back failed too: %v", mk, err, rerr)
	}
	return fmt.Errorf("%s: %w; /etc/default/grub is as it was", mk, err)
}

var cmdlineRE = regexp.MustCompile(`^(\s*(?:export\s+)?)GRUB_CMDLINE_LINUX=(.*)$`)

// EditDefaultGrub sets s in the last GRUB_CMDLINE_LINUX line of a
// /etc/default/grub, which is the one the shell keeps, and adds one when
// there is none. Every other line, and every argument s doesn't own, stays
// as it was. A value written with shell syntax it can't rewrite exactly,
// such as a $variable or an escape, is refused.
func EditDefaultGrub(content string, s Spec) (string, error) {
	lines := strings.Split(content, "\n")
	at := -1
	for i, l := range lines {
		if cmdlineRE.MatchString(l) {
			at = i
		}
	}
	if at < 0 {
		line := `GRUB_CMDLINE_LINUX="` + strings.Join(s.Update(nil), " ") + `"`
		if content == "" || strings.HasSuffix(content, "\n") {
			return content + line + "\n", nil
		}
		return content + "\n" + line + "\n", nil
	}
	m := cmdlineRE.FindStringSubmatch(lines[at])
	val, after, err := shellWord(m[2])
	if err != nil {
		return "", fmt.Errorf("line %d of /etc/default/grub, %s: %w", at+1, strings.TrimSpace(lines[at]), err)
	}
	lines[at] = m[1] + `GRUB_CMDLINE_LINUX="` + strings.Join(s.Update(strings.Fields(val)), " ") + `"` + after
	return strings.Join(lines, "\n"), nil
}

var errShell = errors.New("its value uses shell syntax Conn3x won't rewrite; write it as one double-quoted string of plain arguments")

// shellWord splits a plain "...", '...' or bare value from what follows it,
// which may only be blanks and a comment.
func shellWord(s string) (val, after string, err error) {
	switch {
	case strings.HasPrefix(s, `"`), strings.HasPrefix(s, `'`):
		end := strings.IndexByte(s[1:], s[0])
		if end < 0 {
			return "", "", errShell
		}
		val, after = s[1:end+1], s[end+2:]
		// It's written back in double quotes.
		if strings.ContainsAny(val, "\"\\$`") {
			return "", "", errShell
		}
	default:
		end := strings.IndexAny(s, " \t")
		if end < 0 {
			end = len(s)
		}
		val, after = s[:end], s[end:]
		if strings.ContainsAny(val, "\"'\\$`;&|<>(){}#*?[") {
			return "", "", errShell
		}
	}
	if t := strings.TrimLeft(after, " \t"); t != "" && !strings.HasPrefix(t, "#") {
		return "", "", errShell
	}
	return val, after, nil
}
