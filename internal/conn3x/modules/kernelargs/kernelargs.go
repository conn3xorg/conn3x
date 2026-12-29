// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

// Package kernelargs owns some of a host's kernel boot arguments: on the
// Red Hat family in every boot entry through grubby, on Debian and Ubuntu
// in GRUB_CMDLINE_LINUX and the GRUB menu written from it.
package kernelargs

import (
	"context"
	"errors"
	"fmt"
	"path"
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

// reserved are names the bootloader sets for itself.
var reserved = []string{"root", "BOOT_IMAGE"}

// norm is a name as the kernel compares it: it takes - and _ as the same.
func norm(n string) string { return strings.ReplaceAll(n, "-", "_") }

// Validate checks a Spec before anything runs on a host.
func (s Spec) Validate() error {
	if len(s.Args) == 0 && len(s.Remove) == 0 {
		return errors.New("set args, remove or both")
	}
	seen := map[string]string{}
	for _, n := range s.names() {
		if !nameRE.MatchString(n) {
			return fmt.Errorf("%q isn't a kernel parameter name: use letters, digits, _, . and -, not starting with . or -", n)
		}
		if slices.Contains(reserved, norm(n)) {
			return fmt.Errorf("%s is set by the bootloader and the installer, not by this step", n)
		}
		if o, ok := seen[norm(n)]; ok && o == n {
			return fmt.Errorf("%s is named twice: in both args and remove, or twice in remove", n)
		} else if ok {
			return fmt.Errorf("%s and %s are the same parameter to the kernel, which takes - and _ alike; name it once, in args or in remove", o, n)
		}
		seen[norm(n)] = n
	}
	for n, v := range s.Args {
		if i := strings.IndexFunc(v, func(r rune) bool { return !valueRE.MatchString(string(r)) }); i >= 0 {
			return fmt.Errorf("%s's value %q holds %q: a value may hold letters, digits and _ . , : / = + @ %% ~ -, so no spaces, quotes, $, backticks or shell patterns", n, v, []rune(v[i:])[0])
		}
	}
	return nil
}

// names is the names in Args, sorted, then those in Remove.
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

// owned finds the name in Args a token stands for, as the kernel matches
// names.
func (s Spec) owned(tok string) (string, bool) {
	k := norm(key(tok))
	for n := range s.Args {
		if norm(n) == k {
			return n, true
		}
	}
	return "", false
}

func (s Spec) removed(tok string) bool {
	k := norm(key(tok))
	return slices.ContainsFunc(s.Remove, func(n string) bool { return norm(n) == k })
}

func (s Spec) touches(tok string) bool {
	_, ok := s.owned(tok)
	return ok || s.removed(tok)
}

// Satisfied reports whether a command line has every owned argument, each
// time it appears, with its value, and none of the removed ones.
func (s Spec) Satisfied(tokens []string) bool {
	seen := map[string]bool{}
	for _, t := range tokens {
		if s.removed(t) {
			return false
		}
		if n, ok := s.owned(t); ok {
			_, v, eq := strings.Cut(t, "=")
			if v != s.Args[n] || eq != (s.Args[n] != "") {
				return false
			}
			seen[n] = true
		}
	}
	return len(seen) == len(s.Args)
}

// absent reports whether a command line holds none of the names s touches.
func (s Spec) absent(tokens []string) bool { return !slices.ContainsFunc(tokens, s.touches) }

// Update is tokens with s applied: a removed name and every other value of
// an owned one go; an owned argument takes the place of the first one with
// its name, or is added at the end.
func (s Spec) Update(tokens []string) []string {
	out := []string{}
	placed := map[string]bool{}
	for _, t := range tokens {
		n, owned := s.owned(t)
		switch {
		case s.removed(t):
		case owned && !placed[n]:
			out = append(out, render(n, s.Args[n]))
			placed[n] = true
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

// unowned is the tokens s doesn't touch, sorted, so two lines can be
// compared whatever order a tool put them in.
func (s Spec) unowned(tokens []string) []string {
	out := slices.DeleteFunc(slices.Clone(tokens), s.touches)
	slices.Sort(out)
	return out
}

// Family is how a host's boot arguments are kept.
type Family string

const (
	RedHat Family = "redhat"
	Debian Family = "debian"
)

// Line is one command line the next boot, or a later kernel, takes. An
// Absent line must hold none of the names a Spec touches; a Missing one is
// a file that should be there and isn't, which is never in sync.
type Line struct {
	Where   string
	Tokens  []string
	Absent  bool
	Missing bool
	// Recovery is a recovery entry's linux line in grub.cfg. 10_linux
	// writes GRUB_CMDLINE_LINUX_RECOVERY there, nomodeset on Ubuntu, then
	// GRUB_CMDLINE_LINUX, so it must have the owned arguments but may
	// keep a removed one.
	Recovery bool
}

func (l Line) ok(s Spec) bool {
	switch {
	case l.Missing:
		return false
	case l.Absent:
		return s.absent(l.Tokens)
	case l.Recovery:
		return Spec{Args: s.Args}.Satisfied(l.Tokens)
	}
	return s.Satisfied(l.Tokens)
}

const (
	whereKernelCmdline = "/etc/kernel/cmdline"
	whereLinux         = "GRUB_CMDLINE_LINUX"
	whereDefault       = "GRUB_CMDLINE_LINUX_DEFAULT"
)

// Host is what Read found.
type Host struct {
	Family  Family
	Running []string // /proc/cmdline
	// Configured are the lines that must hold the arguments. On the Red
	// Hat family: each boot entry, /etc/kernel/cmdline and a set
	// GRUB_CMDLINE_LINUX. On Debian: GRUB_CMDLINE_LINUX, with none of
	// them in GRUB_CMDLINE_LINUX_DEFAULT, and each linux line of
	// /boot/grub/grub.cfg.
	Configured  []Line
	Entries     int  // boot entries grubby listed
	DefaultSet  bool // /etc/default/grub exists
	DefaultLink bool // and is a symbolic link
	// DropIn is whether a file in /etc/default/grub.d changes
	// GRUB_CMDLINE_LINUX or GRUB_CMDLINE_LINUX_DEFAULT.
	DropIn      bool
	Assigns     []string   // /etc/default/grub's lines that set GRUB_CMDLINE_LINUX, as N:line
	Options     [][]string // each boot entry's options line, in its own order
	Links       []string   // boot files grubby rewrites that are links
	unversioned bool       // /boot/vmlinuz or /vmlinuz is there
	Mkconfig    string
}

// InSync reports whether every configured line has s.
func (h Host) InSync(s Spec) bool {
	if _, bad := h.firstMissing(s); bad || len(h.Configured) == 0 || h.dashes() != "" {
		return false
	}
	if h.Family == RedHat {
		return h.Entries > 0
	}
	return h.DefaultSet
}

// dashes names the first configured line with a bare --: the kernel
// hands everything after it to init, so an argument there does nothing.
func (h Host) dashes() string {
	for _, l := range h.Configured {
		if slices.Contains(l.Tokens, "--") {
			return l.Where
		}
	}
	return ""
}

func (h Host) firstMissing(s Spec) (Line, bool) {
	for _, l := range h.Configured {
		if !l.ok(s) {
			return l, true
		}
	}
	return Line{}, false
}

func (h Host) line(where string) (Line, bool) {
	i := slices.IndexFunc(h.Configured, func(l Line) bool { return l.Where == where })
	if i < 0 {
		return Line{}, false
	}
	return h.Configured[i], true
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
// command line, and every configured line. GRUB_CMDLINE_LINUX is read the
// way the tool that uses it does. grubby sources /etc/default/grub and
// ignores a failure. grub-mkconfig sources it, then
// /etc/default/grub.d/*.cfg, under set -e, so on Debian a file that fails
// fails the read too; d0 and D0 are the values before the drop-ins.
const readScript = preamble + `echo "f $fam"
printf 'p %s\n' "$(tr '\n' ' ' < /proc/cmdline)"
g=/etc/default/grub
if [ -L $g ]; then echo l; fi
if [ -f $g ]; then grep -nE '^[[:space:]]*(export[[:space:]]+)?GRUB_CMDLINE_LINUX[+]?=' $g | sed 's/^/r /'; fi
if [ $fam = redhat ]; then
  grubby --info=ALL 2>/dev/null | sed 's/^/g /'
  # Each entry's options as grubby edits them, root= in its place.
  for x in /boot/loader/entries/*.conf; do if [ -f "$x" ]; then sed -n 's/^options[[:space:]]*/o /p' "$x"; fi; done
  for x in /boot/loader/entries/*.conf /etc/kernel/cmdline /boot/grub2/grubenv; do if [ -L "$x" ]; then printf 'L %s\n' "$x"; fi; done
  if [ -f /etc/kernel/cmdline ]; then l=; IFS= read -r l < /etc/kernel/cmdline || true; printf 'k %s\n' "$l"; fi
  if [ -f $g ]; then printf 'd %s\n' "$(. $g >/dev/null 2>&1; printf %s "$GRUB_CMDLINE_LINUX" | tr '\n' ' ')"; fi
else
  # Its own sh -e, as grub-mkconfig's set -e: in a || list set -e is off.
  src='. /etc/default/grub >/dev/null
if [ $1 = all ]; then
  for x in /etc/default/grub.d/*.cfg; do
    if [ -e "$x" ]; then . "$x" >/dev/null; fi
  done
fi
printf "%s %s\n" $2 "$(printf %s "${GRUB_CMDLINE_LINUX:-}" | tr "\n" " ")"
printf "%s %s\n" $3 "$(printf %s "${GRUB_CMDLINE_LINUX_DEFAULT:-}" | tr "\n" " ")"'
  if [ -f $g ]; then
    o=$(sh -ec "$src" sh base d0 D0) || { echo "sourcing /etc/default/grub failed, as it would for update-grub" >&2; exit 1; }
    printf '%s\n' "$o"
    o=$(sh -ec "$src" sh all d D) || { echo "sourcing a file in /etc/default/grub.d failed, as it would for update-grub" >&2; exit 1; }
    printf '%s\n' "$o"
  fi
  # The images grub-mkconfig's 10_linux lists, in Debian 13's grub 2.12.
  for x in /boot/vmlinuz-* /boot/vmlinux-* /vmlinuz-* /vmlinux-* /boot/kernel-*; do if [ -f "$x" ]; then printf 'v %s\n' "${x##*/}"; fi; done
  if [ -e /boot/vmlinuz ] || [ -e /vmlinuz ]; then echo u; fi
  if [ -f /boot/grub/grub.cfg ]; then echo C; grep -nE '^[[:space:]]*(menuentry[[:space:]]|linux(efi)?[[:space:]])' /boot/grub/grub.cfg | sed 's/^/c /'; fi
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
	entry, cfg := -1, false
	vals := map[string]string{}
	kernels := map[string]bool{}
	var cfgLines []string
	for _, line := range strings.Split(out, "\n") {
		tag, rest, _ := strings.Cut(line, " ")
		switch tag {
		case "f":
			h.Family = Family(rest)
		case "p":
			h.Running = strings.Fields(rest)
		case "l":
			h.DefaultLink = true
		case "L":
			h.Links = append(h.Links, rest)
		case "o":
			h.Options = append(h.Options, strings.Fields(rest))
		case "u":
			h.unversioned = true
		case "r":
			h.Assigns = append(h.Assigns, rest)
		case "k":
			h.Configured = append(h.Configured, Line{Where: whereKernelCmdline, Tokens: strings.Fields(rest)})
		case "d", "D", "d0", "D0":
			h.DefaultSet = true
			vals[tag] = rest
		case "C":
			cfg = true
		case "c":
			cfgLines = append(cfgLines, rest)
		case "v":
			kernels[rest] = true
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
	switch h.Family {
	case RedHat:
		// grubby leaves an empty GRUB_CMDLINE_LINUX alone.
		if v, ok := vals["d"]; ok && strings.TrimSpace(v) != "" {
			h.Configured = append(h.Configured, Line{Where: whereLinux, Tokens: strings.Fields(v)})
		}
		if _, ok := h.line(whereKernelCmdline); !ok {
			// grubby writes it, and new kernels take their arguments from it.
			h.Configured = append(h.Configured, Line{Where: whereKernelCmdline + ", which is missing", Missing: true})
		}
	case Debian:
		if h.DefaultSet {
			h.DropIn = vals["d"] != vals["d0"] || vals["D"] != vals["D0"]
			h.Configured = append([]Line{
				{Where: whereLinux, Tokens: strings.Fields(vals["d"])},
				{Where: whereDefault, Tokens: strings.Fields(vals["D"]), Absent: true},
			}, h.Configured...)
			// Only lines for an image 10_linux lists that's on this host:
			// memtest86+ has a linux line of its own, and so does another
			// system's entry unless its image has the same name.
			n := 0
			recovery := false
			for _, c := range cfgLines {
				at, l, _ := strings.Cut(c, ":")
				f := strings.Fields(l)
				if len(f) > 0 && f[0] == "menuentry" {
					// 10_linux's id, gnulinux-VERSION-recovery-UUID, holds
					// neither the translated title nor the arguments,
					// which GRUB_CMDLINE_LINUX_RECOVERY can change.
					recovery = isRecoveryEntry(l)
					continue
				}
				// linux PATH ARGS...
				if len(f) >= 2 && kernels[path.Base(f[1])] {
					h.Configured = append(h.Configured, Line{Where: "the " + f[0] + " line on line " + at + " of /boot/grub/grub.cfg", Tokens: f[2:], Recovery: recovery})
					n++
				}
			}
			// update-grub writes it; without a line for a kernel in /boot
			// it boots none of them.
			if !cfg || n == 0 {
				w := "/boot/grub/grub.cfg, which is missing or has no line for a kernel image on this host"
				if len(kernels) == 0 && h.unversioned {
					w += ": update-grub lists only versioned images, such as /boot/vmlinuz-6.12.0, and this host has only an unversioned vmlinuz"
				}
				h.Configured = append(h.Configured, Line{Where: w, Missing: true})
			}
		}
	default:
		return Host{}, fmt.Errorf("reading the boot arguments printed %q", out)
	}
	return h, nil
}

var recoveryID = regexp.MustCompile(`\$menuentry_id_option 'gnulinux-[^' ]*-recovery-([^' ]*)'`)

func isRecoveryEntry(line string) bool {
	m := recoveryID.FindStringSubmatch(line)
	return m != nil && !strings.Contains("-"+m[1], "-advanced-")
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
	if w := h.dashes(); w != "" {
		return Host{}, fmt.Errorf("%s holds a bare --, and the kernel hands everything after it to init, so an argument set there would do nothing; move what follows -- by hand first", w)
	}
	// Replacing a link with a file would take the link's 0777 mode, or
	// write where the link points.
	if h.DefaultLink {
		return Host{}, errors.New("/etc/default/grub is a symbolic link, which Conn3x won't write through or replace; make it a regular file")
	}
	if len(h.Links) > 0 {
		return Host{}, fmt.Errorf("%s is a symbolic link, which grubby's sed -i would replace with a file; make it a regular file", h.Links[0])
	}
	if h.Family == RedHat {
		return applyRedHat(ctx, r, h, s)
	}
	return applyDebian(ctx, r, h, s)
}

func applyRedHat(ctx context.Context, r modules.Runner, h Host, s Spec) (Host, error) {
	if h.Entries == 0 {
		return Host{}, errors.New("grubby found no boot entries in /boot/loader/entries: install a kernel first")
	}
	cmd, err := grubbyCommand(h, s)
	if err != nil {
		return Host{}, err
	}
	out, err := run(ctx, r, preamble+snapshotScript)
	if err != nil {
		return Host{}, fmt.Errorf("copying the boot files before grubby: %w", err)
	}
	dir := strings.TrimSpace(out)
	if !snapshotRE.MatchString(dir) {
		return Host{}, fmt.Errorf("copying the boot files before grubby printed %q", out)
	}
	after, err := runGrubby(ctx, r, h, s, cmd)
	if err != nil {
		if _, rerr := run(ctx, r, preamble+fmt.Sprintf(restoreScript, ssh.Quote(dir))); rerr != nil {
			return Host{}, fmt.Errorf("%w; putting the boot files back failed too, so the copies stay in %s: %v", err, dir, rerr)
		}
		return Host{}, fmt.Errorf("%w; the boot entries, /etc/kernel/cmdline, /etc/default/grub and grubenv, where there is one, are back as they were", err)
	}
	_, _ = run(ctx, r, "rm -rf -- "+ssh.Quote(dir)+"\n")
	return after, nil
}

// snapshotScript copies what grubby can change into a new 0700 directory,
// with modes and owners, and prints its path. grubby makes a missing
// /etc/kernel/cmdline, so that's noted too.
const snapshotScript = `b=$(mktemp -d /var/tmp/conn3x-kernel-args.XXXXXX)
trap 'rm -rf -- "$b"' EXIT
mkdir -- "$b/files"
for f in /boot/loader/entries/*.conf /etc/kernel/cmdline /etc/default/grub /boot/grub2/grubenv; do
  if [ -f "$f" ] && [ ! -L "$f" ]; then mkdir -p -- "$b/files${f%/*}"; cp -p -- "$f" "$b/files$f"; fi
done
if [ ! -e /etc/kernel/cmdline ]; then : > "$b/no-kernel-cmdline"; fi
trap - EXIT
printf '%s\n' "$b"
`

var snapshotRE = regexp.MustCompile(`^/var/tmp/conn3x-kernel-args\.[A-Za-z0-9]+$`)

// restoreScript copies the files back over what grubby left, in place, so
// each keeps its inode and SELinux label, and takes mode and owner from
// the copy.
const restoreScript = `b=%s
[ -d "$b/files" ] || { echo "the copies in $b are gone" >&2; exit 1; }
cd -- "$b/files"
find . -type f -exec sh -c 'for f; do cp -p -- "$f" "/${f#./}" || exit 1; done' sh {} +
if [ -e "$b/no-kernel-cmdline" ]; then rm -f /etc/kernel/cmdline; fi
cd /
rm -rf -- "$b"
`

// runGrubby runs grubby until what it does settles, then checks that it
// changed only what s owns. grubby's sed eats the space before a second
// copy of a name it removes, so a copy next to another survives a run.
func runGrubby(ctx context.Context, r modules.Runner, h Host, s Spec, cmd string) (Host, error) {
	var after Host
	for pass := 0; pass < 8; pass++ {
		// grubby exits 0 on most failures; the read below is the check.
		if _, err := run(ctx, r, preamble+cmd+" >/dev/null\n"); err != nil {
			return Host{}, fmt.Errorf("grubby: %w", err)
		}
		prev := after
		var err error
		if after, err = Read(ctx, r); err != nil {
			return Host{}, err
		}
		if _, bad := after.firstMissing(s); !bad || fmt.Sprint(after.Configured) == fmt.Sprint(prev.Configured) {
			break
		}
	}
	for _, l := range h.Configured {
		before, where := l.Tokens, l.Where
		if strings.HasPrefix(where, whereKernelCmdline+",") {
			// grubby made it from the last entry.
			before, where = h.Configured[h.Entries-1].Tokens, whereKernelCmdline
		}
		a, ok := after.line(where)
		if !ok && where == whereKernelCmdline && l.Where != where {
			continue // still missing: checked says so
		}
		if !ok && where == whereLinux {
			// grubby emptied it: an empty one isn't a line to keep.
			ok = true
		}
		if !ok {
			return Host{}, fmt.Errorf("%s is gone after grubby ran", where)
		}
		if b, c := s.unowned(before), s.unowned(a.Tokens); !slices.Equal(b, c) {
			return Host{}, fmt.Errorf("grubby changed arguments the step doesn't own in %s: %q became %q; check it before the next boot", where, b, c)
		}
	}
	return after, checked(after, s, "grubby reported success")
}

// grubbyCommand is the grubby line for s, or why grubby can't be trusted
// with this host's lines.
func grubbyCommand(h Host, s Spec) (string, error) {
	if l, ok := h.line(whereLinux); ok {
		// grubby writes the value back in double quotes, where a $ or a
		// backtick that single quotes kept literal would run.
		for _, t := range l.Tokens {
			if strings.ContainsAny(t, "$`\"'") {
				return "", fmt.Errorf("GRUB_CMDLINE_LINUX in /etc/default/grub holds %q, which grubby would write back inside double quotes, where a $, backtick or quote means something else; change that argument by hand first", t)
			}
		}
		for _, a := range h.Assigns {
			_, text, _ := strings.Cut(a, ":")
			if !strings.HasPrefix(text, "GRUB_CMDLINE_LINUX=") {
				return "", fmt.Errorf("/etc/default/grub sets GRUB_CMDLINE_LINUX with %q, and grubby only rewrites a line that starts GRUB_CMDLINE_LINUX=, not one with export, indented or with +=; write it that way", strings.TrimSpace(text))
			}
		}
	}
	remove := slices.Clone(s.Remove)
	for _, l := range h.Configured {
		for _, t := range l.Tokens {
			// grubby rewrites each line through an unquoted echo and sed.
			if strings.ContainsAny(t, `\&*?[`) {
				return "", fmt.Errorf("%s holds %q, which grubby would change as it rewrites the line, since it passes arguments through sed and an unquoted echo; change that argument by hand first", l.Where, t)
			}
			// The kernel takes intel-iommu for intel_iommu, grubby doesn't.
			// A spelling with a leading - would be an option to grubby.
			if k := key(t); s.touches(t) && !strings.HasPrefix(k, "-") && !slices.Contains(s.names(), k) && !slices.Contains(remove, k) {
				remove = append(remove, k)
			}
		}
	}
	add := []string{}
	for _, n := range s.names()[:len(s.Args)] {
		add = append(add, render(n, s.Args[n]))
	}
	// grubby's update_args removes each name with sed over the whole
	// line, where . is any character, a space or = included. Whatever its
	// pattern would take, from any argument on, in this run or a later
	// one, has to be that whole argument, and one the step owns.
	// The lines as grubby sees them: entries in their own order, since
	// the read moves root= to the end.
	lines := h.Options
	for _, l := range h.Configured {
		if !strings.HasPrefix(l.Where, "boot entry ") {
			lines = append(lines, l.Tokens)
		}
	}
	for _, n := range append(s.names(), remove...) {
		re := grubbyPattern(n)
		for _, l := range lines {
			for i := range l {
				rest := strings.Join(l[i:], " ")
				// sed runs in the C locale, where . is one byte.
				if m := re.FindStringIndex(bytewise(rest)); m != nil {
					if got := strings.TrimSpace(rest[m[0]:m[1]]); got != l[i] || !s.touches(got) {
						return "", fmt.Errorf("a boot line holds %q, which grubby would take for %s, since its sed reads the . in a name as any byte; rename or remove that argument by hand first", got, n)
					}
				}
			}
		}
	}
	cmd := "grubby --update-kernel=ALL"
	if len(add) > 0 {
		cmd += " " + ssh.Quote("--args="+strings.Join(add, " "))
	}
	if len(remove) > 0 {
		cmd += " " + ssh.Quote("--remove-args="+strings.Join(remove, " "))
	}
	return cmd, nil
}

// bytewise maps each byte outside ASCII to one placeholder byte, so a
// regexp's . takes one byte, as sed's does in the C locale, and indexes
// into the result are indexes into s.
func bytewise(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 0x80 {
			b[i] = 1
		}
	}
	return string(b)
}

// grubbyPattern is grubby 8.40's update_args pattern for a name, as sed
// -E reads it, (^|[[:space:]])NAME(([[:space:]]|$)|([=][^ ]*([$]*))),
// anchored at the start of an argument. Names here hold no regexp
// character but the dot.
func grubbyPattern(n string) *regexp.Regexp {
	re := regexp.MustCompile(`^` + strings.ReplaceAll(regexp.QuoteMeta(n), `\.`, ".") + `(([[:space:]]|$)|([=][^ ]*([$]*)))`)
	re.Longest() // POSIX: leftmost-longest
	return re
}

// checked fails when a configured line still lacks s, naming what it has.
func checked(h Host, s Spec, hint string) error {
	l, bad := h.firstMissing(s)
	if !bad {
		return nil
	}
	if l.Missing {
		return fmt.Errorf("after the change there's still %s: %s", l.Where, hint)
	}
	has := slices.DeleteFunc(slices.Clone(l.Tokens), func(t string) bool { return !s.touches(t) })
	var want []string
	if l.Absent {
		want = []string{"none of " + strings.Join(s.names(), " ")}
	} else {
		var w []string
		for _, n := range s.names()[:len(s.Args)] {
			w = append(w, render(n, s.Args[n]))
		}
		if len(w) > 0 {
			want = append(want, strings.Join(w, " "))
		}
		if len(s.Remove) > 0 {
			want = append(want, "none of "+strings.Join(s.Remove, " "))
		}
	}
	return fmt.Errorf("after the change %s holds %q of the arguments the step owns, not %s: %s", l.Where, has, strings.Join(want, ", and "), hint)
}

func applyDebian(ctx context.Context, r modules.Runner, h Host, s Spec) (Host, error) {
	if !h.DefaultSet {
		return Host{}, errors.New("/etc/default/grub doesn't exist: GRUB isn't installed, or this host boots another way")
	}
	if h.Mkconfig == "" {
		return Host{}, errors.New("neither update-grub nor grub-mkconfig is installed, so the GRUB menu can't be written again")
	}
	a, err := file.Read(ctx, r, defaultGrub)
	if err != nil {
		return Host{}, err
	}
	if !a.Exists {
		return Host{}, errors.New("/etc/default/grub went away while Conn3x read it")
	}
	d, _ := h.line(whereDefault)
	next, err := EditDefaultGrub(a.Content, s, !d.ok(s))
	if err != nil {
		return Host{}, err
	}
	// a.Mode is the regular file's own: Apply refused a link.
	w := file.Desired{Path: defaultGrub, Content: next, Mode: a.Mode, Owner: a.Owner, Group: a.Group, ValidateCommand: notLinked}
	if next != a.Content {
		if err := file.Apply(ctx, r, w); err != nil {
			return Host{}, err
		}
	}
	mk := "update-grub"
	if h.Mkconfig == "grub-mkconfig" {
		mk = "grub-mkconfig -o /boot/grub/grub.cfg"
	}
	// grub-mkconfig writes grub.cfg.new and moves it in only on success.
	if _, err := run(ctx, r, mk+" >/dev/null\n"); err != nil {
		return Host{}, putBack(ctx, r, w, a, "", fmt.Errorf("%s: %w", mk, err))
	}
	after, err := Read(ctx, r)
	if err == nil {
		hint := "update-grub ran; a script in /etc/grub.d may write this kernel with arguments of its own"
		if l, _ := after.firstMissing(s); l.Where == whereLinux || l.Where == whereDefault {
			hint = "Conn3x set it in /etc/default/grub"
			if after.DropIn {
				hint += ", and a file in /etc/default/grub.d sets it again"
			}
		}
		err = checked(after, s, hint)
	}
	if err != nil {
		return Host{}, putBack(ctx, r, w, a, mk, err)
	}
	return after, nil
}

// notLinked runs just before the write's rename, in the same script, so a
// link put there after the read isn't replaced with the file it pointed
// at's mode.
const notLinked = `[ -f %s ] && [ ! -L /etc/default/grub ] || { echo "/etc/default/grub became a symbolic link, which Conn3x won't replace; make it a regular file" >&2; exit 1; }`

// putBack restores /etc/default/grub, and the menu from it when mk is set,
// so the file never says what the GRUB menu doesn't.
func putBack(ctx context.Context, r modules.Runner, w file.Desired, a file.Actual, mk string, err error) error {
	if w.Content == a.Content {
		return err
	}
	w.Content = a.Content
	if rerr := file.Apply(ctx, r, w); rerr != nil {
		return fmt.Errorf("%w; putting /etc/default/grub back failed too: %v", err, rerr)
	}
	if mk != "" {
		if _, rerr := run(ctx, r, mk+" >/dev/null\n"); rerr != nil {
			return fmt.Errorf("%w; /etc/default/grub is as it was, but running %s again for it failed: %v", err, mk, rerr)
		}
	}
	return fmt.Errorf("%w; /etc/default/grub is as it was", err)
}

// EditDefaultGrub sets s in the last GRUB_CMDLINE_LINUX line of a
// /etc/default/grub, which is the one the shell keeps, and adds one when
// there is none. With dflt it also takes every name s touches out of the
// last GRUB_CMDLINE_LINUX_DEFAULT line. Every other line, and every
// argument s doesn't touch, stays as it was. A value written with shell
// syntax it can't rewrite exactly, such as a $variable or an escape, is
// refused.
func EditDefaultGrub(content string, s Spec, dflt bool) (string, error) {
	lines := strings.Split(content, "\n")
	at, err := edit(lines, whereLinux, s.Update)
	if err != nil {
		return "", err
	}
	if dflt {
		at, err := edit(lines, whereDefault, func(t []string) []string { return slices.DeleteFunc(t, s.touches) })
		if err != nil {
			return "", err
		}
		if at < 0 {
			return "", errors.New("GRUB_CMDLINE_LINUX_DEFAULT holds arguments the step owns, but /etc/default/grub doesn't set it: a file in /etc/default/grub.d does, so change that one")
		}
	}
	out := strings.Join(lines, "\n")
	if at < 0 {
		line := `GRUB_CMDLINE_LINUX="` + strings.Join(s.Update(nil), " ") + `"`
		if out != "" && !strings.HasSuffix(out, "\n") {
			out += "\n"
		}
		out += line + "\n"
	}
	return out, nil
}

// edit rewrites the last line that sets name with f applied to its value,
// and returns its index, or -1 when there's none.
func edit(lines []string, name string, f func([]string) []string) (int, error) {
	re := regexp.MustCompile(`^(\s*(?:export\s+)?)` + name + `(\+?)=(.*)$`)
	at := -1
	for i, l := range lines {
		if re.MatchString(l) {
			at = i
		}
	}
	if at < 0 {
		return -1, nil
	}
	m := re.FindStringSubmatch(lines[at])
	where := fmt.Sprintf("line %d of /etc/default/grub, %s", at+1, strings.TrimSpace(lines[at]))
	if m[2] != "" {
		return 0, fmt.Errorf("%s: += is bash's, and update-grub reads the file with sh; set the whole value with =", where)
	}
	val, after, err := shellWord(m[3])
	if err != nil {
		return 0, fmt.Errorf("%s: %w", where, err)
	}
	lines[at] = m[1] + name + `="` + strings.Join(f(strings.Fields(val)), " ") + `"` + after
	return at, nil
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
