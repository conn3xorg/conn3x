// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package storage

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/opentofu/opentofu/internal/conn3x/modules"
	"github.com/opentofu/opentofu/internal/conn3x/modules/file"
	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

// The states a LUKS device can be kept in. Each one formats a device that
// isn't LUKS yet.
const (
	LUKSPresent = "present"
	LUKSOpened  = "opened"
	LUKSClosed  = "closed"
)

// Crypttab is where a LUKS step keeps the line that opens it at boot.
const Crypttab = "/etc/crypttab"

// LUKS is a LUKS-encrypted device and the /dev/mapper name it opens as.
// Formatting is the only write to the device, and only to one that holds
// nothing, unless Force. Nothing here erases a header or changes a key
// slot.
type LUKS struct {
	Device, Name, State string
	KeyFile             string // a file on the host holding the key
	// Passphrase reaches cryptsetup only on stdin, never in a command line,
	// and no error or message ever holds it.
	Passphrase string
	Force      bool
	Crypttab   *bool // nil leaves /etc/crypttab alone
}

// keyFilePath is an absolute path without a crypttab separator, which is
// whitespace, or a colon, which systemd reads as keyfile:device.
var keyFilePath = regexp.MustCompile(`^/[A-Za-z0-9._+@=,/-]+$`)

// Validate checks a LUKS before anything reaches the host. It never quotes
// the passphrase.
func (l LUKS) Validate() error {
	if err := validDevice("device", l.Device); err != nil {
		return err
	}
	if !lvmName.MatchString(l.Name) || l.Name == "." || l.Name == ".." || len(l.Name) > 127 {
		return fmt.Errorf("name %q must be a /dev/mapper name: letters, digits and _ . + -, not starting with -", l.Name)
	}
	if !slices.Contains([]string{LUKSPresent, LUKSOpened, LUKSClosed}, l.State) {
		return fmt.Errorf("state %q must be %q, %q or %q", l.State, LUKSPresent, LUKSOpened, LUKSClosed)
	}
	if l.KeyFile != "" && (!keyFilePath.MatchString(l.KeyFile) || strings.Contains(l.KeyFile, "/../") || strings.HasSuffix(l.KeyFile, "/..")) {
		return fmt.Errorf("key_file %q must be an absolute path of letters, digits and _ . + @ = , / -", l.KeyFile)
	}
	if l.KeyFile != "" && l.Passphrase != "" {
		return errors.New("set key_file or passphrase_wo, not both")
	}
	// A passphrase typed at boot can't hold either, and cryptsetup takes
	// every byte from stdin as the key.
	if strings.ContainsAny(l.Passphrase, "\n\r\x00") {
		return errors.New("passphrase_wo must not hold a newline or a NUL, which a passphrase typed at boot can't")
	}
	return nil
}

// LUKSActual is what the host has.
type LUKSActual struct {
	Block    bool   // Device is a block device
	Real     string // Device with links resolved
	IsLUKS   bool
	Slots    int // key slots in use
	UUID     string
	Sigs     []string // what blkid and wipefs find on a device that isn't LUKS
	Open     bool     // Name is an active mapping
	Backing  string   // the device it's on, resolved
	CTLink   bool     // /etc/crypttab is a symbolic link
	CTLines  []string // /etc/crypttab lines for Name
	CTExists bool
}

// onDevice reports whether Name is open on Device.
func (a LUKSActual) onDevice() bool { return a.Open && a.Backing == a.Real }

// needCryptsetup stops a script on a host without cryptsetup.
const needCryptsetup = `command -v cryptsetup >/dev/null 2>&1 || { echo "cryptsetup isn't installed; add a package step for cryptsetup before this one" >&2; exit 1; }
`

// luksSlots counts the key slots in use: LUKS2 lists them under Keyslots,
// LUKS1 marks each ENABLED.
const luksSlots = `cryptsetup luksDump -- "$d" </dev/null 2>/dev/null | awk '/^Key Slot [0-7]: ENABLED/{n++} /^Keyslots:/{k=1; next} /^[^ \t]/{k=0} k && /^  [0-9]+: /{n++} END{print n+0}'`

// luksSigs is every signature on the device: file system, partition table,
// RAID, LUKS.
const luksSigs = `{ blkid -p -o value -s TYPE -- "$d"; blkid -p -o value -s PTTYPE -- "$d"; wipefs -n -i -O TYPE -- "$d"; } </dev/null 2>/dev/null`

// ReadLUKS reads the device, the mapping and the crypttab lines. Nothing it
// runs reads stdin or a key.
func ReadLUKS(ctx context.Context, r modules.Runner, l LUKS) (LUKSActual, error) {
	if err := l.Validate(); err != nil {
		return LUKSActual{}, err
	}
	script := needCryptsetup + "d=" + ssh.Quote(l.Device) + " n=" + ssh.Quote(l.Name) + " ct=" + Crypttab + `
echo "real=$(readlink -f -- "$d")"
if [ -b "$d" ]; then
  echo block=1
  if cryptsetup isLuks -- "$d" </dev/null 2>/dev/null; then
    echo luks=1
    echo "uuid=$(cryptsetup luksUUID -- "$d" </dev/null)"
    echo "slots=$(` + luksSlots + `)"
  else
    for s in $(` + luksSigs + `); do echo "sig=$s"; done
  fi
fi
if cryptsetup status -- "$n" </dev/null >/dev/null 2>&1; then
  echo open=1
  b=$(cryptsetup status -- "$n" </dev/null | sed -n 's/^ *device: *//p' | head -n 1)
  [ -z "$b" ] || echo "backing=$(readlink -f -- "$b")"
fi
[ -L "$ct" ] && echo ctlink=1
if [ -f "$ct" ]; then
  echo ctexists=1
  awk -v n="$n" '$1 == n { print "ctline=" $0 }' "$ct"
fi
`
	out, err := run(ctx, r, script)
	if err != nil {
		return LUKSActual{}, err
	}
	var a LUKSActual
	for _, line := range strings.Split(out, "\n") {
		k, v, _ := strings.Cut(line, "=")
		switch k {
		case "real":
			a.Real = v
		case "block":
			a.Block = true
		case "luks":
			a.IsLUKS = true
		case "uuid":
			a.UUID = strings.TrimSpace(v)
		case "slots":
			a.Slots, _ = strconv.Atoi(strings.TrimSpace(v))
		case "sig":
			if !slices.Contains(a.Sigs, v) {
				a.Sigs = append(a.Sigs, v)
			}
		case "open":
			a.Open = true
		case "backing":
			a.Backing = v
		case "ctlink":
			a.CTLink = true
		case "ctexists":
			a.CTExists = true
		case "ctline":
			a.CTLines = append(a.CTLines, v)
		}
	}
	return a, nil
}

// CrypttabLine is the line that opens the device at boot, by its LUKS UUID
// so a disk that comes up under another name still opens. "none" asks for
// the passphrase.
func (l LUKS) CrypttabLine(uuid string) string {
	key := l.KeyFile
	if key == "" {
		key = "none"
	}
	return l.Name + " UUID=" + uuid + " " + key + " luks"
}

// crypttabInSync reports whether /etc/crypttab says what Crypttab asks.
func (l LUKS) crypttabInSync(a LUKSActual) bool {
	switch {
	case l.Crypttab == nil:
		return true
	case !*l.Crypttab:
		return len(a.CTLines) == 0
	}
	return !a.CTLink && len(a.CTLines) == 1 && slices.Equal(strings.Fields(a.CTLines[0]), strings.Fields(l.CrypttabLine(a.UUID)))
}

// InSync reports whether the device is LUKS with a key slot, open or closed
// as State asks, with its crypttab line. A header with no key slot is what
// a format that stopped part-way leaves, so it never counts.
func (l LUKS) InSync(a LUKSActual) bool {
	if !a.Block || !a.IsLUKS || a.Slots == 0 || !l.crypttabInSync(a) {
		return false
	}
	switch l.State {
	case LUKSOpened:
		return a.onDevice()
	case LUKSClosed:
		return !a.onDevice()
	}
	return true
}

// ApplyLUKS formats the device if it holds nothing, opens or closes it, and
// writes its crypttab line.
func ApplyLUKS(ctx context.Context, r modules.Runner, l LUKS) error {
	a, err := ReadLUKS(ctx, r, l)
	if err != nil {
		return err
	}
	if l.InSync(a) {
		return nil
	}
	if !a.Block {
		return fmt.Errorf("%s isn't a block device on this host", l.Device)
	}
	if a.Open && !a.onDevice() && l.State == LUKSOpened {
		return fmt.Errorf("/dev/mapper/%s is already open on %s, not %s; close it or give this step another name", l.Name, a.Backing, l.Device)
	}
	if !a.IsLUKS || a.Slots == 0 {
		if err := l.format(ctx, r); err != nil {
			return err
		}
	}
	switch {
	case l.State == LUKSOpened && !a.onDevice():
		if err := l.withKey(ctx, r, "open", "cryptsetup open --type luks {key} -- \"$d\" \"$n\""); err != nil {
			return err
		}
	case l.State == LUKSClosed && a.onDevice():
		if err := closeLUKS(ctx, r, l); err != nil {
			return err
		}
	}
	if l.Crypttab != nil {
		now, err := ReadLUKS(ctx, r, l)
		if err != nil {
			return err
		}
		if err := l.writeCrypttab(ctx, r, now); err != nil {
			return err
		}
	}
	after, err := ReadLUKS(ctx, r, l)
	if err != nil {
		return err
	}
	if !l.InSync(after) {
		return fmt.Errorf("%s isn't %s as /dev/mapper/%s after the change: %s", l.Device, l.State, l.Name, after.describe(l))
	}
	return nil
}

// describe says what a read found, for an error.
func (a LUKSActual) describe(l LUKS) string {
	var p []string
	switch {
	case !a.IsLUKS:
		p = append(p, "it isn't LUKS")
	case a.Slots == 0:
		p = append(p, "its LUKS header has no key slot")
	}
	if a.Open {
		p = append(p, "/dev/mapper/"+l.Name+" is open on "+a.Backing)
	} else {
		p = append(p, "/dev/mapper/"+l.Name+" isn't open")
	}
	if !l.crypttabInSync(a) {
		p = append(p, fmt.Sprintf("%s has %d line(s) for %s", Crypttab, len(a.CTLines), l.Name))
	}
	return strings.Join(p, ", ")
}

// withKey runs one cryptsetup command, cmd, with {key} standing for the key
// option: --key-file=- with the passphrase on stdin, or the key file. The
// script quotes d and n; nothing else in it reads stdin.
func (l LUKS) withKey(ctx context.Context, r modules.Runner, doing, cmd string) error {
	var stdin []byte
	key := "--key-file=-"
	switch {
	case l.Passphrase != "":
		stdin = []byte(l.Passphrase)
	case l.KeyFile != "":
		key = "--key-file=" + ssh.Quote(l.KeyFile)
	default:
		return fmt.Errorf("to %s %s, set key_file or passphrase_wo", doing, l.Device)
	}
	return l.runKeyed(ctx, r, doing, needCryptsetup+"d="+ssh.Quote(l.Device)+" n="+ssh.Quote(l.Name)+"\n"+strings.Replace(cmd, "{key}", key, 1), stdin)
}

// runKeyed runs a script that may get the passphrase on stdin, and takes
// the passphrase out of any error, though cryptsetup never prints it.
func (l LUKS) runKeyed(ctx context.Context, r modules.Runner, doing, script string, stdin []byte) error {
	res, err := r.Run(ctx, modules.GuardRoot(script), stdin)
	if err == nil && res.ExitCode == 0 {
		return nil
	}
	msg := ""
	if err != nil {
		msg = err.Error()
	} else {
		msg = strings.TrimSpace(string(res.Stderr) + string(res.Stdout))
		// cryptsetup's exit status for a key that opens no slot.
		if res.ExitCode == 2 && doing == "open" {
			msg = "the key doesn't open it (" + msg + ")"
		}
		if msg == "" {
			msg = fmt.Sprintf("exit status %d, with nothing printed", res.ExitCode)
		}
	}
	if l.Passphrase != "" {
		msg = strings.ReplaceAll(msg, l.Passphrase, "***")
	}
	return fmt.Errorf("%s %s: %s", doing, l.Device, msg)
}

// format makes the LUKS header. The checks run in the same script, just
// before luksFormat, whose --batch-mode would write over anything.
func (l LUKS) format(ctx context.Context, r modules.Runner) error {
	check := `[ -b "$d" ] || { echo "$d isn't a block device on this host" >&2; exit 1; }
busy=$(lsblk -nr -o NAME,TYPE,MOUNTPOINT -- "$d" </dev/null 2>/dev/null | awk 'NR > 1 && $2 != "part" || $3 != "" {print $1}' | head -n 1)
[ -z "$busy" ] || { echo "$d is in use: $busy is mounted or opened on it. Conn3x never formats a device in use" >&2; exit 1; }
if cryptsetup isLuks -- "$d" </dev/null 2>/dev/null && [ "$(` + luksSlots + `)" -gt 0 ]; then
  echo "$d already holds a LUKS header with a key slot. Conn3x never formats over one, even with force; if the key is wrong, fix key_file or passphrase_wo" >&2; exit 1
fi
sigs=$(` + luksSigs + ` | sort -u | tr '\n' ' ')
`
	if !l.Force {
		check += `! cryptsetup isLuks -- "$d" </dev/null 2>/dev/null || { echo "$d holds a LUKS header with no key slot, as a format that stopped part-way leaves. Formatting it again erases it, so Conn3x won't unless you set force = true" >&2; exit 1; }
[ -z "$sigs" ] || { echo "$d already holds ${sigs% }. Formatting it as LUKS erases everything on it, so Conn3x won't unless you set force = true" >&2; exit 1; }
`
	}
	return l.withKey(ctx, r, "format", check+"cryptsetup luksFormat --batch-mode --type luks2 {key} -- \"$d\"")
}

// closeLUKS closes the mapping if it's still on the device.
func closeLUKS(ctx context.Context, r modules.Runner, l LUKS) error {
	script := needCryptsetup + "d=" + ssh.Quote(l.Device) + " n=" + ssh.Quote(l.Name) + `
b=$(cryptsetup status -- "$n" </dev/null 2>/dev/null | sed -n 's/^ *device: *//p' | head -n 1)
[ -n "$b" ] || exit 0
[ "$(readlink -f -- "$b")" = "$(readlink -f -- "$d")" ] || { echo "/dev/mapper/$n is open on $b now, not $d, so Conn3x leaves it" >&2; exit 1; }
cryptsetup close -- "$n" </dev/null
`
	if _, err := run(ctx, r, script); err != nil {
		return fmt.Errorf("closing /dev/mapper/%s: %w", l.Name, err)
	}
	return nil
}

// notLinked runs just before the crypttab write's rename, so a link put
// there after the read isn't replaced with the file it pointed at.
const notLinked = `[ -f %s ] && [ ! -L ` + Crypttab + ` ] || { echo "` + Crypttab + ` became a symbolic link, which Conn3x won't replace; make it a regular file" >&2; exit 1; }`

// writeCrypttab puts the line in, or takes it out, keeping every other
// line, and the file's owner and mode, as they are.
func (l LUKS) writeCrypttab(ctx context.Context, r modules.Runner, a LUKSActual) error {
	if l.crypttabInSync(a) {
		return nil
	}
	if a.CTLink {
		return fmt.Errorf("%s is a symbolic link, which Conn3x won't write through or replace; make it a regular file", Crypttab)
	}
	want := ""
	if *l.Crypttab {
		if a.UUID == "" {
			return fmt.Errorf("%s has no LUKS UUID to put in %s", l.Device, Crypttab)
		}
		want = l.CrypttabLine(a.UUID)
	}
	cur := file.Actual{Mode: "0644", Owner: "root", Group: "root"}
	if a.CTExists {
		var err error
		if cur, err = file.Read(ctx, r, Crypttab); err != nil {
			return err
		}
	}
	w := file.Desired{Path: Crypttab, Content: EditCrypttab(cur.Content, l.Name, want), Mode: cur.Mode, Owner: cur.Owner, Group: cur.Group, ValidateCommand: notLinked}
	if err := file.Apply(ctx, r, w); err != nil {
		return fmt.Errorf("writing %s: %w", Crypttab, err)
	}
	return nil
}

// EditCrypttab sets name's line to want, in place of the first line for
// name, dropping any other; want "" takes them all out. Every other line
// stays byte for byte.
func EditCrypttab(content, name, want string) string {
	var b strings.Builder
	done := want == ""
	for _, line := range strings.SplitAfter(content, "\n") {
		if f := strings.Fields(line); len(f) > 0 && f[0] == name {
			if !done {
				b.WriteString(want + "\n")
				done = true
			}
			continue
		}
		b.WriteString(line)
	}
	if !done {
		if s := b.String(); s != "" && !strings.HasSuffix(s, "\n") {
			b.WriteString("\n")
		}
		b.WriteString(want + "\n")
	}
	return b.String()
}

// RemoveLUKS closes the mapping if it's open on the device, and takes the
// crypttab line out if the step kept one. The header stays.
func RemoveLUKS(ctx context.Context, r modules.Runner, l LUKS) error {
	a, err := ReadLUKS(ctx, r, l)
	if err != nil {
		return err
	}
	if a.onDevice() {
		if err := closeLUKS(ctx, r, l); err != nil {
			return err
		}
	}
	if l.Crypttab != nil && *l.Crypttab {
		off := false
		l.Crypttab = &off
		return l.writeCrypttab(ctx, r, a)
	}
	return nil
}
