// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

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

// MaxPassphrase is cryptsetup's DEFAULT_PASSPHRASE_SIZE_MAX, the longest
// passphrase it reads when one is typed, as at boot ("Maximum interactive
// passphrase length 512" in cryptsetup --help, 2.8.6).
const MaxPassphrase = 512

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
	// KnownUUID is the header's UUID as the step last read it, from state.
	// It finds the step's crypttab lines when the device can't be read.
	KnownUUID string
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
	if len(l.Passphrase) > MaxPassphrase {
		return fmt.Errorf("passphrase_wo is longer than %d bytes, the most cryptsetup accepts when a passphrase is typed", MaxPassphrase)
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
	Holders  []string // crypt mappings open on the device, by name
	Open     bool     // Name is an active mapping
	Backing  string   // the device it's on, resolved
	CTLink   bool     // /etc/crypttab is a symbolic link
	CTLines  []string // /etc/crypttab lines for Name
	CTExists bool
}

// onDevice reports whether Name is open on Device.
func (a LUKSActual) onDevice() bool { return a.Open && a.Backing == a.Real }

// otherHolder is a mapping open on the device under another name, or "".
func (a LUKSActual) otherHolder(name string) string {
	for _, h := range a.Holders {
		if h != name {
			return h
		}
	}
	return ""
}

var (
	luksUUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	sigName  = regexp.MustCompile(`^[A-Za-z0-9_.+-]+$`)
)

// luksTools stops a script on a host without cryptsetup, util-linux's
// blkid, wipefs, lsblk and blockdev, or the awk and dd the checks run.
// BusyBox's blkid ignores -p, -o and -s and exits 0, and BusyBox has no
// wipefs or lsblk, so an empty answer from them would read as an empty
// device.
const luksTools = `for t in cryptsetup blkid wipefs lsblk blockdev awk dd; do
  command -v "$t" >/dev/null 2>&1 || { echo "$t isn't installed; add a package step for cryptsetup and util-linux before this one" >&2; exit 1; }
done
case $(blkid --version 2>/dev/null </dev/null) in *util-linux*) ;; *) echo "blkid isn't util-linux's, which Conn3x needs to tell what a device holds; install util-linux" >&2; exit 1 ;; esac
`

// luksFuncs reads a device's key slots and signatures, and fails, never
// answers 0 or nothing, when a tool fails. slots counts the key slots in
// use: LUKS2 lists them under Keyslots, LUKS1 marks each ENABLED. sigs is
// every signature: file system, partition table, RAID, LUKS. blkid exits
// 2 when it finds nothing, and anything else but 0 is a failure, such as
// 4 for a device it can't probe or 8 for an ambivalent result.
const luksFuncs = `slots() {
  o=$(cryptsetup luksDump -- "$1" </dev/null) || { echo "cryptsetup luksDump failed on $1, so Conn3x can't tell which key slots are in use" >&2; return 1; }
  c=$(printf '%s\n' "$o" | awk '/^Key Slot [0-7]: ENABLED/{n++} /^Keyslots:/{k=1; next} /^[^ \t]/{k=0} k && /^  [0-9]+: /{n++} END{print n+0}') || return 1
  case $c in ''|*[!0-9]*) echo "counting the key slots on $1 gave \"$c\"" >&2; return 1 ;; esac
  printf '%s\n' "$c"
}
sigs() {
  for s in TYPE PTTYPE; do
    v=$(blkid -p -o value -s "$s" -- "$1" </dev/null); rc=$?
    case $rc in 0) printf '%s\n' "$v" ;; 2) ;; *) echo "blkid -p failed on $1 with exit status $rc, so Conn3x can't tell what it holds" >&2; return 1 ;; esac
  done
  v=$(wipefs -n -i -O TYPE -- "$1" </dev/null) || { echo "wipefs failed on $1, so Conn3x can't tell what it holds" >&2; return 1; }
  printf '%s\n' "$v"
}
nl=$(printf '\nx'); nl=${nl%x}
put() { case $2 in *"$nl"*) echo "the $1 read on this host holds a newline" >&2; exit 1 ;; esac; printf '%s=%s\n' "$1" "$2"; }
`

// ReadLUKS reads the device, the mapping and the crypttab lines. Nothing it
// runs reads stdin or a key, and any tool that fails fails the read.
func ReadLUKS(ctx context.Context, r modules.Runner, l LUKS) (LUKSActual, error) {
	if err := l.Validate(); err != nil {
		return LUKSActual{}, err
	}
	script := luksTools + luksFuncs + "d=" + ssh.Quote(l.Device) + " n=" + ssh.Quote(l.Name) + " ct=" + Crypttab + `
real=$(readlink -f -- "$d") || real=$d
put real "$real"
if [ -b "$d" ]; then
  echo block=1
  cryptsetup isLuks -- "$d" </dev/null 2>/dev/null; rc=$?
  case $rc in
  0)
    echo luks=1
    u=$(cryptsetup luksUUID -- "$d" </dev/null) || { echo "cryptsetup luksUUID failed on $d" >&2; exit 1; }
    put uuid "$u"
    s=$(slots "$d") || exit 1
    put slots "$s" ;;
  1)
    s=$(sigs "$d") || exit 1
    for x in $s; do put sig "$x"; done ;;
  *) echo "cryptsetup isLuks failed on $d with exit status $rc" >&2; exit 1 ;;
  esac
  h=$(lsblk -nr -o NAME,TYPE -- "$d" </dev/null) || { echo "lsblk failed on $d" >&2; exit 1; }
  printf '%s\n' "$h" | awk 'NR > 1 && $2 == "crypt" { print "holder=" $1 }' || exit 1
fi
if cryptsetup status -- "$n" </dev/null >/dev/null 2>&1; then
  echo open=1
  b=$(cryptsetup status -- "$n" </dev/null | sed -n 's/^ *device: *//p' | head -n 1)
  [ -z "$b" ] || put backing "$(readlink -f -- "$b")"
fi
if [ -L "$ct" ]; then echo ctlink=1; fi
if [ -f "$ct" ]; then
  echo ctexists=1
  awk -v n="$n" '$1 "" == n "" { print "ctline=" $0 }' "$ct" || exit 1
fi
`
	out, err := run(ctx, r, script)
	if err != nil {
		return LUKSActual{}, err
	}
	return parseLUKS(l, out)
}

// parseLUKS reads ReadLUKS's key=value lines. A key it doesn't know, or one
// it knows once seen twice, fails it, so a value with a newline in it can't
// pass as another field.
func parseLUKS(l LUKS, out string) (LUKSActual, error) {
	var a LUKSActual
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		switch k {
		case "sig", "holder", "ctline":
		default:
			if seen[k] {
				return LUKSActual{}, fmt.Errorf("reading %s: the host printed %s twice", l.Device, k)
			}
			seen[k] = true
		}
		if !ok {
			return LUKSActual{}, fmt.Errorf("reading %s: the host printed %q", l.Device, line)
		}
		switch k {
		case "real":
			a.Real = v
		case "block":
			a.Block = true
		case "luks":
			a.IsLUKS = true
		case "uuid":
			if !luksUUID.MatchString(v) {
				return LUKSActual{}, fmt.Errorf("the LUKS header on %s gives its UUID as %q, which isn't a UUID, so Conn3x won't use it", l.Device, v)
			}
			a.UUID = strings.ToLower(v)
		case "slots":
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				return LUKSActual{}, fmt.Errorf("reading %s: %q isn't a count of key slots", l.Device, v)
			}
			a.Slots = n
		case "sig":
			if !sigName.MatchString(v) {
				return LUKSActual{}, fmt.Errorf("reading %s: blkid or wipefs gave the signature %q", l.Device, v)
			}
			if !slices.Contains(a.Sigs, v) {
				a.Sigs = append(a.Sigs, v)
			}
		case "holder":
			if !lvmName.MatchString(v) {
				return LUKSActual{}, fmt.Errorf("reading %s: lsblk gave the mapping %q", l.Device, v)
			}
			a.Holders = append(a.Holders, v)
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
		default:
			return LUKSActual{}, fmt.Errorf("reading %s: the host printed %q", l.Device, line)
		}
	}
	if a.IsLUKS && a.UUID == "" {
		return LUKSActual{}, fmt.Errorf("reading %s: cryptsetup gave no LUKS UUID", l.Device)
	}
	return a, nil
}

// keyField is the crypttab key field: the key file, or "none" to ask for
// the passphrase.
func (l LUKS) keyField() string {
	if l.KeyFile == "" {
		return "none"
	}
	return l.KeyFile
}

// uuid is the header's UUID: the read's, or with no header to read, the
// one in state.
func (l LUKS) uuid(a LUKSActual) string {
	if a.UUID != "" {
		return a.UUID
	}
	return strings.ToLower(l.KnownUUID)
}

// ours reports whether crypttab fields f are this step's: name, on this
// device by its LUKS UUID or its path.
func (l LUKS) ours(f []string, a LUKSActual) bool {
	if len(f) < 2 || f[0] != l.Name {
		return false
	}
	if u := l.uuid(a); u != "" && (strings.EqualFold(f[1], "UUID="+u) || strings.EqualFold(f[1], "/dev/disk/by-uuid/"+u)) {
		return true
	}
	return f[1] == l.Device || f[1] == a.Real
}

// hasLUKS reports whether a crypttab options field has the luks option.
func hasLUKS(opts string) bool { return slices.Contains(strings.Split(opts, ","), "luks") }

// lineInSync reports whether crypttab fields f are the line Crypttab wants.
func (l LUKS) lineInSync(f []string, a LUKSActual) bool {
	return len(f) >= 4 && f[0] == l.Name && f[1] == "UUID="+a.UUID && f[2] == l.keyField() && hasLUKS(f[3])
}

// crypttabInSync reports whether /etc/crypttab says what Crypttab asks.
// true wants one line for name, on this device by UUID, with the key and
// the luks option; its other options are the host's. false wants no line
// for name on this device; one for name on another device stays.
func (l LUKS) crypttabInSync(a LUKSActual) bool {
	if l.Crypttab == nil {
		return true
	}
	if !*l.Crypttab {
		for _, line := range a.CTLines {
			if l.ours(strings.Fields(line), a) {
				return false
			}
		}
		return true
	}
	return !a.CTLink && len(a.CTLines) == 1 && l.lineInSync(strings.Fields(a.CTLines[0]), a)
}

// InSync reports whether the device is LUKS with a key slot, open or closed
// as State asks, with its crypttab line. A header with no key slot is what
// a format that stopped part-way leaves, so it never counts. Closed means
// open under no name at all.
func (l LUKS) InSync(a LUKSActual) bool {
	if !a.Block || !a.IsLUKS || a.Slots == 0 || !l.crypttabInSync(a) {
		return false
	}
	switch l.State {
	case LUKSOpened:
		return a.onDevice()
	case LUKSClosed:
		return !a.onDevice() && len(a.Holders) == 0
	}
	return true
}

// ApplyLUKS formats the device if it holds nothing, opens or closes it, and
// writes its crypttab line.
func ApplyLUKS(ctx context.Context, r modules.Runner, l LUKS) (LUKSActual, error) {
	a, err := ReadLUKS(ctx, r, l)
	if err != nil || l.InSync(a) {
		return a, err
	}
	return l.apply(ctx, r, a)
}

// apply makes the host match, from a read a that found it out of sync,
// and returns the read after.
func (l LUKS) apply(ctx context.Context, r modules.Runner, a LUKSActual) (LUKSActual, error) {
	if !a.Block {
		return LUKSActual{}, fmt.Errorf("%s isn't a block device on this host", l.Device)
	}
	if a.Open && !a.onDevice() && l.State == LUKSOpened {
		return LUKSActual{}, fmt.Errorf("/dev/mapper/%s is already open on %s, not %s; close it or give this step another name", l.Name, a.Backing, l.Device)
	}
	if h := a.otherHolder(l.Name); h != "" && l.State != LUKSPresent {
		return LUKSActual{}, fmt.Errorf("%s is open as /dev/mapper/%s, not %s; close that by hand, or set name to %s", l.Device, h, l.Name, h)
	}
	if !a.IsLUKS || a.Slots == 0 {
		if err := l.format(ctx, r); err != nil {
			return LUKSActual{}, err
		}
	}
	switch {
	case l.State == LUKSOpened && !a.onDevice():
		if err := l.withKey(ctx, r, "open", "cryptsetup open --type luks {key} -- \"$d\" \"$n\""); err != nil {
			return LUKSActual{}, err
		}
	case l.State == LUKSClosed && a.onDevice():
		if err := closeLUKS(ctx, r, l); err != nil {
			return LUKSActual{}, err
		}
	}
	if l.Crypttab != nil {
		now, err := ReadLUKS(ctx, r, l)
		if err != nil {
			return LUKSActual{}, err
		}
		if !l.crypttabInSync(now) {
			// A line naming a key file that doesn't open the header
			// would stop the next boot, so prove it does first.
			if *l.Crypttab && l.KeyFile != "" {
				k := l
				k.Passphrase = ""
				if err := k.withKey(ctx, r, "check key_file on", "cryptsetup open --test-passphrase {key} -- \"$d\""); err != nil {
					return LUKSActual{}, err
				}
			}
			if err := l.writeCrypttab(ctx, r, now); err != nil {
				return LUKSActual{}, err
			}
		}
	}
	after, err := ReadLUKS(ctx, r, l)
	if err != nil {
		return LUKSActual{}, err
	}
	if !l.InSync(after) {
		return LUKSActual{}, fmt.Errorf("%s isn't %s as /dev/mapper/%s after the change: %s", l.Device, l.State, l.Name, after.describe(l))
	}
	return after, nil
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
	if h := a.otherHolder(l.Name); h != "" {
		p = append(p, "it's open as /dev/mapper/"+h)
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
		// cryptsetup takes an empty file, or a directory's read error, as
		// a key the step never meant.
		cmd = "k=" + ssh.Quote(l.KeyFile) + `
[ -f "$k" ] && [ -s "$k" ] || { echo "key_file $k isn't a non-empty regular file on this host" >&2; exit 1; }
` + cmd
	default:
		return fmt.Errorf("to %s %s, set key_file or passphrase_wo", doing, l.Device)
	}
	return l.runKeyed(ctx, r, doing, luksTools+luksFuncs+"d="+ssh.Quote(l.Device)+" n="+ssh.Quote(l.Name)+"\n"+strings.Replace(cmd, "{key}", key, 1), stdin)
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
		if res.ExitCode == 2 && doing != "format" {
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
// before luksFormat, whose --batch-mode would write over anything, on the
// device the path resolves to then. A tool that fails stops it.
func (l LUKS) format(ctx context.Context, r modules.Runner) error {
	check := `d=$(readlink -f -- "$d") || { echo "can't resolve $d" >&2; exit 1; }
[ -b "$d" ] || { echo "$d isn't a block device on this host" >&2; exit 1; }
tree=$(lsblk -nr -o NAME,TYPE,MOUNTPOINT -- "$d" </dev/null) || { echo "lsblk failed on $d, so Conn3x can't tell whether it's in use" >&2; exit 1; }
[ -n "$tree" ] || { echo "lsblk listed nothing for $d" >&2; exit 1; }
busy=$(printf '%s\n' "$tree" | awk 'NR > 1 && $2 != "part" || $3 != "" {print $1; exit}') || { echo "awk failed reading lsblk's list for $d" >&2; exit 1; }
[ -z "$busy" ] || { echo "$d is in use: $busy is mounted or opened on it. Conn3x never formats a device in use" >&2; exit 1; }
# force covers a partition table, never a working LUKS volume on one of
# its partitions: /dev/sdb for /dev/sdb1 is a one-character typo.
kids=$(lsblk -nrp -o NAME -- "$d" </dev/null) || { echo "lsblk failed listing the partitions on $d" >&2; exit 1; }
kids=$(printf '%s\n' "$kids" | awk 'NR > 1') || { echo "awk failed reading the partitions on $d" >&2; exit 1; }
for c in $kids; do
  [ -b "$c" ] || { echo "lsblk lists $c on $d, but it isn't a block device here, so Conn3x can't check it" >&2; exit 1; }
  cryptsetup isLuks -- "$c" </dev/null 2>/dev/null; rc=$?
  case $rc in
  0) s=$(slots "$c") || exit 1
     [ "$s" -eq 0 ] || { echo "$c, a partition on $d, holds a working LUKS header. Formatting $d would erase it, so Conn3x won't, even with force. Did you mean device = \"$c\"?" >&2; exit 1; } ;;
  1) cs=$(sigs "$c") || exit 1
     case " $(printf '%s ' $cs)" in *" crypto_LUKS "*) echo "$c, a partition on $d, holds a LUKS signature that cryptsetup can't read. The header may be damaged but repairable, so Conn3x never formats $d over it, even with force. Did you mean device = \"$c\"?" >&2; exit 1 ;; esac ;;
  *) echo "cryptsetup isLuks failed on $c, a partition on $d, with exit status $rc" >&2; exit 1 ;;
  esac
done
luks=
cryptsetup isLuks -- "$d" </dev/null 2>/dev/null; rc=$?
case $rc in
0) s=$(slots "$d") || exit 1
   [ "$s" -eq 0 ] || { echo "$d already holds a LUKS header with a key slot. Conn3x never formats over one, even with force; if the key is wrong, fix key_file or passphrase_wo" >&2; exit 1; }
   luks=1 ;;
1) ;;
*) echo "cryptsetup isLuks failed on $d with exit status $rc" >&2; exit 1 ;;
esac
size=$(blockdev --getsize64 "$d" </dev/null) || { echo "blockdev failed on $d" >&2; exit 1; }
case $size in ''|*[!0-9]*) echo "blockdev gave $d a size of \"$size\"" >&2; exit 1 ;; esac
[ "$size" -ge 512 ] || { echo "$d is $size bytes, too small to hold LUKS" >&2; exit 1; }
# A device that can't be read would answer blkid and wipefs with nothing,
# so its first and last MiB must read, bypassing the cache where dd can.
rd() {
  dd if="$d" of=/dev/null bs=512 skip="$1" count="$2" iflag=direct </dev/null 2>/dev/null ||
    dd if="$d" of=/dev/null bs=512 skip="$1" count="$2" </dev/null 2>/dev/null
}
secs=$((size / 512)) want=2048
[ "$secs" -ge "$want" ] || want=$secs
rd 0 "$want" && rd $((secs - want)) "$want" || { echo "reading the start or end of $d failed, so Conn3x can't tell what it holds" >&2; exit 1; }
found=$(sigs "$d") || exit 1
found=$(printf '%s\n' "$found" | awk 'NF && !seen[$0]++ { printf "%s ", $0 }') || { echo "awk failed reading $d's signatures" >&2; exit 1; }
if [ -z "$luks" ]; then
  case " $found " in *" crypto_LUKS "*) echo "$d holds a LUKS signature that cryptsetup can't read. The header may be damaged but repairable, so Conn3x never formats over it, even with force" >&2; exit 1 ;; esac
fi
`
	if !l.Force {
		check += `[ -z "$luks" ] || { echo "$d holds a LUKS header with no key slot, as a format that stopped part-way leaves. Formatting it again erases it, so Conn3x won't unless you set force = true" >&2; exit 1; }
[ -z "$found" ] || { echo "$d already holds ${found% }. Formatting it as LUKS erases everything on it, so Conn3x won't unless you set force = true" >&2; exit 1; }
`
	}
	return l.withKey(ctx, r, "format", check+"cryptsetup luksFormat --batch-mode --type luks2 {key} -- \"$d\"")
}

// closeLUKS closes the mapping if it's still on the device.
func closeLUKS(ctx context.Context, r modules.Runner, l LUKS) error {
	script := luksTools + "d=" + ssh.Quote(l.Device) + " n=" + ssh.Quote(l.Name) + `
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

// CrypttabLock is the lock every luks_device write of /etc/crypttab
// takes, so steps on one host take turns.
const CrypttabLock = "/run/conn3x-crypttab.lock"

// crypttabChanged is what the write prints when the file isn't what the
// step read, because something else wrote it in between.
const crypttabChanged = "conn3x-crypttab-changed"

// crypttabWrite is the script that replaces ct with stdin under lock,
// only if ct still has the hash want ("absent" when it didn't exist),
// keeping its owner and mode. A link is refused, before and just before
// the rename.
func crypttabWrite(ct, lock, want string) string {
	return "ct=" + ssh.Quote(ct) + " lock=" + ssh.Quote(lock) + " want=" + ssh.Quote(want) + `
command -v flock >/dev/null 2>&1 || { echo "flock isn't installed; add a package step for util-linux before this one" >&2; exit 1; }
exec 9>"$lock" || exit 1
flock -w 120 9 || { echo "timed out waiting for another step's lock on $ct" >&2; exit 1; }
[ ! -L "$ct" ] || { echo "$ct is a symbolic link, which Conn3x won't write through or replace; make it a regular file" >&2; exit 1; }
if [ -e "$ct" ]; then
  [ -f "$ct" ] || { echo "$ct isn't a regular file" >&2; exit 1; }
  have=$(sha256sum < "$ct") || exit 1
  have=${have%% *}
  mode=$(stat -c %a -- "$ct") && owner=$(stat -c %u:%g -- "$ct") || exit 1
else
  have=absent mode=644 owner=0:0
fi
[ "$have" = "$want" ] || { echo ` + crypttabChanged + `; exit 1; }
p=$ct
tmp=$(mktemp "$(dirname -- "$ct")/.crypttab.conn3x.XXXXXX") || exit 1
trap 'rm -f -- "$tmp"' EXIT
cat > "$tmp" && chown -- "$owner" "$tmp" && chmod -- "$mode" "$tmp" || exit 1
` + file.SyncFile + `
[ ! -L "$ct" ] || { echo "$ct became a symbolic link, which Conn3x won't replace; make it a regular file" >&2; exit 1; }
` + file.Replace + ` || exit 1
trap - EXIT
` + file.SyncDir + `
if command -v restorecon >/dev/null 2>&1; then restorecon -- "$ct" 2>/dev/null || true; fi
`
}

// crypttabTries is how often a write is tried when other writers keep
// changing the file between the read and the write.
const crypttabTries = 32

// writeCrypttab puts the line in, or takes it out, keeping every other
// line as it is. It writes only if the file is still what it read, and
// reads again and retries when another writer got there first.
func (l LUKS) writeCrypttab(ctx context.Context, r modules.Runner, a LUKSActual) error {
	for try := 1; ; try++ {
		if l.crypttabInSync(a) {
			return nil
		}
		if a.CTLink {
			return fmt.Errorf("%s is a symbolic link, which Conn3x won't write through or replace; make it a regular file", Crypttab)
		}
		cur, err := file.Read(ctx, r, Crypttab)
		if err != nil {
			return err
		}
		next, err := l.EditCrypttab(cur.Content, a)
		if err != nil {
			return err
		}
		sum := "absent"
		if cur.Exists {
			h := sha256.Sum256([]byte(cur.Content))
			sum = hex.EncodeToString(h[:])
		}
		res, err := r.Run(ctx, modules.GuardRoot(crypttabWrite(Crypttab, CrypttabLock, sum)), []byte(next))
		switch {
		case err != nil:
			return fmt.Errorf("writing %s: %w", Crypttab, err)
		case res.ExitCode == 0:
			return nil
		case !strings.Contains(string(res.Stdout), crypttabChanged):
			return fmt.Errorf("writing %s: %s", Crypttab, strings.TrimSpace(string(res.Stderr)+string(res.Stdout)))
		case try == crypttabTries:
			return fmt.Errorf("writing %s: it changed under Conn3x %d times in a row; another writer keeps changing it", Crypttab, try)
		}
		// Jittered, so writers that collided don't collide again.
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(10+rand.IntN(40)) * time.Millisecond):
		}
		if a, err = ReadLUKS(ctx, r, l); err != nil {
			return err
		}
	}
}

// EditCrypttab returns content with the step's line as Crypttab asks, from
// what a read found. true rewrites the first line for name on this device,
// keeping its options with luks among them and any fields after them, and
// drops any other for it; a line for name on another device is refused.
// false drops the lines for name on this device. Every other line stays
// byte for byte.
func (l LUKS) EditCrypttab(content string, a LUKSActual) (string, error) {
	keep := l.Crypttab != nil && *l.Crypttab
	if keep && a.UUID == "" {
		return "", fmt.Errorf("%s has no LUKS UUID to put in %s", l.Device, Crypttab)
	}
	var b strings.Builder
	done := !keep
	for _, line := range strings.SplitAfter(content, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != l.Name {
			b.WriteString(line)
			continue
		}
		if !l.ours(f, a) {
			if keep {
				return "", fmt.Errorf("%s already has a line for %s on %s, not %s; remove it, or give this step another name", Crypttab, l.Name, f[min(1, len(f)-1)], l.Device)
			}
			b.WriteString(line)
			continue
		}
		if !done {
			b.WriteString(l.crypttabLine(f, a) + "\n")
			done = true
		}
	}
	if !done {
		if s := b.String(); s != "" && !strings.HasSuffix(s, "\n") {
			b.WriteString("\n")
		}
		b.WriteString(l.crypttabLine(nil, a) + "\n")
	}
	return b.String(), nil
}

// crypttabLine is the step's line, by the header's UUID so a disk that
// comes up under another name still opens, keeping the options and later
// fields of was, the line it replaces, with luks added if they lack it.
func (l LUKS) crypttabLine(was []string, a LUKSActual) string {
	f := []string{l.Name, "UUID=" + a.UUID, l.keyField(), "luks"}
	if len(was) >= 4 {
		f = append(f[:3], was[3:]...)
		if !hasLUKS(f[3]) {
			f[3] = "luks," + f[3]
		}
	}
	return strings.Join(f, " ")
}

// RemoveLUKS closes the mapping if it's open on the device, and takes the
// step's crypttab line out if it kept one. The header stays.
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
		// With no UUID to match by, a line for name could be this step's on
		// a disk that's gone; leaving it, and saying nothing, would have
		// the next boot wait for that disk.
		if l.uuid(a) == "" {
			var left []string
			for _, line := range a.CTLines {
				if !l.ours(strings.Fields(line), a) {
					left = append(left, strings.TrimSpace(line))
				}
			}
			if len(left) > 0 {
				return fmt.Errorf("%s can't be read, and the step has no LUKS UUID in state to find its line by, so Conn3x can't tell whether %s %q in %s is this step's. If it is, take it out by hand, then remove the step again", l.Device, plural(len(left), "the line", "the lines"), left, Crypttab)
			}
		}
		return l.writeCrypttab(ctx, r, a)
	}
	return nil
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
