// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package storage

import (
	stdbytes "bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

// stubHost runs the real scripts with /bin/sh, where cryptsetup, blkid,
// wipefs and lsblk are stubs that answer as env says, and nothing else is
// on PATH, so a missing tool is missing.
type stubHost struct {
	dir string
	env []string
}

func (h *stubHost) Run(ctx context.Context, cmd string, stdin []byte) (ssh.Result, error) {
	c := exec.CommandContext(ctx, "/bin/sh", "-c", cmd)
	c.Env = append([]string{"PATH=" + h.dir, "LC_ALL=C", "STUB_DIR=" + h.dir}, h.env...)
	c.Stdin = stdbytes.NewReader(stdin)
	var out, errb stdbytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	err := c.Run()
	res := ssh.Result{Stdout: out.Bytes(), Stderr: errb.Bytes()}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		res.ExitCode = exit.ExitCode()
		return res, nil
	}
	return res, err
}

// luksStubs answer for the device, and for a partition on it, a path
// with "kid" in it, from their own STUB_KID_ variables.
var luksStubs = map[string]string{
	"blkid": `case $1 in --version) echo "${STUB_BLKID_VERSION:-blkid from util-linux 2.40.2  (libblkid 2.40.2)}"; exit 0 ;; esac
eval "last=\${$#}"
case $last in *kid*)
  [ -z "${STUB_KID_BLKID_OUT:-}" ] || echo "$STUB_KID_BLKID_OUT"
  exit "${STUB_KID_BLKID_RC:-2}" ;;
esac
# -s PTTYPE answers STUB_PTTYPE; STUB_BLKID_OUT is the TYPE.
case " $* " in *" PTTYPE "*)
  [ -z "${STUB_PTTYPE:-}" ] || { echo "$STUB_PTTYPE"; exit 0; }
  exit "${STUB_BLKID_RC:-2}" ;;
esac
[ -z "${STUB_BLKID_OUT:-}" ] || echo "$STUB_BLKID_OUT"
exit "${STUB_BLKID_RC:-2}"`,
	"wipefs": `eval "last=\${$#}"
case $last in *kid*) exit "${STUB_KID_WIPEFS_RC:-0}" ;; esac
[ -z "${STUB_WIPEFS_OUT:-}" ] || echo "$STUB_WIPEFS_OUT"
exit "${STUB_WIPEFS_RC:-0}"`,
	"lsblk": `case $1 in -nrp)
  eval "last=\${$#}"
  echo "$last"
  for k in ${STUB_KIDS:-}; do echo "$k"; done
  exit "${STUB_KIDS_RC:-0}" ;;
esac
echo "${STUB_LSBLK_OUT:-loop0 loop }"
exit "${STUB_LSBLK_RC:-0}"`,
	"blockdev": `echo "${STUB_SIZE:-268435456}"
exit "${STUB_BLOCKDEV_RC:-0}"`,
	// dd writes the sectors asked for, STUB_DD_SHORT bytes fewer, and
	// STUB_DD_KID_SHORT fewer on a partition.
	"partx": `[ -z "${STUB_PARTX-1 2048}" ] || printf '%b\n' "${STUB_PARTX-1 2048}"
exit "${STUB_PARTX_RC:-0}"`,
	"dd": `count=0 short=${STUB_DD_SHORT:-0}
for a; do case $a in count=*) count=${a#count=} ;; if=*kid*) short=${STUB_DD_KID_SHORT:-0} ;; esac; done
n=$((count * 512 - short))
[ "$n" -le 0 ] || head -c "$n" /dev/zero
exit "${STUB_DD_RC:-0}"`,
	"cryptsetup": `case $1:${3:-} in
isLuks:*kid*) exit "${STUB_KID_ISLUKS_RC:-1}" ;;
luksDump:*kid*) [ -z "${STUB_KID_DUMP:-}" ] || printf '%s\n' "$STUB_KID_DUMP"; exit "${STUB_KID_DUMP_RC:-0}" ;;
isLuks:*) exit "${STUB_ISLUKS_RC:-1}" ;;
luksDump:*) [ -z "${STUB_DUMP:-}" ] || printf '%s\n' "$STUB_DUMP"; exit "${STUB_DUMP_RC:-0}" ;;
luksUUID:*) printf '%s\n' "$STUB_UUID" ;;
status:*) exit 4 ;;
luksFormat:*) cat >/dev/null; : > "$STUB_DIR/formatted" ;;
esac`,
}

// blockDevice finds a block device on the machine running the tests; the
// stubs answer for it, but the scripts' [ -b ] is the shell's own.
func blockDevice(t *testing.T) string {
	if d := findBlockDevice(); d != "" {
		return d
	}
	if os.Getenv("CI") != "" {
		t.Fatal("no block device here to point the scripts at, and CI must run these tests")
	}
	t.Skip("no block device here to point the scripts at")
	return ""
}

// stubSrc holds the stubs and the awk wrapper, written once before any
// test runs. Writing an executable while a parallel test forks can leave
// the fork holding it open, and its exec then fails with ETXTBSY, so each
// host's PATH only links to these.
var stubSrc string

func findBlockDevice() string {
	for _, d := range []string{"/dev/loop0", "/dev/sda", "/dev/vda", "/dev/xvda", "/dev/nvme0n1", "/dev/disk0"} {
		if fi, err := os.Stat(d); err == nil && fi.Mode()&os.ModeDevice != 0 && fi.Mode()&os.ModeCharDevice == 0 {
			return d
		}
	}
	return ""
}

// stubPartition is the kernel's view, in the sysfs fixture, of the
// partitions the stub tests link to the block device: partition 1 at
// sector 2048, as partx answers by default.
const stubPartition = "1 2048"

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "conn3x-luks-stubs-")
	if err == nil {
		stubSrc = dir
		// The scripts read the kernel's partitions from sysfs; a partition
		// stub resolves to the block device, so its entry is that name.
		sysfs = filepath.Join(dir, "sys")
		if d := findBlockDevice(); d != "" {
			if real, rerr := filepath.EvalSymlinks(d); rerr == nil {
				k := filepath.Join(sysfs, "class", "block", filepath.Base(real))
				nr, start, _ := strings.Cut(stubPartition, " ")
				if err = os.MkdirAll(k, 0o755); err == nil {
					if err = os.WriteFile(filepath.Join(k, "partition"), []byte(nr+"\n"), 0o644); err == nil {
						err = os.WriteFile(filepath.Join(k, "start"), []byte(start+"\n"), 0o644)
					}
				}
			}
		}
		for name, body := range luksStubs {
			if err = os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
				break
			}
		}
		if p, lerr := exec.LookPath("awk"); lerr == nil && err == nil {
			// awk that fails on the format's busy check, and only there.
			wrap := "#!/bin/sh\ncase \"${STUB_AWK_FAIL_BUSY:-}:$1\" in 1:*'\"part\"'*) exit 2 ;; esac\nexec " + p + " \"$@\"\n"
			err = os.WriteFile(filepath.Join(dir, "awk"), []byte(wrap), 0o755)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "writing the LUKS stubs:", err)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(stubSrc)
	os.Exit(code)
}

func newStubHost(t *testing.T, missing ...string) *stubHost {
	dir := t.TempDir()
	gone := func(name string) bool { return strings.Contains(" "+strings.Join(missing, " ")+" ", " "+name+" ") }
	link := func(from, name string) {
		if err := os.Symlink(from, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	for _, tool := range []string{"sh", "id", "readlink", "awk", "sed", "head", "cat", "wc"} {
		p, err := exec.LookPath(tool)
		if err != nil {
			t.Skipf("no %s here", tool)
		}
		switch {
		case gone(tool):
		case tool == "awk":
			link(filepath.Join(stubSrc, "awk"), tool)
		default:
			link(p, tool)
		}
	}
	for name := range luksStubs {
		if !gone(name) {
			link(filepath.Join(stubSrc, name), name)
		}
	}
	return &stubHost{dir: dir}
}

func (h *stubHost) formatted() bool {
	_, err := os.Stat(filepath.Join(h.dir, "formatted"))
	return err == nil
}

const luks2Dump = "LUKS header information\nVersion:       \t2\nKeyslots:\n  0: luks2\n\tKey:        512 bits\nTokens:\nDigests:\n  0: pbkdf2"

// A tool that fails, is missing or is BusyBox's never reads as an empty
// device, so nothing is formatted, with force or without.
func TestLUKSToolFailuresNeverFormat(t *testing.T) {
	dev := blockDevice(t)
	for name, c := range map[string]struct {
		env     []string
		missing []string
		want    string
	}{
		"blkid can't probe":       {env: []string{"STUB_BLKID_RC=4"}, want: "blkid -p failed"},
		"blkid ambivalent":        {env: []string{"STUB_BLKID_RC=8"}, want: "exit status 8"},
		"BusyBox blkid":           {env: []string{"STUB_BLKID_VERSION=BusyBox v1.36.1 multi-call binary.", "STUB_BLKID_RC=0"}, want: "isn't util-linux's"},
		"no wipefs":               {missing: []string{"wipefs"}, want: "wipefs isn't installed"},
		"no lsblk":                {missing: []string{"lsblk"}, want: "lsblk isn't installed"},
		"wipefs fails":            {env: []string{"STUB_WIPEFS_RC=1"}, want: "wipefs failed"},
		"lsblk fails":             {env: []string{"STUB_LSBLK_RC=1"}, want: "lsblk failed"},
		"luksDump fails":          {env: []string{"STUB_ISLUKS_RC=0", "STUB_UUID=0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0", "STUB_DUMP_RC=1"}, want: "luksDump failed"},
		"a working LUKS header":   {env: []string{"STUB_ISLUKS_RC=0", "STUB_UUID=0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0", "STUB_DUMP=" + luks2Dump}, want: "with a key slot"},
		"isLuks fails":            {env: []string{"STUB_ISLUKS_RC=4"}, want: "isLuks failed"},
		"no awk":                  {missing: []string{"awk"}, want: "awk isn't installed"},
		"no blockdev":             {missing: []string{"blockdev"}, want: "blockdev isn't installed"},
		"no dd":                   {missing: []string{"dd"}, want: "dd isn't installed"},
		"blockdev fails":          {env: []string{"STUB_BLOCKDEV_RC=1"}, want: "blockdev failed"},
		"a size that isn't one":   {env: []string{"STUB_SIZE=lots"}, want: "a size of"},
		"an unreadable device":    {env: []string{"STUB_DD_RC=1"}, want: "reading the start or end"},
		"a short read":            {env: []string{"STUB_DD_SHORT=512"}, want: "reading the start or end"},
		"an unscanned table":      {env: []string{"STUB_PTTYPE=gpt"}, want: "the kernel lists no partitions on it"},
		"awk fails on lsblk":      {env: []string{"STUB_AWK_FAIL_BUSY=1"}, want: "awk failed reading lsblk"},
		"damaged LUKS header":     {env: []string{"STUB_BLKID_RC=0", "STUB_BLKID_OUT=crypto_LUKS"}, want: "can't read"},
		"a newline in the UUID":   {env: []string{"STUB_ISLUKS_RC=0", "STUB_UUID=0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0\nctline=data x none luks"}, want: "holds a newline"},
		"a UUID that isn't one":   {env: []string{"STUB_ISLUKS_RC=0", "STUB_UUID=0f1e2d3c 4b5a"}, want: "isn't a UUID"},
		"a mounted partition":     {env: []string{"STUB_LSBLK_OUT=loop0 loop \nloop0p1 part /srv"}, want: "in use"},
		"a mapping on the device": {env: []string{"STUB_LSBLK_OUT=loop0 loop \nstray crypt "}, want: "in use"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			toolFailureNeverFormats(t, dev, name, c.env, c.missing, c.want)
		})
	}
}

func toolFailureNeverFormats(t *testing.T, dev, name string, env, missing []string, want string) {
	for _, force := range []bool{false, true} {
		h := newStubHost(t, missing...)
		h.env = env
		l := LUKS{Device: dev, Name: "data", State: LUKSPresent, Passphrase: secret, Force: force}
		// A working header is present, so apply has nothing to do; only
		// the format script's refusal matters for it.
		if name != "a working LUKS header" {
			if _, err := ApplyLUKS(ctx, h, l); err == nil || !strings.Contains(err.Error(), want) || h.formatted() {
				t.Errorf("force %v: apply: %v, formatted %v", force, err, h.formatted())
			}
		}
		if strings.HasPrefix(name, "a newline") || strings.HasPrefix(name, "a UUID") || strings.HasPrefix(name, "a mapping") {
			continue // read-only checks, or one the read reports as a holder
		}
		// The format script's own checks, as they run just before it.
		if err := l.format(ctx, h); err == nil || !strings.Contains(err.Error(), want) || h.formatted() {
			t.Errorf("force %v: format: %v, formatted %v", force, err, h.formatted())
		}
	}
}

// With every tool working, an empty device is formatted, and one with a
// file system only with force.
func TestLUKSStubbedFormat(t *testing.T) {
	dev := blockDevice(t)
	l := LUKS{Device: dev, Name: "data", State: LUKSPresent, Passphrase: secret}
	h := newStubHost(t)
	if err := l.format(ctx, h); err != nil || !h.formatted() {
		t.Errorf("empty: %v, formatted %v", err, h.formatted())
	}
	h = newStubHost(t)
	h.env = []string{"STUB_BLKID_RC=0", "STUB_BLKID_OUT=ext4", "STUB_WIPEFS_OUT=ext4"}
	if err := l.format(ctx, h); err == nil || !strings.Contains(err.Error(), "already holds ext4. Formatting") || h.formatted() {
		t.Errorf("ext4: %v, formatted %v", err, h.formatted())
	}
	l.Force = true
	if err := l.format(ctx, h); err != nil || !h.formatted() {
		t.Errorf("ext4 with force: %v, formatted %v", err, h.formatted())
	}
	// A header with no key slot needs force too.
	h = newStubHost(t)
	h.env = []string{"STUB_ISLUKS_RC=0", "STUB_DUMP=LUKS header information\nKeyslots:\nTokens:", "STUB_BLKID_RC=0", "STUB_BLKID_OUT=crypto_LUKS"}
	l.Force = false
	if err := l.format(ctx, h); err == nil || !strings.Contains(err.Error(), "no key slot") || h.formatted() {
		t.Errorf("no slot: %v, formatted %v", err, h.formatted())
	}
	l.Force = true
	if err := l.format(ctx, h); err != nil || !h.formatted() {
		t.Errorf("no slot with force: %v, formatted %v", err, h.formatted())
	}
}

// A key_file that isn't a non-empty regular file is refused before
// cryptsetup reads it, for a format, an open and a key check.
func TestLUKSKeyFileMustBeANonEmptyFile(t *testing.T) {
	dev := blockDevice(t)
	dir := t.TempDir()
	empty, full := filepath.Join(dir, "empty.key"), filepath.Join(dir, "full.key")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{empty, dir, filepath.Join(dir, "missing.key")} {
		h := newStubHost(t)
		l := LUKS{Device: dev, Name: "data", State: LUKSOpened, KeyFile: k}
		for doing, err := range map[string]error{
			"format": l.format(ctx, h),
			"open":   l.withKey(ctx, h, "open", "cryptsetup open --type luks {key} -- \"$d\" \"$n\""),
			"check":  l.withKey(ctx, h, "check key_file on", "cryptsetup open --test-passphrase {key} -- \"$d\""),
		} {
			if err == nil || !strings.Contains(err.Error(), "isn't a non-empty regular file") {
				t.Errorf("%s with %s: %v", doing, k, err)
			}
		}
		if h.formatted() {
			t.Errorf("%s: formatted", k)
		}
	}
	h := newStubHost(t)
	if err := (LUKS{Device: dev, Name: "data", State: LUKSPresent, KeyFile: full}).format(ctx, h); err != nil || !h.formatted() {
		t.Errorf("a key in a file: %v, formatted %v", err, h.formatted())
	}
}

// The crypttab write on the host's own flock, sha256sum, stat, mktemp and
// mv, against a file in a temp dir: it replaces the file with its mode
// kept only while the hash matches, and never writes through a link.
func TestLUKSCrypttabWriteScriptOnRealTools(t *testing.T) {
	for _, tool := range []string{"flock", "sha256sum", "stat", "mktemp", "mv", "chown", "chmod", "dirname"} {
		if _, err := exec.LookPath(tool); err != nil {
			if os.Getenv("CI") != "" {
				t.Fatalf("no %s here, and CI must run this test", tool)
			}
			t.Skipf("no %s here", tool)
		}
	}
	if err := exec.Command("stat", "-c", "%a", "/").Run(); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("stat here isn't GNU's, and CI must run this test")
		}
		t.Skip("stat here isn't GNU's")
	}
	dir := t.TempDir()
	ct, lock := filepath.Join(dir, "crypttab"), filepath.Join(dir, "lock")
	write := func(want, content string) ssh.Result {
		t.Helper()
		c := exec.Command("/bin/sh", "-c", crypttabWrite(ct, lock, want))
		c.Stdin = strings.NewReader(content)
		var out, errb stdbytes.Buffer
		c.Stdout, c.Stderr = &out, &errb
		err := c.Run()
		res := ssh.Result{Stdout: out.Bytes(), Stderr: errb.Bytes()}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			res.ExitCode = exit.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return res
	}
	old := "swap /dev/vda3 /dev/urandom swap\n"
	if err := os.WriteFile(ct, []byte(old), 0o640); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(old))
	if res := write("0000", "data none\n"); res.ExitCode == 0 || !strings.Contains(string(res.Stdout), crypttabChanged) {
		t.Errorf("a stale hash wrote: %+v", res)
	}
	if got, _ := os.ReadFile(ct); string(got) != old {
		t.Errorf("a stale hash changed the file: %q", got)
	}
	if res := write(hex.EncodeToString(sum[:]), old+"data none\n"); res.ExitCode != 0 {
		t.Fatalf("write: %s", res.Stderr)
	}
	fi, err := os.Lstat(ct)
	if got, _ := os.ReadFile(ct); err != nil || string(got) != old+"data none\n" || fi.Mode().Perm() != 0o640 || !fi.Mode().IsRegular() {
		t.Errorf("after the write: %q, %v, %v", got, fi.Mode(), err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".crypttab.conn3x.*")); len(left) != 0 {
		t.Errorf("left %v", left)
	}
	// A link is refused, and what it points at is left alone.
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(ct); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, ct); err != nil {
		t.Fatal(err)
	}
	if res := write(hex.EncodeToString(sum[:]), "x\n"); res.ExitCode == 0 || !strings.Contains(string(res.Stderr), "symbolic link") {
		t.Errorf("a link was written: %+v", res)
	}
	if got, _ := os.ReadFile(target); string(got) != old {
		t.Errorf("the link's target changed: %q", got)
	}
}

// force on a whole disk never formats over a LUKS volume on one of its
// partitions, and any failure checking one refuses.
func TestLUKSForceNeverFormatsOverALUKSPartition(t *testing.T) {
	dev := blockDevice(t)
	for name, c := range map[string]struct {
		env     []string
		missing []string
		kid     bool // the partition is a block device
		want    string
	}{
		"a working LUKS partition":  {env: []string{"STUB_KID_ISLUKS_RC=0", "STUB_KID_DUMP=" + luks2Dump}, kid: true, want: "a partition on " + dev + ", holds a working LUKS header"},
		"a damaged LUKS partition":  {env: []string{"STUB_KID_BLKID_RC=0", "STUB_KID_BLKID_OUT=crypto_LUKS"}, kid: true, want: "holds a LUKS signature that cryptsetup can't read"},
		"isLuks fails on it":        {env: []string{"STUB_KID_ISLUKS_RC=4"}, kid: true, want: "isLuks failed on"},
		"luksDump fails on it":      {env: []string{"STUB_KID_ISLUKS_RC=0", "STUB_KID_DUMP_RC=1"}, kid: true, want: "luksDump failed"},
		"blkid fails on it":         {env: []string{"STUB_KID_BLKID_RC=4"}, kid: true, want: "blkid -p failed"},
		"wipefs fails on it":        {env: []string{"STUB_KID_WIPEFS_RC=1"}, kid: true, want: "wipefs failed"},
		"lsblk can't list them":     {env: []string{"STUB_KIDS_RC=1"}, kid: true, want: "lsblk failed listing the partitions"},
		"one that isn't a device":   {kid: false, want: "isn't a block device here"},
		"its start can't be read":   {env: []string{"STUB_DD_KID_SHORT=1"}, kid: true, want: "reading the start of"},
		"an entry the kernel lacks": {env: []string{`STUB_PARTX=1 2048\n2 409600`}, kid: true, want: "doesn't match the partitions the kernel lists"},
		"an entry that moved":       {env: []string{"STUB_PARTX=1 4096"}, kid: true, want: "run partprobe"},
		"no entries on disk":        {env: []string{"STUB_PARTX="}, kid: true, want: "doesn't match the partitions the kernel lists"},
		"partx fails":               {env: []string{"STUB_PARTX_RC=1"}, kid: true, want: "partx failed reading"},
		"no partx":                  {missing: []string{"partx"}, kid: true, want: "partx isn't installed"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newStubHost(t, c.missing...)
			kid := filepath.Join(h.dir, "kid1")
			if c.kid {
				if err := os.Symlink(dev, kid); err != nil {
					t.Fatal(err)
				}
			}
			h.env = append([]string{"STUB_KIDS=" + kid, "STUB_BLKID_RC=0", "STUB_BLKID_OUT=gpt", "STUB_PTTYPE=gpt"}, c.env...)
			l := LUKS{Device: dev, Name: "data", State: LUKSPresent, Passphrase: secret, Force: true}
			err := l.format(ctx, h)
			if err == nil || !strings.Contains(err.Error(), c.want) || h.formatted() {
				t.Errorf("format: %v, formatted %v", err, h.formatted())
			}
			if strings.HasPrefix(name, "a ") && (err == nil || !strings.Contains(err.Error(), `Did you mean device = "`+kid+`"?`)) {
				t.Errorf("the error doesn't suggest the partition: %v", err)
			}
		})
	}
	// A partition with nothing on it is the partition table force covers.
	h := newStubHost(t)
	kid := filepath.Join(h.dir, "kid1")
	if err := os.Symlink(dev, kid); err != nil {
		t.Fatal(err)
	}
	h.env = []string{"STUB_KIDS=" + kid, "STUB_BLKID_RC=0", "STUB_BLKID_OUT=gpt", "STUB_PTTYPE=gpt"}
	l := LUKS{Device: dev, Name: "data", State: LUKSPresent, Passphrase: secret, Force: true}
	if err := l.format(ctx, h); err != nil || !h.formatted() {
		t.Errorf("an empty partition, with force: %v, formatted %v", err, h.formatted())
	}
}

// A holder is a crypt mapping right on the device: one nested on it, or
// on a partition, isn't, and a name lsblk prints with an @ reads fine.
func TestLUKSHoldersAreOnlyDirectMappings(t *testing.T) {
	dev := blockDevice(t)
	h := newStubHost(t)
	h.env = []string{"STUB_LSBLK_OUT=loop0 loop  \ndm-0 crypt loop0 data@1\ndm-1 crypt dm-0 inner\nloop0p1 part loop0 loop0p1\ndm-2 crypt loop0p1 onpart"}
	a, err := ReadLUKS(ctx, h, LUKS{Device: dev, Name: "data", State: LUKSPresent})
	if err != nil || len(a.Holders) != 1 || a.Holders[0] != "data@1" {
		t.Errorf("holders %q, %v", a.Holders, err)
	}
}
