// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package storage

import (
	stdbytes "bytes"
	"context"
	"errors"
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

var luksStubs = map[string]string{
	"blkid": `case $1 in --version) echo "${STUB_BLKID_VERSION:-blkid from util-linux 2.40.2  (libblkid 2.40.2)}"; exit 0 ;; esac
[ -z "${STUB_BLKID_OUT:-}" ] || echo "$STUB_BLKID_OUT"
exit "${STUB_BLKID_RC:-2}"`,
	"wipefs": `[ -z "${STUB_WIPEFS_OUT:-}" ] || echo "$STUB_WIPEFS_OUT"
exit "${STUB_WIPEFS_RC:-0}"`,
	"lsblk": `echo "${STUB_LSBLK_OUT:-loop0 loop }"
exit "${STUB_LSBLK_RC:-0}"`,
	"cryptsetup": `case $1 in
isLuks) exit "${STUB_ISLUKS_RC:-1}" ;;
luksDump) [ -z "${STUB_DUMP:-}" ] || printf '%s\n' "$STUB_DUMP"; exit "${STUB_DUMP_RC:-0}" ;;
luksUUID) printf '%s\n' "$STUB_UUID" ;;
status) exit 4 ;;
luksFormat) cat >/dev/null; : > "$STUB_DIR/formatted" ;;
esac`,
}

// blockDevice finds a block device on the machine running the tests; the
// stubs answer for it, but the scripts' [ -b ] is the shell's own.
func blockDevice(t *testing.T) string {
	for _, d := range []string{"/dev/loop0", "/dev/sda", "/dev/vda", "/dev/xvda", "/dev/nvme0n1", "/dev/disk0"} {
		if fi, err := os.Stat(d); err == nil && fi.Mode()&os.ModeDevice != 0 && fi.Mode()&os.ModeCharDevice == 0 {
			return d
		}
	}
	t.Skip("no block device here to point the scripts at")
	return ""
}

func newStubHost(t *testing.T, missing ...string) *stubHost {
	dir := t.TempDir()
	for _, tool := range []string{"sh", "id", "readlink", "awk", "sed", "sort", "tr", "head", "cat"} {
		p, err := exec.LookPath(tool)
		if err != nil {
			t.Skipf("no %s here", tool)
		}
		if err := os.Symlink(p, filepath.Join(dir, tool)); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range luksStubs {
		if !strings.Contains(" "+strings.Join(missing, " ")+" ", " "+name+" ") {
			if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
				t.Fatal(err)
			}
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
		"damaged LUKS header":     {env: []string{"STUB_BLKID_RC=0", "STUB_BLKID_OUT=crypto_LUKS"}, want: "can't read"},
		"a newline in the UUID":   {env: []string{"STUB_ISLUKS_RC=0", "STUB_UUID=0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0\nctline=data x none luks"}, want: "holds a newline"},
		"a UUID that isn't one":   {env: []string{"STUB_ISLUKS_RC=0", "STUB_UUID=0f1e2d3c 4b5a"}, want: "isn't a UUID"},
		"a mounted partition":     {env: []string{"STUB_LSBLK_OUT=loop0 loop \nloop0p1 part /srv"}, want: "in use"},
		"a mapping on the device": {env: []string{"STUB_LSBLK_OUT=loop0 loop \nstray crypt "}, want: "in use"},
	} {
		for _, force := range []bool{false, true} {
			h := newStubHost(t, c.missing...)
			h.env = c.env
			l := LUKS{Device: dev, Name: "data", State: LUKSPresent, Passphrase: secret, Force: force}
			// A working header is present, so apply has nothing to do;
			// only the format script's refusal matters for it.
			if name != "a working LUKS header" {
				if err := ApplyLUKS(ctx, h, l); err == nil || !strings.Contains(err.Error(), c.want) || h.formatted() {
					t.Errorf("%s, force %v: apply: %v, formatted %v", name, force, err, h.formatted())
				}
			}
			if strings.HasPrefix(name, "a newline") || strings.HasPrefix(name, "a UUID") || strings.HasPrefix(name, "a mapping") {
				continue // read-only checks, or one the read reports as a holder
			}
			// The format script's own checks, as they run just before it.
			if err := l.format(ctx, h); err == nil || !strings.Contains(err.Error(), c.want) || h.formatted() {
				t.Errorf("%s, force %v: format: %v, formatted %v", name, force, err, h.formatted())
			}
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
