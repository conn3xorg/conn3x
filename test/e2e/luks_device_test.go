// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type luksVars struct {
	Port, KeyFile, KnownHosts, Device, State string
	LUKS, Mount, Force                       bool
}

// luks_device on a real loop device: format, open, a file system mounted
// on it, a clean plan, close, removal, a refused format of a device that
// holds ext4, force refused on a GPT disk with a LUKS partition, removal
// with another disk at the path, a blank disk with the old line, a table
// the kernel hasn't reread, and a linked crypttab. The passphrase goes as
// an ephemeral variable and must never reach state. Containers can't make
// loop devices, so this runs only when CONN3X_E2E_LOOPS names one the
// container may use, as root, as for TestStorageOnLoopDevices; it uses
// the first, which needs partition scanning, losetup -P, for the
// partition cases:
//
//	podman machine ssh 'sudo truncate -s 256M /var/tmp/a.img; sudo losetup -fP --show /var/tmp/a.img'
//	CONTAINER_CONNECTION=podman-machine-default-root CONN3X_E2E_LOOPS=/dev/loop0 go test -tags e2e ./test/e2e -run TestLUKSDevice
func TestLUKSDeviceOnALoopDevice(t *testing.T) {
	const pass = "e2e pass $(not run) 'quoted'"
	dev, _, _ := strings.Cut(os.Getenv("CONN3X_E2E_LOOPS"), ",")
	if dev == "" {
		t.Skip("set CONN3X_E2E_LOOPS to a loop device; see the comment above")
	}
	box := startHostWith(t, "rocky10", "--privileged", "--device", dev)
	// Start from a blank device, whatever an earlier run left on it.
	box.exec("", "wipefs", "-a", dev)
	// The mapping belongs to the machine's kernel, not the container, so
	// it would outlive the container and keep the loop device busy.
	t.Cleanup(func() {
		_ = exec.Command("podman", "exec", box.container, "sh", "-c", "umount /srv/c3luks; cryptsetup close c3luks").Run()
	})
	w := newWorkdir(t, "luks_device")
	w.env = append(w.env, "TF_VAR_pass="+pass)
	write := func(v luksVars) {
		v.Port, v.KeyFile, v.KnownHosts, v.Device = box.port, box.keyFile, box.knownHosts, dev
		w.writeAs("main.circuit.hcl", v)
	}
	clean := func(what string) {
		t.Helper()
		if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
			t.Errorf("a plan after %s should be clean:\n%s", what, out)
		}
	}
	sh := func(script string) string { return strings.TrimSpace(box.exec("", "sh", "-c", script)) }

	write(luksVars{State: "opened", LUKS: true, Mount: true})
	w.mustConn3x("init", "-no-color")
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := sh("cryptsetup isLuks " + dev + " && echo luks"); got != "luks" {
		t.Errorf("isLuks: %q", got)
	}
	if got := sh("cryptsetup status c3luks | sed -n 's/^ *device: *//p'"); got != dev {
		t.Errorf("c3luks is on %q", got)
	}
	if got := sh("findmnt -n -o SOURCE,FSTYPE /srv/c3luks"); got != "/dev/mapper/c3luks ext4" {
		t.Errorf("mount: %q", got)
	}
	uuid := sh("cryptsetup luksUUID " + dev)
	if got := sh("grep -v '^#' /etc/crypttab"); got != "c3luks UUID="+uuid+" none luks" {
		t.Errorf("crypttab: %q", got)
	}
	// The key opens the header as typed, with no newline after it.
	if got := sh("printf '%s' '" + strings.ReplaceAll(pass, "'", `'\''`) + "' | cryptsetup open --test-passphrase --key-file=- " + dev + " && echo opens"); got != "opens" {
		t.Errorf("the passphrase doesn't open it: %q", got)
	}
	state, err := os.ReadFile(filepath.Join(w.dir, "terraform.tfstate"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(state), "e2e pass") {
		t.Error("the passphrase reached state")
	}
	clean("opening")

	// Options on the line are the host's: an edited line is rewritten by
	// UUID with them kept, and luks added back.
	sh("sed -i 's|^c3luks .*|c3luks " + dev + " none nofail,discard|' /etc/crypttab")
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := sh("grep -v '^#' /etc/crypttab"); got != "c3luks UUID="+uuid+" none luks,nofail,discard" {
		t.Errorf("crypttab after the rewrite: %q", got)
	}
	clean("rewriting crypttab")

	// Unmount, then close; the header stays.
	write(luksVars{State: "opened", LUKS: true})
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	write(luksVars{State: "closed", LUKS: true})
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := sh("cryptsetup status c3luks >/dev/null 2>&1 && echo open || echo closed"); got != "closed" {
		t.Errorf("after closing: %s", got)
	}
	clean("closing")

	// Removing the step takes its crypttab line out and leaves the header.
	write(luksVars{})
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := sh("cryptsetup isLuks " + dev + " && echo luks; grep -c c3luks /etc/crypttab || true"); got != "luks\n0" {
		t.Errorf("after removal: %q", got)
	}

	// A device with a file system on it isn't formatted.
	box.exec("", "wipefs", "-a", dev)
	box.exec("", "mkfs.ext4", "-q", dev)
	write(luksVars{State: "opened", LUKS: true})
	if out, code := w.conn3x("apply", "-auto-approve", "-no-color"); code == 0 || !strings.Contains(out, "already holds ext4") || !strings.Contains(out, "set force = true") {
		t.Errorf("formatting over ext4 should be refused (exit %d):\n%s", code, out)
	}
	if got := sh("blkid -p -o value -s TYPE " + dev); got != "ext4" {
		t.Errorf("the device holds %q after the refusal", got)
	}

	// force on the whole disk never formats over a LUKS volume on one of
	// its partitions, closed or not: /dev/sdb for /dev/sdb1 is a typo.
	p1 := dev + "p1"
	box.exec("", "wipefs", "-a", dev)
	box.exec("", "sh", "-c", "printf 'label: gpt\\n,100M,L\\n' | sfdisk -q "+dev)
	// The container got its device nodes at start, so make the new one.
	box.exec("", "sh", "-c", `n=${1##*/}; [ -b "$1" ] || { [ -e /sys/class/block/$n/dev ] && mknod "$1" b $(tr : ' ' < /sys/class/block/$n/dev); } || { echo "no $1 after partitioning; set the loop device up with losetup -P" >&2; exit 1; }`, "sh", p1)
	box.exec("other key", "cryptsetup", "luksFormat", "--batch-mode", "--pbkdf-memory", "65536", "--key-file=-", p1)
	write(luksVars{State: "present", LUKS: true, Force: true})
	out, code := w.conn3x("apply", "-auto-approve", "-no-color")
	// Diagnostics wrap long lines.
	if flat := strings.Join(strings.Fields(out), " "); code == 0 || !strings.Contains(flat, p1+", a partition on "+dev+", holds a working LUKS header") || !strings.Contains(flat, `Did you mean device = "`+p1+`"?`) {
		t.Errorf("force over a LUKS partition should be refused (exit %d):\n%s", code, out)
	}
	if got := sh("cryptsetup isLuks " + p1 + " && echo luks"); got != "luks" {
		t.Errorf("the partition's header after the refusal: %q", got)
	}
	box.exec("", "wipefs", "-a", p1)

	// A partition added to the table without the kernel reading it again
	// can't be checked, so force stops when the table and the kernel
	// disagree.
	box.exec("", "sh", "-c", "printf ',100M,L\\n' | sfdisk -q --append --no-reread --no-tell-kernel "+dev)
	out, code = w.conn3x("apply", "-auto-approve", "-no-color")
	if flat := strings.Join(strings.Fields(out), " "); code == 0 || !strings.Contains(flat, "doesn't match the partitions the kernel lists") || !strings.Contains(flat, "run partprobe "+dev) {
		t.Errorf("force with a partition the kernel doesn't list should be refused (exit %d):\n%s", code, out)
	}
	if got := sh("blkid -p -o value -s PTTYPE " + dev); got != "gpt" {
		t.Errorf("the table after the refusal: %q", got)
	}
	box.exec("", "wipefs", "-a", dev)

	// Another LUKS disk at the device's path, as when /dev/sdX names
	// shift: removing the step reports the old disk's line, never leaves
	// it with a success.
	write(luksVars{State: "present", LUKS: true})
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	oldLine := sh("grep '^c3luks ' /etc/crypttab")
	box.exec("", "wipefs", "-a", dev)
	box.exec("another disk", "cryptsetup", "luksFormat", "--batch-mode", "--pbkdf-memory", "65536", "--key-file=-", dev)
	write(luksVars{})
	out, code = w.conn3x("apply", "-auto-approve", "-no-color")
	if flat := strings.Join(strings.Fields(out), " "); code == 0 || !strings.Contains(flat, oldLine) || !strings.Contains(flat, "conn3x state rm") {
		t.Errorf("removal with another disk at the path should name the old line (exit %d):\n%s", code, out)
	}
	if got := sh("grep '^c3luks ' /etc/crypttab || true"); got != oldLine {
		t.Errorf("crypttab after the failed removal: %q", got)
	}
	sh("sed -i '/^c3luks /d' /etc/crypttab")
	w.mustConn3x("apply", "-auto-approve", "-no-color")

	// A blank disk in place of the old one, with its UUID= line still
	// there: the apply stops before it formats anything.
	box.exec("", "wipefs", "-a", dev)
	sh("echo '" + oldLine + "' >> /etc/crypttab")
	write(luksVars{State: "opened", LUKS: true})
	out, code = w.conn3x("apply", "-auto-approve", "-no-color")
	if flat := strings.Join(strings.Fields(out), " "); code == 0 || !strings.Contains(flat, "a format would leave pointing at a UUID") || !strings.Contains(flat, "Nothing was changed") {
		t.Errorf("a blank disk with the old line should stop before a format (exit %d):\n%s", code, out)
	}
	if got := sh("blkid -p -o value -s TYPE " + dev + " || true"); got != "" {
		t.Errorf("the blank disk holds %q after the refusal", got)
	}
	sh("sed -i '/^c3luks /d' /etc/crypttab")

	// A crypttab write that would fail stops the apply before it formats
	// the disk.
	sh("mv /etc/crypttab /etc/crypttab.real && ln -s crypttab.real /etc/crypttab")
	out, code = w.conn3x("apply", "-auto-approve", "-no-color")
	if flat := strings.Join(strings.Fields(out), " "); code == 0 || !strings.Contains(flat, "is a symbolic link") || !strings.Contains(flat, "Nothing was changed") {
		t.Errorf("a linked crypttab should stop the apply first (exit %d):\n%s", code, out)
	}
	if got := sh("blkid -p -o value -s TYPE " + dev + " || true"); got != "" {
		t.Errorf("the disk holds %q after the refusal", got)
	}
	sh("rm /etc/crypttab && mv /etc/crypttab.real /etc/crypttab")
}
