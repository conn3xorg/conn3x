// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package storage

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/opentofu/opentofu/internal/conn3x/modules"
	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

const secret = "correct horse $(battery) 'staple'"

// fakeLUKS answers the scripts this file runs as a host with one disk,
// /dev/vdb, would.
type fakeLUKS struct {
	luks          bool
	slots         int
	sigs          []string
	key           string // what the header opens with
	open          bool
	backing       string
	refuse        string // the format script's refusal, when set
	ct            string
	ctExists      bool
	ctLink        bool
	ran           []string
	stdin         [][]byte
	echoesSecrets bool // stderr repeats what came on stdin, to check scrubbing
}

func (h *fakeLUKS) Run(_ context.Context, cmd string, stdin []byte) (ssh.Result, error) {
	cmd = unwrap(cmd)
	h.ran = append(h.ran, cmd)
	h.stdin = append(h.stdin, stdin)
	key := string(stdin)
	if strings.Contains(cmd, "--key-file='/root/k'") {
		key = "file:/root/k"
	}
	fail := func(code int, msg string) (ssh.Result, error) {
		if h.echoesSecrets {
			msg += " (read " + string(stdin) + ")"
		}
		return ssh.Result{ExitCode: code, Stderr: []byte(msg)}, nil
	}
	var out strings.Builder
	switch {
	case strings.Contains(cmd, `echo "real=`):
		out.WriteString("real=/dev/vdb\nblock=1\n")
		if h.luks {
			fmt.Fprintf(&out, "luks=1\nuuid=1111-2222\nslots=%d\n", h.slots)
		}
		for _, s := range h.sigs {
			out.WriteString("sig=" + s + "\n")
		}
		if h.open {
			out.WriteString("open=1\nbacking=" + h.backing + "\n")
		}
		if h.ctLink {
			out.WriteString("ctlink=1\n")
		}
		if h.ctExists {
			out.WriteString("ctexists=1\n")
			for _, l := range strings.Split(h.ct, "\n") {
				if f := strings.Fields(l); len(f) > 0 && f[0] == "data" {
					out.WriteString("ctline=" + l + "\n")
				}
			}
		}
	case strings.Contains(cmd, "luksFormat"):
		if h.refuse != "" {
			return fail(1, h.refuse)
		}
		h.luks, h.slots, h.key, h.sigs = true, 1, key, nil
	case strings.Contains(cmd, "cryptsetup open"):
		if key != h.key {
			return fail(2, "No key available with this passphrase.")
		}
		h.open, h.backing = true, "/dev/vdb"
	case strings.Contains(cmd, "cryptsetup close"):
		h.open = false
	case strings.Contains(cmd, "/.conn3x.XXXXXX"):
		h.ct, h.ctExists = string(stdin), true
	}
	return ssh.Result{Stdout: []byte(out.String())}, nil
}

func (h *fakeLUKS) ReadFile(_ context.Context, p string) (modules.FileStat, error) {
	return modules.FileStat{Exists: h.ctExists, Regular: true, Mode: 0o600, Owner: "root", Group: "root", Content: []byte(h.ct)}, nil
}

func (h *fakeLUKS) ranAny(s string) bool {
	for _, c := range h.ran {
		if strings.Contains(c, s) {
			return true
		}
	}
	return false
}

// noSecretInArgv fails when any command line holds the passphrase, and
// when stdin carried anything but it, or carried it to anything but
// luksFormat and open.
func (h *fakeLUKS) noSecretInArgv(t *testing.T) {
	t.Helper()
	for i, c := range h.ran {
		if strings.Contains(c, secret) || strings.Contains(c, "battery") {
			t.Errorf("a command line holds the passphrase:\n%s", c)
		}
		if s := h.stdin[i]; s != nil && (string(s) != secret || !strings.Contains(c, "luksFormat") && !strings.Contains(c, "cryptsetup open")) {
			if !strings.Contains(c, "/.conn3x.XXXXXX") || strings.Contains(string(s), secret) {
				t.Errorf("stdin %q went to:\n%s", s, c)
			}
		}
	}
}

func luksData() LUKS {
	return LUKS{Device: "/dev/vdb", Name: "data", State: LUKSOpened, Passphrase: secret}
}

func TestLUKSValidateRefusesWhatAShellOrCrypttabWouldRead(t *testing.T) {
	for _, l := range []LUKS{
		{Device: "/dev/vdb", Name: "da ta", State: LUKSPresent},
		{Device: "/dev/vdb", Name: "data\n", State: LUKSPresent},
		{Device: "/dev/vdb", Name: "-data", State: LUKSPresent},
		{Device: "/dev/vdb", Name: "a;b", State: LUKSPresent},
		{Device: "/dev/vdb", Name: "$(id)", State: LUKSPresent},
		{Device: "/dev/vdb", Name: "a\x00b", State: LUKSPresent},
		{Device: "/dev/vdb", Name: "..", State: LUKSPresent},
		{Device: "/dev/vdb", Name: "a\tb", State: LUKSPresent},
		{Device: "/dev/vd b", Name: "data", State: LUKSPresent},
		{Device: "/dev/vdb\n", Name: "data", State: LUKSPresent},
		{Device: "/dev/../etc/shadow", Name: "data", State: LUKSPresent},
		{Device: "/tmp/x", Name: "data", State: LUKSPresent},
		{Device: "/dev/vdb", Name: "data", State: "absent"},
		{Device: "/dev/vdb", Name: "data", State: LUKSPresent, KeyFile: "root/k"},
		{Device: "/dev/vdb", Name: "data", State: LUKSPresent, KeyFile: "/root/k:UUID=x"},
		{Device: "/dev/vdb", Name: "data", State: LUKSPresent, KeyFile: "/root/my key"},
		{Device: "/dev/vdb", Name: "data", State: LUKSPresent, KeyFile: "/root/k\n"},
		{Device: "/dev/vdb", Name: "data", State: LUKSPresent, KeyFile: "/root/$(id)"},
		{Device: "/dev/vdb", Name: "data", State: LUKSPresent, KeyFile: "/root/../etc/shadow"},
		{Device: "/dev/vdb", Name: "data", State: LUKSPresent, KeyFile: "/root/k", Passphrase: "x"},
	} {
		if err := l.Validate(); err == nil {
			t.Errorf("%+v: no error", l)
		}
	}
	for _, p := range []string{"pass\nword", "pass\x00word", "password\n", "pass\rword"} {
		l := LUKS{Device: "/dev/vdb", Name: "data", State: LUKSPresent, Passphrase: p}
		err := l.Validate()
		if err == nil || strings.Contains(err.Error(), "word") {
			t.Errorf("passphrase %q: %v", p, err)
		}
	}
	for _, l := range []LUKS{
		{Device: "/dev/disk/by-id/virtio-x", Name: "data_1.crypt", State: LUKSOpened, KeyFile: "/etc/luks/k-1.key"},
		{Device: "/dev/vdb", Name: "data", State: LUKSClosed, Passphrase: secret},
	} {
		if err := l.Validate(); err != nil {
			t.Errorf("%+v: %v", l, err)
		}
	}
}

func TestLUKSFormatsAndOpensWithThePassphraseOnlyOnStdin(t *testing.T) {
	h := &fakeLUKS{}
	if err := ApplyLUKS(ctx, h, luksData()); err != nil {
		t.Fatal(err)
	}
	if !h.luks || !h.open || h.key != secret {
		t.Errorf("host: %+v", h)
	}
	if !h.ranAny("cryptsetup luksFormat --batch-mode --type luks2 --key-file=- -- \"$d\"") || !h.ranAny("cryptsetup open --type luks --key-file=- -- \"$d\" \"$n\"") {
		t.Errorf("ran %q", h.ran)
	}
	h.noSecretInArgv(t)
	if h.ranAny("luksErase") || h.ranAny("luksKillSlot") || h.ranAny("luksRemoveKey") {
		t.Errorf("ran %q", h.ran)
	}
}

func TestLUKSKeyFileGoesAsAQuotedPath(t *testing.T) {
	h := &fakeLUKS{}
	l := luksData()
	l.Passphrase, l.KeyFile = "", "/root/k"
	if err := ApplyLUKS(ctx, h, l); err != nil {
		t.Fatal(err)
	}
	if !h.ranAny("luksFormat --batch-mode --type luks2 --key-file='/root/k' --") || !h.ranAny("open --type luks --key-file='/root/k' --") {
		t.Errorf("ran %q", h.ran)
	}
	for i, s := range h.stdin {
		if s != nil {
			t.Errorf("stdin %q to %s", s, h.ran[i])
		}
	}
}

func TestLUKSFormatChecksRunInTheSameScript(t *testing.T) {
	for _, force := range []bool{false, true} {
		h := &fakeLUKS{}
		l := luksData()
		l.Force = force
		if err := ApplyLUKS(ctx, h, l); err != nil {
			t.Fatal(err)
		}
		var format string
		for _, c := range h.ran {
			if strings.Contains(c, "luksFormat") {
				format = c
			}
		}
		for _, want := range []string{"lsblk -nr", "Conn3x never formats a device in use", "never formats over one, even with force"} {
			if !strings.Contains(format, want) {
				t.Errorf("force %v: the format script lacks %q:\n%s", force, want, format)
			}
		}
		if got := strings.Contains(format, `[ -z "$sigs" ]`) && strings.Contains(format, "no key slot, as a format"); got == force {
			t.Errorf("force %v: refusal of a used device present = %v:\n%s", force, got, format)
		}
	}
}

func TestLUKSRefusalComesBack(t *testing.T) {
	h := &fakeLUKS{sigs: []string{"ext4"}, refuse: "/dev/vdb already holds ext4. Formatting it as LUKS erases everything on it, so Conn3x won't unless you set force = true"}
	err := ApplyLUKS(ctx, h, luksData())
	if err == nil || !strings.Contains(err.Error(), "set force = true") || h.ranAny("cryptsetup open") {
		t.Errorf("err %v, ran %q", err, h.ran)
	}
}

func TestLUKSWrongKeyNeitherFormatsNorLeaksTheKey(t *testing.T) {
	h := &fakeLUKS{luks: true, slots: 1, key: "other", echoesSecrets: true}
	err := ApplyLUKS(ctx, h, luksData())
	if err == nil || !strings.Contains(err.Error(), "the key doesn't open it") {
		t.Fatalf("err %v", err)
	}
	if strings.Contains(err.Error(), "battery") {
		t.Errorf("the error holds the passphrase: %v", err)
	}
	if h.ranAny("luksFormat") || h.open {
		t.Errorf("ran %q", h.ran)
	}
	h.noSecretInArgv(t)
	// Nothing changed, so the next read finds it out of sync, not open.
	a, _ := ReadLUKS(ctx, h, luksData())
	if luksData().InSync(a) {
		t.Error("a failed open reads as in sync")
	}
}

func TestLUKSHalfFormattedHeaderIsNeverInSync(t *testing.T) {
	h := &fakeLUKS{luks: true, slots: 0}
	a, err := ReadLUKS(ctx, h, luksData())
	if err != nil {
		t.Fatal(err)
	}
	l := luksData()
	l.State = LUKSPresent
	if l.InSync(a) {
		t.Error("a header without a key slot reads as in sync")
	}
}

func TestLUKSAlreadyFormattedIsNotFormattedAgain(t *testing.T) {
	h := &fakeLUKS{luks: true, slots: 1, key: secret}
	if err := ApplyLUKS(ctx, h, luksData()); err != nil {
		t.Fatal(err)
	}
	if h.ranAny("luksFormat") || !h.open {
		t.Errorf("ran %q", h.ran)
	}
}

func TestLUKSNameOpenElsewhereIsLeftAlone(t *testing.T) {
	h := &fakeLUKS{luks: true, slots: 1, key: secret, open: true, backing: "/dev/vdc"}
	err := ApplyLUKS(ctx, h, luksData())
	if err == nil || !strings.Contains(err.Error(), "already open on /dev/vdc") || h.ranAny("cryptsetup open") || h.ranAny("cryptsetup close") {
		t.Errorf("err %v, ran %q", err, h.ran)
	}
	l := luksData()
	l.State = LUKSClosed
	if err := ApplyLUKS(ctx, h, l); err != nil || h.ranAny("cryptsetup close") {
		t.Errorf("closed: err %v, ran %q", err, h.ran)
	}
}

func TestLUKSClosesWhenClosed(t *testing.T) {
	h := &fakeLUKS{luks: true, slots: 1, key: secret, open: true, backing: "/dev/vdb"}
	l := luksData()
	l.State, l.Passphrase = LUKSClosed, ""
	if err := ApplyLUKS(ctx, h, l); err != nil {
		t.Fatal(err)
	}
	if h.open || !h.ranAny(`cryptsetup close -- "$n"`) {
		t.Errorf("ran %q", h.ran)
	}
}

func TestLUKSCrypttabLineKeepsTheRest(t *testing.T) {
	yes := true
	h := &fakeLUKS{ctExists: true, ct: "# comment\nswap /dev/vda3 /dev/urandom swap\ndata /dev/old none\n\tdata /dev/older none"}
	l := luksData()
	l.KeyFile, l.Passphrase, l.Crypttab = "/root/k", "", &yes
	if err := ApplyLUKS(ctx, h, l); err != nil {
		t.Fatal(err)
	}
	if want := "# comment\nswap /dev/vda3 /dev/urandom swap\ndata UUID=1111-2222 /root/k luks\n"; h.ct != want {
		t.Errorf("crypttab:\n%q\nwant\n%q", h.ct, want)
	}
	if !h.ranAny("[ ! -L /etc/crypttab ]") {
		t.Errorf("the write doesn't check for a link: %q", h.ran)
	}
	// Removing the step takes the line out and closes the device.
	if err := RemoveLUKS(ctx, h, l); err != nil {
		t.Fatal(err)
	}
	if want := "# comment\nswap /dev/vda3 /dev/urandom swap\n"; h.ct != want || h.open || !h.luks {
		t.Errorf("after removal: crypttab %q, open %v, luks %v", h.ct, h.open, h.luks)
	}
	if h.ranAny("luksErase") {
		t.Errorf("ran %q", h.ran)
	}
}

func TestLUKSPassphraseCrypttabSaysNone(t *testing.T) {
	yes := true
	h := &fakeLUKS{}
	l := luksData()
	l.Crypttab = &yes
	if err := ApplyLUKS(ctx, h, l); err != nil {
		t.Fatal(err)
	}
	if h.ct != "data UUID=1111-2222 none luks\n" || strings.Contains(h.ct, "battery") {
		t.Errorf("crypttab %q", h.ct)
	}
	h.noSecretInArgv(t)
}

func TestLUKSCrypttabLinkIsRefused(t *testing.T) {
	yes := true
	h := &fakeLUKS{luks: true, slots: 1, key: secret, ctLink: true, ctExists: true}
	l := luksData()
	l.Crypttab = &yes
	err := ApplyLUKS(ctx, h, l)
	if err == nil || !strings.Contains(err.Error(), "symbolic link") || h.ranAny("/.conn3x.XXXXXX") {
		t.Errorf("err %v, ran %q", err, h.ran)
	}
}

func TestLUKSRemovalLeavesAMappingOnAnotherDevice(t *testing.T) {
	h := &fakeLUKS{luks: true, slots: 1, open: true, backing: "/dev/vdc"}
	if err := RemoveLUKS(ctx, h, luksData()); err != nil {
		t.Fatal(err)
	}
	if h.ranAny("cryptsetup close") || !h.open {
		t.Errorf("ran %q", h.ran)
	}
}

func TestEditCrypttab(t *testing.T) {
	for _, c := range []struct{ in, want, out string }{
		{"", "data UUID=x none luks", "data UUID=x none luks\n"},
		{"a b c\n", "data UUID=x none luks", "a b c\ndata UUID=x none luks\n"},
		{"a b c", "data UUID=x none luks", "a b c\ndata UUID=x none luks\n"},
		{"# data x\ndata y\n", "data z", "# data x\ndata z\n"},
		{"data y\nb\ndata y2\n", "", "b\n"},
		{"database y\n", "", "database y\n"},
	} {
		if got := EditCrypttab(c.in, "data", c.want); got != c.out {
			t.Errorf("EditCrypttab(%q, %q) = %q, want %q", c.in, c.want, got, c.out)
		}
	}
}
