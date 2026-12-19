// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/opentofu/opentofu/internal/conn3x/modules"
	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

const (
	secret   = "correct horse $(battery) 'staple'"
	testUUID = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
)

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
	holders       []string
	tested        bool // a key was checked with --test-passphrase
	race          int  // crypttab writes another writer beats
	gone          bool // /dev/vdb isn't there
	noFlock       bool // the host has no flock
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
	case strings.Contains(cmd, `put real "$real"`):
		out.WriteString("real=/dev/vdb\n")
		if !h.gone {
			out.WriteString("block=1\n")
		}
		if h.luks && !h.gone {
			fmt.Fprintf(&out, "luks=1\nuuid=%s\nslots=%d\n", testUUID, h.slots)
		}
		for _, s := range h.sigs {
			out.WriteString("sig=" + s + "\n")
		}
		for _, x := range h.holders {
			out.WriteString("holder=" + x + "\n")
		}
		if h.open {
			if h.backing == "/dev/vdb" {
				out.WriteString("holder=data\n")
			}
			out.WriteString("open=1\nbacking=" + h.backing + "\n")
		}
		if h.ctLink {
			out.WriteString("ctlink=1\n")
		}
		if h.noFlock {
			out.WriteString("noflock=1\n")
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
	case strings.Contains(cmd, "--test-passphrase"):
		h.tested = true
		if key != h.key {
			return fail(2, "No key available with this passphrase.")
		}
	case strings.Contains(cmd, "cryptsetup open"):
		if key != h.key {
			return fail(2, "No key available with this passphrase.")
		}
		h.open, h.backing = true, "/dev/vdb"
	case strings.Contains(cmd, "cryptsetup close"):
		h.open = false
	case strings.Contains(cmd, CrypttabLock):
		if h.race > 0 {
			h.race--
			h.ct += "late /dev/vdz none\n"
			return ssh.Result{ExitCode: 1, Stdout: []byte(crypttabChanged + "\n")}, nil
		}
		have := "absent"
		if h.ctExists {
			sum := sha256.Sum256([]byte(h.ct))
			have = hex.EncodeToString(sum[:])
		}
		if !strings.Contains(cmd, "want='"+have+"'\n") {
			return ssh.Result{ExitCode: 1, Stdout: []byte(crypttabChanged + "\n")}, nil
		}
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
			if !strings.Contains(c, CrypttabLock) || strings.Contains(string(s), secret) {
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
	if _, err := ApplyLUKS(ctx, h, luksData()); err != nil {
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
	if _, err := ApplyLUKS(ctx, h, l); err != nil {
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
		if _, err := ApplyLUKS(ctx, h, l); err != nil {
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
		if got := strings.Contains(format, `[ -z "$found" ]`) && strings.Contains(format, "no key slot, as a format"); got == force {
			t.Errorf("force %v: refusal of a used device present = %v:\n%s", force, got, format)
		}
	}
}

func TestLUKSRefusalComesBack(t *testing.T) {
	h := &fakeLUKS{sigs: []string{"ext4"}, refuse: "/dev/vdb already holds ext4. Formatting it as LUKS erases everything on it, so Conn3x won't unless you set force = true"}
	_, err := ApplyLUKS(ctx, h, luksData())
	if err == nil || !strings.Contains(err.Error(), "set force = true") || h.ranAny("cryptsetup open") {
		t.Errorf("err %v, ran %q", err, h.ran)
	}
}

func TestLUKSWrongKeyNeitherFormatsNorLeaksTheKey(t *testing.T) {
	h := &fakeLUKS{luks: true, slots: 1, key: "other", echoesSecrets: true}
	_, err := ApplyLUKS(ctx, h, luksData())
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
	if _, err := ApplyLUKS(ctx, h, luksData()); err != nil {
		t.Fatal(err)
	}
	if h.ranAny("luksFormat") || !h.open {
		t.Errorf("ran %q", h.ran)
	}
}

func TestLUKSNameOpenElsewhereIsLeftAlone(t *testing.T) {
	h := &fakeLUKS{luks: true, slots: 1, key: secret, open: true, backing: "/dev/vdc"}
	_, err := ApplyLUKS(ctx, h, luksData())
	if err == nil || !strings.Contains(err.Error(), "already open on /dev/vdc") || h.ranAny("cryptsetup open") || h.ranAny("cryptsetup close") {
		t.Errorf("err %v, ran %q", err, h.ran)
	}
	l := luksData()
	l.State = LUKSClosed
	if _, err := ApplyLUKS(ctx, h, l); err != nil || h.ranAny("cryptsetup close") {
		t.Errorf("closed: err %v, ran %q", err, h.ran)
	}
}

func TestLUKSClosesWhenClosed(t *testing.T) {
	h := &fakeLUKS{luks: true, slots: 1, key: secret, open: true, backing: "/dev/vdb"}
	l := luksData()
	l.State, l.Passphrase = LUKSClosed, ""
	if _, err := ApplyLUKS(ctx, h, l); err != nil {
		t.Fatal(err)
	}
	if h.open || !h.ranAny(`cryptsetup close -- "$n"`) {
		t.Errorf("ran %q", h.ran)
	}
}

func crypttabOn() *bool { b := true; return &b }

func TestLUKSCrypttabKeepsOptionsAndOtherLines(t *testing.T) {
	h := &fakeLUKS{ctExists: true, ct: "# comment\nswap /dev/vda3 /dev/urandom swap\ndata /dev/vdb none nofail,_netdev x-extra\n\tdata /dev/vdb none luks"}
	l := luksData()
	l.KeyFile, l.Passphrase, l.Crypttab = "/root/k", "", crypttabOn()
	h.key = "file:/root/k"
	if _, err := ApplyLUKS(ctx, h, l); err != nil {
		t.Fatal(err)
	}
	if want := "# comment\nswap /dev/vda3 /dev/urandom swap\ndata UUID=" + testUUID + " /root/k luks,nofail,_netdev x-extra\n"; h.ct != want {
		t.Errorf("crypttab:\n%q\nwant\n%q", h.ct, want)
	}
	if !h.tested {
		t.Error("the key file wasn't checked against the header before crypttab named it")
	}
	// The host's own options stay in sync, as long as luks is there.
	a, err := ReadLUKS(ctx, h, l)
	if err != nil || !l.InSync(a) {
		t.Errorf("after the write: %v, %+v", err, a)
	}
}

func TestLUKSCrypttabWriteTakesTheLockAndRetries(t *testing.T) {
	h := &fakeLUKS{ctExists: true, ct: "swap /dev/vda3 /dev/urandom swap\n", race: 2}
	l := luksData()
	l.Crypttab = crypttabOn()
	if _, err := ApplyLUKS(ctx, h, l); err != nil {
		t.Fatal(err)
	}
	// The two lines the racing writer added survive.
	if want := "swap /dev/vda3 /dev/urandom swap\nlate /dev/vdz none\nlate /dev/vdz none\ndata UUID=" + testUUID + " none luks\n"; h.ct != want {
		t.Errorf("crypttab:\n%q\nwant\n%q", h.ct, want)
	}
	n := 0
	for _, c := range h.ran {
		if strings.Contains(c, "flock -w 120 9") && strings.Contains(c, `exec 9>"$lock"`) && strings.Contains(c, "lock='"+CrypttabLock+"'") && strings.Contains(c, "sha256sum") {
			n++
			for _, w := range []string{`[ ! -L "$ct" ]`, `chown -- "$owner"`, `chmod -- "$mode"`, "mv -fT", `stat -c %a`} {
				if !strings.Contains(c, w) {
					t.Errorf("the write lacks %q:\n%s", w, c)
				}
			}
		}
	}
	if n != 3 {
		t.Errorf("%d locked writes, want 3", n)
	}
}

func TestLUKSCrypttabRefusesALineForNameOnAnotherDevice(t *testing.T) {
	h := &fakeLUKS{luks: true, slots: 1, key: secret, open: true, backing: "/dev/vdb", ctExists: true, ct: "data /dev/vdc none luks\n"}
	l := luksData()
	l.Crypttab = crypttabOn()
	_, err := ApplyLUKS(ctx, h, l)
	if err == nil || !strings.Contains(err.Error(), `already has a line for data, which isn't this device's: ["data /dev/vdc none luks"]`) || h.ct != "data /dev/vdc none luks\n" {
		t.Errorf("err %v, crypttab %q", err, h.ct)
	}
}

func TestLUKSRemovalDropsOnlyItsOwnLines(t *testing.T) {
	h := &fakeLUKS{luks: true, slots: 1, key: secret, open: true, backing: "/dev/vdb", ctExists: true,
		ct: "data UUID=" + strings.ToUpper(testUUID) + " none luks\ndata /dev/vdc none luks\nother /dev/vdb none\ndata /dev/disk/by-uuid/" + testUUID + " none\n"}
	l := luksData()
	l.Crypttab = crypttabOn()
	// Its own lines go; another device's line for the name stays, and
	// the removal says so rather than succeed.
	err := RemoveLUKS(ctx, h, l)
	if err == nil || !strings.Contains(err.Error(), `still has a line for data that isn't on /dev/vdb by its LUKS UUID or its path: ["data /dev/vdc none luks"]`) || !strings.Contains(err.Error(), "conn3x state rm") {
		t.Errorf("removal: %v", err)
	}
	if want := "data /dev/vdc none luks\nother /dev/vdb none\n"; h.ct != want || h.open || !h.luks {
		t.Errorf("after removal: crypttab %q, open %v, luks %v", h.ct, h.open, h.luks)
	}
	if h.ranAny("luksErase") {
		t.Errorf("ran %q", h.ran)
	}
}

func TestLUKSPassphraseCrypttabSaysNone(t *testing.T) {
	h := &fakeLUKS{}
	l := luksData()
	l.Crypttab = crypttabOn()
	if _, err := ApplyLUKS(ctx, h, l); err != nil {
		t.Fatal(err)
	}
	if h.ct != "data UUID="+testUUID+" none luks\n" || strings.Contains(h.ct, "battery") || h.tested {
		t.Errorf("crypttab %q, tested %v", h.ct, h.tested)
	}
	h.noSecretInArgv(t)
}

func TestLUKSWrongKeyFileIsNeverWrittenToCrypttab(t *testing.T) {
	h := &fakeLUKS{luks: true, slots: 1, key: "other"}
	l := luksData()
	l.State, l.KeyFile, l.Passphrase, l.Crypttab = LUKSPresent, "/root/k", "", crypttabOn()
	_, err := ApplyLUKS(ctx, h, l)
	if err == nil || !strings.Contains(err.Error(), "the key doesn't open it") || h.ctExists {
		t.Errorf("err %v, crypttab %q", err, h.ct)
	}
}

func TestLUKSCrypttabLinkIsRefused(t *testing.T) {
	h := &fakeLUKS{luks: true, slots: 1, key: secret, open: true, backing: "/dev/vdb", ctLink: true, ctExists: true}
	l := luksData()
	l.Crypttab = crypttabOn()
	_, err := ApplyLUKS(ctx, h, l)
	if err == nil || !strings.Contains(err.Error(), "symbolic link") || h.ranAny(CrypttabLock) {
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

func TestLUKSClosedRefusesADeviceOpenUnderAnotherName(t *testing.T) {
	h := &fakeLUKS{luks: true, slots: 1, holders: []string{"stray"}}
	l := luksData()
	l.State = LUKSClosed
	a, err := ReadLUKS(ctx, h, l)
	if err != nil || l.InSync(a) {
		t.Errorf("open as stray reads as closed: %v %+v", err, a)
	}
	_, err = ApplyLUKS(ctx, h, l)
	if err == nil || !strings.Contains(err.Error(), "open as /dev/mapper/stray") || h.ranAny("cryptsetup close") {
		t.Errorf("err %v, ran %q", err, h.ran)
	}
}

func TestLUKSReadRefusesWhatItCantTrust(t *testing.T) {
	l := luksData()
	for name, out := range map[string]string{
		"uuid with a space":       "real=/dev/vdb\nblock=1\nluks=1\nuuid=" + testUUID + " x\nslots=1\n",
		"uuid not a uuid":         "real=/dev/vdb\nblock=1\nluks=1\nuuid=../../x\nslots=1\n",
		"no uuid":                 "real=/dev/vdb\nblock=1\nluks=1\nslots=1\n",
		"slots not a number":      "real=/dev/vdb\nblock=1\nluks=1\nuuid=" + testUUID + "\nslots=\n",
		"a field twice":           "real=/dev/vdb\nblock=1\nreal=/dev/vdc\n",
		"an injected field":       "real=/dev/vdb\nblock=1\nbacking=/dev/vdb\nopen=1\nbacking=/dev/vdc\n",
		"a line with no =":        "real=/dev/vdb\nblock=1\n/dev/vdc\n",
		"an unknown field":        "real=/dev/vdb\nfoo=1\n",
		"a signature with spaces": "real=/dev/vdb\nblock=1\nsig=ext4 x\n",
	} {
		if _, err := parseLUKS(l, out); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	// A value with a newline that forms a ctline can't be told from one
	// here: put refuses it on the host, which the shell tests check.
	a, err := parseLUKS(l, "real=/dev/vdb\nblock=1\nluks=1\nuuid="+strings.ToUpper(testUUID)+"\nslots=2\nholder=data\nctline=data UUID=x none luks\nctline=data /dev/vdc none\n")
	if err != nil || a.UUID != strings.ToUpper(testUUID) || a.Slots != 2 || len(a.CTLines) != 2 {
		t.Errorf("%v %+v", err, a)
	}
}

func TestLUKSScriptsReadSafely(t *testing.T) {
	h := &fakeLUKS{}
	if _, err := ApplyLUKS(ctx, h, luksData()); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`awk -v n="$n" '$1 "" == n "" { print "ctline=" $0 }'`, // a string compare, never numeric
		`put uuid "$u"`, `put real "$real"`,
		`d=$(readlink -f -- "$d") || {`, // the format checks the device it formats
		`blkid --version`, `command -v "$t"`,
		`command -v flock >/dev/null 2>&1 || echo noflock=1`, // so the apply can stop before a format
	} {
		if !h.ranAny(want) {
			t.Errorf("no script holds %q", want)
		}
	}
}

func TestLUKSPassphraseLongerThanCryptsetupTakesIsRefused(t *testing.T) {
	l := LUKS{Device: "/dev/vdb", Name: "data", State: LUKSPresent, Passphrase: strings.Repeat("ab", MaxPassphrase/2+1)}
	err := l.Validate()
	if err == nil || strings.Contains(err.Error(), "abab") {
		t.Errorf("got %v", err)
	}
	l.Passphrase = strings.Repeat("a", MaxPassphrase)
	if err := l.Validate(); err != nil {
		t.Error(err)
	}
}

func TestEditCrypttab(t *testing.T) {
	a := LUKSActual{UUID: testUUID, Real: "/dev/vdb"}
	u := "UUID=" + testUUID
	for _, c := range []struct {
		in   string
		keep bool
		out  string
	}{
		{"", true, "data " + u + " none luks\n"},
		{"a b c\n", true, "a b c\ndata " + u + " none luks\n"},
		{"a b c", true, "a b c\ndata " + u + " none luks\n"},
		{"# data x\ndata " + u + "\n", true, "# data x\ndata " + u + " none luks\n"},
		{"data " + u + " none nofail\n", true, "data " + u + " none luks,nofail\n"},
		{"data /dev/vdb none discard,luks tail\n", true, "data " + u + " none discard,luks tail\n"},
		{"data " + u + " x\nb\ndata /dev/vdb y\n", false, "b\n"},
		{"database y\n", false, "database y\n"},
		{"data /dev/vdc y\n", false, "data /dev/vdc y\n"},
	} {
		l := luksData()
		l.Crypttab = &c.keep
		if got, err := l.EditCrypttab(c.in, a); err != nil || got != c.out {
			t.Errorf("EditCrypttab(%q, %v) = %q, %v, want %q", c.in, c.keep, got, err, c.out)
		}
	}
}

func TestLUKSCrypttabRetriesABusyFileUpToALimit(t *testing.T) {
	for race, ok := range map[int]bool{crypttabTries - 1: true, crypttabTries: false} {
		h := &fakeLUKS{ctExists: true, ct: "", race: race}
		l := luksData()
		l.Crypttab = crypttabOn()
		_, err := ApplyLUKS(ctx, h, l)
		if ok != (err == nil) || !ok && !strings.Contains(err.Error(), fmt.Sprintf("changed under Conn3x %d times", crypttabTries)) {
			t.Errorf("%d other writers: %v", race, err)
		}
	}
}

// With the disk gone, removal finds the step's crypttab line by the UUID
// in state; with none there, it fails and names the line rather than
// leave it for the next boot to wait on.
func TestLUKSRemovalWithTheDiskGone(t *testing.T) {
	line := "data UUID=" + testUUID + " /root/k1 luks\n"
	other := "swap /dev/vda3 /dev/urandom swap\n"
	l := luksData()
	l.Crypttab = crypttabOn()

	h := &fakeLUKS{gone: true, ctExists: true, ct: other + line}
	l.KnownUUID = strings.ToUpper(testUUID)
	if err := RemoveLUKS(ctx, h, l); err != nil || h.ct != other {
		t.Errorf("with the UUID in state: %v, crypttab %q", err, h.ct)
	}

	h = &fakeLUKS{gone: true, ctExists: true, ct: other + line}
	l.KnownUUID = ""
	err := RemoveLUKS(ctx, h, l)
	if err == nil || !strings.Contains(err.Error(), strings.TrimSpace(line)) || !strings.Contains(err.Error(), "by hand") || h.ct != other+line {
		t.Errorf("with no UUID: %v, crypttab %q", err, h.ct)
	}

	// A line by the device's path is the step's without a UUID.
	h = &fakeLUKS{gone: true, ctExists: true, ct: other + "data /dev/vdb none luks\n"}
	if err := RemoveLUKS(ctx, h, l); err != nil || h.ct != other {
		t.Errorf("by path: %v, crypttab %q", err, h.ct)
	}

	// A line for another UUID stays, and the removal says so.
	l.KnownUUID = testUUID
	h = &fakeLUKS{gone: true, ctExists: true, ct: other + "data UUID=11111111-2222-3333-4444-555555555555 none luks\n"}
	if err := RemoveLUKS(ctx, h, l); err == nil || !strings.Contains(err.Error(), "UUID=11111111-2222-3333-4444-555555555555") || h.ct != other+"data UUID=11111111-2222-3333-4444-555555555555 none luks\n" {
		t.Errorf("another disk's line: %v, crypttab %q", err, h.ct)
	}

	// The read's UUID wins over the one in state.
	h = &fakeLUKS{luks: true, slots: 1, ctExists: true, ct: other + line}
	l.KnownUUID = "11111111-2222-3333-4444-555555555555"
	if err := RemoveLUKS(ctx, h, l); err != nil || h.ct != other {
		t.Errorf("read's UUID: %v, crypttab %q", err, h.ct)
	}
}

// Another LUKS disk at the device's path, as after /dev/sdX names shift:
// the old line is reported, not left behind with a success.
func TestLUKSRemovalReportsTheOldDisksLine(t *testing.T) {
	old := "data UUID=e4df0000-1111-2222-3333-444455556666 /root/k1 luks\n"
	h := &fakeLUKS{luks: true, slots: 1, ctExists: true, ct: old}
	l := luksData()
	l.Crypttab, l.KnownUUID = crypttabOn(), testUUID // the refresh saw the new disk
	err := RemoveLUKS(ctx, h, l)
	if err == nil || !strings.Contains(err.Error(), strings.TrimSpace(old)) || h.ct != old {
		t.Errorf("err %v, crypttab %q", err, h.ct)
	}
}

// A blank disk in place of the step's old one: the old UUID= line stops
// the apply before anything is formatted or opened.
func TestLUKSOldLineStopsAFormatBeforeItStarts(t *testing.T) {
	old := "data UUID=e4df0000-1111-2222-3333-444455556666 none luks\n"
	h := &fakeLUKS{ctExists: true, ct: old}
	l := luksData()
	l.Crypttab, l.KnownUUID = crypttabOn(), "e4df0000-1111-2222-3333-444455556666"
	_, err := ApplyLUKS(ctx, h, l)
	if err == nil || !strings.Contains(err.Error(), "a format would leave pointing at a UUID") || !strings.Contains(err.Error(), "Nothing was changed") {
		t.Errorf("err %v", err)
	}
	if h.ranAny("luksFormat") || h.ranAny("cryptsetup open") || h.luks || h.ct != old {
		t.Errorf("changed the host: ran %q, crypttab %q", h.ran, h.ct)
	}
	// A line by the device's path is the step's whatever its UUID.
	h = &fakeLUKS{ctExists: true, ct: "data /dev/vdb none luks,nofail\n"}
	if _, err := ApplyLUKS(ctx, h, l); err != nil || h.ct != "data UUID="+testUUID+" none luks,nofail\n" {
		t.Errorf("by path: %v, crypttab %q", err, h.ct)
	}
}

// A crypttab write that would fail, on a link or with no flock, stops the
// apply before anything is formatted or opened.
func TestLUKSUnwritableCrypttabStopsBeforeAFormat(t *testing.T) {
	for name, h := range map[string]*fakeLUKS{
		"a link":   {ctLink: true, ctExists: true},
		"no flock": {noFlock: true},
	} {
		l := luksData()
		l.Crypttab = crypttabOn()
		_, err := ApplyLUKS(ctx, h, l)
		if err == nil || !strings.Contains(err.Error(), "Nothing was changed") {
			t.Errorf("%s: %v", name, err)
		}
		if h.ranAny("luksFormat") || h.ranAny("cryptsetup open") || h.ranAny(CrypttabLock) {
			t.Errorf("%s: changed the host: %q", name, h.ran)
		}
	}
	// With crypttab unset, neither matters.
	h := &fakeLUKS{ctLink: true, ctExists: true, noFlock: true}
	if _, err := ApplyLUKS(ctx, h, luksData()); err != nil || !h.open {
		t.Errorf("crypttab unset: %v", err)
	}
}
