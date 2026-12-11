// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package pkg

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

// pacman -Si's output, as pacman 7.1 prints it, cut down.
const pacmanSi = "Repository      : extra\nName            : tree\nVersion         : 2.2.1-1\nDescription     : A directory listing program\nArchitecture    : x86_64\n"

var notFound = ssh.Result{ExitCode: 1, Stderr: []byte("error: package 'x' was not found\n")}

func TestPacmanRead(t *testing.T) {
	for name, tc := range map[string]struct {
		qu        ssh.Result
		candidate string
		change    bool
	}{
		// -Qu lists only a newer sync version, and exits 1 otherwise.
		"older":         {ok("tree 2.2.1-1 -> 2.3.2-1\n"), "2.3.2-1", true},
		"current":       {notFound, "2.2.1-1", false},
		"newer than db": {ssh.Result{ExitCode: 1}, "2.2.1-1", false},
		"IgnorePkg":     {ok("tree 2.2.1-1 -> 2.3.2-1 [ignored]\n"), "2.2.1-1", false},
	} {
		h := &scriptedHost{answers: []answer{
			{"pacman -Q ", ok("tree 2.2.1-1\n")},
			{"pacman -Qu ", tc.qu},
		}}
		d := Desired{Name: "tree", State: Latest}
		a, err := ReadFor(ctx, h, Pacman, d)
		if err != nil || !a.Installed || a.Version != "2.2.1-1" || a.Candidate != tc.candidate || NeedsChange(d, a) != tc.change {
			t.Errorf("%s: %+v, %v", name, a, err)
		}
		for _, cmd := range h.ran {
			if strings.Contains(cmd, "-Sy") {
				t.Errorf("%s: a read refreshed the sync databases: %q", name, cmd)
			}
		}
	}
	// Not installed: -Si gives the candidate.
	h := &scriptedHost{answers: []answer{
		{"pacman -Q ", notFound},
		{"pacman -Sg ", ssh.Result{ExitCode: 1}},
		{"pacman -Si ", ok(pacmanSi)},
	}}
	if a, err := Read(ctx, h, Pacman, "tree", true); err != nil || a.Installed || a.Candidate != "2.2.1-1" {
		t.Errorf("not installed: %+v, %v", a, err)
	}
	// Not installed, and in no repository.
	h = &scriptedHost{answers: []answer{
		{"pacman -Q ", notFound},
		{"pacman -Sg ", ssh.Result{ExitCode: 1}},
		{"pacman -Si ", notFound},
	}}
	if a, err := Read(ctx, h, Pacman, "nope", true); err != nil || a.Installed || a.Candidate != "" {
		t.Errorf("missing: %+v, %v", a, err)
	}
	if got := pacmanVersion("Version         : 1:2.3-1\nVersion         : 1:2.2-1\n"); got != "1:2.3-1" {
		t.Errorf("an epoch, or the second repository's: %q", got)
	}
	if _, err := Read(ctx, down{}, Pacman, "tree", false); err == nil {
		t.Error("a lost connection read as not installed")
	}
}

// A name another package provides is installed for present, and refused
// for absent and latest, which would remove or track the provider.
func TestPacmanProvided(t *testing.T) {
	h := &scriptedHost{answers: []answer{{"pacman -Q ", ok("bash 5.3.20-1\n")}}}
	if !Settled(ctx, h, Pacman, Desired{Name: "sh", State: Present}) {
		t.Error("sh, provided by bash, isn't present")
	}
	for _, st := range []State{Absent, Latest} {
		h := &scriptedHost{answers: []answer{{"pacman -Q ", ok("bash 5.3.20-1\n")}, {"pacman -Qu ", notFound}}}
		err := Apply(ctx, h, Pacman, Desired{Name: "sh", State: st})
		if err == nil || !strings.Contains(err.Error(), `name = "bash"`) {
			t.Errorf("%s: %v", st, err)
		}
		for _, cmd := range h.ran {
			if strings.Contains(cmd, "-R ") || strings.Contains(cmd, "-S ") {
				t.Errorf("%s: ran %q", st, cmd)
			}
		}
	}
}

// A group no package carries never settles, so it's refused.
func TestPacmanGroup(t *testing.T) {
	h := &scriptedHost{answers: []answer{
		{"pacman -Q ", notFound},
		{"pacman -Sg ", ok("xorg xorg-server\nxorg xorg-xinit\n")},
		{"pacman -Si ", notFound},
	}}
	if _, err := Read(ctx, h, Pacman, "xorg", false); err == nil || !strings.Contains(err.Error(), "package group") {
		t.Errorf("group: %v", err)
	}
	if err := Apply(ctx, h, Pacman, Desired{Name: "xorg", State: Present}); err == nil || !strings.Contains(err.Error(), "package group") {
		t.Errorf("apply group: %v", err)
	}
	// A name that's a group and a package is the package.
	h = &scriptedHost{answers: []answer{
		{"pacman -Q ", notFound},
		{"pacman -Sg ", ok("vim vim\n")},
		{"pacman -Si ", ok(pacmanSi)},
	}}
	if _, err := Read(ctx, h, Pacman, "vim", false); err != nil {
		t.Errorf("package and group: %v", err)
	}
}

func TestPacmanApply(t *testing.T) {
	installed, missing := ok("tree 2.2.1-1\n"), notFound
	for name, tc := range map[string]struct {
		d    Desired
		q    ssh.Result
		want string
	}{
		"install": {Desired{Name: "tree", State: Present}, missing, "LC_ALL=C pacman -S --noconfirm --needed -- 'tree'"},
		"latest":  {Desired{Name: "tree", State: Latest}, installed, "LC_ALL=C pacman -S --noconfirm --needed -- 'tree'"},
		"remove":  {Desired{Name: "tree", State: Absent}, installed, "LC_ALL=C pacman -R --noconfirm -- 'tree'"},
	} {
		h := &scriptedHost{answers: []answer{
			{"pacman -Q ", tc.q},
			{"pacman -Qu ", ok("tree 2.2.1-1 -> 2.3.2-1\n")},
			{"pacman -Si ", ok(pacmanSi)},
			{"pacman -S ", ok("")},
			{"pacman -R ", ok("")},
		}}
		if err := Apply(ctx, h, Pacman, tc.d); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got := h.ran[len(h.ran)-1]; got != tc.want {
			t.Errorf("%s: ran %q, want %q", name, got, tc.want)
		}
	}
	// No refresh: the step fails, pointing at a full upgrade.
	for _, stderr := range []string{"error: target not found: tree\n", "error: failed retrieving file 'tree-2.2.1-1-x86_64.pkg.tar.zst' from mirror : The requested URL returned error: 404\n"} {
		h := &scriptedHost{answers: []answer{
			{"pacman -Q ", notFound},
			{"pacman -Sg ", ssh.Result{ExitCode: 1}},
			{"pacman", ssh.Result{ExitCode: 1, Stderr: []byte(stderr)}},
		}}
		err := Apply(ctx, h, Pacman, Desired{Name: "tree", State: Present})
		if err == nil || !strings.Contains(err.Error(), "pacman -Syu") || !strings.Contains(err.Error(), "partial upgrade") {
			t.Errorf("%q: %v", stderr, err)
		}
		for _, cmd := range h.ran {
			if strings.Contains(cmd, "-Sy") {
				t.Errorf("refreshed: %q", cmd)
			}
		}
	}
	h := &scriptedHost{answers: []answer{
		{"pacman -Q ", ok("tree 2.2.1-1\n")},
		{"pacman", ssh.Result{ExitCode: 1, Stderr: []byte("error: target not found: tree\n")}},
	}}
	if err := Apply(ctx, h, Pacman, Desired{Name: "tree", State: Absent}); err == nil || strings.Contains(err.Error(), "-Syu") {
		t.Errorf("a failed remove: %v", err)
	}
}

// Apply reads again, so a plan made without a read, as when Settled's read
// failed, can't downgrade a package newer than the databases or upgrade a
// held one.
func TestPacmanApplyRereads(t *testing.T) {
	for name, qu := range map[string]ssh.Result{
		"newer than db": {ExitCode: 1},
		"IgnorePkg":     ok("tree 2.2.1-1 -> 2.3.2-1 [ignored]\n"),
	} {
		h := &scriptedHost{answers: []answer{
			{"pacman -Q ", ok("tree 2.2.1-1\n")},
			{"pacman -Qu ", qu},
			{"pacman -S ", ok("")},
		}}
		if err := Apply(ctx, h, Pacman, Desired{Name: "tree", State: Latest}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		for _, cmd := range h.ran {
			if strings.Contains(cmd, "pacman -S ") {
				t.Errorf("%s: ran %q", name, cmd)
			}
		}
	}
}

// A name only another package provides, not installed, would install that
// package and never read back, so it's refused for present and latest.
func TestPacmanProvidedMissing(t *testing.T) {
	for _, st := range []State{Present, Latest} {
		h := &scriptedHost{answers: []answer{
			{"pacman -Q ", notFound},
			{"pacman -Si ", notFound},
			{"pacman -Sg ", ssh.Result{ExitCode: 1}},
			{"pacman -Sp --print-format %n -dd -- 'cron'", ok("cronie\n")},
			{"pacman -S ", ok("")},
		}}
		err := Apply(ctx, h, Pacman, Desired{Name: "cron", State: st})
		if err == nil || !strings.Contains(err.Error(), `name = "cronie"`) {
			t.Errorf("%s: %v", st, err)
		}
		for _, cmd := range h.ran {
			if strings.Contains(cmd, "pacman -S ") {
				t.Errorf("%s: ran %q", st, cmd)
			}
		}
	}
	// A name nothing offers isn't refused at read: the install says so.
	h := &scriptedHost{answers: []answer{
		{"pacman -Q ", notFound},
		{"pacman -Si ", notFound},
		{"pacman -Sg ", ssh.Result{ExitCode: 1}},
		{"pacman -Sp ", ssh.Result{ExitCode: 1, Stderr: []byte("error: target not found: nope\n")}},
	}}
	if _, err := Read(ctx, h, Pacman, "nope", false); err != nil {
		t.Errorf("nothing offers it: %v", err)
	}
}

// Each argument pacman can't honour is refused by name, before anything runs.
func TestPacmanRefusals(t *testing.T) {
	no := false
	for arg, d := range map[string]Desired{
		"version":             {Name: "tree", State: Present, Version: "2.2.1-1"},
		"install_recommends":  {Name: "tree", State: Present, InstallRecommends: &no},
		"source":              {Name: "tree", State: Present, Source: "/opt/tree.rpm"},
		"enable_repositories": {Name: "tree", State: Present, EnableRepositories: []string{"extra"}},
		"target_release":      {Name: "tree", State: Present, TargetRelease: "stable"},
	} {
		h := &scriptedHost{}
		if err := Apply(ctx, h, Pacman, d); err == nil || !strings.HasPrefix(err.Error(), arg+" ") {
			t.Errorf("%s: %v", arg, err)
		}
		if _, err := ReadFor(ctx, h, Pacman, d); err == nil {
			t.Errorf("%s: read", arg)
		}
		if len(h.ran) != 0 {
			t.Errorf("%s: ran %q", arg, h.ran)
		}
	}
	if _, err := ReadHold(ctx, &scriptedHost{}, Pacman, "tree"); !errors.Is(err, errPacmanHold) {
		t.Errorf("hold: %v", err)
	}
	if err := ApplyHold(ctx, &scriptedHost{}, Pacman, Hold{Name: "tree", Held: true}); !errors.Is(err, errPacmanHold) {
		t.Errorf("apply hold: %v", err)
	}
}

// pacman fails at once on another pacman's db.lck, so Run waits it out.
func TestPacmanLock(t *testing.T) {
	defer func(w, p time.Duration) { lockWait, lockPoll = w, p }(lockWait, lockPoll)
	lockWait, lockPoll = time.Minute, time.Millisecond
	h := &lockedOnce{}
	if err := Apply(ctx, h, Pacman, Desired{Name: "tree", State: Present}); err != nil || h.runs != 2 {
		t.Errorf("%d runs, %v", h.runs, err)
	}
}

type lockedOnce struct{ runs int }

func (h *lockedOnce) Run(_ context.Context, cmd string, _ []byte) (ssh.Result, error) {
	switch {
	case strings.Contains(cmd, "pacman -Q "):
		return notFound, nil // the read before the install
	case strings.Contains(cmd, "pacman -Si "):
		return ok(pacmanSi), nil
	}
	h.runs++
	if h.runs == 1 {
		return ssh.Result{ExitCode: 1, Stderr: []byte("error: failed to init transaction (unable to lock database)\nerror: could not lock database: File exists\n")}, nil
	}
	return ok(""), nil
}

func TestPacmanInventory(t *testing.T) {
	got, err := parseInventory(Pacman, "x86_64\ntree\t\t2.2.1-1\nlinux\t\t6.18.1.arch1-1\n")
	if err != nil || got["tree"][0] != "2.2.1-1" || got["linux"][0] != "6.18.1.arch1-1" {
		t.Errorf("%v, %v", got, err)
	}
	h := &scriptedHost{answers: []answer{{"pacman -Qqe", ok("base\ntree\n")}}}
	if m, err := Manual(ctx, h, Pacman); err != nil || !m["tree"] || !m["base"] || len(m) != 2 {
		t.Errorf("manual: %v, %v", m, err)
	}
}
