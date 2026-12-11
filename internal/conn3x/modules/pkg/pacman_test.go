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

func TestPacmanRead(t *testing.T) {
	h := &scriptedHost{answers: []answer{
		{"pacman -Q ", ok("tree 2.2.1-1\n")},
		{"pacman -Si ", ok(pacmanSi)},
	}}
	a, err := Read(ctx, h, Pacman, "tree", true)
	if err != nil || !a.Installed || a.Version != "2.2.1-1" || a.Candidate != "2.2.1-1" {
		t.Errorf("installed: %+v, %v", a, err)
	}
	for _, cmd := range h.ran {
		if strings.Contains(cmd, "-Sy") || strings.Contains(cmd, "-Syu") {
			t.Errorf("a read refreshed the sync databases: %q", cmd)
		}
	}
	// Not installed, and in no repository.
	h = &scriptedHost{answers: []answer{
		{"pacman -Q ", ssh.Result{ExitCode: 1, Stderr: []byte("error: package 'nope' was not found\n")}},
		{"pacman -Si ", ssh.Result{ExitCode: 1, Stderr: []byte("error: package 'nope' was not found\n")}},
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

func TestPacmanApply(t *testing.T) {
	for name, tc := range map[string]struct {
		d    Desired
		want string
	}{
		"install": {Desired{Name: "tree", State: Present}, "LC_ALL=C pacman -S --noconfirm --needed -- 'tree'"},
		"latest":  {Desired{Name: "tree", State: Latest}, "LC_ALL=C pacman -S --noconfirm --needed -- 'tree'"},
		"remove":  {Desired{Name: "tree", State: Absent}, "LC_ALL=C pacman -R --noconfirm -- 'tree'"},
	} {
		h := &scriptedHost{answers: []answer{{"pacman", ok("")}}}
		if err := Apply(ctx, h, Pacman, tc.d); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got := strings.Join(h.ran, "\n"); got != tc.want {
			t.Errorf("%s: ran %q, want %q", name, got, tc.want)
		}
	}
	// No refresh: the step fails, pointing at a full upgrade.
	for _, stderr := range []string{"error: target not found: tree\n", "error: failed retrieving file 'tree-2.2.1-1-x86_64.pkg.tar.zst' from mirror : The requested URL returned error: 404\n"} {
		h := &scriptedHost{answers: []answer{{"pacman", ssh.Result{ExitCode: 1, Stderr: []byte(stderr)}}}}
		err := Apply(ctx, h, Pacman, Desired{Name: "tree", State: Present})
		if err == nil || !strings.Contains(err.Error(), "pacman -Syu") || !strings.Contains(err.Error(), "partial upgrade") {
			t.Errorf("%q: %v", stderr, err)
		}
		if len(h.ran) != 1 {
			t.Errorf("ran %q, want the install alone", h.ran)
		}
	}
	h := &scriptedHost{answers: []answer{{"pacman", ssh.Result{ExitCode: 1, Stderr: []byte("error: target not found: tree\n")}}}}
	if err := Apply(ctx, h, Pacman, Desired{Name: "tree", State: Absent}); err == nil || strings.Contains(err.Error(), "-Syu") {
		t.Errorf("remove of an unknown package: %v", err)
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

func (h *lockedOnce) Run(_ context.Context, _ string, _ []byte) (ssh.Result, error) {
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
