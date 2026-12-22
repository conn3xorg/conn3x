// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package gem

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

func TestValidate(t *testing.T) {
	good := Desired{Name: "rails-html_sanitizer.x", UserInstall: true, User: "app", State: Present, Version: "1.6.0.rc1"}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := (Desired{Name: "rake", State: Absent, Version: "13.2.1"}).Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Desired){
		"version in name":    func(d *Desired) { d.Name = "rake:13" },
		"path":               func(d *Desired) { d.Name = "/tmp/x.gem" },
		"flag":               func(d *Desired) { d.Name = "--source=http://evil" },
		"build args":         func(d *Desired) { d.Name = "--" },
		"shell":              func(d *Desired) { d.Name = "rake;reboot" },
		"unknown state":      func(d *Desired) { d.State = "installed" },
		"requirement":        func(d *Desired) { d.Version = "~> 1.0" },
		"range":              func(d *Desired) { d.Version = ">=1" },
		"flag as version":    func(d *Desired) { d.Version = "--pre" },
		"latest with pin":    func(d *Desired) { d.State = Latest },
		"user, system-wide":  func(d *Desired) { d.UserInstall = false },
		"leading dot":        func(d *Desired) { d.Name = ".rake" },
		"trailing separator": func(d *Desired) { d.Version = "1." },
	} {
		d := good
		change(&d)
		if d.Validate() == nil {
			t.Errorf("%s: accepted %+v", name, d)
		}
	}
}

func TestCanonical(t *testing.T) {
	for _, same := range [][2]string{{"1.0", "1.0.0"}, {"1", "1.0"}, {"1.0.a", "1.0a"}, {"1.01", "1.1"}, {"2.0.0.rc1", "2.rc1"}} {
		if canonical(same[0]) != canonical(same[1]) {
			t.Errorf("%s and %s differ: %q, %q", same[0], same[1], canonical(same[0]), canonical(same[1]))
		}
	}
	for _, diff := range [][2]string{{"1.0", "1.0.1"}, {"1.0.rc1", "1.0"}, {"10", "1"}} {
		if canonical(diff[0]) == canonical(diff[1]) {
			t.Errorf("%s and %s are the same", diff[0], diff[1])
		}
	}
}

func TestNeedsChange(t *testing.T) {
	two := Actual{Versions: []string{"1.1.0", "0.8.0"}}
	for _, c := range []struct {
		d    Desired
		a    Actual
		want bool
	}{
		{Desired{State: Present}, Actual{}, true},
		{Desired{State: Present}, two, false}, // unpinned accepts what's there
		{Desired{State: Present, Version: "0.8"}, two, false},
		{Desired{State: Present, Version: "1.0.0"}, two, true},
		{Desired{State: Absent}, two, true},
		{Desired{State: Absent}, Actual{}, false},
		{Desired{State: Absent, Version: "0.8.0"}, two, true},
		{Desired{State: Absent, Version: "1.0.0"}, two, false}, // only that version goes
		{Desired{State: Latest}, Actual{}, true},
		{Desired{State: Latest}, Actual{Versions: two.Versions, Candidate: "1.1.0"}, false},
		{Desired{State: Latest}, Actual{Versions: two.Versions, Candidate: "1.2.0"}, true},
	} {
		if got := NeedsChange(c.d, c.a); got != c.want {
			t.Errorf("NeedsChange(%+v, %+v) = %v", c.d, c.a, got)
		}
	}
	if got := two.Reported(Desired{Version: "0.8"}); got != "0.8.0" {
		t.Errorf("reported %q for the pin", got)
	}
	if got := two.Reported(Desired{}); got != "1.1.0" {
		t.Errorf("reported %q unpinned", got)
	}
}

type fakeRunner struct {
	out  map[string]string // by a piece of the command
	cmds []string
}

func (f *fakeRunner) Run(_ context.Context, cmd string, _ []byte) (ssh.Result, error) {
	f.cmds = append(f.cmds, cmd)
	for k, v := range f.out {
		if strings.Contains(cmd, k) {
			return ssh.Result{Stdout: []byte(v)}, nil
		}
	}
	return ssh.Result{}, nil
}

func TestReadParsesGemList(t *testing.T) {
	r := &fakeRunner{out: map[string]string{
		"--local":  "\nrake (13.2.1, 13.0.6 x86_64-linux, default: 13.0.3)\nrake-compiler (1.2.0)\n",
		"--remote": "*** REMOTE GEMS ***\n\nrake (13.4.2)\n",
	}}
	a, err := Read(context.Background(), r, Desired{Name: "rake", State: Latest})
	if err != nil || !slices.Equal(a.Versions, []string{"13.2.1", "13.0.6", "13.0.3"}) || a.Candidate != "13.4.2" {
		t.Fatalf("read = %+v, %v", a, err)
	}
	a, err = Read(context.Background(), &fakeRunner{out: map[string]string{"--local": "\n"}}, Desired{Name: "rake", State: Latest})
	if err != nil || len(a.Versions) != 0 {
		t.Fatalf("read = %+v, %v", a, err)
	}
	if _, err := Read(context.Background(), &fakeRunner{out: map[string]string{"--local": "rake (1.0)\n", "--remote": "\n"}}, Desired{Name: "rake", State: Latest}); err == nil {
		t.Fatal("no error for a gem the source doesn't have")
	}
}

func TestApplyCommands(t *testing.T) {
	for _, c := range []struct {
		d    Desired
		want string
	}{
		{Desired{Name: "rake", State: Present, Version: "13.2.1"}, "gem install --norc --no-document --no-user-install --version '13.2.1' 'rake'"},
		{Desired{Name: "rake", State: Latest, UserInstall: true}, "gem install --norc --no-document --user-install 'rake'"},
		{Desired{Name: "rake", State: Absent}, "gem uninstall --norc --executables --no-user-install --all 'rake'"},
		{Desired{Name: "rake", State: Absent, Version: "1.0"}, "gem uninstall --norc --executables --no-user-install --version '1.0' 'rake'"},
	} {
		r := &fakeRunner{}
		if err := Apply(context.Background(), r, c.d); err != nil {
			t.Fatal(err)
		}
		if got := strings.ReplaceAll(r.cmds[0], "'\\''", "'"); !strings.Contains(got, c.want) {
			t.Errorf("%+v ran:\n%s\nwant %s", c.d, r.cmds[0], c.want)
		}
	}
}

func TestUserRunsEverything(t *testing.T) {
	d := Desired{Name: "rake", UserInstall: true, User: "app", State: Present}
	r := &fakeRunner{}
	if _, err := Read(context.Background(), r, d); err != nil {
		t.Fatal(err)
	}
	if err := Apply(context.Background(), r, d); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range r.cmds {
		if !strings.Contains(cmd, "runuser\" -u 'app'") && !strings.Contains(cmd, "runuser -u app") {
			t.Errorf("not run as the user:\n%s", cmd)
		}
		if !strings.Contains(cmd, "|ruby*|") {
			t.Errorf("the caller's environment isn't cleared:\n%s", cmd)
		}
	}
}

// Read and Apply check their own arguments; nothing runs for a bad one.
func TestReadAndApplyValidate(t *testing.T) {
	bad := Desired{Name: "rake; reboot", State: Present}
	f := &fakeRunner{}
	if _, err := Read(context.Background(), f, bad); err == nil {
		t.Error("Read accepted an invalid name")
	}
	if err := Apply(context.Background(), f, bad); err == nil {
		t.Error("Apply accepted an invalid name")
	}
	if len(f.cmds) != 0 {
		t.Errorf("ran %q", f.cmds)
	}
}
