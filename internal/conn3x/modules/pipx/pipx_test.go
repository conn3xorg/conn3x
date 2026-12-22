// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package pipx

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/opentofu/opentofu/internal/conn3x/modules/pip"
	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

func TestValidate(t *testing.T) {
	good := Desired{Name: "ansible-lint", User: "app", State: Present, Version: "24.10.0"}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Desired){
		"version in name":  func(d *Desired) { d.Name = "black==24.1" },
		"extras":           func(d *Desired) { d.Name = "black[d]" },
		"url":              func(d *Desired) { d.Name = "git+https://example.com/x" },
		"path":             func(d *Desired) { d.Name = "/tmp/x.whl" },
		"flag":             func(d *Desired) { d.Name = "--index-url=http://evil" },
		"space":            func(d *Desired) { d.Name = "black isort" },
		"shell":            func(d *Desired) { d.Name = "black;reboot" },
		"unknown state":    func(d *Desired) { d.State = "installed" },
		"range":            func(d *Desired) { d.Version = ">=1" },
		"flag as version":  func(d *Desired) { d.Version = "--pre" },
		"latest with pin":  func(d *Desired) { d.State = Latest },
		"absent with pin":  func(d *Desired) { d.State = Absent },
		"wildcard version": func(d *Desired) { d.Version = "1.*" },
	} {
		d := good
		change(&d)
		if d.Validate() == nil {
			t.Errorf("%s: accepted %+v", name, d)
		}
	}
}

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The fixtures are pipx list --json after pipx install cowsay==6.0, captured
// from Debian 12, Ubuntu 24.04 and Debian 13.
func TestParseList(t *testing.T) {
	for _, f := range []string{"list-1.1.0-debian12.json", "list-1.4.3-ubuntu2404.json", "list-1.7.1-debian13.json"} {
		out := fixture(t, f)
		for _, name := range []string{"cowsay", "CowSay"} {
			a, err := parseList(out, name)
			if err != nil || !a.Installed || a.Version != "6.0" || a.venv != "cowsay" {
				t.Errorf("%s, %s: %+v, %v", f, name, a, err)
			}
		}
		if a, err := parseList(out, "black"); err != nil || a.Installed {
			t.Errorf("%s: black: %+v, %v", f, a, err)
		}
	}
	if a, err := parseList(fixture(t, "list-empty.json"), "cowsay"); err != nil || a.Installed {
		t.Errorf("empty: %+v, %v", a, err)
	}
	suffixed := `{"venvs": {"cowsay2": {"metadata": {"main_package": {"package": "cowsay", "package_version": "6.1", "suffix": "2"}}}}}`
	if a, err := parseList(suffixed, "cowsay"); err != nil || a.Installed {
		t.Errorf("a --suffix copy counted: %+v, %v", a, err)
	}
	odd := `{"venvs": {"cow say": {"metadata": {"main_package": {"package": "cowsay", "package_version": "6.1", "suffix": ""}}}}}`
	if _, err := parseList(odd, "cowsay"); err == nil {
		t.Error("accepted a venv name that isn't plain")
	}
	if _, err := parseList("nothing has been installed", "cowsay"); err == nil {
		t.Error("no error for output that isn't JSON")
	}
}

func TestNeedsChange(t *testing.T) {
	six := Actual{Installed: true, Version: "6.0"}
	for _, c := range []struct {
		d    Desired
		a    Actual
		want bool
	}{
		{Desired{State: Present}, Actual{}, true},
		{Desired{State: Present}, six, false},
		{Desired{State: Present, Version: "6"}, six, false},
		{Desired{State: Present, Version: "6.1"}, six, true},
		{Desired{State: Absent}, six, true},
		{Desired{State: Absent}, Actual{}, false},
		{Desired{State: Latest}, Actual{}, true},
		{Desired{State: Latest}, Actual{Installed: true, Version: "6.0", Candidate: "6.0"}, false},
		{Desired{State: Latest}, Actual{Installed: true, Version: "6.0", Candidate: "6.1"}, true},
	} {
		if got := NeedsChange(c.d, c.a); got != c.want {
			t.Errorf("NeedsChange(%+v, %+v) = %v", c.d, c.a, got)
		}
	}
}

func TestCommand(t *testing.T) {
	six := Actual{Installed: true, Version: "6.0", venv: "cowsay"}
	for _, c := range []struct {
		d    Desired
		a    Actual
		want string
	}{
		{Desired{Name: "cowsay", State: Present}, Actual{}, "pipx install 'cowsay'"},
		{Desired{Name: "cowsay", State: Present, Version: "6.0"}, Actual{}, "pipx install 'cowsay==6.0'"},
		{Desired{Name: "cowsay", State: Present, Version: "6.1"}, six, "pipx install --force 'cowsay==6.1'"},
		{Desired{Name: "cowsay", State: Present, Version: "6.0.0"}, six, ""},
		{Desired{Name: "cowsay", State: Present}, six, ""},
		{Desired{Name: "cowsay", State: Latest}, Actual{}, "pipx install 'cowsay'"},
		{Desired{Name: "cowsay", State: Latest}, six, "pipx upgrade 'cowsay'"},
		{Desired{Name: "CowSay", State: Absent}, six, "pipx uninstall 'cowsay'"},
		{Desired{Name: "cowsay", State: Absent}, Actual{}, ""},
	} {
		if got := command(c.d, c.a); got != c.want {
			t.Errorf("command(%+v, %+v) = %q, want %q", c.d, c.a, got, c.want)
		}
	}
}

type fakeRunner struct {
	out  [][2]string // stdout for the first command containing [0]
	cmds []string
}

func (f *fakeRunner) Run(_ context.Context, cmd string, _ []byte) (ssh.Result, error) {
	f.cmds = append(f.cmds, cmd)
	for _, o := range f.out {
		if strings.Contains(cmd, o[0]) {
			return ssh.Result{Stdout: []byte(o[1])}, nil
		}
	}
	return ssh.Result{}, nil
}

func TestReadAsksForTheNewestOnlyForLatest(t *testing.T) {
	list := fixture(t, "list-1.4.3-ubuntu2404.json")
	r := &fakeRunner{out: [][2]string{
		{"--dry-run", `{"install": [{"metadata": {"version": "6.1"}}]}`},
		{"pipx list --json", list},
	}}
	a, err := Read(context.Background(), r, Desired{Name: "cowsay", State: Latest})
	if err != nil || a.Version != "6.0" || a.Candidate != "6.1" {
		t.Fatalf("read = %+v, %v", a, err)
	}
	if !strings.Contains(r.cmds[1], `"$venvs"/'cowsay'/bin/python -I -m pip install`) {
		t.Errorf("asked:\n%s", r.cmds[1])
	}
	r = &fakeRunner{out: [][2]string{{"--dry-run", `{"install": []}`}, {"pipx list --json", list}}}
	if a, err := Read(context.Background(), r, Desired{Name: "cowsay", State: Latest}); err != nil || a.Candidate != "6.0" {
		t.Fatalf("up to date: %+v, %v", a, err)
	}
	r = &fakeRunner{out: [][2]string{{"pipx list --json", list}}}
	if _, err := Read(context.Background(), r, Desired{Name: "cowsay", State: Present}); err != nil || len(r.cmds) != 1 {
		t.Fatalf("present ran %d commands, %v", len(r.cmds), err)
	}
}

func TestApplyAndUser(t *testing.T) {
	d := Desired{Name: "cowsay", User: "app", State: Present, Version: "6.1"}
	r := &fakeRunner{out: [][2]string{{"pipx list --json", fixture(t, "list-1.7.1-debian13.json")}}}
	if err := Apply(context.Background(), r, d); err != nil {
		t.Fatal(err)
	}
	if len(r.cmds) != 2 || !strings.Contains(r.cmds[1], "pipx install --force") {
		t.Fatalf("ran %q", r.cmds)
	}
	for _, cmd := range r.cmds {
		if !strings.Contains(cmd, "runuser\" -u 'app'") || !strings.Contains(cmd, "LC_ALL=C") || !strings.Contains(cmd, "|pythonpath|") {
			t.Errorf("not run as the user in the C locale:\n%s", cmd)
		}
	}
	// Already pinned there: nothing but the list runs.
	r = &fakeRunner{out: [][2]string{{"pipx list --json", fixture(t, "list-1.7.1-debian13.json")}}}
	if err := Apply(context.Background(), r, Desired{Name: "cowsay", State: Present, Version: "6.0"}); err != nil || len(r.cmds) != 1 {
		t.Fatalf("ran %q, %v", r.cmds, err)
	}
}

func TestMissingPipxNamesThePackage(t *testing.T) {
	if s := (Desired{Name: "black", State: Present}).script("true"); !strings.Contains(s, "put a package step for pipx first") {
		t.Fatalf("script:\n%s", s)
	}
}

// Read and Apply check their own arguments; nothing runs for a bad one.
func TestReadAndApplyValidate(t *testing.T) {
	bad := Desired{Name: "black; reboot", State: Present}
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

// Each error names the attribute it's about, so the provider points there.
func TestValidateNamesTheAttribute(t *testing.T) {
	good := Desired{Name: "black", State: Present}
	for want, change := range map[string]func(*Desired){
		"name":    func(d *Desired) { d.Name = "black==1" },
		"state":   func(d *Desired) { d.State = "installed" },
		"version": func(d *Desired) { d.Version = ">=1" },
	} {
		d := good
		change(&d)
		var ve *pip.ValidationError
		if err := d.Validate(); !errors.As(err, &ve) || ve.Attribute != want {
			t.Errorf("%s: %#v", want, err)
		}
	}
}

func TestIndexArgs(t *testing.T) {
	for _, c := range []struct {
		in   []string
		want string
	}{
		{nil, ""},
		{[]string{"--index-url", "https://pypi.example/simple"}, " --index-url 'https://pypi.example/simple'"},
		{[]string{"--index-url=https://x/simple", "--pre"}, " --index-url 'https://x/simple' --pre"},
		{[]string{"-i", "https://x", "--extra-index-url", "https://y", "--trusted-host", "y", "--no-index", "--find-links", "/srv/wheels", "--only-binary", ":all:", "--no-binary", "lxml"},
			" -i 'https://x' --extra-index-url 'https://y' --trusted-host 'y' --no-index --find-links '/srv/wheels' --only-binary ':all:' --no-binary 'lxml'"},
		{[]string{"-q", "-vv", "--quiet", "--verbose", "--no-cache-dir", "--prefer-binary", "--disable-pip-version-check", "--timeout", "30", "--timeout=5", "--pre"}, " --prefer-binary --pre"},
		{[]string{"--proxy", "http://proxy:3128", "--cert=/etc/ssl/ca.pem", "--client-cert", "/etc/ssl/me.pem"},
			" --proxy 'http://proxy:3128' --cert '/etc/ssl/ca.pem' --client-cert '/etc/ssl/me.pem'"},
		{[]string{"--index-url", "https://x/'; reboot; '"}, ` --index-url 'https://x/'\''; reboot; '\'''`},
	} {
		if got, err := indexArgs(c.in); err != nil || got != c.want {
			t.Errorf("%q: %q, %v", c.in, got, err)
		}
	}
	for _, bad := range [][]string{
		{"--report", "/tmp/x"},
		{"-r", "/etc/shadow"},
		{"--requirement=/etc/shadow"},
		{"--index-url"},
		{"--index-url", "--report"},
		{"--index-url="},
		{"-ihttps://x"},
		{"-i=https://x"},
		{"--pre=1"},
		{"--index-url", "https://x\n"},
		{"--editable", "."},
		{"--constraint", "c.txt"},
		{"--timeout"},
		{"--timeout", "--report"},
		{"--quiet=1"},
		{"-qv"},
		{"--proxy", "-r"},
		{"--log", "/tmp/x"},
	} {
		if got, err := indexArgs(bad); err == nil {
			t.Errorf("%q passed as %q", bad, got)
		} else if !strings.Contains(err.Error(), bad[0]) && !strings.Contains(err.Error(), "--index-url") {
			t.Errorf("%q: error doesn't name the argument: %v", bad, err)
		}
	}
}

func withPipArgs(t *testing.T, args string) string {
	t.Helper()
	out := fixture(t, "list-1.4.3-ubuntu2404.json")
	if !strings.Contains(out, `"pip_args": []`) {
		t.Fatal("fixture has no empty pip_args")
	}
	return strings.Replace(out, `"pip_args": []`, `"pip_args": `+args, 1)
}

// The check asks the index pipx installed from, which pipx upgrade uses.
func TestCandidateUsesStoredPipArgs(t *testing.T) {
	r := &fakeRunner{out: [][2]string{
		{"--dry-run", `{"install": [{"metadata": {"version": "6.1"}}]}`},
		{"pipx list --json", withPipArgs(t, `["--index-url", "https://pypi.example/simple"]`)},
	}}
	if a, err := Read(context.Background(), r, Desired{Name: "cowsay", State: Latest}); err != nil || a.Candidate != "6.1" {
		t.Fatalf("read = %+v, %v", a, err)
	}
	if !strings.Contains(r.cmds[1], "--report - --index-url 'https://pypi.example/simple' 'cowsay'") {
		t.Errorf("asked:\n%s", r.cmds[1])
	}
	r = &fakeRunner{out: [][2]string{{"pipx list --json", withPipArgs(t, `["--report", "/tmp/x"]`)}}}
	_, err := Read(context.Background(), r, Desired{Name: "cowsay", State: Latest})
	if err == nil || !strings.Contains(err.Error(), `"--report"`) || len(r.cmds) != 1 {
		t.Fatalf("ran %q, %v", r.cmds, err)
	}
}

// Unset user and the account commands run as are one pipx, so one lock.
func TestOwner(t *testing.T) {
	if o, err := Owner(context.Background(), &fakeRunner{}, Desired{Name: "x", User: "app"}); err != nil || o != "app" {
		t.Fatalf("%q, %v", o, err)
	}
	r := &fakeRunner{out: [][2]string{{"id -un", "deploy\n"}}}
	if o, err := Owner(context.Background(), r, Desired{Name: "x"}); err != nil || o != "deploy" {
		t.Fatalf("%q, %v", o, err)
	}
}
