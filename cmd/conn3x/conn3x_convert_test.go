// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/opentofu/opentofu/internal/conn3x/convert/salt"
)

func TestConvertRoleWritesANewDirectory(t *testing.T) {
	role := "../../internal/conn3x/convert/ansible/testdata/role/app"
	out := filepath.Join(t.TempDir(), "circuit-app")
	var errOut bytes.Buffer
	if code := runConvertRole(role, out, "", "", false, &errOut); code != 0 || !strings.Contains(errOut.String(), "Converted all 7 tasks.") {
		t.Fatalf("exited %d: %s", code, errOut.String())
	}
	for _, f := range []string{"main.circuit.hcl", "variables.tf", "outputs.tf", "README.md", "files/app.service", "templates/app.conf.tftpl"} {
		if _, err := os.Stat(filepath.Join(out, f)); err != nil {
			t.Error(err)
		}
	}
	// Converting again would replace what's there, so it refuses.
	errOut.Reset()
	if code := runConvertRole(role, out, "", "", false, &errOut); code != 1 || !strings.Contains(errOut.String(), "already has files") {
		t.Fatalf("second run exited %d: %s", code, errOut.String())
	}
	for args, want := range map[[3]string]string{
		{"", "", ""}:           "-role needs -out",
		{out, "site.yml", ""}:  "not both",
		{out, "", "hosts.ini"}: "-i doesn't go with -role",
	} {
		errOut.Reset()
		if code := runConvertRole(role, args[0], args[1], args[2], false, &errOut); code != 1 || !strings.Contains(errOut.String(), want) {
			t.Errorf("%v: exited %d: %s", args, code, errOut.String())
		}
	}
	// A role that isn't one, and an -out that can't be made, are errors.
	notRole := t.TempDir()
	errOut.Reset()
	if code := runConvertRole(notRole, filepath.Join(t.TempDir(), "c"), "", "", false, &errOut); code != 1 || !strings.HasPrefix(errOut.String(), "Error: ") {
		t.Errorf("not a role: exited %d: %s", code, errOut.String())
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	errOut.Reset()
	if code := runConvertRole(role, filepath.Join(file, "c"), "", "", false, &errOut); code != 1 || !strings.HasPrefix(errOut.String(), "Error: ") {
		t.Errorf("-out under a file: exited %d: %s", code, errOut.String())
	}
}

// A note on a converted step, such as the crontab entry Ansible left, is
// listed in the summary but doesn't make the run exit 3: convert writes it
// every time, so a CI loop could never reach zero.
func TestConvertListsNotesOnConvertedSteps(t *testing.T) {
	playbook := filepath.Join(t.TempDir(), "p.yml")
	if err := os.WriteFile(playbook, []byte("- hosts: all\n  tasks:\n    - name: Nightly\n      cron:\n        name: x\n        minute: \"0\"\n        job: \"true\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := runConvert(playbook, "", "", false, &out, &errOut)
	want := "Converted the 1 task.\n1 note on a converted step to act on once, also marked TODO(convert):\n  line 3, Nightly: Delete the \"#Ansible: x\" job Ansible left in the user's crontab, or it runs twice.\n"
	if code != 0 || errOut.String() != want {
		t.Fatalf("exited %d:\n%s", code, errOut.String())
	}
}

// A playbook's own text is printed in the summary, and must not be able to
// move the cursor or repaint the screen.
func TestConvertSummaryShowsControlCharactersAsEscapes(t *testing.T) {
	playbook := filepath.Join(t.TempDir(), "p.yml")
	if err := os.WriteFile(playbook, []byte("- hosts: all\n  tasks:\n    - name: \"a\\e[2Jb\\u202e\"\n      \"mod\\e[1A\": {}\n    - name: Nightly\n      cron: {name: \"x\\e[2K\", minute: \"0\", job: \"true\"}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := runConvert(playbook, "", "", false, &out, &errOut); code != 3 {
		t.Fatalf("exited %d:\n%s", code, errOut.String())
	}
	got := errOut.String()
	if strings.ContainsAny(got, "\x1b\u202e") {
		t.Fatalf("control characters reached the terminal: %q", got)
	}
	for _, want := range []string{`a\u001b[2Jb\u202e`, `mod\u001b[1A`, `x\u001b[2K`} {
		if !strings.Contains(got, want) {
			t.Errorf("%q isn't shown: %q", want, got)
		}
	}
}

// -out with roles: what this run didn't write must be easy to see, and the
// output file must not be written through a link.
func TestConvertOutKeepsWhatItDidNotWriteInSight(t *testing.T) {
	dir := t.TempDir()
	write := func(p, s string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, p), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("site.yml", "- hosts: all\n  roles: [web]\n")
	write("roles/web/tasks/main.yml", "- name: p\n  ping:\n")
	write("circuit-web/main.circuit.hcl", "# written by someone else\n")
	write("elsewhere.txt", "keep me\n")
	out := filepath.Join(dir, "site.tf")
	if err := os.Symlink(filepath.Join(dir, "elsewhere.txt"), out); err != nil {
		t.Skip(err)
	}
	var stdout, errOut bytes.Buffer
	if code := runConvert(filepath.Join(dir, "site.yml"), "", out, false, &stdout, &errOut); code != 0 {
		t.Fatalf("exited %d: %s", code, errOut.String())
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "elsewhere.txt")); string(b) != "keep me\n" {
		t.Errorf("wrote through the link at -out: %q", b)
	}
	hcl, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if st, err := os.Lstat(out); err != nil || st.Mode()&os.ModeSymlink != 0 {
		t.Errorf("-out is still a link: %v", err)
	}
	if !strings.Contains(string(hcl), "# TODO(convert): circuit-web already had files") || !strings.Contains(errOut.String(), "Kept circuit-web") {
		t.Errorf("nothing in the file says circuit-web wasn't written by this run:\n%s\n%s", hcl, errOut.String())
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "circuit-web/main.circuit.hcl")); string(b) != "# written by someone else\n" {
		t.Errorf("the kept directory was changed: %q", b)
	}

	// A link where a role's directory would go is refused.
	if err := os.RemoveAll(filepath.Join(dir, "circuit-web")); err != nil {
		t.Fatal(err)
	}
	write("empty/.keep", "")
	if err := os.Remove(filepath.Join(dir, "empty/.keep")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "empty"), filepath.Join(dir, "circuit-web")); err != nil {
		t.Fatal(err)
	}
	errOut.Reset()
	if code := runConvert(filepath.Join(dir, "site.yml"), "", out, false, &stdout, &errOut); code != 1 || !strings.Contains(errOut.String(), "is a link") {
		t.Fatalf("exited %d: %s", code, errOut.String())
	}
	if entries, _ := os.ReadDir(filepath.Join(dir, "empty")); len(entries) != 0 {
		t.Errorf("wrote through the link: %v", entries)
	}
}

// -host-modules needs -out, and with it writes the program beside the
// output and into each role's circuit that uses it (#1770).
func TestConvertHostModules(t *testing.T) {
	dir := t.TempDir()
	for p, s := range map[string]string{
		"site.yml":                 "- hosts: all\n  roles: [web]\n  tasks:\n    - community.general.xattr: { path: /srv/a, key: k, value: v }\n",
		"roles/web/tasks/main.yml": "- community.general.xattr: { path: /srv/b, key: k, value: v }\n",
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, p), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var stdout, errOut bytes.Buffer
	if code := runConvert(filepath.Join(dir, "site.yml"), "", "", true, &stdout, &errOut); code != 1 || !strings.Contains(errOut.String(), "-host-modules needs -out") {
		t.Fatalf("without -out: exited %d: %s", code, errOut.String())
	}
	errOut.Reset()
	if code := runConvert(filepath.Join(dir, "site.yml"), "", filepath.Join(dir, "site.tf"), true, &stdout, &errOut); code != 0 {
		t.Fatalf("exited %d: %s", code, errOut.String())
	}
	for _, p := range []string{"conn3x_ansible_module.py", "circuit-web/conn3x_ansible_module.py"} {
		if b, err := os.ReadFile(filepath.Join(dir, p)); err != nil || !strings.Contains(string(b), "runs an Ansible module already installed on the host") {
			t.Errorf("%s: %v", p, err)
		}
	}

	// Ours again is fine; someone else's program of that name is kept.
	if code := runConvert(filepath.Join(dir, "site.yml"), "", filepath.Join(dir, "site.tf"), true, &stdout, &errOut); code != 0 {
		t.Fatalf("second run exited %d: %s", code, errOut.String())
	}
	mine := filepath.Join(dir, "conn3x_ansible_module.py")
	if err := os.WriteFile(mine, []byte("print('mine')\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	errOut.Reset()
	if code := runConvert(filepath.Join(dir, "site.yml"), "", filepath.Join(dir, "site.tf"), true, &stdout, &errOut); code != 1 || !strings.Contains(errOut.String(), "already exists and isn't the program") {
		t.Fatalf("over another program: exited %d: %s", code, errOut.String())
	}
	if b, _ := os.ReadFile(mine); string(b) != "print('mine')\n" {
		t.Errorf("replaced someone's program: %q", b)
	}
}

// A top.sls with Jinja is for review, exit code 3, not an error; with
// -master-config the roster takes its roster_defaults.
func TestConvertSaltTopReview(t *testing.T) {
	dir := t.TempDir()
	for p, s := range map[string]string{
		"top.sls": "base:\n{% for t in ['web*'] %}\n  '{{ t }}':\n    - app\n{% endfor %}\n",
		"app.sls": "curl:\n  pkg.installed: []\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, p), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var out, errOut bytes.Buffer
	if code := runConvertSalt(dir, "", "", "", "", &out, &errOut); code != 3 || !strings.Contains(errOut.String(), "top.sls: has Jinja") {
		t.Errorf("Jinja top.sls: exited %d: %s", code, errOut.String())
	}
	top := "../../internal/conn3x/convert/salt/testdata/top"
	out.Reset()
	errOut.Reset()
	if code := runConvertSaltMaster(top, "", filepath.Join(top, "roster"), "", filepath.Join(top, "master"), "", &out, &errOut); code != 3 || !strings.Contains(out.String(), `user             = "fleet"`) || !strings.Contains(errOut.String(), "has a password (passwd)") || strings.Contains(out.String()+errOut.String(), "fixture-secret") {
		t.Errorf("-master-config: exited %d: %s\n%s", code, errOut.String(), out.String())
	}
	errOut.Reset()
	if code := runConvertSaltMaster(top, "", "", "", filepath.Join(top, "master"), "", &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "-master-config needs -roster") {
		t.Errorf("-master-config without -roster: exited %d: %s", code, errOut.String())
	}
}

func TestConvertSalt(t *testing.T) {
	tree := "../../internal/conn3x/convert/salt/testdata/tree"
	var out, errOut bytes.Buffer
	if code := runConvertSalt(tree, "nginx", "", "", "", &out, &errOut); code != 0 || errOut.String() != "Converted all 2 states.\n" || !strings.Contains(out.String(), `step "nginx_service"`) {
		t.Fatalf("exited %d: %s\n%s", code, errOut.String(), out.String())
	}
	errOut.Reset()
	if code := runConvertSalt(tree, "pkg.purged", "", "", "", &out, &errOut); code != 3 || errOut.String() != "Converted 0 states. 1 thing needs you; each is marked TODO(convert):\n  pkg/purged.sls line 2, exim4 (pkg.purged): is pkg.purged, which also deletes the package's configuration files on Debian and Ubuntu, where a package step's absent keeps them\n" {
		t.Fatalf("exited %d: %s", code, errOut.String())
	}
	errOut.Reset()
	if code := runConvertSalt(tree, "pkg.latest", "", "", "", &out, &errOut); code != 0 || !strings.HasPrefix(errOut.String(), "Converted all 2 states.\n1 note on a converted step to act on once, also marked TODO(convert):\n  pkg/latest.sls line 5, ca-certificates (pkg.latest): Salt's refresh is dropped") {
		t.Fatalf("exited %d: %s", code, errOut.String())
	}
	file := filepath.Join(t.TempDir(), "nginx.tf")
	errOut.Reset()
	if code := runConvertSalt(tree, "nginx", "", "", file, &out, &errOut); code != 0 {
		t.Fatalf("exited %d: %s", code, errOut.String())
	}
	if b, err := os.ReadFile(file); err != nil || !strings.Contains(string(b), `circuit "nginx"`) {
		t.Fatalf("%v: %s", err, b)
	}
	// The files states copy from the tree go to files/ beside the circuit,
	// and one there with other content stops the run before anything is
	// written.
	errOut.Reset()
	if code := runConvertSalt(tree, "file.managed", "", "", "", &out, &errOut); code != 0 || !strings.HasPrefix(errOut.String(), "Warning: the circuit reads 2 files its states copy or render from the state tree, or its pillar, from files/, templates/ and pillar/ beside it; convert with -out to write them there.\nConverted all 6 states.\n") {
		t.Fatalf("exited %d: %s", code, errOut.String())
	}
	dir := t.TempDir()
	file = filepath.Join(dir, "file.tf")
	errOut.Reset()
	if code := runConvertSalt(tree, "file.managed", "", "", file, &out, &errOut); code != 0 || strings.Contains(errOut.String(), "Warning") {
		t.Fatalf("exited %d: %s", code, errOut.String())
	}
	if b, err := os.ReadFile(filepath.Join(dir, "files", "file", "files", "motd")); err != nil || string(b) != "Managed by Salt.\n" {
		t.Fatalf("%v: %q", err, b)
	}
	// Again, over the same files, is fine.
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if code := runConvertSalt(tree, "file.managed", "", "", file, &out, &errOut); code != 0 {
		t.Fatalf("again: exited %d: %s", code, errOut.String())
	}
	mine := filepath.Join(dir, "files", "file", "files", "limits.conf")
	if err := os.WriteFile(mine, []byte("mine\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	errOut.Reset()
	if code := runConvertSalt(tree, "file.managed", "", "", file, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "limits.conf already exists with other content") {
		t.Fatalf("over someone's file: exited %d: %s", code, errOut.String())
	}
	if b, _ := os.ReadFile(mine); string(b) != "mine\n" {
		t.Errorf("replaced someone's file: %q", b)
	}
	if _, err := os.Stat(file); err == nil {
		t.Errorf("wrote the circuit after refusing its files")
	}
	for args, want := range map[[2]string]string{
		{"", "nginx"}:      "a state tree directory is required",
		{tree, ""}:         "no top.sls in",
		{tree, "missing"}:  "no SLS missing in",
		{tree, "../nginx"}: "isn't an SLS name",
	} {
		errOut.Reset()
		if code := runConvertSalt(args[0], args[1], "", "", "", &out, &errOut); code != 1 || !strings.Contains(errOut.String(), want) {
			t.Errorf("%v: exited %d: %s", args, code, errOut.String())
		}
	}
	errOut.Reset()
	if code := runConvertSalt(tree, "nginx", "roster", "", "", &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "-sls doesn't take -roster") {
		t.Errorf("-sls with -roster: exited %d: %s", code, errOut.String())
	}
	// Without -sls, top.sls and the roster.
	top := "../../internal/conn3x/convert/salt/testdata/top"
	out.Reset()
	errOut.Reset()
	if code := runConvertSalt(top, "", filepath.Join(top, "roster"), "", "", &out, &errOut); code != 3 || !strings.Contains(errOut.String(), "targets by grain, which converts only with -grains") {
		t.Errorf("top.sls without -grains: exited %d: %s", code, errOut.String())
	}
	// With -grains and -pillar, grain and pillar targets are matched too.
	out.Reset()
	errOut.Reset()
	if code := runConvertSaltGrains(top, "", filepath.Join(top, "roster"), filepath.Join(top, "pillar"), "", filepath.Join(top, "grains.json"), "", &out, &errOut); code != 0 || !strings.Contains(errOut.String(), "\nConverted all 71 states.\n") || !strings.Contains(out.String(), `circuit "common_mon_family_atos"`) || strings.Contains(out.String()+errOut.String(), "s3cr") {
		t.Errorf("top.sls: exited %d: %s", code, errOut.String())
	}
	errOut.Reset()
	if code := runConvertSaltGrains(top, "", "", "", "", "g.json", "", &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "-grains needs -roster") {
		t.Errorf("-grains without -roster: exited %d: %s", code, errOut.String())
	}
	// With -pillar, each minion's pillar is written beside the circuit.
	pil := "../../internal/conn3x/convert/salt/testdata/pillar"
	file = filepath.Join(t.TempDir(), "new", "pillar.tf")
	errOut.Reset()
	if code := runConvertSalt(filepath.Join(pil, "states"), "", filepath.Join(pil, "roster"), filepath.Join(pil, "pillar"), file, &out, &errOut); code != 0 || !strings.HasPrefix(errOut.String(), "Converted all 4 states.\n") {
		t.Errorf("-pillar: exited %d: %s", code, errOut.String())
	}
	if b, err := os.ReadFile(filepath.Join(filepath.Dir(file), "pillar", "hosts", "web1.yaml")); err != nil || !strings.Contains(string(b), `"apache2"`) || strings.Contains(string(b), "hunter2") {
		t.Errorf("pillar/hosts/web1.yaml: %s %v", b, err)
	}
	// Pillar may hold a secret the converter didn't spot: only its owner
	// reads it. The rest is written as before.
	if runtime.GOOS != "windows" {
		for p, want := range map[string]os.FileMode{"pillar": 0o700, "pillar/hosts": 0o700, "pillar/hosts/web1.yaml": 0o600, "pillar/hierarchy.yaml": 0o600, "pillar.tf": 0o644, "templates": 0o755, ".": 0o755} {
			if st, err := os.Stat(filepath.Join(filepath.Dir(file), p)); err != nil || st.Mode().Perm() != want {
				t.Errorf("%s: %v %v, want %v", p, st.Mode().Perm(), err, want)
			}
		}
	}
	if !strings.Contains(errOut.String(), "pillar/hosts, host data: holds every pillar value the converter didn't take for a secret, in plain text") {
		t.Errorf("-pillar: no plain text note: %s", errOut.String())
	}
	errOut.Reset()
	if code := runConvertSalt(top, "", "", "p", "", &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "-pillar needs -roster") {
		t.Errorf("-pillar without -roster: exited %d: %s", code, errOut.String())
	}
	c, _ := findCommand(brandedRoot(t), "convert")
	if len(c.Commands) != 4 || c.Commands[1].Name != "salt" || c.Commands[2].Name != "puppet" || c.Commands[3].Name != "chef" {
		t.Errorf("convert has %d subcommands", len(c.Commands))
	}
	if !strings.Contains(c.Commands[1].Long, salt.PillarPlainText) {
		t.Errorf("convert salt -help doesn't say pillar is plain text")
	}
}

// convert puppet -hiera writes host data into a new directory, readable by
// its owner only, and refuses a directory with files in it.
func TestConvertPuppetHiera(t *testing.T) {
	repo := "../../internal/conn3x/convert/puppet/testdata/hiera"
	out := filepath.Join(t.TempDir(), "hieradata")
	var errOut bytes.Buffer
	if code := runConvertPuppet(repo, true, "", "", "", out, io.Discard, &errOut); code != 3 || !strings.HasPrefix(errOut.String(), "Converted 32 Hiera keys. 1 thing needs you") {
		t.Fatalf("exited %d: %s", code, errOut.String())
	}
	if b, err := os.ReadFile(filepath.Join(out, "data", "common.yaml")); err != nil || !strings.Contains(string(b), `"ntp::servers"`) || strings.Contains(string(b), "hunter2") {
		t.Errorf("data/common.yaml: %s %v", b, err)
	}
	if runtime.GOOS != "windows" {
		for p, want := range map[string]os.FileMode{".": 0o700, "data/os": 0o700, "hierarchy.yaml": 0o600, "data/common.json": 0o600} {
			if st, err := os.Stat(filepath.Join(out, p)); err != nil || st.Mode().Perm() != want {
				t.Errorf("%s: %v %v, want %v", p, st.Mode().Perm(), err, want)
			}
		}
	}
	for _, tc := range []struct {
		repo  string
		hiera bool
		out   string
		want  string
	}{
		{repo, true, out, "already has files in it"},
		{repo, false, out, "has no main manifest"},
		{repo, true, "", "-hiera needs -out"},
		{"", true, out, "a control repo directory is required"},
	} {
		errOut.Reset()
		if code := runConvertPuppet(tc.repo, tc.hiera, "", "", "", tc.out, io.Discard, &errOut); code != 1 || !strings.Contains(errOut.String(), tc.want) {
			t.Errorf("%+v: exited %d: %s", tc, code, errOut.String())
		}
	}
}

// convert puppet -class writes the circuit for a class to stdout or -out,
// with the files it reads beside it, and exits 3 with what needs review;
// it takes -class or -hiera, not both.
func TestConvertPuppetClass(t *testing.T) {
	repo := "../../internal/conn3x/convert/puppet/testdata/class"
	var out, errOut bytes.Buffer
	if code := runConvertPuppet(repo, false, "web", "", "", "", &out, &errOut); code != 3 || !strings.HasPrefix(errOut.String(), "Converted 12 resources. 3 things need you") || !strings.Contains(out.String(), `step "package_nginx"`) {
		t.Fatalf("exited %d: %s", code, errOut.String())
	}
	file := filepath.Join(t.TempDir(), "web.tf")
	errOut.Reset()
	if code := runConvertPuppet(repo, false, "web", "", "", file, io.Discard, &errOut); code != 3 {
		t.Fatalf("exited %d: %s", code, errOut.String())
	}
	if b, err := os.ReadFile(file); err != nil || !bytes.Equal(b, out.Bytes()) {
		t.Errorf("-out wrote %d bytes, %v", len(b), err)
	}
	// A source is copied beside the circuit with -out, and only named without.
	written := "../../internal/conn3x/convert/puppet/testdata/written"
	errOut.Reset()
	if code := runConvertPuppet(written, false, "written::basic", "", "", "", io.Discard, &errOut); code != 0 || !strings.HasPrefix(errOut.String(), "Warning: the circuit reads 2 files") {
		t.Fatalf("exited %d: %s", code, errOut.String())
	}
	file = filepath.Join(t.TempDir(), "basic.tf")
	if code := runConvertPuppet(written, false, "written::basic", "", "", file, io.Discard, &errOut); code != 0 {
		t.Fatalf("exited %d: %s", code, errOut.String())
	}
	if b, err := os.ReadFile(filepath.Join(filepath.Dir(file), "files", "written", "sub", "app.conf")); err != nil || string(b) != "listen = 8080\n" {
		t.Errorf("-out wrote %q, %v", b, err)
	}
	errOut.Reset()
	if code := runConvertPuppet(repo, true, "web", "", "", "x", io.Discard, &errOut); code != 1 || !strings.Contains(errOut.String(), "-class or -hiera, not both") {
		t.Errorf("-class with -hiera exited %d: %s", code, errOut.String())
	}
	errOut.Reset()
	if code := runConvertPuppet(repo, false, "Not A Class", "", "", "", io.Discard, &errOut); code != 1 || !strings.Contains(errOut.String(), "isn't a class name") {
		t.Errorf("a bad class name exited %d: %s", code, errOut.String())
	}
	errOut.Reset()
	if code := runConvertPuppet(repo, true, "", "", "facts.json", "x", io.Discard, &errOut); code != 1 || !strings.Contains(errOut.String(), "-hiera reads none") {
		t.Errorf("-facts with -hiera exited %d: %s", code, errOut.String())
	}
	facts := filepath.Join(t.TempDir(), "facts.json")
	for content, want := range map[string]string{`{"web1": {"os": {"family": "RedHat"}}}`: "", `[]`: "isn't a JSON object of each host's facts", `{"web1": "x"}`: "each host's facts are an object"} {
		if err := os.WriteFile(facts, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		errOut.Reset()
		out.Reset()
		code := runConvertPuppet(repo, false, "web", "", facts, "", &out, &errOut)
		if want == "" && (code != 3 || strings.Contains(out.String(), "when =")) || want != "" && (code != 1 || !strings.Contains(errOut.String(), want)) {
			t.Errorf("-facts %s exited %d: %s", content, code, errOut.String())
		}
	}
}

// convert puppet without -class or -hiera writes a circuit for each list
// of classes a control repo's nodes get; -inventory needs that mode, and
// -facts needs -inventory there.
func TestConvertPuppetRepo(t *testing.T) {
	repo := "../../internal/conn3x/convert/puppet/testdata/control"
	inv := filepath.Join(repo, "inventory.yaml")
	var out, errOut bytes.Buffer
	if code := runConvertPuppet(repo, false, "", inv, "", "", &out, &errOut); code != 3 || !strings.HasPrefix(errOut.String(), "Converted 25 resources. 4 things need you") || !strings.Contains(out.String(), `circuit "ctl_top_a_b_ctl_top_a_ctl_top_z_ctl_web"`) {
		t.Fatalf("exited %d: %s", code, errOut.String())
	}
	// A password in a target's uri, and so its name, reaches no output.
	dir := t.TempDir()
	secret := filepath.Join(dir, "inventory.yaml")
	if err := os.WriteFile(secret, []byte("targets:\n  - uri: ssh://root:S3cretPw@db1:2222\n  - deploy:0therPw@db2\n  - web1.example.com\n"+
		"  - root:SEKRET01@db1/://\n  - root:SEKRET02@db2?x=://\n  - //root:SEKRET03@h\n  - ssh:/root:SEKRET04@h\n  - h/root:SEKRET05@x\n  - root:SEK@RETB9@h11\n"+
		"  - name: root:SEKRET06@db9\n    uri: db9\n  - name: web2\n    uri: web2\n    alias: [root:SEKRET07@a]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	file := filepath.Join(dir, "out", "site.tf")
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if code := runConvertPuppet(repo, false, "", secret, "", file, &out, &errOut); code != 3 {
		t.Fatalf("exited %d: %s", code, errOut.String())
	}
	all := out.String() + errOut.String()
	_ = filepath.WalkDir(filepath.Dir(file), func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			b, _ := os.ReadFile(p)
			all += string(b)
		}
		return err
	})
	facts := filepath.Join(dir, "facts.json")
	if err := os.WriteFile(facts, []byte(`{"web1.example.com": {}, "root:SEKRET08@f": {}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := runConvertPuppet(repo, false, "", secret, facts, "", &out, &errOut); code != 3 {
		t.Fatalf("with -facts, exited %d: %s", code, errOut.String())
	}
	all += out.String() + errOut.String()
	if strings.Contains(all, "S3cretPw") || strings.Contains(all, "0therPw") || regexp.MustCompile(`SEKRET0[1-8]|RETB9`).MatchString(all) ||
		!strings.Contains(all, "ssh://root:(hidden)@db1:2222") || !strings.Contains(all, "root:(hidden)@f") {
		t.Errorf("a password is written:\n%s", all)
	}
	for _, tc := range []struct{ class, inv, facts, want string }{
		{"web", inv, "", "-inventory is for a whole control repo"},
		{"", "", "facts.json", "-facts needs -inventory"},
	} {
		errOut.Reset()
		if code := runConvertPuppet(repo, false, tc.class, tc.inv, tc.facts, "", io.Discard, &errOut); code != 1 || !strings.Contains(errOut.String(), tc.want) {
			t.Errorf("%+v: exited %d: %s", tc, code, errOut.String())
		}
	}
}

// convert chef writes the circuit for a recipe, and finds the cookbooks it
// depends on beside it without -cookbook-path.
func TestConvertChef(t *testing.T) {
	books := "../../internal/conn3x/convert/chef/testdata/cookbooks"
	var out, errOut bytes.Buffer
	if code := runConvertChef(filepath.Join(books, "order"), "", "", "", &out, &errOut); code != 0 || errOut.String() != "Converted all 6 resources.\n" || !strings.Contains(out.String(), `step "diffutils_package"`) {
		t.Fatalf("exited %d: %s\n%s", code, errOut.String(), out.String())
	}
	// From inside the cookbook, as ".", the cookbooks beside it are found.
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(filepath.Join(books, "order"))
	errOut.Reset()
	if code := runConvertChef(".", "", "", "", &out, &errOut); code != 0 {
		t.Fatalf("exited %d: %s", code, errOut.String())
	}
	t.Chdir(wd)
	errOut.Reset()
	if code := runConvertChef(filepath.Join(books, "order"), "order::tools", t.TempDir(), "", &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "order depends on the cookbook helper, which isn't in") {
		t.Fatalf("exited %d: %s", code, errOut.String())
	}
	dir := t.TempDir()
	book := filepath.Join(dir, "a")
	if err := os.MkdirAll(filepath.Join(book, "recipes"), 0o755); err != nil {
		t.Fatal(err)
	}
	for p, src := range map[string]string{"metadata.rb": "name 'a'\n", "recipes/default.rb": "package 'git'\nservice 'x' do\n  action :restart\nend\n"} {
		if err := os.WriteFile(filepath.Join(book, filepath.FromSlash(p)), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(dir, "a.tf")
	errOut.Reset()
	if code := runConvertChef(book, "a", "", file, &out, &errOut); code != 3 || errOut.String() != "Converted 1 resource. 1 thing needs you; each is marked TODO(convert):\n  a/recipes/default.rb line 2, service[x]: has action :restart, which Chef runs on every converge and a service step never does\n" {
		t.Fatalf("exited %d: %s", code, errOut.String())
	}
	if b, err := os.ReadFile(file); err != nil || !strings.Contains(string(b), `circuit "a"`) {
		t.Fatalf("%v: %s", err, b)
	}
	// As ".", a metadata.rb left for review names the cookbook after its
	// directory.
	if err := os.WriteFile(filepath.Join(book, "metadata.rb"), []byte("name 'a'\nsystem 'id'\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(book)
	errOut.Reset()
	if code := runConvertChef(".", "", "", "", &out, &errOut); code != 3 || !strings.Contains(errOut.String(), "a/metadata.rb") {
		t.Fatalf("exited %d: %s", code, errOut.String())
	}
	t.Chdir(wd)
	errOut.Reset()
	if code := runConvertChef("", "", "", "", &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "a cookbook directory is required") {
		t.Fatalf("exited %d: %s", code, errOut.String())
	}
}

// writeFiles writes every file under its own name, whatever the names,
// touches no file it wasn't given, and leaves no temporary file behind.
func TestWriteFilesNames(t *testing.T) {
	dir := t.TempDir()
	mine := filepath.Join(dir, "files", "a", "default", ".conn3x-convert-app.conf")
	if err := os.MkdirAll(filepath.Dir(mine), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mine, []byte("mine\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"files/b/.conn3x-convert-app.conf": []byte("x\n"),
		"files/b/app.conf":                 []byte("y\n"),
		"files/a/default/app.conf":         []byte("z\n"),
	}
	if err := writeFiles(files, dir); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]string{
		"files/b/.conn3x-convert-app.conf":         "x\n",
		"files/b/app.conf":                         "y\n",
		"files/a/default/app.conf":                 "z\n",
		"files/a/default/.conn3x-convert-app.conf": "mine\n",
	} {
		if b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(p))); err != nil || string(b) != want {
			t.Errorf("%s: %v %q", p, err, b)
		}
	}
	for _, d := range []string{"files/b", "files/a/default"} {
		if ents, _ := os.ReadDir(filepath.Join(dir, d)); len(ents) != 2 {
			t.Errorf("%s holds %v", d, ents)
		}
	}
	// An error that isn't a link out of the directory doesn't say it is.
	if err := os.Mkdir(filepath.Join(dir, "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeFiles(map[string][]byte{"x": []byte("y\n")}, dir); err == nil || strings.Contains(err.Error(), "outside the directory") {
		t.Fatalf("got %v", err)
	}
}

// writeFiles refuses, before it writes any, two files whose names differ
// only by case, which a filesystem that ignores case makes one.
func TestWriteFilesCase(t *testing.T) {
	for _, c := range []struct{ a, b, want string }{
		{"files/a/Motd", "files/a/motd", "differ only by case"},
		{"files/a/caf\u00e9", "files/a/cafe\u0301", "differ only by case"},
		{"files/a/stra\u00dfe", "files/a/strasse", "differ only by case"},
		{"files/a/\ufb01le", "files/a/file", "differ only by case"},
		{"files/a/X", "files/a/x/y", "a file where the other needs a directory"},
	} {
		dir := t.TempDir()
		err := writeFiles(map[string][]byte{c.a: []byte("1"), c.b: []byte("2"), "files/a/0first": []byte("3")}, dir)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s and %s: got %v", c.a, c.b, err)
		}
		if ents, _ := os.ReadDir(dir); len(ents) != 0 {
			t.Errorf("%s and %s: wrote %v", c.a, c.b, ents)
		}
	}
}

// convert chef takes a chef-repo with one of -run-list or -nodes, and
// writes the nodes' host data readable by its owner only.
func TestConvertChefRepo(t *testing.T) {
	repo := "../../internal/conn3x/convert/chef/testdata"
	var out, errOut bytes.Buffer
	for _, c := range [][3]string{{"x", "role[outer]", ""}, {"", "role[outer]", "nodes"}, {"", "", ""}} {
		errOut.Reset()
		if code := runConvertChefRepo(repo, c[0], c[1], c[2], "", "", "", &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "takes one of -run-list or -nodes, and no -recipe") {
			t.Errorf("%v: exited %d: %s", c, code, errOut.String())
		}
	}
	dir := t.TempDir()
	errOut.Reset()
	if code := runConvertChefRepo(repo, "", "", filepath.Join(repo, "nodes"), "", "", filepath.Join(dir, "main.tf"), &out, &errOut); code != 0 {
		t.Fatalf("exited %d: %s", code, errOut.String())
	}
	for p, want := range map[string]os.FileMode{"attributes": 0o700, "attributes/hosts": 0o700, "attributes/hosts/web1.yaml": 0o600, "attributes/hierarchy.yaml": 0o600} {
		if st, err := os.Stat(filepath.Join(dir, p)); err != nil || st.Mode().Perm() != want {
			t.Errorf("%s: %v %v", p, st, err)
		}
	}
	errOut.Reset()
	if code := runConvertChefRepo(repo, "", "role[missing]", "", "", "", "", &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "the repo has no roles/missing, so chef-client fails") {
		t.Errorf("exited %d: %s", code, errOut.String())
	}
}

// convert chef -policy takes a lock, a policy group and a chef-repo, and
// no other chef-repo flag: Chef refuses an environment with a policy.
func TestConvertChefPolicyFlags(t *testing.T) {
	repo := "../../internal/conn3x/convert/chef/testdata"
	lock := filepath.Join(repo, "policyfiles", "pol.lock.json")
	var out, errOut bytes.Buffer
	for _, c := range [][3]string{{repo, "prod", "-environment"}, {repo, "", ""}, {"", "prod", ""}} {
		errOut.Reset()
		if code := runConvertChefPolicy(c[0], c[2], lock, "", c[1], "", "", &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "a policy takes -policy, -policy-group and a chef-repo directory") {
			t.Errorf("%v: exited %d: %s", c, code, errOut.String())
		}
	}
	out.Reset()
	errOut.Reset()
	if code := runConvertChefPolicy(repo, "", lock, "extra", "prod", "", "", &out, &errOut); code != 0 || !strings.Contains(out.String(), `circuit "pol"`) || !strings.Contains(out.String(), `path    = "/srv/c3x-policy/named"`) {
		t.Errorf("exited %d: %s%s", code, out.String(), errOut.String())
	}
}

// The files cookbook_file copies are written beside the circuit with -out,
// and named in a warning without it.
func TestConvertChefFiles(t *testing.T) {
	books := "../../internal/conn3x/convert/chef/testdata/cookbooks"
	var out, errOut bytes.Buffer
	if code := runConvertChef(filepath.Join(books, "written"), "", "", "", &out, &errOut); code != 0 || !strings.HasPrefix(errOut.String(), "Warning: the circuit reads 2 files its cookbook_file, template and repository resources copy") {
		t.Fatalf("exited %d: %s", code, errOut.String())
	}
	dir := t.TempDir()
	errOut.Reset()
	if code := runConvertChef(filepath.Join(books, "written"), "", "", filepath.Join(dir, "written.tf"), &out, &errOut); code != 0 {
		t.Fatalf("exited %d: %s", code, errOut.String())
	}
	if b, err := os.ReadFile(filepath.Join(dir, "files", "written", "default", "motd")); err != nil || string(b) != "Managed by Cinc, then by Conn3x.\n" {
		t.Fatalf("%v: %q", err, b)
	}
	// A file already there with other content stops the run.
	if err := os.WriteFile(filepath.Join(dir, "files", "written", "root.conf"), []byte("mine\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	errOut.Reset()
	if code := runConvertChef(filepath.Join(books, "written"), "", "", filepath.Join(dir, "again.tf"), &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "already exists with other content") {
		t.Fatalf("exited %d: %s", code, errOut.String())
	}
	// A link in the output directory leads no write out of it.
	dir, victim := t.TempDir(), t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "files", "written"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(dir, "files", "written", "default")); err != nil {
		t.Fatal(err)
	}
	errOut.Reset()
	if code := runConvertChef(filepath.Join(books, "written"), "", "", filepath.Join(dir, "written.tf"), &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "the converter writes nothing outside the directory it converts into") {
		t.Fatalf("exited %d: %s", code, errOut.String())
	}
	if ents, _ := os.ReadDir(victim); len(ents) != 0 {
		t.Fatalf("wrote %v outside the directory", ents)
	}
}

// -out into a directory that isn't there yet makes it, even when the run
// has no files to write beside the circuit, as it does when it has some
// (#2121). Writing again replaces the circuit but nothing else.
func TestConvertOutIntoMissingDirectory(t *testing.T) {
	dir := t.TempDir()
	playbook := filepath.Join(dir, "site.yml")
	if err := os.WriteFile(playbook, []byte("- hosts: all\n  tasks:\n    - name: curl\n      package:\n        name: curl\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, run := range map[string]func(out string, stdout, stderr *bytes.Buffer) int{
		"chef": func(out string, stdout, stderr *bytes.Buffer) int {
			return runConvertChef("../../internal/conn3x/convert/chef/testdata/cookbooks/order", "", "", out, stdout, stderr)
		},
		"salt": func(out string, stdout, stderr *bytes.Buffer) int {
			return runConvertSalt("../../internal/conn3x/convert/salt/testdata/tree", "nginx", "", "", out, stdout, stderr)
		},
		"ansible": func(out string, stdout, stderr *bytes.Buffer) int {
			return runConvert(playbook, "", out, false, stdout, stderr)
		},
	} {
		t.Run(name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "new", "dir", "x.circuit.hcl")
			var stdout, errOut bytes.Buffer
			if code := run(out, &stdout, &errOut); code != 0 {
				t.Fatalf("exited %d: %s", code, errOut.String())
			}
			if b, err := os.ReadFile(out); err != nil || !bytes.Contains(b, []byte("step ")) {
				t.Fatalf("%v: %q", err, b)
			}
			entries, err := os.ReadDir(filepath.Dir(out))
			if err != nil || len(entries) != 1 {
				t.Fatalf("left beside the circuit: %v %v", entries, err)
			}
			mine := filepath.Join(filepath.Dir(out), "mine.txt")
			if err := os.WriteFile(mine, []byte("mine\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(out, []byte("old\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			errOut.Reset()
			if code := run(out, &stdout, &errOut); code != 0 {
				t.Fatalf("again: exited %d: %s", code, errOut.String())
			}
			if b, _ := os.ReadFile(out); bytes.Equal(b, []byte("old\n")) {
				t.Errorf("didn't replace the circuit")
			}
			if b, _ := os.ReadFile(mine); string(b) != "mine\n" {
				t.Errorf("touched a file it didn't write: %q", b)
			}
		})
	}
}

// Ansible merges every -i, and the converter reads one: two are refused,
// as reading only the last would miss what the first sets (#2220).
func TestConvertAnsibleRefusesTwoInventories(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("HOME", dir)
	t.Setenv("CHECKPOINT_DISABLE", "1")
	for _, f := range []string{"a.ini", "b.ini"} {
		if err := os.WriteFile(f, []byte("[web]\nh1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile("site.yml", []byte("- hosts: web\n  tasks: []\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var got strings.Builder
	oldOut, oldArgs, oldCommands := stdout, os.Args, commands
	stdout = &got
	t.Cleanup(func() { stdout, os.Args, commands = oldOut, oldArgs, oldCommands })
	os.Args = []string{"conn3x", "convert", "ansible", "-i", "a.ini", "-i", "b.ini", "-out", "out/site.tf", "site.yml"}
	commands = nil
	if code := realMain(); code != 1 {
		t.Errorf("exited %d, want 1:\n%s", code, got.String())
	}
	if _, err := os.Stat("out/site.tf"); err == nil {
		t.Error("wrote the output")
	}
}
