// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/conn3x/convert/ansible"
)

// Older and generated inventories use ansible_ssh_host, ansible_ssh_port,
// ansible_ssh_user and ansible_private_key_file. run reads them as Ansible's
// ssh plugin does: each alone, and when both names of a pair are set, the
// later one in the plugin's vars list wins.
func TestRunAnsibleSSHAliases(t *testing.T) {
	// What the inventory reader leaves for a vault-encrypted value.
	const vaulted = "{{ encrypted with Ansible Vault }}"
	if !ansible.Encrypted(vaulted) {
		t.Fatal("the inventory's mark for an encrypted value changed")
	}
	for _, c := range []struct {
		vars map[string]string
		key  string
		want cty.Value
	}{
		{map[string]string{"ansible_ssh_host": "10.0.0.5"}, "host", cty.StringVal("10.0.0.5")},
		{map[string]string{"ansible_ssh_port": "2299"}, "port", cty.NumberIntVal(2299)},
		{map[string]string{"ansible_ssh_user": "deploy"}, "user", cty.StringVal("deploy")},
		{map[string]string{"ansible_private_key_file": "/k"}, "private_key_file", cty.StringVal("/k")},
		{map[string]string{"ansible_host": "a", "ansible_ssh_host": "b"}, "host", cty.StringVal("b")},
		{map[string]string{"ansible_port": "22", "ansible_ssh_port": "2299"}, "port", cty.NumberIntVal(2299)},
		{map[string]string{"ansible_user": "a", "ansible_ssh_user": "b"}, "user", cty.StringVal("b")},
		{map[string]string{"ansible_private_key_file": "/a", "ansible_ssh_private_key_file": "/b"}, "private_key_file", cty.StringVal("/b")},
		// An encrypted later value counts as unset, so the other name is used.
		{map[string]string{"ansible_user": "a", "ansible_ssh_user": vaulted}, "user", cty.StringVal("a")},
	} {
		got, ok := (runOptions{}).sshFor("web1", c.vars)[c.key]
		if !ok || !got.RawEquals(c.want) {
			t.Errorf("%v: %s = %#v, want %#v", c.vars, c.key, got, c.want)
		}
	}
	// A flag still fills in what neither name sets.
	if got := (runOptions{user: "flag"}).sshFor("web1", map[string]string{"ansible_ssh_host": "h"})["user"]; !got.RawEquals(cty.StringVal("flag")) {
		t.Errorf("-user with no inventory user: %#v", got)
	}
}

// -become-password-file gives sudo its password, as a circuit's
// become_password_file does, on the SSH path only: a container or the
// controller has no sudo to ask.
func TestRunBecomePasswordFile(t *testing.T) {
	o := runOptions{become: true, becomePasswordFile: "/run/secrets/sudo"}
	ssh := o.sshFor("web1", map[string]string{"ansible_host": "192.0.2.1"})
	if ssh["become"] != cty.True || ssh["become_password_file"] != cty.StringVal("/run/secrets/sudo") {
		t.Errorf("-become with -become-password-file: %v", ssh)
	}
	ssh = (runOptions{becomePasswordFile: "/run/secrets/sudo"}).sshFor("web1", map[string]string{"ansible_become": "true"})
	if ssh["become"] != cty.True || ssh["become_password_file"] != cty.StringVal("/run/secrets/sudo") {
		t.Errorf("ansible_become with -become-password-file: %v", ssh)
	}
	if _, ok := (runOptions{become: true}).sshFor("web1", nil)["become_password_file"]; ok {
		t.Error("become_password_file set without the flag")
	}
	for _, vars := range []map[string]string{{"ansible_connection": "docker"}, {"ansible_connection": "local"}} {
		if _, ok := o.sshFor("web1", vars)["become_password_file"]; ok {
			t.Errorf("%v: become_password_file set off the SSH path", vars)
		}
	}
}

// -password-file gives the login password where the inventory doesn't. An
// inventory's own password, by any of the ssh plugin's names, wins, and
// never reaches the ssh block: runBatch holds it in memory instead.
func TestRunPasswordFile(t *testing.T) {
	o := runOptions{passwordFile: "/run/secrets/login"}
	if got := o.sshFor("web1", nil)["password_file"]; !got.RawEquals(cty.StringVal("/run/secrets/login")) {
		t.Errorf("-password-file: %#v", got)
	}
	if got := (runOptions{}).sshFor("web1", map[string]string{"conn3x_ssh_password_file": "/c"})["password_file"]; !got.RawEquals(cty.StringVal("/c")) {
		t.Errorf("a circuit's password_file: %#v", got)
	}
	for _, name := range []string{"ansible_password", "ansible_ssh_pass", "ansible_ssh_password"} {
		vars := map[string]string{name: "Inline-Secret"}
		if got := inventoryPassword(vars); got != "Inline-Secret" {
			t.Errorf("%s: inventoryPassword = %q", name, got)
		}
		for k, v := range o.sshFor("web1", vars) {
			if k == "password_file" || strings.Contains(v.GoString(), "Inline-Secret") {
				t.Errorf("%s: the ssh block has %s = %#v", name, k, v)
			}
		}
	}
	if got := runFlagHint("k"); !strings.Contains(got, "-password-file") {
		t.Errorf("-k hint: %q", got)
	}
}

// run gives up on a host that isn't answering after Ansible's 10 seconds,
// not the ssh block's 3 minutes (#1639). ansible_ssh_timeout beats -timeout,
// as the ssh plugin's vars beat its --timeout; under -circuits the
// circuit's own timeout, or its default, holds unless -timeout is given.
func TestRunSSHTimeout(t *testing.T) {
	for _, c := range []struct {
		name string
		o    runOptions
		vars map[string]string
		want string // "" for unset: the ssh block's own default
	}{
		{"default", runOptions{}, nil, "10s"},
		{"flag", runOptions{timeout: 30}, nil, "30s"},
		{"inventory", runOptions{}, map[string]string{"ansible_ssh_timeout": "5"}, "5s"},
		{"inventory beats flag", runOptions{timeout: 30}, map[string]string{"ansible_ssh_timeout": "5"}, "5s"},
		{"not a number", runOptions{timeout: 30}, map[string]string{"ansible_ssh_timeout": "{{ t }}"}, "30s"},
		{"zero", runOptions{}, map[string]string{"ansible_ssh_timeout": "0"}, "10s"},
		{"circuit", runOptions{circuits: "."}, map[string]string{"conn3x_ssh_timeout": "5m"}, "5m"},
		{"circuit beats flag", runOptions{circuits: ".", timeout: 30}, map[string]string{"conn3x_ssh_timeout": "5m"}, "5m"},
		{"circuit default", runOptions{circuits: "."}, nil, ""},
		{"circuit default with flag", runOptions{circuits: ".", timeout: 30}, nil, "30s"},
	} {
		got, ok := c.o.sshFor("web1", c.vars)["timeout"]
		if c.want == "" {
			if ok {
				t.Errorf("%s: timeout %v, want unset", c.name, got)
			}
		} else if !got.RawEquals(cty.StringVal(c.want)) {
			t.Errorf("%s: timeout %v, want %s", c.name, got, c.want)
		}
	}
	if err := checkRunFlags(runOptions{forks: 1, timeout: -1}); err == nil {
		t.Error("-timeout -1 accepted")
	}
	if got := runFlagHint("T"); got != "conn3x run spells Ansible's -T as -timeout." {
		t.Errorf("hint for -T: %q", got)
	}
}

// A task's host.vars leave out the login password, by every name, so no
// step can template it into a command, a file or its output.
func TestRunTaskHidesLoginPassword(t *testing.T) {
	dir := t.TempDir()
	for _, name := range loginPasswordVars {
		inv := filepath.Join(dir, name+".ini")
		task := filepath.Join(dir, name+".task.hcl")
		if err := os.WriteFile(inv, []byte("[web]\nweb1 ansible_connection=local other=seen "+name+"=Canary-Pw\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		body := "task \"t\" {\n  step \"s\" {\n    command {\n      command = \"echo ${host.vars.other} ${host.vars." + name + "}\"\n    }\n  }\n}\n"
		if err := os.WriteFile(task, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		var out, errOut bytes.Buffer
		code := runRun(context.Background(), runOptions{inventory: inv, pattern: "all", task: task, forks: 1}, &out, &errOut)
		if code == 0 || strings.Contains(out.String()+errOut.String(), "Canary-Pw") || !strings.Contains(out.String()+errOut.String(), name) {
			t.Errorf("%s: exit %d, %q, %q", name, code, out.String(), errOut.String())
		}
	}
}

// A -password-file others can read is refused before any host runs, and
// the error names the flag.
func TestRunPasswordFileChecked(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows keeps a file's readers in its ACL, which Conn3x doesn't check")
	}
	for _, flag := range []string{"-password-file", "-become-password-file"} {
		dir := t.TempDir()
		f := filepath.Join(dir, "secret.txt")
		if err := os.WriteFile(f, []byte("pw\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		opts := func(file string) runOptions {
			if flag == "-password-file" {
				return runOptions{forks: 1, passwordFile: file}
			}
			return runOptions{forks: 1, becomePasswordFile: file}
		}
		for _, mode := range []os.FileMode{0o600, 0o400} {
			if err := os.Chmod(f, mode); err != nil {
				t.Fatal(err)
			}
			if err := checkRunFlags(opts(f)); err != nil {
				t.Fatalf("%s at %04o: %v", flag, mode, err)
			}
		}
		link := filepath.Join(dir, "link")
		big := filepath.Join(dir, "big")
		if err := os.Symlink(f, link); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(big, make([]byte, 5000), 0o600); err != nil {
			t.Fatal(err)
		}
		for name, path := range map[string]string{"0644": f, "0640": f, "a symlink": link, "a directory": dir, "over 4 KB": big} {
			switch name {
			case "0644", "0640":
				if err := os.Chmod(f, map[string]os.FileMode{"0644": 0o644, "0640": 0o640}[name]); err != nil {
					t.Fatal(err)
				}
			}
			if err := checkRunFlags(opts(path)); err == nil || !strings.HasPrefix(err.Error(), flag+" "+path) {
				t.Errorf("%s, %s: %v", flag, name, err)
			}
		}
	}
}
