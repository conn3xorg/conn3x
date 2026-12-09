// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

// writeScript writes an executable shell script into a new directory.
func writeScript(t *testing.T, body string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Windows doesn't run inventory scripts")
	}
	path := filepath.Join(t.TempDir(), "inv.sh")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// The JSON an inventory script prints, read as ansible-core's script plugin
// reads it (lib/ansible/plugins/inventory/script.py): groups with hosts,
// vars and children, children nested, and _meta.hostvars, which outrank
// group vars.
func TestReadInventoryScriptMeta(t *testing.T) {
	path := writeScript(t, `[ "$1" = --list ] || exit 3
cat <<'EOF'
{
  "web": {"hosts": ["web1", "web2"], "vars": {"http_port": 80, "tier": "front"}},
  "db": ["db1"],
  "prod": {"children": ["web", "dc"]},
  "dc": {"children": ["db"]},
  "_meta": {"hostvars": {"web1": {"ansible_host": "10.0.0.1", "tier": "edge"}, "nowhere": {"x": 1}}}
}
EOF
`)
	inv, err := ReadInventoryRunningScripts(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := inv.Group("prod").Names(); !reflect.DeepEqual(got, []string{"db1", "web1", "web2"}) {
		t.Errorf("prod = %v", got)
	}
	if got := inv.Group("all").Names(); !reflect.DeepEqual(got, []string{"db1", "web1", "web2"}) {
		t.Errorf("all = %v, want no host that's only in _meta", got)
	}
	vars := inv.Group("web").Vars("web1")
	if vars["ansible_host"] != "10.0.0.1" || vars["http_port"] != "80" || vars["tier"] != "edge" {
		t.Errorf("web1 vars = %v", vars)
	}
}

// Without _meta, Ansible runs the script with --host once a host; an empty
// answer is no variables.
func TestReadInventoryScriptHostCalls(t *testing.T) {
	path := writeScript(t, `log="$(dirname "$0")/calls"
echo "$*" >> "$log"
case "$1" in
--list) echo '{"web": {"hosts": ["web1", "web2"]}, "all": {"children": ["web"]}}' ;;
--host) [ "$2" = web1 ] && echo '{"ansible_user": "deploy"}' ;;
esac
exit 0
`)
	inv, err := ReadInventoryRunningScripts(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	calls, err := os.ReadFile(filepath.Join(filepath.Dir(path), "calls"))
	if err != nil {
		t.Fatal(err)
	}
	if got := string(calls); got != "--list\n--host web1\n--host web2\n" {
		t.Errorf("calls = %q", got)
	}
	if got := inv.Group("all").Vars("web1")["ansible_user"]; got != "deploy" {
		t.Errorf("web1 ansible_user = %q", got)
	}
	if got := inv.Group("all").Vars("web2"); len(got) != 0 {
		t.Errorf("web2 vars = %v", got)
	}
}

// group_vars beside a script apply as they do beside a file.
func TestReadInventoryScriptGroupVarsDir(t *testing.T) {
	path := writeScript(t, `echo '{"web": ["web1"], "_meta": {"hostvars": {}}}'`)
	dir := filepath.Join(filepath.Dir(path), "group_vars")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "web.yml"), "app_port: 8080\n")
	inv, err := ReadInventoryRunningScripts(filepath.Dir(path), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := inv.Group("web").Vars("web1")["app_port"]; got != "8080" {
		t.Errorf("app_port = %q", got)
	}
}

func TestReadInventoryScriptErrors(t *testing.T) {
	for name, tc := range map[string]struct{ body, want string }{
		"exit":    {"echo 'no credentials for the CMDB' >&2\nexit 2\n", "inv.sh --list exited with code 2; its standard error began:\n  no credentials for the CMDB"},
		"garbage": {"echo 'hosts: [web1]'\n", "inv.sh --list: it didn't print JSON"},
		"array":   {"echo '[\"web1\"]'\n", "printed JSON, but not an object"},
		"hosts":   {`echo '{"web": {"hosts": "web1"}, "_meta": {"hostvars": {}}}'`, `group "web": hosts must be a list of host names`},
		"vars":    {`echo '{"web": {"vars": ["a"]}, "_meta": {"hostvars": {}}}'`, `group "web": vars must be an object`},
		"meta":    {`echo '{"web": ["web1"], "_meta": {}}'`, "_meta.hostvars must be an object"},
		"host": {`[ "$1" = --list ] && echo '{"web": ["web1"]}' && exit 0
echo 'secret-ish detail' >&2; exit 1`, "inv.sh --host web1 exited with code 1"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ReadInventoryRunningScripts(writeScript(t, tc.body), nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestReadInventoryScriptTimeout(t *testing.T) {
	path := writeScript(t, "sleep 5\n")
	old := scriptTimeout
	scriptTimeout = 100 * time.Millisecond
	t.Cleanup(func() { scriptTimeout = old })
	_, err := ReadInventoryRunningScripts(path, nil)
	if err == nil || !strings.Contains(err.Error(), "didn't finish in 100ms") {
		t.Errorf("err = %v", err)
	}
}

// An executable INI file still reads as INI (#1742), and ReadInventory, for
// the provider's function, never runs a script.
func TestReadInventoryScriptFallbackAndOff(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows doesn't run inventory scripts")
	}
	ini := filepath.Join(t.TempDir(), "hosts")
	if err := os.WriteFile(ini, []byte("[web]\nweb1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	inv, err := ReadInventoryRunningScripts(ini, nil)
	if err != nil || !reflect.DeepEqual(inv.Group("web").Names(), []string{"web1"}) {
		t.Errorf("executable INI: %v, %v", inv, err)
	}
	if err := os.WriteFile(ini, []byte("[web\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadInventoryRunningScripts(ini, nil); err == nil || !strings.Contains(err.Error(), "is executable but didn't start as a program") {
		t.Errorf("executable non-INI: %v", err)
	}
	ran := filepath.Join(t.TempDir(), "ran")
	path := writeScript(t, "touch "+ran+"\necho '{}'\n")
	if _, err := ReadInventory(path); err == nil || !strings.Contains(err.Error(), "only conn3x run -i and conn3x convert ansible -i run") {
		t.Errorf("ReadInventory: %v", err)
	}
	if _, err := os.Stat(ran); err == nil {
		t.Error("ReadInventory ran the script")
	}
}
