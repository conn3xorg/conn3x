// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/opentofu/opentofu/internal/configs"
)

// Each mistake on the command line is refused with exit 1, before any host
// is reached.
func TestRunRefusesBeforeAnyHost(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	inv := write("inventory.ini", "[web]\nweb1 ansible_host=127.0.0.1\n")
	badInv := write("bad.ini", "[web]\nweb1 ansible_ssh_common_args='-o ProxyCommand=\"nc %h | tee\"'\n")
	badPort := write("bad-port.ini", "[web]\nweb1 ansible_host=192.0.2.10 ansible_port=22o2\n")
	badAliasPort := write("bad-ssh-port.ini", "[web]\nweb1 ansible_host=192.0.2.10 ansible_port=22 ansible_ssh_port=70000\n")
	task := write("t.task.hcl", "task \"t\" {\n  param \"v\" {}\n  step \"s\" {\n    command {\n      command = \"true\"\n    }\n  }\n}\n")
	plan := write("p.plan.hcl", "plan \"p\" {\n  param \"v\" {}\n  run \"a\" {\n    task  = \"t.task.hcl\"\n    hosts = \"all\"\n  }\n}\n")
	noParams := write("noop.task.hcl", "task \"noop\" {\n  step \"s\" {\n    command {\n      command = \"true\"\n    }\n  }\n}\n")
	notDir := write("file", "")
	hostInv := write("single.ini", "app01 ansible_host=192.0.2.10\n")
	emptyGroup := write("empty-group.ini", "[web]\n\n[db]\ndb1 ansible_host=192.0.2.20\n")
	for want, o := range map[string]runOptions{
		"host web1: ansible_port is \"22o2\", which isn't a port from 1 to 65535":      {inventory: badPort, port: 2222, args: "true", pattern: "all"},
		"host web1: ansible_ssh_port is \"70000\", which isn't a port from 1 to 65535": {inventory: badAliasPort, args: "true", pattern: "all"},

		"it's -m iptables_rule":                                           {inventory: inv, module: "iptables", pattern: "all"},
		"it's -m block, with text in content":                             {inventory: inv, module: "blockinfile", pattern: "all"},
		"it's -m repository, which takes the repository's signing key":    {inventory: inv, module: "apt_key", pattern: "all"},
		"it's -m windows_registry_value, which sets one value under HKLM": {inventory: inv, module: "win_regedit", pattern: "all"},
		"it's -m windows_update, with -m windows_reboot for any restart":  {inventory: inv, module: "win_updates", pattern: "all"},
		"it's -m windows_scheduled_task for on-demand tasks, or a windows_scheduled_task step with a trigger block for schedules": {inventory: inv, module: "win_scheduled_task", pattern: "all"},

		"did you mean \"web\"?":              {inventory: inv, args: "uptime", pattern: "wbe"},
		"did you mean \"app01\"?":            {inventory: hostInv, args: "uptime", pattern: "app10"},
		"group \"web\" in":                   {inventory: emptyGroup, args: "uptime", pattern: "web"},
		"-i or -circuits is required":        {args: "uptime", pattern: "all"},
		"give -i or -circuits, not both":     {inventory: inv, circuits: dir, args: "uptime", pattern: "all"},
		"give -a with a command":             {inventory: inv, pattern: "all"},
		"give one of -m, -task and -plan":    {inventory: inv, module: "service", task: task, pattern: "all"},
		"-batch-size: \"0\" isn't":           {inventory: inv, args: "uptime", batchSize: "0", pattern: "all"},
		"-batch-size: item 2: \"0\" isn't":   {inventory: inv, args: "uptime", batchSize: "1,0", pattern: "all"},
		"-batch-size: item 2: \"\" isn't":    {inventory: inv, args: "uptime", batchSize: "1,,5", pattern: "all"},
		"-batch-size: \"101%\" isn't":        {inventory: inv, args: "uptime", batchSize: "101%", pattern: "all"},
		"-max-failures: \"-1\" isn't":        {inventory: inv, args: "uptime", maxFailures: "-1", pattern: "all"},
		"-max-failures: \"101%\" isn't":      {inventory: inv, args: "uptime", maxFailures: "101%", pattern: "all"},
		"plan p needs param v":               {inventory: inv, plan: plan, pattern: "all"},
		"-a: \"v\" isn't NAME=VALUE":         {inventory: inv, plan: plan, args: "v", pattern: "all"},
		"missing.plan.hcl":                   {inventory: inv, plan: filepath.Join(dir, "missing.plan.hcl"), pattern: "all"},
		"task t needs param v":               {inventory: inv, task: task, pattern: "all"},
		"-a: \"x\" isn't NAME=VALUE":         {inventory: inv, task: task, args: "x", pattern: "all"},
		"missing.task.hcl":                   {inventory: inv, task: filepath.Join(dir, "missing.task.hcl"), pattern: "all"},
		"\"nope\" isn't a module":            {inventory: inv, module: "nope", args: "x=1", pattern: "all"},
		"conn3x run, it's -m package":        {inventory: inv, module: "ansible.builtin.apt", args: "name=htop", pattern: "all"},
		"conn3x run, it's -m facts":          {inventory: inv, module: "ansible.legacy.setup", pattern: "all"},
		"-m service, with its own arguments": {inventory: inv, module: "ansible.builtin.service", args: "name=nginx", pattern: "all"},
		"-m command, with its own arguments": {inventory: inv, module: "ansible.builtin.command", args: "uptime", pattern: "all"},
		"\"example.thing.apt\" isn't":        {inventory: inv, module: "example.thing.apt", args: "name=htop", pattern: "all"},
		"did you mean \"package\"":           {inventory: inv, module: "pacakge", args: "name=htop", pattern: "all"},
		"only runs in a circuit":             {inventory: inv, module: "eos_vlan", args: "vlan_id=10", pattern: "all"},
		"isn't a number from 1 to 65535":     {inventory: "web1:ssh,", args: "true", pattern: "all"},
		"has no user to log in as":           {inventory: inv, args: "true", pattern: "all"},
		"did you mean \"name\"":              {inventory: inv, module: "package", args: "nme=htop", pattern: "all"},
		"isn't a directory":                  {circuits: notDir, args: "uptime", pattern: "all"},
		"missing.ini":                        {inventory: filepath.Join(dir, "missing.ini"), args: "uptime", pattern: "all"},
		"host web1: ansible_ssh_common_args": {inventory: badInv, args: "uptime", pattern: "all"},
		"\"db\" matches no host":             {inventory: inv, args: "uptime", pattern: "db"},

		"\"ansible.posix.sysctl\" is Ansible's name; in conn3x run, it's -m sysctl, with its own arguments":           {inventory: inv, module: "ansible.posix.sysctl", pattern: "all"},
		"\"community.general.ufw\" is Ansible's name; in conn3x run, it's -m ufw, with its own arguments":             {inventory: inv, module: "community.general.ufw", pattern: "all"},
		"\"community.general.apt\" is Ansible's name; in conn3x run, it's -m package":                                 {inventory: inv, module: "community.general.apt", pattern: "all"},
		"\"ansible.windows.win_service\" is Ansible's name; in conn3x run, it's -m windows_service":                   {inventory: inv, module: "ansible.windows.win_service", pattern: "all"},
		"\"community.mysql.mysql_user\" is Ansible's name; in conn3x run, it's -m mysql_user, with its own arguments": {inventory: inv, module: "community.mysql.mysql_user", pattern: "all"},

		"service has no argument \"colour\"; it takes enabled, masked, name or state":      {inventory: inv, module: "service", args: "colour=red", pattern: "all"},
		"-a: service has no argument \"only_if\"; it takes enabled, masked, name or state": {inventory: inv, module: "service", args: "only_if=true", pattern: "all"},
		"-a: service has no argument \"onlyif\"; it takes enabled, masked, name or state":  {inventory: inv, module: "service", args: "onlyif=true", pattern: "all"},
		"task t has no param \"zzz\"; it takes v":                                          {inventory: inv, task: task, args: "zzz=1", pattern: "all"},
		"task noop takes no params":                                                        {inventory: inv, task: noParams, args: "zzz=1", pattern: "all"},
		"plan p has no param \"zzz\"; it takes v":                                          {inventory: inv, plan: plan, args: "zzz=1", pattern: "all"},
	} {
		var out, errOut bytes.Buffer
		if code := runRun(context.Background(), o, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), want) {
			t.Errorf("%+v: exit %d, %q, want %q", o, code, errOut.String(), want)
		}
	}

	for _, pattern := range []string{"wbe:db", "al", "ungroupd"} {
		var out, errOut bytes.Buffer
		o := runOptions{inventory: inv, args: "uptime", pattern: pattern}
		if code := runRun(context.Background(), o, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "matches no host") || strings.Contains(errOut.String(), "did you mean") {
			t.Errorf("%q: exit %d, stderr %q, want a plain no-match error", pattern, code, errOut.String())
		}
	}

	var out, errOut bytes.Buffer
	o := runOptions{inventory: inv, pattern: "wbe", listHosts: true}
	if code := runRun(context.Background(), o, &out, &errOut); code != 0 || !strings.Contains(out.String(), "hosts (0)") || errOut.Len() != 0 {
		t.Errorf("list hosts: exit %d, stdout %q, stderr %q", code, out.String(), errOut.String())
	}
}

// A host that fails gets its own line, and the run exits 2. One that
// can't be connected to, here for want of its known_hosts file, is
// unreachable, as Ansible says, and the run exits 4, as ansible does,
// even with a failed host beside it (#1639).
func TestRunReportsAFailedHost(t *testing.T) {
	inv := filepath.Join(t.TempDir(), "inventory.ini")
	if err := os.WriteFile(inv, []byte("web1 ansible_host=127.0.0.1 ansible_port=1 conn3x_ssh_become=true\nlocal ansible_connection=local\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		pattern, status string
		code            int
	}{
		{"web1", "unreachable", 4},
		{"local", "failed", 2},
		{"all", "unreachable", 4},
	} {
		for _, asJSON := range []bool{false, true} {
			var out, errOut bytes.Buffer
			o := runOptions{inventory: inv, args: "false", pattern: c.pattern, forks: 1, json: asJSON, user: "u", knownHosts: filepath.Join(t.TempDir(), "known_hosts")}
			if code := runRun(context.Background(), o, &out, &errOut); code != c.code {
				t.Fatalf("%s, json %v: exit %d, out %q, err %q", c.pattern, asJSON, code, out.String(), errOut.String())
			}
			first, _, _ := strings.Cut(out.String(), "\n")
			if !asJSON {
				if !strings.Contains(first, " | "+c.status+": ") {
					t.Errorf("%s: out %q", c.pattern, out.String())
				}
				continue
			}
			var line map[string]any
			if err := json.Unmarshal([]byte(first), &line); err != nil || line["status"] != c.status || line["error"] == "" {
				t.Errorf("%s: json line %q: %v", c.pattern, first, err)
			}
		}
	}
}

// A mistake in any run stops a plan before its first run starts.
func TestRunPlanRefusesBeforeAnyRun(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	inv := write("inventory.ini", "web1 ansible_host=127.0.0.1\n")
	write("t.task.hcl", "task \"t\" {\n  param \"v\" {}\n  step \"s\" {\n    command {\n      command = \"true\"\n    }\n  }\n}\n")
	ok := "  run \"a\" {\n    task   = \"t.task.hcl\"\n    hosts  = \"all\"\n    params = { v = \"1\" }\n  }\n"
	for want, run := range map[string]string{
		"run b: hosts:":                       "  run \"b\" {\n    task  = \"t.task.hcl\"\n    hosts = nope.x\n  }\n",
		"run b: hosts must be a host pattern": "  run \"b\" {\n    task  = \"t.task.hcl\"\n    hosts = run.a\n  }\n",
		"run b: params:":                      "  run \"b\" {\n    task   = \"t.task.hcl\"\n    hosts  = \"all\"\n    params = nope.x\n  }\n",
		"run b: params must be an object":     "  run \"b\" {\n    task   = \"t.task.hcl\"\n    hosts  = \"all\"\n    params = \"v=1\"\n  }\n",
		"run b: task t needs param v":         "  run \"b\" {\n    task  = \"t.task.hcl\"\n    hosts = \"all\"\n  }\n",
	} {
		plan := write("p.plan.hcl", "plan \"p\" {\n"+ok+run+"}\n")
		var out, errOut bytes.Buffer
		if code := runRun(context.Background(), runOptions{inventory: inv, plan: plan, pattern: "all"}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), want) || out.Len() != 0 {
			t.Errorf("%s: exit %d, out %q, err %q", want, code, out.String(), errOut.String())
		}
	}
	for want, body := range map[string]string{
		"must hold one plan block, not 2":     "plan \"p\" {\n" + ok + "}\nplan \"q\" {\n" + ok + "}\n",
		"run a: task must be the task file's": "plan \"p\" {\n  run \"a\" {\n    task  = 1 + nope\n    hosts = \"all\"\n  }\n}\n",
		"Unclosed configuration block":        "plan \"p\" {\n",
		"Unsupported argument":                "colour = \"red\"\n",
		"An argument named \"colour\"":        "plan \"p\" {\n  colour = \"red\"\n" + ok + "}\n",
		"Variables not allowed":               "plan \"p\" {\n  param \"v\" {\n    default = nope.x\n  }\n" + ok + "}\n",
		"An argument named \"size\"":          "plan \"p\" {\n  run \"a\" {\n    task   = \"t.task.hcl\"\n    hosts  = \"all\"\n    size   = 1\n  }\n}\n",
	} {
		if _, err := loadPlan(write("p.plan.hcl", body)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
}

// A run with a failed host stops the plan: the runs after it are skipped,
// and say so, and the plan exits 2.
func TestRunPlanStopsAtAFailedRun(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	inv := write("inventory.ini", "web1 ansible_connection=local\n")
	write("t.task.hcl", "task \"t\" {\n  step \"s\" {\n    command {\n      command = \"false\"\n    }\n  }\n}\n")
	plan := write("p.plan.hcl", "plan \"p\" {\n  run \"a\" {\n    task  = \"t.task.hcl\"\n    hosts = \"all\"\n  }\n  run \"b\" {\n    task  = \"t.task.hcl\"\n    hosts = \"all\"\n  }\n}\n")
	var out, errOut bytes.Buffer
	if code := runRun(context.Background(), runOptions{inventory: inv, plan: plan, pattern: "all", json: true, forks: 1, user: "u"}, &out, &errOut); code != 2 {
		t.Fatalf("exit %d, out %q, err %q", code, out.String(), errOut.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	var first, last map[string]any
	if len(lines) != 2 || json.Unmarshal([]byte(lines[0]), &first) != nil || json.Unmarshal([]byte(lines[1]), &last) != nil {
		t.Fatalf("out %q", out.String())
	}
	if first["run"] != "a" || first["status"] != "failed" || last["run"] != "b" || last["status"] != "skipped" {
		t.Errorf("lines %v, %v", first, last)
	}
}

// The circuit-only EOS modules are never suggested, by name or for an
// ansible.builtin. name, since conn3x run would refuse them right after.
func TestRunSuggestsNoCircuitOnlyModule(t *testing.T) {
	inv := filepath.Join(t.TempDir(), "inventory.ini")
	if err := os.WriteFile(inv, []byte("web1 ansible_host=127.0.0.1 ansible_user=u\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for module, want := range map[string]string{
		"eos_vlna":                 `"eos_vlna" isn't a module conn3x run can run; -m takes the step modules`,
		"ansible.builtin.eos_vlan": `"ansible.builtin.eos_vlan" isn't a module conn3x run can run; -m takes the step modules`,
		"servce":                   `did you mean "service"?`,
	} {
		var out, errOut bytes.Buffer
		o := runOptions{inventory: inv, module: module, args: "name=x", pattern: "all"}
		if code := runRun(context.Background(), o, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), want) {
			t.Errorf("-m %s: exit %d, %q, want %q", module, code, errOut.String(), want)
		}
	}
	for _, name := range runnableModules() {
		if typ := configs.Conn3xStepModules()[name]; strings.HasPrefix(typ, "conn3x_eos_") {
			t.Errorf("%s (%s) is circuit-only but offered as a suggestion", name, typ)
		}
	}
}

// An ansible flag that conn3x run spells differently gets a hint naming
// conn3x run's flag; an unknown flag gets none.
func TestRunFlagHint(t *testing.T) {
	for name, want := range map[string]string{
		"b":                "conn3x run spells Ansible's -b as -become.",
		"C":                "conn3x run spells Ansible's -C as -check.",
		"f":                "conn3x run spells Ansible's -f as -forks.",
		"u":                "conn3x run spells Ansible's -u as -user.",
		"c":                "conn3x run spells Ansible's -c as -connection.",
		"connection":       "conn3x run spells Ansible's --connection as -connection.",
		"private-key":      "conn3x run spells Ansible's --private-key as -private-key-file.",
		"key-file":         "conn3x run spells Ansible's --key-file as -private-key-file.",
		"become-pass-file": "conn3x run spells Ansible's --become-pass-file as -become-password-file.",
		"K":                "conn3x run has no -K: it reads the become password from a file, with -become-password-file.",
		"ask-become-pass":  "conn3x run has no --ask-become-pass: it reads the become password from a file, with -become-password-file.",
		"l":                "conn3x run has no -l: narrow the pattern itself, such as 'web:&eu'.",
		"limit":            "conn3x run has no --limit: narrow the pattern itself, such as 'web:&eu'.",
		"o":                "conn3x run has no -o, Ansible's one-line output: -json prints one JSON object per host, each on one line.",
		"one-line":         "conn3x run has no --one-line, Ansible's one-line output: -json prints one JSON object per host, each on one line.",
		"t":                "conn3x run has no -t, which saves Ansible's output to a file per host: -json prints one JSON object per host; redirect it to a file to keep it.",
		"tree":             "conn3x run has no --tree, which saves Ansible's output to a file per host: -json prints one JSON object per host; redirect it to a file to keep it.",
		"B":                "conn3x run has no -B, Ansible's background (async) mode: it waits for every host; -task-timeout fails a host that runs too long.",
		"background":       "conn3x run has no --background, Ansible's background (async) mode: it waits for every host; -task-timeout fails a host that runs too long.",
		"P":                "conn3x run has no -P, Ansible's poll interval for background tasks: it waits for every host; -task-timeout fails a host that runs too long.",
		"poll":             "conn3x run has no --poll, Ansible's poll interval for background tasks: it waits for every host; -task-timeout fails a host that runs too long.",
		"z":                "",
	} {
		if got := runFlagHint(name); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}

// -forks below 1 and a -port outside 1-65535 are refused before any host
// runs; -port 0 is -port not given.
func TestRunFlagChecks(t *testing.T) {
	for _, c := range []struct {
		forks, port int
		want        string
	}{
		{0, 0, "-forks must be at least 1"},
		{-3, 22, "-forks must be at least 1"},
		{10, -1, "-port must be between 1 and 65535"},
		{10, 65536, "-port must be between 1 and 65535"},
		{10, 0, ""},
		{10, 22, ""},
		{1, 65535, ""},
	} {
		err := checkRunFlags(runOptions{forks: c.forks, port: c.port})
		got := ""
		if err != nil {
			got = err.Error()
		}
		if got != c.want {
			t.Errorf("forks %d, port %d: %q, want %q", c.forks, c.port, got, c.want)
		}
	}
}

// localhost, 127.0.0.1 and ::1, matching no host, run on a made-up local
// host, as ansible's implicit localhost does; it stays out of all, and an
// inventory that names localhost itself is used as written (#1747).
func TestRunImplicitLocalhost(t *testing.T) {
	dir := t.TempDir()
	inv := filepath.Join(dir, "inventory.ini")
	if err := os.WriteFile(inv, []byte("[web]\nweb1 ansible_host=192.0.2.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"localhost", "127.0.0.1", "::1"} {
		var out, errOut bytes.Buffer
		o := runOptions{inventory: inv, args: "echo hi", pattern: name, forks: 1}
		if code := runRun(context.Background(), o, &out, &errOut); code != 0 || out.String() != name+" | changed\n  hi\n" {
			t.Errorf("%s: exit %d, %q, %q", name, code, out.String(), errOut.String())
		}
	}
	list := func(pattern, file string) string {
		var out, errOut bytes.Buffer
		runRun(context.Background(), runOptions{inventory: file, pattern: pattern, listHosts: true, json: true, forks: 1}, &out, &errOut)
		return strings.TrimSpace(out.String())
	}
	if got := list("all", inv); got != `["web1"]` {
		t.Errorf("all = %s", got)
	}
	var out, errOut bytes.Buffer
	if code := runRun(context.Background(), runOptions{inventory: inv, args: "true", pattern: "localhost", become: true, forks: 1}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "can't become root") {
		t.Errorf("-become: exit %d, %q", code, errOut.String())
	}
	// Named in the inventory, with an address: as written, over SSH.
	named := filepath.Join(dir, "named.ini")
	if err := os.WriteFile(named, []byte("localhost ansible_host=192.0.2.9\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := list("localhost", named); got != `["localhost"]` {
		t.Errorf("named localhost = %s", got)
	}
	out.Reset()
	errOut.Reset()
	o := runOptions{inventory: named, args: "true", pattern: "localhost", user: "u", timeout: 1, forks: 1, knownHosts: filepath.Join(dir, "known_hosts")}
	if code := runRun(context.Background(), o, &out, &errOut); code != 4 || !strings.HasPrefix(out.String(), "localhost | unreachable") {
		t.Errorf("named localhost should go over SSH: exit %d, %q", code, out.String())
	}
}

// -task-timeout fails a host whose command runs too long, after about that
// long, as ansible --task-timeout does, and ends the command's children
// too, so a shell's sleep can't hold the run open (#1750).
func TestRunTaskTimeout(t *testing.T) {
	dir := t.TempDir()
	inv := filepath.Join(dir, "inventory.ini")
	if err := os.WriteFile(inv, []byte("lh ansible_connection=local\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, "ran-on")
	var out, errOut bytes.Buffer
	o := runOptions{inventory: inv, pattern: "lh", args: "sleep 10; touch " + marker, taskTimeout: 1, forks: 1}
	start := time.Now()
	if code := runRun(context.Background(), o, &out, &errOut); code != 2 || out.String() != "lh | failed: timed out after 1 second\n" {
		t.Fatalf("exit %d, %q, %q", code, out.String(), errOut.String())
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("took %s, want about 1s", took)
	}
	if err := checkRunFlags(runOptions{forks: 1, taskTimeout: -1}); err == nil {
		t.Error("-task-timeout -1 accepted")
	}
}

// -m command's free-form -a is read as Ansible reads it: only its own command
// options come out of the text, creates and removes become the step's guards,
// and everything else stays in the command as typed (#1749).
func TestCommandFreeformKeepsTheCommandAsTyped(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		raw     string
		command string
		creates string
		removes string
	}{
		{
			name:    "user= is the command's text, not the step's",
			raw:     "echo user=root",
			command: "echo user=root",
		},
		{
			name:    "unless= is the command's text",
			raw:     "echo unless=true",
			command: "echo unless=true",
		},
		{
			name:    "command= is the command's text in the mixed form",
			raw:     "echo command=x",
			command: "echo command=x",
		},
		{
			name:    "creates= becomes the step's guard",
			raw:     "creates=/var/run/up echo $HOME",
			command: "echo $HOME",
			creates: "/var/run/up",
		},
		{
			name:    "removes= becomes the step's guard",
			raw:     "removes=/var/run/up touch /tmp/x",
			command: "touch /tmp/x",
			removes: "/var/run/up",
		},
		{
			name:    "a single-quoted creates= path loses its quotes",
			raw:     "creates='/var/run/my app/up' echo $HOME",
			command: "echo $HOME",
			creates: "/var/run/my app/up",
		},
		{
			name:    "a double-quoted removes= path loses its quotes",
			raw:     `removes="/var/run/my app/up" touch /tmp/x`,
			command: "touch /tmp/x",
			removes: "/var/run/my app/up",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args, err := commandFreeform(ctx, "conn3x_command", tc.raw)
			if err != nil {
				t.Fatalf("commandFreeform(%q): %s", tc.raw, err)
			}
			if got := args["command"].AsString(); got != tc.command {
				t.Errorf("command = %q, want %q", got, tc.command)
			}
			for name, want := range map[string]string{"creates": tc.creates, "removes": tc.removes} {
				v, ok := args[name]
				if want == "" {
					if ok {
						t.Errorf("%s = %q, want it unset", name, v.AsString())
					}
					continue
				}
				if !ok || v.AsString() != want {
					t.Errorf("%s = %v, want %q", name, v, want)
				}
			}
			for _, name := range []string{"user", "unless"} {
				if _, ok := args[name]; ok {
					t.Errorf("%s was lifted out of the command", name)
				}
			}
		})
	}
}

// Ansible's options the step has no use for are refused by name, so a word
// never quietly changes what runs (#1749).
func TestCommandFreeformRefusesAnsibleOnlyOptions(t *testing.T) {
	for _, raw := range []string{"chdir=/tmp pwd", "stdin=x cat", "executable=/bin/sh ls", "warn=false ls"} {
		_, err := commandFreeform(context.Background(), "conn3x_command", raw)
		if err == nil {
			t.Errorf("commandFreeform(%q) ran without refusing the option", raw)
			continue
		}
		option := strings.SplitN(raw, "=", 2)[0]
		if !strings.Contains(err.Error(), "-m command has no") || !strings.Contains(err.Error(), option) {
			t.Errorf("commandFreeform(%q) = %q, want a refusal naming %q", raw, err, option)
		}
	}
}

// Every word NAME=VALUE is -m command's arguments, as before; anything else is
// the command itself (#1749).
func TestAllNameValue(t *testing.T) {
	for raw, want := range map[string]bool{
		"command=uptime creates=/var/run/up": true,
		"creates=/var/run/up":                true,
		"echo hi":                            false,
		"echo user=bob":                      false,
		"":                                   false,
	} {
		if got := allNameValue(raw); got != want {
			t.Errorf("allNameValue(%q) = %v, want %v", raw, got, want)
		}
	}
}
