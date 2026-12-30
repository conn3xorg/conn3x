// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	shellwords "github.com/mattn/go-shellwords"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/convert"
	"gopkg.in/yaml.v3"

	"github.com/opentofu/opentofu/internal/command"
	"github.com/opentofu/opentofu/internal/configs"
	"github.com/opentofu/opentofu/internal/configs/configschema"
	"github.com/opentofu/opentofu/internal/conn3x/convert/ansible"
	"github.com/opentofu/opentofu/internal/conn3x/hostpattern"
	"github.com/opentofu/opentofu/internal/conn3x/provider"
	"github.com/opentofu/opentofu/internal/conn3x/termsafe"
	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
	"github.com/opentofu/opentofu/internal/didyoumean"
)

type runOptions struct {
	inventory, circuits, module, task, plan, args, user, connection, keyFile, knownHosts, batchSize string
	becomePasswordFile, becomeUser, maxFailures, passwordFile                                       string
	port, forks, timeout, taskTimeout                                                               int
	become, check, json, listHosts                                                                  bool
	pattern                                                                                         string
	factFilter                                                                                      []string                  // -m facts -a 'filter=...'
	tmpl                                                                                            map[string][]templatePart // -a's {{ name }}s, by argument
	vaultPasswordFile                                                                               string
	extraVars                                                                                       []string // -e, in order
	vaultIDs                                                                                        []string // -vault-id, in order
}

func runCommand() command.Command {
	var o runOptions
	c := command.Command{
		Name:  "run",
		Short: "Run a command or a module on hosts, without a circuit",
		Long: `Runs one command, or one module with its arguments, on every host a pattern matches, the way ansible runs one with -a or -m. Nothing is written to state.

  conn3x run -i inventory.ini 'web*:!web3' -a 'systemctl status nginx'
  conn3x run -i inventory.ini webservers -m service -a 'name=nginx state=started enabled=true' -become
  conn3x run -i inventory.ini all -m package -a 'name=htop' -check
  conn3x run -circuits . web -a uptime

Hosts come from an Ansible inventory in INI, YAML or JSON, with ansible_host, ansible_port, ansible_user and ansible_ssh_private_key_file, or the older ansible_ssh_host, ansible_ssh_port, ansible_ssh_user and ansible_private_key_file, and the group_vars and host_vars beside it. An executable file is run as an Ansible inventory script, with --list, and the JSON it prints read as Ansible reads it, on Linux and macOS but not Windows. Inventory SSH ports must be whole numbers from 1 to 65535. Conn3x prints a warning for unknown YAML group keys. An INI host pattern ending in a colon is invalid. For an IPv6 address ending in ::, give a bracketed address and port, such as [2001:db8::]:2222. As with ansible -i, -i also takes a comma-separated list of hosts instead of a file, such as -i web1,web2, or -i web1, for one host, where web1:2222 or [2001:db8::1]:2222 also gives the port; -user, -port, -connection and -private-key-file then give the rest of the connection. Or, with -circuits DIR, from the circuits in DIR's .tf, .tofu and .circuit.hcl files: each circuit is a group named after it, and its hosts keep its ssh settings and their own host objects', written out in full. The pattern is -limit's: names and globs split by "," or ":", "!" to leave out, "&" to narrow, "~" for a regular expression, and it matches group names as well as host names, except a "=" term, which is one host by its exact name. -list-hosts prints the hosts it matches, as ansible --list-hosts does, and connects to none of them. If a plain name matches no host, a run says so when it's an empty group, and otherwise suggests a nearby inventory group or host when one is available.

Conn3x reports YAML syntax errors in extensionless inventories whose opening syntax identifies YAML.

-m facts reads each host's facts, the ones a conn3x_host data source reads, as ansible -m setup does, and prints them on one line per host; -a 'filter=os_*,arch' keeps the ones matching those globs. -a without -m runs a command through the host's shell. With -m, it's a module a step can use, and -a holds its arguments as NAME=VALUE, quoted as a shell would. -m command is the exception: it takes the whole of -a as the command, as
leaving -m out does, unless every word is NAME=VALUE, as in -a 'command=uptime creates=/var/run/up'.
-m file takes src=PATH too, a text file on this machine to send as the content, as Ansible's copy does. A module does what it does in a step: on a host that's already in line it changes nothing and says ok. -check stops before changing anything. When a module from a supported Ansible collection has a Conn3x equivalent, -m points you to it.

-task runs a task file instead: named steps, in order, on each host, stopping a host at its first failure. -a then holds the task's params as NAME=VALUE.

  task "deploy" {
    param "version" {}
    step "pkg" {
      package { name = "myapp-${param.version}" }
    }
    step "start" {
      service {
        name  = "myapp"
        state = "started"
      }
    }
  }

A step's arguments can use param.NAME, host.name and host.vars, the inventory's variables for the host.

-plan runs a plan file: task runs in order, each on its own hosts, as a Bolt plan does. A run where any host fails stops the plan. PATTERN narrows every run's hosts; give all for none. A run's params can read what earlier runs did, as run.NAME.HOST.STEP.stdout, stderr and status; trimspace() takes the newline off.

  plan "release" {
    param "version" {}
    run "migrate" {
      task   = "migrate.task.hcl"
      hosts  = "db[0]"
      params = { version = param.version }
    }
    run "deploy" {
      task   = "deploy.task.hcl"
      hosts  = "web"
      params = { version = param.version }
    }
  }

Each host is checked against known_hosts, as a plan checks it. Exits 0 when every host succeeded, 2 when any failed, 4 when any couldn't be connected to or logged in to, which it reports as unreachable, as ansible does, and 1 on errors before any host ran.`,
	}
	c.CommandLine.PositionalArg(&o.pattern, "PATTERN", true)
	c.UsageOverride.Usage = "conn3x [global options] run -i <INVENTORY> [options] <PATTERN> -a <COMMAND>\n       conn3x [global options] run -i <INVENTORY> [options] <PATTERN> -m <MODULE> -a <NAME=VALUE ...>\n       conn3x [global options] run -i <INVENTORY> [options] <PATTERN> -task <FILE> [-a <NAME=VALUE ...>]\n       conn3x [global options] run -i <INVENTORY> [options] <PATTERN> -plan <FILE> [-a <NAME=VALUE ...>]\n       conn3x [global options] run -circuits <DIR> [options] <PATTERN> ..."
	c.CommandLine.StringVar(&o.inventory, "i", "", "Inventory file (INI, YAML or JSON) or executable inventory script, or a directory of them, to take hosts from, or a comma-separated list of hosts, such as web1,web2, web1:2222, or web1, for one.")
	c.CommandLine.StringVar(&o.inventory, "inventory", "", "Same as -i.")
	c.CommandLine.StringVar(&o.circuits, "circuits", "", "Directory whose circuits to take hosts from, instead of an inventory: each circuit is a group of its hosts, with its ssh settings.")
	c.CommandLine.StringVar(&o.module, "m", "", "Module to run, such as service or package. Without it, -a is a command.")
	c.CommandLine.StringVar(&o.task, "task", "", "Task file to run: named steps, in order, on each host.")
	c.CommandLine.StringVar(&o.plan, "plan", "", "Plan file to run: tasks, in order, each on its own hosts.")
	c.CommandLine.StringVar(&o.args, "a", "", "The command, or the module's arguments as NAME=VALUE.")
	c.CommandLine.StringVar(&o.user, "user", "", "User to log in as, where the inventory doesn't set ansible_user.")
	c.CommandLine.StringVar(&o.connection, "connection", "", "How to reach a host, where the inventory doesn't set ansible_connection: ssh, local, docker or podman.")
	c.CommandLine.IntVar(&o.port, "port", 0, "SSH port, where the inventory doesn't set ansible_port. Defaults to 22.")
	c.CommandLine.IntVar(&o.taskTimeout, "task-timeout", 0, "Seconds a host's command, module or task may run before that host fails, as ansible --task-timeout. 0, the default, means no limit.")
	c.CommandLine.IntVar(&o.timeout, "timeout", 0, "Seconds to keep trying a host that isn't answering, where the inventory doesn't set ansible_ssh_timeout. Defaults to 10, or with -circuits to the circuit's own timeout.")
	c.CommandLine.StringVar(&o.keyFile, "private-key-file", "", "Private key to log in with, where the inventory doesn't set one. Defaults to the SSH agent.")
	c.CommandLine.StringVar(&o.knownHosts, "known-hosts-file", "", "known_hosts file to check hosts against. Defaults to ~/.ssh/known_hosts.")
	c.CommandLine.StringVar(&o.passwordFile, "password-file", "", "File holding the login password, where the inventory doesn't set ansible_password. Keys are tried first; it is read only if a host still asks for a password.")
	c.CommandLine.BoolVar(&o.become, "become", false, "Run as root through sudo, or doas or su where the inventory's ansible_become_method says so.")
	c.CommandLine.StringVar(&o.becomeUser, "become-user", "", "Run -a's command, or -m command, pip or gem, as this user, where the inventory doesn't set ansible_become_user. A user in -a beats it. Implies -become. Not with other modules, -task or -plan.")
	c.CommandLine.StringVar(&o.becomePasswordFile, "become-password-file", "", "File holding the become password, for -become or an inventory's ansible_become: sudo's or doas's, which is the login user's, or root's for su. It must be yours alone and not a symlink: chmod 600 it.")
	c.CommandLine.StringArrayVar(&o.extraVars, "e", nil, "A variable for every host, above what the inventory sets, as NAME=VALUE, @FILE of YAML or JSON, or a JSON object. Repeat it for more; a later one wins.")
	c.CommandLine.StringArrayVar(&o.extraVars, "extra-vars", nil, "Same as -e.")
	c.CommandLine.StringVar(&o.vaultPasswordFile, "vault-password-file", "", "File holding the Ansible Vault password, to decrypt the inventory's encrypted vars files and !vault values. Defaults to $ANSIBLE_VAULT_PASSWORD_FILE.")
	c.CommandLine.StringArrayVar(&o.vaultIDs, "vault-id", nil, "A vault password as LABEL@FILE, or FILE, as ansible's --vault-id. Repeat it for vaults encrypted with different passwords; each is tried in turn, after $ANSIBLE_VAULT_IDENTITY_LIST and before -vault-password-file.")
	c.CommandLine.BoolVar(&o.check, "check", false, "Say what would change, and change nothing.")
	c.CommandLine.BoolVar(&o.json, "json", false, "Print one JSON object per host instead of lines for people.")
	c.CommandLine.BoolVar(&o.listHosts, "list-hosts", false, "Print the hosts the pattern matches, or with -plan each run's hosts, and run nothing. With -json, a JSON array of names.")
	c.CommandLine.IntVar(&o.forks, "forks", 10, "How many hosts to run on at once.")
	c.CommandLine.StringVar(&o.batchSize, "batch-size", "", "Run on this many hosts at a time, or a percentage of the hosts the pattern matches, such as 20%, starting the next batch only once a batch is done. A comma list, such as 1,5,50%, gives each batch's size in turn, and the last repeats.")
	c.CommandLine.StringVar(&o.maxFailures, "max-failures", "", "With -batch-size, how many hosts may fail before no more batches start, or a percentage of the batch running, such as 20%, counting the hosts failed in batches before it. A batch whose every host fails stops the run either way.")
	c.Run = func(command.Meta) int {
		if err := checkRunFlags(o); err != nil {
			fmt.Fprintln(os.Stderr, "Error: "+err.Error())
			return 1
		}
		return runRun(context.Background(), o, stdout, os.Stderr)
	}
	c.GroupID = command.OtherCommandGroup.ID
	return c
}

// ansibleRunFlags are ansible's ad-hoc flags (ansible-core 2.22,
// cli/arguments/option_helpers.py) that conn3x run has a flag for, keyed
// without their dashes, as the flag package reports them.
var ansibleRunFlags = map[string]string{
	"b":                        "-become",
	"C":                        "-check",
	"f":                        "-forks",
	"u":                        "-user",
	"c":                        "-connection",
	"connection":               "-connection",
	"T":                        "-timeout",
	"private-key":              "-private-key-file",
	"key-file":                 "-private-key-file",
	"become-pass-file":         "-become-password-file",
	"conn-pass-file":           "-password-file",
	"connection-password-file": "-password-file",
	"vault-pass-file":          "-vault-password-file",
}

// runFlagHint says which conn3x run flag does the job of an ansible flag
// it doesn't define, or "" for a flag it knows nothing about.
func runFlagHint(name string) string {
	dashes := "--"
	if len(name) == 1 {
		dashes = "-"
	}
	switch name {
	case "J", "ask-vault-pass", "ask-vault-password":
		return fmt.Sprintf("conn3x run has no %s%s: it reads the vault password from a file, with -vault-password-file.", dashes, name)
	case "k", "ask-pass":
		return fmt.Sprintf("conn3x run has no %s%s: it reads the login password from a file, with -password-file, or from the inventory's ansible_password.", dashes, name)
	case "K", "ask-become-pass":
		return fmt.Sprintf("conn3x run has no %s%s: it reads the become password from a file, with -become-password-file.", dashes, name)
	case "l", "limit":
		return fmt.Sprintf("conn3x run has no %s%s: narrow the pattern itself, such as 'web:&eu'.", dashes, name)
	case "o", "one-line":
		return fmt.Sprintf("conn3x run has no %s%s, Ansible's one-line output: -json prints one JSON object per host, each on one line.", dashes, name)
	case "t", "tree":
		return fmt.Sprintf("conn3x run has no %s%s, which saves Ansible's output to a file per host: -json prints one JSON object per host; redirect it to a file to keep it.", dashes, name)
	case "B", "background":
		return fmt.Sprintf("conn3x run has no %s%s, Ansible's background (async) mode: it waits for every host; -task-timeout fails a host that runs too long.", dashes, name)
	case "P", "poll":
		return fmt.Sprintf("conn3x run has no %s%s, Ansible's poll interval for background tasks: it waits for every host; -task-timeout fails a host that runs too long.", dashes, name)
	}
	if flag, ok := ansibleRunFlags[name]; ok {
		return fmt.Sprintf("conn3x run spells Ansible's %s%s as %s.", dashes, name, flag)
	}
	return ""
}

// checkRunFlags refuses a -forks or -port that can't work before any host
// runs, as ansible refuses --forks below 1. It runs where the flag defaults
// have been applied, so -port 0 means -port wasn't given.
func checkRunFlags(o runOptions) error {
	for _, f := range [][2]string{{"-password-file", o.passwordFile}, {"-become-password-file", o.becomePasswordFile}} {
		if f[1] != "" {
			if err := provider.CheckSecretFile(f[0], f[1]); err != nil {
				return err
			}
		}
	}
	if o.forks < 1 {
		return errors.New("-forks must be at least 1")
	}
	if o.port < 0 || o.port > 65535 {
		return errors.New("-port must be between 1 and 65535")
	}
	if o.timeout < 0 {
		return errors.New("-timeout must be at least 1 second")
	}
	if o.taskTimeout < 0 {
		return errors.New("-task-timeout must be 0, for no limit, or more")
	}
	if o.becomeUser != "" && !o.takesBecomeUser() {
		return fmt.Errorf("-become-user runs -a's command, or -m %s, as another user; it doesn't apply to other modules, -task or -plan", strings.Join(becomeUserModules, ", "))
	}
	return nil
}

type runHost struct {
	name    string
	ssh     map[string]cty.Value
	status  string // ok, changed, would change, failed, unreachable, skipped
	message string
	result  provider.RunResult
	vars    map[string]string
	// password is the inventory's login password, read from the same vars
	// as ssh; runBatch gives it to the host's dials, in memory only.
	password string
	steps    []taskResult // with -task
	facts    []fact       // with -m facts
}

func runRun(ctx context.Context, o runOptions, stdout, stderr io.Writer) int {
	fail := func(format string, a ...any) int {
		fmt.Fprintln(stderr, termsafe.Escape(fmt.Sprintf("Error: "+format, a...)))
		return 1
	}
	switch {
	case o.inventory == "" && o.circuits == "":
		return fail("-i or -circuits is required: conn3x run takes its hosts from an inventory, as in: conn3x run -i inventory.ini all -a uptime, or from the circuits in a directory, as in: conn3x run -circuits . web -a uptime")
	case o.inventory != "" && o.circuits != "":
		return fail("give -i or -circuits, not both")
	}
	if !o.listHosts && o.args == "" && o.module == "" && o.task == "" && o.plan == "" {
		return fail("give -a with a command, -m with a module, -task with a task file, or -plan with a plan file")
	}
	if n := len(slices.DeleteFunc([]string{o.module, o.task, o.plan}, func(s string) bool { return s == "" })); n > 1 {
		return fail("give one of -m, -task and -plan")
	}
	if o.batchSize != "" {
		if _, err := configs.ParseConn3xBatchSizes(o.batchSize); err != nil {
			return fail("-batch-size: %s", err)
		}
	}
	if o.maxFailures != "" {
		if _, _, err := configs.ParseConn3xMaxFailures(o.maxFailures); err != nil {
			return fail("-max-failures: %s", err)
		}
	}
	pattern, err := hostpattern.Parse(o.pattern)
	if err != nil {
		return fail("%s", err)
	}
	var (
		typ    string
		args   map[string]cty.Value
		task   *runTask
		plan   *taskPlan
		params cty.Value
	)
	if o.plan != "" {
		if plan, err = loadPlan(o.plan); err != nil {
			return fail("%s", err)
		}
		given, err := taskParams(o.args)
		if err != nil {
			return fail("%s", err)
		}
		if params, err = paramValues("plan "+plan.name, plan.params, given); err != nil {
			return fail("%s", err)
		}
	} else if o.task != "" {
		if task, err = loadTask(o.task); err != nil {
			return fail("%s", err)
		}
		given, err := taskParams(o.args)
		if err != nil {
			return fail("%s", err)
		}
		if params, err = paramValues("task "+task.name, task.params, given); err != nil {
			return fail("%s", err)
		}
	} else if o.module == factsModule {
		typ = factsModule
		if o.factFilter, err = factFilter(o.args); err != nil {
			return fail("%s", err)
		}
	} else {
		module := o.module
		if module == "" {
			module = "command"
		}
		var ok bool
		typ, ok = configs.Conn3xStepModules()[module]
		if !ok {
			if hint, ok := ansibleModuleHints[module]; ok {
				return fail("%q is Ansible's name; in conn3x run, %s", module, hint)
			}
			// Suggest a Conn3x module for a full Ansible name. Its
			// arguments may differ (see ansibleModuleHints).
			if short, ok := ansibleShortName(module); ok {
				if hint, ok := ansibleModuleHints[short]; ok {
					return fail("%q is Ansible's name; in conn3x run, %s", module, hint)
				}
				if slices.Contains(runnableModules(), short) {
					return fail("%q is Ansible's name; in conn3x run, it's -m %s, with its own arguments", module, short)
				}
			}
			if suggestion := didyoumean.NameSuggestion(module, runnableModules()); suggestion != "" {
				return fail("%q isn't a module conn3x run can run; did you mean %q?", module, suggestion)
			}
			return fail("%q isn't a module conn3x run can run; -m takes the step modules listed under Modules at https://docs.conn3x.org", module)
		}
		if strings.HasPrefix(typ, "conn3x_eos_") {
			return fail("%q only runs in a circuit, which commits a switch's EOS steps together", module)
		}
		switch {
		case o.module == "":
			// -a is the command, as typed.
			if args, err = runArgs(ctx, module, typ, o.args, true); err != nil {
				return fail("%s", err)
			}
		case module == "command" && !allNameValue(o.args):
			// -m command's -a is the command too, unless every word is
			// NAME=VALUE, which is how Ansible reads it (#1749).
			if args, err = commandFreeform(ctx, typ, o.args); err != nil {
				return fail("%s", err)
			}
		default:
			if args, err = runArgs(ctx, module, typ, o.args, false); err != nil {
				return fail("%s", err)
			}
		}
		if typ, args, err = serviceAction(module, typ, args); err != nil {
			return fail("%s", err)
		}
		if o.tmpl, err = templatedArgs(args); err != nil {
			return fail("%s", err)
		}
	}

	var inv *ansible.Inventory
	source := o.inventory
	if o.circuits != "" {
		if err := circuitsDirExists(o.circuits); err != nil {
			return fail("%s", err)
		}
		inv, err = circuitInventory(o.circuits)
		source = "the circuits in " + o.circuits
	} else if listed, ok, lerr := inventoryHostList(o.inventory); ok || lerr != nil {
		if lerr != nil {
			return fail("%s", lerr)
		}
		inv = ansible.NewInventory()
		names := make([]string, len(listed))
		for i, h := range listed {
			var vars map[string]string
			if h.port != "" {
				vars = map[string]string{"ansible_port": h.port}
			}
			inv.AddHost("ungrouped", h.name, vars)
			names[i] = h.name
		}
		source = "the hosts " + strings.Join(names, ", ")
	} else {
		var secrets []ansible.VaultSecret
		if secrets, err = o.vaultSecrets(); err == nil {
			inv, err = ansible.ReadInventoryRunningScripts(o.inventory, secrets, stderr)
		}
	}
	if err == nil {
		err = inv.LinksOutErr()
	}
	if err != nil {
		return fail("%s", err)
	}
	for _, warning := range inv.Warnings {
		fmt.Fprintf(stderr, "Warning: %s\n", termsafe.Escape(warning))
	}
	// As inline !vault values are, a vars file encrypted whole is left
	// unset, so a listing, or a run that doesn't need it, still works (#1641).
	for _, f := range inv.VaultFiles() {
		fmt.Fprintf(stderr, "Warning: %s is encrypted with Ansible Vault, so its variables are left unset; give its password with -vault-password-file or -vault-id.\n", f)
	}
	groups := map[string][]string{}
	for _, g := range inv.GroupNames() {
		for _, h := range inv.Group(g).Names() {
			groups[h] = append(groups[h], g)
		}
	}
	pattern.Resolve(func(g string) []string {
		if inv.Group(g) == nil {
			return nil
		}
		return inv.Ordered(g)
	})
	// -e sits above everything the inventory sets, as Ansible's extra vars
	// do, so it can log in as someone else for one run (#1746).
	extra, err := extraVars(o.extraVars)
	if err != nil {
		return fail("%s", err)
	}
	all := inv.Group("all")
	hostVars := func(h string) map[string]string {
		v := maps.Clone(all.Vars(h))
		if v == nil {
			v = map[string]string{}
		}
		maps.Copy(v, extra)
		return o.connectionVars(v)
	}
	for _, h := range all.Names() {
		vars := hostVars(h)
		if _, err := proxyCommandOf(vars); err != nil {
			return fail("host %s: %s", h, err)
		}
		// -become decides for every host, so the inventory's setting doesn't matter.
		b, err := becomeOf(vars)
		if err != nil && !o.become && o.becomeUser == "" {
			return fail("host %s: %s", h, err)
		}
		conn, err := connectionOf(vars)
		if err != nil {
			return fail("host %s: %s", h, err)
		}
		if conn == "" {
			if err := checkInventoryPort(vars); err != nil {
				return fail("host %s: %s", h, err)
			}
		}
		if u := o.becomeUserOf(vars); u != "" && !o.takesBecomeUser() {
			return fail("host %s: ansible_become_user is %s, but conn3x run runs other modules, -task and -plan as root only; -a's command, or -m %s, can run as %s", h, u, strings.Join(becomeUserModules, ", "), u)
		}
		if conn == "controller" && (b || o.become || o.becomeUser != "") {
			return fail("host %s uses ansible_connection=local, which conn3x run runs as you, on this machine, so it can't become root; leave it out of the pattern, or give it an address and a user", h)
		}
	}
	// Hosts run in inventory order, as Ansible runs them, so -batch-size's
	// first batch is the hosts the file names first.
	hostsFor := func(p *hostpattern.Pattern) []*runHost {
		var hosts []*runHost
		for _, h := range inv.Ordered("all") {
			if pattern.MatchIn(h, groups[h]) && (p == nil || p.MatchIn(h, groups[h])) {
				vars := hostVars(h)
				hosts = append(hosts, &runHost{name: h, ssh: o.sshFor(h, vars), vars: vars, password: inventoryPassword(vars)})
			}
		}
		return hosts
	}

	if plan != nil {
		return o.runPlanOn(ctx, plan, params, inv, hostsFor, stdout, stderr)
	}
	hosts := hostsFor(nil)
	// As ansible does, a pattern that's exactly localhost, 127.0.0.1 or ::1
	// and matches no host runs on a made-up host of that name on this
	// machine, outside all (ansible-core's inventory, C.LOCALHOST) (#1747).
	if len(hosts) == 0 && slices.Contains([]string{"localhost", "127.0.0.1", "::1"}, o.pattern) {
		if o.become || o.becomeUser != "" {
			return fail("%s runs as you, on this machine, so it can't become root; leave out -become and -become-user", o.pattern)
		}
		vars := map[string]string{"ansible_connection": "local"}
		maps.Copy(vars, extra)
		hosts = []*runHost{{name: o.pattern, ssh: o.sshFor(o.pattern, vars), vars: vars}}
	}
	if o.listHosts {
		return o.listHostsOf(stdout, hosts)
	}
	if len(hosts) == 0 {
		if !strings.ContainsAny(o.pattern, ",:!&~=*?[") {
			// A group that's there but empty isn't a typo of another.
			if slices.Contains(inv.GroupNames(), o.pattern) {
				return fail("group %q in %s has no hosts", o.pattern, source)
			}
			candidates := slices.DeleteFunc(inv.GroupNames(), func(name string) bool {
				return name == "all" || name == "ungrouped"
			})
			suggestion := didyoumean.NameSuggestion(o.pattern, candidates)
			if suggestion == "" {
				suggestion = didyoumean.NameSuggestion(o.pattern, inv.Ordered("all"))
			}
			if suggestion != "" {
				return fail("%q matches no host in %s; did you mean %q?", o.pattern, source, suggestion)
			}
		}
		return fail("%q matches no host in %s", o.pattern, source)
	}
	if name := hostWithoutUser(hosts); name != "" {
		return fail("%s", noUser(name, inv.VaultFiles()))
	}
	o.runOn(ctx, hosts, task, params, typ, args)
	return o.report(stdout, "", hosts, task != nil)
}

// runOn runs a task, or a module with args, on hosts, o.forks at a time,
// in batches with -batch-size. Once a batch stops the run, as apply's
// batches stop (batchStop), no more batches start, and the hosts they'd
// have had are skipped.
func (o runOptions) runOn(ctx context.Context, hosts []*runHost, task *runTask, params cty.Value, typ string, args map[string]cty.Value) {
	b := o.batch()
	limit := "-max-failures " + cmp.Or(o.maxFailures, "0")
	failed, why := 0, ""
	rest := hosts
	for i, size := range b.Of(len(hosts)) {
		batch := rest[:size]
		rest = rest[size:]
		if why != "" {
			for _, h := range batch {
				h.status, h.message = "skipped", why
			}
			continue
		}
		o.runBatch(ctx, batch, task, params, typ, args)
		batchFailed := 0
		for _, h := range batch {
			if h.status == "failed" || h.status == "unreachable" {
				batchFailed++
			}
		}
		failed += batchFailed
		why = batchStop(b, limit, i, len(batch), batchFailed, failed)
	}
}

// batch is -batch-size and -max-failures, which checkRunFlags has
// checked, read as a circuit's batch_size and max_failures: one batch of
// every host without -batch-size.
func (o runOptions) batch() configs.Conn3xBatch {
	b := configs.Conn3xBatch{Sizes: []configs.Conn3xBatchSize{{Percent: 100}}}
	if o.batchSize != "" {
		b.Sizes, _ = configs.ParseConn3xBatchSizes(o.batchSize)
	}
	if o.maxFailures != "" {
		b.MaxFailures, b.FailedPercent, _ = configs.ParseConn3xMaxFailures(o.maxFailures)
	}
	return b
}

func (o runOptions) runBatch(ctx context.Context, hosts []*runHost, task *runTask, params cty.Value, typ string, args map[string]cty.Value) {
	sem := make(chan struct{}, max(o.forks, 1))
	var wg sync.WaitGroup
	for _, h := range hosts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			// The inventory's login password stays in memory, in the
			// context the host's dials get, and never reaches its ssh block.
			ctx := ctx
			if h.password != "" {
				ctx = ssh.WithPassword(ctx, []byte(h.password))
			}
			// A host that can't be connected to or logged in to is
			// unreachable, as Ansible says, rather than failed (#1639).
			if err := provider.Reach(ctx, h.ssh); err != nil {
				h.status, h.message = "unreachable", err.Error()
				return
			}
			// -task-timeout limits the work on the host, not the connecting,
			// which -timeout covers. A host that runs out fails, keeping
			// whatever output came back (#1750).
			if o.taskTimeout > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, time.Duration(o.taskTimeout)*time.Second)
				defer cancel()
				defer func() {
					if errors.Is(ctx.Err(), context.DeadlineExceeded) {
						unit := "seconds"
						if o.taskTimeout == 1 {
							unit = "second"
						}
						h.status, h.message = "failed", fmt.Sprintf("timed out after %d %s", o.taskTimeout, unit)
					}
				}()
			}
			if task != nil {
				h.status, h.steps = runTaskOn(ctx, task, params, h.name, h.vars, h.ssh, o.check)
				return
			}
			if typ == factsModule {
				// Reading facts changes nothing, so -check reads them too.
				state, err := provider.HostFacts(ctx, h.ssh)
				if err != nil {
					h.status, h.message = "failed", err.Error()
					return
				}
				h.status, h.facts = "ok", hostFacts(state, o.factFilter)
				return
			}
			hostArgs, err := argsFor(withBecomeUser(args, o.becomeUserOf(h.vars)), o.tmpl, h.name, h.vars)
			if err != nil {
				h.status, h.message = "failed", err.Error()
				return
			}
			res, err := provider.RunOnce(ctx, typ, hostArgs, h.ssh, o.check)
			h.result = res
			switch {
			case err != nil:
				h.status, h.message = "failed", err.Error()
			case res.Changed && o.check:
				h.status = "would change"
			case res.Changed:
				h.status = "changed"
			default:
				h.status = "ok"
			}
		}()
	}
	wg.Wait()
}

// report prints each host's outcome, and returns 4 when any was
// unreachable, else 2 when any failed or was skipped, as ansible does. run
// names the plan's run the hosts belong to, if any.
func (o runOptions) report(stdout io.Writer, run string, hosts []*runHost, isTask bool) int {
	code := 0
	for _, h := range hosts {
		switch h.status {
		case "unreachable":
			code = 4
		case "failed", "skipped":
			code = max(code, 2)
		}
		if o.json {
			obj := map[string]any{"host": h.name, "status": h.status, "error": h.message, "stdout": h.result.Stdout, "stderr": h.result.Stderr}
			if o.module == factsModule && h.status == "ok" {
				obj = map[string]any{"host": h.name, "status": h.status, "facts": factMap(h.facts)}
			}
			if isTask {
				obj = map[string]any{"host": h.name, "status": h.status, "steps": h.steps}
			}
			if run != "" {
				obj["run"] = run
			}
			line, _ := json.Marshal(obj)
			fmt.Fprintln(stdout, string(line))
			continue
		}
		if isTask {
			head := h.name + " | " + h.status
			if h.message != "" {
				head += ": " + h.message
			}
			fmt.Fprintln(stdout, termsafe.Escape(head))
			for _, st := range h.steps {
				line := "  " + st.Step + ": " + st.Status
				if st.Error != "" {
					line += ": " + st.Error
				}
				fmt.Fprintln(stdout, termsafe.Escape(line))
				for _, out := range []string{st.Stdout, st.Stderr} {
					if out = strings.TrimRight(out, "\n"); out != "" {
						fmt.Fprintln(stdout, termsafe.Escape("    "+strings.ReplaceAll(out, "\n", "\n    ")))
					}
				}
			}
			continue
		}
		head := h.name + " | " + h.status
		if h.message != "" {
			head += ": " + h.message
		}
		if o.module == factsModule && h.status == "ok" {
			head = h.name + " | " + factLine(h.facts)
		}
		fmt.Fprintln(stdout, termsafe.Escape(head))
		for _, out := range []string{h.result.Stdout, h.result.Stderr} {
			if out = strings.TrimRight(out, "\n"); out != "" {
				fmt.Fprintln(stdout, termsafe.Escape("  "+strings.ReplaceAll(out, "\n", "\n  ")))
			}
		}
	}
	return code
}

// connectionVars is vars with -connection filled in where the host sets no
// ansible_connection. The inventory, and -e above it, keep their own value.
func (o runOptions) connectionVars(vars map[string]string) map[string]string {
	if o.connection == "" || vars["ansible_connection"] != "" {
		return vars
	}
	out := maps.Clone(vars)
	if out == nil {
		out = map[string]string{}
	}
	out["ansible_connection"] = o.connection
	return out
}

// connectionOf reads a host's ansible_connection: "" for SSH, "controller"
// for local, or the engine that reaches a container.
func connectionOf(vars map[string]string) (string, error) {
	switch c := vars["ansible_connection"]; c {
	case "", "ssh", "ansible.builtin.ssh", "smart":
		return "", nil
	case "local", "ansible.builtin.local":
		return "controller", nil
	case "docker", "community.docker.docker":
		return "docker", nil
	case "podman", "containers.podman.podman":
		return "podman", nil
	default:
		return "", fmt.Errorf("ansible_connection=%s isn't one conn3x run can use: it reaches hosts over SSH, local, docker or podman", c)
	}
}

// checkInventoryPort validates the effective SSH port. As in sshFor,
// ansible_ssh_port takes precedence, and unset or encrypted values are skipped.
func checkInventoryPort(vars map[string]string) error {
	for _, name := range []string{"ansible_ssh_port", "ansible_port"} {
		value := lastVar(vars, name)
		if value == "" {
			continue
		}
		if port, err := strconv.Atoi(value); err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("%s is %q, which isn't a port from 1 to 65535", name, value)
		}
		return nil
	}
	return nil
}

// listedHost is one entry of a host list given to -i: a name, and the port
// when the entry names one.
type listedHost struct {
	name, port string
}

// inventoryHostList reads -i as Ansible does when it is a comma-separated list
// of hosts rather than a file: "web1,web2" or, for one host, "web1,". A value
// that names an existing file is always read as an inventory file. As
// Ansible's host_list plugin parses them, "web1:2222" is web1 on port 2222,
// "[2001:db8::1]:2222" an IPv6 address with a port, and a bare IPv6 address
// has none.
func inventoryHostList(inventory string) ([]listedHost, bool, error) {
	if !strings.Contains(inventory, ",") {
		return nil, false, nil
	}
	if _, err := os.Stat(inventory); err == nil {
		return nil, false, nil
	}
	var hosts []listedHost
	for _, entry := range strings.Split(inventory, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		h := listedHost{name: entry}
		if rest, ok := strings.CutPrefix(entry, "["); ok {
			addr, port, found := strings.Cut(rest, "]")
			if !found || addr == "" {
				return nil, true, fmt.Errorf("-i: %q opens [ without closing it, as in [2001:db8::1]:2222", entry)
			}
			h.name = addr
			if port != "" {
				p, ok := strings.CutPrefix(port, ":")
				if !ok {
					return nil, true, fmt.Errorf("-i: %q has text after ], where only :PORT can go", entry)
				}
				h.port = p
			}
		} else if strings.Count(entry, ":") == 1 {
			h.name, h.port, _ = strings.Cut(entry, ":")
		}
		if h.port != "" {
			if n, err := strconv.Atoi(h.port); err != nil || n < 1 || n > 65535 {
				return nil, true, fmt.Errorf("-i: %q has port %q, which isn't a number from 1 to 65535", entry, h.port)
			}
		}
		if h.name == "" {
			return nil, true, fmt.Errorf("-i: %q has a port but no host", entry)
		}
		if !slices.ContainsFunc(hosts, func(x listedHost) bool { return x.name == h.name }) {
			hosts = append(hosts, h)
		}
	}
	return hosts, len(hosts) > 0, nil
}

// hostWithoutUser is the first of hosts that would log in over SSH with no
// user, from neither the inventory nor -user. The provider's own message for
// that is written for circuits, which have an ssh block, so conn3x run checks
// first. Containers and the controller itself need no user.
func hostWithoutUser(hosts []*runHost) string {
	for _, h := range hosts {
		_, container := h.ssh["container"]
		_, controller := h.ssh["controller"]
		if _, ok := h.ssh["user"]; !ok && !container && !controller {
			return h.name
		}
	}
	return ""
}

// noUser says a host has no user to log in as, and where an encrypted
// vars file might have set one.
func noUser(host string, vaultFiles []string) string {
	msg := "host " + host + " has no user to log in as: set ansible_user in the inventory, or pass -user"
	if len(vaultFiles) > 0 {
		msg += "; " + strings.Join(vaultFiles, ", ") + " may set it, but it's encrypted with Ansible Vault: give its password with -vault-password-file or -vault-id"
	}
	return msg
}

// vaultPassword reads the Ansible Vault password from file, or from
// $ANSIBLE_VAULT_PASSWORD_FILE when file is "", as Ansible's
// FileVaultSecret reads one: the whole file, whitespace trimmed from both
// ends, and not empty. nil when neither is set. Ansible runs an executable
// file as a script to get the password; run refuses one rather than run it.
func vaultPassword(file string) ([]byte, error) {
	if file == "" {
		file = os.Getenv("ANSIBLE_VAULT_PASSWORD_FILE")
	}
	if file == "" {
		return nil, nil
	}
	if st, err := os.Stat(file); err == nil && st.Mode().IsRegular() && st.Mode()&0o111 != 0 {
		return nil, fmt.Errorf("vault password file %s is executable, which Ansible runs as a script; conn3x run reads the password from a plain file instead", file)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("vault password file: %w", err)
	}
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return nil, fmt.Errorf("vault password file %s is empty", file)
	}
	return b, nil
}

// vaultSecrets are the vault passwords, in the order ansible-core 2.22 tries
// them: $ANSIBLE_VAULT_IDENTITY_LIST, then each -vault-id, then
// -vault-password-file or $ANSIBLE_VAULT_PASSWORD_FILE, labelled "default".
// A prompt is refused, as an executable file is (#1847).
func (o runOptions) vaultSecrets() ([]ansible.VaultSecret, error) {
	var ids []string
	for _, id := range strings.Split(os.Getenv("ANSIBLE_VAULT_IDENTITY_LIST"), ",") {
		if id = strings.TrimSpace(id); id != "" {
			ids = append(ids, id)
		}
	}
	var out []ansible.VaultSecret
	for _, id := range append(ids, o.vaultIDs...) {
		label, file, ok := strings.Cut(id, "@")
		if !ok {
			label, file = "", id
		}
		if label == "" {
			label = "default"
		}
		switch file {
		case "":
			return nil, fmt.Errorf("vault ID %q names no password file", id)
		case "prompt", "prompt_ask_vault_pass":
			return nil, fmt.Errorf("vault ID %q asks for the password at a prompt; conn3x run reads it from a plain file instead", id)
		}
		pass, err := vaultPassword(file)
		if err != nil {
			return nil, err
		}
		out = append(out, ansible.VaultSecret{Label: label, Password: pass})
	}
	pass, err := vaultPassword(o.vaultPasswordFile)
	if err != nil {
		return nil, err
	}
	if pass != nil {
		out = append(out, ansible.VaultSecret{Label: "default", Password: pass})
	}
	return out, nil
}

// sshFor is a host's ssh block: the inventory's settings for it, then the
// flags.
func (o runOptions) sshFor(host string, vars map[string]string) map[string]cty.Value {
	vars = o.connectionVars(vars)
	switch conn, _ := connectionOf(vars); conn {
	case "controller":
		return map[string]cty.Value{"host": cty.StringVal(host), "controller": cty.True}
	case "docker", "podman":
		// As the connection plugins read them, the later name winning.
		name := host
		for _, k := range []string{"ansible_host", "ansible_" + conn + "_host"} {
			if v := vars[k]; v != "" && !ansible.Encrypted(v) {
				name = v
			}
		}
		ssh := map[string]cty.Value{"host": cty.StringVal(host), "container": cty.StringVal(name), "container_engine": cty.StringVal(conn)}
		users := []string{"ansible_user"}
		if conn == "docker" {
			users = append(users, "ansible_docker_user")
		}
		for _, k := range users {
			if v := vars[k]; v != "" && !ansible.Encrypted(v) {
				ssh["user"] = cty.StringVal(v)
			}
		}
		if _, ok := ssh["user"]; !ok && o.user != "" {
			ssh["user"] = cty.StringVal(o.user)
		}
		if b, _ := becomeOf(vars); b || o.become || o.becomeUser != "" {
			ssh["become"] = cty.True
		}
		return ssh
	}
	ssh := map[string]cty.Value{"host": cty.StringVal(host)}
	if a := lastVar(vars, "ansible_host", "ansible_ssh_host"); a != "" {
		ssh["host"] = cty.StringVal(a)
	}
	str := func(key, flag string, names ...string) {
		if v := lastVar(vars, names...); v != "" {
			ssh[key] = cty.StringVal(v)
		} else if flag != "" {
			ssh[key] = cty.StringVal(flag)
		}
	}
	str("user", o.user, "ansible_user", "ansible_ssh_user")
	str("private_key_file", o.keyFile, "ansible_private_key_file", "ansible_ssh_private_key_file")
	if o.knownHosts != "" {
		ssh["known_hosts_file"] = cty.StringVal(o.knownHosts)
	} else if v := vars["conn3x_ssh_known_hosts_file"]; v != "" {
		ssh["known_hosts_file"] = cty.StringVal(v)
	}
	// A login password file, unless the inventory sets the password itself.
	if inventoryPassword(vars) == "" {
		str("password_file", o.passwordFile, "conn3x_ssh_password_file")
	}
	// What -circuits carries over from a circuit's ssh block.
	for _, key := range []string{"host_key", "timeout", "become_password_file"} {
		if v := vars["conn3x_ssh_"+key]; v != "" {
			ssh[key] = cty.StringVal(v)
		}
	}
	// How long to keep trying a host that isn't answering. The ssh block's
	// 3m suits a server that's still booting, not an ad-hoc run where one
	// dead host held up the report (#1639), so run's own default is
	// Ansible's 10 seconds. A circuit's timeout, or its 3m, still holds
	// under -circuits unless -timeout is given.
	if _, ok := ssh["timeout"]; !ok {
		if t, err := strconv.Atoi(lastVar(vars, "ansible_ssh_timeout")); err == nil && t > 0 {
			ssh["timeout"] = cty.StringVal(strconv.Itoa(t) + "s")
		} else if o.timeout > 0 {
			ssh["timeout"] = cty.StringVal(strconv.Itoa(o.timeout) + "s")
		} else if o.circuits == "" {
			ssh["timeout"] = cty.StringVal("10s")
		}
	}
	if args, _ := proxyCommandOf(vars); len(args) > 0 {
		words := make([]cty.Value, len(args))
		for i, a := range args {
			words[i] = cty.StringVal(a)
		}
		ssh["proxy_command"] = cty.ListVal(words)
	}
	if b, _ := becomeOf(vars); b {
		ssh["become"] = cty.True
	}
	if p, err := strconv.Atoi(lastVar(vars, "ansible_port", "ansible_ssh_port")); err == nil {
		ssh["port"] = cty.NumberIntVal(int64(p))
	} else if o.port != 0 {
		ssh["port"] = cty.NumberIntVal(int64(o.port))
	}
	if o.become || o.becomeUser != "" {
		ssh["become"] = cty.True
	}
	// A host that becomes with doas or su says so in its ssh block. A
	// circuit's other method goes there too, for validation to refuse:
	// -circuits' pbrun doesn't quietly become sudo. An inventory's other method stays
	// unread, as on hosts that don't become (Windows group_vars with
	// runas, network ones with enable), where -become decides as before.
	if _, b := ssh["become"]; b {
		m := lastVar(vars, "ansible_become_method")
		if m == "doas" || m == "su" || m != "" && m != "sudo" && vars["conn3x_ssh_become"] == "true" {
			ssh["become_method"] = cty.StringVal(m)
		}
	}
	if o.becomePasswordFile != "" {
		ssh["become_password_file"] = cty.StringVal(o.becomePasswordFile)
	}
	return ssh
}

// lastVar is the value of the last of names a host sets, as the ssh
// connection plugin reads its vars lists: when an inventory sets both
// ansible_user and the older ansible_ssh_user, the later name wins. A
// vault-encrypted value counts as unset, since run can't decrypt it.
func lastVar(vars map[string]string, names ...string) string {
	v := ""
	for _, n := range names {
		if s := vars[n]; s != "" && !ansible.Encrypted(s) {
			v = s
		}
	}
	return v
}

// inventoryPassword is the login password an inventory sets, by any of
// the names Ansible's ssh connection plugin reads, decrypted when it was
// vault-encrypted and run has the vault password.
func inventoryPassword(vars map[string]string) string {
	return lastVar(vars, loginPasswordVars...)
}

// loginPasswordVars are the names Ansible's ssh plugin reads the login
// password from, in its order.
var loginPasswordVars = []string{"ansible_password", "ansible_ssh_pass", "ansible_ssh_password"}

// becomeOf reports whether a host's commands run as root: -circuits'
// conn3x_ssh_become, or the inventory's ansible_become, which takes
// Ansible's true values. Become goes to root with sudo, doas or su, which
// sshFor carries to the ssh block's become_method, so another
// ansible_become_method is an error rather than sudo's own refusal on a
// host without it. ansible_become_user is becomeUserOf's.
func becomeOf(vars map[string]string) (bool, error) {
	if vars["conn3x_ssh_become"] == "true" {
		return true, nil
	}
	switch v := vars["ansible_become"]; strings.ToLower(v) {
	case "true", "yes", "on", "y", "t", "1":
	case "", "false", "no", "off", "n", "f", "0":
		return false, nil
	default:
		// Such as "{{ use_sudo }}": run doesn't evaluate Jinja, and reading
		// it as false would run as the login user without a word.
		return false, fmt.Errorf("ansible_become is %q, which isn't true or false; conn3x run doesn't evaluate templates, so set it to true or false, or pass -become", v)
	}
	if m := vars["ansible_become_method"]; m != "" && m != "sudo" && m != "doas" && m != "su" {
		return false, fmt.Errorf("ansible_become_method is %s, but conn3x run becomes root with sudo, doas or su", m)
	}
	return true, nil
}

// becomeUserOf is the user a host's command runs as once it becomes root,
// "" for root itself: the inventory's ansible_become_user, which beats
// -become-user as Ansible's vars beat its flags. As in Ansible, it only
// counts on a host that becomes.
func (o runOptions) becomeUserOf(vars map[string]string) string {
	if b, _ := becomeOf(vars); !b && !o.become && o.becomeUser == "" {
		return ""
	}
	u := lastVar(vars, "ansible_become_user")
	if u == "" {
		u = o.becomeUser
	}
	if u == "root" {
		return ""
	}
	return u
}

// becomeUserModules are the -m modules whose step runs as another user,
// with its own user argument, so -become-user can set it (#1839).
var becomeUserModules = []string{"command", "pip", "gem"}

// takesBecomeUser is a run -become-user applies to: -a's command, or -m
// one of becomeUserModules, with no -task or -plan.
func (o runOptions) takesBecomeUser() bool {
	return o.task == "" && o.plan == "" && (o.module == "" || slices.Contains(becomeUserModules, o.module))
}

// withBecomeUser sets args' user to u, unless u is "" or -a gave a user,
// which wins.
func withBecomeUser(args map[string]cty.Value, u string) map[string]cty.Value {
	if v, ok := args["user"]; u == "" || ok && !v.IsNull() {
		return args
	}
	out := maps.Clone(args)
	out["user"] = cty.StringVal(u)
	return out
}

// proxyCommandOf is a host's proxy command: the list -circuits carries
// over, or the ProxyCommand in Ansible's ssh args variables, which is how
// an inventory reaches hosts through SSM or IAP. It's split as ssh_config's
// is, without a shell, so a pipe or a $ is refused.
func proxyCommandOf(vars map[string]string) ([]string, error) {
	if v := vars["conn3x_ssh_proxy_command"]; v != "" {
		var args []string
		return args, json.Unmarshal([]byte(v), &args)
	}
	for _, key := range []string{"ansible_ssh_common_args", "ansible_ssh_extra_args"} {
		if ansible.Encrypted(vars[key]) {
			continue
		}
		words, err := shellwords.Parse(vars[key])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", key, err)
		}
		for i := 0; i < len(words); i++ {
			opt, ok := strings.CutPrefix(words[i], "-o")
			if !ok {
				continue
			}
			if opt == "" && i+1 < len(words) {
				i++
				opt = words[i]
			}
			name, val, found := strings.Cut(opt, "=")
			if !found {
				name, val, _ = strings.Cut(opt, " ")
			}
			if !strings.EqualFold(strings.TrimSpace(name), "ProxyCommand") {
				continue
			}
			args, err := ssh.SplitProxyCommand(strings.TrimSpace(val))
			if err != nil {
				return nil, fmt.Errorf("%s: ProxyCommand: %w", key, err)
			}
			return args, nil
		}
	}
	return nil, nil
}

// taskParams reads -a's NAME=VALUE pairs for -task and -plan.
func taskParams(raw string) (map[string]cty.Value, error) {
	words, err := shellwords.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("-a: %w", err)
	}
	out := map[string]cty.Value{}
	for _, w := range words {
		name, text, ok := strings.Cut(w, "=")
		if !ok {
			return nil, fmt.Errorf("-a: %q isn't NAME=VALUE", w)
		}
		out[name] = cty.StringVal(text)
	}
	return out, nil
}

// ansibleModuleHints answers the Ansible module names people type first
// with what does the job here. They aren't aliases: the arguments differ,
// and an alias would take Ansible arguments that mean something else.
var ansibleModuleHints = map[string]string{
	"setup":           "it's -m facts, with -a 'filter=os_*' to narrow them",
	"gather_facts":    "it's -m facts, with -a 'filter=os_*' to narrow them",
	"shell":           "leave out -m and give the command with -a",
	"raw":             "leave out -m and give the command with -a",
	"copy":            "it's -m file -a 'path=... src=...'",
	"apt":             "it's -m package",
	"dnf":             "it's -m package",
	"yum":             "it's -m package",
	"systemd":         "it's -m service",
	"systemd_service": "it's -m service",
	"lineinfile":      "it's -m line",
	"ping":            "run -a true, which checks the login and, with -become, sudo",
	"get_url":         "it's -m download, with url, dest and the file's sha256; the host fetches the file itself",
	"unarchive":       "it's -m archive, which unpacks a tar or zip file already on the host; fetch it first with -m download",
	"blockinfile":     "it's -m block, with text in content",
	"iptables":        "it's -m iptables_rule",
	"apt_repository":  "it's -m repository, which takes the repository's signing key",
	"yum_repository":  "it's -m repository, which takes the repository's signing key",
	"apt_key":         "it's -m repository, which takes the repository's signing key",

	"win_service":        "it's -m windows_service, which sets how an existing service starts and whether it runs",
	"win_feature":        "it's -m windows_feature, which never reboots the host; -m windows_reboot does that",
	"win_copy":           "it's -m windows_file, with content=..., or source_path=... for a file already on the host",
	"win_shell":          "it's -m windows_powershell, with the script in script=...",
	"win_command":        "it's -m windows_powershell, with the script in script=...",
	"win_reboot":         "it's -m windows_reboot",
	"win_updates":        "it's -m windows_update, with -m windows_reboot for any restart",
	"win_regedit":        "it's -m windows_registry_value, which sets one value under HKLM",
	"win_get_url":        "it's -m windows_download, with url, dest and the file's sha256",
	"win_unzip":          "it's -m windows_archive, with src, dest and creates",
	"win_hotfix":         "it's -m windows_hotfix, with kb, source or url, and the .msu's sha256",
	"win_wait_for":       "it's -m windows_wait_for, for a path, service or TCP port",
	"win_group":          "it's -m windows_group, for local groups and their members",
	"win_firewall_rule":  "it's -m windows_firewall_rule",
	"win_package":        "it's -m windows_package, for MSI and EXE installers",
	"win_scheduled_task": "it's -m windows_scheduled_task for on-demand tasks, or a windows_scheduled_task step with a trigger block for schedules",
}

// runnableModules are the module names -m takes on its own, sorted, for the
// suggestions above: the step modules and facts, without the circuit-only
// EOS modules, which conn3x run would refuse right after suggesting one.
func runnableModules() []string {
	var names []string
	for name, typ := range configs.Conn3xStepModules() {
		if !strings.HasPrefix(typ, "conn3x_eos_") {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return append(names, "facts")
}

// ansibleShortName returns the short name of a module in an Ansible
// collection that conn3x run gives hints for.
func ansibleShortName(module string) (string, bool) {
	for _, prefix := range []string{
		"ansible.builtin.",
		"ansible.legacy.",
		"ansible.posix.",
		"ansible.windows.",
		"community.general.",
		"community.mysql.",
		"community.windows.",
	} {
		if short, ok := strings.CutPrefix(module, prefix); ok && short != "" && !strings.Contains(short, ".") {
			return short, true
		}
	}
	return "", false
}

// serviceAction turns -m service with state=restarted or reloaded, the
// commonest ad-hoc call, into the action handlers use, which restarts or
// reloads every time. A step refuses those states, since in a circuit they
// would act on every apply; here acting once is the point.
func serviceAction(module, typ string, args map[string]cty.Value) (string, map[string]cty.Value, error) {
	st, ok := args["state"]
	if module != "service" || !ok || !st.IsKnown() || st.IsNull() {
		return typ, args, nil
	}
	action := map[string]string{"restarted": "restart", "reloaded": "reload"}[st.AsString()]
	if action == "" {
		return typ, args, nil
	}
	for k := range args {
		if k != "name" && k != "state" {
			return "", nil, fmt.Errorf("-a: state=%s restarts or reloads, and can't go with %s; run that separately", st.AsString(), k)
		}
	}
	return "conn3x_service_action", map[string]cty.Value{"name": args["name"], "action": cty.StringVal(action)}, nil
}

// refusedRunArgs are step arguments -a never sets, even though the schema has them.
var refusedRunArgs = []string{"id", "revision", "in_sync", "on_remove", "only_if"}

// runArgNames lists the arguments -a accepts for a module, sorted. It
// leaves out the names runArgs refuses.
func runArgNames(block *configschema.Block) []string {
	var names []string
	for name, attr := range block.Attributes {
		if (attr.Computed && !attr.Optional) || slices.Contains(refusedRunArgs, name) {
			continue
		}
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// ansibleCommandOptions are the words Ansible's command module lifts out of a
// free-form -a (parse_kv with check_raw in parsing/splitter.py). conn3x maps
// creates and removes onto the step's guards and refuses the rest, which this
// step doesn't have. Every other word stays part of the command, as Ansible
// leaves it, so -a 'echo user=bob' still runs echo with user=bob in its text.
var ansibleCommandOptions = []string{
	"creates", "removes", "chdir", "executable", "warn", "stdin", "stdin_add_newline", "strip_empty_ends",
}

// allNameValue reports whether every word of -a is NAME=VALUE, the form -m
// command reads as the step's arguments rather than as the command itself.
func allNameValue(raw string) bool {
	words := splitFreeform(raw)
	if len(words) == 0 {
		return false
	}
	for _, w := range words {
		if _, _, ok := strings.Cut(w, "="); !ok {
			return false
		}
	}
	return true
}

// splitFreeform splits -a into words as a shell would, keeping each word's own
// text, quotes and all, so the command can be rebuilt from it as typed instead
// of re-quoted (#1772).
func splitFreeform(raw string) []string {
	var words []string
	var b strings.Builder
	var quote byte
	flush := func() {
		if b.Len() > 0 {
			words = append(words, b.String())
			b.Reset()
		}
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case quote != 0:
			b.WriteByte(c)
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
			b.WriteByte(c)
		case c == '\\' && i+1 < len(raw):
			b.WriteByte(c)
			i++
			b.WriteByte(raw[i])
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			flush()
		default:
			b.WriteByte(c)
		}
	}
	flush()
	return words
}

// unquoteGuard strips one matching pair of single or double quotes from a
// creates or removes value, as ansible-core's parse_kv does through unquote.
// Only a pair that matches comes off: a lone quote, or one that doesn't close
// the value it opens, stays as typed, and a quote inside the value is left
// alone.
func unquoteGuard(text string) string {
	if len(text) > 1 && (text[0] == '\'' || text[0] == '"') && text[len(text)-1] == text[0] {
		return text[1 : len(text)-1]
	}
	return text
}

// commandFreeform reads -m command's free-form -a. Ansible's own option words
// are cut out of the text: creates and removes become the step's guards, and
// the rest are refused by name, since the step has no chdir or stdin. The
// command is what remains, as typed, so the shell still expands $HOME.
func commandFreeform(ctx context.Context, typ, raw string) (map[string]cty.Value, error) {
	p, _ := provider.New()
	block := p.GetProviderSchema(ctx).ResourceTypes[typ].Block
	out := map[string]cty.Value{}
	var kept []string
	for _, w := range splitFreeform(raw) {
		name, text, ok := strings.Cut(w, "=")
		if !ok || !slices.Contains(ansibleCommandOptions, name) {
			kept = append(kept, w)
			continue
		}
		attr := block.Attributes[name]
		if (name != "creates" && name != "removes") || attr == nil {
			return nil, fmt.Errorf("-a: -m command has no %s= in conn3x; write it in the command as typed, or set the step's own arguments with -a 'command=...'", name)
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("-a: %s is given twice", name)
		}
		v, err := convert.Convert(argValue(unquoteGuard(text), attr.Type), attr.Type)
		if err != nil {
			return nil, fmt.Errorf("-a: %s: %w", name, err)
		}
		out[name] = v
	}
	if len(kept) == 0 {
		return nil, errors.New("-a: -m command needs a command")
	}
	out["command"] = cty.StringVal(strings.Join(kept, " "))
	return out, nil
}

// runArgs reads -a: the command itself, or a module's NAME=VALUE pairs,
// split as a shell would split them.
func runArgs(ctx context.Context, module, typ, raw string, asCommand bool) (map[string]cty.Value, error) {
	if asCommand {
		return map[string]cty.Value{"command": cty.StringVal(raw)}, nil
	}
	// A {{ name }} with spaces inside is one word, as Ansible splits -a.
	words, err := shellwords.Parse(tightNames.ReplaceAllStringFunc(raw, tighten))
	if err != nil {
		return nil, fmt.Errorf("-a: %w", err)
	}
	p, _ := provider.New()
	block := p.GetProviderSchema(ctx).ResourceTypes[typ].Block
	out := map[string]cty.Value{}
	for _, w := range words {
		name, text, ok := strings.Cut(w, "=")
		// src is Ansible's copy: a file here, sent as the step's content.
		if ok && module == "file" && name == "src" {
			b, err := os.ReadFile(text)
			if err != nil {
				return nil, fmt.Errorf("-a: src: %w", err)
			}
			if !utf8.Valid(b) {
				return nil, fmt.Errorf("-a: src: %s isn't text, and file sends text", text)
			}
			name, text = "content", string(b)
			if _, dup := out["content"]; dup {
				return nil, errors.New("-a: give src or content, not both")
			}
			out[name] = cty.StringVal(text)
			continue
		}
		attr := block.Attributes[name]
		switch {
		case !ok:
			return nil, fmt.Errorf("-a: %q isn't NAME=VALUE", w)
		case attr == nil || (attr.Computed && !attr.Optional) || slices.Contains(refusedRunArgs, name):
			names := runArgNames(block)
			if suggestion := didyoumean.NameSuggestion(name, names); suggestion != "" {
				return nil, fmt.Errorf("-a: %s has no argument %q; did you mean %q?", module, name, suggestion)
			}
			if len(names) == 0 {
				return nil, fmt.Errorf("-a: %s has no argument %q", module, name)
			}
			return nil, fmt.Errorf("-a: %s has no argument %q; it takes %s", module, name, orList(names))
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("-a: %s is given twice, or with src", name)
		}
		v, err := convert.Convert(argValue(text, attr.Type), attr.Type)
		if err != nil {
			return nil, fmt.Errorf("-a: %s: %w", name, err)
		}
		out[name] = v
	}
	// A missing required argument would reach the provider as null and stop
	// the run with a panic (#1823); Ansible refuses it before any host, as
	// "missing required arguments: name".
	var missing []string
	for name, attr := range block.Attributes {
		if _, ok := out[name]; attr.Required && !ok {
			missing = append(missing, name)
		}
	}
	// A required block, such as windows_iis_site's binding, can't be given
	// in -a at all. ssh is the connection, which the run fills in.
	for name, b := range block.BlockTypes {
		if b.MinItems > 0 && name != "ssh" {
			return nil, fmt.Errorf("-a: %s needs a %s block, which -a can't give; use the step in a circuit", module, name)
		}
	}
	if len(missing) > 0 {
		slices.Sort(missing)
		example := make([]string, len(missing))
		for i, m := range missing {
			example[i] = m + "=..."
		}
		return nil, fmt.Errorf("-a: %s needs %s, such as -a '%s'", module, andList(missing), strings.Join(example, " "))
	}
	return out, nil
}

// andList is "a", "a and b", "a, b and c": every one is needed.
func andList(names []string) string {
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

// extraVars reads -e as Ansible's load_extra_vars does: @FILE for a YAML or
// JSON file, a value starting with { or [ as YAML, else NAME=VALUE pairs
// split as a shell would; later ones win. Each value must be a single
// value, since a host's variables here are text.
func extraVars(opts []string) (map[string]string, error) {
	out := map[string]string{}
	for _, opt := range opts {
		if opt == "" {
			continue
		}
		var src []byte
		switch {
		case strings.HasPrefix(opt, "@"):
			b, err := os.ReadFile(opt[1:])
			if err != nil {
				return nil, fmt.Errorf("-e: %w", err)
			}
			src = b
		case opt[0] == '/' || opt[0] == '.':
			return nil, fmt.Errorf("-e %s: a file of variables starts with @, as in -e @%s", opt, opt)
		case opt[0] == '{' || opt[0] == '[':
			src = []byte(opt)
		default:
			words, err := shellwords.Parse(opt)
			if err != nil {
				return nil, fmt.Errorf("-e: %w", err)
			}
			for _, w := range words {
				k, v, ok := strings.Cut(w, "=")
				if !ok || k == "" {
					return nil, fmt.Errorf("-e: %q isn't NAME=VALUE", w)
				}
				out[k] = v
			}
			continue
		}
		var doc yaml.Node
		if err := yaml.Unmarshal(src, &doc); err != nil {
			return nil, fmt.Errorf("-e %s: %w", opt, err)
		}
		if len(doc.Content) == 0 {
			continue
		}
		if doc.Content[0].Kind != yaml.MappingNode {
			return nil, fmt.Errorf("-e %s: isn't a mapping of variables", opt)
		}
		m := doc.Content[0].Content
		for i := 0; i+1 < len(m); i += 2 {
			if m[i+1].Kind != yaml.ScalarNode {
				return nil, fmt.Errorf("-e %s: %s isn't a single value; conn3x run takes text, numbers and true or false", opt, m[i].Value)
			}
			out[m[i].Value] = m[i+1].Value
		}
	}
	return out, nil
}
