// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"

	"github.com/opentofu/opentofu/internal/command"
	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"github.com/opentofu/opentofu/internal/conn3x/convert/ansible"
	"github.com/opentofu/opentofu/internal/conn3x/convert/chef"
	"github.com/opentofu/opentofu/internal/conn3x/convert/puppet"
	"github.com/opentofu/opentofu/internal/conn3x/convert/salt"
	"github.com/opentofu/opentofu/internal/conn3x/termsafe"
)

// convertCommand groups the converters from other tools.
func convertCommand() command.Command {
	var playbook, out, inventory, role string
	var inventories []string
	var hostModules bool
	ans := command.Command{
		Name:  "ansible",
		Short: "Convert an Ansible playbook into circuits",
		Long: `Translates the tasks Conn3x can show mean the same thing into circuit steps, and keeps every other task, commented out with a TODO(convert) line saying why, for you to finish.

Write the result beside the playbook so the files it copies resolve. With -i, hosts and logins come from the inventory.

With -out, each role a play runs, from its roles list or an include_role or import_role in its task lists, is converted from roles/ beside the playbook into a circuit directory beside the output file, and called as a module in the order Ansible runs it. A directory that already has files is kept as it is, with a TODO(convert) line in the output file to say this run didn't write it.

With -role, converts one role's directory instead, such as one ansible-galaxy installed, into a new circuit directory named by -out. -role also takes a role on Galaxy, as namespace.name or namespace.name,version, such as geerlingguy.nginx,3.3.1: Conn3x downloads it from GitHub, as ansible-galaxy does, into a temporary directory, and the circuit's README says where it came from. A directory of that name on disk is used instead.

With -host-modules, a task whose module has no Conn3x step becomes a script step that runs that module from the ansible-core or collection installed on the host, through ` + ansible.HostModuleFile + `, a program written beside the output. Each host then needs ansible-core, the collection and the module's own Python libraries, and the plan sees only what the module's check mode does. A module without check mode fails the plan.

A value never reaches the output if free text reads it. That covers a command line, a URL, a header, a line, a template, an environment, become flags, a connection variable such as ansible_ssh_common_args, a condition that calls a lookup or joins text, a lookup anywhere, and any argument of a module Conn3x has no list for. An argument on the list counts as structured only when its text has one value's shape (no colon, at sign or space, and no two expressions side by side), its expressions are plain references to variables with the plain filters, and every variable it reads, through every one those read and the items of its loop, is set in the playbook or role to values of that shape, a list or a map only where the argument takes one, and given no value as the play runs: not by a register, a loop variable, include_vars's name or an include's apply, and not as a fact or a magic variable such as hostvars or inventory_hostname. Anything else makes it free text. With an add_host or a group_by in the tree, a host or group name it sets is free text, and so is any read of inventory_hostname, groups or group_names. Such a value becomes a variable with no default, for you to set, and so does every value it's built from. Values read only where a module takes a name, a state, a number or a path still convert, as do package names, file modes and service states. A loop whose items free text reads stays for review, items left out. A secret signal anywhere in the tree, such as no_log, Ansible Vault, a password argument or an inventory, withholds every value, and so does a file over 4 MiB, or 64 MiB of YAML in all, which the converter doesn't read through. The converter can't see extra vars passed at run time, as ansible-playbook -e gives them, and one can override any value it reads, a fact too, so treat converted output as needing review.

A template, copy src, script or signing key larger than 10 MiB isn't read, and its task is left for review. The tasks of a run, with the roles it runs, may number at most 250,000 with their loop items, or hold 64 MiB once their variables are filled in, counting each variable's value filled into a task or template, each source read, and a template's source again for each task that renders it; past that, no task of the run converts. Each of a loop's items is checked on a copy of its task that isn't kept, and those copies may fill in at most 1 GiB of variables for one task, past which the task is left for review, and 8 GiB across the run, past which no task of the run converts.

Exits 0 when every task converted, 3 when some need review, and 1 on errors.`,
	}
	// Optional to the parser so runConvert can say what's missing; the
	// usage line still shows it as required.
	ans.CommandLine.PositionalArg(&playbook, "PLAYBOOK", true)
	ans.UsageOverride.Usage = "conn3x [global options] convert ansible [options] <PLAYBOOK>\n       conn3x [global options] convert ansible -role <ROLE> -out <DIR>"
	ans.CommandLine.StringVar(&out, "out", "", "Write the circuits to this file instead of standard output, and the circuits of the roles the playbook runs beside it. With -role, the new directory to write the circuit to.")
	ans.CommandLine.StringVar(&role, "role", "", "Convert the Ansible role in this directory, or this Galaxy role, such as geerlingguy.nginx or geerlingguy.nginx,3.3.1, into a circuit directory.")
	ans.CommandLine.StringArrayVar(&inventories, "i", nil, "Inventory file (INI, YAML or JSON) or executable inventory script, or a directory of them, to fill in each play's hosts and login from. Give it once: for more than one, put them in one directory.")
	ans.CommandLine.StringArrayVar(&inventories, "inventory", nil, "Same as -i.")
	ans.CommandLine.BoolVar(&hostModules, "host-modules", false, "Run each module Conn3x has no step for from the Ansible installed on the host, through a script step, instead of leaving the task for review. Needs -out.")
	ans.Run = func(command.Meta) int {
		// Ansible merges every -i; reading only one would miss what the
		// others set, a secret's ties among it (#2220).
		if len(inventories) > 1 {
			fmt.Fprintln(os.Stderr, "Error: -i given more than once; Ansible merges them, and the converter reads one: put the inventories in one directory and give that")
			return 1
		}
		if len(inventories) == 1 {
			inventory = inventories[0]
		}
		if role != "" {
			return runConvertRole(role, out, playbook, inventory, hostModules, os.Stderr)
		}
		return runConvert(playbook, inventory, out, hostModules, stdout, os.Stderr)
	}
	var stateDir, sls, roster, pillarDir, masterConfig, grainsFile, saltOut string
	sal := command.Command{
		Name:  "salt",
		Short: "Convert Salt states into circuits",
		Long: `Translates the states a highstate, or one SLS, runs that Conn3x can show mean the same thing into circuit steps, in the order Salt runs them, and keeps every other state, commented out with a TODO(convert) line saying why, for you to finish.

STATE_DIR is the root of one file_roots environment, such as /srv/salt. Without -sls, the converter reads STATE_DIR/top.sls, its base environment only, and writes one circuit for each distinct list of SLS files a minion gets, in the order Salt runs them, so minions top.sls gives the same states share a circuit. With -roster, a salt-ssh roster, it works out which minions each target matches: glob, list, pcre and ipcidr targets, and compound ones made of those with and, or, not and parentheses, as Salt reads them. ipcidr matches on the roster's host, when that's an IP address. Each circuit's hosts are its minions, and its ssh block takes user, port and priv from the roster when its minions agree on them, and become from sudo: True, or when the roster leaves the user to Salt's default, root. A nodegroup or range target, another environment, a password in the roster, and settings that change how salt-ssh runs stay for review; a password is never copied. Without -roster, each circuit's hosts are a variable to set.

A top.sls or roster with Jinja, or another renderer, stays for review, as Salt renders it and the converter doesn't: no circuit is written from such a top.sls, and with such a roster each circuit's hosts are a variable to set.

-master-config, with -roster, names the Salt master config, such as /etc/salt/master, and reads only its roster_defaults: settings salt-ssh gives every roster entry, under the entry's own, key by key. A password in it is never copied either. The converter doesn't read master.d or included files, where a roster_defaults would replace this one's, and says so when there are some. Without it, when the roster leaves user, port or priv unset, a note says salt-ssh fills them from roster_defaults or its own ssh_user, ssh_port and ssh_priv, and that the converter assumed root, port 22 and a key you set.

-grains, with -roster, names a file of each minion's grains: the JSON salt '*' grains.items --out=json prints, an object for each minion, or one for all with --static. Grain targets, G@ and P@ in a compound target or match: grain and grain_pcre, are then matched on those grains as Salt's matchers do it: the target split at the delimiter, : unless the word names another, as G|@os|Debian does, the longest key first, nested keys and list items walked, and the rest matched as a glob, or for P@ as a Python regular expression, both lower-cased. Grains change, after an OS upgrade for one, so each target matched on them gets a note to convert again when they do. With -pillar, pillar targets, I@ and J@ and match: pillar, pillar_pcre and pillar_exact, are matched the same way on each minion's compiled pillar, secrets included; a target on a key that looks like a secret is shown without its pattern. Without -grains or -pillar, or on a minion with no grains in the file or a pillar that didn't compile, such a target stays for review, naming the minions it matches either way. A pillar target with a wildcard key, as in I@*:x, can match a secret under any name, so it is shown as written: keep secrets out of its pattern. In the pillar top file, a pillar target stays for review: Salt matches it against the pillar it had before compiling, which by default is none.

-sls names one SLS to convert instead, as state.sls takes it: nginx reads nginx.sls, or nginx/init.sls, and the files it includes, into one circuit whose hosts are a variable. -sls doesn't take -roster: without top.sls there's no target to match minions with. Today the states that convert are YAML states, include, extend and exclude, require and require_in, prereq as a prereq block, onfail as a rescue, use, the pkg and service states, file.managed, file.directory, file.absent and file.replace, user.present and group.present, cron.present, pkgrepo.managed and git.latest, and cmd.run with creates, unless or onlyif, or onchanges.

watch and listen on a service.running state become a handler that restarts the service, or reloads it with reload: True, notified by the states it watches. A watch handler runs at a flush written right after the service's step, where Salt restarts it, unless another handler is waiting there; a listen handler runs at the end, as Salt's does. On any other state, watch only orders. onchanges and onchanges_any on cmd.run become the command step's triggers.

Jinja in an SLS converts only as {% if %}, {% elif %} and {% else %} around whole states, each tag on its own line, testing grains['os_family'] against RedHat, Debian, Suse, Alpine or Arch, grains['os'] against Debian, Ubuntu, Rocky, AlmaLinux or Fedora, or grains['osmajorrelease'] against a number: each of those states' steps gets a when on the host's facts, read with a conn3x_host data source. Any other Jinja leaves the whole file for review.

-pillar, with -roster, names the pillar_roots directory, such as /srv/pillar, with its own top.sls. The converter compiles each roster minion's pillar as Salt does with the master config's defaults: the pillar top file's base targets matched as top.sls's are, each SLS's include merged first and its own keys over them, and each matched SLS merged over the ones before it, mappings key by key, all the way down, and anything else, lists too, replaced. It writes each minion's pillar to pillar/hosts/MINION.yaml beside the circuit, with a hierarchy.yaml, as host data. A pillar top.sls with Jinja or another renderer stays for review, and no minion's pillar is written. A pillar SLS with Jinja or another renderer, an include with defaults or key, or a relative one, a target the roster can't settle, a file with more than one YAML document or a mapping or list tagged as something else, such as !!set, and minion IDs that differ only in case leave the pillar of each minion they touch unwritten, with a note. A key whose name looks like a secret is never written, nor shown in a reason: one with password, passwd, passphrase, secret, token, credential, private, keyfile or keypair in it, a word of it that ends in key, pass, pwd or pw, as in ssh_key, apiKey, APIKey, privkey or db_pw, but for words such as monkey and compass, or auth, cert, pem, dsn, jwt, bearer, cookie, session, hash, otp or priv as a word of it. Nor is a value that looks like one, whatever its key: a PEM private key, a URL with a password in it, a crypt hash such as $6$..., or an AWS, GitHub, GitLab, Slack or sk- API token; a list holding one is left out whole. Put those in a SOPS-encrypted layer yourself. The pillar directory is written readable by its owner only. ` + salt.PillarPlainText + `

In an SLS, a YAML value that is only {{ pillar['a']['b'] }}, {{ pillar.get('k') }} or {{ salt['pillar.get']('a:b') }}, with or without a text default, becomes a host data reference on the step, provider::conn3x::hostdata(...).values["a"]["b"] when the value is text Salt reads back the same on every minion of the circuit. The file then names conn3x in required_providers, as a provider function needs. A minion without the key gets the default, through try(), as Salt gives it; pillar['a'] has none, so Salt fails to render the file there. pillar.get looks up k itself, colons and all; salt['pillar.get'] walks a:b. Any other print of pillar, a value that isn't text, a key that looks like a secret, or a minion whose pillar didn't convert leaves the whole file for review.

A file a state copies from the state tree, with a salt:// source, is read with file() from files/ beside the circuit. -out writes it there, at its path in the tree, less a leading files/ when nothing in the tree sits at the shorter path. A file.managed with template: jinja and a salt:// source becomes a template step, its template rewritten in templatefile syntax under templates/, when it uses only text, values from the state's context and defaults, grains['os_family'], the pillar prints above, {% if %} on a grain as above, and Jinja's comments and whitespace control. Other salt[...] calls stay for review. A file already there with other content is never replaced.

Exits 0 when every state converted, 3 when some need review, and 1 on errors.`,
	}
	// Optional to the parser so runConvertSalt can say what's missing.
	sal.CommandLine.PositionalArg(&stateDir, "STATE_DIR", true)
	sal.UsageOverride.Usage = "conn3x [global options] convert salt [-roster <FILE> [-pillar <DIR>] [-grains <FILE>] [-master-config <FILE>] | -sls <NAME>] [options] <STATE_DIR>"
	sal.CommandLine.StringVar(&sls, "sls", "", "The SLS to convert, as state.sls takes it, such as nginx or nginx.conf, instead of what top.sls gives.")
	sal.CommandLine.StringVar(&roster, "roster", "", "A salt-ssh roster, such as /etc/salt/roster, to match top.sls's targets against and take each circuit's hosts and login from.")
	sal.CommandLine.StringVar(&pillarDir, "pillar", "", "A pillar_roots directory, such as /srv/pillar, with its own top.sls, to compile each roster minion's pillar from and write as host data. Needs -roster.")
	sal.CommandLine.StringVar(&grainsFile, "grains", "", "Each roster minion's grains, as salt '*' grains.items --out=json prints them, to match grain targets with. Needs -roster.")
	sal.CommandLine.StringVar(&masterConfig, "master-config", "", "The Salt master config, such as /etc/salt/master, to read roster_defaults from, and nothing else. Needs -roster.")
	sal.CommandLine.StringVar(&saltOut, "out", "", "Write the circuit to this file instead of standard output, the files its states copy and render from the state tree to files/ and templates/ beside it, and with -pillar each minion's pillar to pillar/.")
	sal.Run = func(command.Meta) int {
		return runConvertSaltGrains(stateDir, sls, roster, pillarDir, masterConfig, grainsFile, saltOut, stdout, os.Stderr)
	}
	var controlRepo, puppetOut, puppetClass, puppetInventory, puppetFacts string
	var hieraOnly bool
	pup := command.Command{
		Name:  "puppet",
		Short: "Convert a Puppet control repo, one class, or a control repo's Hiera data, for Conn3x",
		Long: `Without -class or -hiera, converts a whole control repo, one circuit for each distinct list of classes its nodes get. The main manifest is environment.conf's manifest, manifests/ when it sets none: a file, or every .pp file in a directory and below it, read in the order of their paths, as Puppet reads them, so a.pp comes before a/z.pp, and dotfiles and dot directories skipped. A node gets the classes top-scope include, contain and require declare, in that order, then those of the node definition Puppet matches its certname to: include, contain, require and class { } with no parameters. With no node definition, every node gets the top-scope classes. Each list becomes a circuit of its classes, converted as -class converts them, one after the other.

-inventory names an OpenBolt inventory.yaml, version 2. A target's name is its certname, and it gets the node definition Puppet matches: a name, in any case, first, then a regex, then default, with strict hostname checking, as Puppet's default is. Its uri, or else its host, is its address, and its user, port and private-key log in, from the uri, then its own config, then its groups', each group's children over it and the earlier of them over the later, as OpenBolt merges them, with become, as the agent runs as root. A circuit runs on the targets that get exactly its classes. Without -inventory, each node definition gets a circuit, with a variable for its hosts. -facts, which then needs -inventory, gives each circuit its hosts' facts, as -class takes them.

These stay for review: a target whose certname has capitals, which Puppet refuses, one that matches no node definition when there's no default, which Puppet refuses the catalog of, one two regexes match, as Puppet doesn't promise which it takes, or one a regex may match that Ruby and the converter could read differently, such as with (?i), \h, a possessive quantifier or a class within a class, and one whose name has other characters than lower-case letters, digits, _, - and .; a target with a password, key data, run-as other than root, a setting without a value, a port that isn't a number from 1 to 65535, an OpenBolt plugin, a transport other than ssh, such as remote, or settings in more than one group; a node definition with node-scope variables, resource defaults, resources, class { } with parameters or other code; and top-scope code that may declare classes, such as include in an if or case, which every circuit carries a TODO(convert) note on. Classes from Hiera, at top scope or in a node definition, are each node's own: lookup('classes', Array[String], 'unique', []).include, include lookup(...), lookup(...).each |$c| { include $c } and hiera_include('classes') give the node the classes Hiera's levels give its certname, and with -facts its facts, where the statement stands, by the merge the lookup names, else lookup_options', else first, where hiera_include always merges unique, as OpenVox does: first takes the highest level's value, unique every level's from the highest down, lists flattened, without repeats, deep folds from the lowest level up, a list onto a list adding what it lacks and anything else taking the higher level's, and hash takes a value only one level sets. A nested list flattens, and a dotted key such as cfg.classes reads into the first level's value. A node whose classes a level sets by certname without -inventory, or by a fact without -facts, stays for review, and so does one whose catalog Puppet refuses, such as for no value and no default, a hash merge from two levels, one name where the lookup asks for an Array or each walks it, a default that isn't the Array its type asks for, or undef as the type or the merge with fewer than 4 arguments. A password or key is never copied, nor shown, even in a target's name. Two node definitions Puppet reads as one name, such as 'web1' and 'WEB1', or /^db\d/ and /db\d+$/, refuse every catalog, as does a node name with other characters than letters, digits, _, - and ., and then nothing converts.

With -class, translates the resources a Puppet class declares, and those of the classes and defined types it declares, into a circuit, in the order Puppet applies them, and marks every other resource with a TODO(convert) line saying why, for you to finish. No Puppet code is run, and neither Puppet nor Ruby is needed on the machine.

CONTROL_REPO is an environment directory. Classes and defined types are found where Puppet's autoloader finds them, on the modulepath environment.conf sets, modules/ when it sets none: ntp in ntp/manifests/init.pp, ntp::config in ntp/manifests/config.pp. include, contain and require declare a class once, where it's first declared, and class { 'x': } declares it with parameters. A class parameter takes the value class { } gives it, else CLASS::PARAM from the control repo's Hiera, read as -hiera reads it, else its default, as Puppet's automatic parameter lookup does; lookup('key'), with no data type or String, merge first or undef, and a default or none, reads Hiera the same way. A value one level with no placeholder sets, such as common.yaml, is every host's and becomes a literal. A ~ in Hiera gives a class parameter its default, as Puppet does, and lookup() undef, and a dotted key, such as lookup('ntp::opts.iburst'), reads into a value every host gets. One a level such as nodes/%{trusted.certname}.yaml sets per host is read at plan time from the host data -hiera -out hieradata writes beside the circuit, falling back to the default where it's unset, when it's text and the whole value of a file's content or mode, not a directory's, a user's comment or shell, or of a class or defined type's parameter that passes it on, and each value a host may get makes the same step but for that attribute; a service's ensure or enable, a cron's minute, hour, monthday, month or weekday, or a host's comment converts only when every value makes the same step, and nothing else takes a value that differs by host, such as a name, path, owner, URL, revision or link target, a user's uid, gid, groups, home or password, or anything of an exec; the circuit then names conn3x in required_providers, and reads each host's facts with a conn3x_host data source when the hierarchy names facts. A per-host value read any other way, such as in a title, a test or text, and a key that looks like a secret or holds one, interpolates what differs by host without -facts, or looks up a secret in an interpolation, or is merged by lookup_options, leave what reads them for review; with -facts, an interpolation of the host's facts, %{facts.x}, %{::x} and %{x}, its certname or a lookup is filled for each host, and Hiera classification fills it the same way; so does any lookup when the converter left a level of Hiera for review, such as a linked data directory, which may set the key, a dotted key with a space or a part of digits on a hash, which Puppet reads apart, a key set in more than 5,000 data files, a parameter with no default that no level sets, and lookup() of a key no level sets with no default. Without a hiera.yaml in the repo, a step that reads a default carries a TODO(convert) note, since Puppet looks it up in Hiera first. Defined types take $title and $name, and their resources come after the classes', as Puppet adds them to the catalog. if, unless, case and selectors on parameters and literals are settled at convert time, comparing text without regard to case as Puppet does. $list.each |$x| { } and each($list) |$i, $x| { } over a list or a hash the converter settles run the lambda once for each item, in order, as Puppet does, so what it declares becomes steps one after another: the item, or its index and the item, or a hash's key and value, or a [key, value] pair, each checked against a data type the lambda names, with the lambda's variables its own, which no qualified name such as $class::x reaches. An each over anything else, such as a fact without -facts, Hiera that differs by host, or a hash from Hiera or facts, whose key order the converter doesn't keep, or whose lambda sets resource defaults or renders template(), leaves what it declares for review. An if, unless or case whose tests are ==, != or in of text against $facts['os']['family'], ['os']['name'], ['os']['release']['full'] or ['major'], ['os']['distro']['codename'], ['os']['architecture'] or ['networking']['ip'], with !, and and or, gives the resources in it a when on each host's facts, read with a conn3x_host data source in Puppet's spelling, as -hiera reads them, where a host whose facts the spelling doesn't name fails the plan; anything else in such a branch, such as a class, a defined type, an assignment or a relationship with a resource outside it, stays for review, as does any other test on facts. -facts names a file of each host's facts: a JSON object with each certname's facts as puppet facts show --render-as json prints them. A fact read, test or selector that comes to the same on every host in it is settled at convert time, with a note to convert again when the facts change or a host joins; one that differs takes a when as above, or stays for review. So is a class parameter or lookup() that Hiera, its hierarchy filled with each host's certname and facts, gives every host in it the same; one that differs is read at plan time as above.

Resources go in the order Puppet applies them: of the ones whose dependencies are done, the one added to the catalog first. Dependencies are before, require, notify and subscribe, the arrows ->, ~>, <- and <~, the require function, a relationship with a class or a defined type's instance, which reaches every resource it contains, and the classes it contains with contain, but not those it only includes, and autorequires: a file on its parent directories, owner and group, a user on its groups, an exec on its cwd, user, group and command, and a package on its source. Puppet carries on past a failed resource with whatever doesn't depend on it, where a circuit stops the host at the failed step, and the circuit says so at the top.

Today package becomes a package step, with name and ensure present, installed, latest, absent or a version, and service a service step, with name, ensure running or stopped and enable true, false or mask, on systemd hosts. file becomes a file step for ensure file or present with content or a source, a directory step for ensure directory, a link step for ensure link with a target, and a file step with state absent for ensure absent; owner, group and mode carry over, a directory's mode with search added where it reads, as Puppet sets it, and validate_cmd becomes validate with % as %s. A source converts only as puppet:///modules/MODULE/PATH, a file in that module's files/, which is copied to files/MODULE/PATH beside the circuit with -out and read back with file(); one that leads out of files/, isn't UTF-8 text or looks like it holds a secret stays for review, and so does content that looks like one. A file whose content is epp('MODULE/PATH') becomes a template step reading templates/MODULE/PATH, as a .tftpl written beside the circuit with -out: text, <%= %> of text, a number, a boolean or undef, if, elsif, else and unless settled at convert time, each |$item| { } as a for, comments, and the trimming of <%- and -%>. The template reads its parameter tag's parameters, a class's variables by qualified name, such as $ntp::servers, and Hiera as above, a per-host value only printed whole, and the step takes the file's owner, group, mode and validate_cmd. content => template('MODULE/PATH'), one ERB file, becomes a template step the same way, read with Ruby's ERB trimming as Puppet renders it: <%= %> of @x, scope['x'] or scope.lookupvar('x'), with [] reads, which see the calling class's own variables too, if, elsif, else and unless, alone or with == or != a literal, as Ruby compares them, each do |item| as a for, comments, <%% and -%> and <%- trimming; a method call, scope.function_*, several files, inline_template, an unset @x and anything EPP leaves for review stay for review. Puppet refuses the catalog for a parameter missing, undeclared or of another type, or an empty if, and so does the converter. Any other Puppet, such as a function call, a loop's item tested, a list printed, the calling class's variables, a fact, a sized type, recursion, a computed path, a secret and inline_epp, stays for review. Where the step and Puppet differ, it carries a TODO(convert) note: a file or directory step creates a missing parent, which Puppet fails on; a step sets mode 0644, or 0755 for a directory, where Puppet leaves the mode of one already there; a link step stops at a regular file Puppet replaces; and a file step with state absent stops at a link or a directory, where Puppet removes the link and leaves the directory. exec becomes a command step run with sh from /, or from cwd, which goes in front of the command and its guards as cd: a list of words is run with exec, each word quoted, so sh hands the program the same words; path becomes PATH in environment, which a PATH in environment overrides, as Puppet does; user, environment and one creates path carry over; and unless and onlyif join into the step's unless, each guard in a sh of its own, creates checked first, then each unless, then each onlyif, as Puppet checks them; tries and try_sleep become a retry block. Puppet refuses the catalog for a command or guard that isn't fully qualified when there's no path, and so does the converter; with path, one that starts with a shell builtin, such as cd or export, stays for review, as Puppet looks it up as a program and fails. An exec with no unless, onlyif or creates, with only onlyif, refreshed by another resource without refreshonly, which Puppet runs again on each refresh, with refreshonly and nothing to refresh it, with returns other than 0, refresh, umask, group, timeout, or a provider other than posix or shell, with unless or onlyif and user, which Puppet runs as that user, with an environment name that looks like a secret's, or with a command, guard or title that may pass a secret on its command line, such as a flag named like a password or token, -p for most programs, wherever it sits, a user with a :, NAME=value named like a secret, an Authorization header, htpasswd -b or IDENTIFIED BY, stays for review, and its title isn't shown; the rest carry TODO(convert) notes on Puppet's 300-second timeout, the HOME, USER and LOGNAME it unsets, and checking that the command, which plans and state keep, holds no secret a tool takes as a plain argument. cron becomes a cron step in /etc/cron.d, mode 0600: minute, hour, monthday, month and weekday become schedule, * where unset, a list joined with commas, special becomes a macro such as @daily, and user and command carry over, with a TODO(convert) note to delete the job and its # Puppet Name: line from the user's crontab, or it runs twice; a name with other than letters, digits, - and _ becomes the file's name with - in their place. host becomes a line step on /etc/hosts, found by its name as the second field, with ip, name, host_aliases and comment as Puppet writes them, tab-separated, and ensure absent as state absent. yumrepo becomes a repository step for dnf with name, baseurl as url and priority, when gpgkey is a file:// path a file resource puts a source from a module's files/ at, which becomes key. apt::source, from puppetlabs-apt, becomes a repository step for apt with location as url, release as suites and repos as components, when key is a hash with name and a source from a module's files/ or the armored key as content. vcsrepo, from puppetlabs-vcsrepo, with provider git and ensure latest, or present with a revision, becomes a git step with source as repo, its path as dest, revision as ref, depth, identity as key_file, and submodules = true unless submodules is false; the converter maps these two by the parameters their modules document and doesn't read their code, so either stays for review when a file the converter reads, or the file of a class one of them includes, contains, requires or inherits from, followed in turn, defines a class or defined type of that name anywhere in it, or a module on the modulepath has a file that may define it, or the catalog has a class or defined type left for review, whose code may, and otherwise carries a TODO(convert) note to check the hosts get it from the Forge module. A cron command that may pass a secret, a % in a cron command, which Puppet leaves for cron to read as a line break, cron with ensure absent, environment or target, host with a target, yumrepo with gpgcheck or enabled 0, a gpgkey URL, mirrorlist or metalink, apt::source without release or with a key ID, a keyserver, a key URL, pin, architecture, include, allow_unsigned or source_format, vcsrepo with no ensure, or ensure present and no revision, which Puppet clones once and never moves, keep_local_changes, user, remote, force, bare or mirror, a yumrepo key file left for review, and a repository or git URL with a login, a token or a signed URL's signature, stay for review. user becomes a user step, with uid, gid as the group's name to group, groups, home, shell, comment and system; managehome becomes create_home, always written, since Puppet's default is false and a user step's is true; and membership minimum, Puppet's default, becomes append = true, and inclusive the whole list. A user with a password converts with a TODO(convert) note to set password_hash_wo, and the hash isn't copied. group becomes a group step, with gid and system. ensure absent, a numeric gid, purge_ssh_keys, expiry, roles and attributes on a user, and members and auth_membership on a group, stay for review. notify, subscribe, ~> and <~ make the refreshed resource's refresh a handler that its notifiers' steps notify, and a refresh of a class or a defined type's instance reaches every resource it contains. A flush goes right after the resource, where Puppet refreshes it, unless one there would run another handler early; then the handler runs once every step is done, with a TODO(convert) note. A service with ensure running gets a restart handler, or reload when restart is systemctl reload of the service, with a note that Puppet doesn't restart a service the same run started, where the handler does; one with no ensure gets try-restart, as Puppet restarts it only while it's running; and one with ensure stopped needs none, as Puppet doesn't restart it. A refreshonly exec becomes a command handler after the same checks as a step, its guards in front of its command, as a handler takes none. A refreshed package, exec or service that refreshes another stays for review, since Puppet passes the refresh on through it, as OpenVox did, and neither a step nor a handler can; a file doesn't pass one on, so its step notifies as any other. So does one refreshed by a resource left for review. A refreshonly exec refreshed only through a class with no resources, which Puppet never runs, converts to nothing, with a note. Resource defaults, such as File { mode => '0644' }, and a declaration's default: body apply as Puppet applies them: to the resources of that type the class declares after them, and to those of the defined types' instances it declares, which take every default the class sets, before or after the instance, for each attribute a resource doesn't set itself, even to undef; a default require, before, notify or subscribe orders and refreshes as the resource's own would. A resource they'd reach from the class that declares its class, or its params class, by dynamic scope, one in a class that code left for review, a function call the converter can't read, or a template it can't read whose tags may call one, may have declared first, one they reach only on the hosts that take a branch on facts, and one that takes a default for an attribute Puppet holds unique, such as a package's provider, stay for review, and so does what the main manifest's defaults, or those for Class or a defined type, may change. A class that inherits a params class, one whose body is assignments and branches of them, sees its variables as its own, and its parameters can default to them. Everything else stays for review: other resource types, other attributes, such as recurse, force, replace, backup and links, a symbolic mode, a restart command other than systemctl reload, and a resource a custom type in lib/ declares. A class whose code the reader doesn't take, such as map, a collector or a virtual resource, a class that inherits any other class, and a defined type with such code leave what they declare for review. A catalog Puppet would refuse, for a dependency cycle, a duplicate resource, a user, group, package, service, file, cron, host, yumrepo, apt::source, vcsrepo or defined type's instance with another's name or title, or for a package its name, provider and command, a class it can't find, a relationship with nothing, a variable set twice, a resource default set twice in one class outside branches, or a fail() it reaches, converts to nothing, with the reason; so does a fail() in a branch on facts, since Puppet then refuses the whole catalog on those hosts.

With -hiera, copies a control repo's Hiera 5 data into a host data directory that provider::conn3x::hostdata reads the way Hiera does, layer by layer, so each value still comes from the level Puppet takes it from. It reads no Puppet code; -class reads the same data for class parameters and lookup().

CONTROL_REPO is an environment directory, with hiera.yaml and data/. The environment's hierarchy comes first, then the hierarchy of each module on the modulepath environment.conf sets, modules/ when it sets none, that has its own hiera.yaml. Each level's path, or paths, becomes a line of hierarchy.yaml, and each data file it names is written at its path in the repo. %{trusted.certname} becomes {certname}, and the facts os.family, os.name, os.release.full, os.release.major, os.distro.codename, os.architecture, processors.count and networking.ip become {facts_os_family}, {facts_os_name}, {facts_os_release_full}, {facts_os_release_major}, {facts_os_distro_codename}, {facts_os_architecture}, {facts_processors_count} and {facts_networking_ip}. hierarchy.yaml lists the ones it uses, each with the expression that fills it from the host's conn3x_host data source in Puppet's spelling, such as RedHat for redhat, Rocky for rocky, and amd64 for x86_64 on Debian and Ubuntu. A host whose value Puppet reads from somewhere conn3x_host doesn't fails the plan rather than read the wrong file: os.release.full on Debian, which Puppet reads from /etc/debian_version, os.distro.codename on the Red Hat family, which Puppet reads from /etc/redhat-release, os.release.major on a host with no VERSION_ID, such as Debian testing, and any OS or architecture the expressions don't name. lookup_options with merge first, unique, hash or deep carry over as they are.

A key in a module's data outside that module's namespace is left out, as Hiera ignores it, and so is Hiera's global layer, /etc/puppetlabs/puppet/hiera.yaml, which isn't in the control repo. A value that interpolates is filled once, as Hiera fills it, where every host gets the same: %{} as nothing, %{literal('x')} as x, %{lookup('k')} and %{hiera('k')} as k's value as text, interpolated again, nothing where no level sets it, and %{alias('k')}, the whole value, as k's value of any type, not interpolated again, nothing where no level sets it, in text, lists and hash keys alike. A level with mapped_paths of a list fact, such as [facts.services, svc, "svc/%{svc}.yaml"], becomes a layer with a list placeholder, {list_facts_services}, which host data fills with one layer for each item of the list you pass it, [] for none, in order, as Hiera does, a number or boolean by its text; conn3x_host doesn't read such a fact, so -class reads those levels only with -facts, and Hiera classification by -facts too. These stay for review: a level with hiera-eyaml or another backend than yaml_data and json_data, glob, uri, mapped_paths of anything but a fact, or a placeholder on anything else; what a host's mapped list may name past an item that's undef, empty, a list or a hash, names a file other than by letters, digits and _ . @ -, or names another path, such as . or .., or past a list of more than 1,000; a mapped key named facts or trusted, where Puppet refuses every lookup; default_hierarchy; a value that interpolates what differs by host, such as %{facts.x}, %{::x}, %{x} or %{trusted.certname}, which host data doesn't fill, or %{scope('x')}, or that Puppet refuses, an alias in longer text or a lookup that reaches itself; interpolation in lookup_options, where Puppet refuses every lookup; a value Hiera's YAML 1.1 could read differently, such as yes, 0755 or a date, unless it's quoted; and a lookup_options pattern or option host data doesn't read. A data file that's a link isn't followed.

A key whose name or value looks like a secret is never written, by the same rules as convert salt -pillar; put those in a SOPS-encrypted layer. The directory is written readable by its owner only. ` + puppet.HieraPlainText + `

Exits 0 when everything converted, 3 when some need review, and 1 on errors.`,
	}
	pup.CommandLine.PositionalArg(&controlRepo, "CONTROL_REPO", true)
	pup.UsageOverride.Usage = "conn3x [global options] convert puppet [-inventory <FILE>] [-facts <FILE>] [-out <FILE>] <CONTROL_REPO>\n       conn3x [global options] convert puppet -class <NAME> [-facts <FILE>] [-out <FILE>] <CONTROL_REPO>\n       conn3x [global options] convert puppet -hiera -out <DIR> <CONTROL_REPO>"
	pup.CommandLine.StringVar(&puppetClass, "class", "", "The class to convert into a circuit, such as profile::web.")
	pup.CommandLine.StringVar(&puppetFacts, "facts", "", "Each host's facts, as a JSON object of what puppet facts show --render-as json prints on each, by certname, to settle facts at convert time. For a whole control repo, needs -inventory.")
	pup.CommandLine.StringVar(&puppetInventory, "inventory", "", "An OpenBolt inventory.yaml whose targets, by certname, the node definitions are matched against, to give each circuit its hosts and how to log in to them.")
	pup.CommandLine.BoolVar(&hieraOnly, "hiera", false, "Convert the control repo's Hiera data only, into a host data directory. Needs -out.")
	pup.CommandLine.StringVar(&puppetOut, "out", "", "Write the circuits to this file instead of standard output, and the files they read to files/ and templates/ beside it; with -hiera, the new directory to write the host data to.")
	pup.Run = func(command.Meta) int {
		return runConvertPuppet(controlRepo, hieraOnly, puppetClass, puppetInventory, puppetFacts, puppetOut, stdout, os.Stderr)
	}
	var cookbookDir, recipe, cookbookPath, chefOut, runList, nodesDir, chefEnv, policyLock, namedRunList, policyGroup string
	che := command.Command{
		Name:  "chef",
		Short: "Convert a Chef recipe into a circuit",
		Long: `Translates the resources a Chef recipe converges, and the recipes it includes, into circuit steps, in the order Chef converges them, and marks every other resource, and every file it can't follow, with a TODO(convert) line saying why, for you to finish. No Ruby is run, and none is needed on the machine.

COOKBOOK_DIR is a cookbook, with metadata.rb. -recipe names the recipe, as nginx or nginx::conf, nginx::default when it's left out. include_recipe splices the included recipe in where it's called, and a recipe already included adds nothing, as Chef does. The cookbooks metadata.rb depends on are found in -cookbook-path, a list of directories, or beside COOKBOOK_DIR without it; nothing is downloaded. Hosts are a variable to set. LIST.each do |x| over literal text and numbers repeats its body for each item, in order, as Chef does. A loop over anything else, such as node['users'].each, and a loop in a loop leave the whole file for review. The loops of a run may make at most 10,000 resources and attribute sets, or 16 MiB of values, between them, and its resources, loops or not, may number at most 250,000, or hold 64 MiB once their attribute reads are settled, counting the text "#{}" builds, each cookbook_file and template source read, and a template's source again for each distinct render of it, by its variables, which resources that render it alike share; past either, no recipe of the run converts. In a chef-repo the loop budget covers every node's run, with nodes that share a run list counted once, and the 250,000 and 64 MiB cover the runs of the first node of each run list; the other nodes' runs, compiled only to be compared with the first, may hold at most 20,000,000 resources, or 256 MiB, between them.

Today the resources that convert are package, with package_name and action :install, :upgrade, :remove or :nothing, and service, with service_name and action :start, :stop, :enable, :disable or :nothing, on systemd hosts; file, with content, and cookbook_file, with a source found only in files/default/ or files/, each a file step; remote_file, with an http or https source and a 64-digit SHA-256 checksum, a download step; directory, with recursive; and link, a symbolic one, with to. Each takes path, owner, group and mode, but link takes no owner, group or mode, and action :create, :delete or :nothing, but remote_file takes no :delete. -out writes the files cookbook_file copies to files/COOKBOOK/ beside the circuit, which reads them with file(). A resource of these with any other value, such as a version or action :restart, or with a property Chef has that the converter doesn't take, such as a package's options, stays for review on its own, and so does any other resource Chef has, such as log, apt_update or mount; the rest of the run converts around it. Where Chef and a step differ, as without mode, where Chef leaves an existing file's mode and a step sets 0644, or 0755 for a directory, the step gets a TODO(convert) note.

execute and bash with creates or a not_if become command steps. The command, or bash's code, runs in cwd, or in / as Chef runs it, as user, with environment, and the guards become the step's unless, each run in a sh -c of its own as Chef runs it, where any not_if that succeeds, or any only_if that fails, skips the command. One with neither stays for review: Chef runs one with no guard on every converge, and a command step only once, and a step fails while its guards still say to run it, which only_if alone, such as only_if 'which docker', would do on every apply. So does a guard Chef would run as another user or with an environment other than the resource's, which an unless can't, such as an execute's guard when the execute sets user: an execute's guards inherit its cwd, environment and user, and a bash's, or any with guard_interpreter :default, none of them. On other resources they become a probe the step's only_if reads, but not in an if or case. ignore_failure stays for review. An execute's or bash's title, often the command itself, is never shown: its step is named for its line, as execute_line_17, and a reason calls it execute[…].

user becomes a user step, with uid, gid as a group's name, home, shell, comment, system, manage_home, a crypt hash in password, which goes in password_hash_wo, and action :create, [:create, :lock] or [:create, :unlock]. Chef's manage_home defaults to false and a step's create_home to true, so create_home is always written. group becomes a group step, with gid and system. Chef empties a group's members on every converge unless the resource lists them or sets append true, and a group step leaves them alone: such a group converts with a TODO(convert) note, or stays for review when it's one that commonly grants privileges, such as sudo, wheel or docker. A group with members, :remove, :modify, :manage, :lock or :unlock alone, a numeric gid on a user, and a second resource for the same user or group stay for review.

cron_d and cron become cron steps, each a file of its own in /etc/cron.d, with command, user, and minute, hour, day, month and weekday as numbers, *, ranges, steps and lists of them, or cron_d's predefined_value or cron's time as an @ schedule, such as @daily. A cron_d step writes the file Chef does, 0600 so only root can read it, or 0644 when cron_d sets that mode, and any other mode stays for review; a cron job Chef keeps in the user's crontab, and a TODO(convert) note says to delete it from there. A command with a %, or one that looks like it holds a secret, such as mysql's -p, --password, a user:password login, a variable named like a secret or a token in a URL, stays for review. apt_repository, with uri, distribution, components and a key from the cookbook's files/, and yum_repository, with baseurl, priority and a gpgkey file:// path that a cookbook_file of the run puts the key at, become repository steps; -out writes their keys beside the circuit too. A key given as a URL, or as a key ID to look up on a keyserver, gpgcheck or enabled false, mirrorlist and metalink stay for review. git, with repository, revision, depth, enable_submodules and user, becomes a git step, which checks out the commit detached, where Chef checks a branch out on a local branch of its name; checkout_branch and action :checkout stay for review. A URL with a login or a token in it stays for review, and isn't shown, and so does a second resource for the same cron.d file, repository or checkout, or a file, cookbook_file, template, remote_file or link at a path a cron or repository step writes, such as /etc/cron.d/NAME or /etc/apt/sources.list.d/NAME.sources.

notifies and subscribes, :delayed or :immediately, become handlers the resource's step notifies: :restart on a service, a restart handler; :reload, a try-reload handler, which leaves a stopped unit stopped, as Chef does; and :run on an execute or bash with action :nothing and no guards, a handler with a command block. supports is taken, as Chef's systemd provider ignores it. Handlers run once, in the order Chef first queues them, at the end, or at a flush right after a step whose :immediately notifications are all that's pending there; elsewhere they wait for the end with a TODO(convert) note, and so do handlers Chef can run in another order. A notification is found as Chef finds it, by type and name exactly; one the converter can't tell, one to a resource left for review, any other action, and a notification from a resource that does nothing unless notified leave the resource whose block has it for review. :before, to run an execute or bash, becomes a prereq unless the step has guards. A handler's notes say that the first apply runs it once, and, unless it runs only at flushes, that where a resource fails, Chef still runs the delayed notifications queued before it, where Conn3x runs the handler on the next apply in which every step above it succeeds, and a failed first apply leaves it to run by hand.

Attributes are read from the attribute files of every cookbook of the run, a cookbook's dependencies first, by name, and in each default.rb first, then the rest by name, and from node.default, node.normal, node.override and the force_ levels in a recipe, where they take effect for the resources below them, as Chef compiles the run. They merge in Chef's order of precedence, as Cinc merges them: hashes key by key, two arrays within the default levels, or within the override levels, as their union, and anything else replaced by the higher level. A node['a']['b'] read in a resource's name, a property, a guard or a notification, or put in text with #{}, becomes the literal Chef would read there. A read stays for review, and so does the resource it's in, where the value is an automatic one, from Ohai or chef-client, such as platform or name, which differs by host; where no attribute file or recipe of the run sets it; where it's set from such a value or in a platform branch; where a normal-level set later in the run covers it, since Chef keeps normal attributes on the node and every run after the first reads that value; or where its key or its value looks like a secret, such as password or a URL with a login, and the value is never shown.

template, with its source only in templates/default/ or templates/, becomes a template step with variables, owner, group, mode, and sensitive as write_only; -out writes the .tftpl. The ERB, trimmed as Chef's Erubis trims it, may print variables, node reads and a list's items, with if, elsif, else, unless and == or != on them; anything else stays for review.

if and unless on platform? or platform_family?, and case on node['platform'] or node['platform_family'], give the steps inside them a when on the host's conn3x_host facts, read through a data source the circuit adds: Ohai's platform and platform_family as Cinc gives them on Debian and Rocky Linux, debian and debian, or rocky and rhel. A host with any other os_id fails the plan rather than take a branch Chef might not. A case on an attribute the run sets is settled at convert time, and a case on any other value leaves what's in it for review. A notification between resources under different branches stays for review.

A recipe is read, not run, so a call the converter doesn't know could add, drop or change any resource as Chef compiles the run, in that recipe or any other: a name Chef has no resource for, a property Chef doesn't have for the resource, a resource that converges as Chef compiles the run, with compile_time anything but false, or hostname or ohai_hint, which do unless they set compile_time false, another resource, a property, a guard or a notification written as a Ruby block, an if on anything but the platform, include_recipe in an if, case or loop, setting an attribute without node., or Ruby such as send or eval. Any of these, at any depth, leaves the whole file for review, and then no recipe of the run converts. So does Ruby Chef loads into every run before any recipe, from each cookbook of the run: libraries, custom resources, definitions, Ohai plugins, an attribute file, in attributes/ or attributes.rb, that does more than set attributes, in platform branches or not, an attributes.rb beside attributes/, a subdirectory of attributes/ or recipes/, a recipe.rb or other recipe at the cookbook's top, a YAML or JSON recipe, a link to a directory such as recipes/ or attributes/, which Chef doesn't look in, or a metadata.rb the converter doesn't follow. Every file read must be in its cookbook's directory: a link out of it, or a FIFO or device, is an error.

With -run-list or -nodes, CHEF_REPO is a chef-repo, with cookbooks/, roles/ and environments/, in JSON or Ruby. Roles expand and attributes merge as Cinc does them, and -environment wins over a node's chef_environment, as -E does. -run-list gives one circuit whose hosts are a variable. -nodes reads node JSON, as knife node show -l -F json prints it, into one circuit for each distinct list of recipes, each node a host at its ipaddress or fqdn; its normal attributes count, and its automatic ones settle Ohai reads. A read that differs by node becomes host data in attributes/hosts/NODE.yaml. A missing role, recipe or environment is an error; a role cycle, a node with a policy_name or policy_group, and a role or environment the converter can't read stay for review. data_bag_item('users', 'deploy')['shell'] reads data_bags/users/deploy.json as a literal. A whole item, a missing one, an encrypted or chef-vault item, and a value that looks like a secret stay for review, and so does any read from a bag or item whose name looks like a secret's, such as a bag called secrets, however plain the item; nothing is decrypted.

With -policy, CHEF_REPO is the directory a Policyfile.lock.json, as chef install or cinc install writes it, takes its cookbooks from, and -policy-group is the policy group the hosts are in, as their policy_group gives it. The lock's run_list, or the named run list -named-run-list gives, becomes one circuit whose hosts are a variable, a recipe listed twice converging once. Its default_attributes and override_attributes merge as a role's do, with the policy group's key, where it's a hash, merged over the rest, arrays replaced, as Cinc hoists it. A cookbook the lock gives a path source is read from there, which must be in CHEF_REPO; any other is found by name in -cookbook-path, or CHEF_REPO/cookbooks without it; nothing is downloaded, and a cookbook whose version isn't the one the lock gives gets a TODO(convert) note. A role in the run list, a cookbook cookbook_locks doesn't hold, and a named run list the lock doesn't have are errors, as Chef fails the run. A lock that includes other policies, with include_policy, stays for review. The lock is read, never Policyfile.rb, which is Ruby: -policy Policyfile.rb reads the Policyfile.lock.json beside it, and without one stays for review, to run chef install, or cinc install, first.

Exits 0 when every resource converted, 3 when some need review, and 1 on errors.`,
	}
	che.CommandLine.PositionalArg(&cookbookDir, "COOKBOOK_DIR", true)
	che.UsageOverride.Usage = "conn3x [global options] convert chef [-recipe <NAME>] [-cookbook-path <DIRS>] [-out <FILE>] <COOKBOOK_DIR>\n       conn3x [global options] convert chef (-run-list <LIST> | -nodes <DIR>) [-environment <NAME>] [options] <CHEF_REPO>\n       conn3x [global options] convert chef -policy <LOCK> -policy-group <NAME> [-named-run-list <NAME>] [options] <CHEF_REPO>"
	che.CommandLine.StringVar(&runList, "run-list", "", "A run list, such as role[web],recipe[ntp], to convert from CHEF_REPO into one circuit.")
	che.CommandLine.StringVar(&nodesDir, "nodes", "", "A directory of node JSON to convert from CHEF_REPO, one circuit for each distinct list of recipes.")
	che.CommandLine.StringVar(&policyLock, "policy", "", "A Policyfile.lock.json to convert into one circuit, with cookbooks from CHEF_REPO.")
	che.CommandLine.StringVar(&policyGroup, "policy-group", "", "The policy group the policy's hosts are in, as their policy_group.")
	che.CommandLine.StringVar(&namedRunList, "named-run-list", "", "The policy's named run list to convert in place of its run_list, as chef-client's -n.")
	che.CommandLine.StringVar(&chefEnv, "environment", "", "The environment, over each node's chef_environment, as chef-client's -E.")
	che.CommandLine.StringVar(&recipe, "recipe", "", "The recipe to convert, such as nginx or nginx::conf; the cookbook's default recipe when left out.")
	che.CommandLine.StringVar(&cookbookPath, "cookbook-path", "", "Directories to find the cookbooks metadata.rb depends on in, such as a berks vendor directory, separated as in PATH. The directory COOKBOOK_DIR is in without it.")
	che.CommandLine.StringVar(&chefOut, "out", "", "Write the circuit to this file instead of standard output.")
	che.Run = func(command.Meta) int {
		if policyLock != "" || policyGroup != "" || namedRunList != "" {
			return runConvertChefPolicy(cookbookDir, recipe+runList+nodesDir+chefEnv, policyLock, namedRunList, policyGroup, cookbookPath, chefOut, stdout, os.Stderr)
		}
		if runList != "" || nodesDir != "" || chefEnv != "" {
			return runConvertChefRepo(cookbookDir, recipe, runList, nodesDir, chefEnv, cookbookPath, chefOut, stdout, os.Stderr)
		}
		return runConvertChef(cookbookDir, recipe, cookbookPath, chefOut, stdout, os.Stderr)
	}
	return command.Command{
		Name:     "convert",
		Short:    "Convert configuration from another tool into circuits",
		Long:     "Converts configuration written for another tool. Today that is Ansible playbooks and roles, Salt states, Chef recipes, and Puppet classes and Hiera data.",
		GroupID:  command.OtherCommandGroup.ID,
		Commands: []command.Command{ans, sal, pup, che},
	}
}

// runConvertChef writes the circuit for a cookbook's recipe.
func runConvertChef(dir, recipe, path, out string, stdout, stderr io.Writer) int {
	if dir == "" {
		fmt.Fprintln(stderr, "Error: a cookbook directory is required, as in: conn3x convert chef -recipe nginx cookbooks/nginx")
		return 1
	}
	dirs := filepath.SplitList(path)
	if path == "" {
		// Absolute first, or "." would look for its dependencies in itself.
		abs, err := filepath.Abs(dir)
		if err != nil {
			fmt.Fprintf(stderr, "Error: %s\n", err)
			return 1
		}
		dirs = []string{filepath.Dir(abs)}
	}
	res, err := chef.Convert(dir, recipe, dirs)
	return chefOutput(res, err, out, stdout, stderr)
}

// runConvertChefRepo writes the circuits for a chef-repo's run list, or
// for its nodes.
func runConvertChefRepo(dir, recipe, runList, nodes, env, path, out string, stdout, stderr io.Writer) int {
	switch {
	case dir == "":
		fmt.Fprintln(stderr, "Error: a chef-repo directory is required, as in: conn3x convert chef -nodes nodes .")
		return 1
	case recipe != "" || (runList == "") == (nodes == ""):
		fmt.Fprintln(stderr, "Error: a chef-repo takes one of -run-list or -nodes, and no -recipe")
		return 1
	}
	res, err := chef.ConvertRepo(dir, runList, nodes, env, filepath.SplitList(path))
	return chefOutput(res, err, out, stdout, stderr)
}

// runConvertChefPolicy writes the circuit for a Policyfile.lock.json;
// other is any other chef-repo or recipe flag given, which it refuses.
func runConvertChefPolicy(dir, other, lock, named, group, path, out string, stdout, stderr io.Writer) int {
	if dir == "" || lock == "" || group == "" || other != "" {
		// Chef refuses an environment with a policy, and runs no other list.
		fmt.Fprintln(stderr, "Error: a policy takes -policy, -policy-group and a chef-repo directory, and no -recipe, -run-list, -nodes or -environment, as in: conn3x convert chef -policy Policyfile.lock.json -policy-group prod .")
		return 1
	}
	res, err := chef.ConvertPolicy(dir, lock, named, group, filepath.SplitList(path))
	return chefOutput(res, err, out, stdout, stderr)
}

// chefOutput writes what convert chef made, to out or stdout.
func chefOutput(res convert.Result, err error, out string, stdout, stderr io.Writer) int {
	switch {
	case err == nil && out == "":
		if len(res.Files) > 0 {
			fmt.Fprintf(stderr, "Warning: the circuit reads %d files its cookbook_file, template and repository resources copy from the cookbooks, or its host data, from files/, templates/ and attributes/ beside it; convert with -out to write them there.\n", len(res.Files))
		}
		_, err = stdout.Write(res.HCL)
	case err == nil:
		if err = writeFiles(res.Files, filepath.Dir(out)); err == nil {
			err = writeNew(out, res.HCL, 0o644)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "Error: %s\n", err)
		return 1
	}
	return convert.Report(res, stderr, true)
}

// runConvertPuppet writes the circuits for a control repo, or the
// circuit for a class, or a control repo's Hiera data as host data into
// a new directory, readable by its owner
// only, since it may hold a secret the converter didn't spot.
func runConvertPuppet(repo string, hiera bool, class, inventory, facts, out string, stdout, stderr io.Writer) int {
	switch {
	case repo == "":
		fmt.Fprintln(stderr, "Error: a control repo directory is required, as in: conn3x convert puppet -inventory inventory.yaml .")
		return 1
	case hiera && class != "":
		fmt.Fprintln(stderr, "Error: convert puppet takes -class or -hiera, not both, as in: conn3x convert puppet -class profile::web . or conn3x convert puppet -hiera -out hieradata .")
		return 1
	case inventory != "" && (hiera || class != ""):
		fmt.Fprintln(stderr, "Error: -inventory is for a whole control repo, without -class or -hiera, as in: conn3x convert puppet -inventory inventory.yaml .")
		return 1
	case facts != "" && hiera:
		fmt.Fprintln(stderr, "Error: -facts settles what Puppet code reads, and -hiera reads none, as in: conn3x convert puppet -class profile::web -facts facts.json .")
		return 1
	case !hiera:
		var res convert.Result
		var err error
		if class != "" {
			res, err = puppet.ConvertClassFacts(repo, class, facts)
		} else {
			res, err = puppet.ConvertRepo(repo, inventory, facts)
		}
		switch {
		case err == nil && out == "":
			if len(res.Files) > 0 {
				fmt.Fprintf(stderr, "Warning: the circuit reads %d files its file resources copy from the modules' files/ and templates/, from files/ and templates/ beside it; convert with -out to write them there.\n", len(res.Files))
			}
			_, err = stdout.Write(res.HCL)
		case err == nil:
			if err = writeFiles(res.Files, filepath.Dir(out)); err == nil {
				err = writeNew(out, res.HCL, 0o644)
			}
		}
		if err != nil {
			fmt.Fprintf(stderr, "Error: %s\n", err)
			return 1
		}
		return convert.Report(res, stderr, true)
	case out == "":
		fmt.Fprintln(stderr, "Error: -hiera needs -out, the new directory to write the host data to, as in: conn3x convert puppet -hiera -out hieradata .")
		return 1
	}
	if entries, err := os.ReadDir(out); err == nil && len(entries) > 0 {
		fmt.Fprintf(stderr, "Error: %s already has files in it; choose a new directory, so nothing in it is replaced\n", out)
		return 1
	}
	res, err := puppet.ConvertHiera(repo)
	if err == nil {
		err = os.MkdirAll(out, 0o700)
	}
	for _, p := range slices.Sorted(maps.Keys(res.Files)) {
		if err != nil {
			break
		}
		path := filepath.Join(out, filepath.FromSlash(p))
		if err = os.MkdirAll(filepath.Dir(path), 0o700); err == nil {
			err = writeNew(path, res.Files[p], 0o600)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "Error: %s\n", err)
		return 1
	}
	return convert.Report(res, stderr, true)
}

func runConvertSalt(dir, sls, roster, pillar, out string, stdout, stderr io.Writer) int {
	return runConvertSaltMaster(dir, sls, roster, pillar, "", out, stdout, stderr)
}

func runConvertSaltMaster(dir, sls, roster, pillar, master, out string, stdout, stderr io.Writer) int {
	return runConvertSaltGrains(dir, sls, roster, pillar, master, "", out, stdout, stderr)
}

func runConvertSaltGrains(dir, sls, roster, pillar, master, grains, out string, stdout, stderr io.Writer) int {
	switch {
	case dir == "":
		fmt.Fprintln(stderr, "Error: a state tree directory is required, as in: conn3x convert salt -roster /etc/salt/roster /srv/salt")
		return 1
	case sls != "" && roster != "":
		fmt.Fprintln(stderr, "Error: -sls doesn't take -roster: the roster's minions are matched against top.sls, so drop -sls to convert what top.sls gives them")
		return 1
	case pillar != "" && roster == "":
		fmt.Fprintln(stderr, "Error: -pillar needs -roster: Salt compiles pillar for each minion, and the roster names them")
		return 1
	case master != "" && roster == "":
		fmt.Fprintln(stderr, "Error: -master-config needs -roster: only its roster_defaults is read, and they're settings for the roster's minions")
		return 1
	case grains != "" && roster == "":
		fmt.Fprintln(stderr, "Error: -grains needs -roster: grains are each minion's, and the roster names the minions")
		return 1
	}
	var res convert.Result
	var err error
	if sls == "" {
		res, err = salt.ConvertTopGrains(dir, roster, pillar, master, grains)
	} else {
		res, err = salt.Convert(dir, sls)
	}
	switch {
	case err == nil && out == "":
		if len(res.Files) > 0 {
			fmt.Fprintf(stderr, "Warning: the circuit reads %d files its states copy or render from the state tree, or its pillar, from files/, templates/ and pillar/ beside it; convert with -out to write them there.\n", len(res.Files))
		}
		_, err = stdout.Write(res.HCL)
	case err == nil:
		if err = writeFiles(res.Files, filepath.Dir(out)); err == nil {
			err = writeNew(out, res.HCL, 0o644)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "Error: %s\n", err)
		return 1
	}
	return convert.Report(res, stderr, true)
}

// writeFiles writes the files a circuit reads beside it. Each is checked
// before any is written: one already there with other content may be
// someone's own, so it stops the run instead of being replaced. Everything
// goes through dir as an os.Root, so a link already in it, such as a
// files/ that points elsewhere, can't lead a write out of it.
func writeFiles(files map[string][]byte, dir string) error {
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	if len(paths) == 0 {
		return nil
	}
	// On a filesystem that ignores case or normalizes names, as macOS and
	// Windows do by default, Motd and motd, or café in NFC and NFD, are
	// one file, and the second would replace the first. A file whose name
	// is another's directory fails partway, so both are refused before
	// anything is written.
	fold := cases.Fold()
	key := func(p string) string { return fold.String(norm.NFC.String(p)) }
	for i, p := range paths {
		kp := key(p)
		for _, q := range paths[i+1:] {
			kq := key(q)
			switch {
			case kp == kq:
				return fmt.Errorf("%s and %s differ only by case or Unicode form, and would be one file on a filesystem that ignores those; rename one and convert again", p, q)
			case strings.HasPrefix(kq, kp+"/") || strings.HasPrefix(kp, kq+"/"):
				return fmt.Errorf("%s and %s can't both be written: one would be a file where the other needs a directory; rename one and convert again", p, q)
			}
		}
	}
	// dir itself, if new, is made as before, not with pillar's mode.
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer r.Close()
	for _, p := range paths {
		have, err := r.ReadFile(filepath.FromSlash(p))
		switch {
		case err == nil && !bytes.Equal(have, files[p]):
			return fmt.Errorf("%s already exists with other content; move it aside, or convert into another directory", filepath.Join(dir, filepath.FromSlash(p)))
		case err != nil && !errors.Is(err, os.ErrNotExist):
			return rootErr(filepath.Join(dir, filepath.FromSlash(p)), err)
		}
	}
	for _, p := range paths {
		rel := filepath.FromSlash(p)
		// Salt's pillar, under pillar/, and Chef's node attributes, under
		// attributes/, may hold secrets the converter didn't spot: only its
		// owner reads them.
		dirMode, mode := os.FileMode(0o755), os.FileMode(0o644)
		if strings.HasPrefix(p, "pillar/") || strings.HasPrefix(p, "attributes/") {
			dirMode, mode = 0o700, 0o600
		}
		if err := r.MkdirAll(filepath.Dir(rel), dirMode); err != nil {
			return rootErr(filepath.Join(dir, rel), err)
		}
		// Written beside its path under a random name, made new, and
		// renamed over it, as writeNew does with CreateTemp: a fixed name
		// could be one of the files written, or one of the user's.
		tmp := filepath.Join(filepath.Dir(rel), ".conn3x-convert-"+rand.Text())
		f, err := r.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err != nil {
			return err
		}
		_, err = f.Write(files[p])
		if err == nil {
			err = f.Chmod(mode)
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err == nil {
			err = r.Rename(tmp, rel)
		}
		if err != nil {
			_ = r.Remove(tmp)
			return err
		}
	}
	return nil
}

// rootErr is err, from os.Root on path, saying why when the path leads
// out of the directory. os.Root's error for that isn't exported, so its
// text is matched.
func rootErr(path string, err error) error {
	if strings.Contains(err.Error(), "path escapes from parent") {
		return fmt.Errorf("%s: %w; the converter writes nothing outside the directory it converts into", path, err)
	}
	return err
}

func runConvert(playbook, inventory, out string, hostModules bool, stdout, stderr io.Writer) int {
	if playbook == "" {
		fmt.Fprintln(stderr, "Error: a playbook path is required, as in: conn3x convert ansible site.yml")
		return 1
	}
	if hostModules && out == "" {
		fmt.Fprintln(stderr, "Error: -host-modules needs -out: the program its steps run is written beside the output, as in: conn3x convert ansible -host-modules -out site.tf site.yml")
		return 1
	}
	// Role directories go beside the file, so they need one.
	opts := ansible.Options{Roles: out != "", HostModules: hostModules}
	if inventory != "" {
		inv, err := ansible.ReadInventoryRunningScripts(inventory, nil, stderr)
		if err != nil {
			// An inventory script's stderr is in err, so escape it as run does.
			fmt.Fprintf(stderr, "Error: %s\n", termsafe.Escape(err.Error()))
			return 1
		}
		for _, w := range inv.Warnings {
			fmt.Fprintf(stderr, "Warning: %s\n", termsafe.Escape(w))
		}
		for _, f := range inv.VaultFiles() {
			fmt.Fprintf(stderr, "Warning: %s is encrypted with Ansible Vault, which the converter can't read, so its variables are left unset.\n", f)
		}
		opts.Inventory = inv
	}
	res, err := ansible.ConvertWith(playbook, opts)
	if err != nil {
		fmt.Fprintf(stderr, "Error: %s\n", err)
		return 1
	}
	if out == "" {
		_, err = stdout.Write(res.HCL)
	} else {
		// Another program of that name may be someone's own: never replace it.
		if ours, ok := res.Files[ansible.HostModuleFile]; ok {
			path := filepath.Join(filepath.Dir(out), ansible.HostModuleFile)
			if have, rerr := os.ReadFile(path); rerr == nil && !bytes.Equal(have, ours) {
				fmt.Fprintf(stderr, "Error: %s already exists and isn't the program this version of Conn3x writes; move it aside, or convert into another directory\n", path)
				return 1
			}
		}
		var kept []string
		kept, err = writeRoles(res.Files, filepath.Dir(out), stderr)
		// Said in the file too: a module block there calls a directory this
		// run didn't write, and the line on stderr is soon gone.
		var note bytes.Buffer
		for _, top := range kept {
			fmt.Fprintf(&note, "# TODO(convert): %s already had files, so this run didn't write it. Check it's the circuit you expect before you apply.\n", top)
		}
		if err == nil {
			err = writeNew(out, append(note.Bytes(), res.HCL...), 0o644)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "Error: %s\n", err)
		return 1
	}
	return convert.Report(res.Result, stderr, len(res.Files) > 0)
}

// writeNew writes path, with mode, by renaming a new file over it, so a
// link already at path is replaced rather than written through. A missing
// parent is made as writeFiles and writeRoles make it, so -out into a new
// directory works whether or not the run had other files to write.
func writeNew(path string, b []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".conn3x-convert-*")
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Chmod(mode)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}

// writeRoles writes the circuit directory of each role a playbook runs.
// One that already has files is kept as it is, since it may hold edits, and
// returned so the caller can say so.
func writeRoles(files map[string][]byte, dir string, stderr io.Writer) ([]string, error) {
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	kept := map[string]bool{}
	var keptDirs []string
	for _, p := range paths {
		top, _, _ := strings.Cut(p, "/")
		if _, done := kept[top]; !done {
			if st, err := os.Lstat(filepath.Join(dir, top)); err == nil && st.Mode()&os.ModeSymlink != 0 {
				return nil, fmt.Errorf("%s is a link; a role's circuit is written to a directory of its own, so remove the link or convert somewhere else", filepath.Join(dir, top))
			}
			entries, err := os.ReadDir(filepath.Join(dir, top))
			kept[top] = err == nil && len(entries) > 0
			if kept[top] {
				keptDirs = append(keptDirs, top)
				fmt.Fprintf(stderr, "Kept %s, which already has files, so this run didn't write it: check it's the circuit you expect. Convert into a new directory to see the role's circuit as it converts now.\n", top)
			}
		}
		if kept[top] {
			continue
		}
		path := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(path, files[p], 0o644); err != nil {
			return nil, err
		}
	}
	return keptDirs, nil
}

// runConvertRole converts a role into a new circuit directory. It never
// writes into a directory that already has files, so nothing is replaced.
func runConvertRole(role, out, playbook, inventory string, hostModules bool, stderr io.Writer) int {
	switch {
	case playbook != "":
		fmt.Fprintln(stderr, "Error: give a playbook or -role, not both")
		return 1
	case inventory != "":
		fmt.Fprintln(stderr, "Error: -i doesn't go with -role: a role has no hosts of its own, so set them where you call its circuit")
		return 1
	case out == "":
		fmt.Fprintln(stderr, "Error: -role needs -out, the new directory to write the circuit to, as in: conn3x convert ansible -role roles/web -out circuit-web")
		return 1
	}
	if entries, err := os.ReadDir(out); err == nil && len(entries) > 0 {
		fmt.Fprintf(stderr, "Error: %s already has files in it; choose a new directory, so nothing in it is replaced\n", out)
		return 1
	}
	var galaxy *ansible.GalaxyRole
	if _, err := os.Stat(role); errors.Is(err, os.ErrNotExist) && ansible.IsGalaxyRole(role) {
		tmp, err := os.MkdirTemp("", "conn3x-galaxy-*")
		if err != nil {
			fmt.Fprintf(stderr, "Error: %s\n", err)
			return 1
		}
		defer os.RemoveAll(tmp)
		g, err := ansible.FetchGalaxyRole(context.Background(), role, tmp)
		if err != nil {
			fmt.Fprintf(stderr, "Error: %s\n", err)
			return 1
		}
		fmt.Fprintf(stderr, "Downloaded %s %s from %s.\n", g.Name, g.Version, g.Repo)
		galaxy, role = &g, g.Dir
	}
	res, err := ansible.ConvertRoleWith(role, ansible.Options{HostModules: hostModules})
	if err != nil {
		fmt.Fprintf(stderr, "Error: %s\n", err)
		return 1
	}
	if galaxy != nil {
		res.Files["README.md"] = append(res.Files["README.md"], fmt.Sprintf("\n## Source\n\nConverted from the Galaxy role [`%s`](https://galaxy.ansible.com/ui/standalone/roles/%s/), version `%s`, downloaded from %s.\n", galaxy.Name, strings.Replace(galaxy.Name, ".", "/", 1), galaxy.Version, galaxy.Repo)...)
	}
	for p, b := range res.Files {
		path := filepath.Join(out, filepath.FromSlash(p))
		err := os.MkdirAll(filepath.Dir(path), 0o755)
		if err == nil {
			err = os.WriteFile(path, b, 0o644)
		}
		if err != nil {
			fmt.Fprintf(stderr, "Error: %s\n", err)
			return 1
		}
	}
	return convert.Report(res.Result, stderr, true)
}
