// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

// Package ansible converts Ansible playbooks into Conn3x circuits. It only
// translates what it can show means the same thing; every other task is
// kept, commented out, beside the reason, for a person to finish.
package ansible

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/configs"
	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"golang.org/x/text/unicode/norm"
	"gopkg.in/yaml.v3"
)

// Issue is a task the converter left for a person to review.
type Issue = convert.Issue

// Result is a converted playbook.
type Result struct {
	convert.Result
	// gateTripped says the gate a step passes tripped on a value the scan
	// for signals didn't see, so every value has to be withheld (#2220
	// rescan 47).
	gateTripped bool
	// handlers and notified are a converted role's handlers and what its
	// converted tasks notify.
	handlers handlerSet
	notified map[string]bool
	// withheld are a role's variables whose secret default it left out,
	// and sensitive those its circuit marks sensitive.
	withheld  []string
	sensitive map[string]bool
	// secretReads are the names a role reads as a secret, its own or a
	// caller's, "*" or "" for any, and roleCalls the roles its tasks run.
	secretReads map[string]bool
	roleCalls   []string
	readsVars   bool                // it uses include_vars
	factMods    bool                // see secretGraph
	factNamed   bool                // see secretGraph
	ties        map[string][]string // the role's tie graph
	hides       bool                // a no_log task, or anything unread
}

// Options change how a playbook converts.
type Options struct {
	// Inventory, when set, fills in each play's hosts and login instead of
	// leaving variables for them.
	Inventory *Inventory
	// Roles converts each role a play runs into its own circuit directory,
	// in Result.Files, and calls it as a module. Without it, role calls are
	// left for review.
	Roles bool
	// HostModules turns a task whose module has no Conn3x step into a
	// script step that runs the module installed on the host, through
	// HostModuleFile, which is then in Result.Files.
	HostModules bool
}

// playSig is a play's keys, each with its value's node, or a scalar's
// text: two plays alike in it are the same play to the graph.
func playSig(p map[string]*yaml.Node) string {
	keys := slices.Sorted(maps.Keys(p))
	var b strings.Builder
	for _, k := range keys {
		n := deref(p[k])
		if n != nil && n.Kind == yaml.ScalarNode {
			fmt.Fprintf(&b, "%q=%q;", k, n.Value)
		} else {
			fmt.Fprintf(&b, "%q=%p;", k, n)
		}
	}
	return b.String()
}

// noLogKey is a play's task lists, and whether the play is no_log.
type noLogKey struct {
	noLog                                bool
	preTasks, tasks, postTasks, handlers *yaml.Node
}

// secretGraph is one tie graph of names for a whole conversion: an edge
// from a name to each its value reads, and the names that are secrets
// themselves. "*" is every name.
type secretGraph struct {
	edges map[string][]string
	// plays counts the names that stand for what a play's keys read.
	plays int
	// hiddenMemo is hiddenReads's, by task node.
	hiddenMemo map[*yaml.Node][]string
	// edgeSeen is what addEdges has added to each name's edges.
	edgeSeen map[string]map[string]bool
	seeds    map[string]bool
	dirs     map[string]bool // whose group_vars/ and host_vars/ it read
	// inventory is whether an inventory is in play, and static the names a
	// file outside it defines: then a name a secret reaches that only the
	// inventory, or nothing the converter read, defines withholds every
	// name, as its inventory parser could have missed or misread it
	// (#2220 rescan 36).
	inventory bool
	static    map[string]bool
	// playStatic are, for each play, the names its vars, vars_files and
	// vars_prompt define, which rank above the inventory: a name only
	// counts as static when every play defines it, as which play a read is
	// in the graph doesn't keep (#2220 rescan 37).
	playStatic []map[string]bool
	// factMods is whether the tree runs a module that can set facts
	// without the ansible_ prefix whose names the converter doesn't know:
	// any name a secret reaches could be one, which beats any file's value
	// (#2220 rescan 30). A builtin fact module's names tie to "*".
	factMods bool
	// factNamed is whether an include_vars name trusts a fact; see
	// factNames.
	factNamed bool
}

// add merges ties, as tieSecrets makes them, into g.
func (g *secretGraph) add(ties map[string][]string) {
	for k, v := range ties {
		g.edges[k] = append(g.edges[k], v...)
	}
}

// closure is every name a seed marks, to a fixed point, or only "*" when
// that's among them.
func (g *secretGraph) closure() map[string]bool {
	// Gathering runs what ansible_facts_modules names, from any file the
	// graph read, an inventory outside the gate's walk too; and package
	// and service run what the variables that pick a manager name.
	if _, ok := g.edges["ansible_facts_modules"]; ok {
		g.factMods = true
	}
	// ansible_facts set as a variable gives any fact, pkg_mgr and
	// service_mgr among them, by a name no module sets (#2220 rescan 32).
	if _, ok := g.edges["ansible_facts"]; ok {
		g.factMods = true
	}
	if g.factNamed && slices.ContainsFunc(factNames, func(k string) bool { _, set := g.edges[k]; return set }) {
		return map[string]bool{"*": true}
	}
	if _, ok := g.edges[pkgSvcMark]; ok {
		for _, k := range []string{"ansible_package_use", "ansible_service_mgr", "ansible_pkg_mgr", "pkg_mgr", "service_mgr"} {
			if _, set := g.edges[k]; set {
				g.factMods = true
			}
		}
	}
	// The names each MAGIC_VARIABLE_MAPPING group gives one value by.
	for _, group := range magicAliases {
		for _, a := range group {
			for _, b := range group {
				if a != b {
					g.edges[a] = append(g.edges[a], b)
				}
			}
		}
	}
	g.edges["*"] = nil
	for k := range g.edges {
		if k != "*" {
			g.edges["*"] = append(g.edges["*"], k)
		}
	}
	marked := map[string]bool{}
	for s := range g.seeds {
		markTied(firstOf(s, "*"), g.edges, marked)
	}
	if marked["*"] {
		return map[string]bool{"*": true}
	}
	// A secret, or a hidden read, may reach only a name a file the
	// converter reads defines: one only the run gives a value, a fact, a
	// magic variable or a registered result, could hold any (#2220
	// rescan 28).
	for k := range marked {
		if strings.HasPrefix(k, "\x00") {
			continue // a name the walker stands for others by
		}
		if runTimeName(k) || g.factMods || g.inventory && k != "*" && !g.everyPlay(k) && !jinjaNonName[k] {
			return map[string]bool{"*": true}
		}
	}
	return marked
}

// factModule reports whether the module a task runs, by the key it's
// named by, can return facts without the ansible_ prefix, which Ansible
// injects as variables: one outside ansible.builtin, which a short name
// can be routed to, or a builtin one that does. From ansible-core
// 2.21.3's modules: package_facts sets packages, service_facts services,
// mount_facts mount_points and aggregate_mounts, getent getent_<db>, and
// setup and gather_facts any facts.d fact and the rest.
//
// A module the converter translates, by its full or short name, isn't one
// unless its name ends in _facts or _info: none of those returns facts in
// the collections ansible 14.3.1 installs.
func factModule(k string) bool {
	short := k[strings.LastIndex(k, ".")+1:]
	switch {
	case factBuiltins[short] || strings.HasSuffix(short, "_facts") || strings.HasSuffix(short, "_info"):
		return true
	case modules[k] != nil || modules[short] != nil:
		return false
	case strings.Contains(k, ".") && !strings.HasPrefix(k, "ansible.builtin.") && !strings.HasPrefix(k, "ansible.legacy."):
		return true
	}
	return !builtinModules[short]
}

var (
	// builtinModules are ansible-core 2.21.3's ansible.builtin modules.
	builtinModules = map[string]bool{}
	factBuiltins   = map[string]bool{"package_facts": true, "service_facts": true, "mount_facts": true, "getent": true, "setup": true, "gather_facts": true,
		"async_status": true} // async_status returns the job's facts, whatever their names
	// factOutputs are the names a builtin fact module sets without the
	// ansible_ prefix: getent's getent_<db> and setup's are run-time names
	// already.
	factOutputs = map[string][]string{"package_facts": {"packages"}, "service_facts": {"services"}, "mount_facts": {"mount_points", "aggregate_mounts"},
		"getent": nil, "setup": nil, "gather_facts": nil}
	// pkgSvcMark is an edge key the walker sets where a package or
	// service task runs.
	pkgSvcMark = "\x00package or service"
	// knownManagers are the managers package's and service's use can
	// name, as plain text, none of which returns facts.
	knownManagers = map[string]bool{"auto": true, "apt": true, "apt_rpm": true, "dnf": true, "dnf5": true, "yum": true, "zypper": true, "apk": true,
		"pacman": true, "pkgng": true, "portage": true, "homebrew": true, "openbsd_pkg": true, "pkg5": true, "pkgin": true, "opkg": true, "xbps": true,
		"urpmi": true, "slackpkg": true, "macports": true, "systemd": true, "systemd_service": true, "sysvinit": true, "openrc": true,
		"upstart": true, "service": true, "runit": true, "svc": true, "daemontools": true, "launchd": true}
	// magicAliases are ansible-core 2.21.3's MAGIC_VARIABLE_MAPPING groups
	// of more than one name, any of which sets the same setting.
	magicAliases = [][]string{{"ansible_ssh_host", "ansible_host"}, {"ansible_ssh_user", "ansible_user"}, {"ansible_ssh_pass", "ansible_password"},
		{"ansible_ssh_port", "ansible_port"}, {"ansible_ssh_pipelining", "ansible_pipelining"}, {"ansible_ssh_timeout", "ansible_timeout"},
		{"ansible_ssh_private_key_file", "ansible_private_key_file"}, {"ansible_become_password", "ansible_become_pass"}}
)

func init() {
	for _, m := range strings.Fields(`add_host apt apt_key apt_repository assemble assert async_status async_wrapper blockinfile command copy cron
		deb822_repository debconf debug dnf dnf5 dpkg_selections expect fail fetch file find gather_facts get_url getent git group group_by
		hostname import_playbook import_role import_tasks include_role include_tasks include_vars iptables known_hosts lineinfile meta
		mount_facts package package_facts pause ping pip raw reboot replace rpm_key script service service_facts set_fact set_stats setup
		shell slurp stat subversion systemd systemd_service sysvinit tempfile template unarchive uri user validate_argument_spec wait_for
		wait_for_connection yum_repository include action local_action`) {
		builtinModules[m] = true
	}
}

// jinjaNonName are words the scan reads that name no variable: Jinja's
// literals only, as {{ is }} or {{ omit }} reads a variable (#2220 rescan
// 38). A filter's or a test's name never reaches the graph; see
// jinjaNames.
var jinjaNonName = map[string]bool{"true": true, "false": true, "none": true, "True": true, "False": true, "None": true}

// everyPlay reports whether every play's vars, vars_files or vars_prompt
// define k.
func (g *secretGraph) everyPlay(k string) bool {
	for _, p := range g.playStatic {
		if !p[k] {
			return false
		}
	}
	return len(g.playStatic) > 0
}

// static marks names as defined by a file outside the inventory.
func (g *secretGraph) markStatic(names ...string) {
	if g.static == nil {
		g.static = map[string]bool{}
	}
	for _, n := range names {
		g.static[n] = true
	}
}

// runTimeName reports whether only a run gives the name a value: a fact
// or a magic variable, ansible_ or not, a getent result, but not a
// connection setting the inventory sets, as ansible_user or
// ansible_become_password is, nor ansible_loop, whose items the scan
// reads. A registered result ties to "*" where it's set.
func runTimeName(k string) bool {
	switch {
	case strings.HasPrefix(k, "ansible_ssh_host_key_"):
		return true // a host key fact, not the inventory's ssh settings
	case inventoryConn.MatchString(k), k == "ansible_loop":
		return false
	case strings.HasPrefix(k, "ansible_"), strings.HasPrefix(k, "getent_"), strings.HasPrefix(k, "facter_"), strings.HasPrefix(k, "ohai_"):
		return true
	}
	return runMagicVars[k]
}

var (
	// inventoryConn are the connection settings an inventory, or a play's
	// vars, sets, which the scan reads.
	inventoryConn = regexp.MustCompile(`^ansible_(?:connection|host|port|user|password|ssh_[a-z_]+|become[a-z_]*|private_key_file|shell_type|shell_executable|[a-z0-9_]*_interpreter|network_os|winrm_[a-z_]+|psrp_[a-z_]+)$`)
	// runMagicVars are Ansible's special variables without the ansible_
	// prefix that a run, not a file, sets.
	runMagicVars = map[string]bool{"group_names": true, "groups": true, "hostvars": true, "inventory_hostname": true, "inventory_hostname_short": true,
		"inventory_dir": true, "inventory_file": true, "play_hosts": true, "role_names": true, "environment": true,
		// Facts any module run can set, without the prefix.
		"discovered_interpreter_python": true, "module_setup": true, "gather_subset": true}
)

// playTaskFiles resolves an include in the playbook itself, beside it.
// One in a file another include reached is false, as Ansible looks for
// it in more places, the directory it runs from among them, than the
// converter can know (#2220 rescan 13); so is one it can't find, read or
// parse, or named with Jinja or from ~.
func (c *converter) playTaskFiles(name, file string, _ map[string]*yaml.Node) ([]taskFile, bool) {
	if name == "" || jinjaIn(name) || strings.HasPrefix(name, "~") || file != c.file {
		return nil, false
	}
	var out []taskFile
	for _, p := range []string{path.Join(path.Dir(file), name), name} {
		if !filepath.IsLocal(p) {
			return nil, false
		}
		// One there only in another case is a file Ansible on a
		// case-blind disk reads: unread, whatever the disk (#2553).
		if _, folded := c.exactlyNamed(c.path(p)); folded {
			return nil, false
		}
		b, err := c.scan(c.path(p))
		var doc yaml.Node
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil || parse(b, &doc) != nil || len(doc.Content) > 0 && doc.Content[0].Kind != yaml.SequenceNode:
			return nil, false // not a list of tasks, as a Vault-encrypted file isn't
		case len(doc.Content) > 0:
			out = append(out, taskFile{p, doc.Content[0]})
		}
	}
	return out, len(out) > 0
}

// taskFileAt reads the task file at rel: whether it's there, and false
// for a link, one not a regular file, one there only in another case, or
// one it can't read or parse.
func (c *converter) taskFileAt(rel string) (*yaml.Node, bool, bool) {
	if _, folded := c.exactlyNamed(c.path(rel)); folded {
		return nil, true, false // there in another case: unread, whatever the disk (#2553)
	}
	st, err := c.statRoot(c.path(rel), true) // a link out is there, and unread
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, true
	} else if err != nil || !st.Mode().IsRegular() {
		return nil, true, false
	}
	b, err := c.scan(c.path(rel))
	var doc yaml.Node
	if err != nil || parse(b, &doc) != nil {
		return nil, true, false
	}
	if len(doc.Content) == 0 {
		return &yaml.Node{Kind: yaml.SequenceNode}, true, true
	}
	// Not a list of tasks, as a Vault-encrypted file isn't: what Ansible
	// reads there the scan can't.
	return doc.Content[0], true, doc.Content[0].Kind == yaml.SequenceNode
}

// graphVarsDirs reads group_vars/ and host_vars/ beside the playbook into
// the graph, once a directory, whether an inventory names them or not.
func (c *converter) graphVarsDirs() {
	if c.graph.dirs == nil {
		c.graph.dirs = map[string]bool{}
	}
	if c.graph.dirs[c.dir] {
		return
	}
	c.graph.dirs[c.dir] = true
	var nodes []*yaml.Node
	s := newVarsSink(func(n *yaml.Node) { nodes = append(nodes, n) }, func() { c.graph.seeds["*"] = true }, false)
	for _, d := range []string{"group_vars", "host_vars"} {
		c.walkVars(d, s)
	}
	c.graph.add(nameEdges(nodes...))
	for _, n := range nodes {
		for _, kv := range pairs(n) {
			if secretNode(kv[0].Value, kv[1]) {
				c.graph.seeds[kv[0].Value] = true
			}
		}
	}
}

// Convert reads the playbook at path and translates it.
func Convert(path string) (Result, error) { return ConvertWith(path, Options{}) }

// ConvertWith is Convert with options.
func ConvertWith(path string, opts Options) (Result, error) {
	defer dropMemos() // the trees they point into are this conversion's
	src, err := convert.ReadRegular(nil, path)
	if err != nil {
		return Result{}, err
	}
	var doc yaml.Node
	if err := parse(src, &doc); err != nil {
		return Result{}, fmt.Errorf("%s: %w", path, err)
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.SequenceNode {
		return Result{}, fmt.Errorf("%s: a playbook is a list of plays", path)
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return Result{}, err
	}
	defer root.Close()
	conv := func() *converter {
		return &converter{dir: filepath.Dir(path), root: root, rootDir: filepath.Dir(path), file: filepath.Base(path), inv: opts.Inventory, roleCalls: opts.Roles, hostModules: opts.HostModules,
			roles: map[string]*convertedRole{}, roleDirs: map[string]int{}, converting: map[string]bool{}, called: map[string]bool{}, becomeFile: map[string]bool{}, modules: map[string]int{}, callWhy: map[*yaml.Node]string{},
			facts: map[string]string{}, factsNames: map[string]int{}, spent: &spend{}, tieCache: map[*yaml.Node]map[string][]string{}, groups: map[string]*Group{}}
	}
	// A first pass reads every play, imported ones too, and every role they
	// run into one tie graph of names; the second converts, every play
	// and role withholding all the graph marks (#2220).
	first := conv()
	first.graph = &secretGraph{edges: map[string][]string{}, seeds: map[string]bool{}, inventory: opts.Inventory != nil}
	first.run(doc.Content[0])
	// A name an inventory, outside the playbook's directory too, sets that
	// picks a fact or a manager module counts as set (#2220 rescan 31).
	if opts.Inventory != nil && opts.Inventory.dir != "" {
		names := managerNames
		if r, err := os.OpenRoot(opts.Inventory.dir); err == nil {
			names = managerVars(r)
			r.Close()
		}
		for _, k := range names {
			first.graph.edges[k] = append(first.graph.edges[k], k)
		}
	}
	// What free text reads anywhere in the tree, a task file nothing
	// includes too, is withheld (#2220, the structural rule).
	signal, unread, reads := treeSignals(root)
	for _, x := range reads {
		first.graph.seeds[x] = true
	}
	c := conv()
	c.union, c.prescans, c.tieCache, c.groups = first.graph.closure(), first.prescans, first.tieCache, first.groups
	// An inventory ansible.cfg or the environment names, unread without -i,
	// could set anything.
	// Any inventory in play is a signal too, read or not: with one, every
	// name is withheld (#2220, the blunt rule).
	inv := opts.Inventory != nil || cfgNamesInventory(root, filepath.Dir(path))
	if first.spent.full || first.spent.git || inv || underTasks(filepath.Dir(path), 2) || noLogAnywhere(root, filepath.Dir(path)) {
		c.union["*"] = true // what it didn't read could hold any, as could no_log anywhere
	}
	if signal {
		c.union["*"] = true
	}
	res := c.run(doc.Content[0])
	if c.spent.full {
		return spentResult(c.file, c.file), nil
	}
	// The gate on a step's filled-in text tripped where the scan saw no
	// signal: convert again with every value withheld (#2220 rescan 47).
	if res.gateTripped && !c.union["*"] {
		union := maps.Clone(c.union)
		union["*"] = true
		c = conv()
		c.union, c.prescans, c.tieCache, c.groups = union, first.prescans, first.tieCache, first.groups
		res = c.run(doc.Content[0])
		if c.spent.full {
			return spentResult(c.file, c.file), nil
		}
	}
	return withUnread(res, unread), nil
}

// gateTrip records that the gate tripped on node: its echo leaves its
// arguments out, and the conversion withholds every value.
func (c *converter) gateTrip(node *yaml.Node) {
	c.res.gateTripped = true
	c.leaveArgsOut(node)
}

// leaveArgsOut makes node's review echo leave its arguments out.
func (c *converter) leaveArgsOut(node *yaml.Node) {
	if c.tripped == nil {
		c.tripped = map[*yaml.Node]bool{}
	}
	c.tripped[node] = true
}

type converter struct {
	// playSeen is the plays the graph pass has read, by playSig; statMemo
	// what effectiveUser found beside the playbook.
	playSeen map[string]bool
	statMemo map[string]bool
	walkMemo map[string]walked
	// noLogMemoNode and gateMemoNode are hidesValues's and taskGates's,
	// by task node.
	noLogMemoNode map[*yaml.Node]bool
	gateMemoNode  map[*yaml.Node]gates
	// noLogMemo is the names noLogReads gave for a play's task lists.
	noLogMemo map[noLogKey][]string
	dir, file string // file is the one being read, relative to dir
	// outer is, for a role a play runs, where else Ansible's first_found
	// looks once the role's own places miss: the playbook's directory and
	// every role that could run this one; nil under -role.
	outer *outerPlaces
	// outerMemo is outerPlaces, worked out once per play; looksMemo is
	// firstFile's lookMemo under -role, where outer is nil.
	outerMemo *outerPlaces
	looksMemo lookMemo
	tripped   map[*yaml.Node]bool // tasks the gate tripped on (gateTrip)
	// root is the first playbook's directory, or the role's, at rootDir,
	// held open so that every file read under it stays in it (readFile);
	// linksOut are the files that didn't, relative to it.
	root     *os.Root
	rootDir  string
	linksOut map[string]bool
	// retypedVars are the play's variables that Ansible's YAML 1.1 reads
	// as other text, such as an unquoted yes, with why.
	retypedVars map[string]string
	// playSecrets are the play's vars that hold a secret, by name, text,
	// or through another's anchor or Jinja.
	playSecrets map[string]bool
	// jsonRead holds slurps that only feed a json_patch chain, by task;
	// jsonEdits and jsonWhy that chain's copy, as steps or why not.
	jsonRead  map[*yaml.Node]string
	jsonEdits map[*yaml.Node][]jsonEdit
	jsonWhy   map[*yaml.Node]string
	// csrs are the play's openssl_csr tasks' arguments, by the path each
	// writes, for an x509_certificate that names it as its csr_path.
	csrs map[string]map[string]*yaml.Node
	// keyFolded holds apt_key and rpm_key tasks that fold into the
	// repository task after them, by task, with the key they import;
	// keyFrom that key, by the apt_repository task that takes it.
	keyFolded, keyFrom map[*yaml.Node]string
	// formatFolded holds win_format tasks that fold into the win_partition
	// task before them, with the drive letter; formatFor their arguments,
	// by that win_partition task.
	formatFolded map[*yaml.Node]string
	formatFor    map[*yaml.Node]map[string]*yaml.Node
	// capPaths counts the play's capabilities tasks by the path each sets.
	capPaths map[string]int
	// cronFiles counts the play's cron tasks by the cron_file each writes.
	cronFiles map[string]int
	inv       *Inventory
	role      *role // set while converting a role
	// roleCalls is Options.Roles. roles are those converted so far, by
	// their path, roleDirs and modules the names used, and callWhy why a
	// role call couldn't convert, for flatten to leave it for review.
	roleCalls bool
	// union is, in a play, every name a role the play runs reads as a
	// secret, which each role withholds too; nil under -role. prescans
	// are prescan's, by role.
	union    map[string]bool
	prescans map[string]*prescan
	// graph, in ConvertWith's first pass, gathers every play's and role's
	// ties and secrets; the pass converts nothing.
	graph *secretGraph
	// tieCache are each play's ties, by its node, from the first pass.
	tieCache map[*yaml.Node]map[string][]string
	groups   map[string]*Group // the inventory's, by hosts pattern
	// hostModules is Options.HostModules; playCollections the current
	// play's collections keyword, which a short module name is looked up
	// in first. A role's tasks don't see it, as in Ansible.
	hostModules     bool
	playCollections []string
	roles           map[string]*convertedRole
	roleDirs        map[string]int
	modules         map[string]int
	callWhy         map[*yaml.Node]string
	earlyWhy        map[string]string // role calls refuseEarlyRuns refused, by callSite
	// facts names the conn3x_host data source written for each hosts
	// expression a role call filters by family, factsNames the names used,
	// and factsSSH each one's ssh block.
	facts      map[string]string
	factsNames map[string]int
	factsSSH   map[string]*hclwrite.Body
	factsTail  bool // a later part of the play, split around a role call, reads facts
	// modsFile and factsFile are set when the current play's module calls,
	// or a facts data source it reads, get var.become_password_file.
	modsFile, factsFile bool
	// ran are the roles the current play has called by its roles list or
	// as a dependency, which Ansible runs once each; converting holds
	// those being converted, to catch a role that depends on itself.
	ran        map[string]bool
	converting map[string]bool
	imports    int             // files read through import_tasks so far
	called     map[string]bool // role directories a module calls
	becomeFile map[string]bool // role directories a module passes a become password file
	// secretVars are the root variables for roles' withheld secrets, by
	// name, each with its description.
	secretVars map[string]*secretVar
	depsCalled bool              // set on a role's converter when its caller calls its dependencies
	entry      map[string]string // set on a role's converter: the file each of tasks, vars, defaults and handlers starts from, when not main
	res        Result
	// hostVars names, by play's hosts key, its hosts variable; hostDecls
	// holds each one's name and the pattern its description shows;
	// hostSlugs keeps two patterns that slug the same apart (#2436).
	hostVars  map[string]string
	hostDecls [][2]string
	hostSlugs map[string]int
	needUser  bool
	// needPass holds the become methods whose plays' ssh blocks read
	// var.become_password_file: "enable" for network plays, "sudo"
	// (#2419), "doas" and "su" (#1961).
	needPass map[string]bool
	// playMethod is the current play's ssh block's become_method, "" for
	// sudo, or noPlayMethod where its tasks' own methods aren't compared.
	playMethod string
	// hostBecomePass is a become password's name an earlier play's tasks
	// set, which Ansible keeps for the plays after it (#1961).
	hostBecomePass string
	// hostSudoPass is the same, of the names sudo reads (#2419).
	hostSudoPass string
	// hostSuPass is the same, of the names su reads (#1961).
	hostSuPass string
	playNoLog  bool         // the current play sets no_log to anything but false
	playNever  bool         // the current play is tagged never
	playEnv    *yaml.Node   // the current play's environment, a mapping of plain strings, or nil
	playFiles  []*yaml.Node // the current play's vars_files, read, in order
	modDir     string       // an imported playbook's directory from the first one's, "" for the first
	runAs      string       // who the current play's tasks run as, as an expression; empty when it's open
	otherUser  string       // what in the current play makes Ansible run as someone a circuit wouldn't
	// playHandlers and playNotifies are the current play's handlers and what
	// its tasks notify; notified is what a role's converted tasks notify.
	playHandlers handlerSet
	playNotifies map[string]bool
	playUnread   string // a task file the play includes that can't be read before the run
	notified     map[string]bool
	listens      map[string][]listener // listen topic => the handlers listening, in file order
	// factsAfter marks the current play's tasks that a later task or handler
	// reads facts after.
	factsAfter map[*yaml.Node]bool
	// probeWhy holds the role's probes, by task: "" for one converted to a
	// data source, else why it stays.
	probeWhy map[*yaml.Node]string
	// unreadRegister holds the tasks whose register nothing reads, and
	// changedOnly the names only R is changed reads; see
	// findUnreadRegisters.
	unreadRegister map[*yaml.Node]bool
	changedOnly    map[string]bool
	// registerWhy says, by task, where its register is read and why that
	// stops the task; neverRun holds the task files only an include no
	// Debian or Red Hat family host meets names; files caches the role's
	// files, for findUnreadRegisters.
	registerWhy map[*yaml.Node]string
	neverRun    map[string]bool
	// registeredAt says where each name is registered, as file line N.
	registeredAt map[string]string
	files        []roleFile
	filesRead    bool
	// block is the task being converted's place in a block with rescue or
	// always, if it has one.
	block taskAt
	// spent is what the run's tasks hold, shared with the roles it runs;
	// srcs and scans the files source and scan read.
	spent       *spend
	srcs, scans map[string]read
}

func (c *converter) run(plays *yaml.Node) Result {
	f := hclwrite.NewEmptyFile()
	body := f.Body()
	convert.Comment(body, fmt.Sprintf("Converted from %s by conn3x convert ansible.", c.file))
	convert.Comment(body, "Search for TODO(convert) to find what still needs a person.")
	body.AppendNewline()

	c.hostVars, c.hostDecls, c.hostSlugs = map[string]string{}, nil, map[string]int{}
	var circuits []*hclwrite.Block
	used := map[string]int{}
	topDir, topFile := c.dir, c.file
	var all []playAt
	c.expandPlays(body, plays, topDir, map[string]bool{filepath.Join(c.dir, c.file): true}, &all)
	for i, at := range all {
		if c.spent.full {
			break
		}
		// An imported playbook's paths resolve from its own directory, as
		// Ansible resolves them.
		c.dir, c.file = at.dir, at.file
		c.modDir = ""
		if rel, err := filepath.Rel(topDir, at.dir); err == nil && rel != "." {
			c.modDir = filepath.ToSlash(rel)
		}
		p := mapping(at.node)
		hosts := hostsOf(p["hosts"])
		// key tells patterns apart for their hosts variable; it is never
		// written. An unread list keys by its items, and a hidden one apart
		// from a group of the same name (#2436).
		key := hosts
		if hosts == "" {
			key = "\x00" + strings.Join(listOf(p["hosts"]), "\x00")
		}
		// A hosts pattern that could hold a secret names no group the
		// output shows (#2220 rescan 47).
		if hideName(hosts) != hosts {
			hosts, key = "hosts_left_out", "\x01"+key
		}
		name := convert.Slug(firstNonEmpty(hideName(scalar(p["name"])), hosts, fmt.Sprintf("play_%d", i+1)))
		name = convert.Unique(name, used)
		circuits = append(circuits, c.play(name, hosts, key, p, at.node, used)...)
	}
	c.dir, c.file, c.modDir = topDir, topFile, ""

	vars := c.hostDecls
	sort.Slice(vars, func(i, j int) bool {
		return vars[i][1] < vars[j][1] || vars[i][1] == vars[j][1] && vars[i][0] < vars[j][0]
	})
	for _, hv := range vars {
		v := body.AppendNewBlock("variable", []string{hv[0]})
		v.Body().SetAttributeRaw("type", rawTokens("map(string)"))
		v.Body().SetAttributeValue("description", cty.StringVal(fmt.Sprintf("Hosts in the Ansible group %q, as name = address.", hv[1])))
		body.AppendNewline()
	}
	loginVars := []struct{ name, desc string }{{"ssh_private_key_file", "Private key Conn3x logs in with."}}
	if c.needUser {
		loginVars = append([]struct{ name, desc string }{{"ssh_user", "User Conn3x logs in as."}}, loginVars...)
	}
	var secrets []string
	for _, k := range passKinds {
		if c.needPass[k[0]] {
			secrets = append(secrets, k[1])
		}
	}
	if len(secrets) > 0 {
		loginVars = append(loginVars, struct{ name, desc string }{"become_password_file", "File holding the " + strings.Join(secrets, " or ") + " on one line, yours alone (chmod 600)."})
	}
	for _, v := range loginVars {
		b := body.AppendNewBlock("variable", []string{v.name})
		b.Body().SetAttributeRaw("type", rawTokens("string"))
		b.Body().SetAttributeValue("description", cty.StringVal(v.desc))
		body.AppendNewline()
	}
	for _, k := range slices.Sorted(maps.Keys(c.secretVars)) {
		b := body.AppendNewBlock("variable", []string{k}).Body()
		b.SetAttributeRaw("type", rawTokens("any"))
		b.SetAttributeValue("description", cty.StringVal(c.secretVars[k].desc))
		if c.secretVars[k].sensitive {
			b.SetAttributeRaw("sensitive", rawTokens("true"))
		}
		body.AppendNewline()
	}
	for i, b := range circuits {
		body.AppendBlock(b)
		if i < len(circuits)-1 {
			body.AppendNewline()
		}
	}
	c.reportLinksOut()
	c.res.HCL = hclwrite.Format(f.Bytes())
	// A dependency converted for a role that then couldn't be called has no
	// module calling it, so neither it nor what it left for review is kept.
	for _, r := range c.roles {
		if c.called[r.dir] {
			if c.becomeFile[r.dir] {
				c.roleBecomeFile(r.dir)
			}
			continue
		}
		for p := range c.res.Files {
			if strings.HasPrefix(p, r.dir+"/") {
				delete(c.res.Files, p)
			}
		}
		c.res.Review = slices.DeleteFunc(c.res.Review, func(i Issue) bool { return strings.HasPrefix(i.File, r.from) })
		c.res.Notes = slices.DeleteFunc(c.res.Notes, func(i Issue) bool { return strings.HasPrefix(i.File, r.from) })
		c.res.Converted -= r.converted
	}
	return c.res
}

// hostsVar is the hosts variable of the play keyed key, showing hosts:
// one per key, and h1_d1_2_hosts beside h1_d1_hosts when 'h1:!d1' slugs
// like 'h1,d1'.
func (c *converter) hostsVar(key, hosts string) string {
	if c.hostVars[key] == "" {
		c.hostVars[key] = convert.Unique(convert.Slug(hosts), c.hostSlugs) + "_hosts"
		c.hostDecls = append(c.hostDecls, [2]string{c.hostVars[key], hosts})
	}
	return c.hostVars[key]
}

// connWithheld reports whether the connection value key, as ansible_user,
// is withheld: a hidden read of it, or of every name, the no_log gate's
// included, so a host's address or login isn't written (#2220 rescan 24).
func (c *converter) connWithheld(key string) bool {
	if c.union["*"] || c.union[""] {
		return true
	}
	for _, k := range connAliases[key] {
		if c.union[k] {
			return true
		}
	}
	return c.union[key]
}

// connAliases are the names Ansible reads each connection value by, as
// its MAGIC_VARIABLE_MAPPING has them: ansible_ssh_user is ansible_user.
var connAliases = map[string][]string{
	"ansible_user": {"ansible_user", "ansible_ssh_user"},
	"ansible_host": {"ansible_host", "ansible_ssh_host"},
	"ansible_port": {"ansible_port", "ansible_ssh_port"},
}

// login sets the ssh user and port from the inventory when every host in the
// group agrees on them, and otherwise leaves a variable.
func (c *converter) login(circuit, ssh *hclwrite.Body, play string, node *yaml.Node, g *Group) {
	if g == nil {
		c.needUser = true
		ssh.SetAttributeRaw("user", rawTokens("var.ssh_user"))
		return
	}
	for _, key := range []string{"ansible_user", "ansible_port"} {
		// Mixed when hosts set different values, or only some set one.
		if _, same := g.Common(key); !same && len(g.Values(key)) > 0 {
			vals := g.Values(key)
			if len(vals) == 1 {
				vals = append(vals, "the default")
			}
			shown := " (" + strings.Join(vals, ", ") + ")"
			if c.withholdsAny() {
				shown = " values" // they could be what's withheld
			}
			c.playIssue(circuit, play, node, fmt.Sprintf("has hosts with different %s%s; a circuit logs in to all its hosts the same way, so split them into one circuit each", key, shown))
		}
	}
	// A login password is a secret: it is never copied, only pointed at.
	for _, key := range []string{"ansible_password", "ansible_ssh_pass", "ansible_ssh_password"} {
		if len(g.Values(key)) > 0 {
			c.playIssue(circuit, play, node, "logs in with the inventory's "+key+", which the converter never copies into a circuit; put the password in a file only you can read, and set password_file in the ssh block to it")
			break
		}
	}
	// One a hidden argument or a no_log task reads is a secret: a variable
	// with no default (#2220 rescan 23). Under the no_log gate alone
	// they're kept, as the circuit needs them to connect.
	if user, ok := g.Common("ansible_user"); ok && !c.connWithheld("ansible_user") {
		ssh.SetAttributeValue("user", cty.StringVal(user))
	} else {
		c.needUser = true
		ssh.SetAttributeRaw("user", rawTokens("var.ssh_user"))
	}
	if c.connWithheld("ansible_port") && len(g.Values("ansible_port")) > 0 {
		c.playIssue(circuit, play, node, "has an inventory ansible_port the converter withholds, so the ssh block leaves the port to you; set port in it")
	} else if port, ok := g.Common("ansible_port"); ok && digits.MatchString(port) {
		ssh.SetAttributeRaw("port", rawTokens(port))
	}
}

// play turns one play into a circuit.
func (c *converter) play(name, hosts, hostsKey string, p map[string]*yaml.Node, node *yaml.Node, used map[string]int) []*hclwrite.Block {
	// A play the graph pass has seen, the same keys over the same nodes,
	// as plays that alias one vars map and task list are, adds nothing
	// new to the graph (#2220 rescan 56, D5).
	if c.graph != nil {
		sig := playSig(p)
		if c.playSeen[sig] {
			return nil
		}
		if c.playSeen == nil {
			c.playSeen = map[string]bool{}
		}
		c.playSeen[sig] = true
	}
	review := len(c.res.Review)
	c.ran = map[string]bool{}
	c.modsFile, c.factsFile = false, false
	n := noLogOf(node)
	c.playNoLog = n != nil && !noLogOff(n)
	c.playCollections = nil
	for _, e := range seq(p["collections"]) {
		c.playCollections = append(c.playCollections, scalar(e))
	}
	circuit := hclwrite.NewBlock("circuit", []string{name})
	cb := circuit.Body()
	c.playNever = neverTagged(p["tags"])
	c.playEnv, c.playFiles = nil, nil
	// A play of network device tasks logs in over the device's CLI, which
	// is what a Conn3x network step does, so network_cli needs no TODO.
	platforms, network := networkPlatforms(p)
	// An EOS or IOS ssh block takes become as enable (#2325); Junos and
	// VyOS refuse it.
	enables := network && !platforms["junos"] && !platforms["vyos"]
	method := scalar(p["become_method"])
	for _, k := range sortedKeys(p) {
		conn := scalar(p[k])
		switch {
		case k == "connection" && (conn == "network_cli" || conn == "ansible.netcommon.network_cli") && network:
		case k == "connection" && (conn == "network_cli" || conn == "ansible.netcommon.network_cli"):
			c.playIssue(cb, name, node, "sets connection: network_cli but mixes network tasks with others; a circuit's steps share one ssh block, so split the network tasks into a play of their own")
		case k == "become_method" && conn == "enable" && enables:
		case k == "become_method" && enables && truthy(scalar(p["become"])):
			c.playIssue(cb, name, node, "sets become_method to something other than enable, and a network device's ssh block takes become only as enable, so become is left off; set become = true in the ssh block if enable is what it means, or log in as a user whose session starts privileged")
		case k == "become" && network && !enables && truthy(conn):
			c.playIssue(cb, name, node, "sets become, which only an Arista EOS or Cisco IOS ssh block takes, as enable; log in as a user whose session starts privileged instead")
		case k == "environment" && plainEnv(p[k]):
			// Each command step gets it, under the task's own (#1753).
			c.playEnv = p[k]
		case k == "vars_files":
			// Read now, applied over vars once those are in (#1752).
			var why string
			if c.playFiles, why = c.varsFiles(p[k]); why != "" {
				c.playIssue(cb, name, node, "sets vars_files, "+why+", so the steps below are written as if the play didn't set it")
				if c.graph != nil {
					c.graph.seeds["*"] = true // a file it didn't read could set any name (#2220 rescan 38)
				}
			}
		case playKeys[k] || (k == "become_method" && scalar(p[k]) == "sudo"):
		// doas and su are decided below, once the inventory is known (#1961).
		case k == "become_method" && (isDoas(scalar(p[k])) || isSu(scalar(p[k]))):
		case k == "<<":
			c.playIssue(cb, name, node, "merges in keys with <<, which the converter doesn't read, so the steps below are written without whatever they set")
		default:
			c.playIssue(cb, name, node, "sets "+keyText(k)+", which the converter doesn't carry over, so the steps below are written as if the play didn't set it")
		}
	}
	var group *Group
	// A hidden pattern isn't the group hosts_left_out the inventory may have,
	// and one with whitespace inside selects what the converter can't tell.
	hidden := strings.HasPrefix(hostsKey, "\x01") || spaced(hosts)
	if c.inv != nil && !hidden {
		// The first pass's groups serve the second: each is resolved once.
		if g, ok := c.groups[hosts]; ok {
			group = g
		} else {
			group = c.inv.Group(hosts)
			if group == nil {
				group = c.inv.hostGroup(hosts)
			}
			c.groups[hosts] = group
		}
	}
	// A pattern's hosts are read for become alone: hosts = and the login
	// still take it as no group (#2431).
	sel, parsed := group, true
	if sel == nil && c.inv != nil && !hidden {
		sel, parsed = c.inv.patternGroup(hosts)
	}
	// Hosts no pattern names, hidden, spaced, Jinja, unparsed or an unread
	// list, may be any of the inventory's (#2438, #2456).
	unresolved := c.inv != nil && (hidden || hosts == "" || !parsed || jinjaIn(hosts))
	if group != nil && len(group.hosts) > 0 && !c.connWithheld("ansible_host") {
		addrs := map[string]cty.Value{}
		for h, a := range group.Addresses() {
			addrs[h] = cty.StringVal(a)
		}
		cb.SetAttributeValue("hosts", cty.ObjectVal(addrs))
	} else {
		switch {
		case group != nil && len(group.hosts) > 0:
			c.playIssue(cb, name, node, fmt.Sprintf("has inventory addresses the converter withholds, so they aren't written; set var.%s", c.hostsVar(hostsKey, hosts)))
		case c.inv != nil:
			c.playIssue(cb, name, node, fmt.Sprintf("targets %q, which the inventory doesn't define as a group; set var.%s", hosts, c.hostsVar(hostsKey, hosts)))
		}
		cb.SetAttributeRaw("hosts", rawTokens("var."+c.hostsVar(hostsKey, hosts)))
	}
	c.serial(cb, name, p, node)
	cb.AppendNewline()
	ssh := cb.AppendNewBlock("ssh", nil).Body()
	c.login(cb, ssh, name, node, group)
	ssh.SetAttributeRaw("private_key_file", rawTokens("var.ssh_private_key_file"))
	become := truthy(scalar(p["become"])) && (!network || enables && (method == "" || method == "enable"))
	if become {
		ssh.SetAttributeValue("become", cty.True)
	}
	// carried is whether the play's doas or su went to the ssh block.
	carried := false
	if m := sshMethod(method); m == "doas" || m == "su" {
		if why := c.methodWhy(m, p, sel, become, network); why != "" {
			c.playIssue(cb, name, node, "sets become_method"+why+", so the steps below are written as if the play didn't set it")
		} else {
			carried = true
			ssh.SetAttributeValue("become_method", cty.StringVal(m))
		}
	}
	// A task's own become_method is compared with this; a network play's
	// tasks keep theirs for review.
	c.playMethod = ""
	switch {
	case network:
		c.playMethod = noPlayMethod
	case carried:
		c.playMethod = sshMethod(method)
	}

	c.runAs = c.effectiveUser(p, group, become, ssh)
	c.otherUser = playChangesUser(p, group, become)
	if c.otherUser == "" {
		c.otherUser = c.filesChangeUser(p, become)
	}
	vars := map[string]string{}
	c.retypedVars = map[string]string{}
	// A value that holds a play var's secret, by an anchor or Jinja, is one.
	// Ties run through the inventory too, where an anchor reads as the
	// same text, and through each of a vars_files list's alternatives.
	c.playSecrets = map[string]bool{}
	// Each host's own values tie too, as one that differs by host can
	// still hold a secret a shared one has.
	common, invs := map[string]string{}, []*yaml.Node{}
	vals := []map[string]string{}
	if group != nil {
		common = group.CommonVars()
		for _, h := range group.Names() {
			vals = append(vals, group.Vars(h))
		}
	}
	// And every definition in the inventory, whatever host or group it's
	// for and whichever wins, as hosts: can be a pattern, and precedence
	// a priority the converter doesn't weigh (#2220 rescan 33).
	if c.inv != nil {
		vals = append(vals, c.inv.Definitions()...)
	}
	for _, m := range append(vals, common) {
		inv := &yaml.Node{Kind: yaml.MappingNode}
		for k, v := range m {
			inv.Content = append(inv.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: k}, &yaml.Node{Kind: yaml.ScalarNode, Value: v})
		}
		invs = append(invs, inv)
	}
	srcs := append([]*yaml.Node{p["vars"]}, c.playFiles...)
	all := append(invs, srcs...)
	// A role the play runs reads its vars: what a call passes ties as task
	// vars do. union is every name any role the play runs, to any depth by
	// meta/ or include_role, reads as a secret; each role and the play
	// withhold all of them. "" is any, for a role it can't find or read,
	// or one run under no_log (#2220).
	union, ranRole, readsVars := map[string]bool{}, map[string]bool{}, false
	var roleDirs []string // each role's defaults and vars, for a become password (#2428)
	var runs func(name string)
	runs = func(name string) {
		if ranRole[name] {
			return
		}
		ranRole[name] = true
		r := c.prescanRole(name)
		if r == nil {
			union[""] = true // not found where Ansible looks, or not one it can read
			return
		}
		rel, _ := c.findRole(name)
		roleDirs = append(roleDirs, path.Join(rel, "defaults"), path.Join(rel, "vars"))
		maps.Copy(union, r.reads)
		if c.graph != nil {
			c.graph.add(r.ties)
			for k := range r.ties {
				c.graph.markStatic(k) // the role's defaults and vars
			}
		}
		readsVars = readsVars || r.readsVars
		if c.graph != nil && r.factMods {
			c.graph.factMods = true
		}
		if c.graph != nil && r.factNamed {
			c.graph.factNamed = true
		}
		for _, d := range r.deps {
			all = append(all, deref(d), mapping(d)["vars"])
		}
		for _, n := range r.calls {
			runs(n)
		}
	}
	for _, n := range seq(p["roles"]) {
		m := mapping(n)
		if v := noLogOf(n); v != nil && !noLogOff(v) {
			union[""] = true
		}
		all = append(all, deref(n), m["vars"])
		runs(firstNonEmpty(scalar(m["role"]), scalar(m["name"]), scalar(n)))
	}
	// And what the play's tasks set, by set_fact or vars, at any depth and
	// in each file they include or import, read once.
	// One it can't read, by its name or its file, could set anything, as
	// unread notes (#2220).
	var sets func(n *yaml.Node, dir string)
	read, unread := map[string]bool{}, false
	// An include_vars ties as set_fact does, by the rule varsSink keeps.
	// What it reads ties every role's names too, as a role's own
	// include_vars can load a file beside the playbook.
	var tree []*yaml.Node
	vs := newVarsSink(func(n *yaml.Node) { all, tree = append(all, n), append(tree, n) }, func() { unread, union[""] = true, true }, false)
	sets = func(n *yaml.Node, dir string) {
		if n == nil {
			return
		}
		if n.Kind == yaml.MappingNode {
			all = append(all, setsOf(mapping(n))...)
			mod, args := taskModule(mapping(n))
			switch mod {
			case "include_role", "import_role":
				runs(scalar(args["name"]))
			case "include_vars":
				c.includeVars(mapping(n), args, vs, dir)
			}
			if f := path.Clean(firstOf(scalar(args["file"]), scalar(args["_raw"]))); strings.HasSuffix(mod, "_tasks") || mod == "include" {
				// Beside the file that includes it, or beside the playbook.
				found := false
				for _, p := range []string{path.Join(dir, f), f} {
					if !filepath.IsLocal(p) || jinjaIn(p) {
						unread = true
						continue
					}
					if _, folded := c.exactlyNamed(c.path(p)); folded {
						unread = true // there only in another case: unread, whatever the disk (#2553)
						continue
					}
					var doc yaml.Node
					b, err := c.scan(c.path(p))
					switch {
					case errors.Is(err, fs.ErrNotExist):
						continue
					case err != nil || parse(b, &doc) != nil:
						unread = true
					case !read[p]:
						read[p] = true
						sets(&doc, path.Dir(p))
					}
					found = true
				}
				unread = unread || !found
			}
		}
		for _, e := range n.Content {
			sets(e, dir)
		}
	}
	taskSets := len(all)
	for _, k := range []string{"pre_tasks", "tasks", "post_tasks", "handlers"} {
		sets(p[k], ".")
	}
	tasksEnd := len(all)
	if readsVars {
		c.walkTree(vs) // a role's include_vars can find a file anywhere here
	}
	mayPass := "" // where a file the converter can't read may set a become password (#2423)
	for _, e := range seq(p["vars_files"]) {
		files := seq(e) // alternatives, or one file
		if e.Kind == yaml.ScalarNode {
			files = []*yaml.Node{e}
		}
		for _, f := range files {
			nodes, why := c.varsFiles(&yaml.Node{Kind: yaml.SequenceNode, Content: []*yaml.Node{f}})
			if strings.HasSuffix(why, ", which is encrypted with Ansible Vault") && mayPass == "" {
				mayPass = "the Vault-encrypted vars_files " + f.Value
			}
			if why == "" {
				all = append(all, nodes...)
			} else if _, err := c.statRoot(c.path(f.Value), true); err == nil || convert.LinkOut(err) || jinjaIn(f.Value) {
				unread = true // one it can't read could tie anything
			}
		}
	}
	// The first pass's ties serve the second: the inventory is read once.
	ties := c.tieCache[node]
	if ties == nil {
		ties = tieSecrets(all...)
		for _, inv := range invs {
			same := map[string]string{}
			for _, kv := range pairs(inv) {
				if o, ok := same[kv[1].Value]; ok {
					ties[o], ties[kv[0].Value] = append(ties[o], kv[0].Value), append(ties[kv[0].Value], o)
				} else {
					same[kv[1].Value] = kv[0].Value
				}
			}
		}
		c.tieCache[node] = ties
	}
	for _, src := range all {
		for _, kv := range pairs(src) {
			if secretNode(kv[0].Value, kv[1]) {
				markTied(kv[0].Value, ties, c.playSecrets)
			}
		}
	}
	if unread {
		markTied("*", ties, c.playSecrets)
	}
	// A name a secret in those files reads is the union's too, as a role's
	// default it's built from holds it.
	treeTies, marked := tieSecrets(tree...), map[string]bool{}
	for _, n := range tree {
		for _, kv := range pairs(n) {
			if secretNode(kv[0].Value, kv[1]) {
				markTied(kv[0].Value, treeTies, marked)
			}
		}
	}
	for _, n := range tree {
		for _, kv := range pairs(n) {
			if marked[kv[0].Value] {
				scalarsIn(kv[1], func(s string) { jinjaNames(s, false, func(x string) { union[x] = true }) })
			}
		}
	}
	for n := range union {
		if _, known := ties[n]; known || n == "" {
			markTied(firstOf(n, "*"), ties, c.playSecrets)
		}
	}
	// And all the whole conversion's graph marks, whatever role or play
	// it came from.
	for n := range c.union {
		if _, known := ties[n]; known || n == "*" {
			markTied(n, ties, c.playSecrets)
		}
	}
	// So is one a no_log task reads, or any, for an include it can't read.
	var tasks []taskFile
	for _, k := range []string{"pre_tasks", "tasks", "post_tasks", "handlers"} {
		tasks = append(tasks, taskFile{"\x00" + k, p[k]}) // no include names one
	}
	// Plays that alias the same task lists read the same names: the scan
	// runs once for them (#2220 rescan 55, D5).
	key := noLogKey{c.playNoLog, deref(p["pre_tasks"]), deref(p["tasks"]), deref(p["post_tasks"]), deref(p["handlers"])}
	names, done := c.noLogMemo[key]
	if !done {
		noLogReads(tasks, c.playNoLog, func(n string) { names = append(names, n) }, func(string) {}, func(string) (string, bool) { return "", false })
		if c.noLogMemo == nil {
			c.noLogMemo = map[noLogKey][]string{}
		}
		c.noLogMemo[key] = names
	}
	for _, n := range names {
		if c.graph != nil {
			c.graph.seeds[n] = true // a role's own name too
		}
		if _, known := ties[n]; known { // "*" too, for a template
			markTied(n, ties, c.playSecrets)
		} else if n == "" && !c.playSecrets[n] {
			c.playSecrets[n] = true
			for x := range ties {
				markTied(x, ties, c.playSecrets)
			}
		}
	}
	// Here, once all holds what the tasks set too: set_fact, block and
	// task vars, and the files an include_vars loads (#2371).
	keys := []string{"ansible_become_password", "ansible_become_pass", "ansible_doas_pass"}
	sudoKeys := append(keys[:2:2], "ansible_sudo_pass")
	suKeys := append(keys[:2:2], "ansible_su_pass")
	// group_vars and host_vars beside the playbook, which no inventory
	// here reads, may set one too, for hosts the converter can't tell.
	if c.inv == nil || !samePath(c.inv.dir, c.dir) {
		roleDirs = append(roleDirs, "group_vars", "host_vars")
	}
	passSrcs, may := c.passVars(append([]*yaml.Node{}, all[len(invs):]...), roleDirs)
	mayPass = firstNonEmpty(mayPass, may)
	k := c.becomePassword(p, sel, passSrcs, keys[:2]...)
	// doas, su and sudo also read their own, and one an earlier play's tasks
	// set or ansible.cfg asks for (#1961, #2419).
	altPass := firstNonEmpty(c.becomePassword(p, sel, passSrcs, keys...), c.hostBecomePass)
	sudoPass := firstNonEmpty(c.becomePassword(p, sel, passSrcs, sudoKeys...), c.hostSudoPass)
	if t := c.becomePassword(nil, nil, all[taskSets:tasksEnd], keys...); t != "" {
		c.hostBecomePass = t
	}
	if t := c.becomePassword(nil, nil, all[taskSets:tasksEnd], sudoKeys...); t != "" {
		c.hostSudoPass = t
	}
	sudo := become && !network && (method == "" || method == "sudo")
	// A refused doas or su play keeps its password notice too (#2447).
	alt := ""
	if m := sshMethod(method); become && (m == "doas" || m == "su") {
		alt = m
	}
	if alt == "su" {
		altPass = firstNonEmpty(c.becomePassword(p, sel, passSrcs, suKeys...), c.hostSuPass)
	}
	if t := c.becomePassword(nil, nil, all[taskSets:tasksEnd], suKeys...); t != "" {
		c.hostSuPass = t
	}
	if alt != "" && altPass == "" {
		altPass = c.cfgBecomePass(alt)
	}
	if sudo && sudoPass == "" {
		sudoPass = c.cfgBecomePass("sudo")
	}
	if _, may := sel.Vaulted(""); may && mayPass == "" {
		mayPass = "a Vault-encrypted group_vars or host_vars file"
	}
	// Unresolved hosts may be any, so a key anywhere may apply (#2438).
	maySet := " may set a become password, which the converter can't read"
	if unresolved && mayPass == "" {
		inv := c.inv.anyGroup()
		ks := sudoKeys
		switch {
		case network:
			ks = keys[:2]
		case alt == "doas":
			ks = keys
		case alt == "su":
			ks = suKeys
		}
		if k := c.becomePassword(nil, inv, nil, ks...); k != "" {
			mayPass, maySet = "the inventory's "+k, " may apply to this play's hosts, which the converter can't tell"
		} else if _, may := inv.Vaulted(""); may {
			mayPass = "a Vault-encrypted group_vars or host_vars file"
		}
	}
	// methodWhy already keeps doas and su off where such a file may set
	// ansible_become_method, so only sudo and enable read mayPass.
	// usePass points the ssh block at var.become_password_file for kind,
	// and says so where an earlier play needed the one file for another
	// method's secret.
	usePass := func(kind string) string {
		ssh.SetAttributeRaw("become_password_file", rawTokens("var.become_password_file"))
		before := maps.Clone(c.needPass)
		if c.needPass == nil {
			c.needPass = map[string]bool{}
		}
		c.needPass[kind] = true
		if before[kind] {
			return ""
		}
		// The pair goes in passKinds' order, whichever play came first.
		self := slices.IndexFunc(passKinds, func(k [2]string) bool { return k[0] == kind })
		for i, k := range passKinds {
			if before[k[0]] && i != self {
				a, b := k, passKinds[self]
				if self < i {
					a, b = b, a
				}
				return "; that one var.become_password_file serves the " + a[0] + " plays and the " + b[0] + " plays alike, so if the " + a[1] + " and the " + b[1] + " differ, run those circuits apart, each with the file it needs"
			}
		}
		return ""
	}
	switch {
	case become && network && k != "":
		// The secret is never copied, only pointed at (v0.65.0).
		c.playIssue(cb, name, node, "has an enable password in "+k+", which the converter never copies into a circuit; put the enable secret on one line in a file only you can read (chmod 600), and set var.become_password_file to its path"+usePass("enable"))
	case alt == "su" && carried:
		// su always asks, for root's password (#1961).
		from := ""
		if altPass != "" {
			from = " and a become password from " + altPass + ", which the converter never copies into a circuit"
		}
		c.playIssue(cb, name, node, "becomes with su"+from+"; su asks for root's password, so put it on one line in a file only you can read (chmod 600), and set var.become_password_file to its path"+usePass("su"))
	case alt == "doas" && carried && altPass != "":
		c.playIssue(cb, name, node, "becomes with doas and a become password from "+altPass+", which the converter never copies into a circuit; put the password doas asks for, the login user's own, on one line in a file only you can read (chmod 600), and set var.become_password_file to its path, or else add a permit nopass rule for the login user to /etc/doas.conf and remove become_password_file from the ssh block"+usePass("doas"))
	case alt == "doas" && carried && mayPass != "":
		// methodWhy reads no role's files, so mayPass can be one there (#2428).
		c.playIssue(cb, name, node, "becomes with doas, and "+mayPass+maySet+"; if it does, put the password doas asks for, the login user's own, on one line in a file only you can read (chmod 600), and set var.become_password_file to its path, or else remove become_password_file from the ssh block"+usePass("doas"))
	case alt != "" && (altPass != "" || mayPass != ""):
		from := " and a become password from " + altPass
		if altPass == "" {
			from = ", and " + mayPass + " may set a become password"
		}
		c.playIssue(cb, name, node, "asks for "+alt+from+", which the converter never copies into a circuit; with "+alt+" refused, the steps below become with sudo and no password, so a host that needs one fails at its first privileged step")
	case sudo && sudoPass != "":
		// Pointed at, never copied, as the enable secret is.
		c.playIssue(cb, name, node, "becomes with sudo and a become password from "+sudoPass+", which the converter never copies into a circuit; put the sudo password on one line in a file only you can read (chmod 600), and set var.become_password_file to its path"+usePass("sudo"))
	case become && network && mayPass != "":
		c.playIssue(cb, name, node, "becomes with enable, and "+mayPass+maySet+"; if it does, put the enable secret on one line in a file only you can read (chmod 600), and set var.become_password_file to its path, or else remove become_password_file from the ssh block"+usePass("enable"))
	case sudo && mayPass != "":
		c.playIssue(cb, name, node, "becomes with sudo, and "+mayPass+maySet+"; if it does, put the sudo password on one line in a file only you can read (chmod 600), and set var.become_password_file to its path, or else remove become_password_file from the ssh block"+usePass("sudo"))
	}
	// Unresolved hosts may be ones the inventory makes doas with a
	// password, which a sudo circuit's become can't serve (#2445).
	if sudo && unresolved && slices.ContainsFunc(c.inv.Definitions(), func(d map[string]string) bool { return isDoas(d["ansible_become_method"]) }) {
		if k := c.becomePassword(nil, c.inv.anyGroup(), nil, keys...); k != "" {
			c.playIssue(cb, name, node, "becomes with sudo, but the inventory sets ansible_become_method to doas, and "+k+", on hosts the converter can't tell are this play's or not; those hosts may become with doas and a password, which this circuit's sudo can't give them; give them a circuit of their own with become_method = \"doas\" and become_password_file in its ssh block, or set those here if every host uses doas")
		}
	}
	if c.graph != nil {
		c.graph.add(ties)
		c.graph.add(nameEdges(all...))
		for _, n := range all[len(invs):] {
			for _, kv := range pairs(deref(n)) {
				c.graph.markStatic(kv[0].Value)
			}
		}
		ps := map[string]bool{}
		for _, n := range srcs {
			for _, kv := range pairs(deref(n)) {
				// A plain yes, on, null or number is no string to PyYAML,
				// so it defines no variable of that name (#2220 rescan 38).
				if kind, _ := yaml11Scalar(kv[0].Value); kv[0].Style == 0 && (kind != "" || kv[0].Value == "") {
					continue
				}
				ps[kv[0].Value] = true
			}
		}
		for _, e := range seq(p["vars_prompt"]) {
			ps[scalar(mapping(e)["name"])] = true
		}
		c.graph.playStatic = append(c.graph.playStatic, ps)
		w := newTaskWalker(c.graph, c.playTaskFiles, func(name string) bool { r := c.prescanRole(name); return r == nil || r.hides })
		w.play(p, c.file, c.playNoLog)
		c.graphVarsDirs()
		maps.Copy(c.graph.seeds, c.playSecrets)
		maps.Copy(c.graph.seeds, union)
		if unread {
			c.graph.seeds["*"] = true
		}
		return nil
	}
	// The inventory's variables, group_vars and host_vars included, come
	// below the play's own, as in Ansible. Only one every host in the play
	// shares can become a value in a step; one that differs by host stays
	// for review.
	// A value the play withholds is always secretMark, one that looks like
	// a secret too, which a step or a reason would otherwise print (#2220
	// rescan 22; so since #2208).
	withheld := func(k string) bool { return c.playSecrets[k] || c.union["*"] || c.union[""] }
	for k, v := range common {
		vars[k] = hideSecret(k, v)
		if withheld(k) {
			vars[k] = secretMark
		}
	}
	// A vars_files file's values beat the play's vars, a later file
	// winning, as Ansible's play vars_files outrank play vars.
	for _, src := range srcs {
		for k, v := range mapping(src) {
			if v.Kind == yaml.ScalarNode {
				vars[k] = hideSecret(k, v.Value)
				if withheld(k) && v.Value != vaultMark {
					vars[k] = secretMark // a vault value has a reason of its own
				}
				delete(c.retypedVars, k)
				if why := yaml11Retyped(k, v); why != "" && !withheld(k) {
					c.retypedVars[k] = why // its reason quotes the value
				}
			}
		}
	}
	if !c.roleCalls {
		if p["roles"] != nil {
			c.issue(cb, name, p["roles"], "uses roles; convert with -out and each role's circuit is written beside the playbook's and called as a module, or convert each with -role")
		}
		var tasks []taskAt
		for i, key := range []string{"pre_tasks", "tasks", "post_tasks"} {
			for _, t := range at(seq(p[key]), c.file) {
				t.section = i
				tasks = append(tasks, t)
			}
		}
		c.steps(cb, tasks, seq(p["handlers"]), c.file, become, vars)
		return []*hclwrite.Block{circuit}
	}

	// The play's parts, each waiting for the one before. The first circuit
	// holds the play's hosts, login and any comments about the play, so it
	// stays even with no steps when those comments are there.
	var blocks []*hclwrite.Block
	after := ""
	commented := len(c.res.Review) > review
	c.playHandlers, c.playNotifies, c.playUnread = handlersOf(seq(p["handlers"])), map[string]bool{}, ""
	imports := c.imports
	for _, key := range []string{"pre_tasks", "tasks", "post_tasks"} {
		c.notifiesIn(seq(p[key]), c.file, []string{c.file})
	}
	c.imports = imports
	segs := c.segments(p)
	for i, seg := range segs {
		// A task reading facts in a later part still counts as later.
		c.factsTail = false
		for _, later := range segs[i+1:] {
			for _, t := range later.tasks {
				c.factsTail = c.factsTail || readsFacts(t.node)
			}
		}
		if seg.call != nil {
			if i == 0 && commented {
				blocks = append(blocks, circuit)
			}
			mods, a := c.calls(seg.call, cb, mapping(p["vars"]), after)
			blocks = append(blocks, mods...)
			after = a
			continue
		}
		next := circuit
		if i > 0 {
			next = hclwrite.NewBlock("circuit", []string{convert.Unique(name, used)})
			nb := next.Body()
			nb.SetAttributeRaw("hosts", cb.GetAttribute("hosts").Expr().BuildTokens(nil))
			nb.AppendNewline()
			for _, blk := range cb.Blocks() {
				if blk.Type() == "ssh" {
					nb.AppendBlock(hclwrite.NewBlock("ssh", nil))
					nb.Blocks()[len(nb.Blocks())-1].Body().AppendUnstructuredTokens(blk.Body().BuildTokens(nil))
				}
			}
		}
		c.steps(next.Body(), seg.tasks, seq(p["handlers"]), c.file, become, vars)
		if after != "" {
			waitFor(next, after)
		}
		blocks = append(blocks, next)
		if a := finished(next); a != "" {
			after = a
		}
	}
	c.factsTail = false
	// A become password that may not apply is passed on to the module
	// calls, and the facts data source, too: say they lose it as well.
	if c.modsFile {
		const drop = "or else remove become_password_file from the ssh block"
		with := "or else remove become_password_file from the ssh block of each of this play's circuits"
		if c.factsFile {
			with += " and of the conn3x_host data source that reads their OS family"
		}
		with += ", and ssh_become_password_file from each module block that calls a role's circuit"
		for i, r := range c.res.Review[review:] {
			if r.Task == "play "+name {
				c.res.Review[review+i].Reason = strings.Replace(r.Reason, drop, with, 1)
			}
		}
		// The TODO is already in the circuit: rewrite its comment token.
		for _, t := range cb.BuildTokens(nil) {
			if t.Type == hclsyntax.TokenComment && strings.Contains(string(t.Bytes), drop) {
				t.Bytes = []byte(strings.Replace(string(t.Bytes), drop, with, 1))
			}
		}
	}
	// Each circuit converts the play's handlers again; say once what they
	// leave for review.
	seen := map[string]bool{}
	kept := c.res.Review[:review]
	for _, r := range c.res.Review[review:] {
		k := fmt.Sprintf("%s:%d:%s:%s", r.File, r.Line, r.Task, r.Reason)
		if !seen[k] {
			seen[k] = true
			kept = append(kept, r)
		}
	}
	c.res.Review = kept
	return blocks
}

// steps converts tasks, read from c.file, and the handlers they notify into
// a circuit's steps and handlers, inlining import_tasks first.
func (c *converter) steps(cb *hclwrite.Body, taskNodes []taskAt, handlerNodes []*yaml.Node, handlerFile string, become bool, vars map[string]string) {
	file := c.file
	defer func() { c.file = file }()
	c.file = handlerFile
	// Handlers first, so steps know which notify targets exist.
	handlers := map[string]string{} // Ansible handler name => Conn3x handler name
	var handlerBlocks []*hclwrite.Block
	usedH := map[string]int{}
	listens := c.listens
	defer func() { c.listens = listens }()
	c.listens = map[string][]listener{}
	for _, h := range handlerNodes {
		hn := scalar(mapping(h)["name"])
		for _, topic := range listOf(mapping(h)["listen"]) {
			c.listens[topic] = append(c.listens[topic], listener{name: hn})
		}
		if hname, ok := daemonReloadOnly(h); ok {
			handlers[hname] = "" // notified, but nothing to run
			c.listening(hname, "")
			why := "only runs systemctl daemon-reload, which Conn3x does itself before a service step or handler acts on a unit whose file changed, so it has no handler here. If it was for a unit nothing restarts, such as a timer, add a command step that runs systemctl daemon-reload"
			cb.AppendNewline()
			convert.Comment(cb, fmt.Sprintf("TODO(convert): Handler %q (%s line %d) %s.", hideName(hname), c.file, h.Line, why))
			c.res.Notes = append(c.res.Notes, Issue{Task: hideName(hname), File: c.file, Line: h.Line, Reason: readableReason(why)})
			continue
		}
		// The gate first, a handler's too (#2220 rescan 45).
		if _, hargs := taskModule(mapping(h)); argsTrip(moduleKey(mapping(h)), mapping(h), hargs) != "" {
			c.gateTrip(h)
			c.issue(cb, hideName(scalar(mapping(h)["name"])), h, argsTrip(moduleKey(mapping(h)), mapping(h), hargs))
			continue
		}
		if why := freeLoopItems(mapping(h)); why != "" {
			c.leaveArgsOut(h)
			c.issue(cb, hideName(scalar(mapping(h)["name"])), h, why)
			continue
		}
		kind, attrs, hname, when := c.handler(cb, h, vars)
		if attrs == nil {
			continue
		}
		// The one gate every written step passes, a handler's too (#2220
		// rescan 44).
		_, hargs := taskModule(mapping(h))
		if why := secretGate(moduleKey(mapping(h)), mapping(h), hargs, [][]attr{attrs}, nil); why != "" {
			c.gateTrip(h)
			c.issue(cb, hname, h, why)
			continue
		}
		id := convert.Unique(convert.Slug(hideName(hname)), usedH)
		handlers[hname] = id
		c.listening(hname, id)
		hb := hclwrite.NewBlock("handler", []string{id})
		if when != "" {
			hb.Body().SetAttributeRaw("when", rawTokens(when))
		}
		if mod, args := moduleOf(mapping(h)); droppedSleep(mod, args) {
			convert.Comment(hb.Body(), "Ansible's sleep is dropped: under systemd, which Conn3x acts through, Ansible ignores it too.")
		}
		sb := hb.Body().AppendNewBlock(kind, nil).Body()
		for _, a := range attrs {
			if a.raw != "" {
				sb.SetAttributeRaw(a.key, rawTokens(a.raw))
			} else {
				sb.SetAttributeValue(a.key, a.val)
			}
		}
		handlerBlocks = append(handlerBlocks, hb)
	}
	c.file = file

	// Each task flattens from its own file: a role call in an imported file
	// splits the play, and the tasks around it still come from that file.
	imports := c.imports
	flat := func() []taskAt {
		c.imports = imports
		var tasks []taskAt
		for _, t := range taskNodes {
			for _, f := range c.flatten([]*yaml.Node{t.node}, t.file, t.stack) {
				f.section = t.section
				tasks = append(tasks, f)
			}
		}
		return tasks
	}
	tasks := flat()
	c.findProbes(tasks, vars)
	// An include's when can read a probe, which findProbes only finds once
	// the tasks are flat, so flatten again with the probes known, until no
	// probe comes or goes. A role's tasks reach steps once, so its probes
	// are all from here.
	for i, seen := 0, 0; c.role != nil && len(c.role.probes) != seen && i < 8; i++ {
		seen = len(c.role.probes)
		tasks = flat()
		c.role.probes, c.role.probeBlocks = map[string]*probe{}, nil
		c.findProbes(tasks, vars)
	}
	markFlushes(tasks)
	// Handlers run after every task, so they count as later for all of them.
	c.factsAfter = map[*yaml.Node]bool{}
	later := c.factsTail
	for _, h := range handlerNodes {
		later = later || readsFacts(h)
	}
	for i := len(tasks) - 1; i >= 0; i-- {
		c.factsAfter[tasks[i].node] = later
		node := tasks[i].node
		if c.role != nil {
			// A role task's when on ansible_facts.packages becomes a step's
			// when, so it doesn't leave facts unread.
			later = later || readsFacts(withoutWhen(node)) || c.role.whenReadsFacts(mapping(node)["when"])
		} else {
			later = later || readsFacts(node)
		}
	}
	used := map[string]int{}
	c.jsonPairs(tasks)
	c.keyPairs(tasks)
	c.formatPairs(tasks)
	c.csrs, c.capPaths, c.cronFiles = map[string]map[string]*yaml.Node{}, map[string]int{}, map[string]int{}
	for _, t := range tasks {
		mod, args := moduleOf(mapping(t.node))
		if mod == "openssl_csr" && scalar(args["path"]) != "" {
			c.csrs[scalar(args["path"])] = args
		}
		if mod == "capabilities" {
			c.capPaths[scalar(args["path"])]++
		}
		if mod == "cron" {
			c.cronFiles[scalar(args["cron_file"])]++
		}
	}
	c.findUnreadRegisters(tasks)
	var key taskAt // a key task waiting on the repository task after it
	// Since the last flush: a notifier converted, and one left for review.
	notified, reviewed := false, false
	section, flushAt := 0, ""
	// Whether the task just before became a step, for a folded win_format.
	prevConverted := false
	for _, t := range tasks {
		c.file = t.file
		// Ansible flushes the handlers at the end of each play section.
		// The flush matters only with a step from a later section below.
		if t.section != section && flushAt != "" && (notified || reviewed) {
			cb.AppendNewline()
			convert.Comment(cb, fmt.Sprintf("Ansible runs the handlers notified so far at the end of %s.", flushAt))
			cb.AppendNewBlock("flush", []string{convert.Unique([]string{"pre_tasks", "tasks"}[section]+"_end", used)})
			notified, reviewed = false, false
		}
		section, flushAt = t.section, t.flushAt
		notifies := len(listOf(mapping(t.node)["notify"])) > 0
		if _, ok := c.formatFolded[t.node]; ok {
			c.settleFormat(cb, t, prevConverted)
			prevConverted = false
			continue
		}
		prevConverted = false
		if t.reason != "" {
			reviewed = reviewed || notifies
			c.role.leftFacts(t.node)
			c.issue(cb, scalar(mapping(t.node)["name"]), t.node, t.reason)
			if key.node != nil {
				c.settleKey(cb, key, false)
				key = taskAt{}
			}
			continue
		}
		if src, ok := c.jsonRead[t.node]; ok {
			cb.AppendNewline()
			convert.Comment(cb, fmt.Sprintf("Task %q (%s line %d) reads %s for the next task, whose json_value steps edit it in place.", hideName(scalar(mapping(t.node)["name"])), t.file, t.node.Line, src))
			c.res.Converted++
			continue
		}
		if _, ok := c.keyFolded[t.node]; ok {
			key = t // settled by the repository task after it
			continue
		}
		if isFlushHandlers(t.node) {
			c.flushHandlers(cb, t, reviewed, used)
			notified, reviewed = false, false
			continue
		}
		c.block = t
		before := c.res.Converted
		c.task(cb, t.node, become, vars, handlers, used)
		prevConverted = c.res.Converted > before
		if c.res.Converted == before {
			c.role.leftFacts(t.node)
			reviewed = reviewed || notifies
		} else {
			notified = notified || notifies
		}
		if key.node != nil {
			c.settleKey(cb, key, c.res.Converted > before)
			key = taskAt{}
		}
	}
	c.block = taskAt{}
	for _, hb := range handlerBlocks {
		cb.AppendNewline()
		cb.AppendBlock(hb)
	}
}

// serial carries a play's serial over as batch_size, which rolls out the
// circuit a batch at a time; batch_size needs strategy = "per_host". A
// list, such as [1, 5, "50%"], carries over as a list.
func (c *converter) serial(cb *hclwrite.Body, name string, p map[string]*yaml.Node, node *yaml.Node) {
	n := p["serial"]
	if n == nil {
		return
	}
	items := []*yaml.Node{n}
	if n.Kind == yaml.SequenceNode {
		items = n.Content
	}
	sizes := make([]cty.Value, 0, len(items))
	for _, item := range items {
		v := scalar(item)
		size, _, err := configs.ParseConn3xBatchSize(v)
		if item.Kind != yaml.ScalarNode || err != nil {
			break
		}
		if size > 0 {
			sizes = append(sizes, cty.NumberIntVal(int64(size)))
		} else {
			sizes = append(sizes, cty.StringVal(v))
		}
	}
	switch {
	case len(items) == 0 || len(sizes) < len(items):
		c.playIssue(cb, name, node, "sets serial to something other than numbers of hosts or percentages; set batch_size and max_failures on the circuit yourself")
		return
	case c.roleCalls && p["roles"] != nil:
		c.playIssue(cb, name, node, "sets serial and calls roles, which become several circuits, and a batched apply rolls out one; set batch_size on the circuit to batch")
		return
	}
	cb.SetAttributeValue("strategy", cty.StringVal("per_host"))
	if n.Kind == yaml.SequenceNode {
		cb.SetAttributeValue("batch_size", cty.TupleVal(sizes))
	} else {
		cb.SetAttributeValue("batch_size", sizes[0])
	}
	if m := p["max_fail_percentage"]; m != nil {
		pct := strings.TrimSuffix(scalar(m), "%")
		if _, _, err := configs.ParseConn3xMaxFailures(pct + "%"); m.Kind != yaml.ScalarNode || err != nil {
			c.playIssue(cb, name, node, "sets max_fail_percentage to something other than one percentage from 0 to 100; set max_failures on the circuit yourself")
			return
		}
		cb.SetAttributeValue("max_failures", cty.StringVal(pct+"%"))
	}
}

// playKeys are what a play may set and convert: the converter reads them, or
// they change how Ansible gathers facts, orders hosts or stops on a failure,
// and nothing about what a task does. Any other key is reported, so a play
// with check_mode or connection: local doesn't quietly become live steps.
var playKeys = map[string]bool{
	"name": true, "hosts": true, "become": true, "become_user": true, "remote_user": true, "vars": true,
	"roles": true, "handlers": true, "pre_tasks": true, "tasks": true, "post_tasks": true, "no_log": true, "tags": true,
	"gather_facts": true, "gather_subset": true, "gather_timeout": true, "fact_path": true, "collections": true,
	"strategy": true, "serial": true, "order": true, "max_fail_percentage": true, "any_errors_fatal": true,
	"force_handlers": true, "throttle": true, "debugger": true, "diff": true,
}

// neverReason is why a task tagged never stays behind.
const neverReason = "is tagged never, so Ansible runs it only when one of its tags is asked for, and a step would run on every apply"

// neverTagged reports whether tags, a list or a comma-separated string,
// holds never.
func neverTagged(n *yaml.Node) bool {
	for _, tags := range listOf(n) {
		for _, tag := range strings.Split(tags, ",") {
			if strings.TrimSpace(tag) == "never" {
				return true
			}
		}
	}
	return false
}

// handlerKeys are what a handler may set besides its module. listen is read
// where handlers are listed, for notifyTargets.
var handlerKeys = map[string]bool{"name": true, "listen": true, "tags": true, "no_log": true}

// gap is a default the step reads that some hosts' vars files don't set,
// with the axis entries that do.
type gap struct {
	name    string
	present []osFamily
}

// gapPreconditions, in lifecycle block lb, stops the plan for a host whose vars file doesn't set a
// default the step reads, unless the caller sets it, as Ansible stops on
// the undefined value. Without it HCL would say only that the key doesn't
// identify an element.
func (c *converter) gapPreconditions(lb *hclwrite.Body, gaps []gap) {
	for _, g := range gaps {
		// An entry whose file sets the value in a form the converter can't
		// read isn't one Ansible stops on, so it gets its own message.
		src := firstOf(c.role.defaultOf[g.name], c.role.listDefaults[g.name].src)
		var present, missing, unread []string
		for _, f := range g.present {
			present = append(present, hclString(f.id()))
		}
		for _, f := range c.axisFor(osFamilies) {
			switch {
			case slices.ContainsFunc(g.present, func(p osFamily) bool { return p.id() == f.id() }):
			case c.role.familyWhy[f.id()][src] != "":
				unread = append(unread, hclString(f.id()))
			default:
				missing = append(missing, hclString(f.id()))
			}
		}
		add := func(others []string, msg string) {
			pb := lb.AppendNewBlock("precondition", nil).Body()
			pb.SetAttributeRaw("condition", rawTokens(fmt.Sprintf("var.%s != null || contains([%s], %s)", g.name, strings.Join(slices.Concat(present, others), ", "), c.axisExpr())))
			pb.SetAttributeRaw("error_message", rawTokens(msg))
		}
		if len(missing) > 0 {
			add(unread, fmt.Sprintf(`"${each.key} loads none of the role's vars files that set %s, so Ansible would stop here too. Set var.%s for it."`, g.name, g.name))
		}
		if len(unread) > 0 {
			add(missing, fmt.Sprintf(`"${each.key} loads a vars file that sets %s to a value the converter can't carry over, such as Jinja or true or false. Set var.%s for it."`, src, g.name))
		}
	}
}

// packageListAsLoop reads a package task whose name is a role default
// that's a list, name: "{{ php_packages }}", as the same task looping over
// it with name: "{{ item }}". Ansible installs the list in one go and a step
// per item in turn, which leaves the host the same. t is changed in place;
// the task's own node, which a TODO quotes, isn't.
func (c *converter) packageListAsLoop(t map[string]*yaml.Node) {
	if c.role == nil || t["loop"] != nil || t["with_items"] != nil {
		return
	}
	for k, v := range t {
		if keywords[k] || !packageModules[k[strings.LastIndex(k, ".")+1:]] {
			continue
		}
		// name={{ php_packages }} text: parse_kv gives name the same
		// "{{ php_packages }}" the mapping form does, and the list templates
		// to a list either way.
		if v.Kind == yaml.ScalarNode && t["args"] == nil {
			v = kvMapping(v)
		}
		if v == nil || v.Kind != yaml.MappingNode {
			continue
		}
		args := mapping(v)
		m := bareRef.FindStringSubmatch(scalar(args["name"]))
		if m == nil || (c.role.lists[m[1]] == nil && c.role.listDefaults[m[1]].src == "") {
			return
		}
		cp := *v
		cp.Content = append([]*yaml.Node(nil), v.Content...)
		for i := 0; i+1 < len(cp.Content); i += 2 {
			if cp.Content[i].Value == "name" {
				cp.Content[i+1] = &yaml.Node{Kind: yaml.ScalarNode, Value: "{{ item }}", Line: v.Line, Column: v.Column}
			}
		}
		t[k] = &cp
		t["loop"] = &yaml.Node{Kind: yaml.ScalarNode, Value: "{{ " + m[1] + " }}", Line: v.Line, Column: v.Column}
		return
	}
}

// kvMapping reads key=value text the way moduleOf does, as a mapping node,
// or nil when a word has no = or the line doesn't split, which Ansible
// passes on as _raw_params.
func kvMapping(v *yaml.Node) *yaml.Node {
	words, ok := splitArgs(v.Value)
	if !ok {
		return nil
	}
	out := &yaml.Node{Kind: yaml.MappingNode, Line: v.Line, Column: v.Column}
	for _, w := range words {
		key, val, ok := strings.Cut(w, "=")
		if !ok {
			return nil
		}
		out.Content = append(out.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Value: strings.TrimSpace(key), Line: v.Line, Column: v.Column},
			&yaml.Node{Kind: yaml.ScalarNode, Value: unquoteArg(strings.TrimSpace(val)), Line: v.Line, Column: v.Column})
	}
	return out
}

// daemonReloadOnly reports whether handler h does nothing but reload
// systemd, as systemd_service: {daemon_reload: true} does, and its name.
func daemonReloadOnly(h *yaml.Node) (string, bool) {
	t := mapping(h)
	for k := range t {
		if k != "name" && keywords[k] {
			return "", false
		}
	}
	mod, args := moduleOf(t)
	delete(args, "_raw") // daemon-reload=true text, read into args too
	if mod != "systemd" && mod != "systemd_service" || len(args) != 1 {
		return "", false
	}
	d := args["daemon_reload"]
	if d == nil {
		d = args["daemon-reload"] // the option's alias
	}
	v, ok := yamlBool(d)
	return scalar(t["name"]), ok && v && scalar(t["name"]) != ""
}

// handler converts a handler that restarts or reloads a service, or runs a
// command, into its service or command block: the block's type and
// attributes, returned with its Ansible name and when, or leaves it for
// review.
func (c *converter) handler(cb *hclwrite.Body, h *yaml.Node, vars map[string]string) (string, []attr, string, string) {
	t := mapping(h)
	hname := scalar(t["name"])
	if c.hidesValues(h) {
		c.issue(cb, hname, h, noLogReason)
		return "", nil, "", ""
	}
	if c.playNever || neverTagged(t["tags"]) {
		c.issue(cb, hname, h, neverReason)
		return "", nil, "", ""
	}
	if why := c.dropRunConstants(t); why != "" {
		c.issue(cb, hname, h, why)
		return "", nil, "", ""
	}
	var when string
	if w := t["when"]; w != nil {
		if when = c.handlerWhen(w); when == "" {
			c.issue(cb, hname, h, "is a handler with a when the converter can't translate yet")
			return "", nil, "", ""
		}
	}
	for _, k := range sortedKeys(t) {
		// changed_when would only decide whether the handler's own notify
		// fires, and a handler with one stays for review.
		if keywords[k] && !handlerKeys[k] && k != "when" && k != "changed_when" {
			if why := c.readsWhy(scalar(t[k]), c.file, h.Line); k == "register" && why != "" {
				c.issue(cb, hname, h, "is a handler that "+why)
				return "", nil, "", ""
			}
			c.issue(cb, hname, h, "is a handler that uses "+k+", which the converter can't translate yet")
			return "", nil, "", ""
		}
	}
	mod, args := moduleOf(t)
	if mod == "command" || mod == "shell" {
		return c.commandHandler(cb, h, hname, when, mod, args, vars)
	}
	action := map[string]string{"restarted": "restart", "reloaded": "reload"}[scalar(args["state"])]
	// A state from a role default, restarted or reloaded in the role,
	// follows the variable, which is checked to stay one of the two.
	stateVar := ""
	if m := jinja.FindStringSubmatch(scalar(args["state"])); action == "" && m != nil && m[0] == strings.TrimSpace(scalar(args["state"])) {
		if d := c.roleDefault(m[1]); d != nil && (d.value == "restarted" || d.value == "reloaded") && c.role.computed[m[1]] == "" {
			stateVar, action = m[1], "var"
		}
	}
	// name=x state=restarted text also carries _raw, which tasks ignore too.
	n := len(args)
	if _, raw := args["_raw"]; raw {
		n--
	}
	// The service action hands a systemd host to the systemd module and
	// drops sleep first, and Conn3x acts only through systemd.
	if droppedSleep(mod, args) {
		n--
	}
	if why := handlerRefusal(mod, args, action, n); why != "" {
		c.issue(cb, hname, h, why)
		return "", nil, "", ""
	}
	act := s("action", action)
	if stateVar != "" {
		act = attr{key: "action", raw: fmt.Sprintf(`var.%s == "reloaded" ? "reload" : "restart"`, stateVar)}
	}
	convert := func(vars map[string]string) ([]step, string) {
		in := c.input(mod, args, vars, nil)
		in.ignore("state")
		in.ignore("sleep")
		svc := []step{{attrs: []attr{s("name", in.str("name")), act}}}
		if in.problem != "" {
			return nil, in.problem
		}
		return svc, resolveMarks(svc)
	}
	var svc []step
	var reason string
	if names := c.familyNames(args, vars); len(names) == 0 {
		svc, reason = convert(vars)
	} else {
		// A service named per family in vars/, as apache2 or httpd: convert
		// once per family and look the name up by the host's family, as a
		// task does. A handler runs on each host, so each.key is the host.
		// A name a set_fact defaults to a family's value, which the caller
		// can set instead, takes the caller's value when set, as a task's
		// argument does.
		byFamily, callerByFamily := map[string][]step{}, map[string][]step{}
		for _, f := range c.axisFor(osFamilies) {
			var fv, cv map[string]string
			if fv, cv, reason = c.familyValues(nil, f, names, vars, "a handler", nil); reason != "" {
				break
			}
			fsvc, freason := convert(fv)
			if freason != "" {
				reason = freason + " (with the values for " + f.hosts() + ")"
				break
			}
			byFamily[f.id()] = fsvc
			if cv == nil {
				continue
			}
			if reason = callerKeys(mod, args, names, c.role.defaultOf); reason != "" {
				break
			}
			if callerByFamily[f.id()], freason = convert(cv); freason != "" {
				reason = freason + " (with a value the caller sets)"
				break
			}
		}
		if reason == "" {
			svc, reason = mergeFamilies(byFamily, c.axisFor(osFamilies), c.axisExpr())
		}
		if reason == "" && len(callerByFamily) > 0 {
			if svc, reason = withCaller(svc, callerByFamily, c.role.defaultOf, c.axisFor(osFamilies)); reason == "" {
				for _, n := range names {
					if _, isDefault := c.role.defaultOf[n]; isDefault {
						c.role.defaultUsed[n] = true
					}
				}
			}
		}
		if reason == "" {
			c.role.familyUsed = true
		}
	}
	if reason != "" {
		// These start with the argument, such as "name uses a Jinja
		// expression ...", and read as they do for a task.
		c.issue(cb, hname, h, reason)
		return "", nil, "", ""
	}
	if stateVar != "" {
		c.role.handlerState[stateVar] = true
	}
	if when != "" {
		c.role.whenUses(when)
	}
	for _, a := range svc[0].attrs {
		if c.role != nil {
			c.role.whenUses(a.raw)
		}
	}
	return "service", svc[0].attrs, hname, when
}

// commandHandler converts a handler that runs command or shell into a
// command block, read exactly as a command task is: the same shlex split,
// expand_argument_vars and exec prefix. The guards and stdin a command
// task carries stay for review, since a command handler has neither: when
// it runs is when its notifiers changed. Ansible's command module always
// reports changed, which only matters to a handler's own notify, and that
// stays for review in any handler.
func (c *converter) commandHandler(cb *hclwrite.Body, h *yaml.Node, hname, when, mod string, args map[string]*yaml.Node, vars map[string]string) (string, []attr, string, string) {
	for _, k := range []string{"creates", "removes", "stdin"} {
		if args[k] != nil {
			c.issue(cb, hname, h, "is a handler that runs "+mod+" with "+k+", which a Conn3x command handler doesn't have; it runs when a step that notifies it changed something")
			return "", nil, "", ""
		}
	}
	in := c.input(mod, args, vars, nil)
	in.gated = true // a handler runs only when notified, which is its guard
	steps, reason := commandModule(in)
	if reason == "" {
		reason = in.problem
	}
	if reason == "" {
		if extra := in.unused(); len(extra) > 0 {
			reason = "sets " + strings.Join(extra, ", ") + ", which the converter can't translate yet"
		}
	}
	if reason == "" {
		reason = resolveMarks(steps)
	}
	if reason != "" {
		c.issue(cb, hname, h, reason)
		return "", nil, "", ""
	}
	if when != "" {
		c.role.whenUses(when)
	}
	for _, a := range steps[0].attrs {
		if c.role != nil {
			c.role.whenUses(a.raw)
		}
	}
	return "command", steps[0].attrs, hname, when
}

// droppedSleep reports whether a handler's sleep is one the service
// action drops on a systemd host (plugins/action/service.py UNUSED_PARAMS).
// Ansible templates a task's args before its action runs, so a Jinja one
// isn't: it could still stop on an undefined name. The systemd module
// itself refuses sleep.
func droppedSleep(mod string, args map[string]*yaml.Node) bool {
	v := args["sleep"]
	return mod == "service" && v != nil && v.Kind == yaml.ScalarNode && !jinjaIn(v.Value)
}

// handlerRefusal is why a handler running mod with args, n of them read,
// isn't a service restart or reload a Conn3x handler can do, or "".
func handlerRefusal(mod string, args map[string]*yaml.Node, action string, n int) string {
	const only = "; Conn3x handlers restart or reload a service, or run a command"
	switch {
	case mod == "include_tasks" || mod == "import_tasks":
		return "is a handler that runs other tasks, from " + scalar(args["_raw"]) + scalar(args["file"]) + only
	case mod != "service" && mod != "systemd" && mod != "systemd_service":
		return "is a handler that runs " + mod + " rather than restarting or reloading a service" + only
	case scalar(args["name"]) == "":
		return "is a handler without a service name" + only
	case action == "":
		return fmt.Sprintf("is a handler that sets state to %q rather than restarted or reloaded%s", scalar(args["state"]), only)
	case n != 2:
		var extra []string
		for _, k := range sortedKeys(args) {
			if k != "name" && k != "state" && k != "_raw" && (k != "sleep" || !droppedSleep(mod, args)) {
				extra = append(extra, k)
			}
		}
		return "is a handler that also sets " + strings.Join(extra, ", ") + ", which a Conn3x handler can't carry" + only
	}
	return ""
}

// handlerWhen is a role handler's when as a Conn3x handler's: one
// condition, or a list whose every condition whenExpr reads. "" for any
// other, including a when on the family alone, which only tasks narrow by,
// and one on a late probe, which a handler can't wait for the apply to read.
func (c *converter) handlerWhen(w *yaml.Node) string {
	if c.role == nil {
		return ""
	}
	conds := []*yaml.Node{w}
	if w.Kind == yaml.SequenceNode {
		conds = w.Content
	}
	var out []string
	for _, e := range conds {
		b := c.role.whenExpr(e)
		if b == "" || c.role.lateRef(b) {
			return ""
		}
		out = append(out, b)
	}
	return andAll(out)
}

// andAll joins conditions with &&. One with an || goes in parentheses,
// or && would bind into it.
func andAll(conds []string) string {
	if len(conds) == 1 {
		return conds[0]
	}
	wrapped := make([]string, len(conds))
	for i, c := range conds {
		if wrapped[i] = c; strings.Contains(c, "||") {
			wrapped[i] = "(" + c + ")"
		}
	}
	return strings.Join(wrapped, " && ")
}

// roleDefault is the role default called name, or nil outside a role.
func (c *converter) roleDefault(name string) *roleDefault {
	if c.role == nil {
		return nil
	}
	return c.role.defaults[name]
}

// input is what a module reads a task's arguments through.
func (c *converter) input(mod string, args map[string]*yaml.Node, vars map[string]string, items []string) *input {
	in := &input{mod: mod, role: c.role, args: args, vars: vars, dir: c.dir, root: c.root, rootDir: c.rootDir, looks: c.looks(), read: c.source, spent: c.spent, used: map[string]bool{}, loop: items != nil, runAs: c.runAs, retypedVars: c.retypedVars}
	if !c.spent.charge(1, 0) {
		in.fail(spentWhy())
	}
	if c.role == nil { // a role's circuit is written in its own directory
		in.modDir = c.modDir
	}
	in.checkFreeText()
	return in
}

// effectiveUser is who a play's tasks run as, as an expression, or empty when
// anything the converter can see could change that. It's for a step whose
// target depends on the user, like ~/.ssh/known_hosts; login's own choice of
// user is what the circuit connects as, so it's reused rather than guessed.
func (c *converter) effectiveUser(p map[string]*yaml.Node, group *Group, become bool, ssh *hclwrite.Body) string {
	if p["become_user"] != nil || p["vars_files"] != nil || (p["remote_user"] != nil && !become) {
		return ""
	}
	vars := mapping(p["vars"])
	for _, key := range []string{"ansible_become", "ansible_become_user", "ansible_user", "ansible_ssh_user"} {
		if vars[key] != nil || (key != "ansible_user" && group != nil && len(group.Values(key)) > 0) {
			return ""
		}
	}
	for _, name := range []string{"ansible.cfg", "group_vars", "host_vars"} {
		there, ok := c.statMemo[name]
		if !ok {
			// Through the root: one linked out may be there (#2549).
			_, err := c.statRoot(c.path(name), false)
			there = err == nil || convert.LinkOut(err)
			if c.statMemo == nil {
				c.statMemo = map[string]bool{}
			}
			c.statMemo[name] = there
		}
		if there {
			return ""
		}
	}
	if become {
		return `"root"`
	}
	return strings.TrimSpace(string(ssh.GetAttribute("user").Expr().BuildTokens(nil).Bytes()))
}

// playChangesUser names what makes a play's tasks run as a user the circuit
// wouldn't run them as, or returns "". A circuit runs as root under become and
// otherwise as its login user. With become on, remote_user only picks who logs
// in; become_user is ignored when become is plainly off.
func playChangesUser(p map[string]*yaml.Node, group *Group, become bool) string {
	vars := mapping(p["vars"])
	inventory := func(key string) []string {
		if group == nil {
			return nil
		}
		return group.Values(key)
	}
	becomeOff := p["become"] != nil && noLogOff(p["become"])
	if !becomeOff {
		if n := p["become_user"]; n != nil && scalar(n) != "root" {
			return "become_user"
		}
		if n := vars["ansible_become_user"]; n != nil && scalar(n) != "root" {
			return "ansible_become_user"
		}
		for _, v := range inventory("ansible_become_user") {
			if v != "root" {
				return "ansible_become_user"
			}
		}
	}
	if vars["ansible_become"] != nil || len(inventory("ansible_become")) > 0 {
		return "ansible_become"
	}
	if become {
		return ""
	}
	if p["remote_user"] != nil {
		return "remote_user"
	}
	for _, key := range []string{"ansible_user", "ansible_ssh_user"} {
		if vars[key] != nil {
			return key
		}
	}
	if len(inventory("ansible_ssh_user")) > 0 {
		return "ansible_ssh_user"
	}
	return ""
}

// userKeys find, in a variables file or ansible.cfg, the settings that change
// who a play's tasks run as. loginKeys only matter without become, as in
// playChangesUser.
var (
	userKeys  = regexp.MustCompile(`(?m)^\s*(ansible_become_user|ansible_become|become_user)\s*[:=]`)
	loginKeys = regexp.MustCompile(`(?m)^\s*(ansible_user|ansible_ssh_user|remote_user)\s*[:=]`)
	// become in ansible.cfg is the default a play's own become overrides.
	cfgBecome = regexp.MustCompile(`(?m)^\s*(become)\s*=`)
)

// filesChangeUser is playChangesUser for the files Ansible reads beside the
// playbook: ansible.cfg, group_vars, host_vars and the play's vars_files. It
// names the setting and its file, or returns "". The files are searched as
// text, so a setting for one group counts for every play; a file the
// converter can't read, such as a vault, counts as setting one.
func (c *converter) filesChangeUser(p map[string]*yaml.Node, become bool) string {
	var files []string
	for _, name := range append([]string{"ansible.cfg", "group_vars", "host_vars"}, listOf(p["vars_files"])...) {
		if jinjaIn(name) {
			return "vars_files to a file named by a Jinja expression, which may set who tasks run as"
		}
		// varsFiles refuses such a file; walking it could list the disk.
		if !filepath.IsLocal(name) {
			continue
		}
		files = append(files, c.walkFiles(name)...)
	}
	sort.Strings(files)
	for _, f := range files {
		rel, err := filepath.Rel(c.dir, f)
		if err != nil {
			rel = f
		}
		rel = filepath.ToSlash(rel)
		src, err := c.readFile(f)
		switch {
		case err != nil:
			return "who tasks run as, perhaps, in " + rel + ", which can't be read"
		case strings.HasPrefix(string(src), "$ANSIBLE_VAULT"):
			return "who tasks run as, perhaps, in " + rel + ", which is encrypted"
		}
		if m := userKeys.FindSubmatch(src); m != nil {
			return string(m[1]) + " in " + rel
		}
		if m := loginKeys.FindSubmatch(src); m != nil && !become {
			return string(m[1]) + " in " + rel
		}
		if m := cfgBecome.FindSubmatch(src); m != nil && p["become"] == nil {
			return string(m[1]) + " in " + rel
		}
	}
	return ""
}

// sameForAnyUser lists modules whose result on the host doesn't depend on who
// ran them: they change the system, or name their user themselves. It lists
// what is safe, so a module nobody thought about goes to review. known_hosts
// isn't here only because it needs no help: it proves its own user.
func sameForAnyUser(mod string, args map[string]*yaml.Node) bool {
	switch mod {
	case "package", "dnf", "dnf5", "yum", "apt", "service", "systemd", "systemd_service",
		"user", "group", "authorized_key", "known_hosts", "sysctl", "hostname", "timezone",
		"firewalld", "ufw", "iptables", "seboolean", "sefcontext", "selinux", "alternatives", "snap", "mount", "debug", "ping", "win_ping", "setup", "service_facts", "package_facts",
		"apt_repository", "yum_repository", "zypper_repository", "capabilities", "deb822_repository":
		return true
	case "cron":
		return args["user"] != nil // otherwise it's the crontab of whoever runs it
	case "wait_for":
		return args["path"] == nil // a path can be out of one user's reach and not another's
	case "win_environment":
		return scalar(args["level"]) == "machine" // user is the HKCU of whoever runs it
	}
	return false
}

// taskUser decides what a task's become_user means for its step. runAs is
// true when the step runs as that user itself, with user; otherwise the step
// converts as it is, or why says what's missing. As for a play, become_user
// does nothing when become is plainly off, root is who become runs as anyway,
// and some steps end the same for any user.
func (c *converter) taskUser(t map[string]*yaml.Node, mod string, args map[string]*yaml.Node, playBecome bool) (runAs bool, why string) {
	user := scalar(t["become_user"])
	b, set := yamlBool(t["become"])
	switch {
	// known_hosts is the one that reads the play's user, for its default path.
	case set && !b, user == "root", sameForAnyUser(mod, args) && mod != "known_hosts":
		return false, ""
	// The PostgreSQL steps run psql as postgres themselves, or keep the
	// file's owner.
	case user == "postgres" && runsAsPostgres(t):
		return false, ""
	case runsAsPostgres(t):
		return false, "runs as " + user + " through become_user, and the PostgreSQL steps always run psql as postgres; set become_user: postgres if that's the user it means"
	case modules[mod] == nil:
		return false, "" // the module check after says more
	case mod != "command" && mod != "shell" && mod != "pip" && mod != "gem" && mod != "git" && mod != "npm":
		return false, "runs as " + user + " through become_user, and only command, pip, gem, git and npm steps can run as another user, with user; a " + mod + " task's step runs as the circuit's login, or as root under become. Set owner on the step, or log in as that user, and check the result"
	// become comes from the play, or, in a role, from the play that runs it.
	case !set && (c.role != nil || !playBecome):
		where := "become is on elsewhere, such as in ansible.cfg; set become: true on the task or the play"
		if c.role != nil {
			where = "the play that runs the role turns become on; set become: true on the task"
		}
		return false, "sets become_user without become, so Ansible runs it as " + user + " only if " + where + " if it always should"
	}
	return true, ""
}

// becomePassword is the name, of keys, a become password for the
// play's hosts is set by, or "": in srcs (its vars, vars_files, and what
// its tasks set or load), its vars_prompt or the inventory.
func (c *converter) becomePassword(p map[string]*yaml.Node, group *Group, srcs []*yaml.Node, keys ...string) string {
	for _, k := range keys {
		for _, src := range srcs {
			if mapping(src)[k] != nil {
				return k
			}
		}
		for _, e := range seq(p["vars_prompt"]) {
			if scalar(mapping(e)["name"]) == k {
				return k
			}
		}
		if group != nil && len(group.Values(k)) > 0 {
			return k
		}
		// A !vault value is only known to be there, never read (#2423).
		if set, _ := group.Vaulted(k); set {
			return k
		}
	}
	return ""
}

// passVars is srcs with the vars files under each of dirs, a role's
// defaults or vars or group_vars or host_vars, for their keys alone, and
// where one it can't read is, or "" (#2428).
func (c *converter) passVars(srcs []*yaml.Node, dirs []string) ([]*yaml.Node, string) {
	may := ""
	for _, d := range dirs {
		// walk withholds for a $ in the tree's path before it looks for
		// the dir, so one that isn't there is passed over first.
		if _, err := os.Lstat(c.path(d)); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		unread := false
		s := newVarsSink(func(*yaml.Node) {}, func() { unread = true }, false)
		c.walkVars(d, s)
		srcs = append(srcs, s.added...)
		if unread && may == "" {
			may = "an unreadable file in " + d
		}
	}
	return srcs, may
}

// samePath reports whether a and b name the same directory.
func samePath(a, b string) bool {
	a, errA := filepath.Abs(a)
	b, errB := filepath.Abs(b)
	return errA == nil && errB == nil && a == b
}

// cfgBecomePass is where ansible.cfg beside the playbook asks for a
// become password, become_ask_pass or the method's plugin's password, or
// "".
func (c *converter) cfgBecomePass(method string) string {
	plugin := method + "_become_plugin"
	for _, f := range c.walkFiles("ansible.cfg") {
		src, _ := c.readFile(f)
		section := ""
		for _, l := range strings.Split(string(src), "\n") {
			l = strings.TrimSpace(cfgUncomment(l))
			// Ansible's ConfigParser takes [name] up to the last ] as a
			// section and ignores what follows it. It keeps the name's case
			// and spaces, but a padded or capitalised name still counts
			// here: a TODO Ansible wouldn't need beats a missing one.
			if e := strings.LastIndex(l, "]"); strings.HasPrefix(l, "[") && e > 1 {
				section = strings.ToLower(strings.TrimSpace(l[1:e]))
				continue
			}
			i := strings.IndexAny(l, "=:")
			if i < 0 {
				continue
			}
			k, v := strings.ToLower(strings.TrimSpace(l[:i])), strings.TrimSpace(l[i+1:])
			switch {
			// Ansible's BOOLEANS_TRUE has t too (#2423).
			case section == "privilege_escalation" && k == "become_ask_pass" && (truthy(v) || strings.EqualFold(v, "t")):
				return "become_ask_pass in ansible.cfg"
			case section == plugin && k == "password":
				return "the " + plugin + " password in ansible.cfg"
			}
		}
	}
	return ""
}

// cfgUncomment is an ansible.cfg line without its inline comment: Ansible's
// ConfigParser takes a ; at the start or after a space to start one (#2420).
func cfgUncomment(l string) string {
	for i, r := range l {
		if prev, _ := utf8.DecodeLastRuneInString(l[:i]); r == ';' && (i == 0 || unicode.IsSpace(prev)) {
			return l[:i]
		}
	}
	return l
}

// methodWhy is why a play's become_method, m being doas or su, can't go
// to its ssh block, or "" when it can: the play itself becomes, isn't a
// network play, calls no role whose circuit would become with sudo, and
// no ansible_become_method in its vars or the inventory outranks the
// keyword.
func (c *converter) methodWhy(m string, p map[string]*yaml.Node, group *Group, become, network bool) string {
	switch {
	case network || !become:
		return ", which the converter doesn't carry over"
	case c.roleCalls && (p["roles"] != nil || callsRoles(p["tasks"]) || callsRoles(p["pre_tasks"]) || callsRoles(p["post_tasks"])):
		return ": " + m + ", which a role's circuit can't take yet"
	}
	for _, src := range append([]*yaml.Node{p["vars"]}, c.playFiles...) {
		if mapping(src)["ansible_become_method"] != nil {
			return ": " + m + ", but ansible_become_method, which outranks it, is set too"
		}
	}
	set, may := group.Vaulted("ansible_become_method")
	switch {
	case group != nil && len(group.Values("ansible_become_method")) > 0, set:
		return ": " + m + ", but the inventory sets ansible_become_method, which outranks it"
	case may:
		// The inventory's own directory may be apart from the playbook's (#2423).
		return ": " + m + ", but a Vault-encrypted group_vars or host_vars file may set ansible_become_method, which outranks it"
	case c.inv != nil && group == nil:
		return ": " + m + ", but its hosts aren't an inventory group, so the converter can't tell whether one of them sets ansible_become_method"
	}
	// The files beside the playbook, and its vars_files, may set it too,
	// and one that can't be read may.
	for _, name := range append([]string{"ansible.cfg", "group_vars", "host_vars"}, listOf(p["vars_files"])...) {
		if jinjaIn(name) || !filepath.IsLocal(name) {
			return ": " + m + ", but vars_files names a file the converter can't read, which may set ansible_become_method"
		}
		// linksOut lasts the whole conversion, so this walk gets its own
		// to see what it finds, and the rest are kept.
		seen := c.linksOut
		c.linksOut = nil
		files := c.walkFiles(name)
		out := len(c.linksOut) > 0
		for k := range c.linksOut {
			if seen == nil {
				seen = map[string]bool{}
			}
			seen[k] = true
		}
		c.linksOut = seen
		if out {
			return ": " + m + ", but " + name + " links out of the directory, so the converter can't read whether it sets ansible_become_method"
		}
		for _, f := range files {
			src, err := c.readFile(f)
			switch {
			case err != nil, strings.HasPrefix(string(src), "$ANSIBLE_VAULT"):
				return ": " + m + ", but " + filepath.Base(f) + " can't be read, and may set ansible_become_method"
			case bytes.Contains(src, []byte("become_method")), bytes.Contains(src, []byte(`\u`)), bytes.Contains(src, []byte(`\x`)), bytes.Contains(src, []byte(`\U`)):
				// Any mention, quoted, in JSON or after a BOM, or an
				// escape that could spell one: a review too many beats
				// doas where Ansible would use sudo.
				return ": " + m + ", but " + filepath.Base(f) + " mentions become_method, so the converter can't tell which method Ansible would use"
			}
		}
	}
	return ""
}

// callsRoles reports whether tasks, or any block in them, include, import
// or pull in other tasks, where a role may hide.
func callsRoles(tasks *yaml.Node) bool {
	if tasks == nil {
		return false
	}
	for _, t := range tasks.Content {
		m := mapping(t)
		for k := range m {
			switch strings.TrimPrefix(strings.TrimPrefix(k, "ansible.builtin."), "ansible.legacy.") {
			case "include_role", "import_role", "include_tasks", "import_tasks", "include":
				return true
			}
		}
		for _, k := range []string{"block", "rescue", "always"} {
			if callsRoles(m[k]) {
				return true
			}
		}
	}
	return false
}

// keywords are task keys that are not the module.
var keywords = map[string]bool{
	"name": true, "notify": true, "become": true, "become_user": true, "when": true, "loop": true,
	"loop_control": true, "register": true, "tags": true, "ignore_errors": true, "changed_when": true,
	"failed_when": true, "until": true, "retries": true, "delay": true, "delegate_to": true,
	"run_once": true, "args": true, "environment": true, "vars": true, "block": true, "rescue": true,
	"always": true, "no_log": true, "check_mode": true, "diff": true, "listen": true, "become_method": true,
	"become_exe": true, "become_flags": true, "connection": true, "remote_user": true, "port": true,
	"throttle": true, "timeout": true, "async": true, "poll": true, "any_errors_fatal": true,
	"ignore_unreachable": true, "delegate_facts": true, "module_defaults": true, "collections": true,
	"debugger": true, "action": true, "local_action": true,
}

// runsAsPostgres reports whether a task's module is one whose step already
// runs psql as the postgres user, or, for postgresql_pg_hba, is a line step,
// which keeps the file's owner, so writing it as root ends the same.
func runsAsPostgres(t map[string]*yaml.Node) bool {
	for k := range t {
		if m := k[strings.LastIndex(k, ".")+1:]; !keywords[k] && (m == "postgresql_db" || m == "postgresql_user" || m == "postgresql_ext" || m == "postgresql_schema" || m == "postgresql_alter_system" || m == "postgresql_set" || m == "postgresql_pg_hba") {
			return true
		}
	}
	return false
}

// changedWhenWhy says why a task's changed_when matters to a circuit, or ""
// when it doesn't. changed_when only decides what Ansible reports, and so
// whether notify and R is changed fire; the task runs either way. A Conn3x
// step's revision changes each time it changes the host, whatever it
// printed, so only a task nothing reads that way converts.
func (c *converter) changedWhenWhy(t map[string]*yaml.Node, node *yaml.Node) string {
	var readers []string
	if t["notify"] != nil {
		readers = append(readers, "its notify handlers")
	}
	if reg := scalar(t["register"]); reg != "" && !c.unreadRegister[node] {
		readers = append(readers, "the tasks that read "+reg)
	}
	if len(readers) == 0 {
		return ""
	}
	follow := ", and " + joinAnd(readers) + " follow that; "
	if b, ok := yamlBool(t["changed_when"]); ok && b {
		return "sets changed_when: true, so Ansible reports it changed every time it runs" + follow + "a Conn3x step's revision changes only when the step changes the host, so they wouldn't fire every time Ansible's do"
	} else if ok {
		return "sets changed_when: false, so Ansible never reports it changed" + follow + "a Conn3x step's revision changes whenever the step changes the host, so they would fire where Ansible's never do"
	}
	// A list of conditions is all of them.
	cond := strings.ReplaceAll(strings.TrimSpace(nodeText(t["changed_when"])), "\n", " and ")
	return "reports it changed only when " + cond + follow + "a Conn3x step's revision changes whenever the step changes the host, whatever it printed, so they would fire when Ansible's don't"
}

// translatable keywords are handled; the rest stop a task from converting.
// no_log gets this far only when it is false.
var harmless = map[string]bool{"name": true, "notify": true, "args": true, "tags": true, "no_log": true, "become": true}

func (c *converter) task(body *hclwrite.Body, node *yaml.Node, playBecome bool, vars, handlers map[string]string, used map[string]int) {
	if c.spent.full {
		return // the run goes to review whole
	}
	t := mapping(node)
	if c.role != nil {
		for _, p := range c.role.probes {
			p.passed = p.passed || p.shadowedBy == node
		}
	}
	name := hideName(scalar(t["name"]))
	// The gate first, before any reason that could quote an argument
	// (#2220 rescan 45).
	g := c.taskGates(node, t)
	if g.trip != "" {
		c.gateTrip(node)
		c.issue(body, name, node, g.trip)
		return
	}
	// A loop whose literal items free text reads, before any other
	// reason can quote one (#2220, the structural rule).
	if why := g.loop; why != "" {
		c.leaveArgsOut(node)
		c.issue(body, name, node, why)
		return
	}
	noLog := c.hidesValues(node)
	if why := c.noLogFirst(node, t); noLog && why != "" {
		c.issue(body, name, node, why)
		return
	}
	if c.playNever || neverTagged(t["tags"]) {
		c.issue(body, name, node, neverReason)
		return
	}
	// A task whose when needs a name the role always defines undefined
	// does nothing, unless it registers its skipped result.
	if why := c.role.dropDefined(t); why != "" && t["register"] == nil {
		body.AppendNewline()
		convert.Comment(body, fmt.Sprintf("Task %q (%s line %d) %s, and converts to nothing.", name, c.file, node.Line, why))
		c.res.Converted++
		return
	}
	if why := c.dropRunConstants(t); why != "" {
		c.issue(body, name, node, why)
		return
	}
	if x, ok := c.role.defaultTask(c.file, node); ok {
		body.AppendNewline()
		if y := c.role.listDefaults[x].caller; y != "" {
			convert.Comment(body, fmt.Sprintf("Task %q (%s line %d) sets %s to %s when the caller defines it, else to %s from vars/<family>.yml: the steps below use the caller's %s, or the family's list when it's null.", name, c.file, node.Line, x, y, c.role.listDefaults[x].src, y))
			c.res.Converted++
			return
		}
		convert.Comment(body, fmt.Sprintf("Task %q (%s line %d) defaults %s to %s from vars/<family>.yml: it's a variable the caller can set, and the steps below use the family's value when it's null.", name, c.file, node.Line, x, firstOf(c.role.defaultOf[x], c.role.listDefaults[x].src)))
		c.res.Converted++
		return
	}
	if xs, ok := c.role.factTask(node); ok {
		body.AppendNewline()
		convert.Comment(body, fmt.Sprintf("Task %q (%s line %d) names %s: the steps below write its text where they use it.", name, c.file, node.Line, joinAnd(xs)))
		c.res.Converted++
		return
	}
	if xs, ok := c.role.condFactTask(c.file, node); ok {
		body.AppendNewline()
		convert.Comment(body, fmt.Sprintf("Task %q (%s line %d) %s.", name, c.file, node.Line, c.role.factNote(xs, mapping(node)["when"] != nil)))
		c.res.Converted++
		return
	}
	if why := c.role.setFactWhy(c.file, node); why != "" {
		c.issue(body, name, node, why)
		return
	}
	if c.role.isFamilyInclude(node, c.file) {
		body.AppendNewline()
		by := "each host's family"
		if c.role.versioned {
			by = "the vars files each host loads, worked out at plan (see local.vars_file)"
		}
		convert.Comment(body, fmt.Sprintf("Task %q (%s line %d) loads per-OS values from vars/: the steps below that use those values look them up by %s.", name, c.file, node.Line, by))
		c.res.Converted++
		return
	}
	if why, ok := c.probeWhy[node]; ok {
		if why != "" {
			c.issue(body, name, node, why)
			return
		}
		reg := scalar(t["register"])
		body.AppendNewline()
		if p := c.role.probes[reg]; p.late {
			convert.Comment(body, fmt.Sprintf("Task %q (%s line %d) probes each host after the steps above it: probe %q reads during the apply when one of them has a change pending, and the steps whose when read %s test its result in only_if.", name, c.file, node.Line, reg, reg))
			if p.stops {
				convert.Comment(body, "A non-zero exit stops the run here, before the steps below, as Ansible stops the play.")
			}
			if p.guarded {
				convert.Comment(body, "It only reads, so it reads every host, where Ansible ran it only where its when held.")
			}
			pb := body.AppendNewBlock("probe", []string{reg}).Body()
			pb.SetAttributeRaw("command", rawTokens(markTemplate(p.cmd)))
			if p.stops || len(p.gaps) > 0 {
				c.probeLifecycle(pb.AppendNewBlock("lifecycle", nil).Body(), reg, p)
			}
			c.res.Converted++
			return
		}
		convert.Comment(body, fmt.Sprintf("Task %q (%s line %d) probes each host: data.conn3x_command.%s, after the circuit, runs it at plan time, and the steps whose when read %s test its result.", name, c.file, node.Line, reg, reg))
		c.res.Converted++
		return
	}
	if c.role != nil && t["when"] != nil && cacheOnly(t) {
		body.AppendNewline()
		convert.Comment(body, fmt.Sprintf("Task %q (%s line %d) only refreshes the package lists: Conn3x refreshes them itself after writing a repository and when a package isn't found, so its when doesn't matter.", name, c.file, node.Line))
		c.res.Converted++
		return
	}
	c.packageListAsLoop(t)
	// A loop over a role default that's a list becomes for_each over its
	// variable. with_items flattens one level, which a list of plain
	// values doesn't have.
	listVar := ""
	for k := range t {
		if (k == "loop" || k == "with_items") && c.role != nil {
			if x := c.role.loopList(scalar(t[k])); x != "" {
				listVar = x
				continue
			}
		}
		// with_items over a written list of plain values is loop over it.
		if k == "with_items" && t[k].Kind == yaml.SequenceNode {
			continue
		}
		if strings.HasPrefix(k, "with_") || k == "loop" && t[k].Kind == yaml.ScalarNode {
			if why := c.loopWhy(k, t, node); why != "" {
				c.issue(body, name, node, why)
				return
			}
		}
	}
	if t["loop"] != nil && t["with_items"] != nil {
		c.issue(body, name, node, "sets both loop and with_items, which Ansible refuses")
		return
	}
	if listVar != "" && c.role.mapNested[listVar] != nil {
		c.issue(body, name, node, fmt.Sprintf("loops over %q, whose items have lists in them, which the converter reads only in a template's nested for", listVar))
		return
	}
	// A list per OS from vars/: for_each takes the caller's list or the
	// host's, and hosts whose file sets none meet a precondition.
	var listExpr string
	var listPresent []osFamily
	if listVar != "" && c.role.listDefaults[listVar].src != "" {
		var why string
		if listExpr, listPresent, why = c.listForEach(listVar); why != "" {
			c.issue(body, name, node, why)
			return
		}
	}
	var items []string
	var itemMaps []map[string]string
	if listVar != "" {
		items = c.role.lists[listVar]
		if items == nil {
			items = []string{} // a list of maps: only its fields are read
		}
	} else if l := firstNode(t["loop"], t["with_items"]); l != nil {
		var why string
		if ms, ok := mapLoop(l); ok {
			itemMaps, items = ms, []string{}
		} else if items, why = literalLoop(l); why != "" {
			c.issue(body, name, node, why)
			return
		}
	}
	// A when that only tests the family becomes the step's when, and the
	// task converts for the families it allows.
	// A list of conditions, which Ansible ANDs, splits into the ones that
	// switch a role default and the rest, which must all test the family.
	// What only the apply knows leaves the when for only_if and triggers.
	onlyIf, triggers, srcConds, why := c.applyTimeWhen(t)
	if why != "" {
		c.issue(body, name, node, why)
		return
	}
	famWhen := t["when"]
	var switches []string
	if w := t["when"]; w != nil && c.role != nil && w.Kind == yaml.SequenceNode {
		var rest []*yaml.Node
		for _, e := range w.Content {
			if b := c.role.whenExpr(e); b != "" {
				switches = append(switches, b)
			} else {
				rest = append(rest, e)
			}
		}
		if len(switches) > 0 {
			famWhen = nil
			if len(rest) > 0 {
				famWhen = &yaml.Node{Kind: yaml.SequenceNode, Content: rest}
			}
		}
	}
	fams := osFamilies
	familyCond := false
	if w := famWhen; w != nil && c.role != nil {
		allowed, why, ok := familyWhen(w)
		if why != "" {
			c.issue(body, name, node, why)
			return
		}
		if ok && len(allowed) == 0 {
			c.issue(body, name, node, "uses a when no Debian or Red Hat family host meets, so it would never run")
			return
		}
		if ok {
			fams, familyCond = allowed, true
		}
	}
	// A when that switches a role default on or off, as role_feature | bool,
	// becomes the step's when over the variable.
	var boolCond string
	if len(switches) > 0 {
		if famWhen == nil || familyCond {
			boolCond = andAll(switches)
		}
	} else if w := t["when"]; w != nil && c.role != nil && !familyCond {
		boolCond = c.role.whenExpr(w)
	}
	wait := uriRetry(t)
	tries, retryDelay, retryWhy := 1, "", ""
	if wait == nil {
		tries, retryDelay, retryWhy = taskRetry(t)
	}
	module, delegate := "", ""
	droppedChanged := false
	for _, k := range sortedKeys(t) {
		if (k == "loop" || k == "with_items") && items != nil {
			continue
		}
		if wait != nil && (k == "until" || k == "retries" || k == "delay" || k == "register") {
			continue
		}
		if k == "until" || k == "retries" || k == "delay" {
			if retryWhy != "" {
				c.issue(body, name, node, retryWhy)
				return
			}
			continue
		}
		if k == "delegate_to" {
			var why string
			if delegate, why = delegateHost(t[k]); why != "" {
				c.issue(body, name, node, why)
				return
			}
			continue
		}
		if k == "when" && (familyCond || boolCond != "") {
			continue
		}
		// Decided after the loop, once the module is known.
		if k == "become_user" {
			continue
		}
		if k == "register" && (c.unreadRegister[node] || c.changedOnly[scalar(t[k])]) {
			continue
		}
		if why := c.registerWhy[node]; k == "register" && why != "" {
			c.issue(body, name, node, why)
			return
		}
		// A command or shell task's environment becomes the step's own.
		if k == "environment" && t[k].Kind == yaml.MappingNode {
			if mod, _ := moduleOf(t); mod == "command" || mod == "shell" {
				continue
			}
		}
		if k == "when" && c.role != nil {
			if why := firstOf(c.role.statWhy(t[k]), c.role.whenWhy(t[k])); why != "" {
				c.issue(body, name, node, why)
				return
			}
		}
		// Checked after the loop: another keyword that stops the task says
		// more about it.
		if k == "changed_when" {
			droppedChanged = true
			continue
		}
		// A task that becomes the way its play's ssh block does needs
		// nothing more; one that doesn't become never reads it, as in
		// Ansible (#1961). Role tasks keep theirs for review.
		if k == "become_method" && c.role == nil && c.playMethod != noPlayMethod {
			becomes, known := yamlBool(t["become"])
			if t["become"] == nil {
				becomes, known = playBecome, true
			}
			switch m := t[k]; {
			case known && !becomes:
				continue
			case m.Kind == yaml.ScalarNode && m.ShortTag() == "!!str" && sshMethod(m.Value) == c.playMethod:
				continue
			}
			c.issue(body, name, node, "sets become_method differently from its play; give it its own circuit with its own ssh block")
			return
		}
		if keywords[k] && !harmless[k] {
			c.issue(body, name, node, "uses "+k+", which the converter can't translate yet")
			return
		}
		if keywords[k] {
			continue
		}
		// Any key that isn't a keyword is a module, and a task has only one.
		if module != "" {
			c.issue(body, name, node, "has both "+module+" and "+k+", and the converter can't tell which is the module")
			return
		}
		module = k
	}
	if why := c.changedWhenWhy(t, node); droppedChanged && why != "" {
		c.issue(body, name, node, why)
		return
	}
	runAs := false
	if t["become_user"] != nil {
		m, a := moduleOf(t)
		var why string
		if runAs, why = c.taskUser(t, m, a, playBecome); why != "" {
			c.issue(body, name, node, why)
			return
		}
	}
	// Command, pip, gem, git and npm steps with user switch to it themselves, which is
	// all become does there.
	if t["become"] != nil && c.role != nil && !runAs {
		c.issue(body, name, node, "sets become, which in a circuit the ssh block decides for every step; take it off the task, and log in as root or set ssh_become")
		return
	}
	if b := t["become"]; b != nil && truthy(scalar(b)) != playBecome && c.role == nil {
		c.issue(body, name, node, "sets become differently from its play; give it its own circuit with its own ssh block")
		return
	}
	mod, args := moduleOf(t)
	if mod == "" {
		c.issue(body, name, node, "has no module the converter recognises")
		return
	}
	m, ok := modules[mod]
	hosted := !ok && c.hostModules
	if hosted {
		full, why := hostModuleName(module)
		switch {
		case why != "":
		case noLog:
			why = "sets no_log, and a script step's args are in the plan and state; -host-modules can't pass a secret to check mode yet"
		case t["become_user"] != nil && scalar(t["become_user"]) != "root":
			why = "runs as " + scalar(t["become_user"]) + " through become_user, and a script step runs as the circuit's login, or as root under become"
		}
		if why != "" {
			c.issue(body, name, node, why)
			return
		}
		m, ok = hostModule(full, c.playCollections), true
	}
	if !ok {
		c.issue(body, name, node, "uses the "+mod+" module, which has no Conn3x equivalent yet")
		return
	}
	if c.playEnv != nil && mod != "command" && mod != "shell" && !envUnused[mod] {
		c.issue(body, name, node, "runs in a play that sets environment, and a "+mod+" step has nowhere to pass those variables on; set them where the program reads them, such as a proxy in the package manager's config, or move the task to a play without environment")
		return
	}
	if runAs && args["become_user"] == nil {
		args = maps.Clone(args)
		args["become_user"] = t["become_user"]
	}
	// famSet are the names run's vars hold a vars file's value for.
	var famSet map[string]bool
	run := func(vars map[string]string) (*input, []step, string) {
		in := c.input(mod, args, vars, items)
		in.famNames = famSet
		in.itemVar, in.itemMaps = listVar, itemMaps
		if len(fams) == 1 {
			in.family = fams[0].ansible
		}
		in.factsLater = c.factsAfter[node]
		in.wait, in.triggers, in.gated = wait, triggers, onlyIf != ""
		in.jsonEdits, in.jsonWhy = c.jsonEdits[node], c.jsonWhy[node]
		in.csrs = c.csrs
		in.keyFrom = c.keyFrom[node]
		in.capTasks = c.capPaths[scalar(args["path"])]
		in.winFormat = c.formatFor[node]
		in.cronTasks = c.cronFiles[scalar(args["cron_file"])]
		in.env = mergeEnv(c.playEnv, t["environment"])
		steps, reason := m(in)
		if reason == "" && items != nil {
			reason = loopSteps(in.itemUsed)
		}
		// Written items can be checked: each must give the step the loop
		// gives it, as the module would build it for that value alone.
		// The vars are copied once, not for each item: nothing writes to
		// a task's vars, so each item sets only item.
		var fv map[string]string
		work := 0 // the bytes the items' checks fill in, against maxTaskWork
		for _, it := range items {
			if reason != "" || listVar != "" || c.spent.full {
				break
			}
			if fv == nil {
				fv = maps.Clone(vars)
			}
			fv["item"] = it
			a := args
			if templated(it) {
				a = itemText(args, it)
			}
			one := c.input(mod, a, fv, nil)
			one.work = &work
			one.factsLater, one.wait, one.triggers, one.gated = in.factsLater, in.wait, in.triggers, in.gated
			one.jsonEdits, one.jsonWhy = in.jsonEdits, in.jsonWhy
			got, why := m(one)
			if why == "" {
				why = one.problem
			}
			switch {
			case strings.Contains(why, looksSecret):
				// The item may be the secret, which the pattern can't see alone.
				reason = "loops over items, and for one of them: " + why
			case why != "":
				reason = fmt.Sprintf("loops over %s, and for that item: %s", c.quotedItem(it), why)
			case !sameForItem(steps, got, markRefs(it, vars, c.role)):
				reason = fmt.Sprintf("loops over %s, which Ansible reads differently from the other items, such as a package name it splits at a comma; write the task once per item", c.quotedItem(it))
			}
		}
		// Written maps can be checked the same way, each item's fields
		// written into the task in place of item.name.
		if reason == "" && itemMaps != nil {
			reason = in.problem
		}
		for i, it := range itemMaps {
			if reason != "" || c.spent.full {
				break
			}
			a, why := withItem(args, it)
			if why != "" {
				reason = fmt.Sprintf("loops over maps, and item %d %s, so Ansible would stop there", i+1, why)
				break
			}
			one := c.input(mod, a, vars, nil)
			one.work = &work
			one.factsLater, one.wait, one.triggers, one.gated = in.factsLater, in.wait, in.triggers, in.gated
			one.jsonEdits, one.jsonWhy = in.jsonEdits, in.jsonWhy
			got, why := m(one)
			if why == "" {
				why = one.problem
			}
			var put []string
			for f, d := range in.itemFields {
				v, ok := it[f]
				if !ok {
					v = *d
				}
				put = append(put, refMark("item.value."+f), markRefs(v, vars, c.role))
			}
			switch {
			case why != "":
				reason = fmt.Sprintf("loops over maps, and for item %d: %s", i+1, why)
			case !sameWith(steps, got, strings.NewReplacer(put...)):
				reason = fmt.Sprintf("loops over maps, and Ansible reads item %d differently from the others, such as a package name it splits at a comma; write the task once per item", i+1)
			}
		}
		if reason == "" && itemMaps != nil {
			_, reason = mapLoopKey(itemMaps, in.itemFields)
		}
		if reason == "" {
			reason = resolveMarks(steps)
		}
		if reason == "" {
			reason = in.problem
		}
		if reason == "" {
			if extra := in.unused(); len(extra) > 0 {
				reason = "sets " + strings.Join(extra, ", ") + ", which the converter can't translate yet"
			}
		}
		if reason == "" && listVar != "" {
			reason = c.role.checkLoop(listVar, in.itemFields)
		}
		// Last, so a reason that says what else is wrong comes first.
		if reason == "" {
			reason = leakedLiteral(module, t, args, steps)
			if reason != "" {
				c.gateTrip(node)
			}
		}
		return in, steps, reason
	}
	var in *input
	var steps []step
	var reason string
	var gapNames []string // defaults some hosts' vars file doesn't set
	var gapPresent []osFamily
	names := c.familyNames(args, vars)
	tmplOnly := map[string]bool{}
	if mod == "template" {
		for _, n := range c.srcNames(c.templateNames(slices.Clone(names), args, vars), args, vars) {
			if !slices.Contains(names, n) {
				tmplOnly[n] = true
				names = append(names, n)
			}
		}
		sort.Strings(names)
	}
	if len(names) == 0 {
		in, steps, reason = run(vars)
	} else {
		famSet = map[string]bool{}
		for _, n := range names {
			famSet[n] = true
		}
		// Convert once per family with its values, then join the steps.
		// An entry whose file doesn't set a default the task reads is left
		// out; its hosts meet the step's precondition instead.
		byFamily := map[string][]step{}
		axis := c.axisFor(fams)
		var present []osFamily
	entries:
		for _, f := range axis {
			fv := map[string]string{}
			for k, v := range vars {
				fv[k] = v
			}
			for _, n := range names {
				src := n
				if y, isDefault := c.role.defaultOf[n]; isDefault {
					src = y
				}
				v, ok := c.role.familyVars[f.id()][src]
				if dv, isDefault := c.role.shadowDefault[n]; !ok && isDefault && c.role.gapTrusted(n) {
					// No file these hosts load sets it, so the role
					// default stands.
					v, ok = dv, true
				}
				if !ok && c.role.defaultMissing[n][f.id()] {
					gapNames = appendNew(gapNames, n)
					continue entries
				}
				if tmplOnly[n] {
					// An include_vars the converter doesn't follow, such as
					// one with a when on a registered result, could set it.
					if includes := c.role.unfollowedLoaders(src); len(includes) > 0 {
						reason = fmt.Sprintf("renders a template that reads %q, which an include_vars the converter doesn't follow (%s) can also set, so its value isn't known until the play runs", n, joinAnd(includes))
						break
					}
				}
				if !tmplOnly[n] {
					includes := c.role.unfollowedValueChanges(node, f, src, v)
					if src != n {
						includes = append(includes, c.role.unfollowedValueChanges(node, f, n, v)...)
					}
					if len(includes) > 0 {
						reason = fmt.Sprintf("refers to %q, which an include_vars the converter doesn't follow (%s) can set to a different value, so its value isn't known until the play runs", n, joinAnd(slices.Compact(includes)))
						break
					}
				}
				if why, unusable := c.role.familyWhy[f.id()][src]; unusable {
					reason = fmt.Sprintf("refers to %q, which %s sets to %s, which the converter can't use yet", n, f.where(), why)
					break
				}
				if !ok {
					reason = fmt.Sprintf("refers to %q, which %s doesn't set, so Ansible would stop on %s", n, f.where(), f.hosts())
					if c.role.shadowed[n] {
						reason = fmt.Sprintf("refers to %q, which %s doesn't set, so %s get the role default, which the converter can't mix with values per family yet", n, f.where(), f.hosts())
					}
					break
				}
				if c.role.secretDefault(n) || c.role.secretDefault(src) || c.role.secretVia[src] || secretDefaultText(n, v) {
					// Either value would be written into the step, the
					// vars/ name's a set_fact defaults it to too.
					reason = fmt.Sprintf("refers to %q, a secret the role sets for each OS family, which the converter doesn't write into the circuit; set it yourself", n)
					break
				}
				fv[n] = v
			}
			if reason != "" {
				break
			}
			fin, fsteps, freason := run(fv)
			if freason != "" {
				reason = freason + " (with the values for " + f.hosts() + ")"
				break
			}
			if in == nil {
				in = fin
			} else {
				for p, b := range fin.out {
					if old, ok := in.out[p]; ok && string(old) != string(b) {
						reason = "copies a different " + p + " for each family, which the converter can't write as one step yet"
					}
					in.out[p] = b
				}
				in.tmplLists = append(in.tmplLists, fin.tmplLists...)
				in.tmplWhens = append(in.tmplWhens, fin.tmplWhens...)
				in.tmplEnds = append(in.tmplEnds, fin.tmplEnds...)
				in.tmplSeps = append(in.tmplSeps, fin.tmplSeps...)
				in.tmplFacts = append(in.tmplFacts, fin.tmplFacts...)
				for k, fields := range fin.tmplMaps {
					in.tmplMaps = mergeMaps(in.tmplMaps, k, fields)
				}
				for k, types := range fin.tmplTypes {
					in.tmplTypes = mergeTypes(in.tmplTypes, k, types)
				}
				for n, f := range fin.tmplSrc {
					if in.tmplSrc == nil {
						in.tmplSrc = map[string]string{}
					}
					in.tmplSrc[n] = f
				}
			}
			byFamily[f.id()] = fsteps
			present = append(present, f)
		}
		if reason == "" && len(present) == 0 {
			reason = "reads values no vars file of the role sets for any family"
		}
		if reason == "" {
			steps, reason = mergeFamilies(byFamily, present, c.axisExpr())
			gapPresent = present
		}
		// A variable the caller can set: convert again with var.X in its
		// place, and use that where it's set.
		var callers []string
		for _, n := range names {
			if _, ok := c.role.defaultOf[n]; ok {
				callers = append(callers, n)
			}
		}
		if reason == "" && len(callers) > 0 {
			reason = callerKeys(mod, args, callers, c.role.defaultOf)
		}
		if reason == "" && len(callers) > 0 {
			callerByFamily := map[string][]step{}
			for _, f := range present {
				fv := map[string]string{}
				for k, v := range vars {
					fv[k] = v
				}
				for _, n := range names {
					if _, isDefault := c.role.defaultOf[n]; isDefault {
						fv[n] = refMark("var." + n)
					} else {
						fv[n] = c.role.familyVars[f.id()][n]
					}
				}
				cin, csteps, creason := run(fv)
				if creason != "" {
					reason = creason + " (with a value the caller sets)"
					break
				}
				for p, b := range cin.out {
					if string(in.out[p]) != string(b) {
						reason = "writes a different " + p + " when the caller sets a value, which the converter can't write as one step yet"
					}
				}
				in.tmplEnds = append(in.tmplEnds, cin.tmplEnds...)
				callerByFamily[f.id()] = csteps
			}
			if reason == "" {
				steps, reason = withCaller(steps, callerByFamily, c.role.defaultOf, present)
			}
			if reason == "" {
				for _, n := range callers {
					c.role.defaultUsed[n] = true
				}
			}
		}
		if reason == "" {
			c.role.familyUsed = true
		}
	}
	if reason == "" && c.otherUser != "" && !sameForAnyUser(mod, args) {
		reason = fmt.Sprintf("depends on which user runs it, such as who owns what it creates, and this play sets %s; a circuit runs as root under become and otherwise as its login user. Set the login user in the ssh block, or owner on the step, and check the result", c.otherUser)
	}
	if reason != "" {
		c.issue(body, name, node, reason)
		return
	}
	var notify []string
	for _, n := range listOf(t["notify"]) {
		ids, ok := c.notifyTargets(handlers, n)
		if !ok {
			c.issue(body, name, node, fmt.Sprintf("notifies %q, which could not be converted", hideName(n)))
			return
		}
		for _, h := range ids {
			if h != "" && !slices.Contains(notify, "handler."+h) {
				notify = append(notify, "handler."+h)
			}
		}
	}
	if kind := c.block.kind; kind != "" {
		switch {
		case len(notify) > 0:
			c.issue(body, name, node, "notifies a handler from a block's "+kind+", which Conn3x can't do yet; put the restart in the task itself")
			return
		case len(c.block.group.steps) == 0:
			c.issue(body, name, node, "is in the "+kind+" of a block none of whose tasks became a step, so there's nothing for it to watch")
			return
		}
	}

	if c.role != nil {
		for _, n := range in.commaFree {
			c.role.commaFree[n] = true
		}
		for n, rules := range in.pathRules {
			c.role.pathRules[n] = append(c.role.pathRules[n], rules...)
		}
		for _, l := range in.factLocals {
			name, expr, _ := strings.Cut(l, " = ")
			if c.role.factLocals == nil {
				c.role.factLocals = map[string]string{}
			}
			c.role.factLocals[name] = l
			c.role.whenUses(expr)
		}
		for n, allowed := range in.stateRules {
			c.role.stateRules[n] = allowed
		}
		for _, l := range in.tmplLists {
			c.role.listUsed[l] = true
			c.role.listLoop[l] = true
		}
		for _, e := range in.tmplWhens {
			c.role.whenUses(e)
		}
		for _, n := range in.tmplEnds {
			if c.role.endClean == nil {
				c.role.endClean = map[string]bool{}
			}
			c.role.endClean[n] = true
		}
		for _, n := range in.tmplSeps {
			if c.role.lineSeps == nil {
				c.role.lineSeps = map[string]bool{}
			}
			c.role.lineSeps[n] = true
		}
		for k, fields := range in.tmplMaps {
			c.role.mapFields[k] = mergeFields(c.role.mapFields[k], fields)
		}
		for k, types := range in.tmplTypes {
			c.role.mapTypes = mergeTypes(c.role.mapTypes, k, types)
		}
		for _, n := range in.tmplFacts {
			c.role.factUsed[n] = true
		}
		for n, f := range in.tmplSrc {
			if c.role.tmplSrc == nil {
				c.role.tmplSrc = map[string]string{}
			}
			c.role.tmplSrc[n] = f
		}
		for p, b := range in.out {
			c.role.files[p] = b
		}
	}

	if delegate == "controller" {
		for _, s := range steps {
			if s.module != "" && s.module != "command" {
				c.issue(body, name, node, "delegates to the controller, where Conn3x runs only command steps for now, and this task becomes a "+s.module+" step")
				return
			}
		}
	}
	if noLog {
		if why := c.protectSecrets(steps, args, t["when"]); why != "" {
			c.issue(body, name, node, why)
			return
		}
	}
	if triggers != "" && (len(steps) != 1 || steps[0].module != "command") {
		c.issue(body, name, node, "reads whether a task changed, which a circuit follows only in one command step's triggers, and this task becomes something else")
		return
	}
	if droppedChanged {
		for i := range steps {
			steps[i].notes = append(steps[i].notes, "Its changed_when only decides when Ansible reports it changed, and nothing reads that: it has no notify, and nothing reads its register.")
		}
	}
	base := convert.Slug(firstNonEmpty(redactedText(name), mod))
	recorded := false
	for i, s := range steps {
		if s.module == "" {
			body.AppendNewline()
			convert.Comment(body, fmt.Sprintf("Task %q (%s line %d): %s", firstNonEmpty(name, mod), c.file, node.Line, readableReason(s.notes[0])))
			for _, note := range s.notes[1:] {
				convert.Comment(body, readableReason(note))
				if r, ok := strings.CutPrefix(note, "TODO(convert): "); ok {
					c.res.Notes = append(c.res.Notes, Issue{Task: firstNonEmpty(name, mod), File: c.file, Line: node.Line, Reason: readableReason(r)})
				}
			}
			continue
		}
		stepName := base
		if len(steps) > 1 {
			stepName = base + "_" + convert.Slug(s.suffix)
		}
		stepName = convert.Unique(stepName, used)
		// A rescue or always block can't share a handler's name.
		for c.block.kind != "" && slices.Contains(slices.Collect(maps.Values(handlers)), stepName) {
			stepName = convert.Unique(stepName, used)
		}
		if onlyIf != "" && s.module == "command" && !s.has("creates", "removes", "unless") {
			s.notes = append(s.notes, "TODO(convert): only_if gates this command, and a command that already ran doesn't run again when only_if turns true again; give it creates or removes if it should.")
		}
		if runAs && c.role != nil {
			s.notes = append(s.notes, "TODO(convert): this "+mod+" step runs as "+scalar(t["become_user"])+", as become_user had it. Switching to that user needs root, as Ansible's become did, so set ssh_become unless the login is that user.")
		}
		if triggers != "" {
			s.notes = append(s.notes, "TODO(convert): triggers runs this command when the step it reads changes, as Ansible's is changed does, and also on the first apply, as every new step does, where Ansible would skip it on a host already set up; check that's safe.")
		}
		body.AppendNewline()
		for _, note := range s.notes {
			convert.Comment(body, readableReason(note))
			if r, ok := strings.CutPrefix(note, "TODO(convert): "); ok {
				c.res.Notes = append(c.res.Notes, Issue{Task: firstNonEmpty(name, mod), File: c.file, Line: node.Line, Reason: readableReason(r)})
			}
		}
		if delegate == "controller" {
			convert.Comment(body, "Runs on the machine Conn3x runs on, as delegate_to: localhost had it, as whoever runs Conn3x and without sudo.")
		} else if delegate != "" {
			convert.Comment(body, fmt.Sprintf("Runs on %s, as delegate_to had it: %s must be a key of the circuit's hosts.", delegate, delegate))
		}
		blockType := "step"
		if c.block.kind != "" {
			blockType = c.block.kind
		} else if c.block.group != nil {
			c.block.group.steps = append(c.block.group.steps, "step."+stepName)
		}
		sb := body.AppendNewBlock(blockType, []string{stepName}).Body()
		if c.block.kind != "" {
			sb.SetAttributeRaw("watches", rawTokens("["+strings.Join(c.block.group.steps, ", ")+"]"))
		}
		if delegate != "" {
			sb.SetAttributeValue("on", cty.StringVal(delegate))
		}
		if listExpr != "" {
			sb.SetAttributeRaw("for_each", rawTokens(listExpr))
			c.role.listDefaultUsed[listVar] = true
			c.role.familyUsed = true
		} else if listVar != "" && len(in.itemFields) > 0 {
			key := c.role.useMapLoop(listVar, in.itemFields)
			sb.SetAttributeRaw("for_each", rawTokens(fmt.Sprintf("{ for i in var.%s : i.%s => i }", listVar, key)))
		} else if listVar != "" {
			sb.SetAttributeRaw("for_each", rawTokens(c.role.ref(listVar)))
			c.role.listUsed[listVar] = true
			c.role.listLoop[listVar] = true
		} else if itemMaps != nil {
			key, _ := mapLoopKey(itemMaps, in.itemFields)
			if v, raw := mapLoopObject(itemMaps, in.itemFields, key, vars, c.role); raw != "" {
				sb.SetAttributeRaw("for_each", rawTokens(raw))
			} else {
				sb.SetAttributeValue("for_each", v)
			}
		} else if slices.ContainsFunc(items, templated) {
			raw := make([]string, len(items))
			for i, it := range items {
				raw[i] = markTemplate(markRefs(it, vars, c.role))
			}
			sb.SetAttributeRaw("for_each", rawTokens("["+strings.Join(raw, ", ")+"]"))
		} else if items != nil {
			vals := make([]cty.Value, len(items))
			for i, it := range items {
				vals[i] = cty.StringVal(it)
			}
			sb.SetAttributeValue("for_each", cty.TupleVal(vals))
		}
		var conds []string
		if familyCond && len(fams) < len(osFamilies) {
			conds = append(conds, "local.os_family[each.key] == "+hclString(fams[0].conn3x))
			c.role.familyUsed = true
		}
		if boolCond != "" {
			conds = append(conds, boolCond)
			c.role.whenUses(boolCond)
		}
		for _, x := range srcConds {
			if !slices.Contains(conds, x) {
				conds = append(conds, x)
			}
		}
		if len(conds) > 0 {
			sb.SetAttributeRaw("when", rawTokens(strings.Join(conds, " && ")))
		}
		if onlyIf != "" {
			sb.SetAttributeRaw("only_if", rawTokens(onlyIf))
			c.role.whenUses(onlyIf)
		}
		// Its revision is what a later R is changed follows; see
		// applyTimeWhen. A step on some hosts only is read with its when.
		if reg := scalar(t["register"]); c.changedOnly[reg] && !recorded {
			recorded = true
			src := changedSource{at: fmt.Sprintf("%s line %d", c.file, node.Line), conds: conds}
			switch {
			case len(steps) != 1:
				src.why = fmt.Sprintf("becomes %d steps", len(steps))
			case !revisionIsChanged(mod, s.module):
				src.why = "runs " + mod + ", and the converter reads a step's revision as Ansible's changed only for command, shell, package, apt, dnf and yum, where it's checked that the two match"
			case sb.GetAttribute("for_each") != nil:
				src.why = "loops, so it becomes a step per item, where Ansible's changed holds when any item changed"
			case onlyIf != "":
				src.why = "runs only where its only_if holds, and the converter doesn't read a gated step's revision yet"
			case c.block.kind != "" || c.block.group != nil:
				src.why = "is in a block, whose steps the converter doesn't read revisions from yet"
			case delegate != "":
				src.why = "delegates to " + delegate + ", so its step isn't each host's own"
			}
			src.rev = fmt.Sprintf("%s.%s__%s[each.key].revision", configs.Conn3xStepModules()[s.module], c.role.circuit, stepName)
			c.role.changedStep[reg] = src
		}
		if tries > 1 {
			rb := sb.AppendNewBlock("retry", nil).Body()
			rb.SetAttributeValue("attempts", cty.NumberIntVal(int64(tries)))
			rb.SetAttributeValue("delay", cty.StringVal(retryDelay))
		}
		mb := sb.AppendNewBlock(s.module, nil).Body()
		for _, a := range s.attrs {
			if a.raw != "" && c.role != nil {
				c.role.whenUses(a.raw) // a fact in an argument reads conn3x_host too
			}
			if a.raw != "" {
				mb.SetAttributeRaw(a.key, rawTokens(a.raw))
			} else {
				mb.SetAttributeValue(a.key, a.val)
			}
		}
		for _, b := range s.blocks {
			inner := mb.AppendNewBlock(b.name, nil).Body()
			for _, a := range b.attrs {
				inner.SetAttributeValue(a.key, a.val)
			}
		}
		var gaps []gap
		for _, n := range gapNames {
			gaps = append(gaps, gap{n, gapPresent})
		}
		if listExpr != "" && len(c.role.listDefaults[listVar].gaps) > 0 {
			gaps = append(gaps, gap{listVar, listPresent})
		}
		if len(gaps) > 0 {
			c.gapPreconditions(sb.AppendNewBlock("lifecycle", nil).Body(), gaps)
		}
		if len(notify) > 0 && i == len(steps)-1 {
			sb.SetAttributeRaw("notify", rawTokens("["+strings.Join(notify, ", ")+"]"))
		}
	}
	if hosted && c.role != nil {
		c.role.files[HostModuleFile] = hostModuleSource
	} else if hosted {
		if c.res.Files == nil {
			c.res.Files = map[string][]byte{}
		}
		c.res.Files[HostModuleFile] = hostModuleSource
	}
	c.res.Converted++
}

var digits = regexp.MustCompile(`^[0-9]+$`)

// delegateHost reads a task's delegate_to: a host name, which becomes the
// step's on, or the controller. Templated names don't convert yet.
func delegateHost(n *yaml.Node) (string, string) {
	h := scalar(n)
	switch {
	case h == "" || n.Kind != yaml.ScalarNode:
		return "", "uses a delegate_to that isn't a host name"
	case jinjaIn(h):
		return "", "uses a delegate_to the converter can't read, " + h + "; set on to the host it means"
	case h == "localhost" || h == "127.0.0.1" || h == "::1":
		return "controller", ""
	}
	return h, ""
}

// playIssue records something about a whole play for review, as a comment
// at the top of its circuit.
func (c *converter) playIssue(body *hclwrite.Body, play string, node *yaml.Node, reason string) {
	reason = readableReason(reason)
	c.res.Review = append(c.res.Review, Issue{Task: "play " + play, File: c.file, Line: node.Line, Reason: reason})
	convert.Comment(body, fmt.Sprintf("TODO(convert): Play %q (%s line %d) %s.", play, c.file, node.Line, reason))
}

// withholdsAny reports whether the conversion withholds any value, by the
// no_log gate or a secret: then no review reason or echo quotes a value
// that could be one (#2220 rescan 22).
func (c *converter) withholdsAny() bool {
	if len(c.union) > 0 || len(c.playSecrets) > 0 || c.role != nil && len(c.role.secretVia) > 0 {
		return true
	}
	if c.role != nil {
		for k := range c.role.secretNames {
			if c.role.secretDefault(k) {
				return true
			}
		}
	}
	return false
}

// readsWithheld reports whether task node reads a value the conversion
// withholds, or could: any name, where every one is withheld, or a read
// the scan can't name.
func (c *converter) readsWithheld(node *yaml.Node) bool {
	if c.union["*"] || c.union[""] {
		return true
	}
	hit := false
	readsFree("", node, map[bareNode]bool{}, func(x string) {
		switch {
		case x == "*" || c.union[x] || c.playSecrets[x]:
			hit = true
		case c.role != nil && (c.role.secretVia[x] || c.role.secretNames[x] && c.role.secretDefault(x)):
			hit = true
		}
	})
	return hit
}

// quotedItem is a loop item for a review reason: quoted, unless the
// conversion withholds any value, when it isn't shown.
func (c *converter) quotedItem(it string) string {
	if c.withholdsAny() {
		return "an item"
	}
	return strconv.Quote(hideName(it))
}

// issue records a task for review and leaves it in the output as comments.
func (c *converter) issue(body *hclwrite.Body, name string, node *yaml.Node, reason string) {
	name = hideName(name)
	reason = readableReason(reason)
	// Another reason could quote one of the values no_log hides.
	if c.hidesValues(node) && !strings.HasPrefix(reason, "sets no_log") {
		reason = noLogReason
	}
	c.res.Review = append(c.res.Review, Issue{Task: name, File: c.file, Line: node.Line, Reason: reason})
	if reg := scalar(mapping(node)["register"]); c.role != nil && c.changedOnly[reg] {
		c.role.changedStep[reg] = changedSource{at: fmt.Sprintf("%s line %d", c.file, node.Line), why: "stays for review, so there's no step whose revision says whether it changed"}
	}
	body.AppendNewline()
	what := "This task"
	if name != "" {
		what = fmt.Sprintf("Task %q", name)
	}
	convert.Comment(body, fmt.Sprintf("TODO(convert): %s (%s line %d) %s.", what, c.file, node.Line, reason))
	if c.hidesValues(node) {
		convert.Comment(body, "  Its contents are left out of this file because of no_log; see the playbook.")
		return
	}
	// A task the gate trips on is echoed with none of its arguments
	// (#2220 rescan 45).
	if _, args := taskModule(mapping(node)); c.tripped[node] || argsTrip(moduleKey(mapping(node)), mapping(node), args) != "" || freeLoopIn(node) {
		convert.Comment(body, "  Its arguments are left out of this file because they could hold a secret; see the playbook.")
		return
	}
	if printsInside(node, map[*yaml.Node]bool{}) {
		convert.Comment(body, "  Its contents are left out of this file because a debug message can hold a secret; see the playbook.")
		return
	}
	if hasAnchors(node) {
		convert.Comment(body, "  Its contents are left out of this file because it uses YAML anchors or aliases, which could carry a secret past the redaction; see the playbook.")
		return
	}
	// Nor a value the role or the play holds a secret in, as a set_fact's
	// can be; a free-form set_fact's text holds them all.
	keep := func(k string, _ *yaml.Node) bool { return !c.playSecrets[k] && (c.role == nil || !c.role.secretVia[k]) }
	if mod, args := taskModule(mapping(node)); mod == "set_fact" {
		for x := range args {
			if !keep(x, nil) {
				keep = func(k string, _ *yaml.Node) bool { return keywords[k] }
			}
		}
	}
	node = leftOut(node, keep)
	node = callsLeftOut(node)
	node = varsLeftOut(node)
	// Where the task reads a value the conversion withholds, the no_log
	// gate's, a secret's or one free text reads, only its keys are echoed.
	if c.readsWithheld(node) {
		node = valuesLeftOut(node)
	}
	out, _ := yaml.Marshal([]*yaml.Node{withoutComments(redactedTask(node))})
	for _, line := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		convert.Comment(body, "  "+line)
	}
}

// secretArgName says whether an argument's value is a secret, by its name:
// convert.Secretish's names, read with - as _, and a few more that hold a
// secret in Ansible's modules. key alone isn't one, as authorized_key's is
// public and xattr's is an attribute's name.
func secretArgName(k string) bool {
	k = strings.ReplaceAll(k, "-", "_")
	return !plainArg[strings.ToLower(k)] && (convert.Secretish(k) || secretArgWord.MatchString(k))
}

// secretArgValue says whether an argument is a secret: by its name, unless
// its value is a plain YAML 1.1 bool, as validate_certs: false and
// use_psk: true are, which holds none. A free-form value has no tag, and
// may have lost its quotes, as password="yes" does, so it's never a bool.
func secretArgValue(k string, v *yaml.Node) bool {
	return secretArgName(k) && (v.Kind != yaml.ScalarNode || v.Style != 0 || v.Tag == "" || !yaml11Bool.MatchString(v.Value))
}

// plainArg names Ansible arguments convert.Secretish reads as secrets that
// hold none: key alone, authorized_key's public key or xattr's name, a
// certificate or its path, and a key's or an auth's kind, size or source.
var plainArg = map[string]bool{"key": true, "ca_cert": true, "cacert": true, "client_cert": true,
	"gpgkey": true, "key_id": true, "key_url": true, "key_type": true, "key_size": true,
	"ssh_key_bits": true, "ssh_key_type": true, "ssh_key_comment": true,
	"auth_method": true, "auth_source": true, "auth_type": true, "hash_behaviour": true, "pin_priority": true}

// secretArgWord is a word convert.Secretish doesn't read as a secret: a
// pre-shared key (psk), an SNMP community, a PIN, a keytab, an
// Authorization header, a webhook's URL, a connection string, an offline
// domain join blob, a Wi-Fi security block, and the names other modules'
// argspecs mark no_log that aren't too common to trust: a chat webhook's
// URL, a salt, a keyring, certificate data and the like.
var secretArgWord = regexp.MustCompile(`(?i)(?:^|[^a-z])(?:communit(?:y|ies)|psks?|pins?|keytabs?|authorization|webhooks?|connection_?strings?|offline_join_blob|wifi_sec|(?:discord|googlechat|kafka_rest_proxy|slack|teams|wecom)_url|macro_value|driver_sensitive_options|eab_kid|salt|client_keyring|certificate_data|content_(?:text|binary|json|yaml)|(?:azure|gcp)_encryption_parameters)(?:[^a-z]|$)`)

const secretLeftOut = "(secret left out; see the playbook)"

// argName is a name in free-form text, with any leading dashes or a
// slash: a key of key=value, or a command line's flag, /password as
// Windows writes one. It starts with an ASCII letter, so ñ--password is
// --password, and goes on in any language's.
var argName = regexp.MustCompile(`(?:-{1,2}|/)?[A-Za-z][\w-]*(?:[\p{L}\p{N}_]+[\w-]*)*`)

// argValue is the value after a name: up to a space outside quotes, an
// escape, a $(...) or a backquoted command, a backslash escaping a double
// quote's character.
var argValue = regexp.MustCompile(`^(?:\\[\s\S]|\$\((?:[^()]|\([^()]*\))*\)|` + "`[^`]*`" + `|[^\s"'\\]|"(?:[^"\\]|\\[\s\S])*"|'[^']*')*`)

// argSpace is the space between a flag and its value, a line's end or its
// continuation included: Ansible's command splits on any space.
var argSpace = regexp.MustCompile(`^(?:\s|\\\r?\n)+`)

// argCont is a line's continuation after =, and the next line's indent.
var argCont = regexp.MustCompile(`^(?:\\\r?\n[ \t]*)*`)

// endOfOptions is -- alone, after which a flag's value may come.
var endOfOptions = regexp.MustCompile(`^--(?:\s|\\\r?\n|$)`)

// hideSecretArgs hides every value either reading finds in s: the first,
// as #2176 read command lines, and the wider one after it. Both read the
// same text and their spans are joined, so it never shows a value the
// first one hid.
func hideSecretArgs(s string) string {
	spans := append(baseSecretSpans(s), moreSecretSpans(s)...)
	sort.Slice(spans, func(i, j int) bool { return spans[i][0] < spans[j][0] })
	var b strings.Builder
	last := 0
	for _, sp := range spans {
		switch {
		case sp[1] <= last:
			continue
		case sp[0] < last, sp[0] == last && last > 0:
			// Overlapping or touching the span before: one hidden stretch.
		default:
			b.WriteString(s[last:sp[0]])
			b.WriteString(secretLeftOut)
		}
		last = sp[1]
	}
	return b.String() + s[last:]
}

// baseArgName, baseArgValue and baseArgSpace are the first reading's: a
// name, a value up to a space outside quotes, and the gap after a flag.
var (
	baseArgName  = regexp.MustCompile(`-{0,2}[A-Za-z][\w-]*`)
	baseArgValue = regexp.MustCompile(`(?s)^(?:[^\s"']|"(?:[^"\\]|\\.)*"|'[^']*')*`)
	baseArgSpace = regexp.MustCompile(`^(?:[ \t]|\\\r?\n)+`)
)

// baseSecretSpans is the first reading: name=value, and a flag's value
// after a gap. It checks the name before reading a value, so each value
// is read at most once.
func baseSecretSpans(s string) [][2]int {
	var spans [][2]int
	last := 0
	for _, m := range baseArgName.FindAllStringIndex(s, -1) {
		if m[0] < last {
			continue
		}
		name, rest := s[m[0]:m[1]], s[m[1]:]
		var v int
		switch {
		case strings.HasPrefix(rest, "="):
			v = 1
		case name[0] == '-' && baseArgSpace.MatchString(rest):
			v = len(baseArgSpace.FindString(rest))
			if strings.HasPrefix(rest[v:], "-") {
				continue
			}
		default:
			continue
		}
		if !secretArgName(strings.TrimLeft(name, "-")) {
			continue
		}
		start := m[1] + v
		val := baseArgValue.FindString(s[start:])
		// A quote left open: the rest of the line may be the value.
		if r := s[start+len(val):]; strings.HasPrefix(r, `"`) || strings.HasPrefix(r, "'") {
			val += strings.SplitN(r, "\n", 2)[0]
		}
		if yaml11Bool.MatchString(val) {
			continue
		}
		spans = append(spans, [2]int{start, start + len(val)})
		last = start + len(val)
	}
	return spans
}

// hideSecretArgs replaces the value of each secret-named argument in
// free-form text: password=x, password="a b", --db-password=x, a flag's
// value after a space, --activation-key x, and /password:x. A flag
// followed by another flag has no value to hide, so the next one is read
// as a name; -- alone and the word after it are hidden, unless that word
// is a flag. key is a secret as a flag, --key x, but not as key=x,
// authorized_key's public key. -p is left alone: it's a password only to
// some programs, such as mysql.
//
// A value is read only after a secret name, and the text it covers is
// skipped, so a long run of names takes linear time.
func moreSecretSpans(s string) [][2]int {
	var spans [][2]int
	last := 0
	for _, m := range argName.FindAllStringIndex(s, -1) {
		if m[0] < last {
			continue
		}
		// A slash inside a word, as in a path, isn't a flag's.
		if s[m[0]] == '/' && m[0] > 0 && !unicode.IsSpace(rune(s[m[0]-1])) {
			m[0]++
		}
		name, rest := s[m[0]:m[1]], s[m[1]:]
		flag := name[0] == '-' || name[0] == '/'
		bare := strings.TrimLeft(name, "-/")
		// The text after the last non-ASCII letter is the name main read:
		// a secret there counts too, and is a flag if it starts with a dash.
		tailSecret, tailFlag := false, false
		if i := strings.LastIndexFunc(name, func(r rune) bool { return r > unicode.MaxASCII }); i >= 0 {
			_, size := utf8.DecodeRuneInString(name[i:])
			tail := name[i+size:]
			tb := strings.TrimLeft(tail, "-/_")
			tailFlag = strings.HasPrefix(tail, "-")
			tailSecret = tb != "" && (secretArgName(tb) || tailFlag && strings.EqualFold(tb, "key"))
		}
		if tailSecret && tailFlag {
			flag = true
		}
		if !tailSecret && !secretArgName(bare) && (!flag || !strings.EqualFold(bare, "key")) {
			continue
		}
		var v int
		switch {
		case strings.HasPrefix(rest, "="), name[0] == '/' && strings.HasPrefix(rest, ":"):
			v = 1 + len(argCont.FindString(rest[1:]))
		case flag && argSpace.MatchString(rest):
			v = len(argSpace.FindString(rest))
		default:
			continue
		}
		start := m[1] + v
		var val string
		if flag && rest[0] != '=' && rest[0] != ':' && strings.HasPrefix(s[start:], "-") {
			if !endOfOptions.MatchString(s[start:]) {
				continue
			}
			sp := argSpace.FindString(s[start+2:])
			if strings.HasPrefix(s[start+2+len(sp):], "-") {
				continue
			}
			val = "--" + sp + argValue.FindString(s[start+2+len(sp):])
		} else {
			val = argValue.FindString(s[start:])
		}
		// A quote left open: the rest of the line may be the value.
		if r := s[start+len(val):]; strings.HasPrefix(r, `"`) || strings.HasPrefix(r, "'") {
			val += strings.SplitN(r, "\n", 2)[0]
		}
		if yaml11Bool.MatchString(val) {
			continue
		}
		spans = append(spans, [2]int{start, start + len(val)})
		last = start + len(val)
	}
	return spans
}

// hasAnchors reports whether a task uses YAML anchors or aliases anywhere.
func hasAnchors(n *yaml.Node) bool {
	if n == nil {
		return false
	}
	if n.Anchor != "" || n.Kind == yaml.AliasNode {
		return true
	}
	for _, e := range n.Content {
		if hasAnchors(e) {
			return true
		}
	}
	return false
}

// hideName masks a task or handler name convert.LooksSecret matches, so a
// reason, note, comment or step label can name the task: all of it, as
// Salt's hide and Chef's mask do, since a match can stop short of the
// secret.
func hideName(s string) string {
	if convert.LooksSecret(s) {
		return "…"
	}
	return redactedText(s)
}

// redactedTask is redacted for a task, a block of them, a role entry or a
// play. A keyword's value is read as redacted reads any. Any other key is
// a module or a role's parameter: one named like a secret, by the part
// after its collection, is left out whole, args: with it, as a module such
// as docker_secret takes its secret in data; one that is not, or that takes
// a public key, as authorized_key does, has its arguments read one by one.
func redactedTask(n *yaml.Node) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return redacted(n)
	}
	hidden, _ := moduleNoLogArgs(moduleKey(mapping(n)))
	secretModule := false
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, e := n.Content[i].Value, n.Content[i+1]
		if k == "action" || k == "local_action" {
			// action: docker_secret name=x, or {module: docker_secret}.
			if f := strings.Fields(e.Value); len(f) > 0 {
				k = f[0]
			} else if m := scalar(mapping(e)["module"]); m != "" {
				k = m
			}
		} else if keywords[k] || strings.HasPrefix(k, "with_") {
			continue
		}
		// By name alone: docker_secret: yes takes its data through args:.
		if m := k[strings.LastIndex(k, ".")+1:]; !publicKeyModule[m] && secretArgName(m) {
			secretModule = true
		}
	}
	c := *n
	c.Content = make([]*yaml.Node, len(n.Content))
	for i, e := range n.Content {
		k := n.Content[i-i%2].Value
		m := k[strings.LastIndex(k, ".")+1:]
		switch {
		case i%2 == 0:
			c.Content[i] = redactedKey(e)
		// A block's tasks, or a play's, when a whole play is echoed.
		case e.Kind == yaml.SequenceNode && (k == "block" || k == "rescue" || k == "always" || k == "tasks" || k == "pre_tasks" || k == "post_tasks" || k == "handlers"):
			l := *e
			l.Content = make([]*yaml.Node, len(e.Content))
			for j, t := range e.Content {
				l.Content[j] = redactedTask(t)
			}
			c.Content[i] = &l
		// A loop over a lookup named like a secret, such as with_password.
		case strings.HasPrefix(k, "with_") && secretArgValue(k, e):
			c.Content[i] = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: secretLeftOut, Line: e.Line}
		case secretModule && (k == "args" || k == "action" || k == "local_action" || !keywords[k] && !strings.HasPrefix(k, "with_") && !publicKeyModule[m] && secretArgValue(m, e)):
			c.Content[i] = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: secretLeftOut, Line: e.Line}
		// The module's value, args: or an action: with an argument its
		// argspec hides (no_log), literal or not, or any of a module that
		// hides a suboption, which any option's text could hold (#2220
		// rescan 43).
		case (k == "args" || k == "action" || k == "local_action" || !keywords[k] && !strings.HasPrefix(k, "with_")) && (holdsHidden(e, hidden) || hidden["^"]):
			c.Content[i] = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: secretLeftOut, Line: e.Line}
		default:
			c.Content[i] = redacted(e)
		}
	}
	return &c
}

// publicKeyModule names modules whose name reads as a secret's, but whose
// key is a public one, or one they make on the host, so their arguments are
// read one by one.
var publicKeyModule = map[string]bool{"authorized_key": true, "apt_key": true, "rpm_key": true,
	"pacman_key": true, "openssl_publickey": true, "openssh_cert": true, "java_cert": true,
	"github_key": true, "github_deploy_key": true, "gitlab_deploy_key": true, "digital_ocean_sshkey": true,
	"hcloud_ssh_key": true, "ec2_key": true, "os_keypair": true,
	// These make a private key on the host, so it never passes through
	// their arguments; a passphrase is still read by its name. Not
	// openssl_privatekey_pipe: its content is the current private key.
	"openssl_privatekey": true, "openssh_keypair": true}

// redacted copies a task for echoing, with every secret-named value, at any
// depth, replaced by secretLeftOut.
func redacted(n *yaml.Node) *yaml.Node {
	if n == nil {
		return nil
	}
	c := *n
	if n.Kind == yaml.ScalarNode {
		// As a reason quotes it: a Jinja literal, a URL's user information
		// and a password flag's value left out too (#2220 rescan 43).
		c.Value = redactedText(n.Value)
		// Text that looks like a secret goes whole: the rest of a match, such
		// as a PEM body or a hash's digest, is the secret too.
		if convert.LooksSecret(n.Value) {
			c.Value = secretLeftOut
		}
	}
	c.Content = make([]*yaml.Node, len(n.Content))
	for i, e := range n.Content {
		switch {
		case n.Kind == yaml.MappingNode && i%2 == 0:
			c.Content[i] = redactedKey(e)
		case n.Kind == yaml.MappingNode && secretArgValue(n.Content[i-1].Value, e):
			c.Content[i] = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: secretLeftOut, Line: e.Line}
		default:
			c.Content[i] = redacted(e)
		}
	}
	return &c
}

// redactedKey is redacted for a mapping's key: one with Jinja in it could
// evaluate to a secret, so it's left out (#2220).
func redactedKey(k *yaml.Node) *yaml.Node {
	if k != nil && k.Kind == yaml.ScalarNode && jinjaIn(k.Value) {
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: secretLeftOut, Line: k.Line}
	}
	return redacted(k)
}

// noLogReason is why a task under no_log stays behind. Ansible keeps these
// values out of its logs; a step would put them in the .tf file and in plans.
const noLogReason = "sets no_log, so its values are meant to stay out of sight, and converting it would write them to this file and show them in plans"

// hidesValues reports whether no_log covers node or anything inside it: a task
// and its block's children, a handler, or a list of roles. The nearest setting
// wins, as in Ansible, so a task can turn its play's no_log off.
func (c *converter) hidesValues(node *yaml.Node) bool {
	if c.playNoLog && noLogOf(node) == nil {
		return true
	}
	inside, ok := c.noLogMemoNode[node]
	if !ok {
		inside = noLogInside(node, map[*yaml.Node]bool{})
		if c.noLogMemoNode == nil {
			c.noLogMemoNode = map[*yaml.Node]bool{}
		}
		c.noLogMemoNode[node] = inside
	}
	return inside
}

// gates is what the gate and the loop rule say of a task: why it trips,
// and why its loop stays.
type gates struct{ trip, loop string }

// taskGates is argsTrip's and freeLoopItems's word on task t, node node,
// worked out once a conversion: plays that alias one task ask again.
func (c *converter) taskGates(node *yaml.Node, t map[string]*yaml.Node) gates {
	if g, ok := c.gateMemoNode[node]; ok {
		return g
	}
	_, args := taskModule(t)
	g := gates{trip: argsTrip(moduleKey(t), t, args)}
	if g.trip == "" {
		g.loop = freeLoopItems(t)
	}
	if c.gateMemoNode == nil {
		c.gateMemoNode = map[*yaml.Node]gates{}
	}
	c.gateMemoNode[node] = g
	return g
}

// noLogOf finds the no_log node set on a mapping itself or by a YAML merge.
func noLogOf(n *yaml.Node) *yaml.Node {
	n = deref(n)
	m := mapping(n)
	if v, ok := m["no_log"]; ok {
		return v
	}
	merged := deref(m["<<"])
	if merged == nil {
		return nil
	}
	if merged.Kind == yaml.SequenceNode {
		for _, e := range merged.Content {
			if v := noLogOf(e); v != nil {
				return v
			}
		}
		return nil
	}
	return noLogOf(merged)
}

// noLogInside walks n, through aliases, for a no_log that isn't false.
func noLogInside(n *yaml.Node, seen map[*yaml.Node]bool) bool {
	n = deref(n)
	if n == nil || seen[n] {
		return false
	}
	seen[n] = true
	switch n.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Value == "no_log" && !noLogOff(n.Content[i+1]) {
				return true
			}
			if noLogInside(n.Content[i+1], seen) {
				return true
			}
		}
	case yaml.SequenceNode:
		for _, e := range n.Content {
			if noLogInside(e, seen) {
				return true
			}
		}
	}
	return false
}

// ansibleName finds names in Ansible's ansible_ namespace.
var ansibleName = regexp.MustCompile(`\bansible_[A-Za-z0-9_]+`)

// notFacts are ansible_ names that come from the connection, the inventory or
// Ansible itself rather than from gathering facts. One ending in _ is a prefix;
// the rest match whole, since ansible_user_dir and ansible_hostname are facts.
var notFacts = []string{
	"ansible_user", "ansible_port", "ansible_host", "ansible_connection", "ansible_password",
	"ansible_ssh_", "ansible_become", "ansible_become_", "ansible_python_interpreter", "ansible_shell_",
	"ansible_private_key_file", "ansible_check_mode", "ansible_diff_mode", "ansible_play_",
	"ansible_run_tags", "ansible_skip_tags", "ansible_version", "ansible_config_file",
	"ansible_limit", "ansible_loop", "ansible_loop_", "ansible_index_var", "ansible_parent_role_", "ansible_role_",
	"ansible_search_path", "ansible_verbosity", "ansible_inventory_sources", "ansible_collection_name",
	"ansible_forks", "ansible_dependent_role_names", "ansible_failed_",
}

// readsFacts reports whether a task, through aliases, mentions ansible_facts
// or one of the ansible_ variables that gathering facts sets.
func readsFacts(n *yaml.Node) bool {
	found := false
	var walk func(*yaml.Node, map[*yaml.Node]bool)
	walk = func(n *yaml.Node, seen map[*yaml.Node]bool) {
		n = deref(n)
		if n == nil || seen[n] || found {
			return
		}
		seen[n] = true
		if n.Kind == yaml.ScalarNode {
			for _, name := range ansibleName.FindAllString(n.Value, -1) {
				fact := true
				for _, p := range notFacts {
					if name == p || (strings.HasSuffix(p, "_") && strings.HasPrefix(name, p)) {
						fact = false
						break
					}
				}
				if fact {
					found = true
					return
				}
			}
		}
		for _, c := range n.Content {
			walk(c, seen)
		}
	}
	walk(n, map[*yaml.Node]bool{})
	return found
}

// printsInside walks n, through aliases, for a debug task, in any form that
// names the module, so leaving a task for review can't copy what it prints.
func printsInside(n *yaml.Node, seen map[*yaml.Node]bool) bool {
	n = deref(n)
	if n == nil || seen[n] {
		return false
	}
	seen[n] = true
	isDebug := func(s string) bool {
		f := strings.Fields(s)
		return len(f) > 0 && f[0][strings.LastIndex(f[0], ".")+1:] == "debug"
	}
	switch n.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i].Value, n.Content[i+1]
			if isDebug(k) {
				return true
			}
			if a := deref(v); (k == "action" || k == "local_action" || k == "module") && a != nil && isDebug(a.Value) {
				return true
			}
			if printsInside(v, seen) {
				return true
			}
		}
	case yaml.SequenceNode:
		for _, e := range n.Content {
			if printsInside(e, seen) {
				return true
			}
		}
	}
	return false
}

// noLogOff reports whether a no_log value is plainly false, in any spelling
// Ansible reads as false. A template or an empty value can't be shown to be.
func noLogOff(n *yaml.Node) bool {
	n = deref(n)
	if n == nil || n.Kind != yaml.ScalarNode {
		return false
	}
	switch strings.ToLower(n.Value) {
	case "false", "no", "off", "n", "f", "0":
		return true
	}
	return false
}

func deref(n *yaml.Node) *yaml.Node {
	for n != nil && n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	return n
}

// moduleOf finds a task's module, without its collection prefix, and its
// arguments, merging free-form text and args:.
func moduleOf(t map[string]*yaml.Node) (string, map[string]*yaml.Node) {
	for _, k := range sortedKeys(t) {
		if keywords[k] || strings.HasPrefix(k, "with_") {
			continue
		}
		mod := k[strings.LastIndex(k, ".")+1:]
		// A bare name too common to trust from any collection.
		if exact[k] {
			mod = k
		}
		for _, prefix := range fullNameOnly {
			if strings.HasPrefix(k, prefix) {
				mod = k // unlisted ones go to review as unknown modules
			}
		}
		// Another collection's command, as community.routeros.command,
		// isn't ansible.builtin's free-form one (#2220 rescan 41).
		if freeFormModules[mod] && strings.Contains(k, ".") && !freeForm(k) {
			mod = k
		}
		args := map[string]*yaml.Node{}
		var inline map[string]*yaml.Node
		switch v := deref(t[k]); v.Kind {
		case yaml.MappingNode:
			args = mapping(v)
		case yaml.ScalarNode:
			if mod == "command" || mod == "shell" || mod == "script" || mod == "raw" {
				args["_raw"] = v
				if mod == "command" || mod == "shell" {
					args["_raw"], inline = commandArgs(v)
				}
			} else {
				words, split := splitArgs(v.Value)
				if !split {
					// A line Ansible refuses, with a block or quote left
					// open, or one with an escape splits at each space; a
					// stray {{ then keeps the task for review.
					words = strings.Fields(v.Value)
				}
				for _, kv := range words {
					if key, val, ok := strings.Cut(kv, "="); ok {
						if split {
							key, val = strings.TrimSpace(key), unquoteArg(strings.TrimSpace(val))
						}
						args[key] = &yaml.Node{Kind: yaml.ScalarNode, Value: val, Line: v.Line}
					} else {
						args["_raw"] = v
					}
				}
				// Marks the task as free-form, so a module that needs the
				// exact text refuses it.
				args["_raw"] = v
			}
		}
		// The module's own value wins over args:, as Ansible merges them
		// (#2220 rescan 43); an option written in the line wins over both.
		for ak, av := range mapping(deref(t["args"])) {
			if _, ok := args[ak]; !ok {
				args[ak] = av
			}
		}
		maps.Copy(args, inline)
		return mod, args
	}
	return "", nil
}

// YAML helpers.

// notNFC is why the converter refuses text that isn't Unicode NFC. Ansible
// writes text as given, and cty, under every OpenTofu string, composes it.
const notNFC = "has text that isn't in Unicode NFC, such as e followed by U+0301, which OpenTofu would write composed, as U+00E9, where Ansible writes it as given; compose it and convert again"

// secretMark stands in for a play or inventory value whose name says it's
// a secret, so a step that uses it stays for review rather than hold it.
const secretMark = "{{ a secret the converter leaves out }}"

// hideSecret is v, the value of k, or secretMark when it's a secret by
// secretDefaultText. Vault and convert.LooksSecret values have their own
// reasons, so they stay as they are.
func hideSecret(k, v string) string {
	if v != vaultMark && !convert.LooksSecret(v) && secretDefaultText(k, v) {
		return secretMark
	}
	return v
}

// vaultMark stands in for a value encrypted with Ansible Vault, which the
// converter can't read. It's a Jinja expression nothing fills in, so whatever
// uses the value stays for review, and the ciphertext isn't taken for text.
const vaultMark = "{{ encrypted with Ansible Vault }}"

// parse reads YAML for the converter: every file it converts goes through
// here. A NUL byte is refused, since the converter marks its own references
// with them inside strings and must be able to tell those from the input.
// So is text that isn't Unicode NFC, which OpenTofu would change (notNFC).
func parse(src []byte, doc *yaml.Node) error {
	if err := yaml.Unmarshal(src, doc); err != nil {
		return err
	}
	return vet(doc)
}

func vet(n *yaml.Node) error {
	if strings.Contains(n.Value, "\x00") {
		return fmt.Errorf("line %d has a NUL byte, which the converter doesn't accept anywhere in a file it reads", n.Line)
	}
	if !norm.NFC.IsNormalString(n.Value) {
		return fmt.Errorf("line %d %s", n.Line, notNFC)
	}
	if n.Kind == yaml.ScalarNode && strings.HasPrefix(n.Tag, "!vault") {
		n.Value = vaultMark
	}
	for _, c := range n.Content {
		if err := vet(c); err != nil {
			return err
		}
	}
	return nil
}

func mapping(n *yaml.Node) map[string]*yaml.Node {
	out := map[string]*yaml.Node{}
	if n == nil || n.Kind != yaml.MappingNode {
		return out
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		out[n.Content[i].Value] = n.Content[i+1]
	}
	return out
}

func seq(n *yaml.Node) []*yaml.Node {
	if n = deref(n); n == nil || n.Kind != yaml.SequenceNode {
		return nil
	}
	return n.Content
}

// isFlushHandlers reports whether a task is meta: flush_handlers.
func isFlushHandlers(node *yaml.Node) bool {
	t := mapping(node)
	return scalar(firstNode(t["meta"], t["ansible.builtin.meta"], t["ansible.legacy.meta"])) == "flush_handlers"
}

// flushKeys are what meta: flush_handlers may set and become a flush.
var flushKeys = map[string]bool{"name": true, "meta": true, "ansible.builtin.meta": true, "ansible.legacy.meta": true, "when": true, "tags": true}

// flushHandlers converts meta: flush_handlers into a flush, which runs the
// handlers notified above it there, as Ansible does, honouring its when.
// It stays for review below a notifier that did, whose step the flush has
// to follow, which also covers a notify of a handler that notifies another,
// which doesn't convert.
func (c *converter) flushHandlers(cb *hclwrite.Body, t taskAt, reviewed bool, used map[string]int) {
	task := mapping(t.node)
	name := hideName(scalar(task["name"]))
	for _, k := range sortedKeys(task) {
		if !flushKeys[k] {
			c.issue(cb, name, t.node, "runs meta: flush_handlers with "+k+", which the converter can't translate yet")
			return
		}
	}
	when := ""
	switch {
	case neverTagged(task["tags"]):
		c.issue(cb, name, t.node, neverReason)
		return
	case t.kind != "":
		c.issue(cb, name, t.node, "runs meta: flush_handlers in a block's "+t.kind+", which Conn3x can't do yet")
		return
	case reviewed:
		c.issue(cb, name, t.node, "runs meta: flush_handlers below a task that notifies a handler and stays for review; write that task's step above this flush, then the flush as flush \"name\" {}, which runs the handlers notified above it there")
		return
	case task["when"] != nil:
		if when = c.handlerWhen(task["when"]); when == "" {
			c.issue(cb, name, t.node, "runs meta: flush_handlers with a when the converter can't translate yet")
			return
		}
	}
	label := "flush"
	if name != "" {
		label = convert.Slug(name)
	}
	cb.AppendNewline()
	fb := cb.AppendNewBlock("flush", []string{convert.Unique(label, used)})
	if when != "" {
		fb.Body().SetAttributeRaw("when", rawTokens(when))
	}
	c.res.Converted++
}

// markFlushes sets flushAt on each task with a step from a later play
// section still to come after it. A module that only prints or reads facts
// becomes no step.
func markFlushes(tasks []taskAt) {
	names := []string{"pre_tasks", "the roles and tasks", "post_tasks"}
	acting := -1 // the last section with a step still to come
	for i := len(tasks) - 1; i >= 0; i-- {
		if acting > tasks[i].section {
			tasks[i].flushAt = names[tasks[i].section]
		}
		if acts(tasks[i]) {
			acting = max(acting, tasks[i].section)
		}
	}
}

// acts reports whether a task becomes a step, as far as can be told before
// it converts: not one that only prints or reads facts.
func acts(t taskAt) bool {
	mod, _ := moduleOf(mapping(t.node))
	switch mod {
	case "debug", "ping", "win_ping", "setup", "service_facts", "package_facts":
		return false
	}
	return t.reason == "" && modules[mod] != nil
}

// firstNode is the first of nodes that's set.
func firstNode(nodes ...*yaml.Node) *yaml.Node {
	for _, n := range nodes {
		if n != nil {
			return n
		}
	}
	return nil
}

func scalar(n *yaml.Node) string {
	if n == nil || n.Kind != yaml.ScalarNode {
		return ""
	}
	return n.Value
}

// hostsOf reads a play's hosts:. A list joins with ":", which the pattern
// splits as Ansible splits each item (#2433). A list holding Jinja, a
// non-string or an alias, or an item Ansible keeps whole, splits at commas
// alone or at spaces, such as an IPv6 address, host:port, a,b:c or "a b",
// reads as "" as before.
func hostsOf(n *yaml.Node) string {
	// A string with a comma splits at commas alone, as an item does (#2448),
	// brackets too (#2452). Ansible drops a blank term (#2454).
	if s := scalar(n); strings.Contains(s, ",") && strings.Contains(s, ":") || bracketComma(s) || blankTerm(s) {
		return ""
	}
	for _, e := range seq(n) {
		s := scalar(e)
		c := strings.Count(s, ":")
		if e.Kind != yaml.ScalarNode || e.ShortTag() != "!!str" || jinjaIn(s) || spaced(s) || bracketComma(s) || blankTerm(s) || c > 0 && (c > 5 || strings.Contains(s, "::") || strings.Contains(s, ",") || strings.Trim(s[strings.LastIndex(s, ":"):], ":0123456789") == "") {
			return ""
		}
	}
	return strings.Join(listOf(n), ":")
}

// isDoas reports whether m names the doas become plugin, which Ansible
// also resolves by its collection name (#2450), and as ansible.legacy.doas,
// whose prefix its loader strips (#2452).
func isDoas(m string) bool {
	return m == "doas" || m == "community.general.doas" || m == "ansible.builtin.doas" || m == "ansible.legacy.doas"
}

// noPlayMethod is playMethod for a play whose tasks keep any
// become_method of their own for review.
const noPlayMethod = "\x00"

// isSu reports whether m names the su become plugin, which ships with
// Ansible itself, so it has no community.general name.
func isSu(m string) bool {
	return m == "su" || m == "ansible.builtin.su" || m == "ansible.legacy.su"
}

// sshMethod is the ssh block's become_method for an Ansible method, ""
// for sudo, or m itself where the ssh block has none.
func sshMethod(m string) string {
	switch {
	case m == "sudo":
		return ""
	case isDoas(m):
		return "doas"
	case isSu(m):
		return "su"
	}
	return m
}

// passKinds are the become methods that can read var.become_password_file,
// in the order they're named, with what the file holds for each.
var passKinds = [][2]string{{"enable", "enable secret"}, {"sudo", "sudo password"}, {"doas", "doas password"}, {"su", "root password su asks for"}}

// bracketComma reports whether s has a comma inside ( ), [ ] or { }, where
// hostpattern keeps the term whole but Ansible splits it (#2452).
func bracketComma(s string) bool {
	depth := 0
	for _, r := range s {
		switch r {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth = max(depth-1, 0)
		case ',':
			if depth > 0 {
				return true
			}
		}
	}
	return false
}

// spaced reports whether a term of the pattern s, cut at "," and ":", has
// whitespace inside, by Python's \s: Ansible splits there or keeps the
// term whole, and strips U+001C to U+001F, which hostpattern keeps, so the
// converter can't tell which hosts it selects (#2435).
func spaced(s string) bool {
	for _, t := range strings.FieldsFunc(s, termCut) {
		if strings.ContainsFunc(strings.TrimSpace(t), pySpace) {
			return true
		}
	}
	return false
}

// termCut splits a pattern into terms at "," and ":".
func termCut(r rune) bool { return r == ',' || r == ':' }

// pySpace is Python's str.isspace, near enough.
func pySpace(r rune) bool { return unicode.IsSpace(r) || r >= 0x1c && r <= 0x1f }

// blankTerm reports whether a term of s, cut at "," and ":", is
// whitespace alone: Ansible drops it and hostpattern rejects it. An empty
// term both drop.
func blankTerm(s string) bool {
	for _, t := range strings.FieldsFunc(s, termCut) {
		if strings.TrimFunc(t, pySpace) == "" {
			return true
		}
	}
	return false
}

// listOf reads a string or a list of strings.
func listOf(n *yaml.Node) []string {
	if n == nil {
		return nil
	}
	if n.Kind == yaml.ScalarNode {
		return []string{n.Value}
	}
	var out []string
	for _, e := range seq(n) {
		out = append(out, scalar(e))
	}
	return out
}

func truthy(s string) bool {
	switch strings.ToLower(s) {
	case "true", "yes", "on", "1", "y":
		return true
	}
	return false
}

func sortedKeys(m map[string]*yaml.Node) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// HCL helpers.

func rawTokens(src string) hclwrite.Tokens {
	return hclwrite.Tokens{{Type: hclsyntaxIdent, Bytes: []byte(src)}}
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}

// appendNew appends s to list unless it's there already.
func appendNew(list []string, s string) []string {
	if slices.Contains(list, s) {
		return list
	}
	return append(list, s)
}

// envUnused are modules that run nothing a play's environment would change:
// controller-only ones, and ping, which only checks it can log in.
var envUnused = map[string]bool{"debug": true, "set_fact": true, "assert": true, "fail": true, "meta": true, "include_vars": true, "ping": true}

// plainEnv reports whether a play's environment is a mapping of plain
// values, with no Jinja to evaluate, so its variables can be written out.
func plainEnv(n *yaml.Node) bool {
	if n == nil || n.Kind != yaml.MappingNode {
		return false
	}
	for _, c := range n.Content {
		if c.Kind != yaml.ScalarNode || jinjaIn(c.Value) {
			return false
		}
	}
	return true
}

// mergeEnv is a task's environment over its play's, as Ansible combines
// them: every variable of both, the task's value winning a name both set.
func mergeEnv(play, task *yaml.Node) *yaml.Node {
	if play == nil {
		return task
	}
	if task == nil {
		return play
	}
	if task.Kind != yaml.MappingNode {
		return task
	}
	own := map[string]bool{}
	for i := 0; i+1 < len(task.Content); i += 2 {
		own[task.Content[i].Value] = true
	}
	out := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Line: task.Line, Column: task.Column}
	for i := 0; i+1 < len(play.Content); i += 2 {
		if !own[play.Content[i].Value] {
			out.Content = append(out.Content, play.Content[i], play.Content[i+1])
		}
	}
	out.Content = append(out.Content, task.Content...)
	return out
}

// playAt is a play, and the playbook it was read from: file in dir.
type playAt struct {
	node      *yaml.Node
	dir, file string
}

// importPlaybookKeys are what an import_playbook may set and still be read
// in place. when, vars and tags would apply to every play it imports.
var importPlaybookKeys = map[string]bool{"import_playbook": true, "ansible.builtin.import_playbook": true, "name": true}

// expandPlays lists a playbook's plays, each import_playbook replaced by
// the plays of the file it names, as Ansible runs them in its place, and
// nested imports likewise (#1751). An import the converter can't follow
// stays for review: one with when, vars or tags, one named by Jinja, one
// outside top (the first playbook's directory) or that's a link, a missing
// file, or a file that imports itself.
func (c *converter) expandPlays(body *hclwrite.Body, plays *yaml.Node, top string, reading map[string]bool, out *[]playAt) {
	for _, play := range plays.Content {
		p := mapping(play)
		target := firstNonEmpty(scalar(p["import_playbook"]), scalar(p["ansible.builtin.import_playbook"]))
		if p["import_playbook"] == nil && p["ansible.builtin.import_playbook"] == nil {
			*out = append(*out, playAt{play, c.dir, c.file})
			continue
		}
		why := ""
		for _, k := range sortedKeys(p) {
			if !importPlaybookKeys[k] {
				why = "sets " + k + " on import_playbook, which would apply to every play it imports"
				break
			}
		}
		path := filepath.Join(c.dir, target)
		rel, err := filepath.Rel(top, path)
		switch {
		case why != "":
		case target == "" || jinjaIn(target):
			why = "imports a playbook named by a Jinja expression, which the converter can't read"
		case strings.ContainsFunc(target, unicode.IsSpace) || strings.Contains(target, "="):
			// Not quoted: its key=value arguments can hold a value.
			why = "imports a playbook with free-form arguments, which the converter doesn't read"
		case err != nil || !filepath.IsLocal(rel):
			why = "imports " + target + ", outside the playbook's directory, which the converter doesn't read"
		case dotDot(target):
			why = "imports " + target + ", a path through .., which the converter doesn't follow"
		case reading[path]:
			why = "imports " + target + ", which is already being read, so it would import itself"
		}
		var doc yaml.Node
		if why == "" {
			// Every link on the way, a directory's too, must lead inside the
			// first playbook's directory, as for a copy's src.
			if _, folded := c.exactlyNamed(path); folded {
				why = "imports " + target + ", which is there only in another case; Ansible on a case-insensitive disk would read it"
			} else if c.linkedOut(path, top, rel) {
				why = "imports " + target + ", " + linkOutReason
			} else if src, err := c.readFile(path); err != nil {
				why = "imports " + target + ", which can't be read" + linkOutWhy(err)
			} else if err := parse(src, &doc); err != nil {
				why = "imports " + target + ", which doesn't parse: " + err.Error()
			} else if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.SequenceNode {
				why = "imports " + target + ", which isn't a list of plays"
			}
		}
		if why != "" {
			c.issue(body, "import_playbook", play, why)
			if c.graph != nil {
				c.graph.seeds["*"] = true // its plays could read anything
			}
			continue
		}
		dir, file := c.dir, c.file
		c.dir, c.file = filepath.Dir(path), filepath.Base(path)
		reading[path] = true
		c.expandPlays(body, doc.Content[0], top, reading, out)
		delete(reading, path)
		c.dir, c.file = dir, file
	}
}

// varsFiles reads a play's vars_files: each entry a plain path relative to
// the playbook, in order. It gives the reason it can't when an entry is
// named by Jinja, is a list (Ansible's first-found form), leaves the
// playbook's directory, is missing, is there only in another case, is
// encrypted, or isn't a mapping.
func (c *converter) varsFiles(n *yaml.Node) ([]*yaml.Node, string) {
	// A single file is a list of one, as Ansible reads it.
	if n != nil && n.Kind == yaml.ScalarNode && n.Value != "" {
		n = &yaml.Node{Kind: yaml.SequenceNode, Content: []*yaml.Node{n}}
	}
	if n == nil || n.Kind != yaml.SequenceNode {
		return nil, "which isn't a list of files"
	}
	var out []*yaml.Node
	for _, e := range n.Content {
		switch {
		case e.Kind != yaml.ScalarNode:
			return nil, "with a list that picks the first file that exists, which the converter doesn't follow"
		case jinjaIn(e.Value) || strings.ContainsAny(e.Value, "~$"):
			return nil, "to " + e.Value + ", a file named by a Jinja expression, ~ or a variable, which the converter can't read"
		case !filepath.IsLocal(e.Value):
			return nil, "to " + e.Value + ", outside the playbook's directory, which the converter doesn't read"
		case slices.Contains(strings.Split(e.Value, "/"), ".."):
			// Ansible joins it to each place it looks before it cleans it,
			// so which file it reads isn't one the converter can be sure of
			// (#2220 rescan 38).
			return nil, "to " + e.Value + ", a path through .., which the converter doesn't follow"
		}
		// Ansible looks in vars/ beside the playbook first (#2220 rescan
		// 38): the first that exists is the one it loads.
		// One already under vars/ isn't looked for under vars/vars/, which
		// would read a file Ansible doesn't; the name must match exactly,
		// as a case-blind disk would find another's.
		if p := path.Join("vars", e.Value); filepath.IsLocal(p) && strings.Split(e.Value, "/")[0] != "vars" {
			switch exact, folded := c.exactlyNamed(c.path(p)); {
			case folded:
				return nil, "to " + e.Value + ", and " + p + " is there only in another case, which Ansible on a case-insensitive disk would load instead"
			case exact:
				e = &yaml.Node{Kind: yaml.ScalarNode, Value: p, Line: e.Line}
			}
		}
		// The file beside the playbook must match exactly too, or a
		// case-blind disk would read another's (#2553).
		if _, folded := c.exactlyNamed(c.path(e.Value)); folded {
			return nil, "to " + e.Value + ", which is there only in another case; Ansible on a case-insensitive disk would load it"
		}
		// A link anywhere in the path, a directory's too, must lead inside
		// the playbook's directory, as for a copy's src: a playbook from
		// someone else could otherwise read any file on this machine into
		// a step.
		if c.linkedOut(c.path(e.Value), c.dir, e.Value) {
			return nil, "to " + e.Value + ", " + linkOutReason
		}
		src, err := c.readFile(c.path(e.Value))
		switch {
		case err != nil:
			return nil, "to " + e.Value + ", which can't be read" + linkOutWhy(err)
		case strings.HasPrefix(string(src), "$ANSIBLE_VAULT"):
			return nil, "to " + e.Value + ", which is encrypted with Ansible Vault"
		}
		var doc yaml.Node
		if err := parse(src, &doc); err != nil {
			return nil, "to " + e.Value + ", which doesn't parse: " + err.Error()
		}
		if len(doc.Content) == 0 {
			continue
		}
		if doc.Content[0].Kind != yaml.MappingNode {
			return nil, "to " + e.Value + ", which isn't a mapping of variables"
		}
		out = append(out, doc.Content[0])
	}
	return out, ""
}

// listener is a handler listening on a topic: its name, and its Conn3x
// handler, "" for one with nothing to run; converted is false for one that
// stays for review.
type listener struct {
	name, id  string
	converted bool
}

// listening records that the handler called name converted, as id, on each
// topic it listens on.
func (c *converter) listening(name, id string) {
	for topic, ls := range c.listens {
		for i := range ls {
			if ls[i].name == name && !ls[i].converted {
				ls[i].id, ls[i].converted = id, true
			}
		}
		c.listens[topic] = ls
	}
}

// notifyTargets is the Conn3x handlers a notify of n runs, as Ansible finds
// them (search_handlers_by_notification in ansible/plugins/strategy): the
// handler called n, then every handler that listens on n, once per name.
// ok is false when nothing has that name or topic, or when a handler
// listening on it stays for review. Each one found is marked notified, by
// its own name, and the topic too.
func (c *converter) notifyTargets(handlers map[string]string, n string) (ids []string, ok bool) {
	var names []string
	if h, found := handlers[n]; found {
		ids, names = append(ids, h), append(names, n)
	}
	seen := map[string]bool{}
	for _, l := range c.listens[n] {
		if l.name != "" && seen[l.name] {
			continue
		}
		seen[l.name] = true
		if !l.converted {
			return nil, false
		}
		ids, names = append(ids, l.id), append(names, l.name)
	}
	if len(names) == 0 {
		return nil, false
	}
	if c.notified != nil {
		c.notified[n] = true
		for _, name := range names {
			c.notified[name] = true
		}
	}
	return ids, true
}

// holdsHidden reports whether n, a task's module value, args: or action,
// gives any of hidden, the arguments its module's argspec hides: as a key
// at any depth, or a key=value line's key.
func holdsHidden(n *yaml.Node, hidden map[string]bool) bool {
	if len(hidden) == 0 {
		return false
	}
	n = deref(n)
	if n == nil {
		return false
	}
	if n.Kind == yaml.ScalarNode {
		words, _ := splitArgs(n.Value)
		for _, w := range words {
			if k, _, ok := strings.Cut(w, "="); ok && hidden[strings.TrimSpace(k)] {
				return true
			}
		}
		return false
	}
	for i, c := range n.Content {
		if n.Kind == yaml.MappingNode && i%2 == 0 && hidden[c.Value] || holdsHidden(c, hidden) {
			return true
		}
	}
	return false
}

// withoutComments is a copy of n without its YAML comments, which the echo
// would otherwise write as they are, a secret in one too (#2220 rescan
// 46).
func withoutComments(n *yaml.Node) *yaml.Node {
	seen := map[*yaml.Node]*yaml.Node{}
	var cp func(n *yaml.Node) *yaml.Node
	cp = func(n *yaml.Node) *yaml.Node {
		if n == nil {
			return nil
		}
		if c, ok := seen[n]; ok {
			return c
		}
		c := *n
		seen[n] = &c
		c.HeadComment, c.LineComment, c.FootComment = "", "", ""
		c.Alias = cp(n.Alias)
		c.Content = make([]*yaml.Node, len(n.Content))
		for i, e := range n.Content {
			c.Content[i] = cp(e)
		}
		return &c
	}
	return cp(n)
}
