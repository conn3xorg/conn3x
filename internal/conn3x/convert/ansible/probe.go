// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/hashicorp/hcl/v2/hclwrite"
	"gopkg.in/yaml.v3"
)

// A role probes a host and branches on the result:
//
//	- name: Check if PHP is installed.
//	  command: which php
//	  changed_when: false
//	  failed_when: false
//	  register: php_installed
//	- include_tasks: install-from-source.yml
//	  when: php_installed.rc != 0
//
// The probe becomes data "conn3x_command" "php_installed", run on every
// host at plan time, and the when an expression on it, through boolWhen,
// on each task the include reads. steps flattens the role again once its
// probes are known, so the include can read the probe's name.
// A data source reads before any step runs, where Ansible ran the probe
// after the tasks above it; the two agree only when nothing before the
// probe could change what it reads. So a probe becomes that data source
// only when every task before it, in Ansible's run order, is another
// probe, a fact read or a set_fact. A later probe becomes the circuit's
// probe "name" block instead, which reads after every step above it, during
// the apply when one of them has a change pending, and the steps that read
// it test it in only_if, which waits for the apply too. A command probe
// without failed_when: false or ignore_errors: true gets a postcondition on
// its exit code, as the early one does; the steps after a circuit probe
// wait for it, so a non-zero exit stops the run there, as Ansible stops the
// play.
//
// A probe with a when reads every host, as it only reads. Ansible skipped
// it where the when was false, and a later when on its rc, stdout or stat
// there would have stopped the play, so the readers are the same where it
// ran; "is failed" and "is succeeded" aren't, as a skipped task is
// succeeded, and stay.
//
// A stat probe, stat: path=X with register, converts the same way, to
// [ -e X ] || [ -L X ]: stat doesn't follow a link by default, so a
// dangling one still exists. Only X.stat.exists reads it, bare, through
// | bool, compared to true or false, or tested is true; a when on any
// other field stays, naming the field. data "conn3x_file" would read the
// file itself into state, and fail on a directory, a big file or one the
// login user can't read, where stat only reads metadata.

// probe is a converted probe: mayFail says it set failed_when: false, so
// Ansible never marked it failed and "is failed" was always false.
type probe struct {
	mayFail, stat bool
	// late is a probe after tasks that change the host: the circuit's
	// probe block, running cmd, which its readers test in only_if.
	late    bool
	guarded bool // the task has a when
	stops   bool // a non-zero exit stops the run, as it stopped the play
	cmd     string
	gaps    []gap // defaults some hosts load no vars file to set
	// shadowedBy is a later task registering the same name: a when after
	// it reads that task's result, not this probe's. passed is set once
	// steps has reached it.
	shadowedBy *yaml.Node
	passed     bool
}

// stale reports whether a when read now would read a later task's result
// under a converted probe's name.
func (r *role) stale(name string) bool {
	return r.probes[name].passed
}

// probeKeys are what a probe may set besides its command.
var probeKeys = map[string]bool{"name": true, "tags": true, "register": true, "changed_when": true, "check_mode": true, "failed_when": true, "ignore_errors": true}

// readOnlyModules change nothing on the host.
var readOnlyModules = map[string]bool{"set_fact": true, "include_vars": true, "setup": true, "gather_facts": true, "stat": true, "slurp": true, "debug": true, "assert": true, "getent": true, "find": true, "package_facts": true, "service_facts": true}

// probeShaped reports whether a task is a command with register and
// changed_when: false, or a stat with register, whatever else it sets.
func probeShaped(t map[string]*yaml.Node) bool {
	mod, _ := moduleOf(t)
	b, ok := yamlBool(t["changed_when"])
	return t["register"] != nil && (mod == "stat" || mod == "command" && ok && !b)
}

// readOnly reports whether a task leaves the host as it found it, so a
// probe after it reads what Ansible's would have.
func (c *converter) readOnly(t taskAt) bool {
	if t.reason != "" {
		return false
	}
	if _, ok := c.role.defaultTask(t.file, t.node); ok || c.role.isFamilyInclude(t.node, t.file) {
		return true
	}
	m := mapping(t.node)
	mod, _ := moduleOf(m)
	if mod == "command" || mod == "shell" {
		b, ok := yamlBool(m["changed_when"])
		return ok && !b
	}
	return readOnlyModules[mod]
}

// findProbes walks a role's tasks in run order and converts each probe
// that only reads precede, recording for task why the others stay.
func (c *converter) findProbes(tasks []taskAt, vars map[string]string) {
	c.probeWhy = map[*yaml.Node]string{}
	if c.role == nil {
		return
	}
	clean := true
	for _, t := range tasks {
		m := mapping(t.node)
		if p := c.role.probes[scalar(m["register"])]; p != nil && p.shadowedBy == nil {
			p.shadowedBy = t.node
		}
		if t.reason == "" && probeShaped(m) && !c.hidesValues(t.node) && !neverTagged(m["tags"]) {
			why := "probes the host after tasks that change it inside a block with rescue or always, where a circuit has no place for a probe"
			if clean || t.kind == "" && t.group == nil {
				why = c.probe(t, m, vars, !clean)
			}
			c.probeWhy[t.node] = why
		}
		if firstOf(t.reason, c.probeWhy[t.node]) != "" && probeShaped(m) {
			if c.role.probeLeft == nil {
				c.role.probeLeft = map[string][]string{}
			}
			x, at := scalar(m["register"]), fmt.Sprintf("%s line %d", t.file, t.node.Line)
			if !slices.Contains(c.role.probeLeft[x], at) {
				c.role.probeLeft[x] = append(c.role.probeLeft[x], at)
			}
		}
		clean = clean && c.readOnly(t)
	}
}

// probe converts one probe into a data source, appended to the role's
// probeBlocks, or, late, into the circuit's probe block, or says why it
// can't.
func (c *converter) probe(t taskAt, m map[string]*yaml.Node, vars map[string]string, late bool) string {
	// The gate first, before any reason that could quote an argument
	// (#2220 rescan 45).
	if _, pargs := taskModule(m); argsTrip(moduleKey(m), m, pargs) != "" {
		c.gateTrip(t.node)
		return argsTrip(moduleKey(m), m, pargs)
	}
	if why := c.filledTrip(m, vars); why != "" {
		c.gateTrip(t.node)
		return why
	}
	for _, k := range sortedKeys(m) {
		switch {
		case k == "when":
		case keywords[k] && !probeKeys[k] || strings.HasPrefix(k, "with_"):
			return "sets " + k + " on a probe, which the converter can't carry to a data source yet"
		}
	}
	if n := m["failed_when"]; n != nil {
		if b, ok := yamlBool(n); !ok || b {
			return "uses a failed_when other than false, which the converter can't translate yet"
		}
	}
	if n := m["ignore_errors"]; n != nil {
		if b, ok := yamlBool(n); !ok || !b {
			return "sets ignore_errors to something other than true, which the converter can't translate yet"
		}
	}
	mod, args := moduleOf(m)
	quiet := mod == "stat" || m["failed_when"] != nil || m["ignore_errors"] != nil
	if m["when"] != nil && !quiet {
		return "has a when, and Ansible stops the play when it exits non-zero, which a data source reading every host would do where the when is false; add failed_when: false if the exit code is the answer"
	}
	name := scalar(m["register"])
	if !identifier.MatchString(name) || late && strings.Contains(name, "__") {
		return fmt.Sprintf("registers %q, which isn't a name a data source can have", name)
	}
	if c.role.probes[name] != nil {
		return fmt.Sprintf("registers %s, which an earlier probe already registers, so the two would be one data source", name)
	}
	line := func(vars map[string]string) (*input, string, string) {
		in := c.input(mod, args, vars, nil)
		var cmd, why string
		if mod == "stat" {
			cmd, why = statLine(in)
		} else {
			cmd, why = commandLine(in)
		}
		if why == "" {
			why = in.problem
		}
		if extra := in.unused(); why == "" && len(extra) > 0 {
			why = "sets " + strings.Join(extra, ", ") + ", which the converter can't translate yet"
		}
		return in, cmd, why
	}
	var cmd string
	var ins []*input
	var gaps []gap
	if names := c.familyNames(args, vars); len(names) == 0 {
		in, l, why := line(vars)
		if why != "" {
			return why
		}
		cmd, ins = l, []*input{in}
	} else {
		// A value from vars/<family>.yml: the command for each family,
		// looked up by the host's, as a step's argument is. An entry whose
		// files don't set a default it reads is left out; its hosts meet
		// the probe's precondition instead.
		var present []osFamily
		var gapNames, callers []string
		exprs := map[string]string{}
		for _, n := range names {
			if _, isDefault := c.role.defaultOf[n]; isDefault {
				callers = append(callers, n)
			}
		}
		if len(callers) > 1 {
			return "combines several values the caller can set, which the converter can't write in a probe yet"
		}
		callerCmd := ""
		for _, f := range c.axisFor(osFamilies) {
			fv, _, why := c.familyValues(t.node, f, names, vars, "a probe", &gapNames)
			if why != "" {
				return why
			}
			if fv == nil {
				continue
			}
			in, l, why := line(fv)
			if why != "" {
				return why + " (with the values for " + f.hosts() + ")"
			}
			exprs[f.id()], ins, present = markTemplate(l), append(ins, in), append(present, f)
			if len(callers) == 0 {
				continue
			}
			// The caller's value, checked as a role default's is with
			// the family's own value, and held to the same validations.
			x := callers[0]
			c.role.defaults[x] = &roleDefault{value: fv[x]}
			delete(fv, x)
			cin, cl, why := line(fv)
			delete(c.role.defaults, x)
			if why != "" {
				return why + " (with a value the caller sets)"
			}
			if callerCmd != "" && cl != callerCmd {
				return "mixes a value the caller can set with ones that differ by family, which the converter can't write in a probe yet"
			}
			callerCmd, ins = cl, append(ins, cin)
		}
		if len(present) == 0 {
			return "reads values no vars file of the role sets for any family"
		}
		cmd = familyLookup(exprs, present, c.axisExpr())
		if callerCmd != "" {
			cmd = fmt.Sprintf("var.%s != null ? %s : %s", callers[0], markTemplate(callerCmd), cmd)
			c.role.defaultUsed[callers[0]] = true
		}
		for _, n := range gapNames {
			gaps = append(gaps, gap{n, present})
		}
		cmd = refMark(cmd)
		c.role.familyUsed = true
	}
	for _, in := range ins {
		for n, rules := range in.pathRules {
			c.role.pathRules[n] = append(c.role.pathRules[n], rules...)
		}
	}
	// Ansible stops the play on a non-zero exit unless the task says
	// otherwise; the data source doesn't, so a postcondition does.
	// A stat probe's test exits 1 for a missing path, which isn't a failure.
	// The one gate every written step passes (secretGate).
	_, pargs := taskModule(m)
	if why := secretGate(moduleKey(m), m, pargs, nil, []string{cmd}); why != "" {
		c.gateTrip(t.node)
		return why
	}
	p := &probe{mayFail: m["failed_when"] != nil, stat: mod == "stat", late: late, guarded: m["when"] != nil, cmd: cmd, stops: !quiet, gaps: gaps}
	c.role.probes[name] = p
	if late {
		return ""
	}
	post := ""
	if p.stops || len(gaps) > 0 {
		f := hclwrite.NewEmptyFile()
		c.probeLifecycle(f.Body().AppendNewBlock("lifecycle", nil).Body(), name, p)
		post = "\n  " + strings.ReplaceAll(strings.TrimSuffix(string(hclwrite.Format(f.Bytes())), "\n"), "\n", "\n  ") + "\n"
	}
	c.role.probeBlocks = append(c.role.probeBlocks, fmt.Sprintf(`
# Task %q (%s line %d) probes each host at plan time,
# as Ansible ran it before any task had changed the host. The steps whose
# when read %s test its result.
data "conn3x_command" %q {
  for_each = var.hosts
  command  = %s

  ssh {
    host             = try(each.value.address, each.value)
    port             = try(each.value.port, var.ssh_port)
    user             = try(each.value.user, var.ssh_user)
    host_key         = try(each.value.host_key, null)
    container        = try(each.value.container, null)
    private_key_file = var.ssh_private_key_file
    known_hosts_file = var.ssh_known_hosts_file
    become           = var.ssh_become
  }
%s}
`, hideName(scalar(m["name"])), t.file, t.node.Line, name, name, markTemplate(cmd), post))
	return ""
}

// probeLifecycle writes probe name's checks into lb: a precondition for
// each of its gaps, and the postcondition that stops the run where it
// exits non-zero.
func (c *converter) probeLifecycle(lb *hclwrite.Body, name string, p *probe) {
	c.gapPreconditions(lb, p.gaps)
	if p.stops {
		pc := lb.AppendNewBlock("postcondition", nil).Body()
		pc.SetAttributeRaw("condition", rawTokens("self.exit_code == 0"))
		pc.SetAttributeRaw("error_message", rawTokens(stopMessage(name)))
	}
}

// stopMessage is stopCheck's error message, an HCL string.
func stopMessage(name string) string {
	return `"` + name + ` exited ${self.exit_code} on host ${each.key}, where Ansible would have stopped the play."`
}

// statLine is a stat probe's test of its path. stat with follow: true
// would test the link's target, and a path starting with ~ Ansible expands,
// so both stay.
func statLine(in *input) (string, string) {
	path := in.str("path", "dest", "name")
	switch {
	case path == "":
		return "", "has no path"
	case strings.HasPrefix(path, "~"):
		return "", "sets a path starting with ~, which Ansible expands to a home directory and a quoted path in a shell test doesn't"
	case in.bool("follow", false):
		return "", "sets follow: true, which tests where a link points, and the converter only tests whether the path itself exists"
	case strings.Contains(marks.ReplaceAllString(path, ""), "$"):
		return "", "sets a path with a $ in it, which Ansible's stat expands from the environment on the host and a quoted path in a shell test doesn't"
	case len(in.factLocals) > 0:
		return "", "reads a value a set_fact picks per host in its path, which the converter can't put in a probe yet"
	}
	// These only skip work stat would do on the file; none changes exists.
	for _, k := range []string{"get_attributes", "get_checksum", "get_mime"} {
		if !in.has(k) {
			continue
		}
		if b, ok := yamlBool(in.args[k]); !ok || b {
			return "", "sets " + k + " to something other than false, which the converter can't translate yet"
		}
		in.ignore(k)
	}
	// A caller can set a role default to anything, ' and ; included, so
	// its value is quoted for the shell when the plan has it.
	q := marks.ReplaceAllStringFunc(shellQuote(path), func(m string) string {
		return refMark("replace(" + m[1:len(m)-1] + `, "'", "'\\''")`)
	})
	return "[ -e " + q + " ] || [ -L " + q + " ]", ""
}

var (
	probeName   = `([A-Za-z_][A-Za-z0-9_]*)`
	probeLit    = `(?:'([^'\\]*)'|"([^"\\]*)")`
	probeRC     = regexp.MustCompile(`^` + probeName + `\.rc (==|!=) ([0-9]+)$`)
	probeStatus = regexp.MustCompile(`^` + probeName + ` is (succeeded|success|failed|failure)$`)
	probeOut    = regexp.MustCompile(`^` + probeName + `\.stdout (==|!=) ` + probeLit + `$`)
	probeIn     = regexp.MustCompile(`^` + probeLit + ` (in|not in) ` + probeName + `\.stdout$`)
	probeNameIn = regexp.MustCompile(`^` + probeName + ` (in|not in) ` + probeName + `\.stdout$`)
	// Jinja reads true and True alike, and | bool on a bool is the bool.
	probeExists = regexp.MustCompile(`^` + probeName + `\.stat\.exists(?: ?\| ?bool| ?(==|!=) ?(true|True|false|False)| is (not )?(true|false))?$`)
	statField   = regexp.MustCompile(`\b` + probeName + `\.stat\.([A-Za-z_]+)`)
)

// statWhy says why a when on a stat probe's result stays: it reads a field
// other than exists, which the probe's test doesn't return. "" otherwise.
func (r *role) statWhy(n *yaml.Node) string {
	for _, m := range statField.FindAllStringSubmatch(nodeText(n), -1) {
		if p := r.probes[m[1]]; p != nil && p.stat && m[2] != "exists" {
			return fmt.Sprintf("reads %s.stat.%s, and the converted stat probe only tests whether the path exists; test %s yourself in a data \"conn3x_command\"", m[1], m[2], m[2])
		}
	}
	return ""
}

// probeWhen is a when on a converted probe's result as an expression on
// its data source for the step's host: X.rc == 0, X is failed, X.stdout ==
// 'text', or 'text' or a text default in X.stdout, a substring test as
// Python's in on two strings. Ansible strips the trailing newlines from
// stdout, so chomp does here. "" for anything else, and for "is failed" or
// "is succeeded" on a probe with failed_when: false, which Ansible never
// marked failed, whatever its exit code.
func (r *role) probeWhen(cond string) string {
	ref := func(name string) string {
		if r.probes[name] == nil || r.probes[name].stat || r.stale(name) {
			return ""
		}
		return r.probeRef(name)
	}
	if m := probeExists.FindStringSubmatch(cond); m != nil && r.probes[m[1]] != nil && r.probes[m[1]].stat && !r.stale(m[1]) {
		want := (m[2] == "!=") == strings.EqualFold(m[3], "false")
		if m[5] != "" {
			want = (m[4] == "") == (m[5] == "true")
		}
		op := "=="
		if !want {
			op = "!="
		}
		return fmt.Sprintf("%s.exit_code %s 0", r.probeRef(m[1]), op)
	}
	if m := probeRC.FindStringSubmatch(cond); m != nil {
		if d := ref(m[1]); d != "" {
			return fmt.Sprintf("%s.exit_code %s %s", d, m[2], m[3])
		}
	}
	if m := probeStatus.FindStringSubmatch(cond); m != nil {
		if d := ref(m[1]); d != "" && !r.probes[m[1]].mayFail && !r.probes[m[1]].guarded {
			op := "=="
			if strings.HasPrefix(m[2], "fail") {
				op = "!="
			}
			return fmt.Sprintf("%s.exit_code %s 0", d, op)
		}
	}
	// stdout is sensitive, and a when can't be: nonsensitive lets out only
	// the true or false.
	if m := probeOut.FindStringSubmatch(cond); m != nil {
		if d := ref(m[1]); d != "" {
			return fmt.Sprintf("nonsensitive(chomp(%s.stdout) %s \"%s\")", d, m[2], quoted(m[3]+m[4]))
		}
	}
	if m := probeIn.FindStringSubmatch(cond); m != nil {
		if d := ref(m[4]); d != "" {
			not := ""
			if m[3] == "not in" {
				not = "!"
			}
			return fmt.Sprintf("%snonsensitive(strcontains(%s.stdout, \"%s\"))", not, d, quoted(m[1]+m[2]))
		}
	}
	// A text default's value can end in a line break, which Ansible's
	// stdout has stripped, as chomp does.
	if m := probeNameIn.FindStringSubmatch(cond); m != nil {
		// The default is held to ASCII, where NFC changes nothing.
		// shortcut: stdout is still normalized before strcontains, so a
		// combining mark after a match in it can hide the match; Python
		// would find it. Rare in command output; refuse if it shows up.
		if d, x := ref(m[3]), r.defaults[m[1]]; d != "" && x != nil && !x.boolean && !x.number && isASCII(x.value) {
			not := ""
			if m[2] == "not in" {
				not = "!"
			}
			if r.asciiOnly == nil {
				r.asciiOnly = map[string]bool{}
			}
			r.asciiOnly[m[1]] = true
			return fmt.Sprintf("%snonsensitive(strcontains(chomp(%s.stdout), %s))", not, d, r.ref(m[1]))
		}
	}
	return ""
}

// nonASCIIIn is the text default that cond looks for in a probe's stdout
// when its value isn't ASCII, or "".
func nonASCIIIn(r *role, cond string) string {
	m := probeNameIn.FindStringSubmatch(cond)
	if m == nil {
		return ""
	}
	if x := r.defaults[m[1]]; x != nil && !x.boolean && !x.number && !isASCII(x.value) {
		return m[1]
	}
	return ""
}

// isASCII reports whether s has only ASCII characters.
func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// probeRef is a converted probe's data source for the step's host: a late
// one is the circuit's probe block, lowered to <circuit>__<name>.
func (r *role) probeRef(name string) string {
	if r.probes[name].late {
		return fmt.Sprintf("data.conn3x_command.%s__%s[each.key]", r.circuit, name)
	}
	return fmt.Sprintf("data.conn3x_command.%s[each.key]", name)
}

// lateRef reports whether a converted when reads a late probe, which only
// the apply may know.
func (r *role) lateRef(expr string) bool {
	return strings.Contains(expr, "data.conn3x_command."+r.circuit+"__")
}

var changedRe = regexp.MustCompile(`^` + probeName + `(?: is changed|\.changed(?: ?\| ?bool)?)$`)

// changedSource is the step a register that only R is changed reads
// became: the revision R is changed follows, and the conditions of its
// when, which a reader takes too. why is set when there's no one step per
// host to read.
type changedSource struct {
	at, rev, why string
	conds        []string
}

// revisionIsChanged reports whether a step's revision changes exactly when
// Ansible reports the task it came from changed. A command runs, and
// Ansible's command reports changed, unless a guard holds; apt, dnf and
// dnf5 report changed when the transaction installs, upgrades or removes a
// package, which is when a package step's refresh plans a change.
func revisionIsChanged(mod, step string) bool {
	switch mod {
	case "command", "shell":
		return step == "command"
	case "package", "apt", "dnf", "yum":
		return step == "package"
	}
	return false
}

// applyTimeWhen takes out of a role task's when the conditions only the
// apply answers, ANDed at the top: one on a late probe goes to only_if, and
// R is changed, for a task whose register only that reads, becomes
// triggers on R's step's revision, which changes exactly when that step
// changes the host. Only a command step has triggers. conds are the
// conditions of the when of each step read, which the reader takes too:
// Ansible's R is changed is false where R's task was skipped. The rest
// stays in t's when for the step's when. why is set when R is changed
// can't convert.
func (c *converter) applyTimeWhen(t map[string]*yaml.Node) (onlyIf, triggers string, conds []string, why string) {
	w := deref(t["when"])
	if c.role == nil || w == nil {
		return "", "", nil, ""
	}
	cs := []*yaml.Node{w}
	if w.Kind == yaml.SequenceNode {
		cs = w.Content
	}
	mod, _ := moduleOf(t)
	var kept []*yaml.Node
	var gates, trig []string
	for _, cn := range cs {
		if cn.Kind != yaml.ScalarNode {
			kept = append(kept, cn)
			continue
		}
		cond, ok := squash(cn.Value)
		if !ok {
			kept = append(kept, cn)
			continue
		}
		for _, p := range splitTop(cond, " and ") {
			p = strings.TrimSpace(p)
			if m := changedRe.FindStringSubmatch(p); m != nil && c.changedOnly[m[1]] {
				src, ok := c.role.changedStep[m[1]]
				switch {
				case !ok:
					return "", "", nil, fmt.Sprintf("reads whether %s changed, and the task that registers it, at %s, became no step before this one, whose revision triggers could read", m[1], c.registeredAt[m[1]])
				case src.why != "":
					return "", "", nil, fmt.Sprintf("reads whether %s changed, and the task that registers it, at %s, %s", m[1], src.at, src.why)
				case mod != "command" && mod != "shell":
					return "", "", nil, fmt.Sprintf("reads whether %s changed, and this %s task takes no triggers: a circuit reruns a step when another changed only as a command step's triggers on that step's revision; for a restart or reload, notify a handler from the task that registers %s", m[1], mod, m[1])
				}
				trig = append(trig, src.rev)
				for _, x := range src.conds {
					if !slices.Contains(conds, x) {
						conds = append(conds, x)
					}
				}
				continue
			}
			if e := c.role.whenExpr(&yaml.Node{Kind: yaml.ScalarNode, Value: p}); e != "" && c.role.lateRef(e) {
				gates = append(gates, e)
				continue
			}
			kept = append(kept, &yaml.Node{Kind: yaml.ScalarNode, Value: p, Line: cn.Line, Column: cn.Column})
		}
	}
	if len(gates) == 0 && len(trig) == 0 {
		return "", "", nil, ""
	}
	switch len(kept) {
	case 0:
		delete(t, "when")
	case 1:
		t["when"] = kept[0]
	default:
		t["when"] = &yaml.Node{Kind: yaml.SequenceNode, Content: kept}
	}
	if len(gates) > 0 {
		onlyIf = andAll(gates)
	}
	return onlyIf, strings.Join(trig, ", "), conds, ""
}
