// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"github.com/zclconf/go-cty/cty"
	"gopkg.in/yaml.v3"
)

// A no_log task in a role converts when every value it passes is a role
// variable that reaches the host only through a write-only argument: state
// never keeps those, the variable is sensitive, so plans hide it, and it's
// ephemeral too when nothing else reads it. Anything else stays for review.

// writeOnlyFor is, by step module, the write-only argument that takes each
// argument's value. A template's vars go to content_wo through write_only.
var writeOnlyFor = map[string]map[string]string{
	"file":     {"content": "content_wo"},
	"template": {"vars": "write_only"},
}

// passwordFor is, by step module, each Ansible argument the module never
// copies and the write-only argument it goes to: the password, debconf's
// value, redhat_subscription's activation key or luks_device's passphrase.
// user's password is a crypt hash.
var passwordFor = map[string][][2]string{
	"mysql_user":        {{"password", "password_wo"}},
	"postgresql_role":   {{"password", "password_wo"}},
	"htpasswd":          {{"password", "password_wo"}},
	"user":              {{"password", "password_hash_wo"}},
	"debconf":           {{"value", "value_wo"}},
	"rhel_subscription": {{"activationkey", "activation_key_wo"}, {"password", "password_wo"}},
	"luks_device":       {{"passphrase", "passphrase_wo"}},
}

// stepRef finds what an argument's expression reads; path.module is the
// circuit's own directory, so it isn't one.
var stepRef = regexp.MustCompile(`\b(var|local|each|data|step|module|self|count)\.([A-Za-z_][A-Za-z0-9_]*)`)

// noLogFirst is why a no_log task stays before its steps are built: only a
// role's task, with no_log on itself and no loop or block, can convert.
func (c *converter) noLogFirst(node *yaml.Node, t map[string]*yaml.Node) string {
	if c.role == nil || noLogOf(node) == nil || t["block"] != nil {
		return noLogReason
	}
	for k := range t {
		if k == "loop" || strings.HasPrefix(k, "with_") {
			return noLogReason
		}
	}
	return ""
}

// protectSecrets moves each value a no_log task's steps take into the
// step's write-only argument, or says why it can't: a value with no
// write-only form, one written into the role, or one that isn't a role
// variable. It counts each variable's uses for the ephemeral check.
func (c *converter) protectSecrets(steps []step, args map[string]*yaml.Node, when *yaml.Node) string {
	total := map[string]int{}
	var uses map[string]int // the current step's
	// check reads a write-only value: every reference a role variable.
	check := func(key, expr string) string {
		refs := stepRef.FindAllStringSubmatch(expr, -1)
		if len(refs) == 0 {
			return fmt.Sprintf("sets no_log and gives %s a value written into the role, so the secret would be in this file too; pass it in a role default instead", key)
		}
		for _, m := range refs {
			// A secret whether the task converts or not, as one built
			// from other defaults is.
			if c.role != nil && (m[1] == "var" || m[1] == "local") {
				c.role.markSecret(m[2])
			}
		}
		for _, m := range refs {
			if m[1] != "var" || !c.role.carried[m[2]] {
				return fmt.Sprintf("sets no_log and gives %s %s, which isn't a role default the converter carries over, so it can't keep the value out of this file", key, m[0])
			}
			uses[m[2]]++
			total[m[2]]++
		}
		return ""
	}
	for i := range steps {
		s := &steps[i]
		if s.module == "" {
			continue
		}
		uses = map[string]int{}
		for _, b := range s.blocks {
			for _, a := range b.attrs {
				if strings.Contains(a.val.GoString(), "\x00") {
					return fmt.Sprintf("sets no_log and passes a value to %s.%s, which has no write-only form, so it would be in plans and state", b.name, a.key)
				}
			}
		}
		for j := range s.attrs {
			a := &s.attrs[j]
			wo, mapped := writeOnlyFor[s.module][a.key]
			if !mapped && !strings.HasSuffix(a.key, "_wo") {
				if refs := stepRef.FindAllString(a.raw, -1); len(refs) > 0 {
					return fmt.Sprintf("sets no_log and passes %s to the %s step's %s, which has no write-only form, so its value would be in plans and state", refs[0], s.module, a.key)
				}
				continue
			}
			expr := a.raw
			if expr == "" {
				expr = a.val.GoString() // a literal: check refuses it
			}
			if why := check(a.key, expr); why != "" {
				return why
			}
			switch {
			case wo == "write_only":
				s.attrs = append(s.attrs, attr{key: "write_only", raw: "true"})
			case mapped:
				a.key = wo
			}
		}
		for _, pw := range passwordFor[s.module] {
			n := args[pw[0]]
			if n == nil || s.module == "debconf" && scalar(args["vtype"]) != "password" {
				continue // debconf copies any other answer as value
			}
			v := scalar(n)
			if m := bareRef.FindStringSubmatch(v); m != nil {
				v = "var." + m[1]
			} else if strings.Contains(v, "{{") {
				// Not echoed: an expression can hold the secret, as in default('x').
				return fmt.Sprintf("sets no_log and gives %s an expression rather than one role default, so the converter can't keep the value out of this file", pw[0])
			}
			if why := check(pw[0], v); why != "" {
				return why
			}
			s.attrs = append(s.attrs, attr{key: pw[1], raw: v})
			// The step now sets it, so the note asking for it goes.
			s.notes = slices.DeleteFunc(s.notes, func(n string) bool { return strings.HasPrefix(n, "TODO(convert): Set "+pw[1]+" ") })
			if s.module == "user" && scalar(args["update_password"]) == "on_create" {
				s.attrs = append(s.attrs, attr{key: "password_on_create", raw: "true"})
			}
		}
		if len(uses) > 0 {
			s.notes = append(s.notes, noLogNote(uses))
		}
	}
	if len(total) == 0 {
		return noLogReason
	}
	names := make([]string, 0, len(total))
	for n := range total {
		names = append(names, n)
	}
	sort.Strings(names)
	// A when that reads a secret runs at plan time and lowers to for_each,
	// which refuses a sensitive value, and the value couldn't stay out of
	// the plan anyway.
	if when != nil {
		text, _ := yaml.Marshal(when)
		for _, n := range names {
			if regexp.MustCompile(`\b` + regexp.QuoteMeta(n) + `\b`).Match(text) {
				return fmt.Sprintf("sets no_log and tests var.%s in when, which runs at plan time, so the value can't stay out of the plan", n)
			}
		}
	}
	for _, n := range names {
		if c.role.planRead[n] {
			return fmt.Sprintf("sets no_log and passes var.%s, which another task's when or loop reads at plan time, where a sensitive value can't go, so the converter can't mark it sensitive", n)
		}
	}
	for n, k := range total {
		c.role.secrets[n] += k
	}
	return ""
}

// taskFile is a file of tasks or handlers, its path under the role and
// its YAML.
type taskFile struct {
	path string
	node *yaml.Node
}

// scanSecrets marks every secret the role holds, before anything is
// written, so each writer asks the same set: a secret default or
// vars/main.yml value, each name a no_log task reads outside its
// conditions, in a block under no_log or a file a no_log include reads,
// and every name that holds one of those's secret; see tieSecrets. It
// notes in planRead each name a when or a loop reads.
func (c *converter) scanSecrets(defaults, vars *yaml.Node) {
	r := c.role
	// What a set_fact, a task's vars or another file under vars/ sets ties
	// as a default does, and is a secret itself as its name or text says.
	srcs := append([]*yaml.Node{defaults, vars}, r.varNodes...)
	r.tieSrcs = srcs
	r.ties, r.planRead = tieSecrets(srcs...), map[string]bool{}
	for i, src := range srcs {
		for _, kv := range pairs(src) {
			if !secretNode(kv[0].Value, kv[1]) {
				continue
			}
			if i > 1 {
				r.markSecret(kv[0].Value)
			}
			// A default's own stays as secretNames says; what it's built
			// from or shares an anchor with holds the secret.
			for _, x := range r.ties[kv[0].Value] {
				r.markSecret(x)
			}
		}
	}
	r.hidden = map[string]bool{}
	hide := func(n string) {
		r.hidden[n] = true
		if _, known := r.ties[n]; known {
			r.markSecret(n)
		}
	}
	if r.varsUnread {
		hide("*")
	}
	// A role it runs, or that runs beside it, reads its vars: in a play,
	// what any role the play runs reads as a secret is one here too.
	// Under -role it can't see them, so any could read every name (#2220).
	if c.union == nil && len(r.calls) > 0 {
		hide("*")
	}
	for x := range c.union {
		hide(firstOf(x, "*"))
	}
	// The role it passes them to can't be seen from here, and may read
	// them under no_log: what they read is a secret (#2220).
	seen := map[bareNode]bool{}
	for _, n := range r.passed {
		readsIn("", n, seen, hide)
	}
	noLogReads(r.taskFiles, false, hide, func(n string) { r.planRead[n] = true }, func(src string) (string, bool) {
		// Each place Ansible looks that holds it, each once a run, as
		// scan keeps them; none, or one too big or out of the role, is
		// one it can't read.
		text, ok := "", false
		for _, d := range []string{"templates", ".", "tasks/templates", "tasks"} {
			// One there only in another case is one Ansible on Linux
			// doesn't find: unread, whatever the disk (#2553).
			if _, folded := c.exactlyNamed(c.path(path.Join(d, src))); folded {
				return "", false
			}
			b, err := c.scan(c.path(path.Join(d, src)))
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return "", false
			}
			text, ok = text+string(b), ok || err == nil
		}
		return text, ok
	})
}

// noLogReads walks the task files, calling hide with each name a no_log
// task reads outside its conditions, in a block under no_log or a file a
// no_log include or template reads, and plan with each a when or a loop
// reads. hide gets "" for an include it can't find among them, and "*"
// for a template read can't give whole: either could read anything.
func noLogReads(roots []taskFile, noLog bool, hide, plan func(string), read func(string) (string, bool)) {
	files := map[string]*yaml.Node{}
	for _, f := range roots {
		files[f.path] = f.node
	}
	hidden, seen, walked, tmpls := map[string]bool{}, map[bareNode]bool{}, map[bareNode]bool{}, map[bareFile]bool{}
	var walk func(tasks []*yaml.Node, file string, noLog bool)
	hideFile := func(f string) {
		if !hidden[f] {
			hidden[f] = true
			walk(seq(files[f]), f, true)
		}
	}
	walk = func(tasks []*yaml.Node, file string, noLog bool) {
		for _, n := range tasks {
			// A task can be an alias, or a block's list one, even of itself.
			if n = deref(n); walked[bareNode{noLog, n}] {
				continue
			}
			walked[bareNode{noLog, n}] = true
			t := mapping(n)
			hides := noLog
			if v := noLogOf(n); v != nil {
				hides = !noLogOff(v) // the nearest setting wins
			}
			for k, v := range t {
				bare := k == "loop" || strings.HasPrefix(k, "with_")
				if bare || k == "when" {
					readsIn("with_", v, map[bareNode]bool{}, plan) // read bare, as a loop is
				}
				if hides && !noLogKeep[k] {
					readsIn(k, v, seen, hide)
				}
			}
			// An argument the module hides, as its argspec's no_log does,
			// is read as a no_log task's is, no_log or not (#2220 rescan
			// 18).
			if !hides {
				hiddenArgReads(t, seen, hide)
			}
			for _, k := range []string{"block", "rescue", "always"} {
				walk(seq(deref(t[k])), file, hides)
			}
			walk([]*yaml.Node{t["<<"]}, file, hides) // what it merges, an include too
			mod, args := taskModule(t)
			// A template's body is free text: what it reads is withheld, a
			// no_log task's by the hidden rule (#2220, the structural rule).
			arg := renderedArg(mod)
			if a := deref(args[arg]); arg != "" && (hides || freeTextRule) && a != nil && a.Kind != yaml.ScalarNode {
				hide("*") // a list or a map of templates the scan doesn't follow
			}
			if src := path.Clean(scalar(args[arg])); arg != "" && (hides || freeTextRule) && !tmpls[bareFile{hides, src}] {
				// Its reads are the task's, read once a scan; one it can't
				// read whole, as {{ item }} is, could read anything.
				tmpls[bareFile{hides, src}] = true
				text, ok := read(src)
				if !ok || jinjaTag.MatchString(text) {
					hide("*")
				}
				if hides {
					jinjaNames(text, false, hide)
				} else if freeTextRule {
					freeNames(text, false, hide)
				}
			}
			if v := mapping(deref(args["apply"]))["no_log"]; v != nil && !noLogOff(v) {
				hides = true // apply gives it to every task the include reads
			}
			name, role := firstOf(scalar(args["file"]), scalar(args["_raw"])), mod == "include_role" || mod == "import_role"
			if role {
				name = firstOf(scalar(args["tasks_from"]), "main")
			}
			if !hides || !role && mod != "include_tasks" && mod != "import_tasks" && mod != "include" {
				continue
			}
			// Every file it could name, as Ansible's lookup differs by kind
			// and place; one of another role's isn't here.
			found := false
			for _, d := range []string{path.Dir(file), "tasks"} {
				for _, x := range []string{"", ".yml", ".yaml", ".json"} {
					if p := path.Join(d, name+x); files[p] != nil {
						hideFile(p)
						found = true
					}
				}
			}
			// Another role's, or one it can't find, could read anything.
			if !found {
				hide("")
				for _, f := range roots {
					hideFile(f.path)
				}
			}
		}
	}
	for _, f := range roots {
		walk(seq(f.node), f.path, noLog)
	}
}

// hiddenArgReads calls f with each name an argument of task t that its
// module hides reads; args: given as a string, the task's or among the
// module's arguments, whose keys the converter doesn't split, could be
// any, so all it reads.
func hiddenArgReads(t map[string]*yaml.Node, seen map[bareNode]bool, f func(string)) {
	read := map[string]bool{}
	g := func(x string) { read[x] = true; f(x) }
	_, args := taskModule(t)
	for _, a := range []*yaml.Node{t["args"], args["args"]} {
		if a = deref(a); a != nil && a.Kind == yaml.ScalarNode {
			readsIn("args", a, seen, g)
		}
	}
	// Ansible splits a free form only at a space or a line break, where the
	// converter splits at any space: one with another can't be read.
	if strings.ContainsFunc(scalar(args["_raw"]), func(r rune) bool { return r != ' ' && r != '\n' && unicode.IsSpace(r) }) {
		g("*")
	}
	for _, m := range argMaps(t, args) {
		for k, v := range m {
			secretArgReads(k, v, seen, g)
		}
	}
	// A trip of the gate a step passes is a signal too (#2220 rescan 45).
	if argsTrip(moduleKey(t), t, args) != "" {
		g("*")
	}
	if moduleSignal(t, args) {
		g("*")
	}
	// Any argument that holds a secret, a literal too, by its name, its
	// module's or a flag in free-form text, is a signal: every name is
	// withheld (#2220, the blunt rule).
	if mod, _ := taskModule(t); !publicKeyModule[mod[strings.LastIndex(mod, ".")+1:]] && secretArgName(mod[strings.LastIndex(mod, ".")+1:]) {
		g("*")
	}
	if envSignal(t["environment"]) {
		g("*")
	}
	// An include's apply: is a block Ansible wraps what it includes in, so
	// its keywords count as a block's do; one that isn't a plain mapping
	// can't be read (#2220 rescan 42).
	for _, am := range argMaps(t, args) {
		ap := deref(am["apply"])
		if ap == nil {
			continue
		}
		m := mapping(ap)
		if ap.Kind != yaml.MappingNode || envSignal(m["environment"]) || m["collections"] != nil || m["module_defaults"] != nil {
			g("*")
		}
		for _, k := range []string{"vars", "environment"} {
			secretArgReads(k, m[k], seen, g)
		}
	}
	for k, v := range t {
		if k == "vars" || k == "environment" {
			secretArgReads(k, v, seen, g)
		}
		if taskLists[k] {
			continue // a block's tasks, each read on its own
		}
		if secretScalars(v) {
			g("*")
		}
	}
	// What free text reads is withheld too: the structural rule (#2220).
	freeTextReads(t, seen, g)
	// A hidden argument that reads the loop's item, or ansible_loop, reads
	// what the loop does: past the allow-list, as a password lookup's file
	// is, every name (#2220 rescan 22).
	if read[firstOf(scalar(mapping(t["loop_control"])["loop_var"]), "item")] || read["ansible_loop"] {
		for k, v := range t {
			if k == "with_fileglob" {
				f("*") // paths on the controller, which the converter can't list
			}
			if k == "loop" || k == "until" || strings.HasPrefix(k, "with_") {
				scalarsIn(v, func(s string) {
					if !plainJinja(s) {
						f("*")
					}
				})
				readsIn(k, v, map[bareNode]bool{}, f)
			}
		}
	}
}

// secretArgReads calls f with each name an argument k, with value v, or
// one nested in it, that secretArgValue calls a secret reads.
func secretArgReads(k string, v *yaml.Node, seen map[bareNode]bool, f func(string)) {
	switch v = deref(v); {
	case v == nil:
	case secretArgValue(k, v):
		f("*") // any secret argument is a signal (#2220, the blunt rule)
		// A trusted value reads its head only, the variable it names, but
		// through an aggregate, as vars['x'] does, the literal name too.
		scalarsIn(v, func(s string) {
			switch m := plainHead.FindStringSubmatch(s); {
			case !hiddenTrusted(s):
				f("*")
			case m != nil && !aggregates[m[1]]:
				f(m[1])
			default:
				jinjaNames(s, false, f)
			}
		})
	case v.Kind == yaml.MappingNode:
		for _, kv := range pairs(v) {
			secretArgReads(kv[0].Value, kv[1], seen, f)
		}
	case v.Kind == yaml.SequenceNode:
		for _, e := range v.Content {
			secretArgReads(k, e, seen, f)
		}
	}
}

// renderedArg is the argument of module mod that names a file it renders
// with Jinja, or "": a template's src, k8s's template, any *_config
// module's src and net_put's.
func renderedArg(mod string) string {
	short := mod[strings.LastIndex(mod, ".")+1:]
	switch {
	case strings.HasSuffix(short, "template"):
		return "src"
	case short == "k8s" || short == "k8s_json_patch":
		return "template"
	case strings.HasSuffix(short, "_config") || short == "net_put":
		return "src" // the netcommon action renders a config's src, and net_put's (#2220 rescan 56)
	}
	return ""
}

// jinjaTag finds a template's include, import or extends, whose file the
// scan doesn't follow.
var jinjaTag = regexp.MustCompile(`\{%[^A-Za-z]*(include|import|extends|from)\b`)

// taskModule is moduleOf, reading action: and local_action: too.
func taskModule(t map[string]*yaml.Node) (string, map[string]*yaml.Node) {
	a := deref(firstNode(t["action"], t["local_action"]))
	if a == nil {
		return moduleOf(t)
	}
	name, rest := scalar(mapping(a)["module"]), a
	if a.Kind == yaml.ScalarNode {
		name, _, _ = strings.Cut(strings.TrimSpace(a.Value), " ")
		rest = &yaml.Node{Kind: yaml.ScalarNode, Value: strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(a.Value), name))}
	}
	mod, args := moduleOf(map[string]*yaml.Node{name: rest, "args": t["args"]})
	delete(args, "module")
	return mod, args
}

// noLogKeep are a task's keywords no_log doesn't hide: its name and the
// conditions Ansible tests before it runs.
var noLogKeep = map[string]bool{"name": true, "when": true, "tags": true,
	"notify": true, "listen": true, "register": true, "no_log": true, "block": true, "rescue": true, "always": true}

// bareKeys hold Jinja without braces, as until: o.rc == x and debug's
// var: x do, as do with_ loops; debug: var=x, assert: that=x and a free
// form action: or local_action:, as action: debug var=x is, too, read
// whole.
var bareKeys = map[string]bool{"loop": true, "until": true, "changed_when": true, "failed_when": true, "that": true, "var": true, "debug": true,
	"assert": true, "break_when": true, "action": true, "local_action": true}

// bareNode is a node read with or without braces, as readsIn visits it.
type bareNode struct {
	bare bool
	n    *yaml.Node
}

// readsIn calls f with each name the Jinja under n, the value of key k,
// reads. It follows aliases and merges, and reads each node once a scan,
// as seen keeps, so neither a cycle nor many aliases to one tree can
// hold it.
func readsIn(k string, n *yaml.Node, seen map[bareNode]bool, f func(string)) {
	bare := bareKeys[k[strings.LastIndex(k, ".")+1:]] || strings.HasPrefix(k, "with_")
	if n == nil || seen[bareNode{bare, n}] {
		return
	}
	seen[bareNode{bare, n}] = true
	// A big list or map, as a loop many tasks alias is, is read once.
	if (n.Kind == yaml.SequenceNode || n.Kind == yaml.MappingNode) && len(n.Content) > 64 {
		key := namesKey{n, k, bare}
		namesMu.Lock()
		names, ok := namesMemo[key]
		namesMu.Unlock()
		if !ok {
			names = []string{}
			readsInOnce(k, n, map[bareNode]bool{}, func(x string) { names = append(names, x) })
			slices.Sort(names)
			names = slices.Compact(names)
			namesMu.Lock()
			if len(namesMemo) > 1<<12 {
				namesMemo = map[namesKey][]string{}
			}
			namesMemo[key] = names
			namesMu.Unlock()
		}
		for _, x := range names {
			f(x)
		}
		return
	}
	readsInOnce(k, n, seen, f)
}

// namesKey is readsIn's memo key: a node, the key it's under, and
// whether that key reads it bare.
type namesKey struct {
	n    *yaml.Node
	k    string
	bare bool
}

var (
	namesMu   sync.Mutex
	namesMemo = map[namesKey][]string{}
)

// readsInOnce is readsIn, read through.
func readsInOnce(k string, n *yaml.Node, seen map[bareNode]bool, f func(string)) {
	bare := bareKeys[k[strings.LastIndex(k, ".")+1:]] || strings.HasPrefix(k, "with_")
	switch n.Kind {
	case yaml.AliasNode:
		readsIn(k, n.Alias, seen, f)
	case yaml.ScalarNode:
		jinjaNames(n.Value, bare, f)
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			jinjaNames(n.Content[i].Value, false, f) // a key can hold Jinja too
			readsIn(n.Content[i].Value, n.Content[i+1], seen, f)
		}
	case yaml.SequenceNode:
		for _, e := range n.Content {
			readsIn(k, e, seen, f)
		}
	}
}

// markSecret marks k a secret, and each name that holds its secret.
func (r *role) markSecret(k string) { markTied(k, r.ties, r.secretVia) }

// markTied sets k in secret, and each name ties says holds its secret.
func markTied(k string, ties map[string][]string, secret map[string]bool) {
	if secret[k] {
		return
	}
	secret[k] = true
	for _, x := range ties[k] {
		markTied(x, ties, secret)
	}
}

// tieSecrets is, for each name the files set, the names that hold its
// secret if it holds one: each its Jinja reads, through a filter, ~, a
// lookup('vars', ...) or a map's or a list's field, as a secret built from
// them has it in them, and each sharing a YAML anchor with it either way.
// It reads each node once and follows no alias, so a cycle can't hold it.
func tieSecrets(files ...*yaml.Node) map[string][]string {
	ties := map[string][]string{}
	for _, f := range files {
		for _, kv := range pairs(f) {
			ties[kv[0].Value] = ties[kv[0].Value][:0:0]
		}
	}
	ties["*"] = nil // every name, for one Jinja builds; see jinjaNames
	anchors := map[*yaml.Node]string{}
	for _, f := range files {
		for _, kv := range pairs(f) {
			k := kv[0].Value
			for _, n := range anchorsIn(kv[1]) {
				if o, ok := anchors[n]; !ok {
					anchors[n] = k
				} else if o != k {
					ties[k], ties[o] = append(ties[k], o), append(ties[o], k)
				}
			}
			scalarsIn(kv[1], func(s string) {
				jinjaNames(s, false, func(x string) {
					if _, known := ties[x]; known && x != k {
						ties[k] = append(ties[k], x)
					}
				})
			})
		}
	}
	for k := range ties {
		ties["*"] = append(ties["*"], k)
	}
	return ties
}

// nameEdges is, for each name the files set, every name its Jinja reads,
// whether any file sets it or not, for a graph across roles and plays.
func nameEdges(files ...*yaml.Node) map[string][]string {
	e := map[string][]string{}
	for _, f := range files {
		for _, kv := range pairs(f) {
			k := kv[0].Value
			e[k] = append(e[k], k)
			scalarsIn(kv[1], func(s string) { jinjaNames(s, false, func(x string) { e[k] = append(e[k], x) }) })
		}
	}
	return e
}

// scalarsIn calls f with each scalar's text under n, keys too, without
// following an alias.
func scalarsIn(n *yaml.Node, f func(string)) {
	scalarsSeen(n, map[*yaml.Node]bool{}, f)
}

// scalarsSeen is scalarsIn, following each alias to its anchor once, so an
// alias gives its anchor's text wherever the anchor is written (#2220
// rescan 34).
func scalarsSeen(n *yaml.Node, seen map[*yaml.Node]bool, f func(string)) {
	if n == nil || seen[n] {
		return
	}
	seen[n] = true
	if n.Kind == yaml.AliasNode {
		scalarsSeen(n.Alias, seen, f)
		return
	}
	if n.Kind == yaml.ScalarNode {
		f(n.Value)
	}
	for _, e := range n.Content {
		scalarsSeen(e, seen, f)
	}
}

// valueText is a value's text for its ties: a scalar's, or every scalar's
// under a list or a map, aliases followed, joined.
func valueText(n *yaml.Node) string {
	var text []string
	scalarsIn(n, func(x string) { text = append(text, x) })
	return strings.Join(text, " ")
}

// jinjaNames calls f with each name the Jinja in s reads, quoted ones
// too, as lookup('vars', 'x') reads x. When bare, all of s is Jinja, as a
// when's or a loop's is.
func jinjaNames(s string, bare bool, f func(string)) {
	if strings.HasPrefix(s, "#jinja2:") {
		f("*") // a header that changes Jinja's own delimiters
	}
	if !bare && !plainJinja(s) {
		f("*") // Jinja past the allow-list could read any name
	}
	parts := []string{s}
	// Braces it can't pair, as in a string, can hide a name: read it all.
	if !bare && !quotedBrace.MatchString(s) && strings.Count(s, "{{") == strings.Count(s, "}}") && strings.Count(s, "{%") == strings.Count(s, "%}") {
		parts = jinjaPart.FindAllString(s, -1)
	}
	for _, p := range parts {
		if nonASCIIName(p) && (bare || strings.Contains(p, "{")) {
			f("*") // a name past ASCII, which the scan doesn't read (rescan 58)
		}
		if builtName(p) {
			f("*") // a name built at run time, or a template's: it could be any
		}
		// A filter's or a test's name names no variable (#2220 rescan 37).
		skip := map[int]bool{}
		// omit as a filter's argument, as default(omit) has, is Ansible's
		// placeholder, not a variable read.
		for _, m := range omitArg.FindAllStringSubmatchIndex(p, -1) {
			skip[m[2]] = true
		}
		for _, m := range filterOrTest.FindAllStringSubmatchIndex(p, -1) {
			for i := m[2]; i < m[3]; i++ {
				skip[i] = true
			}
		}
		for _, m := range jinjaWord.FindAllStringIndex(p, -1) {
			if !skip[m[0]] {
				f(p[m[0]:m[1]])
			}
		}
	}
}

// omitArg finds omit as a filter's whole argument.
var omitArg = regexp.MustCompile(`\|\s*[A-Za-z_][\w.]*\s*\(\s*(omit)\s*\)`)

// filterOrTest finds a filter's name, after |, or a test's, after is or
// is not, by its full name too.
var filterOrTest = regexp.MustCompile(`(?:\||\bis\s+(?:not\s+)?)\s*([A-Za-z_][\w.]*)`)

// plainJinja reports whether the scan reads every name s could: s has no
// brace, or each {{ }} in it is one plainExpr, with no {% or {# and no
// brace left outside them (#2220 rescan 21).
func plainJinja(s string) bool {
	if !strings.ContainsAny(s, "{}") {
		return true
	}
	// The text between parts is checked where it lies, in one pass: no
	// copy of the text once a part (#2405).
	end := 0
	for _, m := range jinjaPart.FindAllStringIndex(s, -1) {
		if p := s[m[0]:m[1]]; !plainExpr.MatchString(p) || varsSelf.MatchString(p) || aggregateRead(p) || strings.ContainsAny(s[end:m[0]], "{}") {
			return false
		}
		end = m[1]
	}
	return !strings.ContainsAny(s[end:], "{}")
}

// hiddenTrusted reports whether a hidden argument's value s is one the
// scan reads whole: no brace and no #jinja2: header, or exactly one
// plainExpr.
func hiddenTrusted(s string) bool {
	return !strings.ContainsAny(s, "{}") && !strings.HasPrefix(s, "#jinja2:") || plainExpr.MatchString(s) && !varsSelf.MatchString(s) && !aggregateRead(s)
}

var (
	// plainExpr is one {{ }} the scan reads whole: a name, its fields or
	// literal subscripts, then filters, each with at most one literal
	// argument or omit, as {{ pw | password_hash('sha512') }} and
	// {{ x | default(omit) }} have. Its filters are pure ones only: not
	// fileglob, realpath, expanduser, expandvars or any other that reads
	// the controller's files or environment (#2220 rescan 29).
	// varsSelf is vars, or hostvars, read through a field or a literal
	// key that is itself vars, hostvars or ansible_delegated_vars, which
	// Ansible gives whole (#2220 rescan 26).
	varsSelf = regexp.MustCompile(`\b(?:host|ansible_delegated_)?vars\s*(?:\.\s*|\[\s*['"])(?:host|ansible_delegated_)?vars\b`)
	// plainHead is the name a plainExpr starts with.
	plainHead = regexp.MustCompile(`^\s*\{\{-?\s*([A-Za-z_]\w*)`)
	plainExpr = regexp.MustCompile(`^\s*\{\{-?\s*[A-Za-z_]\w*(?:\.[A-Za-z_]\w*|\[\s*'\w+'\s*\])*\s*(?:\|\s*(?:ansible\.builtin\.)?(?:default|d|lower|upper|trim|string|int|float|bool|password_hash|b64encode|b64decode|to_json|to_nice_json|to_yaml|to_nice_yaml|from_json|from_yaml|quote|hash|checksum|length|count|first|last|join|list|unique|sort|reverse|regex_replace|replace|capitalize|title|urlencode|mandatory|dict2items|items2dict|flatten|min|max|sha1|md5)\b\s*(?:\(\s*(?:omit|'[^'{}\\%#]*'|"[^"{}\\%#]*")\s*\))?\s*)*-?\}\}\s*$`)
	jinjaPart = regexp.MustCompile(`(?s)\{\{.*?\}\}|\{%.*?%\}`)
	jinjaWord = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*`)
	// quotedBrace finds braces in a string, which the scan can't tell
	// from Jinja's.
	quotedBrace = regexp.MustCompile(`'[^']*([{}%]\}|\{[{%])[^']*'|"[^"]*([{}%]\}|\{[{%])[^"]*"`)
	// See builtName.
	tmplLookup = regexp.MustCompile(`['"](ansible\.builtin\.)?template['"]\s*,`)
	varsLookup = regexp.MustCompile(`['"](?:[A-Za-z_]\w*\.)*vars['"]\s*,`)
	anyLookup  = regexp.MustCompile(`\b(?:lookup|query|q)\b\s*\(?`)
	litPlugin  = regexp.MustCompile(`^\s*['"]([^'"\\]*)['"]\s*[,)]`)
	// plainLookups, with plainLoops, are lookups that read no variable
	// by a name they build, nor a template; vars has its own rule.
	// Not file, lines, pipe, ini, csvfile, url, unvault, password or
	// config: what they read can be the role's own defaults, as
	// lookup('file', role_path ~ '/defaults/main.yml') is, or a setting.
	plainLookups = map[string]bool{"vars": true, "env": true, "inventory_hostnames": true, "varnames": true}
	varsMethod   = regexp.MustCompile(`^\s*(?:\.\s*|\[\s*['"])(?:get|items|keys|values|pop|popitem|setdefault|update|copy|fromkeys|clear|_)`)
	litTerms     = regexp.MustCompile(`^\s*(?:'[^'\\]*'|"[^"\\]*")(?:\s*,\s*(?:'[^'\\]*'|"[^"\\]*"))*\s*(?:\)|,\s*default\s*=)`)
	varsWord     = regexp.MustCompile(`\b(host|ansible_delegated_)?vars\b`) // ansible_delegated_vars is keyed by host, as hostvars is
	statsWord    = regexp.MustCompile(`\bansible_stats\b`)
	hostKey      = regexp.MustCompile(`^\s*\[[^\[\]]*\]`)
	litKey       = regexp.MustCompile(`^\s*(?:\[\s*(?:'[^'\\]*'|"[^"\\]*")\s*\]|\.[A-Za-z_]\w*\s*(?:[^\w\s(]|$))`)
)

// builtName reports whether the Jinja in p could read a variable by a name
// it builds at run time, or a template, either of which could read any:
// a vars lookup, by any plugin name ending in vars, whose names aren't
// all string literals, a lookup whose plugin isn't a quoted literal
// followed by , or ), lookup, query or q not called at once, as
// (lookup)(...) isn't, a lookup not known to read no variable or
// template (#2220 rescan 14), a literal with a backslash, which an older
// Jinja reads as an escape, and any use of vars or hostvars but a literal
// subscript or field, as vars['x'], vars.x or hostvars[h]['x'] are; a
// dict method, as vars.get or vars['get'], or a name starting with _,
// isn't one. vars.get(...), vars | f, {% set v =
// vars %}, adjacent literals and a name built by ~, join or replace all
// count.
func builtName(p string) bool {
	if tmplLookup.MatchString(p) || statsWord.MatchString(p) || jinjaTag.MatchString(p) {
		return true // a template, an include, import, from or extends of one, or set_stats's data, which any task sets
	}
	for _, m := range anyLookup.FindAllStringIndex(p, -1) {
		if m[0] > 0 && strings.ContainsRune(`'".`, rune(p[m[0]-1])) {
			continue // a string, or another's field
		}
		lit := litPlugin.FindStringSubmatch(p[m[1]:])
		if !strings.HasSuffix(p[m[0]:m[1]], "(") || lit == nil {
			return true // a plugin named at run time, as 'vars' | trim is, or lookup itself passed on, as (lookup)(...) is
		}
		// One not known to read no variable or template, by any name.
		if l := strings.TrimPrefix(strings.TrimPrefix(lit[1], "ansible.builtin."), "ansible.legacy."); !plainLoops[l] && !plainLookups[l] {
			return true
		}
	}
	for _, m := range varsLookup.FindAllStringIndex(p, -1) {
		if !litTerms.MatchString(p[m[1]:]) {
			return true
		}
	}
	if varsSelf.MatchString(p) || aggregateRead(p) {
		return true // vars.hostvars or vars['vars'] is every host's or play's names
	}
	for _, m := range varsWord.FindAllStringSubmatchIndex(p, -1) {
		if m[0] > 0 && strings.ContainsRune(`'".`, rune(p[m[0]-1])) {
			continue // a string, as a lookup's name is, or another's field
		}
		rest := p[m[1]:]
		if m[2] >= 0 { // hostvars: a host, then a name
			at := hostKey.FindStringIndex(rest)
			if at == nil {
				return true
			}
			rest = rest[at[1]:]
		}
		if !litKey.MatchString(rest) || varsMethod.MatchString(rest) {
			return true
		}
	}
	return false
}

// noLogNote says how a converted no_log task's secrets reach the host.
func noLogNote(uses map[string]int) string {
	names := make([]string, 0, len(uses))
	for n := range uses {
		names = append(names, "var."+n)
	}
	sort.Strings(names)
	if len(names) == 1 {
		return "From a no_log task: " + names[0] + " reaches the host only through a write-only argument, which state never keeps, and the variable is sensitive, so plans hide it."
	}
	return "From a no_log task: " + joinAnd(names) + " reach the host only through write-only arguments, which state never keeps, and the variables are sensitive, so plans hide them."
}

// ephemeralOK reports whether a sensitive variable can also be ephemeral:
// every use of it in the circuit, comments aside, is a write-only argument.
func (r *role) ephemeralOK(name string, circuit []byte) bool {
	ref := regexp.MustCompile(`\bvar\.` + regexp.QuoteMeta(name) + `\b`)
	n := 0
	for _, line := range strings.Split(string(circuit), "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			n += len(ref.FindAllString(line, -1))
		}
	}
	return n > 0 && n == r.secrets[name]
}

// aggregates are the names whose value holds many variables: a host's,
// by host for the host-keyed ones, its facts, cached set_facts among them,
// and its custom facts (#2220 rescan 27).
var aggregates = map[string]bool{"vars": true, "hostvars": true, "ansible_delegated_vars": true, "ansible_facts": true, "ansible_local": true}

var (
	aggregateRoot = regexp.MustCompile(`\b(?:vars|hostvars|ansible_delegated_vars|ansible_facts|ansible_local)\b`)
	aggregateName = regexp.MustCompile(`^\s*(?:\.\s*([A-Za-z_]\w*)|\[\s*(?:'([^'\\]*)'|"([^"\\]*)")\s*\])`)
	aggregateHost = regexp.MustCompile(`^\s*(?:\.\s*[A-Za-z_]\w*|\[[^\[\]]*\])`)
)

// aggregateRead reports whether the Jinja in p reads an aggregate whole:
// a path from one, as vars, hostvars[h] or ansible_facts, that ends at an
// aggregate, at a key that isn't a literal, or at a method, rather than at
// one literal name, as ansible_facts.os_family and hostvars[h]['x'] do.
// A path through one aggregate to another, as vars.hostvars[h]['x'], is
// followed.
func aggregateRead(p string) bool {
	for _, m := range aggregateRoot.FindAllStringIndex(p, -1) {
		if m[0] > 0 && strings.ContainsRune(`'".`, rune(p[m[0]-1])) {
			continue // a string, or another's field
		}
		name, rest := p[m[0]:m[1]], p[m[1]:]
		for {
			if name == "hostvars" || name == "ansible_delegated_vars" {
				at := aggregateHost.FindStringIndex(rest)
				if at == nil {
					return true // every host's
				}
				rest = rest[at[1]:]
			}
			k := aggregateName.FindStringSubmatchIndex(rest)
			if k == nil {
				return true // the aggregate itself, or a key built at run time
			}
			for i := 2; i < len(k); i += 2 {
				if k[i] >= 0 {
					name = rest[k[i]:k[i+1]]
				}
			}
			rest = rest[k[1]:]
			if !aggregates[name] {
				if strings.HasPrefix(strings.TrimSpace(rest), "(") {
					return true // a method, as vars.items() is
				}
				break
			}
		}
	}
	return false
}

// moduleSignal reports whether a task's module or its arguments are a
// secret signal (#2220, the blunt rule, rescan 39): arguments given as a
// YAML alias, whose anchor the scan reads elsewhere; arguments given whole
// by a template, which can build any argument, as user: "{{ uargs }}" or
// a module's key=value line with Jinja in it does; one of the arguments
// the module's argspec marks no_log, at any depth, whatever its value; or
// a module the converter neither translates nor knows the argspec of.
func moduleSignal(t map[string]*yaml.Node, args map[string]*yaml.Node) bool {
	key := moduleKey(t)
	if key == "" || key == "?" {
		return false
	}
	v := t[key]
	if a := firstNode(t["action"], t["local_action"]); a != nil {
		v = a
		if d := deref(a); d.Kind == yaml.ScalarNode {
			v = &yaml.Node{Kind: yaml.ScalarNode, Value: strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(d.Value), key))}
		}
	}
	if v != nil && v.Kind == yaml.AliasNode || t["args"] != nil && t["args"].Kind == yaml.AliasNode {
		return true
	}
	short := key[strings.LastIndex(key, ".")+1:]
	free := freeForm(key)
	if d := deref(v); d != nil && d.Kind == yaml.ScalarNode {
		trim := strings.TrimSpace(d.Value)
		if !free && (kvJinja(d.Value) || kvOdd(d.Value)) || free && !includeModules[short] && strings.HasPrefix(trim, "{{") && strings.HasSuffix(trim, "}}") && strings.Count(trim, "{{") == 1 {
			return true
		}
	}
	// _raw_params or _variable_params given as a key builds the arguments
	// from what it holds (#2220 rescan 41); only a free-form module's
	// literal line is plain.
	for _, m := range []*yaml.Node{deref(v), deref(t["args"]), deref(mapping(deref(v))["args"])} {
		mm := mapping(m)
		if mm["_variable_params"] != nil {
			return true
		}
		if p := deref(mm["_raw_params"]); p != nil && (!free || p.Kind != yaml.ScalarNode || jinjaIn(p.Value)) {
			return true
		}
	}
	// args: as a string, the task's or an action's, is a key=value line too.
	for _, a := range []*yaml.Node{t["args"], mapping(deref(v))["args"]} {
		if a = deref(a); a != nil && a.Kind == yaml.ScalarNode && (jinjaIn(a.Value) || kvOdd(a.Value)) {
			return true
		}
	}
	// The same on the argument map the forms merge into, so a key=value
	// line's _raw_params= counts too, and an args= in one, which Ansible
	// merges in (#2220 rescan 42).
	maps := argMaps(t, args)
	for _, m := range maps {
		if m["_variable_params"] != nil {
			return true
		}
		if p := deref(m["_raw_params"]); p != nil && (!free || p.Kind != yaml.ScalarNode || jinjaIn(p.Value)) {
			return true
		}
		if a := deref(m["args"]); a != nil && a.Kind == yaml.ScalarNode && m["module"] == nil {
			return true
		}
	}
	hidden, known := moduleNoLogArgs(key)
	if !known {
		// Known by the name as written: a collection's module the table
		// doesn't have isn't the one the converter translates by its last
		// part, but ansible.builtin's and ansible.legacy's are (#2220
		// rescan 40).
		bare, builtin := strings.CutPrefix(key, "ansible.builtin.")
		if !builtin {
			bare, builtin = strings.CutPrefix(key, "ansible.legacy.")
		}
		if strings.Contains(key, ".") && !builtin {
			return true
		}
		// One ansible-core routes to a collection that wasn't installed
		// when the table was made, as junos_config, isn't known either.
		return modules[bare] == nil || routedAway(bare)
	}
	// An args: string's keys, the task's or an action's, which args
	// doesn't split into its map.
	for _, a := range []*yaml.Node{t["args"], mapping(deref(v))["args"]} {
		if a = deref(a); a != nil && a.Kind == yaml.ScalarNode {
			words, _ := splitArgs(a.Value)
			for _, w := range words {
				if k, _, ok := strings.Cut(w, "="); ok && hidden[strings.TrimSpace(k)] {
					return true
				}
			}
		}
	}
	found := false
	var walk func(n *yaml.Node, depth int)
	walk = func(n *yaml.Node, depth int) {
		if n = deref(n); n == nil || found || depth > 64 {
			return
		}
		for i, c := range n.Content {
			if n.Kind == yaml.MappingNode && i%2 == 0 && hidden[c.Value] {
				found = true
			}
			walk(c, depth+1)
		}
	}
	for _, m := range maps {
		for k, a := range m {
			if hidden[k] {
				return true
			}
			walk(a, 0)
			// A module with an option's suboption it hides takes that
			// option as a template, JSON or a key=value line too, which can
			// hold one (#2220 rescan 40).
			if hidden["^"] && k != "_raw" && k != "module" && k != "args" {
				scalarsIn(a, func(s string) {
					s = strings.TrimSpace(s)
					found = found || jinjaIn(s) || strings.HasPrefix(s, "{") || strings.HasPrefix(s, "[") || strings.Contains(s, "=")
				})
			}
		}
	}
	return found
}

// argMaps are a task's arguments in each form they take, the map they
// merge into first: the module's own value, args:, an action's mapping
// and its args. Every check runs on each, so no form a merge overwrites
// can hide a value (#2220 rescan 43).
func argMaps(t, args map[string]*yaml.Node) []map[string]*yaml.Node {
	v := t[moduleKey(t)]
	if a := firstNode(t["action"], t["local_action"]); a != nil {
		v = a
	}
	return []map[string]*yaml.Node{args, mapping(deref(v)), mapping(deref(t["args"])), mapping(deref(mapping(deref(v))["args"]))}
}

// kvOdd reports whether a key=value line has what Ansible's parser reads
// in ways the converter's splitter doesn't follow: a Jinja comment or
// statement, a backslash escape, a space other than a space or a tab, as
// Python's str.isspace has, or a line the splitter refuses (#2220 rescan
// 40).
func kvOdd(line string) bool {
	if strings.Contains(line, "{#") || strings.Contains(line, "{%") || strings.Contains(line, `\`) {
		return true
	}
	if strings.ContainsFunc(line, func(r rune) bool {
		return r != ' ' && r != '\t' && (unicode.IsSpace(r) || r >= 0x1c && r <= 0x1f)
	}) {
		return true
	}
	_, split := splitArgs(line)
	return !split
}

// kvJinja reports whether a module's key=value line has Jinja anywhere
// but in a value: a word with no =, as "{{ uargs }}" is, or a key, can
// build arguments; a value's Jinja only fills that value. A line that
// doesn't split as Ansible's would counts too.
func kvJinja(line string) bool {
	words, split := splitArgs(line)
	if !split {
		return true
	}
	for _, w := range words {
		if k, _, ok := strings.Cut(w, "="); !ok && jinjaIn(w) || ok && jinjaIn(k) {
			return true
		}
	}
	return false
}

// freeForm reports whether the module a task names, resolved as Ansible
// does, takes a line of text: a bare or ansible.legacy name is
// ansible.builtin's; community.routeros.command and the like are not.
func freeForm(key string) bool {
	if bare, ok := strings.CutPrefix(key, "ansible.legacy."); ok {
		key = bare
	}
	short, coll := key, "ansible.builtin"
	if i := strings.LastIndex(key, "."); i >= 0 {
		short, coll = key[i+1:], key[:i]
	}
	switch coll {
	case "ansible.builtin":
		return freeFormModules[short]
	case "ansible.windows":
		return short == "win_command" || short == "win_shell"
	}
	return false
}

// freeFormModules take a line of text, where Jinja is a value's; in any
// other module's line Jinja can build the arguments themselves.
var freeFormModules = map[string]bool{"command": true, "shell": true, "script": true, "raw": true, "win_command": true, "win_shell": true,
	"include": true, "include_vars": true, "include_tasks": true, "include_role": true, "import_tasks": true, "import_role": true,
	"import_playbook": true, "add_host": true, "group_by": true, "set_fact": true, "meta": true}

// includeModules name a file in their line, which the scan resolves, or
// withholds every name for one it can't.
var includeModules = map[string]bool{"include": true, "include_vars": true, "include_tasks": true, "include_role": true,
	"import_tasks": true, "import_role": true, "import_playbook": true}

// envName is a plain environment variable's name. Ansible's shell plugin
// writes any other unquoted, so ' NAME' or 'A=1 NAME' sets NAME too
// (#2220 rescan 43).
var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// envSignal reports whether an environment: sets a variable a no_log
// argument falls back to, which no name gives away, as
// GCP_SERVICE_ACCOUNT_CONTENTS (#2220 rescan 41); or is anything but a
// plain mapping, whose names the scan can't read.
func envSignal(env *yaml.Node) bool {
	if env = deref(env); env == nil {
		return false
	}
	if env.Kind != yaml.MappingNode {
		return true
	}
	for _, kv := range pairs(env) {
		// Windows reads its environment's names in any case.
		if noLogEnvs()[strings.ToUpper(kv[0].Value)] || !envName.MatchString(kv[0].Value) {
			return true
		}
	}
	return false
}

// cmdSecret finds a password in a command line's places hideSecretArgs
// doesn't read, a quote before a flag or not (#2220 rescans 43 and 44):
// curl's -u, --user or a combined -su with user:password, or attached as
// -uadmin:x, quoted or not; mysql's -pPASSWORD, quoted or not; -p with
// a space after a login, as docker, podman and helm take it, or for
// mongo, useradd, usermod, mysql and mariadb; sshpass's -p; a .netrc
// line's password; a quoted flag named like a secret before its value;
// curl's --proxy-user or -U with user:password; a secret flag whose
// value starts with -, as --password -x (#2220 rescan 45); a --pas… or
// --pw… flag; and curl's -u or --user given by Jinja, which can hold a
// password (#2220 rescan 46).
var cmdSecret = regexp.MustCompile(`(?:^|[\s'"])(?:-[A-Za-z]*u['"]?\s*['"]?[^\s'":]*['"]?:['"]?[^\s'"]|--user[\s=]+['"]?[^\s'":]*['"]?:['"]?[^\s'"]|-p(?:['"][^'"\s]|[^\s'"]))` +
	`|\b(?:login|mongo\w*|useradd|usermod|mysql\w*|mariadb\w*)\b.*?\s['"]?-p['"]?\s+\S|\bsshpass\s+(?:-\S+\s+)*-p\s*\S|\blogin\s+\S+\s+password\s+\S` +
	`|['"]-{1,2}[A-Za-z_-]*(?:pass|token|secret|key)[A-Za-z_-]*['"][\s=]+\S` +
	`|(?:^|\s)(?:--proxy-user|-U)[\s=]*['"]?[^\s'":]*['"]?:\S` +
	`|(?:^|\s)--?[A-Za-z_-]*(?:pass|token|secret)[A-Za-z_-]*[\s=]+-\S` +
	`|(?:^|\s)--(?:pas|pw)[A-Za-z]*[\s=]+\S` +
	`|(?:^|\s)(?:-[A-Za-z]*u|--user|-U|--proxy-user)[\s=]*['"]?\{[{%]`)

// bareUserinfo is user:password@host without a scheme: the user may be
// DOMAIN/user or DOMAIN\user, as Impacket's tools take it, and the host
// anything, {{ dbhost }}, $DB_HOST or $(hostname) too (#2220 rescan 47).
// The user may hold an @, as me@corp.com:pw@host's does: the host
// follows the last @ (#2220 rescan 48).
var bareUserinfo = regexp.MustCompile(`(?:^|[\s'"=])([^\s:'"=]+):([^\s'"]+)@[^\s'"@]`)

// urlSecret reports whether s has a URL with a secret in its query or
// fragment, or a password, or anything Jinja builds, in its user information, as https://u:{{ pw }}@h/ or CIFS's
// //u:x@h/ do: a secret's place wherever it's written (#2220 rescan 43).
func urlSecret(s string) bool {
	// A query or fragment that names a secret, or a signed URL's signature,
	// as convert.SecretURL reads one, in any word that's a URL.
	if convert.CommandURLSecret(s) {
		return true
	}
	// Any user information, a token alone too, as https://TOKEN@h/ has
	// (#2220 rescan 45), and user:password@host with no scheme, as an ssh
	// target or a delegate_to can be written (#2220 rescan 46).
	if urlUserinfo.MatchString(s) {
		return true
	}
	for _, ix := range bareUserinfo.FindAllStringSubmatchIndex(s, -1) {
		user, pw := s[ix[2]:ix[3]], s[ix[4]:ix[5]]
		// A URL with an @ in its path, http://h/x@y, isn't one: a URL's
		// user information is urlUserinfo's. Its query can still hold
		// one, ?u=a:x@z, so the rest is read again.
		if strings.HasPrefix(pw, "//") {
			if urlSecret(s[ix[4]+2:]) {
				return true
			}
			continue
		}
		// A certificate's subject alternative name, email:a@b, isn't one.
		switch strings.ToLower(user) {
		case "email", "dns", "ip", "uri", "rid", "dirname", "othername", "mailto":
		default:
			return true
		}
	}
	return false
}

// leakedLiteral is why a module's steps can't be written: secretGate on
// the task's steps, by its module, map and arguments.
func leakedLiteral(module string, t, args map[string]*yaml.Node, steps []step) string {
	var attrs [][]attr
	var notes []string
	for _, s := range steps {
		attrs = append(attrs, s.attrs)
		for _, b := range s.blocks {
			attrs = append(attrs, b.attrs)
		}
		notes = append(notes, s.notes...)
	}
	return secretGate(module, t, args, attrs, notes)
}

// secretGate is the one check every step, handler and probe passes
// before it's written (#2220 rescan 44). It's why the task can't be
// written, or "":
//
//   - An argument the module's own argspec hides (no_log), or
//     win_copy's content, has any text outside Jinja, a literal however
//     short, or reads the loop's item where the loop lists a literal:
//     the task stays for review before any step is built from it.
//   - A command's line or argv, read as Ansible splits it, before any
//     quoting, or any text a step would write, holds a URL's password,
//     a password flag's value hideSecretArgs hides, or one of cmdSecret's.
func secretGate(module string, t, args map[string]*yaml.Node, attrs [][]attr, notes []string) string {
	if why := argsTrip(module, t, args); why != "" {
		return why
	}
	var texts, raws []string
	for _, a := range attrs {
		for _, x := range a {
			if x.raw != "" {
				raws = append(raws, x.raw)
			}
			if x.val == cty.NilVal {
				continue
			}
			texts = append(texts, ctyTexts(x.val)...)
		}
	}
	if why := textGate(texts); why != "" {
		return why
	}
	// A note, the converter's own text with the task's words in it, and
	// an expression the converter writes are read as a step's text, but
	// for convert.LooksSecret, which reads prose and HCL, as
	// "password_on_create = true" or "pw = var.pw", as a secret's.
	return textCheck(append(raws, notes...), false)
}

// ctyTexts are every string in v, and each list of strings in it joined
// with spaces, as a command's words are (#2220 rescan 45).
func ctyTexts(v cty.Value) []string {
	var out []string
	_ = cty.Walk(v, func(_ cty.Path, v cty.Value) (bool, error) {
		if !v.IsKnown() || v.IsNull() {
			return true, nil
		}
		if v.Type() == cty.String {
			out = append(out, v.AsString())
		}
		if t := v.Type(); t.IsListType() || t.IsTupleType() || t.IsSetType() {
			var words []string
			for it := v.ElementIterator(); it.Next(); {
				if _, e := it.Element(); e.IsKnown() && !e.IsNull() && e.Type() == cty.String {
					words = append(words, e.AsString())
				}
			}
			if len(words) > 1 {
				out = append(out, strings.Join(words, " "))
			}
		}
		return true, nil
	})
	return out
}

// argsTrip is secretGate's check on a task's arguments, run before any
// other reason is given and in the scan for signals, so a trip both
// withholds every value and keeps the task's text out of its echo
// (#2220 rescan 45). Its reason names the argument, never its value.
func argsTrip(module string, t, args map[string]*yaml.Node) string {
	if module == "" || module == "?" {
		return ""
	}
	hidden := moduleOwnNoLogArgs(module)
	if strings.HasSuffix(module, "win_copy") {
		// win_copy's argspec doesn't mark content no_log, as copy's does,
		// but it's the same file's text (#2220 rescan 43).
		hidden = maps.Clone(hidden)
		if hidden == nil {
			hidden = map[string]bool{}
		}
		hidden["content"] = true
	}
	forms := []map[string]*yaml.Node{args}
	if t != nil {
		forms = argMaps(t, args)
	}
	loopVar := firstOf(scalar(mapping(t["loop_control"])["loop_var"]), "item")
	itemRef := regexp.MustCompile(`\b(?:` + regexp.QuoteMeta(loopVar) + `|ansible_loop)\b`)
	literalLoop := false
	for k, v := range t {
		if (k == "loop" || strings.HasPrefix(k, "with_")) && !literalLoop {
			literalLoop = memoBool("literal", v, func() bool {
				lit := false
				scalarsIn(v, func(s string) {
					lit = lit || strings.TrimSpace(jinjaReplace(s, func(string) string { return "" })) != ""
				})
				return lit
			})
		}
	}
	for _, m := range forms {
		for k, v := range m {
			if hidden[k] {
				if literalIn(v) {
					return "gives " + k + " a literal value, which the module's argspec hides (no_log) or which is a file's whole text, and a step would write it into the plan and state; pass it to a write-only argument from a sensitive variable"
				}
				loopRead := false
				scalarsIn(v, func(s string) { loopRead = loopRead || itemRef.MatchString(s) })
				if literalLoop && loopRead {
					return "gives " + k + " a loop item the loop lists as a literal, which the module's argspec hides (no_log), and a step would write it into the plan and state; pass it to a write-only argument from a sensitive variable"
				}
			}
			// A container's or a pod's environment, as docker_container's
			// env is: a secret-named variable in it is one.
			if k == "env" || k == "environment" || k == "env_vars" {
				for _, kv := range pairs(deref(v)) {
					if secretArgName(kv[0].Value) {
						return "gives " + k + " a variable named like a secret, " + kv[0].Value + ", which a step would write into the plan and state; pass it from a sensitive variable"
					}
				}
			}
			if k == "_raw" {
				continue // the free form, read below with the rest
			}
			if why := nodeGate(v); why != "" {
				return strings.Replace(why, "has ", "has, in "+k+", ", 1)
			}
		}
	}
	// Every other key of the task too: its loop, when, become_user,
	// delegate_to, vars and environment, any of which a step writes or
	// an echo quotes (#2220 rescan 46).
	key := moduleKey(t)
	for k, v := range t {
		switch k {
		case "name", "block", "rescue", "always", "args", "action", "local_action", key:
			continue
		}
		if why := nodeGate(v); why != "" {
			return strings.Replace(why, "has ", "has, in "+k+", ", 1)
		}
	}
	texts := commandTexts(args)
	if short := key[strings.LastIndex(key, ".")+1:]; joinsLines[short] {
		for _, x := range commandTexts(args) {
			texts = append(texts, strings.ReplaceAll(x, "\n", " "))
		}
	}
	return textGate(texts)
}

// literalIn reports whether n holds text outside Jinja: a literal however
// short, or Jinja that renders as literal text, as {% raw %}, an !unsafe
// value and a #jinja2: delimiter override do (#2220 rescan 45).
func literalIn(n *yaml.Node) bool {
	found := false
	seen := map[*yaml.Node]bool{}
	var walk func(n *yaml.Node, depth int)
	walk = func(n *yaml.Node, depth int) {
		if n = deref(n); n == nil || found || depth > 64 || seen[n] {
			return
		}
		seen[n] = true
		if n.Kind == yaml.ScalarNode {
			s := n.Value
			found = strings.Contains(n.Tag, "unsafe") || strings.Contains(s, "{% raw") || strings.Contains(s, "{%raw") || strings.Contains(s, "#jinja2:") ||
				strings.TrimSpace(jinjaReplace(s, func(string) string { return "" })) != ""
			return
		}
		for _, c := range n.Content {
			walk(c, depth+1)
		}
	}
	walk(n, 0)
	return found
}

// nodeTexts are every scalar under n, and each sequence of scalars in it
// joined with spaces, as a command's words are (#2220 rescan 45).
func nodeTexts(n *yaml.Node) []string {
	var out []string
	seen := map[*yaml.Node]bool{}
	var walk func(n *yaml.Node, depth int)
	walk = func(n *yaml.Node, depth int) {
		if n = deref(n); n == nil || depth > 64 || seen[n] {
			return
		}
		seen[n] = true
		switch n.Kind {
		case yaml.ScalarNode:
			out = append(out, n.Value)
		case yaml.SequenceNode:
			var words []string
			for _, c := range n.Content {
				if c = deref(c); c != nil && c.Kind == yaml.ScalarNode {
					words = append(words, c.Value)
				}
			}
			if len(words) > 1 {
				out = append(out, strings.Join(words, " "))
			}
		}
		for _, c := range n.Content {
			walk(c, depth+1)
		}
	}
	walk(n, 0)
	return out
}

// textGate is secretGate's check on text a step would write. Each text
// is read as written, as a shell splits its words, quotes and
// backslashes taken out, and with \n, \r and \t escapes decoded, as
// printf reads them.
func textGate(texts []string) string { return textCheck(texts, true) }

// textCheck is textGate, with convert.LooksSecret or not.
func textCheck(texts []string, looks bool) string {
	// Read once: plays that alias one task list read it again and again
	// (#2220 rescan 54's D5).
	key := strings.Join(texts, "\x00")
	if len(key) > maxGateKey {
		// A long text is kept by its hash, so the memo stays small.
		sum := sha256.Sum256([]byte(key))
		key = "h" + string(sum[:])
	}
	if looks {
		key = "1" + key
	}
	gateMu.Lock()
	why, ok := gateMemo[key]
	gateMu.Unlock()
	if ok {
		return why
	}
	why = textCheckOnce(texts, looks)
	gateMu.Lock()
	if len(gateMemo) >= maxGateMemo {
		clear(gateMemo)
	}
	gateMemo[key] = why
	gateMu.Unlock()
	return why
}

var (
	gateMu   sync.Mutex
	gateMemo = map[string]string{}
)

// maxGateMemo is the most verdicts textCheck keeps, and maxGateKey the
// longest text it keeps one for.
const (
	maxGateMemo = 1 << 16
	maxGateKey  = 4096
)

func textCheckOnce(texts []string, looks bool) string {
	var all []string
	for _, text := range texts {
		// Each text as written and with each Jinja span one word, with no
		// space, slash or quote, so its shape can't hide what's around it,
		// as admin:{{ x }}@h or login {{ u }} password {{ p }} (#2220
		// rescan 48); and each of those read every way below (rescan 49).
		// A raw block's text the converter can't tell from Jinja's.
		if rawBlock.MatchString(text) {
			return "has a Jinja raw block, whose text the converter can't read, which could hold a secret; a step would write it into the plan and state, so write it without one"
		}
		bases := []string{text}
		// A span that's only a string literal, as {{ ':' }}, is its text
		// (#2220 rescan 50).
		if l := jinjaLiteralWord(text); l != text {
			bases = append(bases, l)
		}
		// And with its comments taken out, as -{# x #}p reads -p.
		if c := jinjaReplace(text, func(span string) string {
			if strings.HasPrefix(span, "{#") {
				return ""
			}
			return span
		}); c != text {
			bases = append(bases, c, jinjaLiteralWord(c))
		}
		if j := jinjaOneWord(text); j != text {
			// A }} or %} left over is a span the converter can't read.
			if strings.Contains(j, "}}") || strings.Contains(j, "%}") {
				return "has Jinja the converter can't read, which could hold a secret; a step would write it into the plan and state, so pass it from a sensitive variable where the module takes one"
			}
			bases = append(bases, j)
		}
		for _, t := range bases {
			sw := shellWords(t)
			if strings.ContainsRune(sw, '\ufffe') {
				return "has an argument written with an escape the converter can't read, which could hold a secret; a step would write it into the plan and state, so write it out plainly"
			}
			// As a shell splits it, with printf's escapes decoded, its
			// backslashes taken out, and every quote taken out, as
			// admin:"x"@h is read past its quotes (#2220 rescan 48).
			all = append(all, t, sw, escapes.Replace(t), strings.ReplaceAll(t, `\`, ""), unquoted.Replace(t))
		}
	}
	seen := make(map[string]bool, len(all))
	for _, text := range all {
		if seen[text] {
			continue // the same view twice reads the same
		}
		seen[text] = true
		if urlSecret(text) {
			return "has a password or a token in a URL, which " + looksSecret + "; a step would write it into the plan and state, so pass it from a sensitive variable where the module takes one"
		}
		if hideSecretArgs(text) != text || cmdSecret.MatchString(text) || looks && convert.LooksSecret(text) {
			return "has an argument that " + looksSecret + ", such as a password flag; a step would write it into the plan and state, so pass it to a write-only argument from a sensitive variable"
		}
	}
	return ""
}

var unquoted = strings.NewReplacer(`"`, "", `'`, "", "`", "")

var escapes = strings.NewReplacer(`\n`, "\n", `\r`, "\r", `\t`, "\t")

// shellWords is line as a shell splits it into words, quotes and
// backslashes taken out, each word's own spaces kept as no-break spaces,
// so a regexp reads a quoted user name with a space as one word, and the
// words joined with spaces (#2220 rescan 45).
func shellWords(line string) string {
	var b strings.Builder
	var quote rune
	for i := 0; i < len(line); {
		r, n := utf8.DecodeRuneInString(line[i:])
		i += n
		switch {
		case quote == '\'':
			if r == '\'' {
				quote = 0
			} else {
				b.WriteRune(inWord(r))
			}
		case quote == '$':
			// $'…', ANSI-C quoting: its escapes decoded (#2220 rescan 46).
			switch {
			case r == '\'':
				quote = 0
			case r == '\\' && i < len(line):
				d, m := ansiEscape(line[i:])
				i += m
				for _, x := range d {
					b.WriteRune(inWord(x))
				}
			default:
				b.WriteRune(inWord(r))
			}
		case quote == '"':
			switch {
			case r == '"':
				quote = 0
			case r == '\\' && strings.HasPrefix(line[i:], "\n"):
				i++ // a line continuation, which the shell deletes
			case r == '\\' && i < len(line):
				r2, n2 := utf8.DecodeRuneInString(line[i:])
				i += n2
				b.WriteRune(inWord(r2))
			default:
				b.WriteRune(inWord(r))
			}
		case r == '$' && strings.HasPrefix(line[i:], "'"):
			quote = '$'
			i++
		case r == '\'' || r == '"':
			quote = r
		case r == '\\' && strings.HasPrefix(line[i:], "\n"):
			i++ // a line continuation, which the shell deletes
		case r == '\\' && i < len(line):
			r2, n2 := utf8.DecodeRuneInString(line[i:])
			i += n2
			b.WriteRune(inWord(r2))
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// ansiEscape decodes one escape of $'…' at the start of s, after its
// backslash: \xNN, \x{N…}, \uNNNN, \UNNNNNNNN, \NNN, \n, \t, \r and the
// characters that stand for themselves; any other is U+FFFE.
// It returns the text and how many bytes it read.
func ansiEscape(s string) (string, int) {
	hex := func(from, n int) (string, int, bool) {
		j := from
		for j < len(s) && j < from+n && strings.ContainsRune("0123456789abcdefABCDEF", rune(s[j])) {
			j++
		}
		v, err := strconv.ParseUint(s[from:j], 16, 32)
		if err != nil || j == from {
			return "", 0, false
		}
		if v > unicode.MaxRune {
			return "\ufffe", j, true // no character: one the converter can't read
		}
		return string(rune(v)), j, true
	}
	switch {
	case s == "":
		return "", 0
	case strings.HasPrefix(s, "x{"):
		if end := strings.IndexByte(s, '}'); end > 2 {
			if v, err := strconv.ParseUint(s[2:end], 16, 64); err == nil {
				return string(rune(v & 0xff)), end + 1 // a byte, as bash takes it
			}
		}
		return "\ufffe", 1
	case s[0] == 'x' || s[0] == 'u' || s[0] == 'U':
		n := map[byte]int{'x': 2, 'u': 4, 'U': 8}[s[0]]
		if d, j, ok := hex(1, n); ok {
			return d, j
		}
		return "\ufffe", 1
	case s[0] >= '0' && s[0] <= '7':
		j := 0
		for j < len(s) && j < 3 && s[j] >= '0' && s[j] <= '7' {
			j++
		}
		v, _ := strconv.ParseUint(s[:j], 8, 16)
		return string(rune(v & 0xff)), j // a byte, as bash takes \472 as :
	}
	switch s[0] {
	case 'n':
		return "\n", 1
	case 't':
		return "\t", 1
	case 'r':
		return "\r", 1
	case 'a', 'b', 'e', 'E', 'f', 'v', '\\', '\'', '"', '?':
		return s[:1], 1
	}
	// An escape the decoder doesn't know: U+FFFE, a noncharacter no text
	// holds, which textGate trips on, as it can't read the word (#2220
	// rescan 47).
	return "\ufffe", 1
}

// inWord is a rune inside a quoted word: a space is a no-break space.
func inWord(r rune) rune {
	if unicode.IsSpace(r) {
		return '\u00a0'
	}
	return r
}

// commandTexts are a command's line as Ansible reads it, before the
// converter quotes any word: its free form, cmd and argv joined with
// spaces (#2220 rescan 44).
func commandTexts(args map[string]*yaml.Node) []string {
	var out []string
	for _, k := range []string{"_raw", "_raw_params", "cmd", "command"} {
		if v := deref(args[k]); v != nil && v.Kind == yaml.ScalarNode {
			out = append(out, v.Value)
		}
	}
	var words []string
	for _, w := range seq(args["argv"]) {
		words = append(words, scalar(w))
	}
	if len(words) > 0 {
		out = append(out, strings.Join(words, " "))
	}
	return out
}

// secretScalars reports whether any scalar under v looks like a secret,
// to the gate's tests; a list or a map's word is kept, as tasks that
// alias one loop ask again (#2220 rescan 57, D9).
func secretScalars(v *yaml.Node) bool {
	v = deref(v)
	if v == nil {
		return false
	}
	big := v.Kind == yaml.SequenceNode || v.Kind == yaml.MappingNode
	if big {
		secretMu.Lock()
		r, ok := secretMemo[v]
		secretMu.Unlock()
		if ok {
			return r
		}
	}
	r := false
	scalarsIn(v, func(s string) {
		if !r && (hideSecretArgs(s) != s || convert.LooksSecret(s) || urlSecret(s) || cmdSecret.MatchString(s)) {
			r = true
		}
	})
	if big {
		secretMu.Lock()
		if len(secretMemo) > 1<<14 {
			secretMemo = map[*yaml.Node]bool{}
		}
		secretMemo[v] = r
		secretMu.Unlock()
	}
	return r
}

var (
	secretMu   sync.Mutex
	secretMemo = map[*yaml.Node]bool{}
)

// nodeGate is textGate of nodeTexts(v); a big list or map's word is kept,
// as tasks that alias one loop ask again (#2220 rescan 57, D9).
func nodeGate(v *yaml.Node) string {
	n := deref(v)
	if n == nil || n.Kind == yaml.ScalarNode || len(n.Content) <= 64 {
		return textGate(nodeTexts(v))
	}
	gateNodeMu.Lock()
	r, ok := gateNodeMemo[n]
	gateNodeMu.Unlock()
	if ok {
		return r
	}
	r = textGate(nodeTexts(v))
	gateNodeMu.Lock()
	if len(gateNodeMemo) > 1<<12 {
		gateNodeMemo = map[*yaml.Node]string{}
	}
	gateNodeMemo[n] = r
	gateNodeMu.Unlock()
	return r
}

var (
	gateNodeMu   sync.Mutex
	gateNodeMemo = map[*yaml.Node]string{}
)

// dropMemos lets go of the memos keyed by a conversion's YAML nodes.
func dropMemos() {
	namesMu.Lock()
	namesMemo = map[namesKey][]string{}
	namesMu.Unlock()
	gateNodeMu.Lock()
	gateNodeMemo = map[*yaml.Node]string{}
	gateNodeMu.Unlock()
	secretMu.Lock()
	secretMemo = map[*yaml.Node]bool{}
	secretMu.Unlock()
	boolMu.Lock()
	boolMemo = map[boolKey]bool{}
	boolMu.Unlock()
	loopMu.Lock()
	loopMemo = map[itemsKey]itemsRead{}
	loopMu.Unlock()
}

// memoBool is compute's word on v, kept for a big list or map by kind,
// as tasks that alias one loop ask again (#2220 rescan 57, D9).
func memoBool(kind string, v *yaml.Node, compute func() bool) bool {
	n := deref(v)
	if n == nil || n.Kind == yaml.ScalarNode || len(n.Content) <= 64 {
		return compute()
	}
	key := boolKey{n, kind}
	boolMu.Lock()
	r, ok := boolMemo[key]
	boolMu.Unlock()
	if ok {
		return r
	}
	r = compute()
	boolMu.Lock()
	if len(boolMemo) > 1<<12 {
		boolMemo = map[boolKey]bool{}
	}
	boolMemo[key] = r
	boolMu.Unlock()
	return r
}

// boolKey is memoBool's key.
type boolKey struct {
	n    *yaml.Node
	kind string
}

var (
	boolMu   sync.Mutex
	boolMemo = map[boolKey]bool{}
)

// memoNames is the names f gets from compute for v, kept for a big list
// or map by kind, then given to f.
func memoNames(kind string, v *yaml.Node, compute func(func(string)), f func(string)) {
	n := deref(v)
	if n == nil || n.Kind == yaml.ScalarNode || len(n.Content) <= 64 {
		compute(f)
		return
	}
	key := namesKey{n, kind, false}
	namesMu.Lock()
	names, ok := namesMemo[key]
	namesMu.Unlock()
	if !ok {
		names = []string{}
		compute(func(x string) { names = append(names, x) })
		slices.Sort(names)
		names = slices.Compact(names)
		namesMu.Lock()
		if len(namesMemo) > 1<<12 {
			namesMemo = map[namesKey][]string{}
		}
		namesMemo[key] = names
		namesMu.Unlock()
	}
	for _, x := range names {
		f(x)
	}
}
