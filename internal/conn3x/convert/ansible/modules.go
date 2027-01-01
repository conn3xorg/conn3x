// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"gopkg.in/yaml.v3"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"github.com/opentofu/opentofu/internal/conn3x/modules/container"
	"github.com/opentofu/opentofu/internal/conn3x/modules/edit"
	"github.com/opentofu/opentofu/internal/conn3x/modules/fetch"
	"github.com/opentofu/opentofu/internal/conn3x/modules/firewall"
	"github.com/opentofu/opentofu/internal/conn3x/modules/fsobj"
	"github.com/opentofu/opentofu/internal/conn3x/modules/kmod"
	"github.com/opentofu/opentofu/internal/conn3x/modules/mysql"
	"github.com/opentofu/opentofu/internal/conn3x/modules/pack"
	"github.com/opentofu/opentofu/internal/conn3x/modules/pam"
	"github.com/opentofu/opentofu/internal/conn3x/modules/patch"
	"github.com/opentofu/opentofu/internal/conn3x/modules/pkg"
	"github.com/opentofu/opentofu/internal/conn3x/modules/repo"
	"github.com/opentofu/opentofu/internal/conn3x/modules/storage"
	"github.com/opentofu/opentofu/internal/conn3x/modules/sudoers"
	"github.com/opentofu/opentofu/internal/conn3x/modules/supervisor"
	"github.com/opentofu/opentofu/internal/conn3x/modules/system"

	gossh "golang.org/x/crypto/ssh"
)

const hclsyntaxIdent = hclsyntax.TokenIdent

// step is one Conn3x step a task becomes.
type step struct {
	module string
	attrs  []attr
	notes  []string
	suffix string // tells apart several steps from one task
	blocks []stepBlock
}

// has reports whether the step sets any of keys.
func (s step) has(keys ...string) bool {
	for _, a := range s.attrs {
		if slices.Contains(keys, a.key) {
			return true
		}
	}
	return false
}

// stepBlock is a block inside a step's module, such as a rule's entry.
type stepBlock struct {
	name  string
	attrs []attr
}

type attr struct {
	key string
	val cty.Value
	raw string // an expression, when set
}

// input reads a task's arguments, remembering which it used so that any it
// didn't stop the conversion.
type input struct {
	mod      string
	modDir   string // the playbook's directory from the output's, for an imported playbook's files
	role     *role  // set while converting a role
	args     map[string]*yaml.Node
	vars     map[string]string
	dir      string
	root     *os.Root // what dir's files are looked at through; nil opens rootDir, or dir
	rootDir  string
	looks    *lookMemo                      // the converter's looks(); nil for one of local's own
	read     func(p string) ([]byte, error) // the converter's source
	spent    *spend                         // the run's budget, nil for none
	work     *int                           // set for a loop item's check: its task's bytes so far
	used     map[string]bool
	problem  string
	loop     bool   // the task loops, so {{ item }} means the current item
	runAs    string // an expression for the user Ansible runs a task as; empty when the play leaves it open
	itemUsed bool
	family   string // the one OS family the task runs on, as Ansible names it, such as RedHat; "" for more
	// factsLater is set when a later task or handler in the play reads facts.
	factsLater bool
	// commaFree lists role defaults used as package names: Ansible splits a
	// name at commas into several packages, so the variable can't hold one.
	commaFree []string
	// pathRules are what each role default used in a path must hold to, so
	// the path is absolute as Ansible's would be: "abs" when it starts the
	// path, "noslash" when it ends a copy or template's dest, where Ansible
	// reads a trailing / as a directory to write into.
	pathRules map[string][]string
	// words is set while a command task's free-form line renders: a role
	// default can stay a variable there, and commandWordsLine then checks
	// it and gives it the rules Ansible's split needs; see cmdRules.
	words bool
	// stateRules are role defaults a step's state follows, by the values
	// a validation keeps them to; see stateDefault.
	stateRules map[string][]string
	// tmplSrc is a role default a template's src is the whole of, by the
	// converted file its own value names; see templateModule.
	tmplSrc map[string]string
	// tmplLists and tmplWhens are the list defaults and conditions a
	// template reads, for the role to carry only if the task converts.
	tmplLists, tmplWhens []string
	// tmplMaps are the fields its loops read from each list of maps, and
	// tmplEnds the text defaults it prints last; see tmplPad.
	tmplMaps map[string]map[string]*string
	tmplEnds []string
	// tmplSeps are the text defaults it indents, which can't hold a line
	// separator other than \n; see tmplIndent.
	tmplSeps []string
	// tmplFacts are the defaults built from host facts it prints, and
	// tmplTypes the types of the list fields its nested loops walk, by
	// list of maps and field.
	tmplFacts []string
	tmplTypes map[string]map[string]string
	// tmplManaged is set when it prints ansible_managed, as its default.
	tmplManaged bool
	// famNames are the names vars holds a vars file's value for, in a
	// conversion per family.
	famNames map[string]bool
	// out holds files a role's task adds to the circuit, kept only if the
	// task converts.
	out map[string][]byte
	// wait is set for a uri task that retries until a status answers.
	wait *uriWait
	// triggers are revisions a command's triggers follow, for a when on
	// R is changed; see applyTimeWhen. gated is set when the step has
	// only_if, which says when a command without a guard should run.
	triggers string
	gated    bool
	// retypedVars are the converter's, for checkFreeText.
	retypedVars map[string]string
	// jsonEdits are a copy's json_patch chain on the slurp before it, or
	// jsonWhy why that chain can't convert.
	jsonEdits []jsonEdit
	jsonWhy   string
	// csrs are the play's openssl_csr tasks, by the path each writes.
	csrs map[string]map[string]*yaml.Node
	// keyFrom is the key an apt_key task before this apt_repository imports.
	keyFrom string
	// winFormat is the win_format task that folds into this win_partition.
	winFormat map[string]*yaml.Node
	// capTasks is how many capabilities tasks in the play set this path.
	capTasks int
	// cronTasks is how many cron tasks in the play write this cron_file.
	cronTasks int
	// env is a command or shell task's environment mapping, if it has one.
	env *yaml.Node
	// itemVar names the role default a loop runs over, whose items the
	// caller sets, so item is held to what a default is held to.
	itemVar string
	// itemMaps are the items of a loop over maps written in the task,
	// whose fields can be read anywhere: each item is checked by itself.
	itemMaps []map[string]string
	// itemFields are the fields read from items that are maps, as
	// item.name: nil for a bare read, which needs the field, or the
	// default a | default('x') gives it.
	itemFields map[string]*string
	// factLocals are the locals, name = HCL, of the facts the step reads.
	factLocals []string
	// passThrough is set for a module run by -host-modules, which gets
	// every argument as it is, so a role default can stay a variable.
	passThrough bool
}

// verbatim lists, by module, the arguments Conn3x uses exactly as Ansible
// does whatever their value. Only there can a role default stay a variable
// for the caller to set; anywhere else the converter proves something about
// the value first, such as that a path is no glob, and can't for one it
// doesn't know.
var verbatim = map[string][]string{
	"copy":            {"content", "owner", "group"},
	"command":         {"become_user"},
	"pip":             {"become_user"},
	"gem":             {"become_user"},
	"git":             {"become_user"},
	"npm":             {"become_user"},
	"shell":           {"become_user"},
	"template":        {"owner", "group"},
	"file":            {"owner", "group"},
	"lineinfile":      {"line"},
	"blockinfile":     {"block", "content"},
	"package":         {"name", "pkg"},
	"dnf":             {"name", "pkg"},
	"dnf5":            {"name", "pkg"},
	"yum":             {"name", "pkg"},
	"apt":             {"name", "pkg"},
	"apk":             {"name"},
	"zypper":          {"name", "pkg"},
	"pacman":          {"name", "pkg"},
	"service":         {"name"},
	"systemd":         {"name"},
	"systemd_service": {"name"},
	"user":            {"name", "shell"},
	"group":           {"name"},
}

// pathArgs lists, by module, the arguments that are a path on the host.
// A role default can go in one when the path is absolute whatever the
// caller sets, which a validation on the variable makes sure of.
var pathArgs = map[string][]string{
	"copy":        {"dest"},
	"template":    {"dest"},
	"file":        {"path", "dest", "name"},
	"lineinfile":  {"path", "dest", "name"},
	"blockinfile": {"path", "dest", "name"},
	"stat":        {"path", "dest", "name"},
}

// homePathArgs lists the arguments that, in any module, are a path Ansible
// runs through expanduser on the host, so ~ is the home of whoever the task
// runs as. Conn3x paths are absolute, and the converter can't tell whose
// home that is. known_hosts reads its own ~/.ssh/known_hosts. src is one
// only where srcOnHost says so.
var homePathArgs = []string{"path", "dest", "creates", "removes", "chdir"}

// underHome reports whether key's value v is a path under ~ on the host.
func (in *input) underHome(key, v string) bool {
	if !strings.HasPrefix(v, "~") || in.mod == "known_hosts" {
		return false
	}
	if key == "src" {
		return in.srcOnHost()
	}
	return slices.Contains(homePathArgs, key) || slices.Contains(pathArgs[in.mod], key)
}

// srcOnHost reports whether src is a path on the host: a link's target, or
// a file copied or unpacked with remote_src. Elsewhere src is on the
// controller, where ~ is the home of whoever runs the converter, and the
// converter looks for it beside the playbook or in files/.
func (in *input) srcOnHost() bool {
	switch in.mod {
	case "file":
		state := scalar(in.args["state"])
		return state == "link" || state == "hard"
	case "copy", "unarchive", "win_copy":
		return truthy(scalar(in.args["remote_src"]))
	}
	return false
}

// pathRef checks a role default name at match i of refs in a path argument
// s, and records what the variable must hold to. "" when it can go there,
// or why not.
func (in *input) pathRef(s string, refs [][]int, i int, name string, values []string) string {
	var rules []string
	if refs[i][0] == 0 {
		rules = append(rules, "abs")
	} else if !in.filledAbs(s[:refs[i][0]]) {
		return "isn't an absolute path"
	}
	if refs[i][1] == len(s) && (in.mod == "copy" || in.mod == "template") {
		rules = append(rules, "noslash")
	}
	// Each is a type='path' argument, which Ansible runs through
	// expandvars on the host (module_utils/common/validation.py,
	// check_type_path); Conn3x writes the value as it is.
	rules = append(rules, "novars", "nonul")
	for _, v := range values {
		if !pathOK(v, rules) {
			if in.problem != "" {
				// fail keeps only the first reason, and quoting the whole
				// path for each reference was quadratic in them (#2402).
				return "fails too"
			}
			return fmt.Sprintf("would be %q with the role's own value of %q, which Conn3x and Ansible read differently", s, name)
		}
	}
	if in.pathRules == nil {
		in.pathRules = map[string][]string{}
	}
	in.pathRules[name] = append(in.pathRules[name], rules...)
	return ""
}

// jinjaAt is jinja anchored at the start of the text.
var jinjaAt = regexp.MustCompile(`^` + jinja.String())

// filledAbs reports whether prefix, the text before a reference, starts with
// "/" once the variables already known are filled in, such as a family's
// server root. It reads only as far as the first character: filling in the
// whole prefix for each reference was quadratic in the path (#2399).
func (in *input) filledAbs(prefix string) bool {
	for prefix != "" {
		m := jinjaAt.FindStringSubmatchIndex(prefix)
		if m == nil {
			return prefix[0] == '/'
		}
		v, ok := in.vars[prefix[m[2]:m[3]]]
		switch {
		case !ok:
			return false // the reference stays, and starts with {{
		case v != "":
			return v[0] == '/'
		}
		prefix = prefix[m[1]:]
	}
	return false
}

// pathOK reports whether v holds to rules.
func pathOK(v string, rules []string) bool {
	if slices.Contains(rules, "abs") && !strings.HasPrefix(v, "/") {
		return false
	}
	if slices.Contains(rules, "novars") && strings.Contains(v, "$") || slices.Contains(rules, "nonul") && strings.Contains(v, "\x00") {
		return false
	}
	return !slices.Contains(rules, "noslash") || !strings.HasSuffix(v, "/")
}

var packageModules = map[string]bool{"package": true, "dnf": true, "dnf5": true, "yum": true, "apt": true, "apk": true, "zypper": true, "pacman": true}

func (in *input) has(key string) bool { _, ok := in.args[key]; return ok }

// defaultArg is the role default argument key is the whole of, as in
// state: "{{ x }}", and its name; nil when it's anything else, or a name
// the task's vars set.
func (in *input) defaultArg(key string) (string, *roleDefault) {
	n := in.args[key]
	if in.role == nil || n == nil || n.Kind != yaml.ScalarNode {
		return "", nil
	}
	v := foldSameDefault(n.Value)
	m := jinja.FindStringSubmatch(v)
	if m == nil || m[0] != strings.TrimSpace(v) {
		return "", nil
	}
	if _, ok := in.vars[m[1]]; ok {
		return "", nil
	}
	return m[1], in.role.defaults[m[1]]
}

// stateDefault is the variable for a state from a role default whose own
// value is one of allowed, which a validation then keeps the caller's to,
// or "" for any other state.
func (in *input) stateDefault(allowed ...string) string {
	name, d := in.defaultArg("state")
	if d == nil || d.boolean || d.number || !slices.Contains(allowed, d.value) || in.role.computed[name] != "" {
		return ""
	}
	in.used["state"] = true
	if in.stateRules == nil {
		in.stateRules = map[string][]string{}
	}
	in.stateRules[name] = allowed
	return name
}

// str returns an argument, with simple {{ var }} references to play vars
// filled in. Anything else in braces is a problem for a person.
func (in *input) str(keys ...string) string {
	for _, k := range keys {
		n, ok := in.args[k]
		if !ok {
			continue
		}
		in.used[k] = true
		if n.Kind != yaml.ScalarNode {
			in.fail(k + " is not a single value")
			return ""
		}
		v := in.render(k, n.Value)
		// A bare ~ is YAML's null, not a path.
		if n.Tag != "!!null" && in.underHome(k, v) {
			in.fail("uses a path under ~, which depends on the user the task runs as; write the absolute path")
		}
		if slices.Contains(pathArgs[in.mod], k) && strings.Contains(marks.ReplaceAllString(v, ""), "$") {
			in.fail(k + " has a $ in it, which Ansible expands from the environment on the host and Conn3x writes as it is; write the path it means")
		}
		return v
	}
	return ""
}

func (in *input) list(key string) []string {
	n, ok := in.args[key]
	if !ok {
		return nil
	}
	in.used[key] = true
	var out []string
	if n.Kind == yaml.ScalarNode {
		// Ansible fills in variables first, then splits at commas. A comma
		// inside a mark is HCL's, such as replace's, not the value's.
		for _, s := range splitOutsideMarks(in.render(key, n.Value)) {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	for _, e := range seq(n) {
		out = append(out, in.render(key, scalar(e)))
	}
	return out
}

// splitOutsideMarks splits s at each comma that isn't inside a mark.
func splitOutsideMarks(s string) []string {
	var out []string
	inMark, start := false, 0
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == 0:
			inMark = !inMark
		case s[i] == ',' && !inMark:
			out, start = append(out, s[start:i]), i+1
		}
	}
	return append(out, s[start:])
}

func (in *input) bool(key string, def bool) bool {
	if !in.has(key) {
		return def
	}
	return truthy(in.str(key))
}

// ignore marks arguments that change nothing Conn3x would do differently.
func (in *input) ignore(keys ...string) {
	for _, k := range keys {
		in.used[k] = true
	}
}

func (in *input) fail(reason string) {
	if in.problem == "" {
		// A reason built from an argument may hold an item or ref mark.
		in.problem = readableReason(reason)
	}
}

// field records item.name, matched as m with itemField's submatches sub,
// as a field the loop reads, with its default if it has one, and returns
// the mark for item.value.name.
func (in *input) field(key, m string, sub []string) string {
	var d *string
	if v, ok := itemDefault(sub); ok {
		d = &v
	}
	if old, seen := in.itemFields[sub[1]]; seen && (old == nil) != (d == nil) || seen && old != nil && d != nil && *old != *d {
		in.fail(fmt.Sprintf("%s reads item.%s with a different default from elsewhere in the task", key, sub[1]))
		return m
	}
	if in.itemFields == nil {
		in.itemFields = map[string]*string{}
	}
	in.itemFields[sub[1]] = d
	return refMark("item.value." + sub[1])
}

func (in *input) unused() []string {
	var out []string
	for k := range in.args {
		if !in.used[k] && k != "_raw" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

var jinja = regexp.MustCompile(`\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}`)

// itemField matches {{ item.name }}, or with | default('text'),
// default(omit), default(true), default(false) or default(N).
var itemField = regexp.MustCompile(`\{\{\s*item\.([A-Za-z_][A-Za-z0-9_]*)\s*(?:\|\s*default\(\s*(?:'([^'\\]*)'|"([^"\\]*)"|(omit|true|True|false|False|-?(?:0|[1-9][0-9]*)))\s*\)\s*)?\}\}`)

// omitted is the default of a field read with default(omit): the argument
// is left out when an item doesn't have the field.
const omitted = "\x00omit"

// itemDefault is the value an itemField match sub gives a field its item
// doesn't have, as Ansible writes it into an argument's text, and whether
// it has a default.
func itemDefault(sub []string) (string, bool) {
	switch b := sub[4]; {
	case b == "omit":
		return omitted, true
	case b == "true" || b == "True":
		return "True", true
	case b == "false" || b == "False":
		return "False", true
	case b != "":
		n, err := strconv.Atoi(b)
		if err != nil {
			return b, true
		}
		return strconv.Itoa(n), true
	}
	return sub[2] + sub[3], strings.Contains(sub[0], "default(") // one of them is empty
}

func (in *input) render(key, s string) string {
	s = foldSameDefault(s)
	if in.loop && (in.itemMaps != nil || in.role != nil && in.role.maps[in.itemVar] != nil) {
		// A field the loop reads is one every item has, which the map
		// variable's type makes sure of, so default(item) never applies.
		s = itemOrItem.ReplaceAllString(s, "{{ item.$1 }}")
	}
	if in.role != nil {
		for re, dest := range in.role.dests {
			s = re.ReplaceAllLiteralString(s, dest)
		}
	}
	s, ok := in.role.expandFacts(s)
	if !ok {
		in.fail(fmt.Sprintf("%s fills in, with the facts it's built from, past the %d MiB the converter fills in from a role's facts in all", key, maxDefaultBytes>>20))
		return ""
	}
	s = factSpelling.ReplaceAllStringFunc(s, func(m string) string {
		sub := factSpelling.FindStringSubmatch(m)
		if _, ok := hostFacts["ansible_"+sub[1]+sub[2]]; ok && in.role != nil {
			return "{{ ansible_" + sub[1] + sub[2] + " }}"
		}
		return m
	})
	inPath := in.role != nil && slices.Contains(pathArgs[in.mod], key)
	if in.loop && (in.itemVar != "" || in.itemMaps != nil) {
		fieldRefs, fieldRef := itemField.FindAllStringIndex(s, -1), -1
		orig := s
		s = itemField.ReplaceAllStringFunc(s, func(m string) string {
			fieldRef++
			sub := itemField.FindStringSubmatch(m)
			in.itemUsed = true
			d, _ := itemDefault(sub)
			switch {
			case d == omitted && (inPath || strings.TrimSpace(orig) != m):
				in.fail(fmt.Sprintf("%s reads item.%s with default(omit) as part of its value, or in a path, where Ansible can't leave it out", key, sub[1]))
			case in.itemMaps != nil:
				return in.field(key, m, sub)
			case len(in.role.lists[in.itemVar]) > 0:
				in.fail(fmt.Sprintf("%s reads item.%s, but %q is a list of plain values", key, sub[1], in.itemVar))
			case inPath && !packageModules[in.mod]:
				// A field in a path holds to what the path needs, in every
				// item the role sets and, by a validation, every one a
				// caller does.
				var values []string
				for _, it := range in.role.maps[in.itemVar] {
					if v, ok := it[sub[1]]; ok {
						values = append(values, v)
					}
				}
				if d, ok := itemDefault(sub); ok {
					values = append(values, d)
				}
				if why := in.pathRef(orig, fieldRefs, fieldRef, in.itemVar+"."+sub[1], values); why != "" {
					in.fail(fmt.Sprintf("%s uses item.%s from the role default %q and %s", key, sub[1], in.itemVar, why))
					return m
				}
				return in.field(key, m, sub)
			case !slices.Contains(verbatim[in.mod], key) || packageModules[in.mod]:
				in.fail(fmt.Sprintf("%s uses item.%s from the role default %q, and the converter keeps a default as a variable only where Conn3x uses its value exactly as Ansible does, whatever it is set to; here it would have to check each item first", key, sub[1], in.itemVar))
			default:
				return in.field(key, m, sub)
			}
			return m
		})
	}
	s, filters := splitFilters(s)
	refs, ref := jinja.FindAllStringIndex(s, -1), -1
	resolve := func(m string) string {
		name := jinja.FindStringSubmatch(m)[1]
		if name == "item" && in.loop && inPath && in.itemVar != "" && in.role.maps[in.itemVar] == nil {
			in.itemUsed = true
			if why := in.pathRef(s, refs, ref, in.itemVar, in.role.lists[in.itemVar]); why != "" {
				in.fail(fmt.Sprintf("%s uses item from the role default %q and %s", key, in.itemVar, why))
				return m
			}
			if in.role.computed[in.itemVar] != "" {
				in.fail(fmt.Sprintf("%s uses item from the role default %q, which is built from other defaults, so a validation can't check each item goes in a path", key, in.itemVar))
				return m
			}
			return itemMark
		}
		if name == "item" && in.loop {
			in.itemUsed = true
			if in.itemMaps != nil {
				in.fail(fmt.Sprintf("%s uses each whole item of the loop, which are maps; read a field, such as item.name", key))
				return m
			}
			if in.role != nil && in.role.maps[in.itemVar] != nil {
				in.fail(fmt.Sprintf("%s uses each whole item of %q, which are maps; read a field, such as item.name", key, in.itemVar))
				return m
			}
			if in.itemVar != "" && !slices.Contains(verbatim[in.mod], key) {
				in.fail(fmt.Sprintf("%s uses item from the role default %q, and the converter keeps a default as a variable only where Conn3x uses its value exactly as Ansible does, whatever it is set to; here it would have to check each item first", key, in.itemVar))
				return m
			}
			if in.itemVar != "" && packageModules[in.mod] {
				in.commaFree = append(in.commaFree, in.itemVar)
			}
			return itemMark
		}
		if in.role != nil && in.role.factLeft[name] {
			in.fail(fmt.Sprintf("%s reads %q after a set_fact of it that stays for review, so its value here isn't known", key, name))
			return m
		}
		if mark, local, lits, ok := in.role.factExpr(name); ok {
			return in.factRef(key, name, mark, local, lits, inPath, s, refs, ref, m)
		}
		if v, ok := in.vars[name]; ok {
			if !in.charge(len(v)) {
				return m
			}
			return v
		}
		if _, ok := hostFacts[name]; ok && in.role != nil {
			mark, why := in.hostFact(key, name, inPath)
			if why != "" {
				in.fail(why)
				return m
			}
			return mark
		}
		if d := in.role.defaultOrNil(name); d != nil && inPath && !d.boolean {
			if in.role.computed[name] != "" {
				in.fail(fmt.Sprintf("%s refers to the role default %q, which is built from other defaults, so a validation can't check it goes in a path", key, name))
				return m
			}
			if why := in.pathRef(s, refs, ref, name, []string{d.value}); why != "" {
				in.fail(fmt.Sprintf("%s refers to the role default %q and %s", key, name, why))
				return m
			}
			return refMark("var." + name)
		}
		if in.role != nil && in.role.defaults[name] != nil {
			if !slices.Contains(verbatim[in.mod], key) && !in.words && !in.passThrough {
				in.fail(fmt.Sprintf("%s refers to the role default %q, and the converter keeps a default as a variable only where Conn3x uses its value exactly as Ansible does, whatever it is set to; here it would have to check the value first", key, name))
				return m
			}
			if in.role.defaults[name].boolean {
				// Ansible prints a boolean the Python way, True or False.
				in.fail(fmt.Sprintf("%s prints the true-or-false role default %q, which Ansible writes as True or False and Conn3x as true or false", key, name))
				return m
			}
			if packageModules[in.mod] {
				in.commaFree = append(in.commaFree, name)
			}
			return refMark(in.role.ref(name))
		}
		if in.role != nil && len(in.role.varFiles[name]) > 0 {
			files := joinAnd(in.role.varFiles[name])
			switch loadable, _, _ := in.role.loadableVarFiles(name); {
			case len(loadable) == 0 && in.role.defaultWhy[name] != "":
				// No file a targeted host loads sets it, so the default
				// itself is what blocks.
				in.fail(fmt.Sprintf("%s refers to the role default %q; it %s", key, name, in.role.defaultWhy[name]))
			case in.role.varsIncludes != nil && in.role.varsComplete:
				in.fail(fmt.Sprintf("%s refers to %q, which is set in %s, a vars file a host Conn3x configures could load, so its value depends on the host and the converter can't fill it in", key, name, files))
			case in.role.unfollowedWhy(name) != "":
				in.fail(fmt.Sprintf("%s refers to %q, which is set in %s", key, name, in.role.unfollowedWhy(name)))
			default:
				in.fail(fmt.Sprintf("%s refers to %q, which is set in %s, loaded by an include_vars the converter can't translate yet; it's usually set per OS", key, name, files))
			}
			return m
		}
		if in.role != nil && in.role.bigDefaults[name] {
			in.fail(fmt.Sprintf("%s refers to the role default %q; it %s", key, name, in.role.defaultWhy[name]))
			return m
		}
		what := "a play variable"
		if in.role != nil {
			what = "a role variable"
		}
		in.fail(fmt.Sprintf("%s refers to %q, which isn't %s the converter can fill in", key, name, what))
		return m
	}
	out := jinja.ReplaceAllStringFunc(s, func(m string) string {
		ref++
		if strings.HasPrefix(filters[ref], "join") && in.role != nil {
			return in.join(key, filters[ref], m)
		}
		v := resolve(m)
		if filters[ref] == "" || v == m {
			return v
		}
		return in.filter(key, filters[ref], v, m, inPath, refs[ref][0] == 0, refs[ref][1] == len(s))
	})
	if strings.Contains(out, vaultMark) {
		in.fail(key + " is encrypted with Ansible Vault, which the converter can't read. Move the secret to a SOPS file, such as with ansible-vault view <file> | sops -e --input-type yaml --output-type yaml --age <recipient> /dev/stdin > secrets.sops.yaml, and read it with ephemeral \"conn3x_secrets\" into a write-only argument")
	}
	if strings.Contains(out, secretMark) {
		in.fail(key + " uses a value the converter withholds, a secret the play or inventory sets or one that free text, as a command line, a URL or a template, reads, so it doesn't write it into the circuit; set it yourself, a secret from a sensitive variable into a write-only argument")
	}
	if strings.Contains(out, "{{") || strings.Contains(out, "{%") {
		in.fail(key + " uses a Jinja expression the converter can't translate" + jinjaWhy(out))
		// It reads item, so that, and not the loop, is what stops it.
		in.itemUsed = in.itemUsed || in.loop && readsItem.MatchString(out)
	}
	return out
}

// mode turns an Ansible mode into four octal digits. An unquoted 644 is
// read the way it was obviously meant, and a symbolic mode that sets every
// class with = has exactly one octal result, so it's read too.
func (in *input) mode(key string) (attr, bool) {
	m := in.str(key)
	if m == "" {
		return attr{}, false
	}
	m = strings.TrimPrefix(m, "0o")
	switch {
	case regexp.MustCompile(`^[0-7]{3}$`).MatchString(m):
		m = "0" + m
	case regexp.MustCompile(`^[0-7]{4}$`).MatchString(m):
	default:
		octal, ok := symbolicMode(m)
		if !ok {
			in.fail(fmt.Sprintf("mode %q is not an octal mode; write it in octal, such as %q", m, "0644"))
			return attr{}, false
		}
		m = octal
	}
	return attr{key: "mode", val: cty.StringVal(m)}, true
}

// symbolicMode converts a symbolic mode such as u=rw,g=r,o=r to octal when
// every class is set with =. Such a mode never reads the file's current
// mode, so it has one octal result; +, -, X, a class copied from another
// (u=g) or an empty who depend on the file or the umask, so they stay for
// review.
func symbolicMode(m string) (string, bool) {
	const (
		classU uint = 1 << iota
		classG
		classO
	)
	var bits, seen uint
	for _, clause := range strings.Split(m, ",") {
		eq := strings.IndexByte(clause, '=')
		if eq <= 0 {
			return "", false
		}
		var classes uint
		for i := 0; i < eq; i++ {
			switch clause[i] {
			case 'a':
				classes |= classU | classG | classO
			case 'u':
				classes |= classU
			case 'g':
				classes |= classG
			case 'o':
				classes |= classO
			default:
				return "", false
			}
		}
		if classes == 0 || classes&seen != 0 {
			return "", false
		}
		seen |= classes

		var perms, special uint
		for i := eq + 1; i < len(clause); i++ {
			switch clause[i] {
			case 'r':
				perms |= 4
			case 'w':
				perms |= 2
			case 'x':
				perms |= 1
			case 's':
				// chmod sets setuid for u and setgid for g, and ignores s
				// on o.
				if classes&classU != 0 {
					special |= 04000
				}
				if classes&classG != 0 {
					special |= 02000
				}
			case 't':
				// chmod sets the sticky bit only when o is in the who.
				if classes&classO != 0 {
					special |= 01000
				}
			default:
				return "", false
			}
		}
		if classes&classU != 0 {
			bits |= perms << 6
		}
		if classes&classG != 0 {
			bits |= perms << 3
		}
		if classes&classO != 0 {
			bits |= perms
		}
		bits |= special
	}
	if seen != classU|classG|classO {
		return "", false
	}
	return fmt.Sprintf("%04o", bits), true
}

// number reads an argument that must be a whole number, such as a uid.
func (in *input) number(key string) attr {
	v := in.str(key)
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || !digits.MatchString(v) {
		in.fail(fmt.Sprintf("%s %q is not a whole number", key, v))
	}
	return attr{key: key, val: cty.NumberIntVal(n)}
}

// moduleFile is the expression for the path of a file beside the circuit.
func moduleFile(in *input, p string) string {
	return `"${path.module}/` + quoted(path.Join(in.modDir, filepath.ToSlash(p))) + `"`
}

// modeNote is the note for a copy or template task without mode. Ansible
// then leaves the mode of a file that's already there; the step sets its
// default, which would open up a file kept at 0600.
func (in *input) modeNote() []string {
	if in.has("mode") {
		return nil
	}
	return []string{"TODO(convert): Set mode if this file isn't meant to be 0644. The task set none, so Ansible left a file that was already there as it was; this step sets 0644."}
}

func s(key, v string) attr { return attr{key: key, val: cty.StringVal(v)} }

// optional adds an attribute when the argument is set.
func (in *input) optional(attrs []attr, to string, from ...string) []attr {
	for _, f := range from {
		if in.has(f) {
			return append(attrs, s(to, in.str(f)))
		}
	}
	return attrs
}

func (in *input) owners(attrs []attr) []attr {
	attrs = in.optional(attrs, "owner", "owner")
	return in.optional(attrs, "group", "group")
}

// state checks the state argument is one of allowed, defaulting to def.
func (in *input) state(def string, allowed ...string) string {
	st := def
	if in.has("state") {
		st = in.str("state")
	}
	for _, a := range allowed {
		if st == a {
			return st
		}
	}
	in.fail(fmt.Sprintf("state %q has no Conn3x equivalent here", st))
	return st
}

// local finds a file the playbook refers to, the way Ansible looks for it.
// A role's files are only looked for in its own sub, since they're copied
// into the circuit.
func (in *input) local(sub, name string) string {
	places := []string{filepath.Join(sub, name), name}
	if in.role != nil {
		if !filepath.IsLocal(name) {
			in.fail(fmt.Sprintf("%s is outside the role's %s/", name, sub))
			return ""
		}
		places = places[:1]
	}
	names := &converter{dir: in.dir, root: in.root, rootDir: cmp.Or(in.rootDir, in.dir)}
	looks := cmp.Or(in.looks, names.looks())
	root, rootDir := names.lookRoot()
	for _, p := range places {
		// One there only in another case is the file Ansible on a
		// case-insensitive disk finds: not found on any disk, and not the
		// next place's either (#2553).
		if _, folded := looks.exactlyNamed(place{in.dir, root, rootDir}, filepath.Join(in.dir, p)); folded {
			break
		}
		// Through the root, so a link out fails whatever is outside (#2549).
		_, err := statIn(in.root, cmp.Or(in.rootDir, in.dir), filepath.Join(in.dir, p), false)
		if err == nil || convert.LinkOut(err) {
			// A playbook or role from someone else could link to any file
			// on this machine, to be read into a step or copied to a circuit.
			if err != nil || !linksStayInside(in.dir, p) {
				in.fail(p + localOutside)
				return ""
			}
			return filepath.ToSlash(p)
		}
	}
	// A name like key=value could be a value, as script: password=x is
	// a file's name only to Ansible: it isn't quoted (#2220 rescan 43).
	if strings.Contains(name, "=") {
		name = "the file it names"
	}
	if in.role != nil {
		in.fail(fmt.Sprintf("%s was not found in the role's %s/", name, sub))
	} else {
		in.fail(fmt.Sprintf("%s was not found beside the playbook or in %s/", name, sub))
	}
	return ""
}

// localOutside is why local refuses a file, after its path.
const localOutside = " is outside the playbook's or role's own directory, or is a link to a file that is, or an absolute link, and the converter follows no link out of the directory, nor any absolute one; copy the file in if it belongs there"

// linksStayInside reports whether dir/p, with every link followed, is still
// under dir.
func linksStayInside(dir, p string) bool {
	root, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return false
	}
	real, err := filepath.EvalSymlinks(filepath.Join(dir, p))
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(root, real)
	return err == nil && filepath.IsLocal(rel)
}

// linkedOut is whether p, rel under dir, leads out through a link: one
// out of c.root, on the way or at the end, or an absolute one, which
// os.Root refuses whatever is outside (#2549); one that ends nowhere; or
// one that leaves dir, which linksStayInside finds by following only
// links the root has found inside.
func (c *converter) linkedOut(p, dir, rel string) bool {
	if _, err := c.statRoot(p, false); err != nil {
		st, lerr := c.statRoot(p, true)
		return convert.LinkOut(err) || lerr == nil && st.Mode()&fs.ModeSymlink != 0
	}
	return !linksStayInside(dir, rel)
}

// linkOutReason is why a path linkedOut finds isn't read.
const linkOutReason = "which leads outside the playbook's directory through a link, or is an absolute link, and the converter follows no link out of the directory, nor any absolute one"

// errLinkOut is why a file isn't read when it's outside the directory
// read from, or it or a directory on its way is a link out of it, or an
// absolute link, which os.Root refuses wherever it points.
var errLinkOut = errors.New("it's outside the playbook's or role's directory, or a link out of it, or an absolute link, and the converter follows no link out of the directory, nor any absolute one")

// linkOutWhy is ": " and errLinkOut's text when err is errLinkOut, for a
// reason that otherwise leaves the error out.
func linkOutWhy(err error) string {
	if errors.Is(err, errLinkOut) {
		return ": " + err.Error()
	}
	return ""
}

// readFile reads p, a path under c.dir as c.path or a walk of it gives,
// through c.root, the playbook's or role's directory held open, so that no
// link, to the file or to a directory on its way, leads to a file outside
// it: a playbook or role from someone else could otherwise read any file
// on this machine into the circuit. A file not read for that is listed for
// review, as a read that treats a file it can't read as absent wouldn't
// say why.
func (c *converter) readFile(p string) ([]byte, error) { return c.readMax(p, 0) }

// readMax is readFile, refusing a regular file larger than max bytes
// unread when max isn't 0.
func (c *converter) readMax(p string, max int64) ([]byte, error) {
	root, dir := c.root, c.rootDir
	if root == nil {
		var err error
		if root, err = os.OpenRoot(c.dir); err != nil {
			return nil, err
		}
		defer root.Close()
		dir = c.dir
	}
	rel, err := filepath.Rel(dir, p)
	if err != nil {
		return nil, err
	}
	if c.spent != nil && slices.ContainsFunc(strings.Split(filepath.ToSlash(rel), "/"), isGit) {
		c.spent.git = true
	}
	var b []byte
	if max == 0 {
		b, err = convert.ReadRegular(root, rel)
	} else if f, oerr := convert.OpenRegular(root, rel); oerr != nil {
		err = oerr
	} else {
		// Read to one byte past max, not by a size taken first, which
		// the file could outgrow before it's read.
		b, err = io.ReadAll(io.LimitReader(f, max+1))
		f.Close()
		if err == nil && int64(len(b)) > max {
			return nil, tooBig(max)
		}
	}
	if convert.LinkOut(err) {
		if c.linksOut == nil {
			c.linksOut = map[string]bool{}
		}
		c.linksOut[filepath.ToSlash(rel)] = true
		return nil, errLinkOut
	}
	return b, err
}

// readDir lists rel, a directory under the playbook's or role's, through
// c.root, as readFile reads.
func (c *converter) readDir(rel string) ([]fs.DirEntry, error) {
	root := c.root
	if root == nil {
		var err error
		if root, err = os.OpenRoot(c.dir); err != nil {
			return nil, err
		}
		defer root.Close()
	} else if r, err := filepath.Rel(c.rootDir, c.path(rel)); err == nil {
		rel = r
	}
	return fs.ReadDir(root.FS(), filepath.ToSlash(rel))
}

// glob lists the entries of dir, a directory under the playbook's or
// role's, whose names match pattern, as filepath.Glob would, but through
// c.root, so a linked dir can't list a directory outside it.
func (c *converter) glob(dir, pattern string) []string {
	entries, _ := c.readDir(dir)
	var out []string
	for _, e := range entries {
		if ok, _ := filepath.Match(pattern, e.Name()); ok {
			out = append(out, c.path(filepath.Join(dir, e.Name())))
		}
	}
	return out
}

// walkFiles lists the files at or under rel, a path under the playbook's
// or role's directory, as c.path gives them, through c.root: a link on the
// way out of it is noted as readFile notes one, and not walked.
func (c *converter) walkFiles(rel string) []string {
	// Each play asks again; the disk doesn't change between them. The
	// links out it finds are found again too.
	if w, ok := c.walkMemo[rel]; ok {
		for _, l := range w.links {
			if c.linksOut == nil {
				c.linksOut = map[string]bool{}
			}
			c.linksOut[l] = true
		}
		return w.files
	}
	prev := c.linksOut
	c.linksOut = nil
	r := c.walkFilesOnce(rel)
	links := slices.Collect(maps.Keys(c.linksOut))
	for _, l := range links {
		if prev == nil {
			prev = map[string]bool{}
		}
		prev[l] = true
	}
	c.linksOut = prev
	if c.walkMemo == nil {
		c.walkMemo = map[string]walked{}
	}
	c.walkMemo[rel] = walked{r, links}
	return r
}

// walked is what walkFiles found under a path: its files, and the links
// out of the directory.
type walked struct{ files, links []string }

// walkFilesOnce is walkFiles, walked.
func (c *converter) walkFilesOnce(rel string) []string {
	root, dir := c.root, c.rootDir
	if root == nil {
		var err error
		if root, err = os.OpenRoot(c.dir); err != nil {
			return nil
		}
		defer root.Close()
		dir = c.dir
	}
	r, err := filepath.Rel(dir, c.path(rel))
	if err != nil {
		return nil
	}
	// rel is a name the playbook gives: one there only in another case
	// isn't walked, whatever the disk (#2553).
	if _, folded := c.exactlyNamed(c.path(rel)); folded {
		return nil
	}
	var out []string
	_ = fs.WalkDir(root.FS(), filepath.ToSlash(r), func(p string, d fs.DirEntry, err error) error {
		switch {
		case convert.LinkOut(err):
			if c.linksOut == nil {
				c.linksOut = map[string]bool{}
			}
			c.linksOut[p] = true
		case err == nil && !d.IsDir():
			out = append(out, filepath.Join(dir, filepath.FromSlash(p)))
		}
		return nil
	})
	return out
}

// subRoot opens p, a directory under c.root, as a root of its own, so a
// link swapped in after it's checked can't lead it outside.
func (c *converter) subRoot(p string) (*os.Root, error) {
	if c.root == nil {
		return os.OpenRoot(p)
	}
	rel, err := filepath.Rel(c.rootDir, p)
	if err != nil {
		return nil, err
	}
	return c.root.OpenRoot(rel)
}

// reportLinksOut lists for review each file readFile refused as a link out
// that no other issue names already.
func (c *converter) reportLinksOut() {
	for _, p := range slices.Sorted(maps.Keys(c.linksOut)) {
		if !slices.ContainsFunc(c.res.Review, func(i Issue) bool { return i.File == p || strings.Contains(i.Reason, p) }) {
			c.res.Review = append(c.res.Review, Issue{Task: "file", File: p, Reason: "isn't read: " + errLinkOut.Error()})
		}
	}
}

// readFile reads the file at p in the playbook's or role's directory, as
// the converter's readFile does.
func (in *input) readFile(p string) ([]byte, error) {
	if in.read == nil {
		return (&converter{dir: in.dir}).readFile(filepath.Join(in.dir, p))
	}
	return in.read(filepath.Join(in.dir, p))
}

func one(module string, attrs []attr, notes ...string) ([]step, string) {
	return []step{{module: module, attrs: attrs, notes: notes}}, ""
}

// modules maps Ansible module names to their translations.
var modules = map[string]func(*input) ([]step, string){
	"copy":                    copyModule,
	"synchronize":             synchronizeModule,
	"file":                    fileModule,
	"lineinfile":              lineModule,
	"blockinfile":             blockModule,
	"ini_file":                iniFileModule,
	"replace":                 replaceModule,
	"xml":                     xmlModule,
	"template":                templateModule,
	"package":                 packageModule,
	"dnf":                     packageModule,
	"dnf5":                    packageModule,
	"yum":                     packageModule,
	"apt":                     packageModule,
	"apk":                     packageModule,
	"fetch":                   fetchModule,
	"supervisorctl":           supervisorctlModule,
	"patch":                   patchModule,
	"pamd":                    pamdModule,
	"zypper":                  packageModule,
	"pacman":                  packageModule,
	"pip":                     pipModule,
	"npm":                     npmModule,
	"gem":                     gemModule,
	"service":                 serviceModule,
	"systemd":                 serviceModule,
	"systemd_service":         serviceModule,
	"user":                    userModule,
	"group":                   groupModule,
	"authorized_key":          authorizedKeyModule,
	"known_hosts":             knownHostsModule,
	"pam_limits":              pamLimitsModule,
	"debug":                   debugModule,
	"ping":                    pingModule,
	"setup":                   factsModule("setup", "gather_subset", "gather_timeout", "filter", "fact_path"),
	"service_facts":           factsModule("service_facts"),
	"package_facts":           factsModule("package_facts", "manager", "strategy"),
	"eos_facts":               networkFacts("eos"),
	"ios_facts":               networkFacts("ios"),
	"junos_facts":             networkFacts("junos"),
	"vyos_facts":              networkFacts("vyos"),
	"cron":                    cronModule,
	"sysctl":                  sysctlModule,
	"openssl_privatekey":      privateKeyModule,
	"openssl_dhparam":         dhParamsModule,
	"openssh_keypair":         sshKeypairModule,
	"openssh_cert":            sshCertModule,
	"openssl_csr":             csrModule,
	"x509_certificate":        x509Module,
	"postgresql_db":           pgDatabaseModule,
	"htpasswd":                htpasswdModule,
	"redhat_subscription":     redhatSubscriptionModule,
	"postgresql_ext":          pgExtensionModule,
	"postgresql_schema":       pgSchemaModule,
	"postgresql_alter_system": pgSettingModule,
	"postgresql_set":          pgSettingModule,
	"postgresql_pg_hba":       pgHbaModule,
	"postgresql_user":         pgRoleModule,
	"postgresql_privs":        pgPrivsModule,
	"mysql_db":                mysqlDatabaseModule,
	"mysql_user":              mysqlUserModule,
	"mysql_variables":         mysqlVariableModule,
	"hostname":                nameOnly("hostname"),
	"timezone":                nameOnly("timezone"),
	"firewalld":               firewalldModule,
	"ufw":                     ufwModule,
	"iptables":                iptablesModule,
	"seboolean":               sebooleanModule,
	"sefcontext":              sefcontextModule,
	"selinux_permissive":      selinuxPermissiveModule,
	"nmcli":                   nmcliModule,
	"seport":                  seportModule,
	"get_url":                 getURLModule,
	"unarchive":               unarchiveModule,
	"archive":                 archiveModule,
	"git":                     gitModule,
	"mount":                   mountModule,
	"modprobe":                modprobeModule,
	"kernel_blacklist":        kernelBlacklistModule,
	"sudoers":                 sudoersModule,
	"filesystem":              filesystemModule,
	"parted":                  partedModule,
	"lvg":                     lvgModule,
	"lvol":                    lvolModule,
	"luks_device":             luksDeviceModule,
	"zfs":                     zfsModule,
	"docker_container":        containerModule("docker", "published_ports", "ports", "volumes"),
	"podman_container":        containerModule("podman", "publish", "ports", "volume", "volumes"),
	"docker_image":            containerImageModule("docker"),
	"podman_image":            containerImageModule("podman"),
	"docker_network":          containerNetworkModule("docker"),
	"podman_network":          containerNetworkModule("podman"),
	"docker_volume":           containerVolumeModule("docker"),
	"podman_volume":           containerVolumeModule("podman"),
	"docker_compose_v2":       composeModule,
	"command":                 commandModule,
	"shell":                   commandModule,
	"script":                  scriptModule,
	"raw":                     rawModule,
	"reboot":                  rebootModule,
	"wait_for":                waitForModule,
	"uri":                     uriModule,
	"acl":                     aclModule,
	"selinux":                 selinuxModule,
	"alternatives":            alternativesModule,
	"debconf":                 debconfModule,
	"snap":                    snapModule,
	"flatpak":                 flatpakModule,
	"apt_repository":          aptRepositoryModule,
	"yum_repository":          yumRepositoryModule,
	"apt_key":                 aptKeyModule,
	"rpm_key":                 rpmKeyModule,
	"zypper_repository":       zypperRepositoryModule,
	"apache2_module":          apache2ModuleModule,
	"deb822_repository":       deb822RepositoryModule,
	"capabilities":            capabilitiesModule,
	"locale_gen":              localeGenModule,
	"dpkg_selections":         dpkgSelectionsModule,
	"yum_versionlock":         versionlockModule,

	"ios_config":              networkConfig("ios"),
	"eos_config":              networkConfig("eos"),
	"junos_config":            networkConfig("junos"),
	"vyos_config":             networkConfig("vyos"),
	"eos_hostname":            networkHostname("eos"),
	"ios_hostname":            networkHostname("ios"),
	"ios_banner":              iosBanner,
	"junos_hostname":          networkHostname("junos"),
	"vyos_hostname":           networkHostname("vyos"),
	"eos_vlans":               networkVLANs("eos"),
	"junos_vlans":             networkVLANs("junos"),
	"ios_vlans":               networkVLANs("ios"),
	"eos_interfaces":          networkInterfaces("eos"),
	"junos_interfaces":        networkInterfaces("junos"),
	"vyos_interfaces":         networkInterfaces("vyos"),
	"ios_interfaces":          networkInterfaces("ios"),
	"ios_l2_interfaces":       iosL2Interfaces,
	"vyos_l3_interfaces":      vyosL3Interfaces,
	"eos_l3_interfaces":       networkL3Interfaces("eos"),
	"junos_l3_interfaces":     networkL3Interfaces("junos"),
	"junos_static_routes":     networkStaticRoutes("junos"),
	"ios_static_routes":       networkStaticRoutes("ios"),
	"eos_static_routes":       networkStaticRoutes("eos"),
	"vyos_static_routes":      networkStaticRoutes("vyos"),
	"eos_user":                networkUser("eos"),
	"junos_user":              networkUser("junos"),
	"ios_user":                networkUser("ios"),
	"vyos_user":               networkUser("vyos"),
	"win_acl":                 winACLModule,
	"win_chocolatey":          winChocolateyModule,
	"win_acl_inheritance":     winACLInheritanceModule,
	"win_command":             winCommandModule,
	"win_ping":                pingModule, // checks the same as ping, and data: crash fails the same way
	"win_copy":                winCopyModule,
	"win_dns_client":          winDNSClientModule,
	"win_environment":         winEnvironmentModule,
	"win_domain":              winDomainModule,
	"win_domain_controller":   winDCModule,
	"win_domain_group":        winADGroupModule,
	"win_domain_membership":   winMembershipModule,
	"win_domain_user":         winADUserModule,
	"win_feature":             winFeatureModule,
	"win_lineinfile":          winLineinfileModule,
	"win_hosts":               winHostsModule,
	"win_timezone":            winTimezoneModule,
	"win_get_url":             winGetURLModule,
	"win_unzip":               winUnzipModule,
	"win_hotfix":              winHotfixModule,
	"win_hostname":            winHostnameModule,
	"win_optional_feature":    winOptionalFeatureModule,
	"win_file":                winFileModule,
	"win_firewall_rule":       winFirewallRuleModule,
	"win_firewall":            winFirewallModule,
	"win_group":               winGroupModule,
	"win_group_membership":    winGroupMembershipModule,
	"win_iis_webapppool":      winIISAppPoolModule,
	"win_iis_website":         winIISWebsiteModule,
	"win_package":             winPackageModule,
	"win_path":                winPathModule,
	"win_powershell":          winPowershellModule,
	"win_reboot":              winRebootModule,
	"win_updates":             winUpdatesModule,
	"win_regedit":             winRegeditModule,
	"win_scheduled_task":      winScheduledTaskModule,
	"win_service":             winServiceModule,
	"win_share":               winShareModule,
	"win_dns_record":          winDNSRecordModule,
	"win_certificate_store":   winCertificateStoreModule,
	"win_shell":               winShellModule,
	"win_template":            winTemplateModule,
	"win_user":                winUserModule,
	"win_user_right":          winUserRightModule,
	"win_audit_policy_system": winAuditPolicyModule,
	"win_security_policy":     winSecurityPolicyModule,
	"win_dsc":                 winDSCModule,
	"win_partition":           winPartitionModule,
	"win_pagefile":            winPagefileModule,
	"win_format":              winFormatModule,
	"win_initialize_disk":     winInitializeDiskModule,
	"win_wait_for":            winWaitForModule,
	// microsoft.iis, which replaces the community.windows IIS modules.
	"web_app_pool": winIISAppPoolModule,
	"website":      winWebsiteModule,
	// microsoft.ad, which replaces win_domain and its kin. By its full name,
	// as plenty of collections have a module called domain.
	"microsoft.ad.domain":            winDomainModule,
	"microsoft.ad.domain_child":      winChildDomainModule,
	"microsoft.ad.domain_controller": winDCModule,
	"microsoft.ad.group":             winADGroupModule,
	"microsoft.ad.membership":        winMembershipModule,
	"microsoft.ad.ou":                winADOUModule,
	"microsoft.ad.user":              winADUserModule,
}

// exact lists the modules matched by their full name only.
var exact = map[string]bool{
	"microsoft.ad.domain": true, "microsoft.ad.domain_child": true, "microsoft.ad.domain_controller": true, "microsoft.ad.membership": true,
	"microsoft.ad.group": true, "microsoft.ad.ou": true, "microsoft.ad.user": true,
}

// fullNameOnly lists collections whose modules are matched only by their full
// name, as listed in exact: microsoft.ad.user is no Linux user.
var fullNameOnly = []string{"microsoft.ad."}

func copyModule(in *input) ([]step, string) {
	if in.jsonWhy != "" {
		return nil, in.jsonWhy
	}
	if in.jsonEdits != nil {
		return jsonValueSteps(in, in.jsonEdits)
	}
	attrs := []attr{s("path", in.str("dest"))}
	switch {
	case in.has("content"):
		content := in.str("content")
		if secretText(content) {
			return nil, "has content that looks like it holds a secret, such as a password or a private key; a step would copy it into the plan and state"
		}
		attrs = append(attrs, s("content", content))
	case in.has("src") && in.bool("remote_src", false):
		// remote_src copies a file already on the host: source_path.
		src := in.str("src")
		switch {
		case strings.HasSuffix(src, "/") || in.has("directory_mode"):
			return nil, "copies a directory already on the host (remote_src), recursively; a file step copies one file, so list the files as steps of their own"
		case in.str("mode") == "preserve":
			return nil, "sets mode: preserve, which keeps the source file's mode; a file step sets one mode, so write it out in octal"
		case strings.Contains(src, "\x00"):
			return nil, "builds src from a loop variable; write the path out in a file step's source_path"
		case in.problem != "":
			// Such as a src under ~.
			return nil, in.problem
		case !strings.HasPrefix(src, "/"):
			return nil, "has a relative src with remote_src, so where it reads from depends on the remote user's home"
		}
		attrs = append(attrs, s("source_path", src))
	case in.has("src"):
		if p := in.local("files", in.str("src")); p != "" && in.nfcFile("src", p) {
			attrs = append(attrs, attr{key: "content", raw: "file(" + moduleFile(in, p) + ")"})
			if in.role != nil {
				in.copy(p)
			}
		}
	default:
		return nil, "has neither content nor src"
	}
	if m, ok := in.mode("mode"); ok {
		attrs = append(attrs, m)
	}
	if !in.bool("force", true) {
		return nil, "sets force: no, so Ansible writes the file only when it's missing; Conn3x would replace it on every apply"
	}
	if in.has("validate") {
		v, reason := fileValidate(in.str("validate"))
		if reason != "" {
			return nil, reason
		}
		attrs = append(attrs, s("validate", v))
	}
	if in.bool("backup", false) {
		attrs = append(attrs, attr{key: "backup", val: cty.True})
	}
	return one("file", in.owners(attrs), in.modeNote()...)
}

// synchronizeModule turns ansible.posix.synchronize, pushing a directory
// from the controller, into a directory_copy step. rsync copies "src/"'s
// contents into dest, and "src" itself into dest/src; the destination says
// which. What rsync does beyond copying files goes to review.
func synchronizeModule(in *input) ([]step, string) {
	src, dest := in.str("src"), in.str("dest")
	switch {
	case src == "" || dest == "":
		return nil, "needs src and dest"
	case in.str("mode") == "pull":
		return nil, "pulls from the host (mode: pull), which directory_copy doesn't do"
	case in.has("rsync_opts") || in.has("rsync_path") || in.has("set_remote_user") || in.has("private_key"):
		return nil, "passes rsync options or its own connection settings, which the converter can't carry over"
	case in.bool("dirs", false) || in.bool("copy_links", false):
		return nil, "sets dirs or copy_links, which change what rsync copies"
	case in.has("include") || in.has("exclude") || in.has("link_dest"):
		return nil, "filters what it copies (include, exclude or link_dest), which directory_copy can't yet"
	case !strings.HasPrefix(dest, "/"):
		return nil, "has a relative dest, so where it lands depends on the remote user's home"
	}
	local := in.local("files", strings.TrimSuffix(src, "/"))
	if local == "" {
		return nil, "copies " + src + ", which isn't in the playbook's or role's directory"
	}
	if in.role != nil {
		root := filepath.Join(in.dir, local)
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			if !d.Type().IsRegular() {
				return fmt.Errorf("%s is a link or a special file", p)
			}
			rel, _ := filepath.Rel(in.dir, p)
			in.copy(filepath.ToSlash(rel))
			return nil
		})
		if err != nil {
			return nil, "copies a directory with " + err.Error() + " in it; directory_copy copies regular files only"
		}
	}
	if !strings.HasSuffix(src, "/") {
		dest = strings.TrimSuffix(dest, "/") + "/" + filepath.Base(local)
	}
	attrs := []attr{{key: "source", raw: moduleFile(in, local)}, s("destination", strings.TrimSuffix(dest, "/"))}
	if in.bool("delete", false) {
		attrs = append(attrs, attr{key: "delete", val: cty.True})
	}
	var notes []string
	if in.bool("archive", true) || in.has("perms") || in.has("owner") || in.has("group") {
		notes = append(notes, "TODO(convert): rsync kept each file's own mode and owner from the controller; directory_copy gives every file one mode (0644 unless you set mode) and one owner. Set them if the files need others.")
	}
	in.ignore("archive", "compress", "recursive", "times", "perms", "owner", "group", "checksum", "verify_host", "use_ssh_args", "delay_updates", "partial", "mode")
	return one("directory_copy", attrs, notes...)
}

// shellSyntax is what a shell reads differently from the plain argument
// list Ansible runs validate as. A newline is whitespace to Ansible's
// shlex, but sh runs the next line as a command of its own.
var shellSyntax = regexp.MustCompile("[|&;<>$`\\\\(){}\\[\\]*?~#\\n\\r]")

// editFileArgs adds what an edit step sets on the file as a whole, as a
// file step does: its mode, owner and group, and validate, the command that
// checks the edited file before it's swapped in.
func (in *input) editFileArgs(attrs []attr) ([]attr, string) {
	if in.bool("backup", false) {
		attrs = append(attrs, attr{key: "backup", val: cty.True})
	}
	if m, ok := in.mode("mode"); ok {
		attrs = append(attrs, m)
	}
	attrs = in.owners(attrs)
	if !in.has("validate") {
		return attrs, ""
	}
	v, why := fileValidate(in.str("validate"))
	if why != "" {
		return nil, why
	}
	return append(attrs, s("validate", v)), ""
}

// fileValidate turns Ansible's validate into a file step's. Ansible splits
// the command into arguments and runs it without a shell, while Conn3x runs
// it through one with %s already quoted, so quotes around %s go and shell
// syntax is left for a person.
func fileValidate(cmd string) (string, string) {
	if !strings.Contains(cmd, "%s") {
		return "", "validate has no %s, the file to check"
	}
	cmd = strings.NewReplacer(`'%s'`, "%s", `"%s"`, "%s").Replace(cmd)
	if shellSyntax.MatchString(cmd) {
		return "", "validate uses shell syntax, which Ansible passes to the command as plain arguments and a Conn3x validate would run"
	}
	return cmd, ""
}

func fileModule(in *input) ([]step, string) {
	path := in.str("path", "dest", "name")
	switch in.state("file", "directory", "link", "file", "absent", "touch") {
	case "directory":
		attrs := []attr{s("path", path)}
		if in.bool("recurse", false) {
			// A numeric mode would give every file a directory's execute
			// bit; a symbolic one says with X which paths get it.
			if m := in.str("mode"); m != "" {
				if !fsobj.IsSymbolic(m) {
					return nil, "sets recurse with a numeric mode, which would make every file under it executable too; give the directory step a symbolic mode, such as \"u=rwX,g=rX,o=\""
				}
				attrs = append(attrs, s("mode", m))
			}
			return one("directory", in.owners(append(attrs, attr{key: "recurse", val: cty.True})))
		}
		if m, ok := in.mode("mode"); ok {
			attrs = append(attrs, m)
		}
		in.ignore("recurse")
		return one("directory", in.owners(attrs))
	case "link":
		if in.has("owner") || in.has("group") || in.has("mode") {
			return nil, "sets owner, group or mode on a link, which a Conn3x link step doesn't manage"
		}
		return one("link", []attr{s("path", path), s("target", in.str("src"))})
	case "absent":
		// Ansible removes whatever is there; a file step refuses anything
		// but a file, so a wrong guess stops the plan instead of deleting.
		return one("file", []attr{s("path", path), s("state", "absent")},
			"Ansible removes whatever is at path, even a directory and everything in it. This step removes a file and stops with an error at anything else: make it a directory or link step if that's what's there.")
	}
	return nil, "changes an existing file's attributes or touches it, which the converter can't translate yet"
}

func editTarget(in *input) []attr {
	attrs := []attr{s("path", in.str("path", "dest", "name"))}
	attrs = in.optional(attrs, "insert_after", "insertafter")
	attrs = in.optional(attrs, "insert_before", "insertbefore")
	if in.has("create") {
		attrs = append(attrs, attr{key: "create", val: cty.BoolVal(in.bool("create", false))})
	}
	if st := in.state("present", "present", "absent"); st != "present" {
		attrs = append(attrs, s("state", st))
	}
	return attrs
}

func lineModule(in *input) ([]step, string) {
	attrs := editTarget(in)
	if in.has("search_string") && (in.has("regexp") || in.has("regex") || in.bool("backrefs", false)) {
		return nil, "sets both search_string and regexp or backrefs, which the lineinfile module refuses"
	}
	if in.bool("backrefs", false) {
		key := "regexp"
		if !in.has(key) {
			key = "regex"
		}
		pattern, line := in.text(key), in.text("line")
		if in.problem != "" {
			return nil, in.problem
		}
		if pattern == "" {
			return nil, "uses backrefs without a regexp"
		}
		if why := convert.UnprovableRegexp("regexp", pattern); why != "" {
			return nil, why
		}
		tmpl, why := convert.GoTemplate(line, regexp.MustCompile(pattern), "replace", "regexp", "Ansible")
		if why != "" {
			return nil, why
		}
		attrs = append(attrs, s("line", tmpl), s("regexp", pattern), attr{key: "backrefs", val: cty.True})
	} else {
		attrs = in.optional(attrs, "line", "line")
		if in.has("search_string") {
			text := in.text("search_string")
			if in.problem != "" {
				return nil, in.problem
			}
			if text == "" {
				return nil, "sets an empty search_string, which matches every line"
			}
			if strings.ContainsAny(text, "\n\r") {
				return nil, "sets a search_string with a line break, which no line of the file can contain"
			}
			attrs = append(attrs, s("regexp", regexp.QuoteMeta(text)))
		} else {
			attrs = in.optional(attrs, "regexp", "regexp", "regex")
		}
	}
	// The line as rendered, so a variable that holds a secret counts.
	for _, a := range attrs {
		if a.key == "line" && secretText(a.val.AsString()) {
			return nil, "has a line that " + looksSecret + ", such as a password or a token; a step would write it into the plan and state"
		}
	}
	in.ignore("backrefs")
	attrs, why := in.editFileArgs(attrs)
	if why != "" {
		return nil, why
	}
	return one("line", attrs)
}

func blockModule(in *input) ([]step, string) {
	attrs := editTarget(in)
	attrs = append(attrs, s("content", in.str("block", "content")))
	marker := "# {mark} ANSIBLE MANAGED BLOCK"
	if in.has("marker") {
		marker = in.str("marker")
	}
	attrs = append(attrs, s("marker", marker))
	attrs = in.optional(attrs, "marker_begin", "marker_begin")
	attrs = in.optional(attrs, "marker_end", "marker_end")
	attrs, why := in.editFileArgs(attrs)
	if why != "" {
		return nil, why
	}
	return one("block", attrs, "Keeps Ansible's marker, so the block it already wrote is the one Conn3x manages.")
}

// familySrc is a template's src that names it by the host's family.
var familySrc = regexp.MustCompile(`^([^{}]*)\{\{\s*ansible_(?:facts\.os_family|facts\[["']os_family["']\]|os_family)\s*\}\}([^{}]*)$`)

// familySrcs are the templates src names for the families at hand,
// Debian's first, which are the only families a role's circuit runs on.
// nil when src doesn't name its template by family.
func familySrcs(src, family string) []string {
	m := familySrc.FindStringSubmatch(src)
	if m == nil {
		return nil
	}
	var out []string
	for _, f := range []string{"Debian", "RedHat"} {
		if family == "" || family == f {
			out = append(out, m[1]+f+m[2])
		}
	}
	return out
}

func templateModule(in *input) ([]step, string) {
	if in.role == nil {
		in.ignore("src", "dest", "mode", "owner", "group")
		return nil, "renders a Jinja template; rewrite it in templatefile syntax (${var}, %{ if }) and use a template step"
	}
	attrs := []attr{s("destination", in.str("dest"))}
	// src: "{{ x }}" of a role default lets a caller swap in their own
	// template. The role's own value still names the role's file, now in
	// templatefile syntax, and any other value must be one in that syntax
	// too, which the variable's validation says.
	name, d := in.defaultArg("src")
	if d == nil || d.boolean || d.number || in.role.computed[name] != "" || strings.ContainsAny(d.value, "{}~") {
		name = ""
	}
	// One the role withholds, the no_log gate's every default too, would
	// print its value in the step and the variable's description.
	if name != "" && (in.role.secrets[name] > 0 || in.role.secretVia[name]) {
		return nil, "renders a template named by a role default the converter withholds, whose name would show its value; set src to the template's path"
	}
	// src named by the host's family, as memcached-{{ ansible_facts.os_family }}.conf.j2,
	// is one template per family, each converted, and the step picks by family.
	files := familySrcs(scalar(in.args["src"]), in.family)
	switch {
	case name != "":
		in.used["src"] = true
		files = []string{d.value}
	case files != nil:
		in.used["src"] = true
	default:
		files = []string{in.str("src")}
	}
	var srcs []string
	vars := map[string]string{}
	for _, f := range files {
		p := in.local("templates", f)
		if p == "" {
			return nil, in.problem
		}
		source, names, why := in.template(p)
		if why != "" {
			return nil, "renders a template that " + why + "; rewrite it in templatefile syntax (${var}, %{ if }) and use a template step"
		}
		for k, v := range names {
			if have, ok := vars[k]; ok && have != v {
				return nil, fmt.Sprintf("renders a template for each family, and both pass %q, each a different value, which the converter can't write as one step's vars yet", k)
			}
			vars[k] = v
		}
		srcs = append(srcs, moduleFile(in, source))
		if name != "" {
			in.tmplSrc = map[string]string{name: source}
		}
	}
	src := srcs[0]
	switch {
	case name != "":
		src = fmt.Sprintf(`var.%s == "%s" ? %s : var.%s`, name, quoted(d.value), src, name)
	case len(srcs) == 2:
		// A family with neither template, such as suse, fails the plan.
		src = fmt.Sprintf(`local.os_family[each.key] == "redhat" ? %s : { debian = %s }[local.os_family[each.key]]`, srcs[1], srcs[0])
	}
	attrs = append([]attr{{key: "source", raw: src}}, attrs...)
	if len(vars) > 0 {
		var lines []string
		for _, k := range slices.Sorted(maps.Keys(vars)) {
			lines = append(lines, k+" = "+vars[k])
		}
		attrs = append(attrs, attr{key: "vars", raw: "{\n" + strings.Join(lines, "\n") + "\n}"})
	}
	if m, ok := in.mode("mode"); ok {
		attrs = append(attrs, m)
	}
	if !in.bool("force", true) {
		return nil, "sets force: no, so Ansible writes the file only when it's missing; Conn3x would replace it on every apply"
	}
	if in.has("validate") {
		v, reason := fileValidate(in.str("validate"))
		if reason != "" {
			return nil, reason
		}
		attrs = append(attrs, s("validate", v))
	}
	if in.bool("backup", false) {
		attrs = append(attrs, attr{key: "backup", val: cty.True})
	}
	notes := in.modeNote()
	if in.tmplManaged {
		notes = append(notes, `TODO(convert): Change the "Ansible managed" text in this step's templates if your ansible.cfg sets ansible_managed. The converter writes ansible-core's default, which is what {{ ansible_managed }} renders when ansible.cfg doesn't set it.`)
	}
	return one("template", in.owners(attrs), notes...)
}

// fetchModule turns fetch into a fetch step. Without flat, Ansible puts
// the copy at dest/<host>/<src>, and each.key is the host here.
func fetchModule(in *input) ([]step, string) {
	src, dest := in.str("src"), in.str("dest")
	if in.problem != "" {
		return nil, in.problem
	}
	if src == "" || dest == "" {
		return nil, "needs src and dest"
	}
	if strings.Contains(src+dest, "\x00") {
		return nil, "builds src or dest from a variable; write the paths out in a fetch step"
	}
	if !strings.HasPrefix(src, "/") {
		return nil, "fetches a relative src, which Ansible finds from the login directory; give the path from /"
	}
	in.ignore("validate_checksum")
	attrs := []attr{s("src", src)}
	var notes []string
	switch {
	case !in.bool("flat", false):
		attrs = append(attrs, attr{key: "dest", raw: `"` + quoted(strings.TrimSuffix(dest, "/")) + `/${each.key}` + quoted(src) + `"`})
	case strings.HasSuffix(dest, "/"):
		attrs = append(attrs, s("dest", dest+path.Base(src)))
		notes = append(notes, "flat: every host writes the same dest, so with more than one host, put ${each.key} in it.")
	default:
		attrs = append(attrs, s("dest", dest))
		notes = append(notes, "flat: every host writes the same dest, so with more than one host, put ${each.key} in it.")
	}
	if !in.bool("fail_on_missing", true) {
		attrs = append(attrs, attr{key: "fail_on_missing", val: cty.False})
	}
	return one("fetch", attrs, notes...)
}

// supervisorctlModule turns community.general.supervisorctl into a
// supervisor_program step. Ansible fails on started or stopped for a
// program supervisord hasn't loaded, where the step loads it, which a note
// says. On absent it fails for a running program unless
// stop_before_removing, where the step stops it, so that stays for review.
func supervisorctlModule(in *input) ([]step, string) {
	// The password's value is never read.
	if in.has("username") || in.has("password") {
		in.ignore("username", "password")
		return nil, "logs in with username/password; put them in the [supervisorctl] section of the config file and point config at it, so they stay out of state and the process list"
	}
	st := in.str("state")
	switch st {
	case "restarted", "signalled":
		return nil, "is state " + st + ", an action rather than a state; supervisor_program keeps a state, so give it the revision of the step that changes the program's file as triggers, or run supervisorctl from a command step"
	case "absent":
		if !in.bool("stop_before_removing", false) {
			return nil, "removes the program without stop_before_removing, so Ansible fails on a running one, where supervisor_program stops it first; add stop_before_removing: true if that's what you want"
		}
	}
	in.ignore("stop_before_removing")
	p := supervisor.Program{
		Name:  in.str("name"),
		State: supervisor.State(st),
		Conn:  supervisor.Conn{Config: in.str("config"), ServerURL: in.str("server_url"), Path: in.str("supervisorctl_path")},
	}
	if in.problem != "" {
		return nil, in.problem
	}
	if p.Name == "all" {
		return nil, "acts on every program with name: all; give each program its own supervisor_program step"
	}
	if strings.Contains(p.Name+p.Config+p.ServerURL+p.Path, "\x00") {
		return nil, "builds an argument from a variable; write the values out in a supervisor_program step"
	}
	if err := p.Validate(); err != nil {
		return nil, "can't be a supervisor_program step: " + err.Error()
	}
	attrs := []attr{s("name", p.Name), s("state", st)}
	for _, a := range [][2]string{{"config", p.Config}, {"server_url", p.ServerURL}, {"supervisorctl_path", p.Path}} {
		if a[1] != "" {
			attrs = append(attrs, s(a[0], a[1]))
		}
	}
	var notes []string
	if st == "started" || st == "stopped" {
		notes = append(notes, "Ansible fails on a program supervisord hasn't loaded; supervisor_program runs supervisorctl reread and add for it first.")
	}
	if in.bool("wait", false) {
		notes = append(notes, "wait dropped: supervisorctl start waits for the program's startsecs, and the step fails on one that doesn't start.")
	}
	in.ignore("wait")
	return one("supervisor_program", attrs, notes...)
}

// pamdModule turns community.general.pamd into a pam_rule step. Each state
// converts where the step does what pamd does or less: pamd leaves a file
// where nothing matches alone, and the step fails there instead, naming the
// rule. What could change more than the play stays for review.
func pamdModule(in *input) ([]step, string) {
	if why := exactTask(in); why != "" {
		return nil, why
	}
	st := in.state("updated", "updated", "before", "after", "absent", "args_present", "args_absent")
	old := pam.Ref{Type: in.str("type"), Control: in.str("control"), Module: in.str("module_path")}
	newRef := pam.Ref{Type: cmp.Or(in.str("new_type"), old.Type), Control: cmp.Or(in.str("new_control"), old.Control), Module: cmp.Or(in.str("new_module_path"), old.Module)}
	renames := newRef != old
	// pamd splits each list item at spaces, keeping [...] whole, and an
	// empty list takes every argument off.
	var args []string
	if in.has("module_arguments") {
		args = []string{}
		for _, a := range in.list("module_arguments") {
			if strings.Contains(a, "[") {
				return nil, "has a bracketed module argument, which pamd splits its own way; write the pam_rule step's arguments by hand"
			}
			args = append(args, strings.Fields(a)...)
		}
	}
	in.ignore("backup")
	if in.problem != "" {
		return nil, in.problem
	}
	if old.Type == "" || old.Control == "" || old.Module == "" {
		return nil, "needs type, control and module_path to find the rule"
	}
	for _, c := range []string{old.Control, newRef.Control} {
		if pam.NormalControl(c) != c {
			return nil, fmt.Sprintf("has control %q, which pamd matches only as written; space it as [value=action value=action]", c)
		}
	}
	r := pam.Rule{Ref: old, State: pam.Present}
	if in.str("name") == "" {
		return nil, "needs name, the service file"
	}
	var notes []string
	if st != "absent" && st != "args_absent" {
		notes = append(notes, "pamd leaves the file alone when the rule it looks for isn't there; this step fails instead, naming the rule.")
	}
	switch st {
	case "updated":
		if renames {
			if args != nil {
				return nil, "changes a rule and sets its arguments at once; pamd leaves a rule that's already the new one alone, and a pam_rule step would set its arguments, so write it by hand with replace and arguments"
			}
			r.Ref, r.Replace = newRef, old.String()
		}
		r.Arguments = args
	case "before", "after":
		if !in.has("new_type") || !in.has("new_control") || !in.has("new_module_path") {
			return nil, "state " + st + " needs new_type, new_control and new_module_path, as pamd does"
		}
		if args != nil {
			return nil, "sets module_arguments with state " + st + "; pamd gives them only to a rule it inserts and leaves one that's already next to the anchor as it is, and a pam_rule step would set them on that rule too, so write it by hand with arguments"
		}
		r.Ref = newRef
		if st == "before" {
			r.Before = old.String()
		} else {
			r.After = old.String()
		}
		notes = append(notes, "pamd inserts the rule at every match of the anchor unless it's already beside it; this step inserts it once, where the anchor is in the file once, and leaves a rule that's anywhere in the file where it is.")
	case "absent":
		r.State = pam.Absent
	case "args_present", "args_absent":
		if len(args) == 0 {
			return nil, "state " + st + " needs module_arguments"
		}
		for _, a := range args {
			if strings.Count(a, "=") > 1 {
				return nil, fmt.Sprintf("has argument %q with more than one =, which pamd fails on", a)
			}
		}
		r.State, r.Arguments = pam.State(st), args
	}
	if err := r.Validate(); err != nil {
		return nil, "can't be a pam_rule step: " + err.Error()
	}
	attrs := []attr{s("service", in.str("name"))}
	if p := in.str("path"); p != "" && p != "/etc/pam.d" {
		attrs = append(attrs, s("path", p))
	}
	attrs = append(attrs, s("type", r.Type), s("control", r.Control), s("module", r.Module))
	if r.Arguments != nil {
		attrs = append(attrs, attr{key: "arguments", val: strListOrEmpty(r.Arguments)})
	}
	if r.State != pam.Present {
		attrs = append(attrs, s("state", string(r.State)))
	}
	for _, a := range []attr{s("before", r.Before), s("after", r.After), s("replace", r.Replace)} {
		if a.val.AsString() != "" {
			attrs = append(attrs, a)
		}
	}
	if in.bool("backup", false) {
		attrs = append(attrs, attr{key: "backup", val: cty.True})
	}
	return one("pam_rule", attrs, notes...)
}

func strListOrEmpty(list []string) cty.Value {
	if len(list) == 0 {
		return cty.ListValEmpty(cty.String)
	}
	return strList(list)
}

// patchModule turns ansible.posix.patch into a patch step. A src on the
// controller, Ansible's default, is read from files/ into content; with
// remote_src it stays a path on the host. Both dry-run the reverse first
// and fail on a patch that fits neither way, so the step does what the
// task does.
func patchModule(in *input) ([]step, string) {
	p := patch.Patch{
		Dest:             in.str("dest", "originalfile"),
		Basedir:          in.str("basedir"),
		IgnoreWhitespace: in.bool("ignore_whitespace", false),
		Binary:           in.bool("binary", false),
		State:            patch.State(cmp.Or(in.str("state"), "present")),
	}
	src := in.str("src", "patchfile")
	if in.has("strip") {
		n, err := strconv.Atoi(in.str("strip"))
		if err != nil {
			return nil, "has a strip that isn't a whole number"
		}
		p.Strip = n
	}
	if in.problem != "" {
		return nil, in.problem
	}
	switch {
	case src == "":
		return nil, "has no src"
	case p.Dest != "" && p.Basedir != "":
		return nil, "sets both dest and basedir; a patch step takes one, so pick dest for one file or basedir for the patch's own file names"
	case strings.Contains(src+p.Dest+p.Basedir, "\x00"):
		return nil, "builds a path from a variable; write the paths out in a patch step"
	}
	attrs := []attr{}
	if in.bool("remote_src", false) {
		p.Src = src
	} else {
		local := in.local("files", src)
		if local == "" || !in.nfcFile("src", local) {
			return nil, in.problem
		}
		if in.role != nil {
			in.copy(local)
		}
		// Validate needs to know there's content; file() reads it at plan.
		p.Content = "file"
		attrs = append(attrs, attr{key: "content", raw: "file(" + moduleFile(in, local) + ")"})
	}
	if err := p.Validate(); err != nil {
		return nil, "can't be a patch step: " + err.Error()
	}
	for _, a := range [][2]string{{"src", p.Src}, {"dest", p.Dest}, {"basedir", p.Basedir}} {
		if a[1] != "" {
			attrs = append(attrs, s(a[0], a[1]))
		}
	}
	if p.Strip != 0 {
		attrs = append(attrs, attr{key: "strip", val: cty.NumberIntVal(int64(p.Strip))})
	}
	if p.IgnoreWhitespace {
		attrs = append(attrs, attr{key: "ignore_whitespace", val: cty.True})
	}
	if p.Binary {
		attrs = append(attrs, attr{key: "binary", val: cty.True})
	}
	if p.State == patch.Absent {
		attrs = append(attrs, s("state", "absent"))
	}
	var notes []string
	if in.bool("backup", false) {
		notes = append(notes, "backup dropped: the plan shows when the patch goes in or comes out, and the step writes no .orig file.")
	}
	in.ignore("backup", "remote_src")
	return one("patch", attrs, notes...)
}

// repoDefault reads an enablerepo that is a role default x, as
// {{ x }}, {{ x | default(omit) }} or {{ x | default(omit, true) }}: a role
// default is always defined, and Ansible's dnf and yum read "" as no
// repositories, so all three are x split at commas, or none when it's "".
// It's nil, "" for any other enablerepo.
func (in *input) repoDefault() (*attr, string) {
	name, d := in.defaultArg("enablerepo")
	if n, ok := omitDefault(scalar(in.args["enablerepo"])); ok {
		if _, set := in.vars[n]; !set {
			name, d = n, in.role.defaultOrNil(n)
		}
	}
	if d == nil {
		return nil, ""
	}
	in.used["enablerepo"] = true
	if d.boolean || d.number {
		// default(omit, true) would omit false and 0, and pass anything else
		// as a repository ID.
		return nil, fmt.Sprintf("enablerepo refers to the role default %q, which is a number or true or false, not repository IDs", name)
	}
	var ids []string
	for _, id := range strings.Split(d.value, ",") {
		ids = append(ids, strings.TrimSpace(id))
	}
	if err := (pkg.Desired{Name: "x", State: pkg.Present, EnableRepositories: ids}).Validate(); d.value != "" && err != nil {
		if in.role.secretDefault(name) {
			return nil, fmt.Sprintf("can't be a package step: the role default %q, kept secret here, isn't repository IDs", name)
		}
		return nil, fmt.Sprintf("can't be a package step: %s, from the role default %q", err, name)
	}
	ref := in.role.ref(name)
	return &attr{key: "enable_repositories", raw: fmt.Sprintf(`%s == "" ? null : [for id in split(",", %s) : trimspace(id)]`, ref, ref)}, ""
}

// omitDefault is the variable in {{ x | default(omit) }} or
// {{ x | default(omit, true) }}, and whether s is one of them.
func omitDefault(s string) (string, bool) {
	inner, open := strings.CutPrefix(strings.TrimSpace(s), "{{")
	inner, closed := strings.CutSuffix(inner, "}}")
	if !open || !closed {
		return "", false
	}
	parts := splitTop(inner, "|")
	if len(parts) != 2 {
		return "", false
	}
	name := strings.TrimSpace(parts[0])
	call, isDefault := strings.CutPrefix(strings.TrimSpace(parts[1]), "default")
	args, wrapped := unwrap(strings.TrimSpace(call))
	if !identifier.MatchString(name) || !isDefault || !wrapped {
		return "", false
	}
	a := splitTop(args, ",")
	for i := range a {
		a[i] = strings.TrimSpace(a[i])
	}
	if a[0] != "omit" || len(a) > 2 || (len(a) == 2 && !slices.Contains([]string{"true", "True", "false", "False"}, a[1])) {
		return "", false
	}
	return name, true
}

var (
	rpmVersioned = regexp.MustCompile(`-[0-9]`)
	// rpmNameVersion splits dnf's NAME-VERSION or NAME-VERSION-RELEASE,
	// where the version and the release start with a digit, so a name
	// such as java-17-openjdk stays whole.
	rpmNameVersion = regexp.MustCompile(`^(.+?)-((?:[0-9]+:)?[0-9][^-]*(?:-[0-9][^-]*)?)$`)
)

func packageModule(in *input) ([]step, string) {
	names := in.list("name")
	if len(names) == 0 {
		names = in.list("pkg")
	}
	// A state from a role default maps its aliases as a literal one does.
	var stVar *attr
	st := "present"
	if v := in.stateDefault("present", "installed", "latest", "absent", "removed"); v != "" {
		stVar = &attr{key: "state", raw: fmt.Sprintf(`lookup({ installed = "present", removed = "absent" }, var.%s, var.%s)`, v, v)}
	} else {
		st = in.state("present", "present", "installed", "latest", "absent", "removed")
	}
	if alias, ok := map[string]string{"installed": "present", "removed": "absent"}[st]; ok {
		st = alias
	}
	var notes []string
	if in.mod == "apk" {
		// The step installs with apk add --no-cache already, and available
		// only picks between what's installed and what's offered.
		in.ignore("no_cache", "available")
	}
	if in.mod == "pacman" {
		// pacman -Sy then one install is a partial upgrade, which Arch
		// doesn't support, and a package step never refreshes on its own. A
		// value that isn't plainly false, such as a variable, may be true.
		off := func(k string) bool {
			return !in.has(k) || slices.Contains([]string{"false", "no", "off", "0", "n"}, strings.ToLower(in.str(k)))
		}
		if !off("update_cache") || !off("upgrade") {
			return nil, "refreshes pacman's sync databases or upgrades the whole host, which a package step never does: on Arch, refreshing for one package is a partial upgrade, which can break the host. Run pacman -Syu as its own step, then install"
		}
		in.ignore("update_cache", "upgrade")
	}
	var recommends *attr
	if in.mod == "zypper" {
		if t := in.str("type"); t != "" && t != "package" {
			return nil, "installs a " + t + ", and a package step installs packages only"
		}
		in.ignore("type")
		// Ansible's zypper leaves recommended packages out unless told not to.
		recommends = &attr{key: "install_recommends", val: cty.BoolVal(!in.bool("disable_recommends", true))}
		in.ignore("disable_recommends")
		if in.has("update_cache") {
			in.ignore("update_cache")
			notes = append(notes, "update_cache dropped: zypper refreshes a repository itself when its metadata expires.")
		}
	}
	if in.mod != "pacman" && in.has("update_cache") {
		in.ignore("update_cache", "cache_valid_time")
		note := "update_cache dropped: Conn3x refreshes the package lists when a package isn't found."
		if in.mod == "package" {
			// The converter can't tell an Arch host from a when, and
			// Conn3x never refreshes pacman's databases on its own.
			note = "update_cache dropped: Conn3x refreshes the package lists when a package isn't found, except on Arch Linux, where it never refreshes for one package; run pacman -Syu as a step of its own there."
		}
		notes = append(notes, note)
	}
	// Ansible's dnf and dnf5 read allow_downgrade only for a name with a
	// version, and apt's --allow-downgrades only matters when apt would
	// install an older version than the one there. Without a version that
	// takes a pin of 1000 or more, where the step stops with apt's error.
	downgrade := false
	if in.mod != "apk" && in.mod != "zypper" && in.has("allow_downgrade") {
		downgrade = in.bool("allow_downgrade", false) && st != "absent"
		pinned := slices.ContainsFunc(names, func(n string) bool { return strings.Contains(n, "=") })
		if downgrade && !pinned && ((in.mod == "apt" && !in.has("deb")) || (in.mod == "package" && in.family != "RedHat")) {
			notes = append(notes, "allow_downgrade dropped: with no version in the name, Ansible downgrades only when apt preferences pin an older version at priority 1000 or more, and the step then stops with apt's downgrade error.")
		}
	}
	// Which way the task writes a name with a version: apt's NAME=VERSION
	// or dnf's NAME-VERSION. A package task that can run on either family
	// is neither, since each reads the other's form as part of the name.
	rpmStyle := in.mod == "dnf" || in.mod == "dnf5" || in.mod == "yum" || (in.mod == "package" && in.family == "RedHat")
	aptStyle := in.mod == "apt" || (in.mod == "package" && in.family == "Debian")
	// A package file: apt's deb, or an .rpm path or URL in place of a name.
	var files []string
	if in.mod == "apt" && in.has("deb") {
		files = append(files, in.str("deb"))
	}
	if in.mod != "apt" && in.mod != "apk" {
		names = slices.DeleteFunc(names, func(n string) bool {
			file := strings.HasSuffix(n, ".rpm") && (strings.HasPrefix(n, "/") || strings.Contains(n, "://"))
			if file {
				files = append(files, n)
			}
			return file
		})
	}
	for i, f := range files {
		if in.problem != "" {
			return nil, in.problem
		}
		if stVar != nil {
			return nil, "takes its state from a role default with a package file; a package step installs a file with state \"present\" and removes a package by name"
		}
		name, why := packageFile(f, st)
		if why != "" {
			return nil, why
		}
		names = slices.Insert(names, i, name)
	}
	// enablerepo and default_release are for this install only, as the
	// step's are. disablerepo stays for review: dropping it could install
	// from a repository the play kept out.
	// package hands enablerepo to the host's own module, which on Debian
	// and Ubuntu is apt, which has no such argument.
	var from []attr
	if in.mod == "package" && in.has("enablerepo") && in.family != "RedHat" {
		in.used["enablerepo"] = true
		in.fail("sets enablerepo, which only Ansible's dnf and yum take, so the converter reads it on a package task only where the task runs on Red Hat family hosts alone; on Debian and Ubuntu, apt would stop on it")
	}
	if in.mod == "dnf" || in.mod == "dnf5" || in.mod == "yum" || (in.mod == "package" && in.family == "RedHat") {
		if a, why := in.repoDefault(); why != "" {
			return nil, why
		} else if a != nil {
			from = append(from, *a)
		} else if ids := in.list("enablerepo"); len(ids) > 0 {
			from = append(from, attr{key: "enable_repositories", val: strList(ids)})
			if err := (pkg.Desired{Name: "x", State: pkg.Present, EnableRepositories: ids}).Validate(); err != nil && in.problem == "" && !strings.Contains(strings.Join(ids, ""), "\x00") {
				return nil, "can't be a package step: " + err.Error()
			}
		}
	}
	if in.mod == "apt" && in.has("default_release") {
		r := in.str("default_release")
		from = append(from, s("target_release", r))
		if err := (pkg.Desired{Name: "x", State: pkg.Present, TargetRelease: r}).Validate(); err != nil && !strings.Contains(r, "\x00") {
			return nil, "can't be a package step: " + err.Error()
		}
	}
	var steps []step
	for i, n := range names {
		// With allow_downgrade, a name with a version becomes the step's
		// version, which the host ends up with, older or newer, as
		// Ansible's allow_downgrade does (#1476).
		var version string
		if downgrade && i >= len(files) && !strings.Contains(n, "\x00") {
			if b, a, ok := strings.Cut(n, "="); ok && aptStyle {
				n, version = b, a
			} else if m := rpmNameVersion.FindStringSubmatch(n); m != nil && rpmStyle {
				n, version = m[1], m[2]
			}
		}
		// A glob or '*' names no single package and cannot validate as a
		// package step. Leave the whole task for review, not a partial list.
		// Names holding \x00 are marks for variables and loop items, filled in
		// later. A name render couldn't fill already has its reason in
		// in.problem, which is more use than this one.
		if in.problem == "" && !strings.Contains(n, "\x00") && !pkg.ValidName(n) {
			if n == "*" {
				return nil, "upgrades every package, which Conn3x leaves to a scheduled job rather than a step"
			}
			return nil, "package name " + strconv.Quote(n) + " cannot be a package step"
		}
		// shortcut: a dash then a digit reads as dnf's name-version, which
		// also keeps a few real names, such as foo-2, for review.
		if downgrade && !rpmStyle && !aptStyle && i >= len(files) && !strings.Contains(n, "\x00") && rpmVersioned.MatchString(n) {
			return nil, "sets allow_downgrade with " + strconv.Quote(n) + ", which looks like a name with a version on the Red Hat family but is a package name on Debian and Ubuntu; limit the task to one family, or write a package step with name and version"
		}
		attrs := []attr{s("name", n)}
		if version != "" {
			if stVar != nil {
				return nil, "takes its state from a role default with a version in the name, and a package step's version only applies with state \"present\""
			}
			if err := (pkg.Desired{Name: n, State: pkg.State(st), Version: version}).Validate(); err != nil {
				return nil, "can't be a package step: " + err.Error()
			}
			attrs = append(attrs, s("version", version))
			if rpmStyle {
				notes = append(notes, "version: the converter read the name "+n+" and the version "+version+" from "+n+"-"+version+".")
			}
		} else if !downgrade && rpmStyle && st != "absent" && i >= len(files) && !strings.Contains(n, "\x00") && rpmNameVersion.MatchString(n) {
			// The name stays whole, which dnf installs as it would.
			notes = append(notes, "Conn3x installs "+n+" even where a newer version is there, downgrading it; without allow_downgrade, Ansible keeps the newer one.")
		}
		// The files went in at the front of names.
		if i < len(files) {
			f := files[i]
			attrs = append(attrs, s("source", f))
			notes = append(notes, "TODO(convert): Check the package name: the converter read "+n+" from the file name "+path.Base(f)+", and apply fails if the file is another package.")
		}
		switch {
		case stVar != nil:
			attrs = append(attrs, *stVar)
		case st != "present":
			attrs = append(attrs, s("state", st))
		}
		// apt's install_recommends and dnf's install_weak_deps are one setting.
		for _, k := range []string{"install_recommends", "install_weak_deps"} {
			if in.has(k) {
				attrs = append(attrs, attr{key: "install_recommends", val: cty.BoolVal(in.bool(k, true))})
			}
		}
		if recommends != nil && st != "absent" {
			attrs = append(attrs, *recommends)
		}
		if st != "absent" {
			attrs = append(attrs, from...)
		}
		steps = append(steps, step{module: "package", attrs: attrs, notes: notes, suffix: n})
		notes = nil
	}
	if len(steps) == 0 && notes != nil && !in.has("state") {
		// Only update_cache: nothing for a step to do.
		return []step{{notes: notes}}, ""
	}
	if len(steps) == 0 && in.problem != "" {
		// Such as a name whose facts fill in past maxDefaultBytes.
		return nil, in.problem
	}
	if len(steps) == 0 {
		return nil, "names no package"
	}
	return steps, ""
}

// packageFile is the package name for a step that installs the .deb or
// .rpm at f, read from its file name, or why the task stays for review.
func packageFile(f, st string) (string, string) {
	switch {
	case strings.Contains(f, "://"):
		return "", "installs " + f + " from a URL; Conn3x installs only what it can verify, so download it with a download step and its sha256, then install it from that path with a package step's source"
	case strings.Contains(f, "\x00"):
		return "", "builds the package file's path from a variable; write the path out in a package step's source"
	case st != "present":
		return "", "sets state " + st + " with a package file; a package step installs a file with state \"present\" and removes a package by name"
	}
	name := packageFileName(path.Base(f))
	if name == "" {
		return "", "installs " + f + ", whose file name isn't NAME_VERSION_ARCH.deb or NAME-VERSION-RELEASE.ARCH.rpm, so the converter can't tell the package's name; write a package step with name and source"
	}
	if err := (pkg.Desired{Name: name, State: pkg.Present, Source: f}).Validate(); err != nil {
		return "", "can't be a package step: " + err.Error()
	}
	return name, ""
}

// packageFileName is the package name in a file name that follows the
// usual pattern, NAME_VERSION_ARCH.deb or NAME-VERSION-RELEASE.ARCH.rpm,
// or "".
func packageFileName(base string) string {
	if b, ok := strings.CutSuffix(base, ".deb"); ok {
		if f := strings.Split(b, "_"); len(f) == 3 && f[0] != "" && f[1] != "" && f[2] != "" {
			return f[0]
		}
		return ""
	}
	b, ok := strings.CutSuffix(base, ".rpm")
	i := strings.LastIndex(b, ".")
	if !ok || i < 0 {
		return ""
	}
	nvr := strings.Split(b[:i], "-")
	if len(nvr) < 3 || slices.Contains(nvr, "") {
		return ""
	}
	return strings.Join(nvr[:len(nvr)-2], "-")
}

func serviceModule(in *input) ([]step, string) {
	attrs := []attr{s("name", in.str("name"))}
	if v := in.stateDefault("started", "stopped"); v != "" {
		attrs = append(attrs, attr{key: "state", raw: "var." + v})
	} else if in.has("state") {
		if st := in.str("state"); st == "restarted" || st == "reloaded" {
			in.fail(fmt.Sprintf("state %q bounces the service on every run; in Conn3x a restart belongs in a handler, notified by the step that changes the config, or a service_action step where it must happen at that point", st))
		}
		st := in.state("", "started", "stopped")
		attrs = append(attrs, s("state", st))
	}
	if v, d := in.defaultArg("enabled"); d != nil && d.boolean {
		// The variable is a bool already, as the step's enabled is.
		in.used["enabled"] = true
		attrs = append(attrs, attr{key: "enabled", raw: "var." + v})
	} else if in.has("enabled") {
		attrs = append(attrs, attr{key: "enabled", val: cty.BoolVal(in.bool("enabled", false))})
	}
	if in.has("masked") {
		attrs = append(attrs, attr{key: "masked", val: cty.BoolVal(in.bool("masked", false))})
	}
	var notes []string
	if in.has("daemon_reload") {
		in.ignore("daemon_reload")
		notes = append(notes, "daemon_reload dropped: Conn3x reloads systemd when a unit file changed.")
	}
	return one("service", attrs, notes...)
}

func userModule(in *input) ([]step, string) {
	in.state("present", "present")
	attrs := []attr{s("name", in.str("name"))}
	if in.has("uid") {
		attrs = append(attrs, in.number("uid"))
	}
	attrs = in.optional(attrs, "group", "group")
	if in.has("groups") {
		appendGroups := in.bool("append", false)
		var vals []cty.Value
		for _, g := range in.list("groups") {
			vals = append(vals, cty.StringVal(g))
		}
		if len(vals) > 0 {
			attrs = append(attrs, attr{key: "groups", val: cty.ListVal(vals)})
			if appendGroups {
				attrs = append(attrs, attr{key: "append", val: cty.True})
			}
		}
	}
	attrs = in.optional(attrs, "home", "home")
	attrs = in.optional(attrs, "shell", "shell")
	attrs = in.optional(attrs, "comment", "comment")
	if in.has("system") {
		attrs = append(attrs, attr{key: "system", val: cty.BoolVal(in.bool("system", false))})
	}
	if in.has("password_lock") {
		attrs = append(attrs, attr{key: "locked", val: cty.BoolVal(in.bool("password_lock", false))})
	}
	// Ansible's password_expire_* are chage's -m, -M and -W, with -1 for no
	// limit, as the step takes them.
	for _, m := range [][2]string{{"password_expire_min", "password_min_days"}, {"password_expire_max", "password_max_days"}, {"password_expire_warn", "password_warn_days"}} {
		from, to := m[0], m[1]
		if !in.has(from) {
			continue
		}
		v := in.str(from)
		n, err := strconv.Atoi(v)
		if in.problem == "" && (err != nil || n < -1) {
			return nil, fmt.Sprintf("sets %s %q, which isn't a number of days or -1", from, v)
		}
		attrs = append(attrs, attr{key: to, val: cty.NumberIntVal(int64(n))})
	}
	// expires is seconds since 1970; Ansible compares only the date it
	// falls on in UTC, and a negative one removes the expiry.
	if in.has("expires") {
		e := in.str("expires")
		f, err := strconv.ParseFloat(e, 64)
		if in.problem == "" && (err != nil || math.IsNaN(f) || math.IsInf(f, 0)) {
			return nil, fmt.Sprintf("sets expires %q, which isn't a number of seconds since 1970", e)
		}
		date := ""
		if f >= 0 {
			date = time.Unix(int64(math.Floor(f)), 0).UTC().Format(time.DateOnly)
		}
		attrs = append(attrs, s("expires", date))
	}
	// createhome is Ansible's older name for create_home.
	for _, k := range []string{"create_home", "createhome"} {
		if in.has(k) && !in.bool(k, true) {
			attrs = append(attrs, attr{key: "create_home", val: cty.False})
			break
		}
	}
	in.ignore("create_home", "createhome")
	// Ansible's password is already a crypt hash. It's never read, so it
	// can't end up in the output.
	var notes []string
	if in.has("password") {
		note := "TODO(convert): Set password_hash_wo from an ephemeral variable holding the task's password, which is a crypt hash. It isn't copied here."
		if in.str("update_password") == "on_create" {
			note += " Add password_on_create = true, as the task had update_password: on_create."
		}
		notes = append(notes, note)
	}
	in.ignore("password", "update_password")
	return one("user", attrs, notes...)
}

func groupModule(in *input) ([]step, string) {
	in.state("present", "present")
	attrs := []attr{s("name", in.str("name"))}
	if in.has("gid") {
		attrs = append(attrs, in.number("gid"))
	}
	if in.has("system") {
		attrs = append(attrs, attr{key: "system", val: cty.BoolVal(in.bool("system", false))})
	}
	return one("group", attrs)
}

func authorizedKeyModule(in *input) ([]step, string) {
	in.state("present", "present")
	raw := in.str("key")
	exclusive := in.has("exclusive") && in.bool("exclusive", false)
	opts, hasOpts := in.str("key_options"), in.has("key_options")
	if hasOpts && exclusive {
		return nil, "sets key_options with exclusive, which the converter can't translate yet"
	}
	key := s("key", raw)
	switch {
	case !strings.Contains(raw, "\x00"):
		// Ansible drops blank lines and # comments from key first.
		var lines []string
		for _, l := range strings.Split(raw, "\n") {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
				lines = append(lines, l)
			}
		}
		if len(lines) > 1 && !exclusive {
			return nil, fmt.Sprintf("gives %d keys without exclusive, and an authorized_key step takes one; make a task for each key", len(lines))
		}
		if hasOpts {
			for i, l := range lines {
				line, err := keyWithOptions(opts, l)
				if err != nil {
					return nil, err.Error()
				}
				lines[i] = line
			}
			key = s("key", strings.Join(lines, "\n"))
		}
	case hasOpts:
		// A key from a variable may hold any number of lines, so the
		// options go on each through an expression that skips blank and #
		// lines, as Ansible does. Options already on such a key stay.
		key = keyOptionsExpr(opts, raw)
	}
	attrs := []attr{s("user", in.str("user")), key}
	// exclusive keeps only this task's keys, which key may hold one per
	// line, as Ansible reads it.
	if exclusive {
		attrs = append(attrs, attr{key: "exclusive", val: cty.True})
	}
	return one("authorized_key", attrs)
}

// keyOptionsExpr puts opts on each key line of a key from a variable,
// skipping blank and # lines.
func keyOptionsExpr(opts, raw string) attr {
	return attr{key: "key", raw: fmt.Sprintf(`join("\n", [for k in split("\n", %s) : "%s ${trimspace(k)}" if trimspace(k) != "" && !startswith(trimspace(k), "#")])`, markTemplate(raw), quoted(opts))}
}

// keyWithOptions is a key line with opts in place of any options it had:
// Ansible's key_options replaces them rather than adding to them, and two
// option fields aren't a key line.
func keyWithOptions(opts, line string) (string, error) {
	pub, comment, _, _, err := gossh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return "", fmt.Errorf("sets key_options, and key %q isn't a public key the converter can read", line)
	}
	out := strings.TrimSpace(string(gossh.MarshalAuthorizedKey(pub)))
	if comment != "" {
		out += " " + comment
	}
	return opts + " " + out, nil
}

var cronName = regexp.MustCompile(`[^A-Za-z0-9_-]+`)

func cronModule(in *input) ([]step, string) {
	in.state("present", "present")
	// A relative cron_file is a file in /etc/cron.d, where a cron step keeps
	// its job; the step owns the whole file, so the file can't be shared.
	cronFile := in.str("cron_file")
	switch {
	case !in.has("cron_file"):
	case cronFile == "" || cronName.MatchString(cronFile):
		return nil, "writes to cron_file " + strconv.Quote(cronFile) + "; a cron step's name, its file in /etc/cron.d, takes only letters, digits, - and _"
	case in.cronTasks > 1 || in.loop:
		return nil, "writes to cron_file " + strconv.Quote(cronFile) + " more than once in the play; a cron step owns its whole file, so give each job a file of its own"
	case !in.has("user"):
		return nil, "sets cron_file without user, which Ansible requires"
	}
	schedule := ""
	if in.has("special_time") {
		schedule = "@" + in.str("special_time")
	} else {
		var fields []string
		for _, k := range []string{"minute", "hour", "day", "month", "weekday"} {
			v := "*"
			if in.has(k) {
				v = in.str(k)
			}
			fields = append(fields, v)
		}
		schedule = strings.Join(fields, " ")
	}
	name := strings.Trim(cronName.ReplaceAllString(in.str("name"), "-"), "-")
	if cronFile != "" {
		name = cronFile
	}
	attrs := []attr{s("name", name), s("schedule", schedule), s("command", in.str("job"))}
	attrs = in.optional(attrs, "user", "user")
	if cronFile != "" {
		return one("cron", attrs)
	}
	// 0600: a crontab job is private to its user and root, and stays so.
	attrs = append(attrs, s("mode", "0600"))
	return one("cron", attrs, "Conn3x keeps the job in /etc/cron.d, 0600, rather than the user's crontab.",
		fmt.Sprintf("TODO(convert): Delete the \"#Ansible: %s\" job Ansible left in the user's crontab, or it runs twice.", in.str("name")))
}

func sysctlModule(in *input) ([]step, string) {
	in.state("present", "present")
	in.ignore("reload", "sysctl_set")
	name := in.str("name")
	attrs := []attr{s("name", name), s("value", in.str("value"))}
	if !in.has("sysctl_file") {
		return one("sysctl", attrs)
	}
	// The step keeps the setting in a file of its own, and sets the running
	// value, so the task converts; the old file still holds its line.
	file, ours := in.str("sysctl_file"), "its own file in /etc/sysctl.d"
	if !strings.ContainsAny(name+file, "\x00{") {
		ours = system.Sysctl{Key: name}.Path()
	}
	if strings.ContainsAny(file, "\x00{") {
		file = "the file the task names"
	}
	return one("sysctl", attrs, fmt.Sprintf("Ansible kept this setting in %s; a sysctl step keeps it in %s. Take the line out of %s: at boot these files are applied in name order, so a later file's value wins.", file, ours, file))
}

// htpasswdModule converts community.general.htpasswd. The password is never
// read, so it can't end up in the output.
func htpasswdModule(in *input) ([]step, string) {
	if st := in.str("state"); st != "" && st != "present" {
		return nil, fmt.Sprintf("has state %q; the htpasswd step takes its line out only when the step is removed with on_remove = \"delete\"", st)
	}
	attrs := []attr{s("path", in.str("path", "dest", "destfile")), s("name", in.str("name", "username"))}
	// Ansible creates a missing file unless create is false.
	if in.bool("create", true) {
		attrs = append(attrs, attr{key: "create", val: cty.True})
	}
	if m, ok := in.mode("mode"); ok {
		attrs = append(attrs, m)
	}
	attrs = in.optional(attrs, "owner", "owner")
	attrs = in.optional(attrs, "group", "group")
	scheme := in.str("hash_scheme", "crypt_scheme")
	if scheme == "" {
		scheme = "apr_md5_crypt"
	}
	notes := []string{"TODO(convert): Set password_wo from an ephemeral variable. The task's password isn't copied here."}
	if scheme != "bcrypt" {
		notes = append(notes, "Conn3x hashes the password with bcrypt, where the task used "+scheme+". Apache reads bcrypt; check that anything else reading this file does too.")
	}
	in.ignore("password")
	return one("htpasswd", attrs, notes...)
}

// redhatSubscriptionModule converts community.general.redhat_subscription.
// The activation key and password are never read, so neither can reach the
// output: a TODO asks for the write-only argument instead.
func redhatSubscriptionModule(in *input) ([]step, string) {
	if why := exactTask(in); why != "" {
		return nil, why
	}
	if st := in.str("state"); st != "" && st != "present" {
		return nil, fmt.Sprintf("has state %q; rhel_subscription unregisters a host only when the step is removed with on_remove = \"delete\"", st)
	}
	key, pw := in.has("activationkey"), in.has("password")
	in.ignore("activationkey", "password")
	switch {
	case key && pw:
		return nil, "sets both activationkey and password; a rhel_subscription step registers with one or the other"
	case key && !in.has("org_id"):
		return nil, "sets activationkey without org_id, which registering with a key needs"
	case key && in.has("username"):
		return nil, "sets username with activationkey, and rhel_subscription takes username only with a password"
	case pw && !in.has("username"):
		return nil, "sets password without username"
	case !key && !pw:
		return nil, "sets neither activationkey nor password, so rhel_subscription has nothing to register with"
	}
	attrs := in.optional(nil, "org_id", "org_id")
	attrs = in.optional(attrs, "username", "username")
	note := "TODO(convert): Set activation_key_wo from an ephemeral variable. The task's activationkey isn't copied here."
	if pw {
		note = "TODO(convert): Set password_wo from an ephemeral variable. The task's password isn't copied here."
	}
	return one("rhel_subscription", attrs, note)
}

// pgDatabaseModule converts community.postgresql.postgresql_db. The step
// talks to the local server through psql, so connection options stay for a
// person.
func pgDatabaseModule(in *input) ([]step, string) {
	if st := in.str("state"); st != "" && st != "present" {
		return nil, fmt.Sprintf("has state %q; postgresql_database only makes a database, and drops it only when the step is removed with on_remove = \"delete\"", st)
	}
	if k := in.pgUnmodelled("template", "lc_collate", "lc_ctype", "icu_locale", "locale_provider", "conn_limit", "tablespace", "comment", "force", "target", "target_opts", "maintenance_db"); k != "" {
		return nil, "sets " + k + ", which postgresql_database doesn't offer yet"
	}
	attrs := []attr{s("name", in.str("name", "db", "datname"))}
	attrs = in.optional(attrs, "owner", "owner")
	attrs = in.optional(attrs, "encoding", "encoding")
	return one("postgresql_database", attrs)
}

// pgExtensionModule converts community.postgresql.postgresql_ext.
func pgExtensionModule(in *input) ([]step, string) {
	if st := in.str("state"); st != "" && st != "present" {
		return nil, fmt.Sprintf("has state %q; postgresql_extension only makes an extension, and drops it only when the step is removed with on_remove = \"delete\"", st)
	}
	if in.str("version") == "latest" {
		return nil, "has version latest, which postgresql_extension doesn't offer yet; give the version to install"
	}
	if k := in.pgUnmodelled("comment"); k != "" {
		return nil, "sets " + k + ", which postgresql_extension doesn't offer yet"
	}
	in.ignore("trust_input")
	attrs := []attr{s("name", in.str("ext", "name")), s("database", in.str("login_db", "db"))}
	attrs = in.optional(attrs, "schema", "schema")
	attrs = in.optional(attrs, "version", "version")
	if in.bool("cascade", false) {
		attrs = append(attrs, attr{key: "cascade", val: cty.True})
	}
	return one("postgresql_extension", attrs)
}

// pgSchemaModule converts community.postgresql.postgresql_schema.
// Ansible's login_db defaults to postgres, so a task without one makes the
// schema there, and so does the step.
func pgSchemaModule(in *input) ([]step, string) {
	if st := in.str("state"); st != "" && st != "present" {
		return nil, fmt.Sprintf("has state %q; postgresql_schema only makes a schema, and drops it only when the step is removed with on_remove = \"delete\"", st)
	}
	if in.bool("cascade_drop", false) {
		return nil, "sets cascade_drop, and postgresql_schema drops a schema only without CASCADE"
	}
	if k := in.pgUnmodelled("comment"); k != "" {
		return nil, "sets " + k + ", which postgresql_schema doesn't offer yet"
	}
	in.ignore("trust_input", "cascade_drop")
	database := in.str("login_db", "db", "database")
	if database == "" {
		database = "postgres"
	}
	attrs := []attr{s("name", in.str("name", "schema")), s("database", database)}
	attrs = in.optional(attrs, "owner", "owner")
	return one("postgresql_schema", attrs)
}

// pgSettingModule converts community.postgresql.postgresql_alter_system,
// and postgresql_set, which it replaced: param or name, and value.
// Settings are server-wide, so login_db makes no difference.
func pgSettingModule(in *input) ([]step, string) {
	value := in.str("value")
	if value == "_RESET" {
		return nil, "resets the setting; postgresql_setting does that only when the step is removed with on_remove = \"delete\""
	}
	if in.has("reset") {
		return nil, "sets reset, which postgresql_setting doesn't offer; remove the step with on_remove = \"delete\" instead"
	}
	if k := in.pgUnmodelled(); k != "" {
		return nil, "sets " + k + ", which postgresql_setting doesn't offer yet"
	}
	in.ignore("trust_input", "login_db", "db")
	return one("postgresql_setting", []attr{s("name", in.str("param", "name")), s("value", value)})
}

// pgAttributes are the role attributes postgresql_role's attributes sets
// exactly.
var pgAttributes = []string{"SUPERUSER", "CREATEDB", "CREATEROLE", "REPLICATION", "BYPASSRLS"}

// pgRoleModule converts community.postgresql.postgresql_user.
func pgRoleModule(in *input) ([]step, string) {
	if st := in.str("state"); st != "" && st != "present" {
		return nil, fmt.Sprintf("has state %q; postgresql_role only makes a role, and drops it only when the step is removed with on_remove = \"delete\"", st)
	}
	if in.has("encrypted") && !in.bool("encrypted", true) {
		return nil, "stores the password unencrypted; postgresql_role always sends a SCRAM-SHA-256 verifier"
	}
	if in.bool("no_password_changes", false) {
		return nil, "sets no_password_changes, so Ansible sets the password only on a new role; postgresql_role sets it whenever password_wo changes"
	}
	if k := in.pgUnmodelled("expires", "conn_limit", "comment", "groups", "fail_on_user", "trust_input"); k != "" {
		return nil, "sets " + k + ", which postgresql_role doesn't offer yet"
	}
	attrs := []attr{s("name", in.str("name", "user"))}
	var notes []string
	if in.has("priv") {
		grants, why := pgPriv(in.str("db"), in.str("priv"))
		if why != "" {
			return nil, why
		}
		attrs = append(attrs, attr{key: "database_grants", val: grants})
		notes = append(notes, "database_grants is the role's whole list: privileges it has on other databases are revoked, where Ansible only added these.")
	}
	in.ignore("db")
	if in.has("role_attr_flags") {
		login, set, why := pgFlags(in.str("role_attr_flags"))
		if why != "" {
			return nil, why
		}
		if login != nil {
			attrs = append(attrs, attr{key: "login", val: cty.BoolVal(*login)})
		}
		if set != nil {
			vals := []cty.Value{}
			for _, a := range set {
				vals = append(vals, cty.StringVal(a))
			}
			v := cty.ListValEmpty(cty.String)
			if len(vals) > 0 {
				v = cty.ListVal(vals)
			}
			attrs = append(attrs, attr{key: "attributes", val: v})
		}
	}
	if in.has("password") {
		notes = append(notes, "TODO(convert): Set password_wo from an ephemeral variable. The task's password isn't copied here.")
	}
	// Never read, so a password can't end up in the output.
	in.ignore("password", "encrypted", "no_password_changes")
	return one("postgresql_role", attrs, notes...)
}

// pgPriv reads postgresql_user's priv, such as "CONNECT/TEMP", on db as
// database_grants. A table:PRIV element is for one table, which
// postgresql_role doesn't grant on, and stays for a person.
func pgPriv(db, priv string) (cty.Value, string) {
	if db == "" {
		return cty.NilVal, "sets priv without db, which Ansible needs to know where to grant"
	}
	var privs []cty.Value
	for _, p := range strings.Split(strings.ToUpper(priv), "/") {
		if strings.Contains(p, ":") {
			return cty.NilVal, "grants privileges on a single table with priv, which postgresql_role doesn't manage; table_grants covers every table in a schema"
		}
		for _, one := range strings.Split(p, ",") {
			switch one = strings.TrimSpace(one); one {
			case "ALL", "ALL PRIVILEGES":
				privs = append(privs, cty.StringVal("CONNECT"), cty.StringVal("CREATE"), cty.StringVal("TEMPORARY"))
			case "TEMP", "TEMPORARY":
				privs = append(privs, cty.StringVal("TEMPORARY"))
			case "CONNECT", "CREATE":
				privs = append(privs, cty.StringVal(one))
			case "":
			default:
				return cty.NilVal, fmt.Sprintf("grants %s with priv, which isn't a database privilege postgresql_role grants", one)
			}
		}
	}
	if len(privs) == 0 {
		return cty.NilVal, "sets an empty priv"
	}
	return cty.MapVal(map[string]cty.Value{db: cty.ListVal(privs)}), ""
}

// pgPrivsModule leaves community.postgresql.postgresql_privs for a person:
// its grants belong on the role's own step, which owns the whole list.
func pgPrivsModule(in *input) ([]step, string) {
	if in.has("grant_option") {
		return nil, "sets grant_option, which Conn3x doesn't manage yet"
	}
	return nil, "grants privileges in a task of its own; Conn3x keeps a role's grants on its postgresql_role step, as database_grants, schema_grants and table_grants, so move them there"
}

// pgUnmodelled names the first of keys the task sets, or a login_ or
// connection option, which the steps don't take: they run psql on the host.
func (in *input) pgUnmodelled(keys ...string) string {
	keys = append(keys, "login_host", "login_user", "login_password", "login_unix_socket", "port", "session_role", "ssl_mode", "ca_cert", "ssl_cert", "ssl_key", "connect_params")
	for _, k := range keys {
		if in.has(k) {
			return k
		}
	}
	return ""
}

// pgFlags reads role_attr_flags. Ansible changes only the attributes it
// names, but postgresql_role's attributes is exact, so the flags convert to
// it only when they name all five, each as X or NOX. LOGIN or NOLOGIN sets
// login. Anything else is left for a person.
func pgFlags(flags string) (login *bool, set []string, why string) {
	named := map[string]bool{}
	for _, f := range strings.Split(strings.ToUpper(flags), ",") {
		f = strings.TrimSpace(f)
		on := !strings.HasPrefix(f, "NO")
		base := strings.TrimPrefix(f, "NO")
		switch {
		case f == "":
		case base == "LOGIN":
			login = &on
		case slices.Contains(pgAttributes, base):
			named[base] = on
		default:
			return nil, nil, fmt.Sprintf("sets the role flag %s, which postgresql_role doesn't offer yet", f)
		}
	}
	if len(named) == 0 {
		return login, nil, ""
	}
	if len(named) < len(pgAttributes) {
		return nil, nil, "names only some of SUPERUSER, CREATEDB, CREATEROLE, REPLICATION and BYPASSRLS in role_attr_flags; Ansible leaves the rest as they are, but postgresql_role's attributes is the exact list, so name all five, each as X or NOX, or set attributes by hand"
	}
	set = []string{}
	for _, a := range pgAttributes {
		if named[a] {
			set = append(set, a)
		}
	}
	return login, set, ""
}

// mysqlUnmodelled names the first of keys the task sets, or a login_ or
// connection option, which the steps don't take: they use the client on the
// server's socket.
func (in *input) mysqlUnmodelled(keys ...string) string {
	keys = append(keys, "login_host", "login_user", "login_password", "login_port", "login_unix_socket", "config_file", "client_cert", "client_key", "ca_cert", "check_hostname", "check_implicit_admin", "config_overrides_defaults")
	for _, k := range keys {
		if in.has(k) {
			return k
		}
	}
	return ""
}

// mysqlDatabaseModule converts community.mysql.mysql_db.
func mysqlDatabaseModule(in *input) ([]step, string) {
	if st := in.str("state"); st != "" && st != "present" {
		return nil, fmt.Sprintf("has state %q; mysql_database only makes a database, and drops it only when the step is removed with on_remove = \"delete\"", st)
	}
	if k := in.mysqlUnmodelled("target", "single_transaction", "quick", "ignore_tables", "hex_blob", "force", "master_data", "skip_lock_tables", "dump_extra_args", "use_shell", "unsafe_login_password", "restrict_config_file", "chdir", "pipefail", "sql_log_bin"); k != "" {
		return nil, "sets " + k + ", which mysql_database doesn't offer yet"
	}
	attrs := []attr{s("name", in.str("name", "db"))}
	attrs = in.optional(attrs, "charset", "encoding")
	attrs = in.optional(attrs, "collation", "collation")
	return one("mysql_database", attrs)
}

// mysqlUserModule converts community.mysql.mysql_user. Only database-level
// privileges convert, since those are what the step's grants holds.
// mysqlVariableModule converts mysql_variables, from community.mysql or
// ansible.mysql: variable, value and mode.
func mysqlVariableModule(in *input) ([]step, string) {
	if k := in.mysqlUnmodelled(); k != "" {
		return nil, "sets " + k + ", which mysql_variable doesn't offer yet"
	}
	if !in.has("value") {
		return nil, "has no value, so Ansible only reads the variable"
	}
	name, value := in.str("variable"), in.str("value")
	if in.problem != "" {
		return nil, in.problem
	}
	attrs := []attr{s("name", name), s("value", value)}
	switch mode := in.str("mode"); mode {
	case "", "global":
	case "persist", "persist_only":
		attrs = append(attrs, s("mode", mode))
	default:
		return nil, fmt.Sprintf("has mode %q, which Ansible refuses", mode)
	}
	var notes []string
	if sizeSuffixed.MatchString(strings.TrimSpace(value)) {
		notes = append(notes, "Ansible sends "+value+" to SET as a string, which MySQL refuses for a number; mysql_variable turns the suffix into bytes, so this step sets it where the task failed.")
	}
	return one("mysql_variable", attrs, notes...)
}

// sizeSuffixed is a value with a K, M, G or T suffix, as my.cnf takes it.
var sizeSuffixed = regexp.MustCompile(`^(?i)\d+[KMGT]$`)

func mysqlUserModule(in *input) ([]step, string) {
	if st := in.str("state"); st != "" && st != "present" {
		return nil, fmt.Sprintf("has state %q; mysql_user only makes a user, and drops it only when the step is removed with on_remove = \"delete\"", st)
	}
	if in.bool("append_privs", false) {
		return nil, "sets append_privs, so Ansible adds to the user's privileges; mysql_user's grants is the exact list, so list them all or set grants by hand"
	}
	if in.has("encrypted") && in.bool("encrypted", false) {
		return nil, "gives the password already hashed; mysql_user takes the password itself in password_wo"
	}
	if st := in.str("update_password"); st != "" && st != "always" {
		return nil, fmt.Sprintf("has update_password %q; mysql_user sets the password whenever password_wo changes", st)
	}
	if k := in.mysqlUnmodelled("host_all", "plugin", "plugin_hash_string", "plugin_auth_string", "salt", "resource_limits", "tls_requires", "subtract_privs", "column_case_sensitive", "password_expire", "password_expire_interval", "attributes", "force_context", "session_vars", "sql_log_bin"); k != "" {
		return nil, "sets " + k + ", which mysql_user doesn't offer yet"
	}
	name := in.str("name", "user")
	if l := strings.ToLower(name); l == "root" || strings.HasPrefix(l, "mysql.") || strings.HasPrefix(l, "mariadb.") {
		return nil, fmt.Sprintf("manages %s, an account the server itself needs, which mysql_user won't touch", name)
	}
	attrs := []attr{s("name", name)}
	attrs = in.optional(attrs, "host", "host")
	var notes []string
	if in.has("priv") {
		grants, why := in.mysqlGrants()
		if why != "" {
			return nil, why
		}
		attrs = append(attrs, attr{key: "grants", val: grants})
		notes = append(notes, "Ansible also took away global and table privileges priv didn't list; mysql_user changes only database-level ones.")
	}
	if in.has("password") {
		notes = append(notes, "TODO(convert): Set password_wo from an ephemeral variable. The task's password isn't copied here.")
	}
	// Never read, so a password can't end up in the output.
	in.ignore("password", "encrypted", "update_password", "append_privs")
	return one("mysql_user", attrs, notes...)
}

// mysqlGrants reads priv, as "app.*:ALL/logs.*:SELECT,INSERT" or as a map of
// the same, into grants. *.*:USAGE, which grants nothing, is dropped.
func (in *input) mysqlGrants() (cty.Value, string) {
	n := in.args["priv"]
	in.used["priv"] = true
	var parts [][2]string
	switch n.Kind {
	case yaml.ScalarNode:
		for _, p := range strings.Split(in.render("priv", n.Value), "/") {
			on, privs, ok := strings.Cut(p, ":")
			if !ok {
				return cty.NilVal, fmt.Sprintf("has a priv part %q with no privileges after a colon", p)
			}
			parts = append(parts, [2]string{on, privs})
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			parts = append(parts, [2]string{in.render("priv", n.Content[i].Value), in.render("priv", n.Content[i+1].Value)})
		}
	default:
		return cty.NilVal, "has a priv that isn't a string or a map"
	}
	grants := map[string]cty.Value{}
	for _, p := range parts {
		on, privs := strings.TrimSpace(p[0]), strings.ToUpper(strings.TrimSpace(p[1]))
		if on == "*.*" && privs == "USAGE" {
			continue
		}
		db, table, _ := strings.Cut(on, ".")
		db = strings.Trim(db, "`")
		if table != "*" || db == "*" || db == "" {
			return cty.NilVal, fmt.Sprintf("grants on %s; mysql_user's grants holds only database-level privileges, as app.*", on)
		}
		if _, dup := grants[db]; dup {
			return cty.NilVal, fmt.Sprintf("grants on %s twice", on)
		}
		var vals []cty.Value
		for _, pr := range strings.Split(privs, ",") {
			pr = strings.Join(strings.Fields(pr), " ")
			if pr == "ALL" {
				pr = "ALL PRIVILEGES"
			}
			if !slices.Contains(mysql.Privileges, pr) {
				return cty.NilVal, fmt.Sprintf("grants %s on %s, which mysql_user doesn't offer yet", pr, on)
			}
			vals = append(vals, cty.StringVal(pr))
		}
		if len(vals) > 1 && slices.ContainsFunc(vals, func(v cty.Value) bool { return v.AsString() == "ALL PRIVILEGES" }) {
			return cty.NilVal, fmt.Sprintf("grants ALL with others on %s; mysql_user needs ALL PRIVILEGES alone", on)
		}
		grants[db] = cty.ListVal(vals)
	}
	if len(grants) == 0 {
		return cty.MapValEmpty(cty.List(cty.String)), ""
	}
	return cty.MapVal(grants), ""
}

func nameOnly(module string) func(*input) ([]step, string) {
	return func(in *input) ([]step, string) {
		in.ignore("use")
		return one(module, []attr{s("name", in.str("name"))})
	}
}

func firewalldModule(in *input) ([]step, string) {
	in.state("enabled", "enabled")
	if !in.bool("permanent", false) || !in.bool("immediate", false) {
		return nil, "doesn't set both permanent and immediate; Conn3x always changes both"
	}
	attrs := in.optional(nil, "zone", "zone")
	attrs = in.optional(attrs, "service", "service")
	attrs = in.optional(attrs, "port", "port")
	attrs = in.optional(attrs, "rich_rule", "rich_rule")
	attrs = in.optional(attrs, "source", "source")
	f := firewall.Firewalld{Zone: in.str("zone"), Service: in.str("service"), Port: in.str("port"), RichRule: in.str("rich_rule"), Source: in.str("source")}
	// A mark is a loop item or a variable; each written item is checked on its own.
	if !strings.Contains(f.Zone+f.Service+f.Port+f.RichRule+f.Source, "\x00") {
		if err := f.Validate(); err != nil {
			if p, _, _ := strings.Cut(f.Port, "/"); strings.ContainsFunc(p, unicode.IsLetter) {
				return nil, fmt.Sprintf("has port %q, a service name firewalld looks up in the host's /etc/services; write the port number, or use service for a firewalld service", f.Port)
			}
			return nil, "can't be a firewalld step: " + err.Error()
		}
	}
	return one("firewalld", attrs)
}

// ufwSettingsModule converts a ufw task that changes ufw itself: state
// enabled or disabled, default (or policy) with direction, which Ansible
// takes as incoming when it's left out, and logging.
func ufwSettingsModule(in *input) ([]step, string) {
	var attrs []attr
	switch st := in.str("state"); st {
	case "":
	case "enabled", "disabled":
		attrs = append(attrs, attr{key: "enabled", val: cty.BoolVal(st == "enabled")})
	default:
		return nil, fmt.Sprintf("has state %s, which ufw_settings doesn't do; use a command step", st)
	}
	if p := in.str("default", "policy"); p != "" {
		dir := in.str("direction")
		switch dir {
		case "", "incoming":
			dir = "incoming"
		case "outgoing", "routed":
		default:
			return nil, fmt.Sprintf("sets default with direction %s, which Ansible refuses; it takes incoming, outgoing or routed", dir)
		}
		attrs = append(attrs, s("default_"+dir, p))
	}
	if in.has("logging") {
		lv := in.str("logging")
		if in.args["logging"].Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle|yaml.LiteralStyle|yaml.FoldedStyle) == 0 {
			// YAML reads a bare on, yes or true as a boolean, and Ansible
			// turns that back into the one choice it can be: on, or off.
			switch lv {
			case "on", "On", "ON", "yes", "Yes", "YES", "true", "True", "TRUE":
				lv = "on"
			case "off", "Off", "OFF", "no", "No", "NO", "false", "False", "FALSE":
				lv = "off"
			}
		}
		// Ansible maps the text True and False the same way, quoted or not.
		switch lv {
		case "True":
			lv = "on"
		case "False":
			lv = "off"
		}
		if !slices.Contains([]string{"off", "on", "low", "medium", "high", "full"}, lv) {
			return nil, fmt.Sprintf("sets logging %q; ufw_settings takes off, on, low, medium, high or full, as Ansible does", lv)
		}
		attrs = append(attrs, s("logging", lv))
	}
	if len(attrs) == 0 {
		return nil, "changes ufw itself in a way ufw_settings doesn't cover"
	}
	return one("ufw_settings", attrs)
}

func ufwModule(in *input) ([]step, string) {
	if !in.has("rule") {
		return ufwSettingsModule(in)
	}
	app := in.has("name") || in.has("app")
	if app && (in.has("port") || in.has("to_port") || in.has("proto")) {
		return nil, "names an application profile together with port or proto; a ufw step allows either a profile's own ports or one port, so drop one"
	}
	port := in.str("port", "to_port")
	if in.has("proto") {
		if p := in.str("proto"); p != "any" {
			port += "/" + p
		}
	}
	r := firewall.UFWRule{Action: in.str("rule"), Port: port, App: in.str("name", "app"), From: in.str("from_ip", "from", "src")}
	if r.From == "any" {
		r.From = "" // Ansible's default for from_ip; the step leaves from out for anywhere
	}
	// A mark is a loop item or a variable; each written item is checked on its own.
	if !strings.Contains(r.Action+r.Port+r.App+r.From, "\x00") {
		if err := r.Validate(); err != nil {
			if app {
				return nil, "can't be a ufw step: " + err.Error()
			}
			p, _, _ := strings.Cut(port, "/")
			switch {
			case p == "":
				return nil, "has no port; a ufw step allows, denies, rejects or limits one port or range"
			case strings.ContainsFunc(p, unicode.IsLetter):
				return nil, fmt.Sprintf("has port %q, a service name ufw looks up in the host's /etc/services; write the port number", port)
			}
			return nil, "can't be a ufw step: " + err.Error()
		}
	}
	attrs := []attr{s("action", r.Action), s("port", r.Port)}
	if app {
		attrs = []attr{s("action", r.Action), s("app", r.App)}
	}
	if r.From != "" {
		attrs = append(attrs, s("from", r.From))
	}
	return one("ufw", attrs)
}

// iptablesUnmodelled are ansible.builtin.iptables arguments an
// iptables_rule step can't do yet, with why.
var iptablesUnmodelled = []struct{ key, why string }{
	{"policy", "sets a chain's policy, which changes the whole chain; iptables_rule keeps one rule, so set the policy with a command step"},
	{"flush", "flushes a chain, which changes the whole chain; iptables_rule keeps one rule"},
	{"chain_management", "creates or deletes a chain; iptables_rule keeps one rule in a chain that's already there"},
	{"goto", "uses goto, which iptables_rule doesn't offer yet; jump to the chain instead if it can return"},
	{"to_ports", "sets to_ports, a NAT target option iptables_rule doesn't carry yet"},
	{"to_destination", "sets to_destination, a NAT target option iptables_rule doesn't carry yet"},
	{"to_source", "sets to_source, a NAT target option iptables_rule doesn't carry yet"},
	{"limit", "sets limit, which iptables_rule doesn't offer yet"},
	{"limit_burst", "sets limit_burst, which iptables_rule doesn't offer yet"},
}

// iptablesModule turns ansible.builtin.iptables into an iptables_rule
// step, or two for ip_version: both. Both check the rule with -C and add
// it with -A or -I; the step's Validate runs on what the task sets, so a
// task the step would refuse stays for review.
func iptablesModule(in *input) ([]step, string) {
	for _, u := range iptablesUnmodelled {
		if in.has(u.key) {
			return nil, u.why
		}
	}
	if in.state("present", "present", "absent") == "absent" {
		return nil, "deletes a rule with state: absent; an iptables_rule step keeps one, and deletes it when the step goes"
	}
	str := map[string]string{}
	for _, k := range []string{"table", "chain", "protocol", "source", "destination", "source_port", "destination_port", "in_interface", "out_interface", "jump", "comment"} {
		str[k] = in.str(k)
		if strings.HasPrefix(strings.TrimSpace(str[k]), "!") {
			return nil, fmt.Sprintf("negates %s with !, which iptables_rule doesn't offer yet", k)
		}
	}
	r := firewall.IPTablesRule{
		Table: str["table"], Chain: str["chain"], Protocol: str["protocol"], Source: str["source"], Destination: str["destination"],
		SourcePort: str["source_port"], DestinationPort: str["destination_port"], DestinationPorts: in.list("destination_ports"),
		InInterface: str["in_interface"], OutInterface: str["out_interface"], CTState: in.list("ctstate"), Jump: str["jump"], Comment: str["comment"],
	}
	switch a := cmp.Or(in.str("action"), "append"); a {
	case "append":
	case "insert":
		r.Insert = true
		if in.has("rule_num") {
			n, err := strconv.Atoi(in.str("rule_num"))
			if err != nil {
				return nil, "has a rule_num that isn't a whole number"
			}
			r.RuleNum = n
		}
	default:
		return nil, fmt.Sprintf("has action %q; Ansible takes append or insert", a)
	}
	// A match that only names what another argument loads anyway changes
	// nothing; any other has options of its own the step can't carry.
	implied := map[string]bool{r.Protocol: r.Protocol != "", "multiport": len(r.DestinationPorts) > 0, "conntrack": len(r.CTState) > 0, "comment": r.Comment != ""}
	for _, m := range in.list("match") {
		if !implied[m] {
			return nil, fmt.Sprintf("has match %s, a match module with options of its own; iptables_rule doesn't take free-form matches yet", m)
		}
	}
	var versions []string
	switch v := cmp.Or(in.str("ip_version"), "ipv4"); v {
	case "ipv4", "ipv6":
		versions = []string{v}
	case "both":
		versions = []string{"ipv4", "ipv6"}
	default:
		return nil, fmt.Sprintf("has ip_version %q; Ansible takes ipv4, ipv6 or both", v)
	}
	in.ignore("wait", "rule_num")
	if in.problem != "" {
		return nil, in.problem
	}
	var steps []step
	for _, v := range versions {
		r.IPv6 = v == "ipv6"
		if err := r.Validate(); err != nil {
			return nil, "can't be an iptables_rule step: " + err.Error()
		}
		var attrs []attr
		if len(versions) > 1 || r.IPv6 {
			attrs = append(attrs, s("ip_version", v))
		}
		for _, k := range []string{"table", "chain", "protocol", "source", "destination", "source_port", "destination_port"} {
			if str[k] != "" {
				attrs = append(attrs, s(k, str[k]))
			}
		}
		if len(r.DestinationPorts) > 0 {
			attrs = append(attrs, attr{key: "destination_ports", val: strList(r.DestinationPorts)})
		}
		for _, k := range []string{"in_interface", "out_interface"} {
			if str[k] != "" {
				attrs = append(attrs, s(k, str[k]))
			}
		}
		if len(r.CTState) > 0 {
			attrs = append(attrs, attr{key: "ctstate", val: strList(r.CTState)})
		}
		for _, k := range []string{"jump", "comment"} {
			if str[k] != "" {
				attrs = append(attrs, s(k, str[k]))
			}
		}
		if r.Insert {
			attrs = append(attrs, s("position", "insert"))
		}
		if r.RuleNum > 0 {
			attrs = append(attrs, attr{key: "rule_num", val: cty.NumberIntVal(int64(r.RuleNum))})
		}
		st := step{module: "iptables_rule", attrs: attrs}
		if len(versions) > 1 {
			st.suffix = v
		}
		steps = append(steps, st)
	}
	return steps, ""
}

func sebooleanModule(in *input) ([]step, string) {
	if !in.bool("persistent", false) {
		return nil, "sets the boolean until reboot only; Conn3x always makes it persistent"
	}
	return one("selinux_boolean", []attr{s("name", in.str("name")), {key: "value", val: cty.BoolVal(in.bool("state", false))}})
}

func sefcontextModule(in *input) ([]step, string) {
	in.state("present", "present")
	in.ignore("reload")
	return one("selinux_fcontext", []attr{s("target", in.str("target")), s("setype", in.str("setype"))})
}

func selinuxPermissiveModule(in *input) ([]step, string) {
	if !in.has("permissive") {
		return nil, "requires permissive to be set"
	}
	domain := in.str("domain")
	if in.has("domain") {
		if in.has("name") && in.str("name") != domain {
			return nil, "sets different values for domain and its name alias; check which domain Ansible will use"
		}
	} else {
		domain = in.str("name")
	}
	if domain == "" {
		return nil, "requires domain or name"
	}
	if strings.Contains(domain, "permissive_") {
		return nil, fmt.Sprintf("domain %q contains \"permissive_\", which Conn3x's selinux_permissive step refuses because semanage can't read it back", domain)
	}
	if !in.bool("permissive", false) {
		return nil, "sets permissive: false; selinux_permissive makes a domain permissive, and takes it off only when the step is removed with on_remove = \"delete\""
	}
	return one("selinux_permissive", []attr{
		s("domain", domain),
	}, "On a host where SELinux is off this step does nothing, and makes the domain permissive at the first apply after SELinux is on. Ansible's selinux_permissive writes it to the policy store even with SELinux off, and fails without the policycoreutils Python bindings or the store.")
}

// seportModule converts community.general.seport for one port or range.
// seport fails on a host without SELinux unless ignore_selinux_state is
// set, where selinux_port does nothing; that and the rest get a note.
func seportModule(in *input) ([]step, string) {
	in.state("present", "present")
	ports := in.list("ports")
	if len(ports) != 1 {
		return nil, "names " + strconv.Itoa(len(ports)) + " ports; a selinux_port step takes one port or range, so give each its own step"
	}
	// local: true reads local rules only, as the step does; without it,
	// seport also counts the policy's, which here means one local rule.
	in.ignore("reload", "ignore_selinux_state", "local")
	attrs := []attr{s("port", ports[0]), s("protocol", in.str("proto")), s("setype", in.str("setype"))}
	return one("selinux_port", attrs, "On a host without SELinux this step does nothing, where seport fails unless ignore_selinux_state is set.")
}

// xmlModule converts community.general.xml for one element's text or one
// attribute, set or taken out, as xml_value owns. The xpath must be the
// part of XPath xml_value reads; namespaces, children, counting and
// printing go to review.
func xmlModule(in *input) ([]step, string) {
	for _, key := range []string{"namespaces", "add_children", "set_children", "content"} {
		if in.has(key) {
			return nil, "sets " + key + ", which an xml_value step doesn't do"
		}
	}
	// pretty_print rewrites the whole file, where the step keeps every byte
	// it doesn't own; the others read or count rather than set.
	for _, key := range []string{"pretty_print", "count", "print_match", "insertbefore", "insertafter"} {
		if in.bool(key, false) {
			return nil, "sets " + key + ", which an xml_value step doesn't do"
		}
	}
	if in.has("create_if_missing") && !in.bool("create_if_missing", true) {
		return nil, "sets create_if_missing: no, and an xml_value step adds a missing last element"
	}
	in.ignore("pretty_print", "count", "print_match", "insertbefore", "insertafter", "create_if_missing", "input_type", "huge_tree", "strip_cdata_tags")
	xpath := in.str("xpath")
	st := in.state("present", "present", "absent")
	attrs := []attr{s("path", in.str("path", "dest", "file"))}
	if st == "absent" {
		if in.has("attribute") || in.has("value") {
			return nil, "sets attribute or value with state: absent"
		}
		attrs = append(attrs, s("xpath", xpath), s("state", "absent"))
	} else {
		if !in.has("value") {
			return nil, "sets no value, so it only checks the path is there"
		}
		if a := in.str("attribute"); a != "" {
			xpath += "/@" + a
		}
		attrs = append(attrs, s("xpath", xpath), s("value", in.str("value")))
	}
	if err := (edit.XMLValue{XPath: xpath, Value: "x", State: edit.State(st)}).Validate(); err != nil {
		return nil, "has an xpath an xml_value step can't read: " + err.Error()
	}
	attrs, why := in.editFileArgs(attrs)
	if why != "" {
		return nil, why
	}
	return one("xml_value", attrs, "Ansible sets every element the xpath matches; an xml_value step needs exactly one, and an apply that finds several says how to pick one.")
}

// partedModule converts community.general.parted for one partition made
// or kept. Ansible's label defaults to msdos, where the step's is gpt, so
// the step is told; its default start, 0%, isn't a size the step takes.
func partedModule(in *input) ([]step, string) {
	if st := in.state("info", "present"); st != "present" {
		return nil, "has state " + st + ", and only state: present makes a partition step"
	}
	if !in.has("number") {
		return nil, "names no partition number, which a partition step needs"
	}
	for _, key := range []string{"name", "fs_type"} {
		if in.has(key) {
			return nil, "sets " + key + ", which a partition step doesn't"
		}
	}
	if t := in.str("part_type"); t != "" && t != "primary" {
		return nil, "makes a " + t + " partition; a partition step makes primary ones"
	}
	if a := in.str("align"); a != "" && a != "optimal" {
		return nil, "sets align " + a + ", and a partition step aligns optimally"
	}
	if !in.has("part_start") {
		return nil, "sets no part_start, so Ansible starts at 0%; a partition step needs a start in MiB, GiB or TiB, such as 1MiB"
	}
	in.ignore("unit", "unit_preserve_case")
	n, err := strconv.Atoi(in.str("number"))
	if err != nil {
		return nil, "has a number that isn't a whole number"
	}
	p := storage.Partition{Device: in.str("device"), Number: n, Start: in.str("part_start"), End: cmp.Or(in.str("part_end"), "100%"), Label: cmp.Or(in.str("label"), "msdos")}
	if err := p.Validate(); err != nil {
		return nil, "can't be a partition step: " + err.Error()
	}
	attrs := []attr{s("device", p.Device), {key: "number", val: cty.NumberIntVal(int64(n))}, s("start", p.Start), s("end", p.End), s("label", p.Label)}
	if in.has("flags") {
		vals := []cty.Value{}
		for _, f := range in.list("flags") {
			vals = append(vals, cty.StringVal(f))
		}
		v := cty.ListValEmpty(cty.String)
		if len(vals) > 0 {
			v = cty.ListVal(vals)
		}
		attrs = append(attrs, attr{key: "flags", val: v})
	}
	if in.bool("resize", false) {
		attrs = append(attrs, attr{key: "resize", val: cty.True})
	}
	return one("partition", attrs)
}

func getURLModule(in *input) ([]step, string) {
	sum := in.str("checksum")
	if !strings.HasPrefix(sum, "sha256:") {
		return nil, "has no sha256 checksum; Conn3x downloads only what it can verify"
	}
	attrs := []attr{s("url", in.str("url")), s("dest", in.str("dest")), s("sha256", strings.TrimPrefix(sum, "sha256:"))}
	if m, ok := in.mode("mode"); ok {
		attrs = append(attrs, m)
	}
	var notes []string
	if n, ok := in.args["headers"]; ok {
		in.used["headers"] = true
		if n.Kind != yaml.MappingNode {
			return nil, "sets headers as an expression, which the converter can't split into a download step's headers"
		}
		plain := map[string]cty.Value{}
		var secret []string
		for _, k := range sortedKeys(mapping(n)) {
			// A credential stays out of the circuit, templated or not: the
			// step takes it in headers_wo, from a secret.
			if credentialHeader.MatchString(k) {
				secret = append(secret, k)
				continue
			}
			plain[k] = cty.StringVal(in.render("headers", scalar(mapping(n)[k])))
		}
		if len(plain) > 0 {
			attrs = append(attrs, attr{key: "headers", val: cty.MapVal(plain)})
		}
		if len(secret) > 0 {
			notes = append(notes, "TODO(convert): Set headers_wo = { "+strings.Join(secret, ", ")+" = ... } from an ephemeral variable holding the secret. It isn't copied here.")
		}
	}
	if in.has("unredirected_headers") {
		in.ignore("unredirected_headers")
		notes = append(notes, "unredirected_headers dropped: a download step never sends its headers to another origin after a redirect.")
	}
	return one("download", in.owners(attrs), notes...)
}

// credentialHeader is a header whose value is a credential.
var credentialHeader = regexp.MustCompile(`(?i)^(authorization|proxy-authorization|cookie)$|token|secret|password|api[-_]?key|(^|-)key$`)

func unarchiveModule(in *input) ([]step, string) {
	if !in.bool("remote_src", false) {
		return nil, "unpacks a file from the controller; download it first, then use an archive step"
	}
	if !in.has("creates") {
		return nil, "has no creates guard; Conn3x needs one to know when the archive is unpacked"
	}
	return one("archive", []attr{s("src", in.str("src")), s("dest", in.str("dest")), s("creates", in.str("creates"))})
}

// archiveModule turns community.general.archive into a pack step. Ansible
// matches exclusion_patterns against names inside the archive, so they're
// anchored at the pack step's root; exclude_path is already absolute. Both
// leave out a matching directory's contents too, which Ansible doesn't: the
// step packs less, never more.
func archiveModule(in *input) ([]step, string) {
	paths := in.list("path")
	dest := in.str("dest")
	format := cmp.Or(in.str("format"), "gz")
	exclude := in.list("exclude_path")
	patterns := in.list("exclusion_patterns")
	if in.problem != "" {
		return nil, in.problem
	}
	switch {
	case in.bool("remove", false):
		return nil, "sets remove: true, which deletes the files once they're packed; a pack step never deletes them, and no plan can show that. Delete them in a step of their own if that's meant"
	case len(paths) == 0:
		return nil, "has no path"
	case dest == "":
		return nil, "has no dest; Ansible then compresses one file beside itself, which a pack step doesn't do"
	}
	for _, v := range slices.Concat(paths, exclude, patterns, []string{dest}) {
		switch {
		case strings.Contains(v, "\x00"):
			return nil, "builds a path from a variable; write the paths out in a pack step"
		case strings.Contains(v, "["):
			return nil, "has a [ in a path or pattern, which Ansible reads as a wildcard and a pack step as itself"
		}
	}
	p := pack.Pack{Paths: paths, Dest: dest, Format: format, Exclude: exclude}
	root := pack.Root(paths)
	for _, e := range patterns {
		if !path.IsAbs(e) {
			e = root + e
		}
		p.Exclude = append(p.Exclude, e)
	}
	attrs := []attr{{key: "paths", val: strList(p.Paths)}, s("dest", dest)}
	if in.has("format") {
		attrs = append(attrs, s("format", format))
	}
	if len(p.Exclude) > 0 {
		attrs = append(attrs, attr{key: "exclude", val: strList(p.Exclude)})
	}
	attrs = in.owners(attrs)
	p.Owner, p.Group = in.str("owner"), in.str("group")
	var notes []string
	if m, ok := in.mode("mode"); ok {
		attrs = append(attrs, m)
		p.Mode = m.val.AsString()
	} else {
		notes = append(notes, "TODO(convert): Set mode if others need to read the archive. The task set none, so Ansible left it to the umask, usually 0644; a pack step makes it 0600.")
	}
	if in.problem != "" {
		return nil, in.problem
	}
	if err := p.Validate(); err != nil {
		return nil, "can't be a pack step: " + err.Error()
	}
	// Ansible gzips a lone file on its own but tars a directory. Only
	// force_archive says which; a dest named like a tarball doesn't.
	if len(paths) == 1 && !strings.ContainsAny(paths[0], "*?") && format != "tar" && format != "zip" && !in.bool("force_archive", false) {
		return nil, "packs one path, which Ansible compresses on its own if it's a file and tars if it's a directory, and only force_archive says which; a dest named like a tar archive doesn't. A pack step always makes a tar archive, so set force_archive: true if the path is a directory"
	}
	in.ignore("force_archive", "remove", "unsafe_writes")
	return one("pack", attrs, notes...)
}

func gitModule(in *input) ([]step, string) {
	attrs := []attr{s("repo", in.str("repo")), s("dest", in.str("dest"))}
	attrs = in.optional(attrs, "ref", "version")
	if in.has("depth") {
		attrs = append(attrs, in.number("depth"))
	}
	attrs = in.optional(attrs, "key_file", "key_file")
	attrs = in.optional(attrs, "user", "become_user")
	// Following each submodule's branch moves the checkout without the
	// circuit changing, which a step that plans its changes can't do.
	if in.bool("track_submodules", false) {
		return nil, "sets track_submodules: true, which follows each submodule's branch rather than the commit the checkout pins; a git step checks out the pinned commits, so it never moves on its own"
	}
	// Ansible's recursive defaults to yes.
	if in.bool("recursive", true) {
		attrs = append(attrs, attr{key: "submodules", val: cty.True})
	}
	if in.problem != "" {
		return nil, in.problem
	}
	g := fetch.Git{Repo: in.str("repo"), Dest: in.str("dest"), Ref: in.str("version"), KeyFile: in.str("key_file")}
	if in.has("depth") {
		g.Depth, _ = strconv.Atoi(in.str("depth"))
	}
	// A mark is a loop item or a variable; each written item is checked on its own.
	if !strings.Contains(g.Repo+g.Dest+g.Ref+g.KeyFile, "\x00") {
		if err := g.Validate(); err != nil {
			return nil, "can't be a git step: " + err.Error()
		}
	}
	var notes []string
	// Turning off the host key check is what a deploy key is meant to make
	// safe, so it isn't carried over.
	if in.bool("accept_hostkey", false) || in.bool("accept_newhostkey", false) {
		notes = append(notes, "accept_hostkey dropped: a git step checks the server's host key. Add a known_hosts step for it before this one.")
	}
	// A git step always checks out with --force, which is force: true.
	if !in.bool("force", false) {
		notes = append(notes, "Ansible stops when the checkout has local changes; a git step discards changes to tracked files.")
	}
	return one("git", attrs, notes...)
}

func mountModule(in *input) ([]step, string) {
	in.state("mounted", "mounted")
	attrs := []attr{s("path", in.str("path", "name")), s("src", in.str("src")), s("fstype", in.str("fstype"))}
	attrs = in.optional(attrs, "opts", "opts")
	// These are fstab's dump and fsck pass fields, which the step writes as
	// they are; dropping them left data disks never checked at boot.
	for _, k := range []string{"dump", "passno"} {
		if in.has(k) {
			attrs = append(attrs, in.number(k))
		}
	}
	return one("mount", attrs)
}

func modprobeModule(in *input) ([]step, string) {
	st := in.state("present", "present", "absent")
	// Ansible's persistent defaults to disabled, which leaves the boot files
	// alone; the step's default writes them.
	persistent := "disabled"
	if in.has("persistent") {
		persistent = in.str("persistent")
	}
	m := kmod.Module{Name: in.str("name"), Params: strings.Fields(in.str("params")), Absent: st == "absent"}
	switch {
	case persistent == "disabled":
	case persistent == "present" && !m.Absent, persistent == "absent" && m.Absent:
		m.Persistent = true
	default:
		return nil, fmt.Sprintf("sets persistent: %s with state: %s, which the modprobe step can't do in one step", persistent, st)
	}
	if err := m.Validate(); err != nil {
		return nil, err.Error()
	}
	attrs := []attr{s("name", m.Name)}
	if len(m.Params) > 0 {
		vals := make([]cty.Value, len(m.Params))
		for i, p := range m.Params {
			vals[i] = cty.StringVal(p)
		}
		attrs = append(attrs, attr{key: "params", val: cty.ListVal(vals)})
	}
	if m.Absent {
		attrs = append(attrs, s("state", "absent"))
	}
	if !m.Persistent {
		attrs = append(attrs, attr{key: "persistent", val: cty.False})
	}
	return one("modprobe", attrs)
}

// kernelBlacklistModule converts community.general.kernel_blacklist, which
// keeps one "blacklist <name>" line in a file under modprobe.d. A line step
// does exactly that, so the task becomes one, in the module's default file
// unless blacklist_file names another. The module writes the file when it's
// missing, which create covers.
func kernelBlacklistModule(in *input) ([]step, string) {
	name := in.str("name")
	if in.problem != "" {
		return nil, in.problem
	}
	if name == "" {
		return nil, "has no name"
	}
	if strings.ContainsAny(name, "\n\r") {
		return nil, fmt.Sprintf("has the name %q, which is not one line", name)
	}
	path := "/etc/modprobe.d/blacklist-ansible.conf"
	if in.has("blacklist_file") {
		path = in.str("blacklist_file")
		if in.problem != "" {
			return nil, in.problem
		}
		if path == "" {
			return nil, "sets an empty blacklist_file"
		}
	}
	attrs := []attr{
		s("path", path),
		s("line", "blacklist "+name),
		s("regexp", kernelBlacklistRegexp(name)),
		{key: "create", val: cty.True},
	}
	if in.state("present", "present", "absent") == "absent" {
		attrs = append(attrs, s("state", "absent"))
	}
	return one("line", attrs)
}

// kernelBlacklistRegexp is the pattern a kernel_blacklist task's line step
// matches: blacklist, whitespace, then the name, and nothing else on the line.
// The module strips a line before matching it, so a hand-written "  blacklist
// nouveau " counts as blacklisted for Ansible; the leading and trailing \s*
// keep the step seeing the same lines, which is what state: absent needs to
// remove one the module would have removed. A leading # is still not matched,
// since # isn't whitespace. The name is escaped so a . or a + matches only
// itself.
func kernelBlacklistRegexp(name string) string {
	return `^\s*blacklist\s+` + regexp.QuoteMeta(name) + `\s*$`
}

// dpkgSelectionsModule turns hold and install into a package_hold step.
// deinstall and purge mark a package for removal, which a hold doesn't.
func dpkgSelectionsModule(in *input) ([]step, string) {
	h := pkg.Hold{Name: in.str("name")}
	switch sel := in.str("selection"); sel {
	case "hold":
		h.Held = true
	case "install":
	default:
		return nil, fmt.Sprintf("selection %q marks the package for removal; use a package step with state = \"absent\"", sel)
	}
	return holdSteps(in, []string{h.Name}, h.Held)
}

// versionlockModule turns each locked name into a package_hold step.
func versionlockModule(in *input) ([]step, string) {
	return holdSteps(in, in.list("name"), in.state("present", "present", "absent") == "present")
}

func holdSteps(in *input, names []string, held bool) ([]step, string) {
	var steps []step
	for _, n := range names {
		// yum_versionlock takes versions and wildcards, as in
		// httpd-0:2.4.57-2.el9; package_hold holds the installed version.
		if strings.ContainsAny(n, ":*?[") {
			return nil, fmt.Sprintf("%s has a version or wildcard: package_hold takes a name only and holds the installed version", n)
		}
		if !strings.Contains(n, "${") {
			if err := (pkg.Hold{Name: n}).Validate(); err != nil {
				return nil, err.Error()
			}
		}
		attrs := []attr{s("name", n)}
		if !held {
			attrs = append(attrs, s("state", "released"))
		}
		steps = append(steps, step{module: "package_hold", attrs: attrs, suffix: n})
	}
	if len(steps) == 0 {
		return nil, "names no package"
	}
	return steps, ""
}

// aclModule converts one ACL entry. Ansible's state defaults to query,
// which reads and changes nothing.
func aclModule(in *input) ([]step, string) {
	if in.has("entry") {
		return nil, "sets entry, the old one-string form; give it etype, entity and permissions instead"
	}
	st := in.state("query", "present", "absent")
	for key, keep := range map[string]string{"recursive": "false", "recurse": "false", "follow": "true", "use_nfsv4_acls": "false", "recalculate_mask": "default"} {
		if in.has(key) && in.str(key) != keep && truthy(in.str(key)) != truthy(keep) {
			return nil, "sets " + key + ", and the acl step owns one entry on one path, as POSIX ACLs"
		}
	}
	attrs := []attr{s("path", in.str("path")), s("etype", in.str("etype"))}
	attrs = in.optional(attrs, "entity", "entity")
	if in.has("permissions") {
		p := strings.ReplaceAll(in.str("permissions"), "-", "")
		if strings.Trim(p, "rwx") != "" {
			return nil, "sets permissions " + in.str("permissions") + "; the acl step takes r, w and x"
		}
		attrs = append(attrs, s("permissions", p))
	}
	if in.has("default") && truthy(in.str("default")) {
		attrs = append(attrs, attr{key: "default", val: cty.True})
	}
	if st == "absent" {
		attrs = append(attrs, s("state", "absent"))
	}
	return one("acl", attrs)
}

// debconfModule presets one answer. A password is never copied: the step
// gets a TODO to set value_wo from an ephemeral variable.
func debconfModule(in *input) ([]step, string) {
	if !in.has("question") && !in.has("setting") && !in.has("selection") {
		return nil, "only names a package, which lists its answers, and debconf sets one"
	}
	if in.has("unseen") && truthy(in.str("unseen")) {
		return nil, "sets unseen, and debconf marks every answer it sets as seen"
	}
	vt := in.str("vtype")
	if vt == "seen" {
		return nil, "has vtype seen, which only flags the question, and debconf sets answers"
	}
	attrs := []attr{s("name", in.str("name", "pkg")), s("question", in.str("question", "setting", "selection")), s("vtype", vt)}
	var notes []string
	switch vt {
	case "password":
		in.ignore("value")
		notes = append(notes, "TODO(convert): Set value_wo from an ephemeral variable. The task's password isn't copied here.")
	case "boolean":
		attrs = append(attrs, s("value", strconv.FormatBool(truthy(in.str("value")))))
	default:
		attrs = append(attrs, s("value", in.str("value")))
	}
	return one("debconf", attrs, notes...)
}

// selinuxModule sets the mode; disabling takes more than the config file.
func selinuxModule(in *input) ([]step, string) {
	st := in.state("", "enforcing", "permissive")
	if c := in.str("configfile"); c != "" && c != "/etc/selinux/config" {
		return nil, "uses the config file " + c + ", and selinux_mode keeps the mode in /etc/selinux/config"
	}
	if in.has("update_kernel_param") && truthy(in.str("update_kernel_param")) {
		return nil, "sets update_kernel_param, and selinux_mode doesn't change boot parameters"
	}
	var notes []string
	if in.has("policy") {
		in.ignore("policy")
		notes = append(notes, "policy dropped: selinux_mode leaves SELINUXTYPE as it is.")
	}
	return one("selinux_mode", []attr{s("mode", st)}, notes...)
}

// alternativesModule selects a path; the other states and slave links have
// no step yet.
func alternativesModule(in *input) ([]step, string) {
	in.state("selected", "selected")
	if in.has("subcommands") {
		return nil, "sets subcommands, and the alternatives step has no slave links"
	}
	attrs := in.optional([]attr{s("name", in.str("name")), s("path", in.str("path"))}, "link", "link")
	if in.has("priority") {
		attrs = append(attrs, in.number("priority"))
	}
	return one("alternatives", attrs)
}

// snapModule installs or removes each named snap; enabling, disabling,
// options and dangerous installs have no step yet.
func snapModule(in *input) ([]step, string) {
	st := in.state("present", "present", "absent")
	for _, k := range []string{"options", "dangerous"} {
		if in.has(k) {
			return nil, "sets " + k + ", which the snap step doesn't have"
		}
	}
	names := in.list("name")
	channel := in.str("channel")
	classic := in.bool("classic", false)
	if in.problem != "" {
		return nil, in.problem
	}
	if len(names) == 0 {
		return nil, "names no snap"
	}
	var steps []step
	for _, n := range names {
		attrs := []attr{s("name", n)}
		if st == "absent" {
			attrs = append(attrs, s("state", st))
		}
		if channel != "" {
			attrs = append(attrs, s("channel", channel))
		}
		if classic {
			attrs = append(attrs, attr{key: "classic", val: cty.True})
		}
		steps = append(steps, step{module: "snap", attrs: attrs, suffix: n})
	}
	return steps, ""
}

// flatpakModule installs each name from its remote; refs and .flatpakref
// URLs have no step yet.
func flatpakModule(in *input) ([]step, string) {
	if why := exactTask(in); why != "" {
		return nil, why
	}
	st := in.state("present", "present", "latest", "absent")
	if e := in.str("executable"); in.has("executable") && e != "flatpak" {
		return nil, fmt.Sprintf("runs %q; a flatpak step runs the host's flatpak", e)
	}
	if in.bool("no_dependencies", false) {
		return nil, "sets no_dependencies, which a flatpak step doesn't have"
	}
	names := in.list("name")
	if len(names) == 0 {
		return nil, "names no app"
	}
	var steps []step
	for _, n := range names {
		if strings.ContainsAny(n, "/:") {
			return nil, fmt.Sprintf("names %q, a ref or URL; a flatpak step takes an application ID such as org.gnome.Calculator", n)
		}
		attrs := in.optional([]attr{s("name", n)}, "remote", "remote")
		attrs = in.optional(attrs, "method", "method")
		if st != "present" {
			attrs = append(attrs, s("state", st))
		}
		steps = append(steps, step{module: "flatpak", attrs: attrs, suffix: n})
	}
	return steps, in.problem
}

func sudoersModule(in *input) ([]step, string) {
	in.state("present", "present")
	// validation: Conn3x always checks with visudo.
	in.ignore("validation")
	if p := in.str("sudoers_path"); p != "" && p != "/etc/sudoers.d" {
		return nil, "writes to " + p + "; the sudoers step writes to /etc/sudoers.d"
	}
	for _, k := range []string{"setenv", "noexec"} {
		if in.bool(k, false) {
			return nil, "sets " + k + ", which the sudoers step doesn't have yet"
		}
	}
	// Ansible's sudoers defaults nopassword to true; the step's default is false.
	r := sudoers.Rule{Name: in.str("name"), User: in.str("user"), Group: in.str("group"), Commands: in.list("commands"), RunAs: in.str("runas"), Host: in.str("host"), NoPassword: in.bool("nopassword", true)}
	if err := r.Validate(); err != nil {
		return nil, err.Error()
	}
	vals := make([]cty.Value, len(r.Commands))
	for i, c := range r.Commands {
		vals[i] = cty.StringVal(c)
	}
	attrs := []attr{s("name", r.Name)}
	if r.User != "" {
		attrs = append(attrs, s("user", r.User))
	} else {
		attrs = append(attrs, s("group", r.Group))
	}
	attrs = append(attrs, attr{key: "commands", val: cty.ListVal(vals)})
	attrs = in.optional(attrs, "runas", "runas")
	attrs = in.optional(attrs, "host", "host")
	if r.NoPassword {
		attrs = append(attrs, attr{key: "nopassword", val: cty.True})
	}
	return one("sudoers", attrs)
}

func filesystemModule(in *input) ([]step, string) {
	in.state("present", "present")
	fs := storage.Filesystem{Device: in.str("dev"), Type: in.str("fstype", "type"), Opts: strings.Fields(in.str("opts")), Resize: in.bool("resizefs", false), Force: in.bool("force", false)}
	if err := fs.Validate(); err != nil {
		return nil, err.Error()
	}
	attrs := []attr{s("device", fs.Device), s("type", fs.Type)}
	if len(fs.Opts) > 0 {
		vals := make([]cty.Value, len(fs.Opts))
		for i, o := range fs.Opts {
			vals[i] = cty.StringVal(o)
		}
		attrs = append(attrs, attr{key: "opts", val: cty.ListVal(vals)})
	}
	if fs.Resize {
		attrs = append(attrs, attr{key: "resize", val: cty.True})
	}
	if fs.Force {
		attrs = append(attrs, attr{key: "force", val: cty.True})
		return one("filesystem", attrs, "TODO(convert): force = true lets this step make its file system over another one, erasing it, on every apply. Take it off once the hosts have the file system.")
	}
	return one("filesystem", attrs)
}

func lvgModule(in *input) ([]step, string) {
	in.state("present", "present")
	// force only matters to Ansible when it removes a group.
	in.ignore("force")
	g := storage.VolumeGroup{Name: in.str("vg"), PVs: in.list("pvs")}
	// A mark is a variable apply checks; the text around it is checked here.
	filled := storage.VolumeGroup{Name: fillMarks(g.Name, "conn3xvg")}
	pairs := [][3]string{{"name", filled.Name, g.Name}}
	for i, pv := range g.PVs {
		filled.PVs = append(filled.PVs, fillMarks(pv, fmt.Sprintf("/dev/conn3xpv%d", i)))
		pairs = append(pairs, [3]string{"pvs", filled.PVs[i], pv})
	}
	if err := filled.Validate(); err != nil {
		return nil, quotedMarks(err, pairs...)
	}
	vals := make([]cty.Value, len(g.PVs))
	for i, pv := range g.PVs {
		vals[i] = cty.StringVal(pv)
	}
	return one("lvm_volume_group", []attr{s("name", g.Name), {key: "pvs", val: cty.ListVal(vals)}},
		"Ansible's lvg also takes a physical volume that isn't in pvs out of the group; Conn3x leaves it in.")
}

func lvolModule(in *input) ([]step, string) {
	in.state("present", "present")
	size := in.str("size")
	if strings.HasPrefix(size, "+") || strings.HasPrefix(size, "-") {
		return nil, "sets a size relative to the volume's current one, " + size + ", which would change it on every play; set the size it should be"
	}
	l := storage.LogicalVolume{VG: in.str("vg"), Name: in.str("lv"), Size: size, Force: in.bool("force", false)}
	// A mark is a variable apply checks; the text around it is checked here.
	filled := l
	filled.VG, filled.Name, filled.Size = fillMarks(l.VG, "conn3xvg"), fillMarks(l.Name, "conn3xlv"), fillMarks(l.Size, "1")
	if err := filled.Validate(); err != nil {
		return nil, quotedMarks(err, [3]string{"vg", filled.VG, l.VG}, [3]string{"name", filled.Name, l.Name}, [3]string{"size", filled.Size, l.Size})
	}
	// shrink only matters with force, which Conn3x's force covers.
	if in.has("shrink") && !in.bool("shrink", true) {
		l.Force = false
	}
	attrs := []attr{s("vg", l.VG), s("name", l.Name), s("size", l.Size)}
	var notes []string
	if in.bool("resizefs", false) {
		notes = append(notes, fmt.Sprintf("TODO(convert): resizefs grew the file system with the volume. Add a filesystem step for /dev/%s/%s after this one, with resize = true.", l.VG, l.Name))
	}
	if l.Force {
		attrs = append(attrs, attr{key: "force", val: cty.True})
		notes = append(notes, "TODO(convert): force = true lets this step shrink the volume, destroying what's past the new end, on every apply. Take it off once the hosts have their size.")
	}
	return one("lvm_logical_volume", attrs, notes...)
}

// luksDeviceModule converts community.crypto.luks_device. The passphrase
// is never read, so it can't reach the output: a TODO asks for
// passphrase_wo instead. Key slot changes, and absent, which erases the
// header, stay for review.
func luksDeviceModule(in *input) ([]step, string) {
	if why := exactTask(in); why != "" {
		return nil, why
	}
	st := in.str("state")
	switch st {
	case "":
		st = storage.LUKSPresent
	case "absent":
		return nil, "has state \"absent\", which erases the LUKS header; luks_device never does, so wipe it by hand"
	}
	pw := in.has("passphrase")
	in.ignore("passphrase")
	if pw && in.has("keyfile") {
		return nil, "sets both keyfile and passphrase; a luks_device step takes one or the other"
	}
	if !pw && !in.has("keyfile") {
		return nil, "sets neither keyfile nor passphrase, so luks_device has no key to format or open with"
	}
	if !in.has("name") {
		return nil, "has no name; luks_device needs the /dev/mapper name to open, close or find the device as"
	}
	l := storage.LUKS{Device: in.str("device"), Name: in.str("name"), State: st, KeyFile: in.str("keyfile")}
	// A mark is a variable apply checks; the text around it is checked here.
	filled := l
	filled.Device, filled.Name = fillMarks(l.Device, "/dev/conn3xdev"), fillMarks(l.Name, "conn3xname")
	if l.KeyFile != "" {
		filled.KeyFile = fillMarks(l.KeyFile, "/conn3xkey")
	}
	if err := filled.Validate(); err != nil {
		return nil, quotedMarks(err, [3]string{"device", filled.Device, l.Device}, [3]string{"name", filled.Name, l.Name}, [3]string{"state", filled.State, l.State}, [3]string{"key_file", filled.KeyFile, l.KeyFile})
	}
	attrs := []attr{s("device", l.Device), s("name", l.Name), s("state", l.State)}
	if !pw {
		return one("luks_device", append(attrs, s("key_file", l.KeyFile)))
	}
	return one("luks_device", attrs, "TODO(convert): Set passphrase_wo from an ephemeral variable. The task's passphrase isn't copied here.")
}

// zfsModule converts community.general.zfs. Ansible's absent runs zfs
// destroy -R, and a zfs_dataset step never destroys recursively, so it
// stays for review, as clones from origin do. Ansible turns a YAML true or
// false property into on or off, and makes a volume when volsize is set.
func zfsModule(in *input) ([]step, string) {
	if why := exactTask(in); why != "" {
		return nil, why
	}
	switch in.state("present", "present", "absent") {
	case "absent":
		return nil, "has state \"absent\", which destroys the dataset and everything under it with zfs destroy -R; zfs_dataset destroys one only when its step is removed with force, never recursively, so destroy it by hand"
	}
	if in.has("origin") {
		in.ignore("origin")
		return nil, "clones the dataset from origin, which zfs_dataset doesn't do yet"
	}
	d := storage.Dataset{Name: in.str("name"), Type: storage.ZFSFilesystem, Properties: map[string]string{}}
	filled := storage.Dataset{Name: fillMarks(d.Name, "conn3xpool/conn3xdataset"), Type: d.Type, Properties: map[string]string{}}
	pairs := [][3]string{{"name", filled.Name, d.Name}}
	var notes []string
	if n, ok := in.args["extra_zfs_properties"]; ok {
		in.used["extra_zfs_properties"] = true
		if n.Kind != yaml.MappingNode {
			return nil, "sets extra_zfs_properties as an expression, which the converter can't split into properties"
		}
		props := mapping(n)
		for _, k := range sortedKeys(props) {
			vn := props[k]
			if vn.Kind != yaml.ScalarNode || vn.ShortTag() == "!!null" {
				return nil, "sets extra_zfs_properties." + k + " to something other than one value"
			}
			v := in.render("extra_zfs_properties", vn.Value)
			if vn.Style == 0 && !strings.Contains(vn.Value, "{{") {
				if kind, passed := yaml11Scalar(v); kind == "bool" {
					v = map[string]string{"True": "on", "False": "off"}[passed]
				} else if kind != "" {
					v = passed
				}
			} else if strings.Contains(vn.Value, "{{") && len(notes) == 0 {
				notes = append(notes, "TODO(convert): A property comes from a variable. Ansible turns a true or false one into on or off; check the variable holds the value zfs takes.")
			}
			if k == "volsize" {
				d.Type, d.Volsize = storage.ZFSVolume, v
				filled.Type, filled.Volsize = d.Type, fillMarks(v, "1G")
				pairs = append(pairs, [3]string{"volsize", filled.Volsize, v})
				continue
			}
			d.Properties[k] = v
			filled.Properties[k] = fillMarks(v, "conn3x")
			pairs = append(pairs, [3]string{"properties", filled.Properties[k], v})
		}
	}
	if m := in.str("create_only_mismatch"); m != "" && m != "fail" {
		notes = append(notes, "create_only_mismatch = "+m+" dropped: zfs_dataset always fails when a property zfs sets only at creation differs.")
	}
	if strings.ContainsAny(d.Name, "@") {
		return nil, "names a snapshot, " + d.Name + "; zfs_dataset makes file systems and volumes"
	}
	if err := filled.Validate(); err != nil {
		return nil, quotedMarks(err, pairs...)
	}
	attrs := []attr{s("name", d.Name)}
	if d.Type == storage.ZFSVolume {
		attrs = append(attrs, s("type", d.Type), s("volsize", d.Volsize))
	}
	if len(d.Properties) > 0 {
		vals := map[string]cty.Value{}
		for k, v := range d.Properties {
			vals[k] = cty.StringVal(v)
		}
		attrs = append(attrs, attr{key: "properties", val: cty.MapVal(vals)})
	}
	notes = append(notes, "Ansible's zfs makes missing parent datasets, as zfs create does with its p flag; zfs_dataset doesn't, so a parent needs a step of its own before this one.")
	return one("zfs_dataset", attrs, notes...)
}

// containerModule translates docker_container and podman_container, whose
// port and volume arguments go by different names.
func containerModule(engine string, keys ...string) func(*input) ([]step, string) {
	return func(in *input) ([]step, string) {
		in.state("started", "started")
		var ports, volumes []string
		for _, k := range keys {
			switch k {
			case "published_ports", "publish", "ports":
				ports = append(ports, in.list(k)...)
			default:
				volumes = append(volumes, in.list(k)...)
			}
		}
		c := container.Container{Engine: engine, Name: in.str("name"), Image: in.str("image"), Ports: ports, Volumes: volumes, Restart: in.str("restart_policy")}
		if n, ok := in.args["command"]; ok {
			if n.Kind == yaml.ScalarNode && strings.ContainsAny(n.Value, "'\"\\$`") {
				in.used["command"] = true
				return nil, "sets command as one string with quotes or shell characters, which Ansible splits as a shell would; write it as a list"
			}
			if n.Kind == yaml.ScalarNode {
				c.Command = strings.Fields(in.str("command"))
			} else {
				c.Command = in.list("command")
			}
		}
		// strMap reads a map of single values under the first of keys set;
		// the rest are its aliases.
		strMap := func(keys ...string) (map[string]string, string) {
			for _, key := range keys {
				n, ok := in.args[key]
				if !ok {
					continue
				}
				in.used[key] = true
				out := map[string]string{}
				for k, v := range mapping(n) {
					if v.Kind != yaml.ScalarNode {
						return nil, "sets " + key + " " + k + " to something other than one value"
					}
					out[k] = in.render(key, v.Value)
				}
				return out, ""
			}
			return nil, ""
		}
		var why string
		if c.Env, why = strMap("env"); why != "" {
			return nil, why
		}
		if c.Labels, why = strMap("labels", "label"); why != "" {
			return nil, why
		}
		if c.LogOptions, why = strMap("log_options", "log_opt"); why != "" {
			return nil, why
		}
		if v, ok := c.LogOptions["max_size"]; ok && engine == "podman" {
			// podman_container writes max_size as --log-opt max-size.
			delete(c.LogOptions, "max_size")
			c.LogOptions["max-size"] = v
		}
		c.User, c.LogDriver = in.str("user"), in.str("log_driver")
		// Ansible's memory "0" and cpus 0 mean no limit, as unset does.
		if c.Memory = in.str("memory"); c.Memory == "0" {
			c.Memory = ""
		}
		if v := in.str("cpus"); v != "" {
			f, err := strconv.ParseFloat(v, 64)
			if err != nil {
				return nil, fmt.Sprintf("sets cpus %q, which isn't a number", v)
			}
			c.CPUs = f
		}
		// Docker's networks are maps; Podman's network is a list of names.
		if n, ok := in.args["networks"]; ok {
			in.used["networks"] = true
			for _, e := range seq(n) {
				m := mapping(e)
				for _, k := range sortedKeys(m) {
					if k != "name" {
						return nil, "sets networks with " + k + ", which a container step doesn't have; it joins networks by name"
					}
				}
				c.Networks = append(c.Networks, in.render("networks", scalar(m["name"])))
			}
		}
		if in.has("network") {
			c.Networks = in.list("network")
		}
		if err := c.Validate(); err != nil {
			return nil, err.Error()
		}
		attrs := []attr{s("name", c.Name), s("image", c.Image), s("engine", engine)}
		strs := func(key string, vs []string) {
			if len(vs) == 0 {
				return
			}
			vals := make([]cty.Value, len(vs))
			for i, v := range vs {
				vals[i] = cty.StringVal(v)
			}
			attrs = append(attrs, attr{key: key, val: cty.ListVal(vals)})
		}
		strs("ports", c.Ports)
		strs("volumes", c.Volumes)
		strs("command", c.Command)
		strs("networks", c.Networks)
		mapAttr := func(key string, m map[string]string) {
			if len(m) == 0 {
				return
			}
			vals := map[string]cty.Value{}
			for k, v := range m {
				vals[k] = cty.StringVal(v)
			}
			attrs = append(attrs, attr{key: key, val: cty.MapVal(vals)})
		}
		mapAttr("env", c.Env)
		if c.Restart != "" {
			attrs = append(attrs, s("restart", c.Restart))
		}
		for _, kv := range []struct{ key, val string }{{"user", c.User}, {"memory", c.Memory}, {"log_driver", c.LogDriver}} {
			if kv.val != "" {
				attrs = append(attrs, s(kv.key, kv.val))
			}
		}
		if c.CPUs > 0 {
			attrs = append(attrs, attr{key: "cpus", val: cty.NumberFloatVal(c.CPUs)})
		}
		mapAttr("labels", c.Labels)
		mapAttr("log_options", c.LogOptions)
		return one("container", attrs)
	}
}

// containerImageModule translates docker_image and podman_image tasks
// that pull an image.
func containerImageModule(engine string) func(*input) ([]step, string) {
	return func(in *input) ([]step, string) {
		in.state("present", "present")
		if in.has("build") {
			in.used["build"] = true
			return nil, "builds the image, which Conn3x doesn't do yet; build it in CI, push it to a registry, and pull it with a container_image step"
		}
		if src := in.str("source"); src != "" && src != "pull" {
			return nil, "sets source: " + src + "; a container_image step only pulls"
		}
		if !in.bool("pull", true) {
			return nil, "sets pull: false, which only checks the image is there; a container_image step pulls it"
		}
		i := container.Image{Engine: engine, Name: in.str("name"), Tag: in.str("tag")}
		// Ansible ignores tag when name has one, or a digest.
		if container.HasTag(i.Name) {
			i.Tag = ""
		}
		if err := i.Validate(); err != nil {
			return nil, err.Error()
		}
		attrs := []attr{s("name", i.Name)}
		if i.Tag != "" {
			attrs = append(attrs, s("tag", i.Tag))
		}
		return one("container_image", append(attrs, s("engine", engine)))
	}
}

// containerNetworkModule translates docker_network and podman_network.
// Docker gives the subnet in ipam_config, Podman in subnet.
func containerNetworkModule(engine string) func(*input) ([]step, string) {
	return func(in *input) ([]step, string) {
		in.state("present", "present")
		n := container.Network{Engine: engine, Name: in.str("name"), Driver: in.str("driver"), Subnet: in.str("subnet")}
		if ipam, ok := in.args["ipam_config"]; ok {
			in.used["ipam_config"] = true
			entries := seq(ipam)
			if len(entries) != 1 {
				return nil, fmt.Sprintf("sets ipam_config with %d entries; a container_network step has one subnet", len(entries))
			}
			m := mapping(entries[0])
			for _, k := range sortedKeys(m) {
				if k != "subnet" {
					return nil, "sets ipam_config " + k + "; a container_network step sets only the subnet"
				}
			}
			n.Subnet = in.render("ipam_config", scalar(m["subnet"]))
		}
		if n.Driver == "overlay" {
			return nil, "uses the overlay driver, which is Swarm's, and Conn3x doesn't manage Swarm"
		}
		if err := n.Validate(); err != nil {
			return nil, err.Error()
		}
		attrs := []attr{s("name", n.Name)}
		if n.Driver != "" {
			attrs = append(attrs, s("driver", n.Driver))
		}
		if n.Subnet != "" {
			attrs = append(attrs, s("subnet", n.Subnet))
		}
		return one("container_network", append(attrs, s("engine", engine)))
	}
}

// containerVolumeModule translates docker_volume and podman_volume.
func containerVolumeModule(engine string) func(*input) ([]step, string) {
	return func(in *input) ([]step, string) {
		in.state("present", "present")
		v := container.Volume{Engine: engine, Name: in.str("volume_name", "name"), Driver: in.str("driver")}
		if err := v.Validate(); err != nil {
			return nil, err.Error()
		}
		attrs := []attr{s("name", v.Name)}
		if v.Driver != "" {
			attrs = append(attrs, s("driver", v.Driver))
		}
		return one("container_volume", append(attrs, s("engine", engine)))
	}
}

// composeModule translates docker_compose_v2. What the step doesn't do,
// such as building or removing volumes, stays for review, so the circuit
// never does more than the play.
func composeModule(in *input) ([]step, string) {
	if in.has("state") && in.str("state") == "restarted" {
		return nil, "sets state: restarted, which is an action rather than a state; restart the project in a handler, notified by the change that needs it"
	}
	st := in.state("present", "present", "stopped", "absent")
	if in.has("definition") {
		in.used["definition"] = true
		return nil, "sets definition, which Ansible writes to a temporary directory and deletes; a compose_project step reads its file in a directory on the host, so move the definition into content and pick a project_dir"
	}
	// The defaults, which the step does too.
	for k, def := range map[string]string{"recreate": "auto", "build": "policy"} {
		if in.has(k) && in.str(k) == def {
			in.ignore(k)
		} else if in.has(k) {
			return nil, "sets " + k + ": " + in.str(k) + ", which a compose_project step doesn't have"
		}
	}
	if !in.bool("dependencies", true) {
		return nil, "sets dependencies: false, and a compose_project step always starts the services a service depends on"
	}
	if in.bool("remove_volumes", false) {
		return nil, "sets remove_volumes, and a compose_project step never removes volumes; remove them by hand once their data isn't needed"
	}
	c := container.Compose{
		Engine: "docker", ProjectDir: in.str("project_src"), ProjectName: in.str("project_name"),
		Files: in.list("files"), EnvFiles: in.list("env_files"), Profiles: in.list("profiles"), Services: in.list("services"),
		Pull: in.str("pull"), RemoveOrphans: in.bool("remove_orphans", false), Wait: in.bool("wait", false),
	}
	if st != "present" {
		c.State = st
	}
	if c.ProjectDir == "" {
		return nil, "sets no project_src; a compose_project step needs the directory holding the Compose file"
	}
	if err := c.Validate(); err != nil {
		return nil, err.Error()
	}
	attrs := []attr{s("project_dir", c.ProjectDir)}
	if c.ProjectName != "" {
		attrs = append(attrs, s("project_name", c.ProjectName))
	}
	for _, l := range []struct {
		key string
		vs  []string
	}{{"files", c.Files}, {"env_files", c.EnvFiles}, {"profiles", c.Profiles}, {"services", c.Services}} {
		if len(l.vs) == 0 {
			continue
		}
		vals := make([]cty.Value, len(l.vs))
		for i, v := range l.vs {
			vals[i] = cty.StringVal(v)
		}
		attrs = append(attrs, attr{key: l.key, val: cty.ListVal(vals)})
	}
	for _, kv := range [][2]string{{"state", c.State}, {"pull", c.Pull}} {
		if kv[1] != "" {
			attrs = append(attrs, s(kv[0], kv[1]))
		}
	}
	if c.RemoveOrphans {
		attrs = append(attrs, attr{key: "remove_orphans", val: cty.True})
	}
	if c.Wait {
		attrs = append(attrs, attr{key: "wait", val: cty.True})
	}
	return one("compose_project", append(attrs, s("engine", "docker")))
}

// commandLine is a command or shell task's command as /bin/sh runs it, in
// its chdir, or why the converter can't read it as one. A command task's
// line starts with exec: Ansible's command module runs the program from
// PATH, never a shell builtin, and exec makes sh look it up the same way:
// dash's echo turns \n into a newline, and GNU echo prints it as written.
// A program no PATH holds, such as cd on Debian, fails as it does in
// Ansible.
func commandLine(in *input) (string, string) {
	cmd, why := commandText(in)
	if why == "" && secretText(cmd) {
		return "", secretCommand
	}
	return cmd, why
}

// looksSecret is in every reason a value that looks like a secret gives, so
// a loop's reason can leave the item out.
const looksSecret = "looks like it holds a secret"

// urlPassMark is a reference that is a URL's whole password: after ://
// and a user, alone before the @, with no later @ in the authority, since
// a parser splits user info at the last @ and the password would then hold
// whatever comes between. Only /, ?, #, a line break or the end ends the
// host: a quote or a space doesn't, since a parser can keep either in the
// password. Marks count as one unit, so an @ inside one doesn't end the
// user or the host.
var urlPassMark = regexp.MustCompile("(://(?:[^/?#@\\s:\x00]|\x00[^\x00]*\x00)*):\x00[^\x00]*\x00@((?:[^/?#@\r\n\x00]|\x00[^\x00]*\x00)*(?:[/?#\r\n]|$))")

const secretCommand = "has a command that " + looksSecret + ", such as a password or a token; a step would keep it in the plan and state"

// secretText is convert.LooksSecret on rendered text, with each reference
// the converter marked read as ${expr}, as it's written out: a variable
// is no secret, though the marker would pass for a literal value. The
// text is tried again with each reference joined to text after it left
// out, so the literal in password={{ pre }}-x is checked alone, since the
// pattern skips a value that opens with ${. A reference before a space, a
// quote or the end stays, as an empty ${}, so the word after it, as in
// --password={{ pw }} --host=db1, isn't read as its value. A reference
// that is a URL's whole password, as in ://{{ u }}:{{ pw }}@, is left out
// of the first pass, since the pattern would read ${pw} as the password.
// It's read again with each reference's spaces left out, as a command's
// replace(var.x, ...) has some, and the pattern stops at a space; the
// first reading stays, for a secret in a filter's own arguments, such as
// regex_replace('x', 'Bearer abc'), which needs its spaces.
func secretText(s string) bool {
	first := urlPassMark.ReplaceAllString(s, "${1}:@${2}")
	squeezed := marks.ReplaceAllStringFunc(first, func(m string) string {
		return "${" + strings.Join(strings.Fields(m[1:len(m)-1]), "") + "}"
	})
	if convert.LooksSecret(marks.ReplaceAllString(first, "$${${1}}")) || convert.LooksSecret(squeezed) {
		return true
	}
	var b strings.Builder
	last := 0
	for _, m := range marks.FindAllStringIndex(s, -1) {
		b.WriteString(s[last:m[0]])
		if r, _ := utf8.DecodeRuneInString(s[m[1]:]); m[1] == len(s) || unicode.IsSpace(r) || strings.ContainsRune("\"'`", r) {
			b.WriteString("${}")
		}
		last = m[1]
	}
	return last > 0 && convert.LooksSecret(b.String()+s[last:])
}

func commandText(in *input) (string, string) {
	if in.has("argv") {
		return commandArgvLine(in)
	}
	if in.mod == "command" {
		if n := in.args["cmd"]; n != nil && strings.Contains(n.Value, "\x00") {
			return "", "has a NUL character in the command, which no argument can hold"
		}
		if n := in.args["_raw"]; n != nil && strings.Contains(n.Value, "\x00") {
			return "", "has a NUL character in the command, which no argument can hold"
		}
		in.words = true
	}
	cmd := in.str("cmd")
	if n, ok := in.args["_raw"]; ok {
		// moduleOf has taken the options out of a line commandWords splits.
		if _, split := commandWords(n.Value); !split {
			for _, f := range strings.Fields(n.Value) {
				if k, _, ok := strings.Cut(f, "="); ok && inlineArgs[k] {
					return "", "sets " + k + " inside the command line; move it under args so the converter can read it"
				}
			}
		}
		cmd = in.render("command", n.Value)
	}
	in.words = false
	if in.problem != "" {
		return "", in.problem
	}
	if cmd == "" {
		return "", "has no command"
	}
	if in.mod == "command" {
		var why string
		if cmd, why = in.commandWordsLine(cmd); why != "" {
			return "", why
		}
		cmd = "exec " + cmd
	}
	if in.has("chdir") {
		cmd = "cd " + shellQuote(in.str("chdir")) + " && " + cmd
	}
	// Ansible's shell runs the command with executable -c; a command step
	// runs /bin/sh, dash on Debian, so another shell is asked for by name.
	// The command module ignores executable, as Ansible does.
	if exe := in.str("executable"); in.mod == "shell" && exe != "" && exe != "/bin/sh" && exe != "sh" {
		cmd = shellQuote(exe) + " -c " + shellQuote(cmd)
	}
	in.ignore("executable")
	return cmd, ""
}

// commandArgvLine is a command task's argv as /bin/sh runs it: one argument
// each, quoted so the shell hands the program the words Ansible did, with no
// quoting to read.
func commandArgvLine(in *input) (string, string) {
	if in.has("cmd") || in.has("_raw") {
		return "", "sets argv beside cmd, which Ansible refuses; keep one of them"
	}
	in.used["argv"] = true
	n := in.args["argv"]
	if n.Kind != yaml.SequenceNode {
		return "", "has an argv that isn't a list of arguments; write one argument on each line"
	}
	if len(n.Content) == 0 {
		return "", "has an empty argv, which runs no program"
	}
	// Ansible's command module passes each argument through expanduser and
	// expandvars before running it, unless expand_argument_vars is false, so a
	// quoted word here would hand the program the text instead of the value.
	// The shell module joins a list with shlex.quote and expands nothing.
	expand := in.mod != "command" || in.bool("expand_argument_vars", true)
	words := make([]string, 0, len(n.Content))
	for _, e := range n.Content {
		if e.Kind != yaml.ScalarNode {
			return "", "has an argument in argv that isn't a single value"
		}
		w := in.render("argv", e.Value)
		if expand && expandsInArgv(w) {
			// The word isn't quoted: it could be a secret (#2220 rescan 45).
			return "", "has a ~ or a $ in an argument in argv, which Ansible expands before running and a quoted argument wouldn't; write it in a shell step or set expand_argument_vars: false"
		}
		words = append(words, shellQuote(w))
	}
	line := strings.Join(words, " ")
	if in.mod == "command" {
		line = "exec " + line
	}
	if in.has("chdir") {
		line = "cd " + shellQuote(in.str("chdir")) + " && " + line
	}
	in.ignore("executable")
	return line, ""
}

// argVar matches what os.path.expandvars replaces in Ansible's argv: $NAME,
// where NAME is ASCII letters, digits and _, and ${NAME}. A $ that starts
// neither is left as it is, so a quoted argument and Ansible agree on it.
var argVar = regexp.MustCompile(`\$[A-Za-z0-9_{]`)

// expandsInArgv reports whether Ansible's command module would change an
// argument before running it.
func expandsInArgv(s string) bool {
	return strings.HasPrefix(s, "~") || argVar.MatchString(s)
}

// commandWordsLine is a command task's free-form line as /bin/sh runs it:
// split into arguments as Ansible's command module splits it, with
// shlex.split, each argument single-quoted so the shell hands the program
// the same argv. Ansible then passes each argument through expandvars and
// expanduser unless expand_argument_vars is false; one that would change
// stays for review. A role default in the line stays a variable, quoted
// when the plan has its value, with the validations that keep Ansible's
// split of it the converted one; see cmdRules. An item of a written loop
// is left to the check of each item, which proves the same.
func (in *input) commandWordsLine(cmd string) (string, string) {
	words, why := shlexSplit(cmd)
	if why != "" {
		return "", why
	}
	if len(words) == 0 {
		return "", "has no command"
	}
	expand := in.bool("expand_argument_vars", true)
	quotedWords := make([]string, len(words))
	for i, w := range words {
		segs := marks.Split(string(w.text), -1)
		if expand && strings.HasPrefix(segs[0], "~") {
			return "", "has an argument starting with ~, which Ansible's command module expands to a home directory and a quoted argument wouldn't; write the path out, or set expand_argument_vars: false"
		}
		for j, seg := range segs {
			if expand && (argVar.MatchString(seg) || j < len(w.marks) && strings.HasSuffix(seg, "$")) {
				return "", "has a $ in an argument, which Ansible's command module expands from the environment on the host and a quoted argument wouldn't; write the value out, or set expand_argument_vars: false"
			}
		}
		if len(w.marks) == 0 {
			quotedWords[i] = shellWord(string(w.text), i == 0)
			continue
		}
		exprs := marks.FindAllStringSubmatch(string(w.text), -1)
		var b strings.Builder
		b.WriteString("'")
		for j, seg := range segs {
			b.WriteString(strings.ReplaceAll(seg, "'", `'\''`))
			if j == len(w.marks) {
				break
			}
			expr, why := in.cmdMark(exprs[j][1], w, w.marks[j], expand)
			if why != "" {
				return "", why
			}
			b.WriteString(refMark(expr))
		}
		b.WriteString("'")
		quotedWords[i] = b.String()
	}
	return strings.Join(quotedWords, " "), ""
}

// plainWord is a word /bin/sh reads as itself: no quote, expansion, glob,
// tilde or separator in it.
var plainWord = regexp.MustCompile(`^[A-Za-z0-9_./,:@%+=-]+$`)

// shReserved are the words sh reads as syntax at the start of a command.
var shReserved = map[string]bool{"case": true, "coproc": true, "do": true, "done": true, "elif": true, "else": true, "esac": true, "fi": true, "for": true, "function": true, "if": true, "in": true, "select": true, "then": true, "time": true, "until": true, "while": true}

// shellWord is the argument w as /bin/sh reads it back: as it is when
// plain, single-quoted otherwise. The first word, the program, is quoted
// too when sh would read it as a reserved word or, with an =, as setting a
// variable.
func shellWord(w string, first bool) string {
	if plainWord.MatchString(w) && (!first || !strings.Contains(w, "=") && !shReserved[w]) {
		return w
	}
	return shellQuote(w)
}

// cmdMark is the expression for a mark in a command's argument w, or why
// it stays for review.
func (in *input) cmdMark(expr string, w shlexWord, m shlexMark, expand bool) (string, string) {
	if expr == "item.value" || strings.HasPrefix(expr, "item.value.") {
		return expr, ""
	}
	name, ok := strings.CutPrefix(expr, "var.")
	d := in.role.defaultOrNil(name)
	switch local, built := strings.CutPrefix(expr, "local."); {
	case built && in.role.computed[local] != "":
		return "", fmt.Sprintf("puts the role default %q in its command, which is built from other defaults, so a validation can't check how Ansible's command module splits it", local)
	case !ok || d == nil:
		return "", "fills a value in its command that the plan or the host picks, and Ansible's command module splits the line after filling values in, which the converter can check only for a role default"
	case d.number:
		return "", fmt.Sprintf("puts the number role default %q in its command, which Ansible prints the Python way and Conn3x the HCL way", name)
	}
	rules := []string{"cmdnul"}
	if expand {
		rules = append(rules, "cmdvars")
		if m.first {
			rules = append(rules, "cmdtilde")
		}
	}
	switch m.quote {
	case 0:
		rules = append(rules, "cmdword")
		if !w.lit && !w.quoted {
			rules = append(rules, "cmdset")
		}
	case '"':
		rules = append(rules, "cmddq")
	default:
		rules = append(rules, "cmdsq")
	}
	for _, r := range rules {
		if !cmdRuleOK(d.value, r) {
			return "", fmt.Sprintf("puts the role default %q in its command, and with the role's own value, %s, Ansible's command module would %s; Conn3x keeps a default as one piece of one argument", name, in.role.shown(name), cmdRules[r][1])
		}
	}
	if in.pathRules == nil {
		in.pathRules = map[string][]string{}
	}
	in.pathRules[name] = append(in.pathRules[name], rules...)
	// A caller can set it to anything, ' included, so it's quoted for the
	// single quotes around it when the plan has the value.
	return "replace(" + expr + `, "'", "'\\''")`, ""
}

// cmdRules are what a role default in a command's argument must hold to
// for Ansible's command module to read it as Conn3x passes it: the
// validation's condition, what Ansible would do otherwise, and the rule as
// the validation's message says it.
var cmdRules = map[string][3]string{
	"cmdnul":   {`!strcontains(%s, "\u0000")`, "stop at its NUL character", "free of NUL characters, which no argument can hold"},
	"cmdvars":  {`!strcontains(%s, "$")`, "expand its $ from the environment on the host", "free of $, which Ansible's command module expands from the environment on the host"},
	"cmdtilde": {`!startswith(%s, "~")`, "expand its ~ to a home directory", "a value that doesn't start with ~, which Ansible's command module expands to a home directory"},
	"cmdword":  {`!can(regex("[ \\t\\r\\n'\"\\\\]", %s))`, "split it into other arguments or take its quotes and backslashes out", "one word, without spaces, quotes or backslashes, which Ansible's command module splits at and takes out"},
	"cmddq":    {`!can(regex("[\"\\\\]", %s))`, "end or escape the double quotes around it", `free of " and \, which end or escape the double quotes around it in Ansible's command line`},
	"cmdsq":    {`!strcontains(%s, "'")`, "end the single quotes around it", "free of ', which ends the single quotes around it in Ansible's command line"},
	"cmdset":   {`%s != ""`, "leave the argument out, since it's empty", "set, since Ansible's command module leaves an empty argument out"},
}

// cmdRuleOK reports whether v holds to the cmdRules rule.
func cmdRuleOK(v, rule string) bool {
	switch rule {
	case "cmdnul":
		return !strings.Contains(v, "\x00")
	case "cmdvars":
		return !strings.Contains(v, "$")
	case "cmdtilde":
		return !strings.HasPrefix(v, "~")
	case "cmdword":
		return !strings.ContainsAny(v, " \t\r\n'\"\\")
	case "cmddq":
		return !strings.ContainsAny(v, `"\\`)
	case "cmdsq":
		return !strings.Contains(v, "'")
	}
	return v != ""
}

func commandModule(in *input) ([]step, string) {
	cmd, why := commandLine(in)
	if why != "" {
		return nil, why
	}
	attrs := []attr{s("command", cmd)}
	// The task's become_user, put here by task when it's on.
	attrs = in.optional(attrs, "user", "become_user")
	attrs = in.optional(attrs, "creates", "creates")
	attrs = in.optional(attrs, "removes", "removes")
	for _, k := range []string{"creates", "removes"} {
		if strings.ContainsAny(in.str(k), "*?[") {
			return nil, k + " is a glob pattern; Conn3x tests the path as written"
		}
	}
	if in.triggers != "" {
		attrs = append(attrs, attr{key: "triggers", raw: "[" + in.triggers + "]"})
	} else if !in.has("creates") && !in.has("removes") && !in.gated {
		return nil, "runs on every play; give it a creates, removes or unless guard, or triggers, so Conn3x knows when it's done"
	}
	// Ansible adds a newline to stdin unless stdin_add_newline is false.
	// stdin_wo keeps it out of state, and stdin_hmac plans a change when it
	// changes.
	if in.has("stdin") {
		text := in.str("stdin")
		if in.bool("stdin_add_newline", true) {
			text += "\n"
		}
		if text == "" {
			return nil, "sets an empty stdin with stdin_add_newline: no, so the command reads nothing; leave stdin out"
		}
		attrs = append(attrs, s("stdin_wo", text))
	}
	in.ignore("stdin_add_newline")
	if in.env != nil {
		env := map[string]cty.Value{}
		for i := 0; i+1 < len(in.env.Content); i += 2 {
			k, v := in.env.Content[i].Value, in.env.Content[i+1]
			if v.Kind != yaml.ScalarNode {
				return nil, "sets environment " + k + " to something that isn't a string"
			}
			if why := yaml11Retyped("environment "+k, v); why != "" {
				return nil, why
			}
			val := in.render("environment", v.Value)
			if secretText(k + "=" + val) {
				return nil, "sets an environment variable that " + looksSecret + ", such as a password or a token; a step would keep it in the plan and state"
			}
			env[k] = cty.StringVal(val)
		}
		if len(env) > 0 {
			attrs = append(attrs, attr{key: "environment", val: cty.MapVal(env)})
		}
	}
	return one("command", attrs)
}

// scriptModule converts ansible.builtin.script: a command step that gets
// the script on stdin, saves it, runs it with the interpreter Ansible's
// would run under, and deletes it. Saving first matters: with sh -s, a
// command in the script that reads stdin would swallow the rest of it.
func scriptModule(in *input) ([]step, string) {
	line := in.str("cmd")
	if n, ok := in.args["_raw"]; ok {
		for _, f := range strings.Fields(n.Value) {
			if k, _, ok := strings.Cut(f, "="); ok && (inlineArgs[k] || k == "decrypt") {
				return nil, "sets " + k + " inside the script line; move it under args so the converter can read it"
			}
		}
		line = in.render("cmd", n.Value)
	}
	src, args, _ := strings.Cut(strings.TrimSpace(line), " ")
	switch {
	case src == "":
		return nil, "names no script"
	case strings.ContainsAny(src, "\x00'\"\\"):
		return nil, "builds the script's path from a variable or quotes it; write the path out"
	}
	p := in.local("files", src)
	if p == "" {
		return nil, in.problem
	}
	b, err := in.readFile(p)
	if err != nil {
		return nil, fmt.Sprintf("can't read %s: %s", p, err)
	}
	if bytes.HasPrefix(b, []byte("$ANSIBLE_VAULT")) {
		return nil, "runs a script encrypted with Ansible Vault, which the converter can't read"
	}
	run, why := scriptInterpreter(in.str("executable"), string(b))
	if why != "" {
		return nil, why
	}
	if in.role != nil {
		in.copy(p)
	}
	cmd := run + ` "$conn3x_script"`
	if args = strings.TrimSpace(args); args != "" {
		cmd += " " + args
	}
	if in.has("chdir") {
		cmd = "cd " + shellQuote(in.str("chdir")) + " && " + cmd
	}
	if secretText(cmd) {
		return nil, secretCommand
	}
	attrs := []attr{s("command", `conn3x_script=$(mktemp) && cat >"$conn3x_script" && `+cmd+` </dev/null; rc=$?; rm -f "$conn3x_script"; exit $rc`)}
	for _, k := range []string{"creates", "removes"} {
		if strings.ContainsAny(in.str(k), "*?[") {
			return nil, k + " is a glob pattern; Conn3x tests the path as written"
		}
		attrs = in.optional(attrs, k, k)
	}
	if !in.has("creates") && !in.has("removes") {
		return nil, "runs on every play; give it a creates, removes or unless guard, or triggers, so Conn3x knows when it's done"
	}
	attrs = append(attrs, attr{key: "stdin_wo", raw: "file(" + moduleFile(in, p) + ")"})
	return one("command", attrs, "Conn3x sends the script on stdin and keeps only its HMAC in state. A changed script plans this step again, but creates and removes still hold it off, as in Ansible.")
}

// scriptShells are the interpreters a script step runs a script under:
// a host has them, where it may not have Python or PowerShell.
var scriptShells = map[string]bool{"sh": true, "bash": true}

// scriptInterpreter is the command that runs a script the way Ansible's
// script module does: with executable if set, otherwise as the kernel would
// from its #! line.
func scriptInterpreter(exe, text string) (string, string) {
	if exe != "" {
		if strings.ContainsAny(exe, " \t\x00") || !scriptShells[path.Base(exe)] {
			return "", "runs the script with executable " + exe + "; a converted script runs only under sh or bash, which every host has"
		}
		return shellQuote(exe), ""
	}
	first, _, _ := strings.Cut(text, "\n")
	if !strings.HasPrefix(first, "#!") {
		return "", "runs a script with no #! line, so which interpreter runs it depends on the shell Ansible starts it from; set executable"
	}
	// The kernel splits a #! line into the interpreter and at most one
	// argument.
	interp, arg, _ := strings.Cut(strings.TrimSpace(first[2:]), " ")
	arg = strings.TrimSpace(arg)
	shell := path.Base(interp)
	if shell == "env" {
		shell = arg // env and one more word would be env -S
	}
	if !strings.HasPrefix(interp, "/") || !scriptShells[shell] || strings.ContainsAny(arg, "\x00\r") {
		return "", "runs a script with " + strconv.Quote(first) + "; a converted script runs only under sh or bash, which every host has"
	}
	if arg == "" {
		return shellQuote(interp), ""
	}
	return shellQuote(interp) + " " + shellQuote(arg), ""
}

// rawModule drops the raw task a playbook opens with to install Python for
// Ansible's modules, which Conn3x doesn't run. Any other raw task stays.
func rawModule(in *input) ([]step, string) {
	in.ignore("executable")
	if n, ok := in.args["_raw"]; ok && len(in.args) == 1 && pythonBootstrap(n.Value) {
		return []step{{notes: []string{
			"dropped: this installs Python for Ansible's modules; Conn3x doesn't run Python on the host.",
			"TODO(convert): if a later step runs python, add a package step for python3.",
		}}}, ""
	}
	return nil, "runs a command with raw, which has no creates or removes; write it as a command step with a guard"
}

var (
	pythonCheck   = regexp.MustCompile(`^(?:test -[efx] /(?:usr/)?(?:local/)?bin/python[0-9.]*|command -v python[0-9.]*|which python[0-9.]*)$`)
	pythonUpdate  = regexp.MustCompile(`^(?:apt-get|apt|apk)(?: -[-a-z]+)* update(?: -[-a-z]+)*$`)
	pythonInstall = regexp.MustCompile(`^(?:(?:apt-get|apt|dnf|yum|zypper) (?:-[-a-z]+ )*install|zypper (?:-[-a-z]+ )*in|apk (?:-[-a-z]+ )*add)((?: -[-a-z]+| python[-a-z0-9.]*)+)$`)
)

// pythonBootstrap reports whether a raw command only installs Python:
// an install whose every package starts with python, through apt, apt-get,
// dnf, yum, apk or zypper, optionally after the package lists' update and
// behind a test for Python joined with ||. Anything else in it, such as a
// ; or a second command, and it isn't.
func pythonBootstrap(cmd string) bool {
	cmd = strings.Join(strings.Fields(cmd), " ")
	if strings.ContainsAny(cmd, ";$`<>'\"\\*?{}") {
		return false
	}
	check, install, found := strings.Cut(cmd, " || ")
	if !found {
		install = cmd
	} else if !pythonCheck.MatchString(check) {
		return false
	}
	if strings.HasPrefix(install, "(") && strings.HasSuffix(install, ")") {
		install = strings.TrimSpace(install[1 : len(install)-1])
	}
	if update, rest, ok := strings.Cut(install, " && "); ok {
		if !pythonUpdate.MatchString(update) {
			return false
		}
		install = rest
	}
	// The pattern has no room for |, & or parentheses, so a second command
	// fails it.
	m := pythonInstall.FindStringSubmatch(install)
	return m != nil && strings.Contains(m[1], " python")
}

func rebootModule(in *input) ([]step, string) {
	in.ignore("reboot_timeout", "msg")
	return nil, "reboots on every play; a Conn3x reboot step reboots once, and again when its triggers change, so add triggers"
}

func waitForModule(in *input) ([]step, string) {
	if h := in.str("host"); h != "" && h != "localhost" && h != "127.0.0.1" {
		return nil, "waits for another host, which the converter can't translate yet"
	}
	st := in.str("state")
	if st == "drained" {
		return nil, "waits for a port's open connections to finish, which wait_for can't do yet"
	}
	in.state("started", "started", "present", "stopped", "absent")
	var attrs []attr
	attrs = in.optional(attrs, "path", "path")
	if st == "stopped" || st == "absent" {
		attrs = append(attrs, s("state", "absent"))
	}
	// search_regex on a socket reads a banner, which wait_for can't yet.
	if in.has("search_regex") {
		if !in.has("path") {
			return nil, "sets search_regex on a port, which reads what the socket sends; the converter can't translate that yet"
		}
		pattern := in.text("search_regex")
		if in.problem != "" {
			return nil, in.problem
		}
		if why := convert.UnprovableRegexp("regexp", pattern); why != "" {
			return nil, why
		}
		attrs = append(attrs, s("contains", pattern))
	}
	if in.has("port") {
		attrs = append(attrs, in.number("port"))
	}
	if in.has("timeout") {
		secs, err := strconv.Atoi(in.str("timeout"))
		if err != nil {
			return nil, "has a timeout that isn't a number of seconds"
		}
		attrs = append(attrs, s("timeout", fmt.Sprintf("%ds", secs)))
	}
	in.ignore("delay")
	return one("wait_for", attrs)
}

// uriWait is a uri task's until, retries and delay: the codes it waits for,
// nil when it waits for the task to succeed, and how long in all.
type uriWait struct {
	codes   []string
	seconds int
}

var (
	untilStatus = regexp.MustCompile(`^(\w+)\.status\s*(?:==\s*(\d{3})|in\s*\[\s*(\d{3}(?:\s*,\s*\d{3})*)\s*\])$`)
)

// uriRetry reads a uri task that polls a URL: until on the registered
// result's status, with retries and delay given as numbers.
func uriRetry(t map[string]*yaml.Node) *uriWait {
	cond := t["until"]
	if cond != nil && cond.Kind == yaml.SequenceNode && len(cond.Content) == 1 {
		cond = cond.Content[0] // ansible-core holds a scalar until as a list of one
	}
	if mod, _ := moduleOf(t); mod != "uri" || cond == nil || cond.Kind != yaml.ScalarNode {
		return nil
	}
	reg, until := scalar(t["register"]), strings.TrimSpace(scalar(cond))
	retries, err1 := strconv.Atoi(scalar(t["retries"]))
	delay, err2 := strconv.Atoi(scalar(t["delay"]))
	// With delay 0, Ansible retries back to back, and how long that takes
	// depends on each request, so retries * delay says nothing: a "0s"
	// wait_for would ask once. It stays for review.
	if reg == "" || err1 != nil || err2 != nil || retries < 1 || delay < 1 {
		return nil
	}
	w := &uriWait{seconds: retries * delay}
	if m := untilStatus.FindStringSubmatch(until); m != nil && m[1] == reg {
		for _, c := range strings.Split(m[2]+m[3], ",") {
			w.codes = append(w.codes, strings.TrimSpace(c))
		}
		return w
	}
	if m := untilFailed.FindStringSubmatch(until); m != nil && m[1] == reg {
		return w
	}
	return nil
}

// uriModule converts a uri task that waits for a URL into wait_for.
func uriModule(in *input) ([]step, string) {
	if in.wait == nil {
		return nil, "makes a request; only a uri task that retries until a status answers converts yet, to wait_for"
	}
	if m := in.str("method"); m != "" && !strings.EqualFold(m, "GET") {
		return nil, "waits with a " + m + " request, and wait_for sends GET"
	}
	attrs := []attr{s("url", in.str("url"))}
	codes := in.wait.codes
	if c := in.list("status_code"); codes == nil {
		codes = c
	}
	if len(codes) > 0 && !slices.Equal(codes, []string{"200"}) {
		vals := make([]cty.Value, len(codes))
		for i, c := range codes {
			n, err := strconv.Atoi(c)
			if err != nil {
				return nil, "has a status_code that isn't a number"
			}
			vals[i] = cty.NumberIntVal(int64(n))
		}
		attrs = append(attrs, attr{key: "status_codes", val: cty.ListVal(vals)})
	}
	if in.has("validate_certs") && !truthy(in.str("validate_certs")) {
		attrs = append(attrs, attr{key: "skip_tls_verify", val: cty.True})
	}
	// timeout is per request; wait_for's covers the whole wait.
	in.ignore("timeout", "return_content")
	attrs = append(attrs, s("timeout", fmt.Sprintf("%ds", in.wait.seconds)))
	return one("wait_for", attrs, "Was a uri task retried until it answered; the registered result isn't kept.")
}

// aptLine is a one-line apt source: deb, optional [options], URL, suite and
// any components. Anything else, such as deb-src or a ppa: name, doesn't match.
var aptLine = regexp.MustCompile(`^deb(?:\s+\[([^\]]*)\])?\s+(\S+)\s+(\S+)((?:\s+\S+)*)$`)

var keyFileName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.+-]*$`)

// repoKey finds the armored key a playbook names by URL or host path. Conn3x
// needs the key itself, and the converter doesn't download anything, so it has
// to be beside the playbook under the same file name, or under base when set.
func (in *input) repoKey(from, base string) (key, file, reason string) {
	u, err := url.Parse(from)
	if err != nil {
		return "", "", fmt.Sprintf("names the signing key %q, which the converter can't read as a path or URL", from)
	}
	if base == "" {
		base = path.Base(u.Path)
	}
	if !keyFileName.MatchString(base) {
		return "", "", fmt.Sprintf("names the signing key %q, which has no usable file name", from)
	}
	file = in.local("files", base)
	if file == "" && strings.HasSuffix(in.problem, localOutside) {
		return "", "", in.problem // a link out, which saving the key won't mend
	} else if file == "" {
		return "", "", fmt.Sprintf("needs the signing key itself, which Conn3x stores on the host; save %s as files/%s beside the playbook and convert again", from, base)
	}
	data, err := in.readFile(file)
	if err != nil {
		return "", "", fmt.Sprintf("can't read the signing key %s: %v", file, err)
	}
	if in.role != nil {
		in.copy(file)
	}
	return string(data), file, ""
}

func stringList(ss []string) cty.Value {
	vals := make([]cty.Value, len(ss))
	for i, v := range ss {
		vals[i] = cty.StringVal(v)
	}
	return cty.ListVal(vals)
}

func aptRepositoryModule(in *input) ([]step, string) {
	if in.loop {
		return nil, "loops over repository lines, which the converter can't translate yet; write one task for each"
	}
	in.state("present", "present")
	line := strings.TrimSpace(in.str("repo"))
	if in.problem != "" {
		return nil, in.problem
	}
	m := aptLine.FindStringSubmatch(line)
	if m == nil {
		return nil, fmt.Sprintf("has the repo %q, which isn't a one-line deb source with a URL and suite; deb-src and ppa: stay for a person", line)
	}
	if !in.bool("update_cache", true) || !in.bool("update-cache", true) {
		return nil, "sets update_cache: no; Conn3x always runs apt-get update after writing a repository"
	}
	in.ignore("install_python_apt") // only what Ansible itself needs on the host
	signedBy := ""
	for _, opt := range strings.Fields(m[1]) {
		v, ok := strings.CutPrefix(opt, "signed-by=")
		if !ok {
			return nil, fmt.Sprintf("sets the apt option %q, which a repository step doesn't have", opt)
		}
		signedBy = v
	}
	if signedBy == "" && in.keyFrom != "" {
		signedBy = in.keyFrom
	}
	if !strings.HasPrefix(signedBy, "/") && in.keyFrom == "" {
		return nil, "doesn't name a key file with signed-by=/path; a repository step trusts one key for this repository only, and the converter can't tell which"
	}
	source, suite, components := m[2], m[3], strings.Fields(m[4])
	flat := strings.HasSuffix(suite, "/")
	if flat != (len(components) == 0) {
		return nil, fmt.Sprintf("has the suite %q with %d components; apt wants components unless the suite ends in /", suite, len(components))
	}
	u, err := url.Parse(source)
	if err != nil {
		return nil, fmt.Sprintf("has the URL %q, which the converter can't read", source)
	}
	key, keyFile, reason := in.repoKey(signedBy, "")
	if reason != "" {
		return nil, reason
	}
	// The suite and components are in the name so that two sources from one URL get a file each.
	name := convert.Slug(strings.Join(append([]string{u.Host + u.Path, suite}, components...), " "))
	if err := (repo.Repo{Name: name, URL: source, Key: key, Suites: []string{suite}, Components: components}).Validate(pkg.Deb); err != nil {
		return nil, "can't be a repository step: " + err.Error()
	}
	attrs := []attr{s("name", name), s("url", source), {key: "key", raw: "file(" + moduleFile(in, keyFile) + ")"}, {key: "suites", val: stringList([]string{suite})}}
	if len(components) > 0 {
		attrs = append(attrs, attr{key: "components", val: stringList(components)})
	}
	return one("repository", attrs,
		fmt.Sprintf("Check that %s is the key %s holds on the host.", keyFile, signedBy),
		"TODO(convert): Delete the .list file Ansible left in /etc/apt/sources.list.d for this repository, or apt sees it twice.")
}

func yumRepositoryModule(in *input) ([]step, string) {
	if in.loop {
		return nil, "loops over repositories, which the converter can't translate yet; write one task for each"
	}
	in.state("present", "present")
	name := in.str("name")
	if in.problem != "" {
		return nil, in.problem
	}
	urls := in.list("baseurl")
	if len(urls) != 1 {
		return nil, "doesn't set exactly one baseurl; a repository step has one URL, and no metalink or mirrorlist"
	}
	if !in.bool("enabled", true) {
		return nil, "sets enabled: no; Conn3x always enables the repository"
	}
	if !in.bool("gpgcheck", false) {
		return nil, "doesn't set gpgcheck: yes; Conn3x always checks signatures, which Ansible leaves to the host's own setting"
	}
	if in.has("file") && in.str("file") != name {
		return nil, "sets file to something other than name; Conn3x names the .repo file after the repository"
	}
	keys := in.list("gpgkey")
	if len(keys) != 1 {
		return nil, "doesn't set exactly one gpgkey; a repository step has one key"
	}
	key, keyFile, reason := in.repoKey(keys[0], "")
	if reason != "" {
		return nil, reason
	}
	priority, why := in.repoPriority("dnf")
	if why != "" {
		return nil, why
	}
	if err := (repo.Repo{Name: name, URL: urls[0], Key: key, Priority: int(priority)}).Validate(pkg.RPM); err != nil {
		return nil, "can't be a repository step: " + err.Error()
	}
	notes := []string{fmt.Sprintf("Check that %s is the key at %s.", keyFile, keys[0])}
	if in.has("description") {
		in.ignore("description")
		notes = append(notes, "description dropped: Conn3x labels the repository with its name.")
	}
	attrs := []attr{s("name", name), s("url", urls[0]), {key: "key", raw: "file(" + moduleFile(in, keyFile) + ")"}}
	if priority != 0 {
		attrs = append(attrs, attr{key: "priority", val: cty.NumberIntVal(priority)})
	}
	return one("repository", attrs, notes...)
}

// repoPriority reads a repository task's priority, 0 when unset. Below 1,
// the package manager reads it as its default, so it's left for review.
func (in *input) repoPriority(manager string) (int64, string) {
	if !in.has("priority") {
		return 0, ""
	}
	p := in.number("priority")
	if in.problem != "" {
		return 0, in.problem
	}
	priority, _ := p.val.AsBigFloat().Int64()
	if priority < 1 {
		return 0, "sets a priority below 1, which " + manager + " reads as its default; leave priority out instead"
	}
	return priority, ""
}

// zypperRepositoryModule converts a repository zypper adds by URL. The task
// names no key: with auto_import_keys, zypper trusts the one the repository
// serves as repodata/repomd.xml.key, looked for as files/NAME.key so that
// two repositories never share one.
func zypperRepositoryModule(in *input) ([]step, string) {
	if in.loop {
		return nil, "loops over repositories, which the converter can't translate yet; write one task for each"
	}
	in.state("present", "present")
	name, source := in.str("name"), in.str("repo")
	if in.problem != "" {
		return nil, in.problem
	}
	if strings.HasSuffix(source, ".repo") {
		return nil, fmt.Sprintf("adds the .repo file %s, whose settings the converter can't see; write a repository step from what it holds", source)
	}
	if !in.bool("enabled", true) {
		return nil, "sets enabled: no; Conn3x always enables the repository"
	}
	if in.bool("disable_gpg_check", false) {
		return nil, "sets disable_gpg_check: yes; Conn3x always checks signatures"
	}
	if !in.bool("autorefresh", true) || !in.bool("refresh", true) {
		return nil, "sets autorefresh: no; Conn3x always turns autorefresh on"
	}
	if !in.bool("auto_import_keys", false) {
		return nil, "doesn't set auto_import_keys: yes, so the key comes from elsewhere, such as an rpm_key task; a repository step imports the key it holds with rpm --import, so write it by hand with that key"
	}
	priority, why := in.repoPriority("zypper")
	if why != "" {
		return nil, why
	}
	keyURL := strings.TrimSuffix(source, "/") + "/repodata/repomd.xml.key"
	key, keyFile, reason := in.repoKey(keyURL, name+".key")
	if reason != "" {
		return nil, reason
	}
	if err := (repo.Repo{Name: name, URL: source, Key: key, Priority: int(priority)}).Validate(pkg.SUSE); err != nil {
		return nil, "can't be a repository step: " + err.Error()
	}
	attrs := []attr{s("name", name), s("url", source), {key: "key", raw: "file(" + moduleFile(in, keyFile) + ")"}}
	if priority != 0 {
		attrs = append(attrs, attr{key: "priority", val: cty.NumberIntVal(priority)})
	}
	notes := []string{fmt.Sprintf("Check that %s is the key at %s, which zypper imported for this repository.", keyFile, keyURL)}
	if in.has("description") {
		in.ignore("description")
		notes = append(notes, "description dropped: Conn3x labels the repository with its name.")
	}
	// The step always refreshes; zypper would on its next run anyway, with autorefresh on.
	in.ignore("runrefresh")
	return one("repository", attrs, notes...)
}

func localeGenModule(in *input) ([]step, string) {
	names := in.list("name")
	if len(names) == 0 {
		return nil, "names no locale"
	}
	var stVar *attr
	st := "present"
	if v := in.stateDefault("present", "absent"); v != "" {
		stVar = &attr{key: "state", raw: "var." + v}
	} else {
		st = in.state("present", "present", "absent")
	}
	seen := map[string]bool{}
	var unique []string
	for _, n := range names {
		key := n
		if !strings.Contains(n, "\x00") {
			if err := system.ValidateLocale(n); err != nil {
				return nil, "can't be a locale_gen step: " + err.Error()
			}
			key = system.NormalizeLocale(n)
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		unique = append(unique, n)
	}
	var steps []step
	for _, n := range unique {
		attrs := []attr{s("name", n)}
		switch {
		case stVar != nil:
			attrs = append(attrs, *stVar)
		case st != "present":
			attrs = append(attrs, s("state", st))
		}
		suffix := ""
		if len(unique) > 1 {
			suffix = n
		}
		steps = append(steps, step{module: "locale_gen", attrs: attrs, suffix: suffix})
	}
	return steps, ""
}

// inlineArgs are the options Ansible pulls out of a free-form command line.
var inlineArgs = map[string]bool{"chdir": true, "creates": true, "removes": true, "executable": true, "stdin": true, "stdin_add_newline": true, "strip_empty_ends": true, "warn": true}

func shellQuote(v string) string { return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'" }

// joinAnd lists names as "a", "a and b" or "a, b and c", and past three
// as "5 files under vars/, such as a and b".
func joinAnd(names []string) string {
	if len(names) > 3 {
		return fmt.Sprintf("%d files under vars/, such as %s and %s", len(names), names[0], names[1])
	}
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}
