// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"cmp"
	"container/heap"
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

	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"
	"golang.org/x/text/unicode/norm"
	"gopkg.in/yaml.v3"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
)

// A role becomes a circuit directory: its tasks the steps, its handlers the
// handlers, its defaults variables the caller can set, and its vars filled
// in where they're used, since in Ansible they beat everything a play sets.
// The files and templates its tasks use are copied in beside them.

type role struct {
	defaults  map[string]*roleDefault
	files     map[string][]byte   // files for the circuit directory besides the HCL
	commaFree map[string]bool     // defaults used as package names
	pathRules map[string][]string // what defaults used in paths must hold to; see input.pathRules
	// handlerState are defaults a handler's state follows, which must stay
	// restarted or reloaded.
	handlerState map[string]bool
	// stateRules are defaults a step's state follows, by the values they
	// must stay; see input.stateRules.
	stateRules map[string][]string
	// tmplSrc are defaults that name the template a step renders, by the
	// converted file their own value names; see input.tmplSrc.
	tmplSrc map[string]string
	// varFiles are the files under vars/ other than main that set each
	// variable, such as vars/Debian.yml: what an include_vars loads.
	varFiles map[string][]string
	// familyVars are what the files varsIncludes load set, by axis entry;
	// familyUsed is set once a step looks one up. familyIncludeAt is where
	// each include is, file:line, for includes in an imported file, which is
	// read again for each pass.
	familyIncludeAt []string
	familyVars      map[string]map[string]string
	familyWhy       map[string]map[string]string // why a value can't be used, such as a list
	// axis is what familyVars are keyed by: the families, or, when
	// versioned, one entry for each list of vars files a host can load, and
	// varsIncludes the include_vars tasks that pick them (see
	// versionBlocks).
	axis         []osFamily
	versioned    bool
	varsIncludes []varsInclude
	familyUsed   bool
	// readsVersion is set once a task's when tests ansible_version.
	readsVersion bool
	// packagesUsed is set once a step's when tests an installed package.
	packagesUsed bool
	// defaultTasks are the set_fact tasks that default a variable to a
	// per-family one, and defaultOf maps each such variable to that one;
	// defaultUsed are those a step reads, which become variables.
	defaultTasks map[string]string // by taskKey
	// facts are the set_fact values render writes in place of their names;
	// see plainFacts.
	facts     map[string]string
	defaultOf map[string]string
	// factSameFile are the plain facts whose task an include gave a when,
	// all read in its file. condFacts are the names set_facts pick per
	// host, by set_fact in order, and factPassed how many of those the
	// steps so far are after; factWhy is why a set_fact stays for review,
	// by taskKey, and factWhen the when that reason comes from, which
	// setFactWhy reads again once the probes are known. See
	// conditionalFacts.
	factSameFile map[string]bool
	factWhen     map[string]*yaml.Node
	condFacts    map[string][]factSet
	factPassed   map[string]int
	factWhy      map[string]string
	factLocals   map[string]string // by local name, the HCL
	// factLeft are the names a set_fact the steps so far are after sets,
	// where it stays for review: their value from there on isn't known.
	factLeft    map[string]bool
	defaultUsed map[string]bool
	// defaultMissing are the axis entries, by id, whose vars file doesn't
	// set a default's per-family value: hosts that load it, or nothing,
	// stop in Ansible unless the caller sets the variable.
	defaultMissing map[string]map[string]bool
	// familyLists are the lists of plain values each axis entry's vars
	// files set, and listDefaults the variables defaulted to one of them;
	// listDefaultUsed those a converted step loops over.
	// varsComplete is whether the converter follows every include_vars in
	// the role.
	varsComplete    bool
	unfollowedVars  []taskAt            // the include_vars tasks it doesn't
	unfollowedAt    []unfollowedInclude // include_vars tasks the converter doesn't follow
	flatAt          map[*yaml.Node]int  // each task's position in the role's flattened order
	familyLists     map[string]map[string][]string
	listDefaults    map[string]listDefault
	listDefaultUsed map[string]bool
	// shadowed are defaults a file under vars/ also sets, and
	// shadowDefault the plain values of those, for the hosts whose vars
	// files don't set them.
	shadowed      map[string]bool
	shadowDefault map[string]string
	// defaultWhy is why classify didn't keep a default, for tasks using it.
	defaultWhy map[string]string
	// computed are the defaults built from others with {{ name }}, each
	// the HCL its local takes when the caller leaves the variable null,
	// and computedRefs the defaults each reads.
	computed     map[string]string
	computedRefs map[string][]string
	// defaultBytes is what the values of the computed defaults kept so
	// far hold, of maxDefaultBytes, and overRoom whether one interpolate
	// read would take them past it (#2386).
	defaultBytes int
	overRoom     bool
	// bigDefaults are the defaults withheld for that, and those built
	// from one, whose notes and readers say so (#2388).
	bigDefaults map[string]bool
	// need is the most bytes the read needed at a check, and missing the
	// names it read that aren't kept, so the read needn't run again to
	// tell whether it would stop on one withheld (#2397).
	need    int
	missing []string
	// factBytes is what expandFacts has written for the role's readers,
	// of maxDefaultBytes, and factFailed, for the facts named, in order,
	// by a text it couldn't fill in, how long their tags must be, in all,
	// for a text naming them not to fail again: see expandFacts (#2397).
	factBytes  int
	factFailed map[string]int
	// lists are the defaults that are lists of plain values, kept apart
	// so only a loop over one uses them; listUsed are those a loop, a
	// when's length or an argument's join reads, which become variables,
	// and listLoop those a loop reads.
	lists    map[string][]string
	listUsed map[string]bool
	listLoop map[string]bool
	// maps are the defaults that are lists of maps of plain values. An
	// empty list in lists can be read either way. mapFields are the fields
	// loops read from each, nil where a bare read makes one required and
	// the default otherwise; mapKeys are the fields that key a loop.
	maps      map[string][]map[string]string
	mapFields map[string]map[string]*string
	mapKeys   map[string][]string
	// mapNested are, for each item of such a default, its fields that are
	// lists, which only a template's nested for reads, and mapTypes the
	// HCL types of those a converted template loops over; see tmplNested.
	mapNested map[string][]map[string]*yaml.Node
	mapTypes  map[string]map[string]string
	// mapLenUsed are the lists of maps a converted when reads only the
	// length of, as list(map(string)) unless a loop types their fields.
	mapLenUsed map[string]bool
	// objects are the defaults that are maps of plain values; see
	// mapdefaults.go.
	objects map[string]*objectDefault
	// factDefaults are the defaults built from text and exact host facts,
	// and factUsed those a converted template prints; see cpufacts.go.
	factDefaults map[string]factDefault
	factUsed     map[string]bool
	// endClean are the text defaults a template prints last, with only
	// line breaks after it, so a value can't end in one; see tmplPad.
	endClean map[string]bool
	// asciiOnly are the text defaults a when looks for in a probe's
	// stdout; HCL compares strings after NFC and Python doesn't.
	asciiOnly map[string]bool
	// lineSeps are the text defaults a template indents, which Jinja
	// splits at every line separator Python's splitlines knows.
	lineSeps map[string]bool
	// versions are the text defaults a version test reads, which have to
	// be numbers and dots for the step's compare to be LooseVersion's.
	versions map[string]bool
	// probes are the register names of probes converted to data sources,
	// and probeBlocks those blocks, written after the circuit.
	probes      map[string]*probe
	probeBlocks []string
	// probeLeft are, by register name, where each probe-shaped task that
	// stays for review is, for the whens that read it.
	probeLeft map[string][]string
	// circuit is the circuit's name, which a probe block's data source
	// starts with; changedStep is, for each register R is changed reads,
	// the step its task became, or why there's none to read.
	circuit     string
	changedStep map[string]changedSource
	// dests are the {{ R.dest }} reads of a get_url's register, each with
	// the dest it stands for; see destRead.
	dests map[*regexp.Regexp]string
	// carried are the defaults kept as plain variables, which a no_log
	// task's secrets may come from; secrets counts each one's write-only
	// uses, and those become sensitive variables.
	carried map[string]bool
	secrets map[string]int
	// secretNames are the defaults whose name, a key in them, or text reads
	// as a secret, or that Ansible Vault encrypts; see secretDefault.
	secretNames map[string]bool
	// secretVia are the defaults that hold a secret because another does:
	// one built from them or sharing a YAML anchor with them is a secret,
	// vars/main.yml sets them to one, or a no_log task reads them. ties
	// are, for each name, those that hold its secret; see tieSecrets.
	// planRead are the names a when or a loop reads, at plan time.
	secretVia map[string]bool
	ties      map[string][]string
	planRead  map[string]bool
	// taskFiles are the files under tasks/ and handlers/, as scanDefined
	// reads them, and varNodes those under vars/ but main, the task vars
	// and the set_facts.
	taskFiles  []taskFile
	varNodes   []*yaml.Node
	varsUnread bool
	factNamed  bool // an include_vars name trusts a fact; see factNames
	// passed are what the role passes a role it runs, by meta/ or
	// include_role, which may read it under no_log. hidden are the names
	// its no_log tasks read, known or not, "*" or "" for any.
	passed []*yaml.Node
	hidden map[string]bool
	sink   *varsSink // see varsSink
	// tieSrcs are the nodes the tie graph is built from, and calls the
	// roles its tasks run by include_role or import_role.
	tieSrcs []*yaml.Node
	calls   []string
	// withheld are the variables left without their secret default, in
	// the order written, which a caller must set.
	withheld []string
	// What a when's test of whether a name is defined reads; see
	// defined.go. callerCand are the names only a caller sets that a
	// converted when tested, and callerUsed those a step or local reads,
	// which become variables, null by default. selfFact is the set_fact
	// whose when conditionalFacts is reading, by taskKey.
	definedScan            bool
	defaultNodes           map[string]*yaml.Node
	varsKeys               map[string]bool
	setters                map[string][]setter
	unknownVars            string
	selfFact               string
	callerCand, callerUsed map[string]bool
}

type roleDefault struct {
	value   string
	number  bool
	boolean bool // yes, no, true, false, on or off, as YAML 1.1 reads them
	item    bool // a looped call's item, which can be of any type
}

// pendingDefault is a default with Jinja that waits until every default
// it could be built from is known. ignored is the comment for vars files
// no targeted host loads, written once it's kept.
type pendingDefault struct {
	kv         [2]*yaml.Node
	where, why string
	ignored    string
}

// pendingQueue is a min-heap of indices into the pending defaults.
type pendingQueue []int

func (q pendingQueue) Len() int           { return len(q) }
func (q pendingQueue) Less(i, j int) bool { return q[i] < q[j] }
func (q pendingQueue) Swap(i, j int)      { q[i], q[j] = q[j], q[i] }
func (q *pendingQueue) Push(x any)        { *q = append(*q, x.(int)) }
func (q *pendingQueue) Pop() any {
	old := *q
	x := old[len(old)-1]
	*q = old[:len(old)-1]
	return x
}

// defaultName is a word that could name a default.
var defaultName = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*`)

// circuitLocals are the locals a circuit already has, which a computed
// default's local can't take the name of.
var circuitLocals = map[string]bool{"os_family": true, "os_families": true, "os_family_name": true, "os_distribution": true, "os_version": true, "vars_file": true, "vars_files": true}

// interpolate reads a default k's items as Ansible prints them, when each
// is plain or each {{ }} in it is text only (see textExpr): the values
// with the role's defaults, each item as HCL, and the names read. ok is
// false for anything else.
func (r *role) interpolate(k, loopVar string, items []*yaml.Node) (vals, exprs, refs []string, ok bool) {
	if circuitLocals[k] {
		return nil, nil, nil, false
	}
	size := 0 // the bytes of the values so far
	for _, e := range items {
		v, _, why := plainValue(e)
		if why == "" {
			vals, exprs = append(vals, v), append(exprs, hclString(v))
			size += len(v)
			continue
		}
		// A comma could split a package name.
		blocks := jinjaBlocks(e.Value)
		var lit strings.Builder
		last := 0
		for _, m := range blocks {
			lit.WriteString(e.Value[last:m[0]])
			last = m[1]
		}
		lit.WriteString(e.Value[last:])
		if l := lit.String(); why != "a Jinja expression" || strings.Contains(l, "{{") || strings.Contains(l, "{%") || strings.Contains(l, "{#") || strings.Contains(l, ",") {
			return nil, nil, nil, false
		}
		var val, expr strings.Builder
		last = 0
		for _, m := range blocks {
			h, x, names, ok := r.textExpr(e.Value[m[2]:m[3]], k, loopVar)
			if size += m[0] - last + len(x); r.over(size) {
				return nil, nil, nil, false
			}
			if !ok {
				return nil, nil, nil, false
			}
			for _, n := range names {
				if !slices.Contains(refs, n) {
					refs = append(refs, n)
				}
			}
			val.WriteString(e.Value[last:m[0]] + x)
			if len(names) > 0 {
				x = refMark(h) // otherwise it's text only, written as it is
			}
			expr.WriteString(e.Value[last:m[0]] + x)
			last = m[1]
		}
		v = val.String() + e.Value[last:]
		// Ansible could read text like [x] back as a list.
		if t := strings.TrimSpace(v); strings.HasPrefix(t, "[") || strings.HasPrefix(t, "{") {
			return nil, nil, nil, false
		}
		vals = append(vals, v)
		exprs = append(exprs, markTemplate(expr.String()+e.Value[last:]))
		size += len(e.Value) - last
	}
	if r.over(size) {
		return nil, nil, nil, false
	}
	return vals, exprs, refs, true
}

// over notes that the value interpolate reads needs n bytes, and is whether
// that's more than what's left of maxDefaultBytes.
func (r *role) over(n int) bool {
	r.need = max(r.need, n)
	r.overRoom = r.overRoom || n > maxDefaultBytes-r.defaultBytes
	return n > maxDefaultBytes-r.defaultBytes
}

// jinjaBlocks is what (?s)\{\{(.*?)\}\} finds in s, every match's
// submatch indices. The regexp's backtracker clears its state for each
// match, so a default naming n others took n times its length to read,
// on every retry (#2384).
func jinjaBlocks(s string) (ms [][]int) {
	for at := 0; ; {
		i := strings.Index(s[at:], "{{")
		if i < 0 {
			return ms
		}
		i += at
		j := strings.Index(s[i+2:], "}}")
		if j < 0 {
			return ms
		}
		j += i + 2
		ms, at = append(ms, []int{i, j + 2, i + 2, j}), j+2
	}
}

var (
	textToken = regexp.MustCompile(`^\s*('[^'\\]*'|"[^"\\]*"|[A-Za-z_][A-Za-z0-9_]*|\+|~)\s*`)
)

// textExpr reads the inside of a {{ }} in a default k when it's text
// only, as each of ntp's ntp_servers is ({{ '.' + ntp_area if ntp_area
// else "" }}): quoted text and text defaults kept as variables, not loopVar,
// joined by + or ~, and at most one inline if with an else whose test is
// such a default, or not one, true when it isn't empty. Jinja compiles
// the if to Python's (jinja2/compiler.py visit_CondExpr), so its test is
// Python's truth, and + and ~ on text are Python's str join. It returns
// the HCL, the value with the role's defaults and the names read.
func (r *role) textExpr(e, k, loopVar string) (hcl, val string, refs []string, ok bool) {
	var toks []string
	for rest := e; strings.TrimSpace(rest) != ""; {
		m := textToken.FindStringSubmatch(rest)
		if m == nil {
			return "", "", nil, false
		}
		toks, rest = append(toks, m[1]), rest[len(m[0]):]
	}
	text := func(n string) *roleDefault {
		d := r.defaults[n]
		if d == nil {
			r.overRoom = r.overRoom || r.bigDefaults[n]
			r.missing = append(r.missing, n)
		}
		if n == k || n == loopVar || d == nil || d.boolean || d.number || d.item {
			return nil
		}
		if !slices.Contains(refs, n) {
			refs = append(refs, n)
		}
		return d
	}
	// join reads operands joined by + or ~.
	join := func(toks []string) (string, string, bool) {
		if len(toks)%2 == 0 {
			return "", "", false
		}
		var h, v strings.Builder
		for i, t := range toks {
			switch {
			case i%2 == 1:
				if t != "+" && t != "~" {
					return "", "", false
				}
			case t[0] == '\'' || t[0] == '"':
				// Jinja may render a template-looking constant, and a comma
				// could split a package name.
				lit := t[1 : len(t)-1]
				if strings.Contains(lit, "{") || strings.Contains(lit, ",") {
					return "", "", false
				}
				h.WriteString(quoted(lit))
				v.WriteString(lit)
			default:
				d := text(t)
				if d == nil {
					return "", "", false
				}
				if r.over(v.Len() + len(d.value)) {
					return "", "", false
				}
				guard(&h)
				h.WriteString("${" + r.ref(t) + "}")
				v.WriteString(d.value)
			}
		}
		if len(toks) == 1 && toks[0][0] != '\'' && toks[0][0] != '"' {
			return r.ref(toks[0]), v.String(), true
		}
		return `"` + h.String() + `"`, v.String(), true
	}
	i, j := slices.Index(toks, "if"), slices.Index(toks, "else")
	if i < 0 && j < 0 {
		hcl, val, ok = join(toks)
		return hcl, val, refs, ok
	}
	if i < 1 || j < i+2 || slices.Contains(toks[j+1:], "if") || slices.Contains(toks[j+1:], "else") {
		return "", "", nil, false
	}
	test := toks[i+1 : j]
	neg := len(test) == 2 && test[0] == "not"
	if neg {
		test = test[1:]
	}
	var d *roleDefault
	if len(test) == 1 {
		d = text(test[0])
	}
	a, av, aok := join(toks[:i])
	b, bv, bok := join(toks[j+1:])
	if d == nil || !aok || !bok {
		return "", "", nil, false
	}
	cmp := map[bool]string{false: " != ", true: " == "}[neg]
	hcl, val = r.ref(test[0])+cmp+`"" ? `+a+" : "+b, bv
	if (d.value != "") != neg {
		val = av
	}
	return hcl, val, refs, true
}

// computedNote ends the description of a variable whose default is
// built from others; "" for any other.
func (r *role) computedNote(k string) string {
	if r.computed[k] == "" {
		return ""
	}
	return " Left null, it's built from " + joinAnd(r.computedRefs[k]) + " as the role builds it, in local." + k + "."
}

// tmplSrcNote ends the description of a variable that names the
// template a step renders; "" for any other.
func (r *role) tmplSrcNote(k string) string {
	if r.tmplSrc[k] == "" {
		return ""
	}
	return " " + strings.ReplaceAll(r.tmplSrcReadme(k), "`", "")
}

// tmplSrcReadme says what a variable naming a template takes. Ansible
// looks for a caller's template in the role's templates/ and then the
// playbook's; a template step's source is a path as templatefile reads it.
func (r *role) tmplSrcReadme(k string) string {
	return fmt.Sprintf("`%s` names the template the role renders. Left as %q, that's the role's own, converted to `%s`. Conn3x doesn't render Jinja, so to swap in your own, write it in templatefile syntax (${var}, %%{ if }) in a file ending in .tftpl and set `%s` to its path, absolute or relative to the directory conn3x runs in, such as \"${path.module}/templates/my.tftpl\" from the root module. It gets the same vars the role's own does, in the step's vars.", k, r.defaults[k].value, r.tmplSrc[k], k)
}

// computedLocal writes the local a default built from others is read
// through, after its variable.
func (r *role) computedLocal(vb *hclwrite.Body, k string) {
	if expr := r.computed[k]; expr != "" {
		if r.secretDefault(k) {
			// No fallback: it would write the secret the role builds.
			expr = "var." + k
		} else {
			expr = fmt.Sprintf("var.%s != null ? var.%s : %s", k, k, expr)
		}
		vb.AppendNewline()
		vb.AppendNewBlock("locals", nil).Body().SetAttributeRaw(k, rawTokens(expr))
	}
}

// ref is the HCL for the role default name: its local when it's built
// from others, otherwise its variable.
func (r *role) ref(name string) string {
	if r != nil && r.computed[name] != "" {
		return "local." + name
	}
	return "var." + name
}

// defaultOrNil is the role default called name, or nil, also on a nil role.
func (r *role) defaultOrNil(name string) *roleDefault {
	if r == nil {
		return nil
	}
	return r.defaults[name]
}

// reserved are variable names the circuit already uses or HCL won't take.
var reserved = map[string]bool{
	"hosts": true, "ssh_user": true, "ssh_port": true, "ssh_private_key_file": true,
	"ssh_known_hosts_file": true, "ssh_become": true, "ssh_become_password_file": true, "source": true, "version": true,
	"providers": true, "count": true, "for_each": true, "lifecycle": true, "depends_on": true, "locals": true,
}

// ConvertRole reads the Ansible role in dir and translates it into the files
// of a circuit directory.
func ConvertRole(dir string) (Result, error) { return ConvertRoleWith(dir, Options{}) }

// ConvertRoleWith is ConvertRole with options; only HostModules applies.
func ConvertRoleWith(dir string, opts Options) (Result, error) {
	defer dropMemos() // the trees they point into are this conversion's
	root, err := os.OpenRoot(dir)
	if err != nil {
		return Result{}, err
	}
	defer root.Close()
	// The same two passes as a playbook's, the role the only root: the
	// first builds the tie graph, the second withholds all it marks.
	sp := &spend{}
	first, err := convertRoleDir(dir, nil, root, false, nil, "", opts.HostModules, sp, nil)
	if err != nil || sp.full {
		return first, err // past the budget, the role is too
	}
	g := &secretGraph{edges: maps.Clone(first.ties), seeds: maps.Clone(first.secretReads)}
	if g.edges == nil {
		g.edges = map[string][]string{}
	}
	if g.seeds == nil {
		g.seeds = map[string]bool{}
	}
	g.factMods, g.factNamed = first.factMods, first.factNamed
	if sp.git || underTasks(filepath.Dir(dir), 1) || roleHasDeps(root) || noLogAnywhere(root, dir) {
		g.seeds["*"] = true
	}
	signal, unread, reads := treeSignals(root)
	for _, x := range reads {
		g.seeds[x] = true
	}
	union := g.closure()
	if signal {
		union["*"] = true
	}
	res, err := convertRoleDir(dir, nil, root, false, nil, "", opts.HostModules, &spend{}, union)
	// The gate on a step's filled-in text tripped where the scan saw no
	// signal: convert again with every value withheld (#2220 rescan 47).
	if err == nil && res.gateTripped && !union["*"] {
		union["*"] = true
		res, err = convertRoleDir(dir, nil, root, false, nil, "", opts.HostModules, &spend{}, union)
	}
	return withUnread(res, unread), err
}

// convertRoleDir is ConvertRole. depsCalled says the caller calls the role's
// meta/ dependencies itself, so they aren't left for review. entry names
// the files to start from instead of main, as include_role's tasks_from does.
// loopVar is the variable a looped call sets for each item, which the
// circuit then requires. hostModules is Options.HostModules. union, when
// a play runs the role, is every name a role the play runs reads as a
// secret, which this one withholds too; nil under -role. outer is
// converter.outer.
func convertRoleDir(dir string, outer *outerPlaces, root *os.Root, depsCalled bool, entry map[string]string, loopVar string, hostModules bool, spent *spend, union map[string]bool) (Result, error) {
	// Through the root: a tasks/ that links out is a role whose tasks
	// can't be read, whatever is there, so its output can't depend on
	// what's outside (#2549).
	if st, err := statIn(root, dir, filepath.Join(dir, "tasks"), false); !convert.LinkOut(err) && (err != nil || !st.IsDir()) {
		return Result{}, fmt.Errorf("%s has no tasks/ directory, so it isn't a role; point -role at the role's own directory", dir)
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return Result{}, err
	}
	base := filepath.Base(abs)
	// A Galaxy role installs as namespace.name.
	name := convert.Slug(base[strings.LastIndex(base, ".")+1:])
	r := &role{defaults: map[string]*roleDefault{}, files: map[string][]byte{}, commaFree: map[string]bool{}, shadowed: map[string]bool{}, shadowDefault: map[string]string{}, defaultWhy: map[string]string{}, computed: map[string]string{}, computedRefs: map[string][]string{}, bigDefaults: map[string]bool{}, lists: map[string][]string{}, listUsed: map[string]bool{}, listLoop: map[string]bool{}, maps: map[string][]map[string]string{}, mapFields: map[string]map[string]*string{}, mapKeys: map[string][]string{}, mapNested: map[string][]map[string]*yaml.Node{}, mapTypes: map[string]map[string]string{}, mapLenUsed: map[string]bool{}, objects: map[string]*objectDefault{}, secretNames: map[string]bool{}, secretVia: map[string]bool{}, factDefaults: map[string]factDefault{}, factUsed: map[string]bool{}, probes: map[string]*probe{}, circuit: name, changedStep: map[string]changedSource{}, pathRules: map[string][]string{}, stateRules: map[string][]string{}, handlerState: map[string]bool{}}
	c := &converter{dir: dir, outer: outer, root: root, rootDir: dir, role: r, depsCalled: depsCalled, entry: entry, notified: map[string]bool{}, hostModules: hostModules, spent: spent, union: union}
	spentRole := func() (Result, error) {
		res := spentResult("the Ansible role "+base, cmp.Or(c.entryFile("tasks", cmp.Or(entry["tasks"], "main")), "tasks"))
		res.Files, res.HCL = map[string][]byte{"main.circuit.hcl": res.HCL}, nil
		return res, nil
	}
	if spent.full {
		return spentRole()
	}
	r.varFiles = c.otherVarFiles()

	f := hclwrite.NewEmptyFile()
	body := f.Body()
	from := ""
	for _, sub := range []string{"tasks", "vars", "defaults", "handlers"} {
		if f, ok := entry[sub]; ok {
			from += ", " + c.entryFile(sub, f)
		}
	}
	if from != "" {
		from = " (from " + from[2:] + ")"
	}
	convert.Comment(body, fmt.Sprintf("Converted from the Ansible role %s%s by conn3x convert ansible.", base, from))
	convert.Comment(body, "Search for TODO(convert) to find what still needs a person.")
	body.AppendNewline()
	c.meta(body)

	vars := map[string]string{}
	varsNode, varsFile := c.main(body, "vars")
	defaultsNode, defaultsFile := c.main(body, "defaults")
	c.scanDefined(defaultsNode, varsNode)
	// Every secret is known before anything is written.
	c.scanSecrets(defaultsNode, varsNode)
	inVars := map[string]bool{}
	// A secret vars/main.yml sets becomes a variable the caller must set,
	// as a secret default does, rather than text in the steps.
	var varsSecrets [][2]*yaml.Node
	for _, kv := range pairs(varsNode) {
		if _, _, why := plainValue(kv[1]); why == "" && (r.secretVia[kv[0].Value] || secretNode(kv[0].Value, kv[1])) {
			r.secretVia[kv[0].Value] = true
			varsSecrets = append(varsSecrets, kv)
			continue
		}
		inVars[kv[0].Value] = true
		if v, _, why := plainValue(kv[1]); why == "" {
			vars[kv[0].Value] = v
		}
	}

	vf := hclwrite.NewEmptyFile()
	vb := vf.Body()
	var order, listOrder []string
	listWhere := map[string]string{}
	var pending []pendingDefault
	// classify keeps a default as a variable, or says why not. files are
	// the files under vars/ that set it and a host Conn3x configures could
	// load.
	classify := func(kv [2]*yaml.Node, files []string) {
		k := kv[0].Value
		r.secretNames[k] = secretNode(k, kv[1])
		where := fmt.Sprintf("Default %q (%s line %d)", k, defaultsFile, kv[0].Line)
		if items, ok := plainList(kv[1]); ok && !has(vars, k) && len(files) == 0 && !reserved[k] && identifier.MatchString(k) {
			r.lists[k] = items
			listOrder = append(listOrder, k)
			listWhere[k] = where
			return
		}
		if items, nested, ok := mapList(kv[1]); ok && !has(vars, k) && len(files) == 0 && !reserved[k] && identifier.MatchString(k) {
			r.maps[k] = items
			if slices.ContainsFunc(nested, func(m map[string]*yaml.Node) bool { return len(m) > 0 }) {
				r.mapNested[k] = nested
			}
			listOrder = append(listOrder, k)
			listWhere[k] = where
			return
		}
		if o, ok := objectMap(kv[1]); ok && !inVars[k] && len(files) == 0 && !reserved[k] && identifier.MatchString(k) {
			o.where = where
			r.objects[k] = o
			r.defaultWhy[k] = objectWhy
			return
		}
		v, number, why := plainValue(kv[1])
		boolean := false
		if b, ok := yamlBool(kv[1]); ok {
			v, boolean, why = strconv.FormatBool(b), true, ""
		}
		plain := why == ""
		if kv[1].Kind == yaml.SequenceNode {
			for _, e := range kv[1].Content {
				if _, _, w := plainValue(e); w == "a Jinja expression" {
					why = "a list whose items use Jinja"
					if !r.secretNames[k] && !r.secretVia[k] {
						why += fmt.Sprintf(", such as %q", e.Value)
					}
					break
				}
				if j := mapJinja(e); j != "" {
					why = "a list of maps whose values use Jinja"
					if !r.secretNames[k] && !r.secretVia[k] {
						why += fmt.Sprintf(", such as %q", j)
					}
					break
				}
			}
		}
		switch {
		case has(vars, k):
			why = "is also set in " + varsFile + ", which wins in Ansible, so it stays fixed"
		case len(files) > 0:
			// include_vars beats role defaults, so once one loads one of
			// these, the default no longer counts.
			why = "is also set in " + joinAnd(files) + ", which wins in Ansible once an include_vars loads it, so tasks use the value from there"
			r.shadowed[k] = true
			if plain {
				r.shadowDefault[k] = v
			}
		case reserved[k] || !identifier.MatchString(k):
			why = "has a name the circuit can't use for a variable"
		case why != "":
			why = "is " + why + ", which the converter can't carry over as a variable yet"
		}
		if why != "" && strings.Contains(why, "Jinja") && !has(vars, k) && len(files) == 0 && !reserved[k] && identifier.MatchString(k) && k != loopVar {
			// It may be built from other defaults; see interpolate.
			pending = append(pending, pendingDefault{kv: kv, where: where, why: why})
			return
		}
		if why != "" {
			r.defaultWhy[k] = why
			vb.AppendNewline()
			convert.Comment(vb, where+" "+why+". Tasks that use it are marked TODO(convert).")
			return
		}
		r.defaults[k] = &roleDefault{value: v, number: number, boolean: boolean}
		order = append(order, k)
	}
	// A default a file under vars/ also sets waits until the files each
	// host loads are known.
	var later [][2]*yaml.Node
	for _, kv := range pairs(defaultsNode) {
		if len(r.varFiles[kv[0].Value]) > 0 && !has(vars, kv[0].Value) && kv[0].Value != loopVar {
			later = append(later, kv)
			continue
		}
		classify(kv, r.varFiles[kv[0].Value])
	}
	varsOnly := map[string]bool{}
	for _, kv := range varsSecrets {
		if len(r.varFiles[kv[0].Value]) == 0 && !slices.ContainsFunc(pairs(defaultsNode), func(d [2]*yaml.Node) bool { return d[0].Value == kv[0].Value }) {
			classify(kv, nil)
			varsOnly[kv[0].Value] = true
		}
	}
	// The loop's item beats the role's vars/ and defaults, as a task's
	// vars do in Ansible.
	if loopVar != "" {
		delete(vars, loopVar)
		order = slices.DeleteFunc(order, func(k string) bool { return k == loopVar })
		r.defaults[loopVar] = &roleDefault{item: true}
	}

	tasks, tasksFile := c.main(body, "tasks")
	handlers, handlersFile := c.main(body, "handlers")
	if len(c.res.Review) > 0 {
		body.AppendNewline()
	}
	circuit := body.AppendNewBlock("circuit", []string{name})
	cb := circuit.Body()
	cb.SetAttributeRaw("hosts", rawTokens("var.hosts"))
	cb.AppendNewline()
	ssh := cb.AppendNewBlock("ssh", nil).Body()
	for _, a := range []string{"user", "port", "private_key_file", "known_hosts_file", "become"} {
		ssh.SetAttributeRaw(a, rawTokens("var.ssh_"+a))
	}
	c.file = tasksFile
	r.varsIncludes, r.axis, r.versioned, r.familyVars, r.familyWhy = c.familyVars(seq(tasks), func(*yaml.Node) string { return tasksFile })
	if r.varsIncludes == nil {
		// The include may be in a file main.yml imports, such as
		// include-vars.yml.
		var nodes []*yaml.Node
		files := map[*yaml.Node]string{}
		for _, t := range c.flatten(seq(tasks), tasksFile, []string{tasksFile}) {
			nodes = append(nodes, t.node)
			files[t.node] = t.file
		}
		if r.varsIncludes, r.axis, r.versioned, r.familyVars, r.familyWhy = c.familyVars(nodes, func(n *yaml.Node) string { return files[n] }); r.varsIncludes != nil {
			for _, inc := range r.varsIncludes {
				r.familyIncludeAt = append(r.familyIncludeAt, fmt.Sprintf("%s:%d", files[inc.node], inc.node.Line))
			}
		}
	}
	// The set_fact defaults can be in a file main.yml includes, as
	// geerlingguy.mysql's variables.yml.
	flat := c.flatten(seq(tasks), tasksFile, []string{tasksFile})
	r.varsComplete = r.varsIncludes != nil
	r.flatAt = map[*yaml.Node]int{}
	for i, t := range flat {
		r.flatAt[t.node] = i
		if _, is, ok := c.readInclude(t.node); is && !ok {
			r.varsComplete = false
			r.unfollowedVars = append(r.unfollowedVars, t)
			unfollowed := c.unfollowedInclude(t.node)
			unfollowed.at = fmt.Sprintf("%s:%d", t.file, t.node.Line)
			unfollowed.pos = i
			r.unfollowedAt = append(r.unfollowedAt, unfollowed)
		}
	}
	for _, kv := range later {
		k := kv[0].Value
		files, ignored, unmodeled := r.loadableVarFiles(k)
		classify(kv, files)
		if unmodeled {
			// A host the axis doesn't list could load one, so the default
			// can't be assumed where the axis has no value.
			delete(r.shadowDefault, k)
		}
		_, list := r.lists[k]
		_, isMap := r.maps[k]
		msg := fmt.Sprintf("Default %q (%s line %d) is also set in %s, which no Debian or Red Hat family release Conn3x configures loads, so the circuit keeps the default. Check it if you run the role on other hosts too.", k, defaultsFile, kv[0].Line, joinAnd(ignored))
		if len(ignored) > 0 && len(pending) > 0 && pending[len(pending)-1].kv[0] == kv[0] {
			pending[len(pending)-1].ignored = msg
		} else if len(ignored) > 0 && (r.defaults[k] != nil || list || isMap) {
			vb.AppendNewline()
			convert.Comment(vb, msg)
		}
	}
	// Each pending default whose Jinja is only {{ name }} of a text default
	// kept as a variable is kept too, in turn, so a chain resolves and a
	// cycle or a self-reference never does. They're tried pass by pass, in
	// order, but one is tried again only once a pending default it names
	// is kept, so a chain of n takes n tries, not n passes of n (#2207).
	// Only a kept default changes what interpolate reads, so a retry lands
	// where a full pass would have kept it, and they're kept in the same
	// order.
	isPending := map[string]bool{}
	for _, p := range pending {
		isPending[p.kv[0].Value] = true
	}
	waiting := map[string][]int{}
	cur, queued, registered := make(pendingQueue, len(pending)), make([]bool, len(pending)), make([]bool, len(pending))
	itemsOf := func(p pendingDefault) []*yaml.Node {
		if p.kv[1].Kind == yaml.SequenceNode {
			return p.kv[1].Content
		}
		return []*yaml.Node{p.kv[1]}
	}
	bigWhy := fmt.Sprintf("fills in, with the defaults it's built from, to more than the %d MiB the converter keeps of a role's defaults", maxDefaultBytes>>20)
	var big []string // withheld for their size, whose waiters to read again
	// What each one's last failed read needed, and the names it found
	// that aren't kept.
	needOf, missingOf := make([]int, len(pending)), make([][]string, len(pending))
	for i := range pending {
		cur[i], queued[i] = i, true
	}
	for next := []int(nil); len(cur) > 0; cur, next = next, nil {
		heap.Init(&cur)
		for len(cur) > 0 {
			i := heap.Pop(&cur).(int)
			queued[i] = false
			p := pending[i]
			k := p.kv[0].Value
			if _, done := r.computed[k]; done {
				continue
			}
			items, list := itemsOf(p), p.kv[1].Kind == yaml.SequenceNode
			if worked != nil {
				worked(1)
			}
			// The values kept may hold maxDefaultBytes in all: each can
			// double what the next holds, so 32 defaults that each name
			// every later one held 4 GiB (#2386).
			r.overRoom, r.need, r.missing = false, 0, nil
			vals, exprs, refs, ok := r.interpolate(k, loopVar, items)
			if r.overRoom {
				pending[i].why, r.bigDefaults[k] = bigWhy, true
				big = append(big, k)
			}
			if !ok || list && len(slices.Compact(slices.Sorted(slices.Values(vals)))) != len(vals) {
				needOf[i], missingOf[i] = r.need, r.missing
				// Wait on each pending default it may name, once: what
				// waits on a default is dropped only when it's kept, so
				// one that fails again still waits on every other name.
				// Naming them all again each retry was quadratic (#2384).
				if registered[i] {
					continue
				}
				registered[i] = true
				seen := map[string]bool{}
				for _, e := range items {
					for _, n := range defaultName.FindAllString(e.Value, -1) {
						if _, done := r.computed[n]; isPending[n] && !done && !seen[n] {
							seen[n] = true
							waiting[n] = append(waiting[n], i)
						}
					}
				}
				continue
			}
			// What waits on k is tried later in this pass, or in the next.
			for _, w := range waiting[k] {
				switch {
				case queued[w]:
				case w > i:
					heap.Push(&cur, w)
					queued[w] = true
				default:
					next = append(next, w)
					queued[w] = true
				}
			}
			delete(waiting, k)
			for _, v := range vals {
				r.defaultBytes += len(v)
			}
			r.computedRefs[k] = refs
			if p.ignored != "" {
				vb.AppendNewline()
				convert.Comment(vb, p.ignored)
			}
			if list {
				r.computed[k] = "[\n" + strings.Join(exprs, ",\n") + ",\n]"
				r.lists[k] = vals
				listOrder = append(listOrder, k)
				listWhere[k] = p.where
				continue
			}
			r.computed[k] = exprs[0]
			r.defaults[k] = &roleDefault{value: vals[0]}
			order = append(order, k)
		}
	}
	// One that waits on a default withheld for its size, read again, would
	// stop on it, or on what's left of maxDefaultBytes, and is withheld for
	// its size too (#2388). Nothing is kept any more, so it would read as
	// its last read did, and what that read needed and found tells, without
	// reading it again, which took 54 s for 1,000 such defaults (#2397).
	room := maxDefaultBytes - r.defaultBytes
	for len(big) > 0 {
		n := big[len(big)-1]
		big = big[:len(big)-1]
		for _, w := range waiting[n] {
			k := pending[w].kv[0].Value
			if _, done := r.computed[k]; done || r.bigDefaults[k] {
				continue
			}
			if needOf[w] > room || slices.Contains(missingOf[w], n) {
				pending[w].why, r.bigDefaults[k] = bigWhy, true
				big = append(big, k)
			}
		}
	}
	for _, p := range pending {
		if _, done := r.computed[p.kv[0].Value]; !done {
			r.defaultWhy[p.kv[0].Value] = p.why
			note := p.where + " " + p.why + ". Tasks that use it are marked TODO(convert)."
			// One built from host facts waits to see whether a template prints it.
			if e, cpu := factExpr(p.kv[1]); e != "" && p.ignored == "" {
				r.factDefaults[p.kv[0].Value] = factDefault{expr: e, cpu: cpu, note: note}
				continue
			}
			vb.AppendNewline()
			convert.Comment(vb, note)
		}
	}
	r.defaultTasks, r.defaultOf, r.defaultMissing = c.familyDefaults(flat, vars)
	if r.varsIncludes != nil {
		r.familyLists = c.familyLists(r.axis)
	}
	r.listDefaults, r.listDefaultUsed = c.listDefaults(flat, vars), map[string]bool{}
	r.facts = c.plainFacts()
	c.conditionalFacts(flat, vars)
	r.defaultUsed = map[string]bool{}
	r.carried, r.secrets = map[string]bool{}, map[string]int{}
	for _, k := range order {
		r.carried[k] = r.computed[k] == ""
	}
	c.steps(cb, at(seq(tasks), c.file), seq(handlers), handlersFile, false, vars)
	c.res.handlers, c.res.notified = handlersOf(seq(handlers)), c.notified
	if r.familyUsed {
		body.AppendUnstructuredTokens(rawTokens(familyBlocks))
		if r.versioned {
			body.AppendUnstructuredTokens(rawTokens(c.versionBlocks(r.varsIncludes)))
		}
	}
	for _, b := range r.probeBlocks {
		body.AppendUnstructuredTokens(rawTokens(b))
	}
	for k, f := range r.factDefaults {
		if f.cpu && r.factUsed[k] {
			body.AppendUnstructuredTokens(rawTokens(cpuinfoBlock()))
			break
		}
	}
	if b := r.factLocalsBlock(); b != "" {
		body.AppendUnstructuredTokens(rawTokens(b))
	}
	if r.packagesUsed {
		body.AppendUnstructuredTokens(rawTokens(packagesBlocks))
	}

	// A comma in a default a package's name is built from is one in the
	// name. Each name is followed once, not once a pass (#2207).
	var free []string
	for k, ok := range r.commaFree {
		if ok {
			free = append(free, k)
		}
	}
	for len(free) > 0 {
		k := free[len(free)-1]
		free = free[:len(free)-1]
		for _, x := range r.computedRefs[k] {
			if !r.commaFree[x] {
				r.commaFree[x] = true
				free = append(free, x)
			}
		}
	}
	for _, k := range order {
		d := r.defaults[k]
		b := hclwrite.NewBlock("variable", []string{k})
		guard := ""
		typ, note := "string", r.computedNote(k)
		switch {
		case r.computed[k] != "":
		case d.boolean:
			typ = "bool"
		case d.number:
			typ = "number"
		}
		b.Body().SetAttributeRaw("type", rawTokens(typ))
		switch {
		case r.secretDefault(k):
			// The caller sets it, built from other defaults or not.
			r.withheld, note = append(r.withheld, k), ""
		case r.computed[k] != "":
			b.Body().SetAttributeRaw("default", rawTokens("null"))
			guard = "var." + k + " == null || "
		case d.boolean || d.number:
			b.Body().SetAttributeRaw("default", rawTokens(d.value))
		default:
			b.Body().SetAttributeValue("default", cty.StringVal(d.value))
		}
		inFile := defaultsFile
		if varsOnly[k] {
			inFile = varsFile
		}
		b.Body().SetAttributeValue("description", cty.StringVal("From the role's "+inFile+"."+note+r.tmplSrcNote(k)))
		if r.secrets[k] > 0 {
			// A no_log task passes it to a write-only argument.
			b.Body().SetAttributeRaw("sensitive", rawTokens("true"))
			if r.ephemeralOK(k, f.Bytes()) {
				b.Body().SetAttributeRaw("ephemeral", rawTokens("true"))
			}
		}
		if r.commaFree[k] {
			v := b.Body().AppendNewBlock("validation", nil).Body()
			v.SetAttributeRaw("condition", rawTokens(fmt.Sprintf(guard+`!strcontains(var.%s, ",")`, k)))
			v.SetAttributeValue("error_message", cty.StringVal(k+" names one package, so it can't have a comma; Ansible would read one as a list."))
		}
		if r.asciiOnly[k] {
			v := b.Body().AppendNewBlock("validation", nil).Body()
			v.SetAttributeRaw("condition", rawTokens(guard+fmt.Sprintf(`!can(regex("[^\\x00-\\x7f]", var.%s))`, k)))
			v.SetAttributeValue("error_message", cty.StringVal(k+" must be ASCII: a when looks for it in a command's output, and Conn3x compares text after Unicode normalization, where Ansible doesn't."))
		}
		if r.endClean[k] {
			v := b.Body().AppendNewBlock("validation", nil).Body()
			v.SetAttributeRaw("condition", rawTokens(fmt.Sprintf(`!endswith(var.%s, "\n")`, k)))
			v.SetAttributeValue("error_message", cty.StringVal(k+" can't end in a line break: a template prints it last, and Ansible adds the template's own line breaks back only as far as the file lacks them, which Conn3x doesn't."))
		}
		if r.lineSeps[k] {
			v := b.Body().AppendNewBlock("validation", nil).Body()
			v.SetAttributeRaw("condition", rawTokens(fmt.Sprintf(guard+`length(regexall("[\\r\\v\\f\\x1c-\\x1e\\x{85}\\x{2028}\\x{2029}]", var.%s)) == 0`, k)))
			v.SetAttributeValue("error_message", cty.StringVal(k+" can't have a line separator other than \\n, such as \\r: a template indents it, and Jinja's indent starts a line at each of them, which Conn3x doesn't."))
		}
		if r.versions[k] {
			v := b.Body().AppendNewBlock("validation", nil).Body()
			v.SetAttributeRaw("condition", rawTokens(fmt.Sprintf(`can(regex(%s, var.%s))`, hclString(looseDotted.String()), k)))
			v.SetAttributeValue("error_message", cty.StringVal(k+" must be numbers of up to 100 digits separated by dots, such as 3.12.2: Ansible's version test compares it, and Conn3x compares only that form the same way."))
		}
		if r.handlerState[k] {
			v := b.Body().AppendNewBlock("validation", nil).Body()
			v.SetAttributeRaw("condition", rawTokens(fmt.Sprintf(`contains(["restarted", "reloaded"], var.%s)`, k)))
			v.SetAttributeValue("error_message", cty.StringVal(k+" is a handler's state, so it must be restarted or reloaded, the two a Conn3x handler does."))
		}
		if allowed := r.stateRules[k]; allowed != nil {
			v := b.Body().AppendNewBlock("validation", nil).Body()
			v.SetAttributeRaw("condition", rawTokens(fmt.Sprintf(`contains(["%s"], var.%s)`, strings.Join(allowed, `", "`), k)))
			msg := k + " is a package step's state, so it must be present, installed, latest, absent or removed."
			if slices.Contains(allowed, "started") {
				msg = k + " is a service step's state, so it must be started or stopped; restarted and reloaded are handler actions in Conn3x."
			}
			v.SetAttributeValue("error_message", cty.StringVal(msg))
		}
		if f := r.tmplSrc[k]; f != "" {
			v := b.Body().AppendNewBlock("validation", nil).Body()
			v.SetAttributeRaw("condition", rawTokens(fmt.Sprintf(`var.%s == "%s" || endswith(var.%s, ".tftpl")`, k, quoted(d.value), k)))
			v.SetAttributeValue("error_message", cty.StringVal(fmt.Sprintf("%s names a Jinja template in Ansible, and Conn3x renders templatefile syntax: leave it as %q for the role's own, converted to %s, or set it to the path of a .tftpl file you've written in that syntax.", k, d.value, f)))
		}
		pathValidations(b.Body(), k, "", r.pathRules[k], false, "")
		vb.AppendNewline()
		vb.AppendBlock(b)
		r.computedLocal(vb, k)
	}
	for _, k := range slices.Sorted(maps.Keys(r.factDefaults)) {
		vb.AppendNewline()
		if !r.factUsed[k] {
			convert.Comment(vb, r.factDefaults[k].note)
			continue
		}
		b := vb.AppendNewBlock("variable", []string{k}).Body()
		b.SetAttributeRaw("type", rawTokens("string"))
		b.SetAttributeRaw("default", rawTokens("null"))
		b.SetAttributeValue("description", cty.StringVal("From the role's "+defaultsFile+". Left null, each host gets the value Ansible builds from that host's facts."))
	}

	for _, k := range listOrder {
		vb.AppendNewline()
		if r.mapFields[k] != nil {
			r.mapVariable(vb, k, defaultsFile)
			continue
		}
		if r.mapLenUsed[k] {
			r.mapLenVariable(vb, k, defaultsFile)
			continue
		}
		if !r.listUsed[k] {
			convert.Comment(vb, listWhere[k]+" is a list, which the converter carries over as a variable only for a loop over it. Tasks that use it are marked TODO(convert).")
			continue
		}
		vals := make([]cty.Value, len(r.lists[k]))
		for i, it := range r.lists[k] {
			vals[i] = cty.StringVal(it)
		}
		b := vb.AppendNewBlock("variable", []string{k}).Body()
		b.SetAttributeRaw("type", rawTokens("list(string)"))
		guard := ""
		switch {
		case r.secretDefault(k):
			r.withheld = append(r.withheld, k)
		case r.computed[k] != "":
			b.SetAttributeRaw("default", rawTokens("null"))
			guard = "var." + k + " == null || "
		case len(vals) == 0:
			b.SetAttributeRaw("default", rawTokens("[]"))
		default:
			b.SetAttributeValue("default", cty.ListVal(vals))
		}
		desc := "From the role's " + defaultsFile + "."
		if r.listLoop[k] {
			desc += " Each item is one pass of the loop that uses it, so the list can't hold the same value twice."
		}
		if !r.secretDefault(k) {
			desc += r.computedNote(k)
		}
		b.SetAttributeValue("description", cty.StringVal(desc))
		if r.commaFree[k] {
			v := b.AppendNewBlock("validation", nil).Body()
			v.SetAttributeRaw("condition", rawTokens(fmt.Sprintf(guard+`alltrue([for p in var.%s : !strcontains(p, ",")])`, k)))
			v.SetAttributeValue("error_message", cty.StringVal("Each item of "+k+" names one package, so it can't have a comma; Ansible would read one as a list."))
		}
		pathValidations(b, k, "", r.pathRules[k], true, "")
		r.computedLocal(vb, k)
	}

	r.objectVariables(vb, defaultsFile)

	var looped []string
	if loopVar != "" {
		b := hclwrite.NewBlock("variable", []string{loopVar})
		b.Body().SetAttributeRaw("type", rawTokens("string"))
		b.Body().SetAttributeValue("description", cty.StringVal("One item of the caller's loop, which the role reads as "+loopVar+"."))
		vb.AppendNewline()
		vb.AppendBlock(b)
		looped = []string{loopVar}
	}

	used := make([]string, 0, len(r.defaultUsed))
	for x := range r.defaultUsed {
		used = append(used, x)
	}
	sort.Strings(used)
	for _, x := range used {
		b := hclwrite.NewBlock("variable", []string{x})
		b.Body().SetAttributeRaw("type", rawTokens("string"))
		b.Body().SetAttributeRaw("default", rawTokens("null"))
		b.Body().SetAttributeValue("description", cty.StringVal(fmt.Sprintf("Set by the caller; otherwise %s from vars/<family>.yml, for each host's family.", r.defaultOf[x])))
		if r.endClean[x] {
			v := b.Body().AppendNewBlock("validation", nil).Body()
			v.SetAttributeRaw("condition", rawTokens(fmt.Sprintf(`var.%s == null || !endswith(var.%s, "\n")`, x, x)))
			v.SetAttributeValue("error_message", cty.StringVal(x+" can't end in a line break: a template prints it last, and Ansible adds the template's own line breaks back only as far as the file lacks them, which Conn3x doesn't."))
		}
		pathValidations(b.Body(), x, "", r.pathRules[x], false, "var."+x+" == null || ")
		vb.AppendNewline()
		vb.AppendBlock(b)
	}

	for _, x := range sortedSet(r.callerUsed) {
		b := hclwrite.NewBlock("variable", []string{x})
		b.Body().SetAttributeRaw("type", rawTokens("any"))
		b.Body().SetAttributeRaw("default", rawTokens("null"))
		b.Body().SetAttributeValue("description", cty.StringVal("Set by the caller: the role has no default for it, and tests whether it's defined, which null reads as not."))
		vb.AppendNewline()
		vb.AppendBlock(b)
	}

	for _, lx := range sortedSet(r.listDefaultUsed) {
		x := r.listDefaults[lx].callerVar(lx)
		b := hclwrite.NewBlock("variable", []string{x})
		b.Body().SetAttributeRaw("type", rawTokens("list(string)"))
		b.Body().SetAttributeRaw("default", rawTokens("null"))
		b.Body().SetAttributeValue("description", cty.StringVal(fmt.Sprintf("Set by the caller; otherwise the list %s sets in the vars/ file each host loads. Each item is one pass of the loop that uses it.", r.listDefaults[lx].src)))
		v := b.Body().AppendNewBlock("validation", nil).Body()
		v.SetAttributeRaw("condition", rawTokens(fmt.Sprintf("var.%s == null || length(distinct(var.%s)) == length(var.%s)", x, x, x)))
		v.SetAttributeValue("error_message", cty.StringVal(x+" can't hold the same value twice: a step runs once per item."))
		if r.commaFree[lx] {
			v := b.Body().AppendNewBlock("validation", nil).Body()
			v.SetAttributeRaw("condition", rawTokens(fmt.Sprintf(`var.%s == null || alltrue([for p in var.%s : !strcontains(p, ",")])`, x, x)))
			v.SetAttributeValue("error_message", cty.StringVal("Each item of "+x+" names one package, so it can't have a comma; Ansible would read one as a list."))
		}
		vb.AppendNewline()
		vb.AppendBlock(b)
	}

	files := r.files
	files["main.circuit.hcl"] = hclwrite.Format(f.Bytes())
	variables := circuitVariables
	if r.familyUsed {
		// The circuit reads os from host objects; check it as the official
		// circuits do.
		hostsEnd := "\n  }\n}\n"
		i := strings.Index(variables, hostsEnd)
		variables = variables[:i] + "\n  }\n" + familyHostsValidation + variables[i+len(hostsEnd):]
		variables = strings.Replace(variables, "settings such as host_key.", "settings such as host_key, and os (debian, ubuntu, rocky, almalinux, rhel or fedora) for a host whose facts can't be read yet.", 1)
	}
	files["variables.tf"] = append([]byte(variables), hclwrite.Format(vf.Bytes())...)
	files["outputs.tf"] = []byte("# An Ansible role has no outputs. Add any you want callers to read here.\n")
	files["README.md"] = readme(base, name, len(c.res.Review), order, r.defaults, r.computed, r.secretDefault, r.withheld)
	if len(used) > 0 {
		var b strings.Builder
		axis := c.axisFor(osFamilies)
		if !r.versioned {
			b.WriteString("\nThese take each host's OS family's value from the role's `vars/` unless you set them:\n\n| Name | Debian and Ubuntu | Red Hat family |\n")
		} else {
			b.WriteString("\nThese take the value from the `vars/` file each host loads unless you set them:\n\n| Name |")
			for _, f := range axis {
				fmt.Fprintf(&b, " `%s` |", f.file)
			}
			b.WriteString("\n")
		}
		b.WriteString("| --- |" + strings.Repeat(" --- |", len(axis)) + "\n")
		for _, x := range used {
			y := r.defaultOf[x]
			fmt.Fprintf(&b, "| `%s` |", x)
			for _, f := range axis {
				if v, ok := r.familyVars[f.id()][y]; ok && (r.secretDefault(x) || r.secretDefault(y) || r.secretVia[y] || secretDefaultText(x, v)) {
					b.WriteString(" kept secret here |")
				} else if ok {
					fmt.Fprintf(&b, " `%s` |", v)
				} else {
					b.WriteString(" not set: the caller sets it |")
				}
			}
			b.WriteString("\n")
		}
		files["README.md"] = append(files["README.md"], b.String()...)
	}
	for _, k := range slices.Sorted(maps.Keys(r.tmplSrc)) {
		files["README.md"] = append(files["README.md"], "\n"+r.tmplSrcReadme(k)+"\n"...)
	}
	var facts []string
	for _, k := range slices.Sorted(maps.Keys(r.factUsed)) {
		facts = append(facts, "`"+k+"`")
	}
	if len(facts) > 0 {
		files["README.md"] = append(files["README.md"], "\nThese are built on each host from its facts, as Ansible builds them, unless you set them: "+strings.Join(facts, ", ")+". processor_vcpus is counted from the host's /proc/cpuinfo at plan time, as Ansible counts it, so the host has to be up then.\n"...)
	}
	if r.readsVersion {
		files["README.md"] = append(files["README.md"], "\nSome of the role's tasks test `ansible_version`, the version of Ansible running the play. A circuit has no Ansible, so each test is read as it comes out on every ansible-core from "+ansibleCoreFloor+" on; a test that comes out differently across those stays for review.\n"...)
	}
	if spent.full {
		return spentRole()
	}
	c.reportLinksOut()
	c.res.Files = files
	c.res.Variables = slices.Concat(order, used, looped, slices.Sorted(maps.Keys(r.factUsed)))
	c.res.withheld, c.res.sensitive = r.withheld, map[string]bool{}
	c.res.secretReads = maps.Clone(r.hidden)
	// A secret is one the role withholds: a name that reads as one with
	// a path or a number for its value, as ssl_key_path: /x has, isn't.
	secret := func(k string) bool { return r.secretVia[k] || r.secretNames[k] && r.secretDefault(k) }
	for _, m := range []map[string]bool{r.secretNames, r.secretVia} {
		for k := range m {
			if secret(k) {
				c.res.secretReads[k] = true
			}
		}
	}
	// And every name a secret's value reads, the role's or not: a caller's
	// var it's built from holds the secret too (#2220).
	for _, src := range r.tieSrcs {
		for _, kv := range pairs(src) {
			if secret(kv[0].Value) {
				scalarsIn(kv[1], func(s string) { jinjaNames(s, false, func(n string) { c.res.secretReads[n] = true }) })
			}
		}
	}
	c.res.roleCalls, c.res.readsVars, c.res.ties = r.calls, r.sink != nil && r.sink.walked, nameEdges(r.tieSrcs...)
	for k, v := range r.ties {
		c.res.ties[k] = append(c.res.ties[k], v...)
	}
	// What its tasks set and read, by their shape; see taskWalker.
	g := &secretGraph{edges: c.res.ties, seeds: c.res.secretReads}
	w := newTaskWalker(g, roleTaskFiles(r.taskFiles, c.taskFileAt), func(string) bool { return true })
	for _, f := range r.taskFiles {
		c.res.hides = w.file(f, false) || c.res.hides
	}
	c.res.factMods, c.res.factNamed = g.factMods, r.factNamed
	c.res.hides = c.res.hides || len(r.hidden) > 0
	for k, n := range r.secrets {
		c.res.sensitive[k] = n > 0
	}
	return c.res, nil
}

var identifier = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// unfollowedInclude is an include_vars the converter doesn't follow: at is
// file:line, and pos its place in the role's flattened task order.
type unfollowedInclude struct {
	at        string
	pos       int
	values    map[string]includeValue
	knownFile bool
	when      []hostTest
	whenKnown bool
}

type includeValue struct {
	value string
	ok    bool
}

// unfollowedBefore lists the unfollowed include_vars that run before task,
// the only ones that can set a value the task reads. A task the flattened
// order doesn't know gets all of them.
func (r *role) unfollowedValueChanges(task *yaml.Node, family osFamily, name, value string) []string {
	pos, known := r.flatAt[task]
	var out []string
	for _, u := range r.unfollowedAt {
		if known && u.pos >= pos || !u.appliesTo(family) {
			continue
		}
		if task != nil && !u.knownFile && r.gapTrusted(name) {
			continue
		}
		if u.knownFile {
			if loaded, sets := u.values[name]; !sets {
				continue
			} else if loaded.ok && loaded.value == value {
				continue
			}
		}
		out = append(out, u.at)
	}
	return out
}

func (u unfollowedInclude) appliesTo(family osFamily) bool {
	if !u.whenKnown {
		return true
	}
	for _, distribution := range familyDistributions[family.ansible] {
		for _, version := range osVersions[distribution] {
			applies := true
			for _, test := range u.when {
				if !test.holds(family.ansible, distribution, version) {
					applies = false
					break
				}
			}
			if applies {
				return true
			}
		}
	}
	return false
}

// gapTrusted reports whether an axis entry without src means Ansible has no
// value there: when the converter follows every include_vars, or else when
// each vars file that sets src is one a followed include could load, for
// some OS, Conn3x's or not. Otherwise an include it doesn't follow could
// supply the value.
func (r *role) gapTrusted(src string) bool {
	return len(r.unfollowedLoaders(src)) == 0
}

// unfollowedLoaders lists, as file:line in task order, each include_vars
// the converter doesn't follow that could load a vars file setting src that
// no followed include could load: the includes that make gapTrusted false.
func (r *role) unfollowedLoaders(src string) []string {
	if r.varsComplete {
		return nil // nothing the converter doesn't follow loads a file
	}
	var files []string
	for _, file := range r.varFiles[src] {
		covered := false
		for _, inc := range r.varsIncludes {
			for _, t := range inc.templates {
				covered = covered || templateMatches(t, file)
			}
		}
		if !covered {
			files = append(files, file)
		}
	}
	var out []string
	for i, u := range r.unfollowedVars {
		for _, file := range files {
			if loads, _ := includeMayLoad(u, file); loads {
				out = append(out, r.unfollowedAt[i].at)
				break
			}
		}
	}
	return out
}

// unfollowedWhy says, after "which is set in", where name is set and which
// include_vars the converter doesn't follow loads one of those files by a
// name built from something other than host facts; "" when none does.
func (r *role) unfollowedWhy(name string) string {
	files := r.varFiles[name]
	for _, file := range files {
		if ta, free := r.mayLoad(file); ta != nil && free != "" {
			if len(files) == 1 {
				file = "that file"
			}
			return fmt.Sprintf("%s; the include_vars at %s line %d loads %s by a name built from %s, not a host fact, so which hosts load it isn't known when the circuit is written", joinAnd(files), ta.file, ta.node.Line, file, free)
		}
	}
	return ""
}

// mayLoad returns the include_vars the converter doesn't follow that could
// load file, or nil: one a name it tries matches, with each Jinja
// expression that isn't a host fact read as any text, the first such
// expression given as free. A name it can't read could be any file.
func (r *role) mayLoad(file string) (ta *taskAt, free string) {
	for i := range r.unfollowedVars {
		if loads, free := includeMayLoad(r.unfollowedVars[i], file); loads {
			return &r.unfollowedVars[i], free
		}
	}
	return nil, ""
}

// includeMayLoad reports whether the include_vars u could load file, as
// mayLoad reads it, and the first Jinja expression in the matching name
// that isn't a host fact.
func includeMayLoad(u taskAt, file string) (bool, string) {
	t := mapping(u.node)
	arg := firstNode(t["include_vars"], t["ansible.builtin.include_vars"])
	if arg.Kind == yaml.MappingNode && len(arg.Content) == 2 && arg.Content[0].Value == "file" {
		arg = arg.Content[1]
	}
	names := []*yaml.Node{arg}
	if m := bareRef.FindStringSubmatch(arg.Value); m != nil && m[1] == "item" {
		names = nil
		ff := t["with_first_found"]
		entries := seq(ff)
		if ff == nil || ff.Kind != yaml.SequenceNode {
			entries = []*yaml.Node{ff}
		}
		for _, e := range entries {
			if e != nil && e.Kind == yaml.MappingNode && mapping(e)["paths"] == nil {
				e = mapping(e)["files"]
			}
			if e != nil && e.Kind == yaml.SequenceNode {
				names = append(names, e.Content...)
			} else {
				names = append(names, e)
			}
		}
	}
	for _, name := range names {
		if name == nil || name.Kind != yaml.ScalarNode {
			return true, ""
		}
		var b strings.Builder
		b.WriteString("^")
		v, rest, free := strings.TrimPrefix(name.Value, "vars/"), 0, ""
		for _, loc := range jinjaExpr.FindAllStringSubmatchIndex(v, -1) {
			b.WriteString(regexp.QuoteMeta(v[rest:loc[0]]))
			rest = loc[1]
			segs, ok := nameTemplate(v[loc[0]:loc[1]])
			if ok && len(segs) == 3 && segs[1].fact != "" {
				b.WriteString(factPattern[segs[1].fact])
			} else {
				b.WriteString(".*")
				if !ok && free == "" {
					free = v[loc[2]:loc[3]]
				}
			}
		}
		b.WriteString(regexp.QuoteMeta(v[rest:]) + "$")
		if re, err := regexp.Compile(b.String()); err != nil || re.MatchString(strings.TrimPrefix(file, "vars/")) {
			return true, free
		}
	}
	return false, ""
}

// factPattern is what each fact can put in a file name. os_family takes
// one of Ansible's family names; a distribution can be any name.
var factPattern = map[string]string{
	"family":       `(?:RedHat|Debian|Suse|Archlinux|Gentoo|Alpine|FreeBSD|OpenBSD|NetBSD|DragonFly|Darwin|Solaris|AIX|HP-UX|Slackware|Mandrake|Altlinux|ClearLinux|Flatcar|Mandriva|Windows)`,
	"major":        `[0-9]+`,
	"version":      `[0-9][0-9.]*`,
	"distribution": `[^/]+`,
}

// templateMatches reports whether a with_first_found or include_vars name
// template could name file, a path such as vars/RedHat-9.yml.
func templateMatches(segs []namePart, file string) bool {
	var b strings.Builder
	b.WriteString("^(?:vars/)?")
	for _, s := range segs {
		if s.fact != "" {
			b.WriteString(factPattern[s.fact])
		} else {
			b.WriteString(regexp.QuoteMeta(strings.TrimPrefix(s.lit, "vars/")))
		}
	}
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	return err == nil && re.MatchString(strings.TrimPrefix(file, "vars/"))
}

// otherFamilyFile matches a vars file named for an OS family, perhaps with
// a release, such as vars/Suse.yml or vars/FreeBSD-14.yml.
var otherFamilyFile = regexp.MustCompile(`^vars/(` + factPattern["family"] + `)(?:-[0-9][0-9.]*)?\.ya?ml$`)

// loadableVarFiles splits the files under vars/ that set name into those a
// Debian or Red Hat family host could load and those none could. A file is
// in the second only when no axis entry loads it and it's named for a
// family other than those two, such as vars/Suse.yml: a host Conn3x
// configures can be a distribution the axis doesn't list, as Oracle Linux,
// whose vars/OracleLinux.yml would load. unmodeled is set when such a file
// is among the first. When the converter doesn't follow every include_vars,
// any file could load, so all are in the first.
func (r *role) loadableVarFiles(name string) (loadable, ignored []string, unmodeled bool) {
	if r.varsIncludes == nil || !r.varsComplete {
		return r.varFiles[name], nil, true
	}
	loads := map[string]bool{}
	for _, a := range r.axis {
		for _, f := range a.files {
			loads[path.Clean(f)] = true
		}
	}
	for _, f := range r.varFiles[name] {
		m := otherFamilyFile.FindStringSubmatch(path.Clean(f))
		switch {
		case loads[path.Clean(f)]:
			loadable = append(loadable, f)
		case m != nil && m[1] != "Debian" && m[1] != "RedHat":
			ignored = append(ignored, f)
		default:
			loadable, unmodeled = append(loadable, f), true
		}
	}
	return loadable, ignored, unmodeled
}

// otherVarFiles reads the top-level names set in vars/*.yml besides main,
// so a reason can say a variable comes from one of them. A file that can't
// be read is left out; it only makes the reason less specific.
func (c *converter) otherVarFiles() map[string][]string {
	out := map[string][]string{}
	matches := c.glob("vars", "*")
	sort.Strings(matches)
	for _, m := range matches {
		base := filepath.Base(m)
		ext := filepath.Ext(base)
		if (ext != ".yml" && ext != ".yaml") || strings.TrimSuffix(base, ext) == "main" {
			continue
		}
		src, err := c.readFile(m)
		var doc yaml.Node
		if err != nil || parse(src, &doc) != nil || len(doc.Content) == 0 {
			continue
		}
		for _, kv := range pairs(doc.Content[0]) {
			out[kv[0].Value] = append(out[kv[0].Value], "vars/"+base)
		}
	}
	return out
}

// entryFile is the file under the role that sub/f names, as Ansible
// finds it: f itself when it has an extension, and otherwise f.yml, f.yaml
// or f. It's empty when there's none. Each look goes through the role's
// root, and one that leads out of it is the file, which reading then
// refuses, whatever is there (#2547).
func (c *converter) entryFile(sub, f string) string {
	names := []string{f}
	if ext := filepath.Ext(f); ext != ".yml" && ext != ".yaml" && ext != ".json" {
		names = []string{f + ".yml", f + ".yaml", f + ".json", f}
	}
	root, rootDir := c.lookRoot()
	for _, n := range names {
		rel := filepath.ToSlash(filepath.Join(sub, n))
		// A name there only in another case isn't in the role, on any
		// disk, nor is the next name (#2553). Only the name given is
		// matched by case here, not sub, as main's fixed names aren't.
		if _, folded := c.looks().exactlyNamed(place{c.path(sub), root, rootDir}, c.path(rel)); folded {
			return ""
		}
		if st, err := statIn(root, rootDir, c.path(rel), false); err == nil && !st.IsDir() || convert.LinkOut(err) {
			return rel
		}
	}
	return ""
}

// roleMainNames are the names Ansible reads a role's tasks, handlers,
// meta, defaults or vars from, in its order (#2220 rescan 39).
var roleMainNames = []string{"main.yml", "main.yaml", "main.json", "main"}

// main reads a role's sub/main.yml, or .yaml, .json, or main, as Ansible
// does, returning the document and the file it read. With an entry for
// sub, it reads that file instead.
func (c *converter) main(body *hclwrite.Body, sub string) (*yaml.Node, string) {
	names := roleMainNames
	if f, ok := c.entry[sub]; ok {
		names = []string{strings.TrimPrefix(c.entryFile(sub, f), sub+"/")}
	}
	root, rootDir := c.lookRoot()
	// A linked sub/ that leads out is named as the link, not as a file in
	// it that may not be there (#2549).
	if st, err := statIn(root, rootDir, c.path(sub), true); err == nil && st.Mode()&fs.ModeSymlink != 0 {
		if _, err := statIn(root, rootDir, c.path(sub), false); convert.LinkOut(err) {
			c.note(body, sub, sub+"/", 0, "can't be read: "+sub+"/ is a link out of the role's directory, or an absolute one, and the converter follows neither")
			return nil, filepath.ToSlash(filepath.Join(sub, names[0]))
		}
	}
	for _, n := range names {
		rel := filepath.ToSlash(filepath.Join(sub, n))
		// Through the root: a link out is read, and refused, whatever
		// is there, so what's outside can't change the output (#2547).
		st, err := statIn(root, rootDir, c.path(rel), false)
		if err != nil && !convert.LinkOut(err) {
			continue
		}
		if err == nil && st.IsDir() {
			c.note(body, sub, rel, 0, "keeps its "+sub+" in a directory of files, which the converter can't read yet")
			return nil, rel
		}
		src, err := c.readFile(c.path(rel))
		var doc yaml.Node
		if err == nil {
			err = parse(src, &doc)
		}
		if err != nil {
			c.note(body, sub, rel, 0, "can't be read: "+err.Error())
			return nil, rel
		}
		if len(doc.Content) == 0 {
			return nil, rel
		}
		return doc.Content[0], rel
	}
	return nil, filepath.ToSlash(filepath.Join(sub, "main.yml"))
}

// meta notes what meta/ asks of Ansible that the circuit doesn't do.
func (c *converter) meta(body *hclwrite.Body) {
	m, file := c.main(body, "meta")
	t := mapping(m)
	var deps []string
	for _, d := range seq(t["dependencies"]) {
		dm := mapping(d)
		deps = append(deps, firstNonEmpty(scalar(d), scalar(dm["role"]), scalar(dm["name"]), "a role"))
	}
	if len(deps) > 0 && !c.depsCalled {
		c.note(body, "dependencies", file, t["dependencies"].Line, "runs the roles "+strings.Join(deps, ", ")+" first; convert a playbook that runs this role, with -out, and they're converted and called before it")
	}
	if n := t["argument_specs"]; n != nil {
		c.note(body, "argument_specs", file, n.Line, "checks the role's arguments, which the converter doesn't carry over to variable types and validation yet")
	} else if _, err := c.statRoot(c.path("meta/argument_specs.yml"), false); err == nil {
		c.note(body, "argument_specs", "meta/argument_specs.yml", 0, "checks the role's arguments, which the converter doesn't carry over to variable types and validation yet")
	} else if convert.LinkOut(err) {
		c.note(body, "argument_specs", "meta/argument_specs.yml", 0, "may check the role's arguments, but can't be read: "+errLinkOut.Error())
	}
}

// note records something about the whole role for review, as a comment at
// the top of main.circuit.hcl.
func (c *converter) note(body *hclwrite.Body, what, file string, line int, reason string) {
	reason = readableReason(reason)
	c.res.Review = append(c.res.Review, Issue{Task: what, File: file, Line: line, Reason: reason})
	where := file
	if line > 0 {
		where = fmt.Sprintf("%s line %d", file, line)
	}
	convert.Comment(body, fmt.Sprintf("TODO(convert): %s (%s) %s.", what, where, reason))
}

// loopKey is the field a loop over maps is keyed by: name if the task
// needs it, else the first field it needs. Empty when it needs none.
func loopKey(fields map[string]*string) string {
	var need []string
	for f, d := range fields {
		if d == nil {
			need = append(need, f)
		}
	}
	if slices.Contains(need, "name") {
		return "name"
	}
	slices.Sort(need)
	if len(need) == 0 {
		return ""
	}
	return need[0]
}

// checkLoop says why a loop over the default k, reading fields from its
// items, can't convert: k read both as plain values and as maps, a field
// read with two defaults, an item without a field the loop needs, or no
// field to key the loop by.
func (r *role) checkLoop(k string, fields map[string]*string) string {
	if len(fields) == 0 {
		if r.mapFields[k] != nil {
			return fmt.Sprintf("loops over %q as plain values, where another task reads fields from its items", k)
		}
		return ""
	}
	if r.listUsed[k] {
		return fmt.Sprintf("reads fields from the items of %q, where another task loops over them as plain values", k)
	}
	for f := range fields {
		if r.mapTypes[k][f] != "" {
			return fmt.Sprintf("reads item.%s as text, where a template loops over it as a list", f)
		}
	}
	if loopKey(fields) == "" {
		return fmt.Sprintf("reads only fields with a default from the items of %q, so there's no field every item has to tell the steps apart by", k)
	}
	for f, d := range fields {
		if old, seen := r.mapFields[k][f]; seen && old != nil && d != nil && *old != *d {
			return fmt.Sprintf("reads item.%s with the default %q, where another task gives it %q", f, strings.ReplaceAll(*d, omitted, "omit"), strings.ReplaceAll(*old, omitted, "omit"))
		}
		if d != nil {
			continue
		}
		for i, it := range r.maps[k] {
			if _, ok := it[f]; !ok {
				return fmt.Sprintf("reads item.%s, which item %d of %q doesn't have, so Ansible would stop there", f, i+1, k)
			}
		}
	}
	return ""
}

// useMapLoop records the fields a converted loop over k reads, which make
// up its variable's type, and returns the field it's keyed by.
func (r *role) useMapLoop(k string, fields map[string]*string) string {
	if r.mapFields[k] == nil {
		r.mapFields[k] = map[string]*string{}
	}
	for f, d := range fields {
		if old, seen := r.mapFields[k][f]; !seen || old != nil && d == nil {
			r.mapFields[k][f] = d // a bare read anywhere makes the field required
		}
	}
	key := loopKey(fields)
	if !slices.Contains(r.mapKeys[k], key) {
		r.mapKeys[k] = append(r.mapKeys[k], key)
	}
	return key
}

// mapList reads a default that's a list of maps whose values are plain,
// as plainValue reads each, or lists of plain values or of maps of plain
// values, which only a template's nested for reads: those are in nested,
// by item.
func mapList(n *yaml.Node) (items []map[string]string, nested []map[string]*yaml.Node, ok bool) {
	if n == nil || n.Kind != yaml.SequenceNode || len(n.Content) == 0 {
		return nil, nil, false
	}
	for _, e := range n.Content {
		if e.Kind != yaml.MappingNode {
			return nil, nil, false
		}
		item, lists := map[string]string{}, map[string]*yaml.Node{}
		for _, kv := range pairs(e) {
			if !identifier.MatchString(kv[0].Value) || yaml11NotText(kv[0]) {
				return nil, nil, false
			}
			if kv[1].Kind == yaml.SequenceNode && nestedList(kv[1]) {
				lists[kv[0].Value] = kv[1]
				continue
			}
			v, _, why := plainValue(kv[1])
			if why != "" {
				return nil, nil, false
			}
			item[kv[0].Value] = v
		}
		items, nested = append(items, item), append(nested, lists)
	}
	return items, nested, true
}

// nestedList reports whether n is a list of plain values, or of maps of
// plain values with keys Ansible reads as the converter does.
func nestedList(n *yaml.Node) bool {
	for _, e := range n.Content {
		if e.Kind != yaml.MappingNode {
			if _, _, why := plainValue(e); why != "" {
				return false
			}
			continue
		}
		for _, kv := range pairs(e) {
			if _, _, why := plainValue(kv[1]); why != "" || !identifier.MatchString(kv[0].Value) || yaml11NotText(kv[0]) {
				return false
			}
		}
	}
	return true
}

// nestedItems are the items of the field f of every item of the list of
// maps k the role sets, or false when one of them has text there.
func (r *role) nestedItems(k, f string) ([]*yaml.Node, bool) {
	var out []*yaml.Node
	for i, it := range r.maps[k] {
		if _, text := it[f]; text {
			return nil, false
		}
		if n := r.nestedAt(k, i)[f]; n != nil {
			out = append(out, n.Content...)
		}
	}
	return out, true
}

// nestedAt is item i's list fields in the list of maps k, nil for none.
func (r *role) nestedAt(k string, i int) map[string]*yaml.Node {
	if i < len(r.mapNested[k]) {
		return r.mapNested[k][i]
	}
	return nil
}

// nestedValue is a list field's YAML as the value of its variable's
// default: text for plain values, as plainValue reads them, and objects
// of text for maps.
func nestedValue(n *yaml.Node) cty.Value {
	vals := make([]cty.Value, len(n.Content))
	for i, e := range n.Content {
		if e.Kind != yaml.MappingNode {
			v, _, _ := plainValue(e)
			vals[i] = cty.StringVal(v)
			continue
		}
		obj := map[string]cty.Value{}
		for _, kv := range pairs(e) {
			v, _, _ := plainValue(kv[1])
			obj[kv[0].Value] = cty.StringVal(v)
		}
		vals[i] = cty.ObjectVal(obj)
	}
	return cty.TupleVal(vals)
}

// yaml11NotText reports whether an unquoted key is one PyYAML, which
// Ansible loads YAML with, resolves to a bool or null under YAML 1.1, as
// on: becomes True. The converter reads YAML 1.2, where it stays text, so
// item.on would read a field that, in Ansible, isn't there. y and n go
// further than PyYAML's resolver, which leaves them text; refusing them
// is the safe side.
func yaml11NotText(k *yaml.Node) bool {
	if k.Style != 0 {
		return false
	}
	switch strings.ToLower(k.Value) {
	case "y", "n", "yes", "no", "true", "false", "on", "off", "null", "~":
		return true
	}
	return false
}

// mapFieldNumber is whether an item of the list of maps k has a number
// for the field f, as YAML reads it.
func (r *role) mapFieldNumber(k, f string) bool {
	for _, it := range seq(r.defaultNodes[k]) {
		for _, kv := range pairs(it) {
			if _, number, _ := plainValue(kv[1]); kv[0].Value == f && number {
				return true
			}
		}
	}
	return false
}

// mapVariable writes the variable for a list of maps a loop reads: an
// object per item with the fields the loops read, and a check that each
// field a loop is keyed by is different in every item.
func (r *role) mapVariable(vb *hclwrite.Body, k, defaultsFile string) {
	fields := slices.Sorted(maps.Keys(r.mapFields[k]))
	var typ []string
	for _, f := range fields {
		if t := r.mapTypes[k][f]; t != "" {
			if r.mapFields[k][f] != nil {
				t = "optional(" + t + ")"
			}
			typ = append(typ, f+" = "+t)
		} else if d := r.mapFields[k][f]; d != nil && *d == omitted {
			typ = append(typ, f+" = optional(string)")
		} else if d != nil {
			typ = append(typ, fmt.Sprintf("%s = optional(string, \"%s\")", f, quoted(*d)))
		} else {
			typ = append(typ, f+" = string")
		}
	}
	b := vb.AppendNewBlock("variable", []string{k}).Body()
	b.SetAttributeRaw("type", rawTokens("list(object({ "+strings.Join(typ, ", ")+" }))"))
	if len(r.maps[k]) == 0 {
		b.SetAttributeRaw("default", rawTokens("[]"))
	} else if r.secretDefault(k) {
		r.withheld = append(r.withheld, k)
	} else {
		items := make([]cty.Value, len(r.maps[k]))
		for i, it := range r.maps[k] {
			obj := map[string]cty.Value{}
			for f, v := range it {
				obj[f] = cty.StringVal(v)
			}
			for f, n := range r.nestedAt(k, i) {
				if r.mapTypes[k][f] != "" {
					obj[f] = nestedValue(n)
				}
			}
			items[i] = cty.ObjectVal(obj)
		}
		b.SetAttributeValue("default", cty.TupleVal(items))
	}
	b.SetAttributeValue("description", cty.StringVal("From the role's "+defaultsFile+". Each item is one pass of the loop that uses it."))
	for _, f := range fields {
		pathValidations(b, k, f, r.pathRules[k+"."+f], false, "")
	}
	for _, key := range r.mapKeys[k] {
		v := b.AppendNewBlock("validation", nil).Body()
		v.SetAttributeRaw("condition", rawTokens(fmt.Sprintf("length(distinct([for i in var.%s : i.%s])) == length(var.%s)", k, key, k)))
		v.SetAttributeValue("error_message", cty.StringVal(fmt.Sprintf("Each item of %s needs its own %s: a step runs once per %s.", k, key, key)))
	}
}

// plainList reads a default that's a list of plain values, as plainValue
// reads each, all different, since a step's for_each refuses repeats.
func plainList(n *yaml.Node) ([]string, bool) {
	if n == nil || n.Kind != yaml.SequenceNode {
		return nil, false
	}
	items := []string{}
	for _, e := range n.Content {
		v, _, why := plainValue(e)
		if why != "" || slices.Contains(items, v) {
			return nil, false
		}
		items = append(items, v)
	}
	return items, true
}

// plainValue reads a role variable as Ansible prints it into a string: plain
// text, or a whole number. Otherwise why says what it is. Ansible reads YAML
// 1.1, where yes is true and 0777 is 511, so a plain scalar counts as text
// only when it can't be read as anything else.
func plainValue(n *yaml.Node) (val string, number bool, why string) {
	if n == nil || n.Kind != yaml.ScalarNode {
		return "", false, "a list, a map or an alias"
	}
	v := n.Value
	if strings.Contains(v, "{{") || strings.Contains(v, "{%") {
		return "", false, "a Jinja expression"
	}
	// Ansible can read text like [1, 2] back as a list.
	if t := strings.TrimSpace(v); strings.HasPrefix(t, "[") || strings.HasPrefix(t, "{") {
		return "", false, "text that Ansible could read as a list or a map"
	}
	if n.Style&(yaml.SingleQuotedStyle|yaml.DoubleQuotedStyle|yaml.LiteralStyle|yaml.FoldedStyle) != 0 || n.Tag == "!!str" && n.Style&yaml.TaggedStyle != 0 {
		return v, false, ""
	}
	if wholeNumber.MatchString(v) {
		return v, true, ""
	}
	switch strings.ToLower(v) {
	case "y", "n":
		return "", false, "y or n, which Ansible reads as text: a bare when finds it true, but | bool reads n as false"
	case "", "~", "null", "yes", "no", "true", "false", "on", "off":
		return "", false, "true, false or empty"
	}
	if !textStart.MatchString(v) && !digitText.MatchString(v) && !dottedDigits.MatchString(v) {
		return "", false, "a value YAML could read as a number or a date"
	}
	return v, false, ""
}

var (
	wholeNumber = regexp.MustCompile(`^(0|-?[1-9][0-9]*)$`)
	textStart   = regexp.MustCompile(`^[A-Za-z/]`)
	// digitText is text that starts with a digit, as 20-apcu.ini, yet has a
	// letter no YAML 1.1 number or date, and no Python literal, can hold:
	// they use only a to f, j, o, t, x and z.
	digitText = regexp.MustCompile(`^[0-9].*[g-ik-np-suvwyG-IK-NP-SUVWY]`)
	// dottedDigits is text such as 127.0.0.1 or 1.2.3: PyYAML's float
	// takes one dot (yaml/resolver.py), and no other implicit type a dot.
	dottedDigits = regexp.MustCompile(`^[0-9]+(\.[0-9]+){2,}$`)
)

// copy adds a file a task copies from the role to the circuit.
// nfcFile reports whether the local file p, which a step will read with
// file(), is Unicode NFC; file() returns a cty string, which OpenTofu
// composes, where Ansible copies the bytes as they are.
func (in *input) nfcFile(key, p string) bool {
	b, err := in.readFile(p)
	if err != nil {
		in.fail(fmt.Sprintf("%s can't be read: %s", p, err))
		return false
	}
	if !norm.NFC.IsNormal(b) {
		in.fail(key + " " + p + " " + notNFC)
		return false
	}
	return true
}

func (in *input) copy(p string) {
	b, err := in.readFile(p)
	if err != nil {
		in.fail(fmt.Sprintf("%s can't be read: %s", p, err))
		return
	}
	if in.out == nil {
		in.out = map[string][]byte{}
	}
	in.out[p] = b
}

// pairs lists a mapping's keys and values in the order they're written.
func pairs(n *yaml.Node) [][2]*yaml.Node {
	return mergedPairs(n, map[*yaml.Node]bool{})
}

// mergedPairs are n's key and value pairs with a YAML merge key's mappings
// merged in, as Ansible's loader merges them: n's own keys win, then the
// mappings in the order a merge key lists them (#2220 rescan 32).
func mergedPairs(n *yaml.Node, seen map[*yaml.Node]bool) [][2]*yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode || seen[n] {
		return nil
	}
	seen[n] = true
	defer delete(seen, n)
	var out, merged [][2]*yaml.Node
	have := map[string]bool{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if isMergeKey(k) {
			from := []*yaml.Node{deref(v)}
			if d := deref(v); d != nil && d.Kind == yaml.SequenceNode {
				from = d.Content
			}
			for _, m := range from {
				merged = append(merged, mergedPairs(deref(m), seen)...)
			}
			continue
		}
		have[k.Value] = true
		out = append(out, [2]*yaml.Node{k, v})
	}
	for _, kv := range merged {
		if !have[kv[0].Value] {
			have[kv[0].Value] = true
			out = append(out, kv)
		}
	}
	return out
}

func has(m map[string]string, k string) bool { _, ok := m[k]; return ok }

func sortedSet(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func readme(base, name string, review int, order []string, defaults map[string]*roleDefault, computed map[string]string, secret func(string) bool, withheld []string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "# circuit-%s\n\nA [Conn3x](https://conn3x.org) circuit converted from the Ansible role `%s` by `conn3x convert ansible -role`.\n\n", name, base)
	switch review {
	case 0:
		b.WriteString("Every task converted.\n\n")
	case 1:
		b.WriteString("One thing still needs you. It's marked `TODO(convert)` in `main.circuit.hcl`, with the reason.\n\n")
	default:
		fmt.Fprintf(&b, "%d things still need you. Each is marked `TODO(convert)` in `main.circuit.hcl`, with the reason.\n\n", review)
	}
	fmt.Fprintf(&b, "## Usage\n\n```hcl\nmodule %q {\n  source = \"./circuit-%s\"\n\n  hosts = {\n    web1 = \"203.0.113.10\"\n  }\n\n  ssh_private_key_file = \"~/.ssh/id_ed25519\"\n", name, name)
	if len(withheld) > 0 {
		// Their defaults were secrets, so the converter left them out.
		b.WriteString("\n  # Values the role withholds, secrets or ones free text such as a command line or a template reads; set them yourself.\n")
		for _, k := range withheld {
			fmt.Fprintf(&b, "  %s = var.%s\n", k, k)
		}
	}
	b.WriteString("}\n```\n\nThen run `conn3x init` and `conn3x apply`.\n\n")
	b.WriteString("## Variables\n\n`hosts` and the `ssh_` variables say where to log in and how; see `variables.tf`.")
	if len(order) == 0 {
		b.WriteString("\n")
		return []byte(b.String())
	}
	b.WriteString(" The rest are the role's defaults:\n\n| Name | Default |\n| --- | --- |\n")
	for _, k := range order {
		d := defaults[k]
		v := d.value
		if !d.number && !d.boolean {
			v = string(hclwrite.TokensForValue(cty.StringVal(v)).Bytes())
		}
		switch {
		case secret(k):
			fmt.Fprintf(&b, "| `%s` | (withheld: set it yourself) |\n", k)
			continue
		case computed[k] != "":
			// Built from other defaults, as local.k.
			v = computed[k]
		}
		fmt.Fprintf(&b, "| `%s` | `%s` |\n", k, strings.ReplaceAll(v, "|", `\|`))
	}
	// The converter refuses the role's own text that isn't NFC; a caller's can't be caught (#1550).
	b.WriteString("\nOpenTofu stores every string in Unicode NFC, so a value you pass with `e` followed by U+0301 reaches the host as `é`, U+00E9, where Ansible writes it as given.\n")
	return []byte(b.String())
}

// secretDefault says whether a default holds a secret, so its variable
// has no default and the README doesn't show it: a no_log task passes it to
// a write-only argument, or secretNames has it, unless it's a bool or a
// number, or a template's name, which is a path.
func (r *role) secretDefault(k string) bool {
	if r.secrets[k] > 0 || r.secretVia[k] {
		return true
	}
	if d := r.defaults[k]; d != nil && (d.boolean || d.number) || r.tmplSrc[k] != "" {
		return false
	}
	return r.secretNames[k]
}

// shown is how a review reason gives the default k's value: quoted, or
// not at all for a secret.
func (r *role) shown(k string) string {
	if r.secretDefault(k) {
		return "kept secret here"
	}
	return strconv.Quote(r.defaults[k].value)
}

// secretNode says whether the default k is a secret: Ansible Vault
// encrypts it, or its text, or a key's in it, is one by
// secretDefaultText. A map whose name ends in a word for one is one whole.
func secretNode(k string, n *yaml.Node) bool {
	return secretNodeSeen(k, n, map[nodeName]bool{})
}

// nodeName is a node read under a name, as secretNodeSeen visits it.
type nodeName struct {
	k string
	n *yaml.Node
}

// secretNodeSeen is secretNode, walking each node under each name once:
// an alias can point back up its own tree (db: &a [*a]) or name the same
// node many times over, and a pair seen before can't change the answer.
func secretNodeSeen(k string, n *yaml.Node, seen map[nodeName]bool) bool {
	if n == nil || seen[nodeName{k, n}] {
		return false
	}
	seen[nodeName{k, n}] = true
	switch n.Kind {
	case yaml.AliasNode:
		return secretNodeSeen(k, n.Alias, seen)
	case yaml.ScalarNode:
		return n.Value == vaultMark || strings.HasPrefix(n.Tag, "!vault") || secretDefaultText(k, n.Value)
	case yaml.MappingNode:
		if secretName(k) {
			return true
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			if secretNodeSeen(n.Content[i].Value, n.Content[i+1], seen) {
				return true
			}
		}
	case yaml.SequenceNode:
		// Its scalars joined, as a command's words are: ["--password", "x"]
		// is one (#2220 rescan 45).
		if nodeGate(n) != "" {
			return true
		}
		// Its plain values' own tests don't turn on k: kept for a big
		// list many names alias; k's name test still runs on each.
		named := secretName(k)
		if memoBool("\x00plainsecret", n, func() bool {
			for _, c := range n.Content {
				if c = deref(c); c != nil && c.Kind == yaml.ScalarNode && (c.Value == vaultMark || strings.HasPrefix(c.Tag, "!vault") || convert.LooksSecret(c.Value) || textGate([]string{c.Value}) != "") {
					return true
				}
			}
			return false
		}) {
			return true
		}
		for _, c := range n.Content {
			if d := deref(c); d != nil && d.Kind == yaml.ScalarNode && !named {
				continue // its tests are the memo's
			}
			if secretNodeSeen(k, c, seen) {
				return true
			}
		}
	}
	return false
}

// secretDefaultText says whether v, the text of k, is a secret: it matches
// convert.LooksSecret, or k's last word names one and v isn't text that's
// plainly something else: empty, a whole number, a YAML 1.1 bool, a path,
// or, for a key, as an apt key's is, a URL with no user info. A token's or
// a password's URL, as a webhook's, is the secret.
func secretDefaultText(k, v string) bool {
	w := lastWord(k)
	// The same as a step's text: a default a step would refuse to write
	// isn't written as a default either (#2220 rescan 44).
	if convert.LooksSecret(v) || textGate([]string{v}) != "" {
		return true
	}
	return secretName(k) && v != "" && !wholeNumber.MatchString(v) && !yaml11Bool.MatchString(v) && !realPath(v) &&
		(w != "key" || !plainURL.MatchString(v))
}

// anchorsIn are the nodes under n that carry a YAML anchor or that an
// alias under n stands for.
func anchorsIn(n *yaml.Node) []*yaml.Node {
	if n == nil {
		return nil
	}
	var out []*yaml.Node
	switch {
	case n.Kind == yaml.AliasNode:
		out = append(out, n.Alias)
	case n.Anchor != "":
		out = append(out, n)
	}
	for _, e := range n.Content {
		out = append(out, anchorsIn(e)...)
	}
	return out
}

// secretName says whether k's last word names a secret, or k ends in
// secret_key_base, as Rails' does, or secretKeyBase.
func secretName(k string) bool {
	w := strings.ToLower(strings.Join(nameWord.FindAllString(k, -1), "_"))
	return secretNouns[lastWord(k)] || strings.HasSuffix(w, "secret_key_base")
}

// lastWord is a name's last word, lower case, as in db_password_1 or
// apiKey. Only the last counts: ssl_private_key_path,
// password_hash_algorithm and api_token_header name something else.
func lastWord(k string) string {
	w := nameWord.FindAllString(k, -1)
	for len(w) > 0 && strings.Trim(w[len(w)-1], "0123456789") == "" {
		w = w[:len(w)-1]
	}
	if len(w) == 0 {
		return ""
	}
	return strings.TrimRight(strings.ToLower(w[len(w)-1]), "0123456789")
}

// realPath says whether v looks like a path, not a secret that starts
// with a slash: from /, ~/, ./, ../ or a drive, with no space, and another
// separator or a final .ext, as /etc/pip/token or ./site.key.
func realPath(v string) bool {
	rest := ""
	for _, p := range []string{"/", "~/", "./", "../"} {
		if strings.HasPrefix(v, p) {
			rest = v[len(p):]
			break
		}
	}
	if rest == "" && winPath.MatchString(v) {
		rest = v[3:]
	}
	return rest != "" && !strings.ContainsFunc(v, unicode.IsSpace) && (strings.ContainsAny(strings.TrimRight(rest, `/\`), `/\`) || fileExt.MatchString(rest))
}

var (
	nameWord    = regexp.MustCompile(`[A-Z]*[a-z0-9]+|[A-Z]+`)
	secretNouns = map[string]bool{"password": true, "passwd": true, "pass": true, "pwd": true, "secret": true, "token": true, "key": true,
		"apikey": true, "credential": true, "credentials": true, "psk": true, "passphrase": true,
		"pw": true, "htpasswd": true, "salt": true,
		// Plurals, but not keys, which are mostly public: authorized or apt keys.
		"passwords": true, "secrets": true, "tokens": true, "apikeys": true, "psks": true, "passphrases": true}
	// plainURL is a URL with no user info, such as an apt key's.
	plainURL = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://[^/?#@]*(?:[/?#]|$)`)
	winPath  = regexp.MustCompile(`^[A-Za-z]:[\\/]`)
	fileExt  = regexp.MustCompile(`[^/\\.]\.[A-Za-z0-9]{1,8}$`)
)

// circuitVariables are the variables every circuit takes, as in the
// circuits at github.com/conn3xorg.
const circuitVariables = `variable "hosts" {
  type        = any
  description = "The hosts to configure: a map of names to addresses, or to host objects with an address and settings such as host_key."

  validation {
    condition     = can(keys(var.hosts)) && alltrue([for v in values(var.hosts) : can(tostring(v)) || can(tostring(v.address))])
    error_message = "hosts must be a map whose values are addresses, or objects with an address."
  }
}

variable "ssh_user" {
  type        = string
  default     = "root"
  description = "The user to log in as."
}

variable "ssh_port" {
  type        = number
  default     = 22
  description = "The SSH port."
}

variable "ssh_private_key_file" {
  type        = string
  default     = null
  description = "Path to a private key file. When null, Conn3x uses the SSH agent."
}

variable "ssh_known_hosts_file" {
  type        = string
  default     = null
  description = "The known_hosts file to check host keys against. When null, Conn3x uses ~/.ssh/known_hosts."
}

variable "ssh_become" {
  type        = bool
  default     = false
  description = "Run every command as root through sudo. Set this when ssh_user isn't root."
}
`

// whenUses notes what a converted when or argument reads, so the circuit declares it:
// the installed packages, the family, or a list default.
func (r *role) whenUses(cond string) {
	r.callerUses(cond)
	if strings.Contains(cond, "data.conn3x_packages.") {
		r.packagesUsed = true
	}
	if strings.Contains(cond, "data.conn3x_host.") || strings.Contains(cond, "local.os_family[") {
		r.familyUsed = true
	}
	for _, m := range whenListRe.FindAllStringSubmatch(cond, -1) {
		if _, ok := r.lists[m[1]]; ok {
			r.listUsed[m[1]] = true
		} else if r.maps[m[1]] != nil {
			r.mapLenUsed[m[1]] = true
		}
	}
	r.objectUses(cond)
	for _, m := range versionUseRe.FindAllStringSubmatch(cond, -1) {
		if r.versions == nil {
			r.versions = map[string]bool{}
		}
		r.versions[m[1]] = true
	}
}

// boolWhen is a role task's when as a step's when, for the shapes a role
// uses to switch a feature on a default that's true or false: the default
// itself, through the bool filter, or either negated, as
// apache_create_vhosts | bool or not (ntp_enabled | bool), and a text or
// number default through the bool filter, as php_opcache_enable | bool
// with a default of "1". It also takes a text default compared to text, as
// docker_install_method == 'package'.
// A default can't change during a run, so either reads the same anywhere,
// and neither can a probe's result, read once at plan time, so a when on
// one converts here too. "" for any other when.
func (r *role) boolWhen(n *yaml.Node) string {
	if n.Kind != yaml.ScalarNode {
		return ""
	}
	cond, ok := squash(n.Value)
	if !ok {
		return ""
	}
	if p := r.probeWhen(cond); p != "" {
		return p
	}
	if m := textWhenRe.FindStringSubmatch(cond); m != nil {
		if d, ok := r.defaults[m[1]]; !ok || d.boolean || d.number {
			return ""
		}
		return fmt.Sprintf("%s %s \"%s\"", r.ref(m[1]), m[2], quoted(m[3]+m[4]))
	}
	// x | bool == true is x | bool, as the filter binds before ==.
	eq := boolEqRe.FindStringSubmatch(cond)
	if eq != nil {
		cond = eq[1]
	}
	m := boolWhenRe.FindStringSubmatch(cond)
	if m == nil {
		return ""
	}
	name := m[2] + m[3]
	d, ok := r.defaults[name]
	if !ok {
		return ""
	}
	neg := (m[1] != "") != (eq != nil && strings.EqualFold(eq[2], "false"))
	if !d.boolean {
		// The bool filter, as ansible-core's to_bool reads text or a
		// number: yes, on, true or 1 in any case, or the number 1, is
		// true, and anything else false. A name alone isn't true or false.
		if !strings.Contains(cond, "|") {
			return ""
		}
		if d.number {
			return fmt.Sprintf("%s %s 1", r.ref(name), map[bool]string{false: "==", true: "!="}[neg])
		}
		e := fmt.Sprintf(`contains(["1", "on", "true", "yes"], lower(%s))`, r.ref(name))
		if neg {
			e = "!" + e
		}
		return e
	}
	if neg {
		return "!var." + name
	}
	return "var." + name
}

var textWhenRe = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*) ?(==|!=) ?(?:'([^'\\]*)'|"([^"\\]*)")$`)

var boolEqRe = regexp.MustCompile(`^((?:not )?[A-Za-z_][A-Za-z0-9_]* ?\| ?bool) ?== ?(true|True|false|False)$`)

var boolWhenRe = regexp.MustCompile(`^(not )?(?:\(([A-Za-z_][A-Za-z0-9_]*) ?\| ?bool\)|([A-Za-z_][A-Za-z0-9_]*)(?: ?\| ?bool)?)$`)

// yamlBool reads a plain scalar as Ansible's YAML loader, PyYAML, does:
// yes, no, on and off are booleans too, in lower, title or upper case.
// y and n aren't, though YAML 1.1 lists them, and neither is a mixed case
// such as yEs: Ansible reads those as text, which a bare when finds true.
func yamlBool(n *yaml.Node) (bool, bool) {
	if n == nil || n.Kind != yaml.ScalarNode || n.Style != 0 {
		return false, false
	}
	switch n.Value {
	case "yes", "Yes", "YES", "true", "True", "TRUE", "on", "On", "ON":
		return true, true
	case "no", "No", "NO", "false", "False", "FALSE", "off", "Off", "OFF":
		return false, true
	}
	return false, false
}

// pathValidations adds the validations a default used in a path needs,
// each item of it when list, or field of each item when field is set.
// guard, before each condition on a plain value, lets a null one through.
func pathValidations(b *hclwrite.Body, k, field string, rules []string, list bool, guard string) {
	for _, rule := range []string{"abs", "noslash", "novars", "nonul"} {
		if !slices.Contains(rules, rule) {
			continue
		}
		cond, msg := `startswith(%s, "/")`, "an absolute path, starting with /"
		switch rule {
		case "noslash":
			cond, msg = `!endswith(%s, "/")`, "a path that doesn't end in /, which Ansible reads as a directory to write into"
		case "novars":
			cond, msg = `!strcontains(%s, "$")`, "a path without a $, which Ansible expands from the environment on the host"
		case "nonul":
			cond, msg = `!strcontains(%s, "\u0000")`, "a path without a NUL character, which no path can hold"
		}
		v := b.AppendNewBlock("validation", nil).Body()
		if field != "" {
			v.SetAttributeRaw("condition", rawTokens(fmt.Sprintf("alltrue([for i in var.%s : "+cond+"])", k, "i."+field)))
			v.SetAttributeValue("error_message", cty.StringVal("Each item's "+field+" in "+k+" goes in a path, so it must be "+msg+"."))
		} else if list {
			v.SetAttributeRaw("condition", rawTokens(fmt.Sprintf("alltrue([for p in var.%s : "+cond+"])", k, "p")))
			v.SetAttributeValue("error_message", cty.StringVal("Each item of "+k+" goes in a path, so it must be "+msg+"."))
		} else {
			v.SetAttributeRaw("condition", rawTokens(guard+fmt.Sprintf(cond, "var."+k)))
			v.SetAttributeValue("error_message", cty.StringVal(k+" goes in a path, so it must be "+msg+"."))
		}
	}
	if field == "" && !list && slices.Contains(rules, "ascii") {
		v := b.AppendNewBlock("validation", nil).Body()
		v.SetAttributeRaw("condition", rawTokens(guard+fmt.Sprintf(`!can(regex("[^\\x00-\\x7f]", var.%s))`, k)))
		v.SetAttributeValue("error_message", cty.StringVal(k+" goes through the lower filter, so it must be ASCII: Python and Conn3x lowercase some other letters differently, such as İ."))
	}
	// A default in a command's argument is only ever a plain variable.
	for _, rule := range []string{"cmdnul", "cmdvars", "cmdtilde", "cmdword", "cmddq", "cmdsq", "cmdset"} {
		if field != "" || list || !slices.Contains(rules, rule) {
			continue
		}
		v := b.AppendNewBlock("validation", nil).Body()
		v.SetAttributeRaw("condition", rawTokens(guard+fmt.Sprintf(cmdRules[rule][0], "var."+k)))
		v.SetAttributeValue("error_message", cty.StringVal(k+" goes in a command's argument, so it must be "+cmdRules[rule][2]+"."))
	}
}

// isFamilyInclude reports whether node, in file, is the role's include of its
// per-family variables.
func (r *role) isFamilyInclude(node *yaml.Node, file string) bool {
	if r == nil {
		return false
	}
	for _, inc := range r.varsIncludes {
		if node == inc.node {
			return true
		}
	}
	return slices.Contains(r.familyIncludeAt, fmt.Sprintf("%s:%d", file, node.Line))
}

// roleHasDeps reports whether a role's meta names dependencies: under
// -role they're outside what the converter reads, so they could do
// anything with what the role passes them (#2220 rescan 39).
func roleHasDeps(root *os.Root) bool {
	for _, n := range roleMainNames {
		b, err := fs.ReadFile(root.FS(), "meta/"+n)
		if err != nil {
			continue
		}
		var doc yaml.Node
		return parse(b, &doc) != nil || len(doc.Content) > 0 && len(seq(mapping(doc.Content[0])["dependencies"])) > 0
	}
	return false
}
