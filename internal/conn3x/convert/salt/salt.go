// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

// Package salt converts Salt state trees into Conn3x circuits. It reads the
// states one SLS runs, puts them in the order Salt runs them, and translates
// what it can show means the same thing; every other state stays, commented
// out, beside the reason, for a person to finish.
package salt

import (
	"container/heap"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"
	"gopkg.in/yaml.v3"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
)

// arg is one argument of a state, as key: value.
type arg struct {
	key  string
	val  *yaml.Node
	from string // the ID whose _in requisite put it here
}

// decl is one module function under an ID, which Salt runs as one state
// for each of its names.
type decl struct {
	id, mod, fun string
	file, sls    string
	inc          []string // the SLS files that include sls, directly or not
	line         int
	args         []*arg
	auto         int    // the order state_auto_order gave it, 0 for none
	why          string // why it stays for review
	deps         []dep  // the states it waits for, by requisite weight
	// when is the HCL a Jinja if around its ID makes its step's when, ""
	// outside one.
	when string
}

// dep is a requisite on d, by its weight in weights; prereqW marks a
// state that d's prereq is on.
type dep struct {
	d *decl
	w int
}

const prereqW = 9

type ident struct {
	id    string
	sls   string
	decls []*decl
}

type extension struct {
	file, sls string
	node      *yaml.Node
}

type tree struct {
	dir       string
	high      []*ident
	byID      map[string]*ident
	rendered  map[string]bool
	iorder    int
	extends   []extension
	excludes  []extension
	res       convert.Result
	head      []string            // comments on whole files and includes, for the top of the circuit
	cronFiles map[string]bool     // the files in /etc/cron.d cron steps write
	tmpls     map[string][]byte   // the templates template steps read, by path
	fromIn    map[*yaml.Node]bool // the listen entries a listen_in made
	facts     string              // the name of the conn3x_host data source
	pv        *pillarView         // the minions and pillar the states read; nil with -sls
	refs      map[string]*pref    // the pillar prints, by the placeholder YAML reads
}

// factsIn points the facts expressions in s at the tree's data source.
func (t *tree) factsIn(s string) string {
	return strings.ReplaceAll(s, hostFacts, "data.conn3x_host."+t.facts+"[each.key]")
}

// Convert reads the states the SLS sls runs, from the state tree in dir,
// and translates them into a circuit.
func Convert(dir, sls string) (convert.Result, error) {
	t, err := load(dir, sls)
	if err != nil {
		return convert.Result{}, err
	}
	chunks, err := t.compile()
	if err != nil {
		return convert.Result{}, err
	}
	t.write(sls, chunks)
	return t.res, nil
}

// on is who a circuit runs on and how it logs in.
type on struct {
	hosts  hclwrite.Tokens // the hosts map
	login  [][2]any        // the ssh settings, user, port and private_key_file, as name and HCL
	become bool
}

var slsName = regexp.MustCompile(`^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$`)

// relative is an include of .name or ..name, from the including SLS.
var relative = regexp.MustCompile(`^(\.+)(.*)$`)

// load renders sls and what it includes, then applies extend, the _in
// requisites and exclude, as Salt's compiler does before it orders states.
func load(dir, sls string) (*tree, error) {
	if !slsName.MatchString(sls) {
		return nil, fmt.Errorf("%q isn't an SLS name, such as nginx or nginx.conf", sls)
	}
	if _, _, err := find(dir, sls); err != nil {
		return nil, err
	}
	return loadAll(dir, []string{sls}, "facts", nil), nil
}

// loadAll renders the SLS files in order, as Salt's render_highstate does
// a minion's top file matches: one already rendered, as an include or
// earlier in the list, is skipped. facts names the conn3x_host data source
// the steps read facts from, and pv the pillar they read, nil for none.
func loadAll(dir string, slss []string, facts string, pv *pillarView) *tree {
	t := &tree{dir: dir, byID: map[string]*ident{}, rendered: map[string]bool{}, cronFiles: map[string]bool{}, tmpls: map[string][]byte{}, iorder: 10000, res: convert.Result{Unit: "state", NotesOnce: true}, facts: facts, pv: pv}
	for _, sls := range slss {
		t.high = append(t.high, t.render(sls)...)
	}
	for _, e := range t.extends {
		t.extend(e)
	}
	t.requisiteIn()
	t.use()
	t.across()
	t.exclude()
	return t
}

// maxSLS is the largest SLS file the converter reads.
const maxSLS = 10 << 20

// notRead is an SLS file there that the converter won't read, and why.
type notRead struct{ rel, why string }

func (e notRead) Error() string { return e.rel + " " + e.why }

// find gives the file Salt reads for sls: name.sls first, else name/init.sls.
func find(dir, sls string) (string, []byte, error) {
	base := strings.ReplaceAll(sls, ".", "/")
	for _, rel := range []string{base + ".sls", base + "/init.sls"} {
		b, err := readRegular(filepath.Join(dir, filepath.FromSlash(rel)), rel, dir, maxSLS)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", nil, err
		}
		return rel, b, nil
	}
	return "", nil, fmt.Errorf("no SLS %s in %s: neither %s.sls nor %s/init.sls", sls, dir, base, base)
}

// readRegular reads path, which errors name rel, only when it's a regular
// file of at most max bytes: a FIFO or a device would block or never end.
// In a state or pillar tree (root), a link, to the file or to a directory
// on its way, is followed as Salt's fileserver_followsymlinks default
// does, but only to a file inside root, as one outside could be anything
// on the machine; a file named on the command line (root "") is followed
// wherever it leads, as the person named it. A file in a tree is read
// through os.Root, so a link swapped in after the check still can't lead
// out of it.
func readRegular(path, rel, root string, max int) ([]byte, error) {
	what := "isn't a regular file, such as a FIFO, which the converter doesn't read"
	// Opened without waiting, and checked again: one swapped for a FIFO
	// after the stat still mustn't hold the read.
	var r *os.Root
	stat := os.Stat
	if root != "" {
		real, err := filepath.EvalSymlinks(path)
		if err != nil {
			return nil, err
		}
		top, err := filepath.EvalSymlinks(root)
		if err != nil {
			return nil, err
		}
		in, err := filepath.Rel(top, real)
		if err != nil || !filepath.IsLocal(in) {
			return nil, notRead{rel, "is a link that leads outside the tree, which the converter doesn't follow"}
		}
		as, err := filepath.Rel(root, path)
		if err != nil {
			return nil, err
		}
		if in != as {
			what = "is a link to something other than a regular file, such as a FIFO, which the converter doesn't read"
		}
		if r, err = os.OpenRoot(root); err != nil {
			return nil, err
		}
		defer r.Close()
		path, stat = as, r.Stat
	}
	tooBig := notRead{rel, fmt.Sprintf("is larger than %d MiB, which the converter doesn't read", max>>20)}
	st, err := stat(path)
	switch {
	case convert.LinkOut(err):
		// Only an absolute link gets here: the check above refused the rest.
		return nil, notRead{rel, "is an absolute link, and the converter follows no absolute link, even one inside the tree; make it relative"}
	case err != nil:
		return nil, err
	case !st.Mode().IsRegular():
		return nil, notRead{rel, what}
	case st.Size() > int64(max):
		return nil, tooBig
	}
	f, err := convert.OpenRegular(r, path)
	if errors.Is(err, convert.ErrNotRegular) {
		return nil, notRead{rel, what}
	} else if err != nil {
		return nil, err
	}
	defer f.Close()
	// The file could grow after the stat.
	b, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	switch {
	case err != nil:
		return nil, err
	case len(b) > max:
		return nil, tooBig
	}
	return b, nil
}

func (t *tree) fileIssue(task, file string, line int, reason string) {
	reason = t.unmask(reason)
	t.res.Review = append(t.res.Review, convert.Issue{Task: task, File: file, Line: line, Reason: reason})
	where := file
	if line > 0 {
		where = fmt.Sprintf("%s line %d", file, line)
	}
	t.head = append(t.head, fmt.Sprintf("TODO(convert): %s (%s) %s.", task, where, reason))
}

// render reads sls as Salt's render_state does: its own IDs in file order,
// then each include's, and gives each state without order: the next
// number, after those of the files it includes.
func (t *tree) render(sls string) []*ident {
	if t.rendered[sls] {
		return nil
	}
	t.rendered[sls] = true
	file, src, err := find(t.dir, sls)
	if err != nil {
		t.fileIssue("SLS "+sls, "", 0, err.Error())
		return nil
	}
	whole := func(reason string) []*ident {
		t.fileIssue("SLS "+sls, file, 0, reason+", so none of its states are converted")
		return nil
	}
	text := string(src)
	first, _, _ := strings.Cut(text, "\n")
	if strings.HasPrefix(first, "#!") && strings.TrimSpace(first[2:]) != "yaml" {
		return whole("starts with the renderer line " + strings.TrimSpace(first) + ", and only YAML converts")
	}
	var conds, tags map[int]string
	if strings.Contains(text, "{%") || strings.Contains(text, "{{") || strings.Contains(text, "{#") {
		switch {
		case strings.HasPrefix(first, "#!"):
			return whole("starts with the renderer line " + strings.TrimSpace(first) + ", so Salt doesn't render its Jinja")
		case strings.Contains(text, maskPrefix):
			return whole("has the text " + maskPrefix + ", which the converter uses for itself")
		}
		var why string
		if text, conds, tags, why = slsIfs(text, t.pillarPrint); why != "" {
			return whole(why)
		}
		for l, c := range conds {
			conds[l] = t.factsIn(c)
		}
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		return whole("isn't YAML the converter can read: " + err.Error())
	}
	if len(doc.Content) == 0 {
		return nil
	}
	top := doc.Content[0]
	if anchored(top) {
		return whole("uses YAML anchors or aliases, which the converter doesn't read yet")
	}
	if top.Kind != yaml.MappingNode {
		return whole("isn't a mapping of IDs")
	}
	if why := t.settlePillar(text, top); why != "" {
		return whole(why)
	}
	if tags != nil {
		if why := wrapsWhole(text, tags, top); why != "" {
			return whole(why)
		}
		seen := map[string]bool{}
		for i := 0; i < len(top.Content); i += 2 {
			k := top.Content[i]
			switch {
			case seen[k.Value]:
				return whole(fmt.Sprintf("has the ID %s in more than one branch of a Jinja if, which the converter can't write as one step yet", hide(k.Value)))
			case conds[k.Line] != "" && (k.Value == "include" || k.Value == "extend" || k.Value == "exclude"):
				return whole(fmt.Sprintf("has %s inside a Jinja if (line %d), which the converter takes only around states", k.Value, k.Line))
			}
			seen[k.Value] = true
		}
	}
	var own, out []*ident
	var includes []*yaml.Node
	for i := 0; i+1 < len(top.Content); i += 2 {
		k, v := top.Content[i], top.Content[i+1]
		switch k.Value {
		case "include":
			includes = v.Content
		case "extend":
			t.extends = append(t.extends, extension{file, sls, v})
		case "exclude":
			for _, n := range v.Content {
				t.excludes = append(t.excludes, extension{file, sls, n})
			}
		default:
			id := &ident{id: k.Value, sls: sls}
			id.decls = declsOf(id, k, v, file, sls)
			for _, d := range id.decls {
				d.when = conds[k.Line]
			}
			if t.byID[id.id] != nil {
				return whole(fmt.Sprintf("has the ID %s, which %s has too; Salt needs IDs unique", hide(id.id), t.byID[id.id].sls))
			}
			t.byID[id.id] = id
			own = append(own, id)
		}
	}
	out = own
	for _, n := range includes {
		inc, ok := text1(n)
		if !ok {
			t.fileIssue("include", file, n.Line, "names an include by environment or other form, which the converter doesn't read yet")
			continue
		}
		if m := relative.FindStringSubmatch(inc); m != nil {
			comps := strings.Split(sls, ".")
			if strings.HasSuffix(file, "/init.sls") {
				comps = append(comps, "init")
			}
			if len(m[1]) > len(comps) {
				t.fileIssue("include "+inc, file, n.Line, "goes above the top of the state tree")
				continue
			}
			inc = strings.Join(append(comps[:len(comps)-len(m[1]):len(comps)-len(m[1])], m[2]), ".")
		}
		if strings.ContainsAny(inc, "*?[") {
			t.fileIssue("include "+inc, file, n.Line, "includes by a pattern, which the converter doesn't match yet")
			continue
		}
		if _, _, err := find(t.dir, inc); err != nil {
			reason := "isn't in the state tree"
			var unreadable notRead
			if errors.As(err, &unreadable) {
				reason = unreadable.Error()
			}
			t.fileIssue("include "+inc, file, n.Line, reason)
			continue
		}
		for _, id := range t.render(inc) {
			for _, d := range id.decls {
				d.inc = append(d.inc, sls)
			}
			out = append(out, id)
		}
	}
	for _, id := range own {
		for _, d := range id.decls {
			if d.auto == 0 && d.get("order") == nil {
				d.auto = t.iorder
				t.iorder++
			}
		}
	}
	return out
}

func anchored(n *yaml.Node) bool {
	if n.Anchor != "" || n.Kind == yaml.AliasNode || n.Tag == "!!merge" {
		return true
	}
	for _, c := range n.Content {
		if anchored(c) {
			return true
		}
	}
	return false
}

// declsOf reads an ID's states: a mapping of module or module.function to
// a list of arguments, or the short form, a module.function on its own.
func declsOf(id *ident, k, v *yaml.Node, file, sls string) []*decl {
	if _, ok := text1(k); !ok {
		return []*decl{{id: id.id, file: file, sls: sls, line: k.Line, why: "has an ID that Salt's YAML reads as something other than text; quote it"}}
	}
	if mod, fun, ok := strings.Cut(v.Value, "."); v.Kind == yaml.ScalarNode && ok {
		return []*decl{{id: id.id, mod: mod, fun: fun, file: file, sls: sls, line: k.Line}}
	}
	var out []*decl
	for i := 0; v.Kind == yaml.MappingNode && i+1 < len(v.Content); i += 2 {
		mk, mv := v.Content[i], v.Content[i+1]
		if strings.HasPrefix(mk.Value, "_") {
			continue
		}
		d := &decl{id: id.id, file: file, sls: sls, line: mk.Line}
		d.mod, d.fun, _ = strings.Cut(mk.Value, ".")
		out = append(out, d)
		if mv.Kind != yaml.SequenceNode {
			d.why = "isn't a list of arguments"
			continue
		}
		d.addArgs(mv, false)
	}
	if len(out) == 0 {
		return []*decl{{id: id.id, file: file, sls: sls, line: k.Line, why: "isn't a state Salt can read"}}
	}
	return out
}

// addArgs merges a list of arguments into d as Salt's extend does: a
// function replaces the function, a requisite adds to the one of that
// name, and any other argument replaces the one of that name.
func (d *decl) addArgs(list *yaml.Node, extending bool) {
	for _, n := range list.Content {
		if n.Kind == yaml.ScalarNode {
			if d.fun != "" && d.fun != n.Value && !extending {
				d.why = "has more than one function"
			}
			d.fun = n.Value
			continue
		}
		for i := 0; n.Kind == yaml.MappingNode && i+1 < len(n.Content); i += 2 {
			d.merge(&arg{key: n.Content[i].Value, val: n.Content[i+1]})
		}
	}
}

func (d *decl) merge(a *arg) {
	for i, have := range d.args {
		switch {
		case have.key == a.key && requisite[a.key] && have.val.Kind == yaml.SequenceNode && a.val.Kind == yaml.SequenceNode:
			cp := *have.val
			cp.Content = append(append([]*yaml.Node(nil), have.val.Content...), a.val.Content...)
			d.args[i] = &arg{key: a.key, val: &cp, from: a.from}
			return
		case have.key == a.key, a.key == "name" && have.key == "names":
			d.args[i] = a
			return
		}
	}
	d.args = append(d.args, a)
}

func (d *decl) get(key string) *yaml.Node {
	var v *yaml.Node
	for _, a := range d.args {
		if a.key == key {
			v = a.val
		}
	}
	return v
}

// requisite holds Salt's requisite keywords, which extend adds to.
var requisite = map[string]bool{}

// weights are the requisites Salt orders by, with the weight its
// RequisiteType gives each, in the order add_requisites reads them.
var weights = []struct {
	key string
	w   int
}{{"require", 3}, {"require_any", 4}, {"watch", 7}, {"watch_any", 8}, {"prereq", 9}, {"onfail", 0}, {"onfail_any", 1}, {"onfail_all", 2}, {"onchanges", 5}, {"onchanges_any", 6}}

// modWatch are the modules with a mod_watch in Salt 3008.6's salt/states.
// On any other, _reconcile_watch_req in salt/state.py moves watch to
// require and watch_any to require_any before Salt orders the states.
var modWatch = set("at", "cmd", "etcd", "mount", "pkg", "service", "test")

func init() {
	for _, w := range weights {
		requisite[w.key] = true
	}
	for _, k := range []string{"listen", "onfail_stop", "prerequired"} {
		requisite[k] = true
	}
}

// extend applies one file's extend, as Salt's reconcile_extend does.
func (t *tree) extend(e extension) {
	for _, x := range t.excludes {
		if s, ok := excludeOf(x.node); ok && s == "sls:"+e.sls {
			return
		}
	}
	for i := 0; e.node.Kind == yaml.MappingNode && i+1 < len(e.node.Content); i += 2 {
		name, body := e.node.Content[i].Value, e.node.Content[i+1]
		var first string
		for j := 0; body.Kind == yaml.MappingNode && j < len(body.Content); j += 2 {
			if !strings.HasPrefix(body.Content[j].Value, "_") {
				first, _, _ = strings.Cut(body.Content[j].Value, ".")
				break
			}
		}
		id := t.byID[name]
		if id == nil {
			if ids := t.findName(name, first); len(ids) == 1 {
				id = ids[0]
			}
		}
		if id == nil || first == "" {
			t.fileIssue("extend "+name, e.file, e.node.Content[i].Line, "extends a state that isn't among those the converter could read")
			continue
		}
		if id.decls[0].when != "" {
			for _, d := range id.decls {
				d.why = fmt.Sprintf("is in a Jinja if, and %s extends it, which Salt refuses on a minion the if leaves it out of", e.file)
			}
		}
		for j := 0; j+1 < len(body.Content); j += 2 {
			mk, mv := body.Content[j], body.Content[j+1]
			if strings.HasPrefix(mk.Value, "_") || mv.Kind != yaml.SequenceNode {
				continue
			}
			mod, fun, _ := strings.Cut(mk.Value, ".")
			d := id.decl(mod)
			if d == nil {
				d = &decl{id: id.id, mod: mod, file: e.file, sls: id.sls, line: mk.Line}
				if len(id.decls) > 0 {
					d.inc, d.when = id.decls[0].inc, id.decls[0].when
				}
				if d.when != "" {
					d.why = id.decls[0].why // the extend's, above
				}
				id.decls = append(id.decls, d)
			}
			if fun != "" {
				d.fun = fun
			}
			d.addArgs(mv, true)
		}
	}
}

func (id *ident) decl(mod string) *decl {
	for _, d := range id.decls {
		if d.mod == mod {
			return d
		}
	}
	return nil
}

// findName finds the IDs with a state of module mod that has an argument
// whose value is name, as Salt's find_name does for extend.
func (t *tree) findName(name, mod string) []*ident {
	var out []*ident
	for _, id := range t.high {
		if d := id.decl(mod); d != nil {
			for _, a := range d.args {
				if s, ok := text1(a.val); ok && s == name {
					out = append(out, id)
					break
				}
			}
		}
	}
	return out
}

// requisiteIn turns each X_in requisite into an X on the state it names,
// as Salt's requisite_in does. listen_in and use_in aren't orderings, but
// change what the named state does, so that state is marked too.
func (t *tree) requisiteIn() {
	for _, id := range t.high {
		for _, d := range id.decls {
			for _, a := range d.args {
				rkey, ok := strings.CutSuffix(a.key, "_in")
				if !ok || !requisite[rkey] && rkey != "use" {
					continue
				}
				items := a.val.Content
				if a.val.Kind == yaml.MappingNode {
					items = []*yaml.Node{a.val}
				}
				for _, n := range items {
					targets, why := t.inTargets(n)
					if why != "" && d.why == "" {
						d.why = fmt.Sprintf("names %s in %s, %s", show(n), a.key, why)
					}
					for _, td := range targets {
						a := &arg{key: rkey, from: id.id, val: &yaml.Node{Kind: yaml.SequenceNode, Content: []*yaml.Node{
							{Kind: yaml.MappingNode, Content: []*yaml.Node{str(d.mod), str(id.id)}},
						}}}
						if rkey == "listen" {
							if t.fromIn == nil {
								t.fromIn = map[*yaml.Node]bool{}
							}
							t.fromIn[a.val.Content[0]] = true
						}
						if rkey == "use" {
							// Every use counts, where a second plain argument replaces the first.
							td.args = append(td.args, a)
						} else {
							td.merge(a)
						}
					}
				}
			}
		}
	}
}

// across marks each state that names, in a requisite, an _in or use, a
// state a Jinja if can leave out where it's there: Salt fails a state
// whose requisite, _in or use names one it can't find.
func (t *tree) across() {
	for _, id := range t.high {
		for _, d := range id.decls {
			for _, a := range d.args {
				key, _ := strings.CutSuffix(a.key, "_in")
				if d.why != "" || !requisite[key] && key != "use" || a.val.Kind != yaml.SequenceNode {
					continue
				}
				for _, n := range a.val.Content {
					targets, _ := t.inTargets(n)
					if slices.ContainsFunc(targets, func(x *decl) bool { return x.when != "" && x.when != d.when }) {
						d.why = fmt.Sprintf("names %s in %s, and a Jinja if leaves one of the two out on some minions, where Salt fails the state", show(n), a.key)
						break
					}
				}
			}
		}
	}
}

// noUse are the arguments use doesn't copy: requisites, name and names, as
// Salt's requisite_in has it, and order, which state_auto_order has given
// every state already.
var noUse = set("require_in", "watch_in", "onfail_in", "onchanges_in", "use", "use_in", "prereq_in", "require", "watch", "prereq", "onfail", "onfail_stop", "onchanges", "name", "names", "order")

// use copies into each state the arguments of the states its use and
// use_in name, but those it sets itself, as Salt's requisite_in does: from
// the states as written, not as other uses leave them.
func (t *tree) use() {
	type copied struct {
		d *decl
		a *arg
	}
	var copies []copied
	for _, id := range t.high {
		for _, d := range id.decls {
			own := map[string]bool{}
			for _, a := range d.args {
				own[a.key] = own[a.key] || a.from == ""
			}
			for _, a := range d.args {
				if a.key != "use" {
					continue
				}
				if a.val.Kind != yaml.SequenceNode {
					d.why = "sets use to something other than a list of states"
					continue
				}
				for _, n := range a.val.Content {
					targets, why := t.inTargets(n)
					if why != "" && d.why == "" {
						d.why = fmt.Sprintf("names %s in use, %s", show(n), why)
					}
					for _, td := range targets {
						for _, ta := range td.args {
							if ta.from == "" && !noUse[ta.key] && !own[ta.key] {
								copies = append(copies, copied{d, &arg{key: ta.key, val: ta.val}})
							}
						}
					}
				}
			}
		}
	}
	for _, c := range copies {
		c.d.merge(c.a)
	}
}

func str(s string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s} }

// inTargets resolves one entry of an X_in requisite to the states it adds
// to.
func (t *tree) inTargets(n *yaml.Node) ([]*decl, string) {
	var mod, name string
	switch {
	case n.Kind == yaml.ScalarNode:
		name = n.Value
		if id := t.byID[name]; id != nil && len(id.decls) > 0 {
			mod = id.decls[0].mod
		} else {
			for _, id := range t.high {
				for _, d := range id.decls {
					if s, ok := text1(d.get("name")); ok && s == name {
						mod = d.mod
					}
				}
			}
		}
	case n.Kind == yaml.MappingNode && len(n.Content) == 2:
		mod, _, _ = strings.Cut(n.Content[0].Value, ".")
		var ok bool
		if name, ok = text1(n.Content[1]); !ok {
			return nil, "which isn't text"
		}
	default:
		return nil, "which isn't a state"
	}
	if mod == "sls" {
		var out []*decl
		for _, id := range t.high {
			if id.sls == name {
				out = append(out, id.decls...)
			}
		}
		return out, ""
	}
	if id := t.byID[name]; id != nil && id.decl(mod) != nil {
		return []*decl{id.decl(mod)}, ""
	}
	if ids := t.findName(name, mod); len(ids) == 1 {
		return []*decl{ids[0].decl(mod)}, ""
	}
	return nil, "which isn't among the states the converter could read"
}

// show gives a requisite's target, or another item, as review shows it.
func show(n *yaml.Node) string {
	if n.Kind == yaml.MappingNode && len(n.Content) == 2 {
		return n.Content[0].Value + ": " + hide(n.Content[1].Value)
	}
	return hide(n.Value)
}

// hide masks a state ID convert.SecretValue matches, so a reason, note or
// comment can name the state: all of it, since a match can stop short of
// the secret, as a name's does at Bearer in Token: Bearer x.
func hide(id string) string {
	if convert.SecretValue.MatchString(id) {
		return "…"
	}
	return id
}

func excludeOf(n *yaml.Node) (string, bool) {
	if s, ok := text1(n); ok {
		return "sls:" + s, true
	}
	if n.Kind == yaml.MappingNode && len(n.Content) == 2 && (n.Content[0].Value == "sls" || n.Content[0].Value == "id") {
		return n.Content[0].Value + ":" + n.Content[1].Value, true
	}
	return "", false
}

// exclude drops what exclude names: an ID, or every ID of an SLS, which
// may be a pattern.
func (t *tree) exclude() {
	drop := map[string]bool{}
	for _, x := range t.excludes {
		k, ok := excludeOf(x.node)
		if !ok {
			t.fileIssue("exclude", x.file, x.node.Line, "isn't an sls or id the converter can read")
			continue
		}
		for _, id := range t.high {
			if k == "id:"+id.id || (strings.HasPrefix(k, "sls:") && fnmatch(k[4:], id.sls)) {
				drop[id.id] = true
			}
		}
	}
	kept := t.high[:0]
	for _, id := range t.high {
		if !drop[id.id] {
			kept = append(kept, id)
		}
	}
	t.high = kept
}

// fnmatch is Python's fnmatch.fnmatchcase, which Salt's glob matcher uses:
// fnmatch.translate in Python 3.12, ported rune for rune, where * also
// matches a slash. Each character in brackets is written as \x{...}, so
// RE2 reads it as Python's re does.
func fnmatch(p, s string) bool {
	pat := []rune(p)
	n := len(pat)
	var b strings.Builder
	for i := 0; i < n; {
		c := pat[i]
		i++
		switch c {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteString(".")
		case '[':
			// A ] right after [ or [! is in the set; an unclosed [ is itself.
			j := i
			if j < n && pat[j] == '!' {
				j++
			}
			if j < n && pat[j] == ']' {
				j++
			}
			for j < n && pat[j] != ']' {
				j++
			}
			if j >= n {
				b.WriteString(`\[`)
				continue
			}
			// The set, split at each hyphen that makes a range: never its
			// first character, nor one right after a range.
			var chunks [][]rune
			k := i + 1
			if pat[i] == '!' {
				k = i + 2
			}
			for k < j {
				h := slices.Index(pat[k:j], '-')
				if h < 0 {
					break
				}
				k += h
				chunks = append(chunks, pat[i:k])
				i = k + 1
				k += 3
			}
			if i < j {
				chunks = append(chunks, pat[i:j])
			} else {
				last := len(chunks) - 1
				chunks[last] = append(slices.Clone(chunks[last]), '-')
			}
			// A range that runs backwards matches nothing, and goes.
			for k := len(chunks) - 1; k > 0; k-- {
				a, z := chunks[k-1], chunks[k]
				if a[len(a)-1] > z[0] {
					chunks[k-1] = append(slices.Clone(a[:len(a)-1]), z[1:]...)
					chunks = slices.Delete(chunks, k, k+1)
				}
			}
			i = j + 1
			neg := len(chunks[0]) > 0 && chunks[0][0] == '!'
			switch {
			case len(chunks) == 1 && len(chunks[0]) == 0:
				b.WriteString(`[^\x00-\x{10FFFF}]`)
				continue
			case len(chunks) == 1 && string(chunks[0]) == "!":
				b.WriteString(".")
				continue
			case neg:
				chunks[0] = chunks[0][1:]
			}
			b.WriteString("[")
			if neg {
				b.WriteString("^")
			}
			for x, ch := range chunks {
				if x > 0 {
					b.WriteString("-")
				}
				for _, r := range ch {
					fmt.Fprintf(&b, `\x{%x}`, r)
				}
			}
			b.WriteString("]")
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	re, err := regexp.Compile(`^(?s:` + b.String() + `)$`)
	return err == nil && re.MatchString(s)
}

// chunk is one state as Salt runs it: a decl, for one of its names.
type chunk struct {
	d         *decl
	name      string
	nameOrder int
	order     float64
	processed bool
	childMin  *float64
	out       []edge
	in        int
	reqs      []edge // the chunks this one requires, by weight
	check     bool   // Salt's test of a prereq target, run before the prereq
}

type edge struct {
	to, w int
}

func (c *chunk) tag() string {
	return c.d.mod + "_|-" + c.d.id + "_|-" + c.name + "_|-" + c.d.fun
}

// compile gives the states in the order Salt runs them: its
// lexicographical topological sort over the requisites, each state keyed
// by its order, or its earliest direct dependent's, as
// aggregate_and_order_chunks in salt/utils/requisite.py does.
func (t *tree) compile() ([]*chunk, error) {
	var chunks []*chunk
	for _, id := range t.high {
		for _, d := range id.decls {
			name, _ := text1(d.get("name"))
			if name == "" {
				name = d.id
			}
			if names := d.get("names"); names != nil && names.Kind == yaml.SequenceNode && len(names.Content) > 0 {
				for i, n := range names.Content {
					if n.Kind == yaml.MappingNode && len(n.Content) > 0 {
						n = n.Content[0]
					}
					chunks = append(chunks, &chunk{d: d, name: n.Value, nameOrder: i + 1})
				}
				continue
			}
			chunks = append(chunks, &chunk{d: d, name: name})
		}
	}
	// cap is one more hundred than the highest order: that Salt reads.
	capOrder := 1.0
	for _, c := range chunks {
		if o := c.d.get("order"); o != nil && o.Tag == "!!int" {
			if n, err := strconv.Atoi(o.Value); err == nil && float64(n) > capOrder-1 && n > 0 {
				capOrder = float64(n + 100)
			}
		} else if o == nil && c.d.auto > 0 && float64(c.d.auto) > capOrder-1 {
			capOrder = float64(c.d.auto + 100)
		}
	}
	for _, c := range chunks {
		c.order = capOrder
		switch o := c.d.get("order"); {
		case o == nil && c.d.auto > 0:
			c.order = float64(c.d.auto)
		case o == nil:
		case o.Tag == "!!int" || o.Tag == "!!float":
			if f, err := strconv.ParseFloat(o.Value, 64); err == nil {
				c.order = f
			}
		case o.Value == "first":
			c.order = 0
		case o.Value == "last":
			c.order = capOrder + 1000000
		}
	}
	var checks []int // the chunks prereq targets, by their check's place after them
	for i, c := range chunks {
		for _, w := range weights {
			keys := []string{w.key}
			switch {
			case modWatch[c.d.mod]:
			case w.key == "watch" || w.key == "watch_any":
				continue
			case w.key == "require" || w.key == "require_any":
				keys = append(keys, "watch"+strings.TrimPrefix(w.key, "require"))
			}
			var items []*yaml.Node
			for _, k := range keys {
				if list := c.d.get(k); list != nil {
					items = append(items, list.Content...)
				}
			}
			for _, n := range items {
				key, val := "id", n.Value
				if n.Kind == yaml.MappingNode && len(n.Content) == 2 {
					key, _, _ = strings.Cut(n.Content[0].Value, ".")
					val = n.Content[1].Value
				}
				found := false
				for j, r := range chunks {
					switch {
					case r.check || !matches(r, key, val):
					case w.key == "prereq":
						// Salt also tests the target ahead of both, after what
						// the target requires; write converts a prereq only
						// where nothing comes before it, so that check can't move
						// another state.
						c.link(j, 3, chunks)
						r.d.deps = append(r.d.deps, dep{c.d, prereqW})
						k := slices.Index(checks, j)
						if k < 0 {
							k = len(checks)
							checks = append(checks, j)
							chunks = append(chunks, &chunk{d: r.d, name: r.name, nameOrder: r.nameOrder, order: r.order, check: true})
						}
						chunks[len(chunks)-len(checks)+k].link(i, prereqW, chunks)
					default:
						r.link(i, w.w, chunks)
						c.reqs = append(c.reqs, edge{j, w.w})
						c.d.deps = append(c.d.deps, dep{r.d, w.w})
					}
					found = found || matches(r, key, val)
				}
				switch {
				case strings.ContainsAny(val, "*?[]") && c.d.why == "":
					c.d.why = fmt.Sprintf("names %s by a pattern, which the converter doesn't match yet", show(n))
				case !found && c.d.why == "":
					c.d.why = fmt.Sprintf("requires %s, which isn't among the states the converter could read", show(n))
				}
			}
		}
	}
	// A check waits for what its target requires.
	for k, j := range checks {
		for _, e := range chunks[j].reqs {
			chunks[e.to].link(len(chunks)-len(checks)+k, e.w, chunks)
		}
	}
	h := &order{chunks: chunks, capOrder: capOrder}
	for i, c := range chunks {
		if c.in == 0 {
			h.push(i)
		}
	}
	var out []*chunk
	for h.Len() > 0 {
		i := heap.Pop(h).(int)
		out = append(out, chunks[i])
		for _, e := range chunks[i].out {
			if chunks[e.to].in--; chunks[e.to].in == 0 {
				h.push(e.to)
			}
		}
	}
	if len(out) != len(chunks) {
		return nil, errors.New("the states' requisites form a loop, which Salt refuses too")
	}
	return out, nil
}

// link adds the edge from c to chunks[to], once for each weight.
func (c *chunk) link(to, w int, chunks []*chunk) {
	for _, e := range c.out {
		if e.to == to && e.w == w {
			return
		}
	}
	c.out = append(c.out, edge{to, w})
	chunks[to].in++
}

// matches reports whether requisite key: val names c, as Salt's
// DependencyGraph lookup does: by module and name or ID, by ID or name
// alone, or by the SLS c is in or included from.
func matches(c *chunk, key, val string) bool {
	glob := strings.ContainsAny(val, "*?[]")
	is := func(s string) bool { return s == val || glob && fnmatch(val, s) }
	switch key {
	case "sls":
		for _, s := range append([]string{c.d.sls}, c.d.inc...) {
			if is(s) {
				return true
			}
		}
		return false
	case "id", c.d.mod:
		return is(c.name) || is(c.d.id)
	}
	return false
}

// order is the heap Salt's lexicographical_topological_sort pops from.
type order struct {
	chunks   []*chunk
	capOrder float64
	items    []int
	keys     map[int][2]float64
}

// push keys chunk i as _get_chunk_order does when the sort first reaches
// it, which also settles its own order, and so what a later state that
// requires it reads.
func (h *order) push(i int) {
	c := h.chunks[i]
	o := c.order
	if !c.processed {
		c.processed = true
		o += float64(c.nameOrder) / 10000
		if o < 0 {
			o += h.capOrder + 1000000
		}
		c.order = o
	}
	if c.childMin == nil {
		// Only dependents by a requisite at least as heavy as the heaviest
		// seen so far count, in the order the edges were added.
		m, w := math.Inf(1), math.Inf(-1)
		for _, e := range c.out {
			if w <= float64(e.w) {
				w = float64(e.w)
				m = math.Min(m, h.chunks[e.to].order)
			}
		}
		c.childMin = &m
	}
	if h.keys == nil {
		h.keys = map[int][2]float64{}
	}
	h.keys[i] = [2]float64{math.Min(o, *c.childMin), c.order}
	heap.Push(h, i)
}

func (h *order) Len() int { return len(h.items) }
func (h *order) Less(a, b int) bool {
	i, j := h.items[a], h.items[b]
	ki, kj := h.keys[i], h.keys[j]
	if ki != kj {
		return ki[0] < kj[0] || ki[0] == kj[0] && ki[1] < kj[1]
	}
	ci, cj := h.chunks[i], h.chunks[j]
	li, lj := ci.d.mod+ci.name+ci.d.fun, cj.d.mod+cj.name+cj.d.fun
	if li != lj {
		return li < lj
	}
	return ci.tag() < cj.tag()
}
func (h *order) Swap(a, b int) { h.items[a], h.items[b] = h.items[b], h.items[a] }
func (h *order) Push(x any)    { h.items = append(h.items, x.(int)) }
func (h *order) Pop() any {
	x := h.items[len(h.items)-1]
	h.items = h.items[:len(h.items)-1]
	return x
}

// text1 gives n's value when Salt reads it as text too.
func text1(n *yaml.Node) (string, bool) {
	if n == nil || n.Kind != yaml.ScalarNode || n.Tag != "!!str" || n.Style == 0 && convert.Retyped.MatchString(n.Value) {
		return "", false
	}
	return n.Value, true
}

// boolOf reads a YAML boolean that both YAML 1.1 and 1.2 read as one.
func boolOf(n *yaml.Node) (bool, bool) {
	if n == nil || n.Kind != yaml.ScalarNode || n.Tag != "!!bool" {
		return false, false
	}
	b, err := strconv.ParseBool(strings.ToLower(n.Value))
	return b, err == nil
}

// settled are the arguments load and write have dealt with: prereq and
// onfail make a prereq or rescue block, use has been copied, watch and
// listen make a handler or only order, and onchanges makes triggers.
var settled = set("name", "order", "require", "require_in", "prereq", "prereq_in", "onfail", "onfail_in", "onfail_any", "use", "use_in",
	"watch", "watch_in", "listen", "listen_in", "onchanges", "onchanges_in", "onchanges_any")

// step is what a converted decl writes: the block inside its step, and any
// steps after it, such as a package_hold.
type step struct {
	block   string
	nameKey string   // the attribute the state's name goes in; name when empty
	attrs   [][2]any // name, cty.Value, raw string or hclwrite.Tokens
	forEach []string
	extra   []step
	notes   []string
	files   map[string][]byte // what the circuit reads beside it, by path
	facts   bool              // whether it reads the host's conn3x_host facts
}

// convertDecl translates d, or says why it can't.
func (t *tree) convertDecl(d *decl) (step, string) {
	if d.why != "" {
		return step{}, d.why
	}
	if convert.SecretValue.MatchString(d.id) {
		// The ID labels the step and its comments; review shows it masked.
		return step{}, "has an ID that looks like it holds a secret, such as a password in a URL; move the secret out of it"
	}
	var allowed map[string]bool
	var s step
	switch d.mod + "." + d.fun {
	case "pkg.installed":
		s.block, allowed = "package", map[string]bool{"version": true, "refresh": true, "hold": true, "pkgs": true}
	case "pkg.removed":
		s.block, allowed = "package", map[string]bool{"pkgs": true, "version": true}
		s.attrs = append(s.attrs, [2]any{"state", "absent"})
	case "pkg.latest":
		s.block, allowed = "package", map[string]bool{"refresh": true, "pkgs": true}
		s.attrs = append(s.attrs, [2]any{"state", "latest"})
	case "pkg.purged":
		return s, "is pkg.purged, which also deletes the package's configuration files on Debian and Ubuntu, where a package step's absent keeps them"
	case "service.running", "service.dead":
		s.block, allowed = "service", map[string]bool{"enable": true, "reload": true}
		s.attrs = append(s.attrs, [2]any{"state", map[string]string{"running": "started", "dead": "stopped"}[d.fun]})
	case "service.enabled", "service.disabled":
		s.block = "service"
		s.attrs = append(s.attrs, [2]any{"enabled", cty.BoolVal(d.fun == "enabled")})
	case "file.line":
		return s, lineState(d)
	case "file.managed", "file.directory", "file.absent", "file.replace":
		s.block, s.nameKey, allowed = "file", "path", fileArgs[d.fun]
		if d.fun == "directory" || d.fun == "replace" {
			s.block = d.fun
		}
	case "user.present":
		s.block, allowed = "user", userArgs
	case "group.present":
		s.block, allowed = "group", groupArgs
	case "user.absent", "group.absent":
		return s, accountGone(d.mod)
	case "cron.present":
		s.block, allowed = "cron", cronArgs
	case "pkgrepo.managed":
		s.block, allowed = "repository", set("file", "key_url", "aptkey", "clean_file", "refresh", "enabled", "baseurl", "gpgcheck", "gpgkey", "humanname")
	case "git.latest":
		s.block, s.nameKey, allowed = "git", "repo", gitArgs
	case "cmd.run":
		s.block, s.nameKey, allowed = "command", "command", cmdArgs
	default:
		return s, fmt.Sprintf("uses %s.%s, which the converter doesn't convert yet", d.mod, d.fun)
	}
	items := ""
	for _, a := range d.args {
		k := a.key
		switch {
		case k == "require_any" || k == "watch_any" || k == "onfail_all":
			return s, "uses " + k + ", which has no Conn3x form yet"
		case k == "listen" && d.mod+"."+d.fun != "service.running":
			return s, uses(a) + ", and Salt then calls mod_watch at the end of the run, which converts to a handler only for service.running"
		case (k == "onchanges" || k == "onchanges_any") && d.mod+"."+d.fun != "cmd.run":
			return s, uses(a) + ", and only a command step, from cmd.run, runs when another step changed"
		case k == "watch" && d.mod == "service" && (d.fun == "enabled" || d.fun == "disabled"):
			return s, uses(a) + ", and Salt fails service." + d.fun + " whenever a state it watches changed"
		case k == "reload" && d.mod == "service" && allowed[k]:
			if _, ok := boolOf(a.val); !ok {
				return s, fmt.Sprintf("sets reload to %s, which the converter reads only as True or False", a.val.Value)
			}
		case settled[k]:
		case argWhy[d.mod+"."+k] != "":
			return s, argWhy[d.mod+"."+k]
		case k == "fromrepo" && d.mod == "pkg":
			return s, "sets fromrepo, a release on apt and a repository on dnf, and the converter can't tell which the host uses yet"
		case k != "names" && !allowed[k]:
			return s, fmt.Sprintf("sets %s, which a %s step has no exact equivalent for", k, s.block)
		case k == "names" || k == "pkgs":
			if items != "" {
				return s, "sets both names and pkgs"
			}
			if a.val.Kind != yaml.SequenceNode || len(a.val.Content) == 0 {
				return s, "sets " + k + " to something other than a list of them"
			}
			items = k
			for _, n := range a.val.Content {
				v, ok := text1(n)
				if !ok {
					return s, fmt.Sprintf("has a %s entry with a version or other arguments, or one Salt's YAML reads as something other than text, which the converter doesn't split yet", k)
				}
				s.forEach = append(s.forEach, v)
			}
		case k == "version" && d.fun == "removed":
			return s, "sets version, and a package step removes a package whatever its version"
		case k == "version" && d.get("pkgs") == nil && scalarIs(a.val, "latest"):
			s.attrs = append(s.attrs, [2]any{"state", "latest"})
		case k == "version":
			return s, "sets version, which Salt compares by the package manager's rules where a package step matches the start of the installed version"
		case k == "refresh" && d.mod == "pkg":
			s.notes = append(s.notes, "Salt's refresh is dropped: Conn3x refreshes the package lists itself when a package isn't found.")
		case k == "hold" || k == "enable":
			b, ok := boolOf(a.val)
			switch {
			case !ok:
				return s, fmt.Sprintf("sets %s to %s, which the converter reads only as True or False", k, a.val.Value)
			case k == "enable":
				s.attrs = append(s.attrs, [2]any{"enabled", cty.BoolVal(b)})
			case !b:
				return s, "sets hold to False, which takes a hold off, and a package_hold step only holds"
			default:
				s.extra = append(s.extra, step{block: "package_hold"})
			}
		}
	}
	name, ok := text1(d.get("name"))
	if d.get("name") == nil {
		name, ok = d.id, true
	}
	switch {
	case items != "":
		name = ""
		if items == "pkgs" {
			s.notes = append(s.notes, fmt.Sprintf("Salt %s pkgs in one command, and a package step one at a time.", map[bool]string{true: "removes", false: "installs"}[d.fun == "removed"]))
		}
	case !ok:
		return s, "has a name Salt's YAML reads as something other than text; quote it"
	}
	if d.mod == "file" {
		paths := s.forEach
		if items == "" {
			paths = []string{name}
		}
		for i, p := range paths {
			if why := filePath(d.fun, p); why != "" {
				return s, why
			}
			if d.fun == "directory" && p != "/" {
				// file.directory drops a trailing slash.
				paths[i] = strings.TrimSuffix(p, "/")
			}
		}
		if items == "" {
			name = paths[0]
		}
		if why := t.fileState(d, &s); why != "" {
			return s, why
		}
	}
	if items != "" && (d.mod == "cron" || d.mod == "pkgrepo" || d.mod == "git" || d.mod == "cmd") {
		return s, "sets names, and the converter writes one " + s.block + " step for each state"
	}
	var why string
	switch d.mod {
	case "cron":
		name, why = t.cronState(d, &s, name)
	case "pkgrepo":
		name, why = t.pkgrepoState(d, &s, name)
	case "git":
		why = gitState(d, &s, name)
	case "cmd":
		name, why = cmdState(d, &s, name)
	}
	if why != "" {
		return s, why
	}
	switch d.mod {
	case "user":
		if why := userState(d, &s, name); why != "" {
			return s, why
		}
	case "group":
		if why := groupState(d, &s); why != "" {
			return s, why
		}
	}
	if s.nameKey == "" {
		s.nameKey = "name"
	}
	s.attrs = append([][2]any{{s.nameKey, name}}, s.attrs...)
	for i := range s.extra {
		s.extra[i].attrs, s.extra[i].forEach = [][2]any{{"name", name}}, s.forEach
	}
	return s, ""
}

// uses says a state uses requisite a, or got it from another's _in.
func uses(a *arg) string {
	if a.from != "" {
		return fmt.Sprintf("gets %s from the %s_in of %s", a.key, a.key, hide(a.from))
	}
	return "uses " + a.key
}

func scalarIs(n *yaml.Node, v string) bool { s, ok := text1(n); return ok && s == v }

func ident1(s string) hclwrite.Tokens {
	return hclwrite.Tokens{{Type: hclsyntax.TokenIdent, Bytes: []byte(s)}}
}

// write puts the circuit for sls in t.res.
func (t *tree) write(sls string, chunks []*chunk) {
	f := hclwrite.NewEmptyFile()
	body := f.Body()
	convert.Comment(body, fmt.Sprintf("Converted from the Salt states %s by conn3x convert salt.", sls))
	convert.Comment(body, "Search for TODO(convert) to find what still needs a person.")
	convert.Comment(body, "Salt carries on past a failed state that nothing requires; a circuit runs no later step once one fails.")
	body.AppendNewline()
	name := convert.Slug(sls)
	vars := "var." + name + "_hosts"
	for _, v := range []struct{ name, typ, desc string }{
		{name + "_hosts", "map(string)", fmt.Sprintf("Hosts to apply the Salt states %s to, as name = address.", sls)},
		{"ssh_user", "string", "User Conn3x logs in as."},
		{"ssh_private_key_file", "string", "Private key Conn3x logs in with."},
	} {
		b := body.AppendNewBlock("variable", []string{v.name}).Body()
		b.SetAttributeRaw("type", ident1(v.typ))
		b.SetAttributeValue("description", cty.StringVal(v.desc))
		body.AppendNewline()
	}
	t.circuit(body, name, on{hosts: ident1(vars), login: [][2]any{{"user", ident1("var.ssh_user")}, {"private_key_file", ident1("var.ssh_private_key_file")}}, become: true}, chunks)
	t.res.HCL = hclwrite.Format(f.Bytes())
}

// circuit writes the circuit name, for the hosts and login in o, and the
// conn3x_host data source its steps read facts from, if any does.
func (t *tree) circuit(body *hclwrite.Body, name string, o on, chunks []*chunk) {
	// A decl's names run as one step, so Salt must run them together.
	last := map[*decl]int{}
	chunks = slices.DeleteFunc(chunks, func(c *chunk) bool { return c.check })
	for i, c := range chunks {
		if j, ok := last[c.d]; ok && j != i-1 && c.d.why == "" {
			c.d.why = "has names Salt runs apart, with other states between them"
		}
		last[c.d] = i
	}
	decls, outs, handlers := t.blocks(chunks)
	if slices.ContainsFunc(decls, func(d *decl) bool { return outs[d].why == "" && (d.when != "" || outs[d].s.facts) }) {
		convert.Comment(body, "Each host's facts, for the steps that test or print a grain. Salt's os_family and os are")
		convert.Comment(body, "read as os_family and os_id here, which agree on Debian, Ubuntu, Rocky Linux, AlmaLinux and")
		convert.Comment(body, "Fedora; a derivative Salt names differently may not.")
		db := body.AppendNewBlock("data", []string{"conn3x_host", t.facts}).Body()
		db.SetAttributeRaw("for_each", o.hosts)
		db.AppendNewline()
		dssh := db.AppendNewBlock("ssh", nil).Body()
		dssh.SetAttributeRaw("host", ident1("each.value"))
		for _, a := range o.login {
			dssh.SetAttributeRaw(a[0].(string), a[1].(hclwrite.Tokens))
		}
		body.AppendNewline()
	}
	cb := body.AppendNewBlock("circuit", []string{name}).Body()
	cb.SetAttributeRaw("hosts", o.hosts)
	cb.AppendNewline()
	ssh := cb.AppendNewBlock("ssh", nil).Body()
	for _, a := range o.login {
		ssh.SetAttributeRaw(a[0].(string), a[1].(hclwrite.Tokens))
	}
	if o.become {
		// Salt runs states as root.
		ssh.SetAttributeValue("become", cty.True)
	}
	for _, h := range t.head {
		cb.AppendNewline()
		convert.Comment(cb, h)
	}
	// A note on more than one state is written once, here, naming each
	// state, and the states' own TODO(convert) lines point to it.
	var order []string
	on := map[string][]string{}
	for _, d := range decls {
		if outs[d].why != "" {
			continue
		}
		for _, n := range outs[d].s.notes {
			if on[n] == nil {
				order = append(order, n)
			}
			on[n] = append(on[n], fmt.Sprintf("%s (%s line %d)", d.id, d.file, d.line))
		}
	}
	shared := map[string]int{}
	for _, n := range order {
		if states := on[n]; len(states) > 1 {
			shared[n] = len(shared) + 1
			cb.AppendNewline()
			convert.Comment(cb, fmt.Sprintf("TODO(convert): Note %d, for %s and %s:\n%s", shared[n], strings.Join(states[:len(states)-1], ", "), states[len(states)-1], n))
		}
	}

	for _, d := range decls {
		o := outs[d]
		s, why := o.s, t.unmask(o.why)
		task := fmt.Sprintf("%s (%s.%s)", d.id, d.mod, d.fun)
		cb.AppendNewline()
		if why != "" {
			id := hide(d.id)
			task = fmt.Sprintf("%s (%s.%s)", id, d.mod, d.fun)
			t.res.Review = append(t.res.Review, convert.Issue{Task: task, File: d.file, Line: d.line, Reason: why})
			convert.Comment(cb, fmt.Sprintf("TODO(convert): State %q (%s line %d, %s.%s) %s.", id, d.file, d.line, d.mod, d.fun, why))
			continue
		}
		t.res.Converted++
		for p, b := range s.files {
			if t.res.Files == nil {
				t.res.Files = map[string][]byte{}
			}
			t.res.Files[p] = b
		}
		convert.Comment(cb, fmt.Sprintf("Salt: %s line %d, %s, %s.%s", d.file, d.line, d.id, d.mod, d.fun))
		for _, n := range s.notes {
			if i, ok := shared[n]; ok {
				convert.Comment(cb, fmt.Sprintf("TODO(convert): See note %d at the top of the circuit.", i))
			} else {
				convert.Comment(cb, "TODO(convert): "+n)
			}
			t.res.Notes = append(t.res.Notes, convert.Issue{Task: task, File: d.file, Line: d.line, Reason: n})
		}
		for i, st := range append([]step{s}, s.extra...) {
			if i > 0 {
				cb.AppendNewline()
			}
			sb := cb.AppendNewBlock(o.kind, []string{o.labels[i]}).Body()
			if o.kind != "step" {
				sb.SetAttributeRaw(map[bool]string{true: "before", false: "watches"}[o.kind == "prereq"], ident1("["+strings.Join(o.watches, ", ")+"]"))
			}
			if st.forEach != nil {
				vals := make([]cty.Value, len(st.forEach))
				for i, v := range st.forEach {
					vals[i] = cty.StringVal(v)
				}
				sb.SetAttributeValue("for_each", cty.ListVal(vals))
			}
			if d.when != "" {
				sb.SetAttributeRaw("when", ident1(d.when))
			}
			bb := sb.AppendNewBlock(st.block, nil).Body()
			for _, a := range st.attrs {
				switch v := a[1].(type) {
				case cty.Value:
					bb.SetAttributeValue(a[0].(string), v)
				case hclwrite.Tokens:
					bb.SetAttributeRaw(a[0].(string), v)
				case string:
					if v == "" {
						bb.SetAttributeRaw(a[0].(string), ident1("item.value"))
					} else {
						bb.SetAttributeRaw(a[0].(string), t.valueTokens(v))
					}
				}
			}
			if d.mod == "cmd" && o.react != nil {
				var revs []string
				for _, x := range o.react {
					for _, l := range outs[x].labels {
						revs = append(revs, fmt.Sprintf("conn3x_%s.%s__%s[each.key].revision", outs[x].s.block, name, l))
					}
				}
				bb.SetAttributeRaw("triggers", ident1("["+strings.Join(revs, ", ")+"]"))
			}
			if o.notify != nil {
				sb.SetAttributeRaw("notify", ident1("["+strings.Join(o.notify, ", ")+"]"))
			}
		}
		if o.flush != "" {
			cb.AppendNewline()
			convert.Comment(cb, fmt.Sprintf("Salt %s %s here when a state it watches changed.", map[bool]string{true: "reloads", false: "restarts"}[reloads(d)], d.id))
			cb.AppendNewBlock("flush", []string{o.flush})
		}
	}
	for _, d := range handlers {
		cb.AppendNewline()
		hb := cb.AppendNewBlock("handler", []string{outs[d].labels[0]}).Body()
		if d.when != "" {
			hb.SetAttributeRaw("when", ident1(d.when))
		}
		sb := hb.AppendNewBlock("service", nil).Body()
		sb.SetAttributeRaw("name", t.valueTokens(outs[d].s.attrs[0][1].(string)))
		sb.SetAttributeValue("action", cty.StringVal(map[bool]string{true: "reload", false: "restart"}[reloads(d)]))
	}
}

// block is what write puts in the circuit for a decl.
type block struct {
	s       step
	why     string
	kind    string   // step, prereq or rescue
	labels  []string // the step's, then its extra steps'
	watches []string // a prereq's before, or a rescue's watches
	watched map[*decl]bool
	// react is what a watch or listen handler acts for, or what triggers
	// follow; listen marks a listen handler.
	react  []*decl
	listen bool
	notify []string // the handlers the step notifies
	flush  string   // the flush after it
}

// blocks converts each decl, in the order Salt runs them, and settles which
// become prereq and rescue blocks, and which handlers, in the order they
// run.
func (t *tree) blocks(chunks []*chunk) ([]*decl, map[*decl]*block, []*decl) {
	var decls []*decl
	outs := map[*decl]*block{}
	users := map[*decl][]dep{}
	for _, c := range chunks {
		d := c.d
		if outs[d] != nil {
			continue
		}
		o := &block{kind: "step", watched: map[*decl]bool{}}
		o.s, o.why = t.convertDecl(d)
		o.why = t.pillarStep(d, &o.s, o.why)
		onfail := d.get("onfail") != nil || d.get("onfail_any") != nil
		switch {
		case d.get("prereq") != nil && onfail:
			o.why = "uses both prereq and onfail"
		case d.get("prereq") != nil:
			o.kind = "prereq"
		case onfail:
			o.kind = "rescue"
		}
		if o.kind != "step" && d.when != "" && o.why == "" {
			o.why = "is in a Jinja if, and a " + o.kind + " block has no when"
		}
		if o.kind != "step" && len(o.s.extra) > 0 && o.why == "" {
			o.why = "becomes more than one step, and a " + o.kind + " block is one"
		}
		outs[d], decls = o, append(decls, d)
		for _, dp := range d.deps {
			users[dp.d] = append(users[dp.d], dep{d, dp.w})
		}
	}
	isStep := func(d *decl) bool { return outs[d].why == "" && outs[d].kind == "step" }
	listeners, heard := t.listening(chunks)
	// A state reviewed here can send one that reacts to it to review too.
	for again := true; again; {
		again = false
		for _, d := range decls {
			if o := outs[d]; o.why == "" && o.kind == "step" {
				if o.why = reacts(d, o, heard, isStep); o.why != "" {
					again = true
				}
			}
		}
	}
	for _, d := range decls {
		if o := outs[d]; o.kind == "prereq" && o.why == "" {
			o.why = prereqWhy(d, chunks[0].d, users[d], o.watched, isStep)
		} else if o.kind == "rescue" && o.why == "" {
			o.why = rescueWhy(d, users[d], o.watched, isStep)
		}
	}
	used := map[string]int{}
	for _, d := range decls {
		o := outs[d]
		if o.why != "" {
			continue
		}
		base := convert.Slug(d.id)
		if len(t.byID[d.id].decls) > 1 {
			base += "_" + convert.Slug(d.mod)
		}
		o.labels = []string{convert.Unique(base, used)}
		for range o.s.extra {
			o.labels = append(o.labels, convert.Unique(base+"_hold", used))
		}
	}
	for _, d := range decls {
		o := outs[d]
		if o.why != "" || o.kind == "step" {
			continue
		}
		for _, x := range decls {
			if !o.watched[x] {
				continue
			}
			for _, l := range outs[x].labels {
				o.watches = append(o.watches, "step."+l)
			}
			if o.kind == "rescue" && !slices.ContainsFunc(d.deps, func(dp dep) bool { return dp.d == x }) {
				o.s.notes = append(o.s.notes, fmt.Sprintf("Salt fails a state when one it requires fails, and then runs this; Conn3x skips that step instead, so the rescue also watches %s.", hide(x.id)))
			}
		}
		if o.kind == "rescue" {
			o.s.notes = append(o.s.notes, "Salt runs this right after the state it watches fails, then goes on with the states that don't need that one; Conn3x runs a rescue once the apply is over, and no step after a failed one runs.")
		} else {
			o.s.notes = append(o.s.notes, "On the first apply the step this is before is new to Conn3x, so this runs even where Salt would find nothing to change.",
				"If this fails on a host, conn3x apply applies nothing more to any host; Salt fails only the state it's before, and what requires that, on that minion.")
		}
	}
	return decls, outs, wire(decls, outs, listeners, used)
}

// prereqWhy says why prereq state d can't be a prereq block, or marks
// what it's before in watched. Salt tests each target once what it requires
// has run, then runs d if one would change; a Conn3x prereq runs ahead of
// every step, so d must be the first state Salt runs.
func prereqWhy(d, first *decl, users []dep, watched map[*decl]bool, isStep func(*decl) bool) string {
	if d != first {
		return "has prereq, and Salt runs other states before it, where a Conn3x prereq runs before every step; only the first state Salt runs converts"
	}
	for _, u := range users {
		if u.w != prereqW {
			return fmt.Sprintf("has prereq, and %s waits for it, which nothing can do for a Conn3x prereq", hide(u.d.id))
		}
		if !isStep(u.d) {
			return fmt.Sprintf("has prereq on %s, which isn't a step the circuit has", hide(u.d.id))
		}
		watched[u.d] = true
	}
	return ""
}

// rescueWhy says why onfail state d can't be a rescue, or marks what it
// watches in watched. Salt runs d when any target failed, including by a
// failed require, which Conn3x counts as skipped: so the rescue watches
// what each target requires too.
func rescueWhy(d *decl, users []dep, watched map[*decl]bool, isStep func(*decl) bool) string {
	if len(users) > 0 {
		return fmt.Sprintf("uses onfail, and %s waits for it, which nothing can do for a rescue", hide(users[0].d.id))
	}
	var walk func(x *decl) string
	walk = func(x *decl) string {
		switch {
		case !isStep(x):
			return fmt.Sprintf("uses onfail, and %s, which it watches, isn't a step the circuit has", hide(x.id))
		case watched[x]:
			return ""
		}
		watched[x] = true
		for _, dp := range x.deps {
			if why := walk(dp.d); why != "" {
				return why
			}
		}
		return ""
	}
	for _, dp := range d.deps {
		if dp.w > 1 {
			return "uses onfail with other requisites, and a rescue waits for nothing"
		}
	}
	for _, dp := range d.deps {
		if dp.w != d.deps[0].w {
			return "uses onfail and onfail_any, and Salt runs it only when a state in each has failed, where a rescue runs on any failure"
		}
		if why := walk(dp.d); why != "" {
			return why
		}
	}
	return ""
}
