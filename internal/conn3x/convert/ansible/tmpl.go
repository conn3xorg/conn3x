// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"
	"golang.org/x/text/unicode/norm"
	"gopkg.in/yaml.v3"
)

// tmplNode is one piece of a Jinja template: literal text, a value it
// prints, an if with its elif and else branches, or a for over a list.
type tmplNode struct {
	text     string
	print    string      // what a {{ }} prints, as HCL in the template's scope
	shapes   []tmplShape // what the print can render as
	branches []tmplCase  // an if: each branch in order, an else with cond ""
	loopVar  string      // a for: the name each item is bound to
	list     string      // a for: the list default it walks
	body     []tmplNode  // a for: what each item prints
}

type tmplCase struct {
	cond string // the HCL the step passes for it, as a name in the template
	body []tmplNode
}

var (
	tmplFor  = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*) in ([A-Za-z_][A-Za-z0-9_]*)(?:\.([A-Za-z_][A-Za-z0-9_]*))?$`)
	tmplName = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*`)
	// tmplPrint is a {{ }} of a name or a loop item's field, and a filter.
	tmplPrint = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)(?:\.([A-Za-z_][A-Za-z0-9_]*))?(?:\s*\|\s*(.+))?$`)
	// tmplField is a test of a loop item's field: defined, not defined,
	// true or equal to a string.
	tmplField = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_]*)(?: is (not )?(defined)|\s*(==|!=)\s*('[^'\\]*'|"[^"\\]*"))?$`)
	tmplLit   = regexp.MustCompile(`^(?:'([^'\\]*)'|"([^"\\]*)")$`)
)

// dictAttrs are the names Jinja finds as methods on the dicts Ansible
// hands a template (_AnsibleLazyTemplateDict, _AnsibleTaggedDict), which
// win over a key of the same name in item.name.
var dictAttrs = map[string]bool{"clear": true, "copy": true, "fromkeys": true, "get": true, "items": true, "keys": true, "pop": true, "popitem": true, "setdefault": true, "update": true, "values": true}

// template rewrites a role's Jinja template in templatefile syntax. It
// takes text, {{ name }} of a role variable, a few filters, {# comments #},
// if, elif, else, block and for over a list default, its items' fields
// among them, with Jinja's whitespace control, and
// lexes the template as Ansible's template action has Jinja do it:
// trim_blocks on, lstrip_blocks off, the last line break dropped and the
// trailing ones put back after (ansible-core's TemplateOverrides and
// _post_render_mutation). It returns the new file's path in the circuit
// and the vars the template step passes it, by name.
func (in *input) template(p string) (source string, vars map[string]string, why string) {
	b, err := os.ReadFile(filepath.Join(in.dir, p))
	if err != nil {
		return "", nil, "can't be read: " + err.Error()
	}
	text := string(b)
	switch {
	case !utf8.ValidString(text):
		return "", nil, "isn't UTF-8 text"
	case !norm.NFC.IsNormalString(text):
		return "", nil, notNFC
	case strings.Contains(text, "\r"):
		return "", nil, "has Windows line endings, which Ansible writes as \\n"
	case strings.HasPrefix(text, "#jinja2:"):
		return "", nil, "changes Jinja's settings in its first line"
	}
	t := &tmplParse{in: in, path: p, src: strings.TrimSuffix(text, "\n"), names: map[string]string{}, mapUse: map[string]map[string]*string{}, blocks: map[string]bool{}}
	nodes, why := t.parse()
	if why != "" {
		return "", nil, why
	}
	// Ansible adds line breaks back until the output ends in as many as
	// the template does.
	want := len(text) - len(strings.TrimRight(text, "\n"))
	nodes, tails, ok := tmplEnd(nodes, want)
	if !ok {
		return "", nil, fmt.Sprintf("ends in line breaks Ansible adds back only as far as the output it renders lacks them, which the converter can't work out for every branch (%s)", p)
	}
	// A value printed last, with only line breaks after it, sets how many
	// Ansible adds back, so its variable can't end in one.
	r := in.role
	for _, n := range tails {
		if d := r.defaults[n]; r.computed[n] != "" || d != nil && strings.HasSuffix(d.value, "\n") {
			return "", nil, fmt.Sprintf("prints %q last (%s), where how many line breaks Ansible adds back depends on whether the value ends in one, which the converter can't check for a default %s", n, p, map[bool]string{true: "built from others", false: "that does"}[r.computed[n] != ""])
		}
	}
	var w tmplWriter
	w.write(nodes)
	out := string(w.out)
	source = strings.TrimSuffix(p, ".j2") + ".tftpl"
	if have, ok := in.role.files[source]; ok && string(have) != out {
		return "", nil, "would be written to " + source + ", where another template already is"
	}
	if in.out == nil {
		in.out = map[string][]byte{}
	}
	in.out[source] = []byte(out)
	// Carried only once the task converts, as tmplLists are.
	in.tmplEnds = append(in.tmplEnds, tails...)
	for list, fields := range t.mapUse {
		in.tmplMaps = mergeMaps(in.tmplMaps, list, fields)
	}
	for list, types := range t.mapTypes {
		in.tmplTypes = mergeTypes(in.tmplTypes, list, types)
	}
	return source, t.names, ""
}

// mergeFields adds the fields b reads to a, as role.mapFields keeps them:
// a bare read anywhere makes a field required.
func mergeFields(a, b map[string]*string) map[string]*string {
	if a == nil {
		a = map[string]*string{}
	}
	for f, d := range b {
		if old, seen := a[f]; !seen || old != nil && d == nil {
			a[f] = d
		}
	}
	return a
}

// mergeMaps adds the fields read from the list of maps k to m.
func mergeMaps(m map[string]map[string]*string, k string, fields map[string]*string) map[string]map[string]*string {
	if m == nil {
		m = map[string]map[string]*string{}
	}
	m[k] = mergeFields(m[k], fields)
	return m
}

type tmplParse struct {
	in    *input
	path  string
	src   string
	pos   int
	names map[string]string // what the step passes the template, by name
	loops []*tmplLoop       // the loops in scope
	// guards are the item fields an enclosing if tests are defined.
	guards []string
	// mapUse are the fields the template's loops read from each list of
	// maps, as role.mapFields keeps them, applied once it converts.
	mapUse map[string]map[string]*string
	// mapTypes are the types of the list fields its nested loops walk.
	mapTypes map[string]map[string]string
	blocks   map[string]bool
	// fixed are the ifs whose test is true or false for every host, by
	// name, and fam whether the test being read takes a value per family.
	fixed map[string]bool
	fam   bool
}

// tmplLoop is a for the parse is inside: its variable, its list, and the
// fields read from the item, nil where a read makes one required, or
// whether the item is printed whole.
type tmplLoop struct {
	name, list string
	fields     map[string]*string
	whole      bool
	// parent is the loop whose item's field this one walks, for
	// {% for s in item.field %}; list is then "item.field".
	parent *tmplLoop
	field  string
	// plain are the fields read as text, and types the HCL types of the
	// list fields nested loops walk.
	plain map[string]bool
	types map[string]string
}

func (t *tmplParse) loopNamed(name string) *tmplLoop {
	for _, l := range t.loops {
		if l.name == name {
			return l
		}
	}
	return nil
}

func (t *tmplParse) at(i int) string {
	return fmt.Sprintf("%s line %d", t.path, 1+strings.Count(t.src[:i], "\n"))
}

// tag is the next tag from t.pos: the text before it, as whitespace
// control leaves it, the kind ({{, {% or {#), what's inside, and where it
// starts. kind is "" at the end.
func (t *tmplParse) tag(trim int) (lit, kind, body string, start int, next int, why string) {
	rest := t.src[t.pos:]
	i := -1
	for _, open := range []string{"{{", "{%", "{#"} {
		if j := strings.Index(rest, open); j >= 0 && (i < 0 || j < i) {
			i = j
		}
	}
	end := len(rest)
	if i >= 0 {
		end = i
	}
	lit = rest[:end]
	switch trim {
	case trimLine:
		lit = strings.TrimPrefix(lit, "\n")
	case trimSpace:
		lit = strings.TrimLeftFunc(lit, pySpace)
	}
	if i < 0 {
		t.pos = len(t.src)
		return lit, "", "", 0, 0, ""
	}
	start = t.pos + i
	kind = t.src[start : start+2]
	j := start + 2
	if j < len(t.src) && (t.src[j] == '-' || t.src[j] == '+') {
		if t.src[j] == '-' {
			lit = strings.TrimRightFunc(lit, pySpace)
		}
		j++
	}
	closer := map[string]string{"{{": "}}", "{%": "%}", "{#": "#}"}[kind]
	k := strings.Index(t.src[j:], closer)
	if kind != "{#" {
		k = closeIndex(t.src[j:], closer)
	}
	if k < 0 {
		return "", "", "", 0, 0, fmt.Sprintf("has a %s that doesn't close (%s)", kind, t.at(start))
	}
	body = t.src[j : j+k]
	t.pos = j + k + 2
	next = trimLine
	if kind == "{{" {
		next = trimNone
	}
	switch {
	case strings.HasSuffix(body, "-"):
		body, next = body[:len(body)-1], trimSpace
	case strings.HasSuffix(body, "+") && kind != "{{":
		body, next = body[:len(body)-1], trimNone
	}
	return lit, kind, strings.TrimSpace(body), start, next, ""
}

const (
	trimNone  = iota
	trimLine  // trim_blocks: the line break right after a block or comment tag
	trimSpace // a - before the tag's end: all the whitespace after it
)

// pySpace is whitespace as Python's str.rstrip and re's \s find it, which
// Jinja's - strips: Go's unicode.IsSpace and the separators \x1c to \x1f.
func pySpace(r rune) bool { return unicode.IsSpace(r) || r >= 0x1c && r <= 0x1f }

// closeIndex is where closer first ends a tag in s, outside quotes.
func closeIndex(s, closer string) int {
	quote := byte(0)
	for i := 0; i < len(s); i++ {
		switch {
		case quote != 0:
			switch s[i] {
			case '\\':
				i++
			case quote:
				quote = 0
			}
		case s[i] == '\'' || s[i] == '"':
			quote = s[i]
		case strings.HasPrefix(s[i:], closer):
			return i
		}
	}
	return -1
}

// parse reads the template into nodes, or says what it can't translate.
func (t *tmplParse) parse() ([]tmplNode, string) {
	type frame struct {
		node    *tmplNode
		kw      string // if, for or block
		name    string // a block's
		hasElse bool
		start   int
		// An if whose test the converter works out now: dead while the
		// branch read is one Jinja can't take, its nodes going to sink,
		// and taken once a branch always is.
		dead, taken bool
		sink        []tmplNode
	}
	var root []tmplNode
	var stack []*frame
	// target is the list the next piece goes into. A block renders in
	// place, as it does without an extends, so it adds nothing.
	target := func() *[]tmplNode {
		for i := len(stack) - 1; i >= 0; i-- {
			switch f := stack[i]; {
			case f.dead:
				return &f.sink
			case f.kw == "for":
				return &f.node.body
			case f.kw == "if":
				return &f.node.branches[len(f.node.branches)-1].body
			}
		}
		return &root
	}
	// branch starts an if's branch: dead after one that's always taken or
	// when its test is always false, so it's left out and its name not
	// passed.
	branch := func(f *frame, cond string) {
		val, fixed := t.fixed[cond]
		if f.dead = f.taken || fixed && !val; f.dead {
			if fixed {
				delete(t.names, cond)
			}
			return
		}
		f.taken = fixed && val
		f.node.branches = append(f.node.branches, tmplCase{cond: cond})
	}
	trim := trimNone
	for {
		lit, kind, body, start, next, why := t.tag(trim)
		if why != "" {
			return nil, why
		}
		trim = next
		if lit != "" {
			*target() = append(*target(), tmplNode{text: lit})
		}
		dead := false
		for _, f := range stack {
			dead = dead || f.dead
		}
		if dead && kind != "" && kind != "{#" {
			// Jinja compiles a branch that never runs, so it has to be one
			// it can, which these plain forms are.
			kw, rest, _ := strings.Cut(body, " ")
			top := stack[len(stack)-1]
			switch {
			case kind == "{{" && tmplPrint.MatchString(body) && !strings.Contains(body, "|"):
				continue
			case kind == "{%" && kw == "for" && tmplFor.MatchString(strings.TrimSpace(rest)):
				stack = append(stack, &frame{node: &tmplNode{}, kw: "for", start: start, dead: true})
				continue
			case kind == "{%" && body == "endfor" && top.kw == "for":
				stack = stack[:len(stack)-1]
				continue
			case kind == "{%" && top.kw == "if" && (kw == "elif" || body == "else" || body == "endif"):
				// The dead if's own next branch or end.
			default:
				return nil, fmt.Sprintf("uses %s %s %s in a branch that never runs (%s), which the converter can't check Jinja would compile", kind, body, map[string]string{"{{": "}}", "{%": "%}"}[kind], t.at(start))
			}
		}
		switch kind {
		case "":
			if len(stack) > 0 {
				f := stack[len(stack)-1]
				return nil, fmt.Sprintf("has a {%% %s %%} that doesn't end (%s)", f.kw, t.at(f.start))
			}
			return root, ""
		case "{#":
			continue
		case "{{":
			n, why := t.print(body, start)
			if why != "" {
				return nil, why
			}
			*target() = append(*target(), n)
			continue
		}
		kw, rest := body, ""
		if i := strings.IndexFunc(body, unicode.IsSpace); i >= 0 {
			kw, rest = body[:i], strings.TrimSpace(body[i:])
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		inIf := top != nil && top.kw == "if" && !top.hasElse
		switch {
		case kw == "if":
			cond, why := t.cond(rest, start)
			if why != "" {
				return nil, why
			}
			// A placeholder, which the if replaces at its endif.
			*target() = append(*target(), tmplNode{})
			f := &frame{node: &tmplNode{}, kw: "if", start: start}
			branch(f, cond)
			stack = append(stack, f)
			t.guards = append(t.guards, t.guard(rest))
		case kw == "elif" && inIf:
			t.guards[len(t.guards)-1] = t.guard(rest)
			cond, why := t.cond(rest, start)
			if why != "" {
				return nil, why
			}
			branch(top, cond)
		case kw == "else" && rest == "" && inIf:
			t.guards[len(t.guards)-1] = ""
			top.hasElse = true
			branch(top, "")
		case kw == "block" && identifier.MatchString(rest):
			// A block can't see a loop's variable, and a name twice is an error.
			if len(t.loops) > 0 || t.blocks[rest] {
				return nil, fmt.Sprintf("uses {%% block %s %%} (%s) inside a for or twice, which the converter can't translate", rest, t.at(start))
			}
			t.blocks[rest] = true
			stack = append(stack, &frame{kw: "block", name: rest, start: start})
		case kw == "endblock" && top != nil && top.kw == "block" && (rest == "" || rest == top.name):
			stack = stack[:len(stack)-1]
		case kw == "endif" && rest == "" && top != nil && top.kw == "if",
			kw == "endfor" && rest == "" && top != nil && top.kw == "for":
			stack = stack[:len(stack)-1]
			if top.kw == "for" {
				if why := t.endLoop(t.loops[len(t.loops)-1], top.start); why != "" {
					return nil, why
				}
				t.loops = t.loops[:len(t.loops)-1]
			} else {
				t.guards = t.guards[:len(t.guards)-1]
			}
			list := target()
			switch b := top.node.branches; {
			case top.kw == "if" && len(b) == 0:
				*list = (*list)[:len(*list)-1]
			case top.kw == "if" && b[0].cond == "":
				// Only the else is left, which always renders.
				*list = append((*list)[:len(*list)-1], b[0].body...)
			default:
				(*list)[len(*list)-1] = *top.node
			}
		case kw == "for":
			n, why := t.loop(rest, start)
			if why != "" {
				return nil, why
			}
			*target() = append(*target(), tmplNode{})
			stack = append(stack, &frame{node: n, kw: "for", start: start})
			l := &tmplLoop{name: n.loopVar, list: n.list, fields: map[string]*string{}, plain: map[string]bool{}, types: map[string]string{}}
			if p, f, nested := strings.Cut(n.list, "."); nested {
				l.parent, l.field = t.loopNamed(p), f
			}
			t.loops = append(t.loops, l)
		default:
			return nil, fmt.Sprintf("uses {%% %s %%} (%s), which the converter can't translate yet", kw, t.at(start))
		}
	}
}

// print reads a {{ }}: a role variable, alone or through lower on a
// true-or-false one or hash('sha1') on text, or a loop's item, alone or a
// field of it, through default. It notes what the step passes for it.
func (t *tmplParse) print(expr string, start int) (tmplNode, string) {
	other := fmt.Sprintf("uses a Jinja expression other than {{ name }}, {{ %s }} (%s)", expr, t.at(start))
	m := tmplPrint.FindStringSubmatch(expr)
	if m == nil {
		return tmplNode{}, other
	}
	name, field, filter := m[1], m[2], strings.TrimSpace(m[3])
	// A value the converter can't see: text that may be empty or end in a
	// line break.
	unknown := []tmplShape{{chunks: 1, kind: 'u', tail: "?"}, {chunks: 1, kind: 'u', open: true}}
	if l := t.loopNamed(name); l != nil {
		if field == "" {
			if filter != "" {
				return tmplNode{}, other
			}
			l.whole = true
			return tmplNode{print: name, shapes: unknown}, ""
		}
		out, why := t.field(l, field, filter, start)
		if why == "" && out == "" {
			why = other
		}
		return tmplNode{print: out, shapes: unknown}, why
	}
	if name == "ansible_managed" && field == "" && !has(t.in.vars, name) && !namesManaged(t.in.dir) {
		// The template action sets it, when nothing else has, from
		// ansible.cfg's ansible_managed (plugins/action/template.py:125),
		// "Ansible managed" by default (config/base.yml:940-942 in
		// ansible-core 2.22.0). The step notes that ansible.cfg can change it.
		text := "Ansible managed"
		if filter != "" {
			c, ok := tmplComment(filter, text)
			if !ok {
				return tmplNode{}, other
			}
			text = c
		}
		t.in.tmplManaged = true
		return tmplNode{text: text}, ""
	}
	sha1 := filter == "hash('sha1')" || filter == `hash("sha1")`
	ind, indent := tmplIndent(filter)
	if field != "" || filter != "" && filter != "lower" && !sha1 && !indent {
		return tmplNode{}, other
	}
	in := t.in
	d := in.role.defaults[name]
	key, out, pass := name, name, in.role.ref(name)
	var shapes []tmplShape
	switch {
	case has(in.vars, name):
		if filter != "" {
			return tmplNode{}, other
		}
		v := in.vars[name]
		if m := marks.FindStringSubmatch(v); m != nil && m[0] == v {
			// A value the caller sets, text that may be empty.
			pass, shapes = m[1], []tmplShape{{chunks: 1, kind: 't', tail: name}, {chunks: 1, kind: 't', open: true}}
			break
		}
		// A vars file's value could be a number, which Ansible prints alone
		// without the line break after it; its line breaks are known.
		nl := len(v) - len(strings.TrimRight(v, "\n"))
		pass, shapes = string(hclwrite.TokensForValue(cty.StringVal(v)).Bytes()), []tmplShape{{chunks: 1, kind: 'u', nl: nl, open: nl == len(v)}}
	case d == nil && in.role.factDefaults[name].expr != "" && filter == "":
		// Built from the step's host's facts unless the caller sets it.
		if in.role.probes["ansible_processor_vcpus"] != nil {
			return tmplNode{}, fmt.Sprintf("prints %q (%s), built from processor_vcpus, whose data source has the name of the role's own probe ansible_processor_vcpus", name, t.at(start))
		}
		pass, shapes = fmt.Sprintf("var.%s != null ? var.%s : %s", name, name, in.role.factDefaults[name].expr), unknown
		in.tmplFacts = append(in.tmplFacts, name)
	case d == nil && in.role.unfollowedWhy(name) != "":
		return tmplNode{}, fmt.Sprintf("refers to %q (%s), which is set in %s", name, t.at(start), in.role.unfollowedWhy(name))
	case d == nil:
		return tmplNode{}, fmt.Sprintf("refers to %q (%s), which isn't a role variable the converter can fill in", name, t.at(start))
	case filter == "lower" && d.boolean:
		// lower makes True and False text, as HCL prints a bool.
		shapes = []tmplShape{{chunks: 1, kind: 't'}}
	case sha1 && !d.boolean && !d.number:
		// get_hash: the hex digest of the text's UTF-8 bytes, as sha1 makes.
		key = "sha1_" + name
		out, pass, shapes = key, "sha1("+pass+")", []tmplShape{{chunks: 1, kind: 't'}}
	case indent && !d.boolean && !d.number && in.role.computed[name] == "":
		// The step indents it; every line break in the value is a \n,
		// which the variable's validation keeps true.
		key = fmt.Sprintf("indent_%s_%s", name, ind.key)
		out, pass = key, ind.expr(pass)
		shapes = []tmplShape{{chunks: 1, kind: 't', tail: name}, {chunks: 1, kind: 't', open: true}}
		in.tmplSeps = append(in.tmplSeps, name)
	case filter != "":
		return tmplNode{}, other
	case d.boolean:
		// Ansible prints a bool the Python way, and alone as its own value.
		out, shapes = name+` ? "True" : "False"`, []tmplShape{{chunks: 1, kind: 'n'}}
	case d.number:
		shapes = []tmplShape{{chunks: 1, kind: 'n'}}
	default:
		shapes = []tmplShape{{chunks: 1, kind: 't', tail: name}, {chunks: 1, kind: 't', open: true}}
	}
	if have := t.names[key]; have != "" && have != pass {
		return tmplNode{}, fmt.Sprintf("prints %q (%s), a name the converter already uses for an if", key, t.at(start))
	}
	t.names[key] = pass
	return tmplNode{print: out, shapes: shapes}, ""
}

// namesManaged reports whether a file of the role outside templates/
// names ansible_managed, where a default, a vars file or a set_fact could
// set it in place of the template action's.
func namesManaged(dir string) bool {
	found := false
	_ = filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
		switch {
		case err != nil || found:
			return filepath.SkipAll
		case e.IsDir() && p == filepath.Join(dir, "templates"):
			return filepath.SkipDir
		case e.IsDir():
			return nil
		}
		b, err := os.ReadFile(p)
		found = err != nil || strings.Contains(string(b), "ansible_managed")
		return nil
	})
	return found
}

var (
	tmplCommentFilter = regexp.MustCompile(`^comment(?:\((.*)\))?$`)
	tmplArg           = regexp.MustCompile(`^\s*(?:([A-Za-z_]+)\s*=\s*)?(?:'([^'\\]*)'|"([^"\\]*)")\s*(?:,|$)`)
)

// tmplComment is Ansible's comment filter (plugins/filter/core.py:440) on
// text, with a style and its text options given as literals.
func tmplComment(filter, text string) (string, bool) {
	m := tmplCommentFilter.FindStringSubmatch(filter)
	if m == nil {
		return "", false
	}
	style, styled := "plain", false
	kw := map[string]string{}
	for args := strings.TrimSpace(m[1]); args != ""; {
		a := tmplArg.FindStringSubmatch(args)
		if a == nil {
			return "", false
		}
		args = strings.TrimSpace(args[len(a[0]):])
		v := a[2] + a[3]
		switch k := a[1]; {
		case (k == "" && len(kw) == 0 || k == "style") && !styled:
			style, styled = v, true
		case slices.Contains([]string{"newline", "beginning", "prefix", "decoration", "postfix", "end"}, k) && !has(kw, k):
			kw[k] = v
		default:
			return "", false
		}
	}
	styles := map[string]map[string]string{
		"plain":  {"decoration": "# "},
		"erlang": {"decoration": "% "},
		"c":      {"decoration": "// "},
		"cblock": {"beginning": "/*", "decoration": " * ", "end": " */"},
		"xml":    {"beginning": "<!--", "decoration": " - ", "end": "-->"},
	}
	sp, ok := styles[style]
	if !ok {
		return "", false
	}
	prepost := sp["decoration"]
	if d, ok := kw["decoration"]; ok {
		prepost = d
	}
	pyRstrip := func(s string) string { return strings.TrimRightFunc(s, pySpace) }
	p := map[string]string{"newline": "\n", "prefix": pyRstrip(prepost), "postfix": pyRstrip(prepost)}
	maps.Copy(p, sp)
	maps.Copy(p, kw)
	nl := p["newline"]
	if nl == "" {
		return "", false // Python's replace inserts between every character
	}
	var b strings.Builder
	if p["beginning"] != "" {
		b.WriteString(p["beginning"] + nl)
	}
	if p["prefix"] != "" {
		if p["prefix"] != nl {
			b.WriteString(p["prefix"] + nl)
		} else {
			b.WriteString(nl)
		}
	}
	dec := p["decoration"]
	body := dec + strings.ReplaceAll(text, nl, nl+dec)
	b.WriteString(strings.ReplaceAll(body, dec+nl, pyRstrip(dec)+nl))
	b.WriteString(nl + p["postfix"])
	if p["end"] != "" {
		b.WriteString(nl + p["end"])
	}
	return b.String(), true
}

// tmplIndentArgs are Jinja's indent(width=4, first=False, blank=False),
// with width a number of spaces.
type tmplIndentArgs struct {
	width        int
	first, blank bool
	key          string // names the form in the step's vars
}

var tmplIndentFilter = regexp.MustCompile(`^indent(?:\((.*)\))?$`)

// tmplIndent reads an indent filter's arguments, given as literals by
// position or keyword.
func tmplIndent(filter string) (tmplIndentArgs, bool) {
	m := tmplIndentFilter.FindStringSubmatch(filter)
	if m == nil {
		return tmplIndentArgs{}, false
	}
	vals := []string{"4", "False", "False"}
	set := []bool{false, false, false}
	keyword := false
	if args := strings.TrimSpace(m[1]); args != "" {
		parts := strings.Split(args, ",")
		if len(parts) > 3 {
			return tmplIndentArgs{}, false
		}
		for i, p := range parts {
			p = strings.TrimSpace(p)
			j := i
			if k, v, ok := strings.Cut(p, "="); ok {
				j, keyword, p = slices.Index([]string{"width", "first", "blank"}, strings.TrimSpace(k)), true, strings.TrimSpace(v)
			} else if keyword {
				return tmplIndentArgs{}, false // a positional after a keyword is an error
			}
			if j < 0 || set[j] {
				return tmplIndentArgs{}, false
			}
			vals[j], set[j] = p, true
		}
	}
	bools := map[string]bool{"True": true, "true": true, "False": false, "false": false}
	first, okF := bools[vals[1]]
	blank, okB := bools[vals[2]]
	w, err := strconv.Atoi(vals[0])
	if err != nil || w < 0 || w > 999 || vals[0] != strconv.Itoa(w) || !okF || !okB {
		return tmplIndentArgs{}, false
	}
	a := tmplIndentArgs{width: w, first: first, blank: blank, key: fmt.Sprint(w)}
	if first {
		a.key += "_first"
	}
	if blank {
		a.key += "_blank"
	}
	return a, true
}

// expr is the HCL for do_indent (jinja2/filters.py) on the text v, whose
// lines end only in \n: each line after the first gets the indent, an
// empty one only with blank, and the first too with first.
func (a tmplIndentArgs) expr(v string) string {
	ind := strings.Repeat(" ", a.width)
	e := fmt.Sprintf(`join("\n", [for i, l in split("\n", %s) : i > 0 && l != "" ? "%s${l}" : l])`, v, ind)
	if a.blank {
		e = fmt.Sprintf(`replace(%s, "\n", "\n%s")`, v, ind)
	}
	if a.first {
		e = fmt.Sprintf(`"%s${%s}"`, ind, e)
	}
	return e
}

// field is the HCL for {{ item.f }} of a loop over a list of maps, alone
// or through default of a string or a role variable, which takes over
// only where the item has no f. It's "" with no why for any other filter.
func (t *tmplParse) field(l *tmplLoop, f, filter string, start int) (string, string) {
	if why := t.fieldOK(l, f, start); why != "" {
		return "", why
	}
	if why := t.textRead(l, f, start); why != "" {
		return "", why
	}
	ref := l.name + "." + f
	if filter == "" {
		t.read(l, f, false)
		return ref, ""
	}
	arg, ok := strings.CutPrefix(filter, "default(")
	arg, closed := strings.CutSuffix(arg, ")")
	if !ok || !closed {
		return "", ""
	}
	arg = strings.TrimSpace(arg)
	var alt string
	if m := tmplLit.FindStringSubmatch(arg); m != nil {
		alt = hclString(m[1] + m[2])
	} else if d := t.in.role.defaults[arg]; identifier.MatchString(arg) && d != nil && !d.boolean && !has(t.in.vars, arg) && t.loopNamed(arg) == nil {
		if have := t.names[arg]; have != "" && have != t.in.role.ref(arg) {
			return "", fmt.Sprintf("prints %q (%s), a name the converter already uses for an if", arg, t.at(start))
		}
		t.names[arg] = t.in.role.ref(arg)
		alt = arg
	} else {
		return "", ""
	}
	t.read(l, f, true)
	return fmt.Sprintf("%s != null ? %s : %s", ref, ref, alt), ""
}

// fieldOK says why item.f can't be read: the loop isn't over maps, or f is
// a dict method Jinja would find first.
func (t *tmplParse) fieldOK(l *tmplLoop, f string, start int) string {
	r := t.in.role
	if l.parent != nil {
		items, _ := r.nestedItems(l.parent.list, l.field)
		for _, it := range items {
			if it.Kind != yaml.MappingNode {
				return fmt.Sprintf("reads %s.%s (%s), where an item of %s in %q isn't a map", l.name, f, t.at(start), l.list, l.parent.list)
			}
		}
	} else if _, plain := r.lists[l.list]; (!plain || len(r.lists[l.list]) > 0) && r.maps[l.list] == nil {
		return fmt.Sprintf("reads %s.%s (%s), where %q isn't a list of maps", l.name, f, t.at(start), l.list)
	}
	if dictAttrs[f] || strings.HasPrefix(f, "_") {
		return fmt.Sprintf("reads %s.%s (%s), which Jinja finds as a method of the dict, not its key", l.name, f, t.at(start))
	}
	return ""
}

// textRead notes that item.f is read as text, or says why it can't be:
// an item the role sets has a list there, which Ansible prints the Python
// way.
func (t *tmplParse) textRead(l *tmplLoop, f string, start int) string {
	if l.parent == nil {
		for _, it := range t.in.role.mapNested[l.list] {
			if it[f] != nil {
				return fmt.Sprintf("reads %s.%s (%s) as text, where an item of %q has a list there", l.name, f, t.at(start), l.list)
			}
		}
	}
	l.plain[f] = true
	return ""
}

// fieldNumber is whether an item the role sets has a number for item.f,
// as YAML reads it.
func (t *tmplParse) fieldNumber(l *tmplLoop, f string) bool {
	if l.parent == nil {
		return t.in.role.mapFieldNumber(l.list, f)
	}
	items, _ := t.in.role.nestedItems(l.parent.list, l.field)
	for _, it := range items {
		for _, kv := range pairs(it) {
			if _, number, _ := plainValue(kv[1]); kv[0].Value == f && number {
				return true
			}
		}
	}
	return false
}

// read notes a field the loop reads: required unless optional or an
// enclosing if tests it's defined.
func (t *tmplParse) read(l *tmplLoop, f string, optional bool) {
	var d *string
	if optional || slices.Contains(t.guards, l.name+"."+f) {
		d = new(string)
		*d = omitted
	}
	if old, seen := l.fields[f]; !seen || old != nil && d == nil {
		l.fields[f] = d
	}
}

// guard is the field an if tests is defined, when that's all it tests.
func (t *tmplParse) guard(cond string) string {
	cond, ok := squash(cond)
	m := tmplField.FindStringSubmatch(cond)
	if !ok || m == nil || m[4] == "" || m[3] != "" || t.loopNamed(m[1]) == nil {
		return ""
	}
	return m[1] + "." + m[2]
}

// endLoop checks a for once its body is read: a loop over plain values
// prints its item whole, and one over maps reads fields every item has
// unless they're optional, read the same way as other steps read them.
func (t *tmplParse) endLoop(l *tmplLoop, start int) string {
	r := t.in.role
	if l.parent != nil {
		return t.endNested(l, start)
	}
	if len(l.fields) == 0 {
		if _, ok := r.lists[l.list]; !ok {
			return fmt.Sprintf("loops over %q (%s) without reading its items' fields, which the converter can't translate", l.list, t.at(start))
		}
		if t.mapUse[l.list] != nil {
			return fmt.Sprintf("loops over %q as plain values (%s), where another loop reads fields from its items", l.list, t.at(start))
		}
		if why := r.checkLoop(l.list, nil); why != "" {
			return why + " (" + t.at(start) + ")"
		}
		t.in.tmplLists = append(t.in.tmplLists, l.list)
		return ""
	}
	if l.whole {
		return fmt.Sprintf("prints the item of a loop over %q (%s) whole, a map Ansible writes the Python way", l.list, t.at(start))
	}
	if r.listUsed[l.list] || slices.Contains(t.in.tmplLists, l.list) {
		return fmt.Sprintf("reads fields from the items of %q (%s), where another task loops over them as plain values", l.list, t.at(start))
	}
	for f, d := range l.fields {
		if old, seen := r.mapFields[l.list][f]; seen && old != nil && d != nil && *old != *d {
			return fmt.Sprintf("reads %s.%s (%s) with no default, where another task gives it %q", l.name, f, t.at(start), strings.ReplaceAll(*old, omitted, "omit"))
		}
		if d != nil {
			continue
		}
		for i, it := range r.maps[l.list] {
			if _, ok := it[f]; !ok && r.nestedAt(l.list, i)[f] == nil {
				return fmt.Sprintf("reads %s.%s (%s), which item %d of %q doesn't have, so Ansible would stop there", l.name, f, t.at(start), i+1, l.list)
			}
		}
	}
	// A list field is a list everywhere: in this loop, in the steps that
	// read the default, and in every other template.
	for f, typ := range l.types {
		_, read := r.mapFields[l.list][f]
		have, other := r.mapTypes[l.list][f], t.mapTypes[l.list][f]
		switch {
		case l.plain[f]:
			return fmt.Sprintf("reads %s.%s (%s) both as text and as a list", l.name, f, t.at(start))
		case have != "" && have != typ, other != "" && other != typ:
			return fmt.Sprintf("loops over %s.%s (%s) reading other fields from its items than another loop does", l.name, f, t.at(start))
		case read && have == "":
			return fmt.Sprintf("loops over %s.%s (%s), where another task reads it as text", l.name, f, t.at(start))
		}
	}
	for f := range l.fields {
		if l.types[f] == "" && (r.mapTypes[l.list][f] != "" || t.mapTypes[l.list][f] != "") {
			return fmt.Sprintf("reads %s.%s (%s) as text, where another loop walks it as a list", l.name, f, t.at(start))
		}
	}
	t.mapUse[l.list] = mergeFields(t.mapUse[l.list], l.fields)
	t.mapTypes = mergeTypes(t.mapTypes, l.list, l.types)
	return ""
}

// endNested checks {% for s in item.field %} once its body is read, as
// endLoop does a loop over a default: in every item the role sets, field
// has to be a list, of plain values when the loop prints s whole and of
// maps when it reads s's fields, which every one of them has unless the
// read is optional. field is then read like any other: every item needs
// it unless an if tests it's defined. Its type goes to the parent, for
// the default's variable. A list from a caller of another type, such as
// text, which Jinja would walk letter by letter, fails the type.
func (t *tmplParse) endNested(l *tmplLoop, start int) string {
	r, p := t.in.role, l.parent
	items, ok := r.nestedItems(p.list, l.field)
	if !ok {
		return fmt.Sprintf("loops over %s (%s), which an item of %q sets to something other than a list", l.list, t.at(start), p.list)
	}
	var typ string
	switch {
	case l.whole && len(l.fields) > 0:
		return fmt.Sprintf("prints the item of a loop over %s (%s) whole and reads its fields", l.list, t.at(start))
	case len(l.fields) == 0:
		for _, it := range items {
			if _, _, why := plainValue(it); why != "" {
				return fmt.Sprintf("loops over %s (%s), where an item of %q has a value in it that is %s", l.list, t.at(start), p.list, why)
			}
		}
		typ = "list(string)"
	default:
		var attrs []string
		for _, f := range slices.Sorted(maps.Keys(l.fields)) {
			if l.fields[f] != nil {
				attrs = append(attrs, f+" = optional(string)")
				continue
			}
			attrs = append(attrs, f+" = string")
			for _, it := range items {
				if mapping(it)[f] == nil {
					return fmt.Sprintf("reads %s.%s (%s), which an item of %s in %q doesn't have, so Ansible would stop there", l.name, f, t.at(start), l.list, p.list)
				}
			}
		}
		typ = "list(object({ " + strings.Join(attrs, ", ") + " }))"
	}
	if old := p.types[l.field]; old != "" && old != typ {
		return fmt.Sprintf("loops over %s (%s) reading other fields from its items than another loop does", l.list, t.at(start))
	}
	p.types[l.field] = typ
	t.read(p, l.field, false)
	return ""
}

// mergeTypes adds the types of the list fields read from the list of maps
// k to m.
func mergeTypes(m map[string]map[string]string, k string, types map[string]string) map[string]map[string]string {
	if len(types) == 0 {
		return m
	}
	if m == nil {
		m = map[string]map[string]string{}
	}
	if m[k] == nil {
		m[k] = map[string]string{}
	}
	maps.Copy(m[k], types)
	return m
}

// loop reads a for over a list default of plain values or of maps.
func (t *tmplParse) loop(head string, start int) (*tmplNode, string) {
	r := t.in.role
	m := tmplFor.FindStringSubmatch(head)
	if m == nil {
		return nil, fmt.Sprintf("uses {%% for %s %%} (%s), which the converter can't translate yet; it takes only for x in a list default", head, t.at(start))
	}
	v, list, field := m[1], m[2], m[3]
	if _, ok := r.lists[list]; field == "" && (!ok && r.maps[list] == nil || has(t.in.vars, list)) {
		return nil, fmt.Sprintf("loops over %q (%s), which isn't a list default of plain values or of maps of them", list, t.at(start))
	}
	if v == "loop" || has(t.in.vars, v) || r.defaults[v] != nil || r.lists[v] != nil || r.maps[v] != nil || r.factDefaults[v].expr != "" || t.names[v] != "" || strings.HasPrefix(v, "if_") || strings.HasPrefix(v, "sha1_") || strings.HasPrefix(v, "indent_") || t.loopNamed(v) != nil {
		return nil, fmt.Sprintf("loops with a variable named %q (%s), which hides another name", v, t.at(start))
	}
	if field != "" {
		// A field of an enclosing loop's item: see endNested.
		p := t.loopNamed(list)
		if p == nil || p.parent != nil {
			return nil, fmt.Sprintf("uses {%% for %s %%} (%s), which the converter can't translate yet; it takes a field only of the item of a loop over a list default", head, t.at(start))
		}
		if why := t.fieldOK(p, field, start); why != "" {
			return nil, why
		}
		return &tmplNode{loopVar: v, list: list + "." + field}, ""
	}
	t.names[list] = r.ref(list)
	return &tmplNode{loopVar: v, list: list}, ""
}

// cond is the name the template tests for an if, which the step sets to
// the condition in HCL: a when's translation, and a name alone tested as
// Jinja tests it, the Python way. A condition on a loop's item can't be
// set from the step, so it's written in the template's own scope.
func (t *tmplParse) cond(cond string, start int) (string, string) {
	cond, ok := squash(cond)
	if !ok {
		return "", fmt.Sprintf("leaves a quote open in an if (%s), which Jinja can't read", t.at(start))
	}
	for _, n := range tmplName.FindAllString(cond, -1) {
		if t.loopNamed(n) != nil {
			e := t.in.role.combinedBy(cond, t.itemAtom)
			if e == "" || strings.Contains(e, "local.") || strings.Contains(e, "each.") {
				return "", fmt.Sprintf("tests %q in an if (%s), which reads the loop's item; the converter can't translate that yet", cond, t.at(start))
			}
			return e, ""
		}
	}
	r := t.in.role
	t.fam = false
	e := r.combinedBy(cond, t.atom)
	if e == "" {
		return "", fmt.Sprintf("tests %q in an if (%s), which the converter can't translate yet", cond, t.at(start))
	}
	t.in.tmplWhens = append(t.in.tmplWhens, e)
	// A default alone, or negated, the template tests by its own name.
	base := strings.TrimPrefix(e, "!")
	if n, ok := strings.CutPrefix(base, "var."); ok && identifier.MatchString(n) && (t.names[n] == "" || t.names[n] == base) {
		t.names[n] = base
		return strings.TrimSuffix(e, base) + n, ""
	}
	name := fmt.Sprintf("if_%d", 1+strings.Count(t.src[:start], "\n"))
	for i := 2; t.names[name] != "" && t.names[name] != e; i++ {
		name = fmt.Sprintf("if_%d_%d", 1+strings.Count(t.src[:start], "\n"), i)
	}
	t.names[name] = e
	if (e == "true" || e == "false") && !t.fam {
		if t.fixed == nil {
			t.fixed = map[string]bool{}
		}
		t.fixed[name] = e == "true"
	}
	return name, ""
}

// itemAtom is one part of an if on a loop's item, in the template's
// scope: a field defined or not, which an optional field is when it's
// set, or a text field true, which is when it isn't empty, or equal to a
// string. Text is what every item of the default has for the field, as a
// number's truth and equality differ from its text's.
func (t *tmplParse) itemAtom(cond string) string {
	m := tmplField.FindStringSubmatch(cond)
	if m == nil {
		return ""
	}
	l := t.loopNamed(m[1])
	if l == nil || t.fieldOK(l, m[2], 0) != "" {
		return ""
	}
	ref := l.name + "." + m[2]
	if m[4] != "" {
		t.read(l, m[2], true)
		return ref + map[bool]string{true: " == null", false: " != null"}[m[3] != ""]
	}
	if t.fieldNumber(l, m[2]) || t.textRead(l, m[2], 0) != "" {
		return ""
	}
	t.read(l, m[2], false)
	if m[5] == "" {
		return ref + ` != ""`
	}
	lit := tmplLit.FindStringSubmatch(m[6])
	return ref + " " + m[5] + " " + hclString(lit[1]+lit[2])
}

// atom is one part of a template's if: a role default alone, true when
// it's true, text that isn't empty, a number that isn't 0 or a list with
// items, as Jinja finds it; a test of whether a name the role always
// defines is; or what a when takes. A name a vars file sets for the
// hosts at hand stays, as a when's translation reads the default.
func (t *tmplParse) atom(cond string) string {
	in, r := t.in, t.in.role
	for _, n := range tmplName.FindAllString(cond, -1) {
		if has(in.vars, n) {
			t.fam = true
			return t.famAtom(cond)
		}
	}
	if m := definedTest.FindStringSubmatch(cond); m != nil {
		if k, _ := r.defined(m[1]); k == definedAlways {
			return fmt.Sprint((m[2] == "") == (m[3] == "defined"))
		}
	}
	if identifier.MatchString(cond) {
		if _, ok := r.lists[cond]; ok {
			t.in.tmplLists = append(t.in.tmplLists, cond)
			return "length(" + r.ref(cond) + ") > 0"
		}
		switch d := r.defaults[cond]; {
		case d == nil:
			return ""
		case d.number:
			return r.ref(cond) + " != 0"
		case !d.boolean:
			return r.ref(cond) + ` != ""`
		}
	}
	return r.whenAtom(cond)
}

var tmplCompare = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*|'[^'\\]*'|"[^"\\]*")\s*(==|!=)\s*([A-Za-z_][A-Za-z0-9_]*|'[^'\\]*'|"[^"\\]*")$`)

// famAtom is an if's test of the text a vars file sets for the hosts at
// hand, alone, compared with == or != to a string or another such value,
// or by a version test, worked out now: true or false, which the step passes per family. A value
// that could be a number, whose truth and equality differ from its
// text's, or one the caller sets, stays.
func (t *tmplParse) famAtom(cond string) string {
	val := func(x string) (string, bool) {
		if m := tmplLit.FindStringSubmatch(x); m != nil {
			return m[1] + m[2], true
		}
		v, ok := t.in.vars[x]
		if !ok || !t.in.famNames[x] || wholeNumber.MatchString(v) || strings.ContainsAny(v, "\x00{") {
			return "", false
		}
		return v, true
	}
	if identifier.MatchString(cond) {
		v, ok := val(cond)
		if !ok {
			return ""
		}
		return fmt.Sprint(v != "")
	}
	// A version test, as versionWhen reads one, worked out now.
	if m := versionOf.FindStringSubmatch(cond); m != nil {
		v, ok := val(m[1])
		lit, op, args := versionArgs(m[3])
		if !ok || !args || !looseDotted.MatchString(v) {
			return ""
		}
		c := compareVersions(v, lit)
		holds := map[string]bool{"==": c == 0, "!=": c != 0, "<": c < 0, "<=": c <= 0, ">": c > 0, ">=": c >= 0}[op]
		return fmt.Sprint(holds != (m[2] != ""))
	}
	m := tmplCompare.FindStringSubmatch(cond)
	if m == nil {
		return ""
	}
	a, okA := val(m[1])
	b, okB := val(m[3])
	if !okA || !okB {
		return ""
	}
	return fmt.Sprint((a == b) == (m[2] == "=="))
}

// tmplShape is what the converter knows of one way a template can render:
// how many chunks Jinja yields, 0, 1 or 2 for more, which one when there's
// one, and the line breaks it ends in; open is set while every chunk is
// only line breaks. Ansible's concat hands back a lone chunk as its own
// value (_jinja_bits.py concat), so a number or a bool printed alone gets
// no line break back, and no chunk at all is an empty file. tail is the
// role variable printed last, with only line breaks after it, whose value
// is taken not to end in one; "?" for a value that might.
type tmplShape struct {
	chunks int
	kind   byte // with one chunk: 't' text, 'n' a number or a bool, 'u' a value of unknown type
	nl     int
	open   bool
	tail   string
}

func (a tmplShape) then(b tmplShape) tmplShape {
	c := tmplShape{chunks: min(2, a.chunks+b.chunks), nl: b.nl, tail: b.tail}
	switch {
	case b.chunks == 0:
		c.kind = a.kind
	case a.chunks == 0:
		c.kind = b.kind
	}
	if b.open {
		c.nl, c.open, c.tail = a.nl+b.nl, a.open, a.tail
	}
	return c
}

// tmplShapes are the shapes nodes can render as. A loop runs up to
// limit+1 times, after which more line breaks change nothing. The ifs
// are taken as independent, which only adds shapes. A printed text value
// is either empty or ends in something other than a line break, which a
// validation on its variable keeps true where it counts (tmplPad).
func tmplShapes(nodes []tmplNode, limit int) map[tmplShape]bool {
	set := map[tmplShape]bool{{open: true}: true}
	for _, n := range nodes {
		var next map[tmplShape]bool
		switch {
		case n.branches != nil:
			next = map[tmplShape]bool{}
			for _, c := range withElse(n.branches) {
				for s := range tmplShapes(c.body, limit) {
					next[s] = true
				}
			}
		case n.loopVar != "":
			body := tmplShapes(n.body, limit)
			next = map[tmplShape]bool{{open: true}: true}
			for run, k := next, 0; k <= limit; k++ {
				run = tmplJoin(run, body)
				for s := range run {
					next[s] = true
				}
			}
		case n.print != "":
			next = map[tmplShape]bool{}
			for _, s := range n.shapes {
				next[s] = true
			}
		default:
			k := len(n.text) - len(strings.TrimRight(n.text, "\n"))
			next = map[tmplShape]bool{{chunks: 1, kind: 't', nl: k, open: k == len(n.text)}: true}
		}
		set = tmplJoin(set, next)
	}
	return set
}

func tmplJoin(a, b map[tmplShape]bool) map[tmplShape]bool {
	out := map[tmplShape]bool{}
	for x := range a {
		for y := range b {
			out[x.then(y)] = true
		}
	}
	return out
}

// tmplPad is how many line breaks to add after nodes so the file is the
// one Ansible writes: Ansible adds them until the output ends in want,
// when what it renders is text (_post_render_mutation), so every shape
// has to need as many. tails are the variables printed last where some
// are added, whose value then can't end in a line break.
func tmplPad(nodes []tmplNode, want int) (int, []string, bool) {
	pad := -1
	var tails []string
	for s := range tmplShapes(nodes, want) {
		p := max(0, want-s.nl)
		switch {
		case s.chunks == 0, s.chunks == 1 && s.kind == 'n':
			p = 0
		case s.chunks == 1 && s.kind == 'u', p > 0 && s.tail == "?":
			return 0, nil, false
		}
		if pad >= 0 && p != pad {
			return 0, nil, false
		}
		pad = p
		if p > 0 && s.tail != "" && !slices.Contains(tails, s.tail) {
			tails = append(tails, s.tail)
		}
	}
	slices.Sort(tails)
	return pad, tails, true
}

// withElse is an if's branches with an empty else when it has none.
func withElse(cases []tmplCase) []tmplCase {
	out := append([]tmplCase{}, cases...)
	if out[len(out)-1].cond != "" {
		out = append(out, tmplCase{})
	}
	return out
}

// tmplEnd adds the line breaks Ansible adds back to nodes: after them all
// when every shape needs as many, and otherwise, where nodes end in an if
// and line breaks, at the end of each of its branches.
func tmplEnd(nodes []tmplNode, want int) ([]tmplNode, []string, bool) {
	if pad, tails, ok := tmplPad(nodes, want); ok {
		return append(nodes, tmplNode{text: strings.Repeat("\n", pad)}), tails, true
	}
	i := len(nodes) - 1
	for i >= 0 && nodes[i].branches == nil && nodes[i].loopVar == "" && nodes[i].print == "" && strings.Trim(nodes[i].text, "\n") == "" {
		i--
	}
	if i < 0 || nodes[i].branches == nil {
		return nil, nil, false
	}
	cases := withElse(nodes[i].branches)
	var tails []string
	for j, c := range cases {
		path := append(append(append([]tmplNode{}, nodes[:i]...), tmplNode{branches: []tmplCase{{body: c.body}}}), nodes[i+1:]...)
		pad, more, ok := tmplPad(path, want)
		if !ok {
			return nil, nil, false
		}
		for _, n := range more {
			if !slices.Contains(tails, n) {
				tails = append(tails, n)
			}
		}
		cases[j].body = append(append([]tmplNode{}, c.body...), tmplNode{text: strings.Repeat("\n", pad)})
	}
	if last := cases[len(cases)-1]; last.cond == "" && len(last.body) == 1 && last.body[0].text == "" {
		cases = cases[:len(cases)-1] // an else that adds nothing
	}
	out := append([]tmplNode{}, nodes...)
	out[i].branches = cases
	slices.Sort(tails)
	return out, tails, true
}

// tmplWriter writes nodes in templatefile syntax. A directive that text
// without leading whitespace follows ends its line with ~}, which drops
// just that line break, so the template keeps Jinja's lines.
type tmplWriter struct {
	out       []byte
	directive bool // the last thing written is a %{ }
}

func (w *tmplWriter) write(nodes []tmplNode) {
	for _, n := range nodes {
		switch {
		case n.branches != nil:
			for i, c := range n.branches {
				switch {
				case i == 0:
					w.open("%{ if " + c.cond + " }")
				case c.cond == "":
					w.open("%{ else }")
				default:
					// HCL has no elif: the rest nests in the else.
					w.open("%{ else }")
					w.open("%{ if " + c.cond + " }")
				}
				w.write(c.body)
			}
			for _, c := range n.branches {
				if c.cond != "" {
					w.open("%{ endif }")
				}
			}
		case n.loopVar != "":
			w.open("%{ for " + n.loopVar + " in " + n.list + " }")
			w.write(n.body)
			w.open("%{ endfor }")
		case n.print != "":
			w.open("${" + n.print + "}")
		default:
			w.text(n.text)
		}
	}
}

func (w *tmplWriter) text(s string) {
	if s == "" {
		return
	}
	if r, _ := utf8.DecodeRuneInString(s); w.directive && !pySpace(r) {
		w.newline()
	}
	w.out = append(w.out, strings.NewReplacer("${", "$${", "%{", "%%{").Replace(s)...)
	w.directive = false
}

// newline ends the directive just written with ~} and a line break.
func (w *tmplWriter) newline() {
	w.out = append(w.out[:len(w.out)-1], "~}\n"...)
	w.directive = false
}

// open writes a ${ or %{ sequence. Text that ends in the same $ or %
// would make it $${ or %%{, which HCL reads as an escape, so those are
// written as an interpolation of their own.
func (w *tmplWriter) open(seq string) {
	if w.directive {
		w.newline()
	}
	run := len(w.out) - len(strings.TrimRight(string(w.out), seq[:1]))
	if run > 0 {
		w.out = append(w.out[:len(w.out)-run], `${"`+strings.Repeat(seq[:1], run)+`"}`...)
	}
	w.out = append(w.out, seq...)
	w.directive = seq[0] == '%'
}
