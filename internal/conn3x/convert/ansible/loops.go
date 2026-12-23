// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"
	"gopkg.in/yaml.v3"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
)

// A task with a literal loop of plain values becomes a step with for_each
// over the same values, and {{ item }} becomes item.value. Anything else
// about loops stays for a person.

// itemMark stands in for {{ item }} while a module builds its attributes.
const itemMark = "\x00item.value\x00"

// refMark stands in for an HCL expression, such as var.port, the same way.
func refMark(expr string) string { return "\x00" + expr + "\x00" }

var marks = regexp.MustCompile("\x00([^\x00]*)\x00")

// readableReason displays references in diagnostic text without leaking the
// converter's internal markers into summaries or TODO comments.
func readableReason(reason string) string {
	// A reason that quotes more than this, as one carrying a long chain of
	// values does, isn't read through: what it quotes could be anything.
	if len(reason) > maxReason {
		return "stays for review: the reason quotes more than the converter shows; see the playbook"
	}
	reason = redactedText(reason)
	reason = marks.ReplaceAllStringFunc(reason, func(mark string) string {
		return "${" + mark[1:len(mark)-1] + "}"
	})
	// Any NUL left is unpaired and has no reference to show.
	return strings.ReplaceAll(reason, "\x00", "")
}

// maxReason is the longest reason readableReason quotes.
const maxReason = 4096

// fillMarks puts with in place of each mark, so a module's own checks can
// run on the text around a variable without failing on the variable.
func fillMarks(s, with string) string {
	return marks.ReplaceAllString(s, with)
}

// quotedMarks is the text of err, from checking values filled in place of
// marks, with the filled value it names put back as the value it was filled
// from, marks readable. Each of filled is a label, as the error starts with
// it, a filled value and its own. Only the value right after the label is
// put back, so a literal argument that equals another's fill keeps its text.
// shortcut: a literal "\x00" typed in the value reads as a mark here too;
// input can't hold a NUL, and such a value fails the check either way.
func quotedMarks(err error, filled ...[3]string) string {
	s := err.Error()
	for _, f := range filled {
		if at := f[0] + " " + strconv.Quote(f[1]); f[1] != f[2] && strings.HasPrefix(s, at) {
			s = f[0] + " " + strconv.Quote(f[2]) + s[len(at):]
			break
		}
	}
	return readableReason(strings.ReplaceAll(s, `\x00`, "\x00"))
}

// literalLoop reads loop: [a, b, ...]. It returns the reason when the loop
// isn't a list of values written in the playbook that are sure to differ:
// for_each keys a step by them, and Ansible runs an item twice. Items with
// Jinja in them differ when there's one, or by distinctTemplates.
func literalLoop(n *yaml.Node) ([]string, string) {
	if n.Kind != yaml.SequenceNode {
		return nil, "uses a loop over a variable, which the converter can't translate yet; list the items in the playbook or write for_each by hand"
	}
	items := []string{}
	seen := map[string]bool{}
	for _, e := range n.Content {
		if e.Kind != yaml.ScalarNode {
			return nil, "loops over items with fields such as item.name, which the converter can't translate yet; use a map in for_each by hand"
		}
		if seen[e.Value] {
			return nil, notDistinct
		}
		seen[e.Value] = true
		items = append(items, e.Value)
	}
	if len(items) > 1 && slices.ContainsFunc(items, templated) && !distinctTemplates(items) {
		return nil, notDistinct
	}
	return items, ""
}

const notDistinct = "loops over items the converter can't prove are distinct plain values"

func templated(v string) bool { return strings.Contains(v, "{{") }

// distinctTemplates reports whether items, each printable ASCII text and
// {{ name }} references, are sure to render differently: every one reads
// the same names as often, so the values add the same to each, and the
// text around them is a different length in each. Lengths of NFD forms add
// up, and ASCII is its own NFD, so Conn3x's NFC can't make two equal.
func distinctTemplates(items []string) bool {
	var names string
	lengths := map[int]bool{}
	for i, it := range items {
		var refs []string
		for _, m := range jinja.FindAllStringSubmatch(it, -1) {
			refs = append(refs, m[1])
		}
		slices.Sort(refs)
		text := jinja.ReplaceAllString(it, "")
		if strings.Contains(text, "{{") || strings.Contains(text, "{%") || strings.Contains(text, "{#") ||
			strings.ContainsFunc(text, func(r rune) bool { return r < ' ' || r > '~' }) {
			return false
		}
		if i == 0 {
			names = strings.Join(refs, " ")
		}
		if strings.Join(refs, " ") != names || lengths[len(text)] {
			return false
		}
		lengths[len(text)] = true
	}
	return true
}

// itemText is args with each {{ item }} written as item's own text, which
// Ansible renders before the task sees it.
func itemText(args map[string]*yaml.Node, item string) map[string]*yaml.Node {
	var fill func(n *yaml.Node) *yaml.Node
	fill = func(n *yaml.Node) *yaml.Node {
		c := *n
		if n.Kind == yaml.ScalarNode {
			c.Value = jinja.ReplaceAllStringFunc(n.Value, func(m string) string {
				if jinja.FindStringSubmatch(m)[1] == "item" {
					return item
				}
				return m
			})
			return &c
		}
		c.Content = make([]*yaml.Node, len(n.Content))
		for i, e := range n.Content {
			c.Content[i] = fill(e)
		}
		return &c
	}
	out := map[string]*yaml.Node{}
	for k, v := range args {
		out[k] = fill(v)
	}
	return out
}

// mapLoop reads loop: [{name: a, port: "80"}, ...], a list of maps
// written in the task. A value is plain, as plainValue reads it, or text
// with Jinja in it, which each item's own check proves. ok is false for
// any other loop.
func mapLoop(n *yaml.Node) ([]map[string]string, bool) {
	if n == nil || n.Kind != yaml.SequenceNode || len(n.Content) == 0 || n.Content[0].Kind != yaml.MappingNode {
		return nil, false
	}
	var items []map[string]string
	for _, e := range n.Content {
		if e.Kind != yaml.MappingNode {
			return nil, false
		}
		item := map[string]string{}
		for _, kv := range pairs(e) {
			v, _, why := plainValue(kv[1])
			if why == "a Jinja expression" {
				v, why = kv[1].Value, ""
			}
			if why != "" || !identifier.MatchString(kv[0].Value) {
				return nil, false
			}
			item[kv[0].Value] = v
		}
		items = append(items, item)
	}
	return items, true
}

// markRefs is an item's value with each {{ name }} as the mark the steps
// use for it: a play variable's value, or r.ref(name) for a role default.
func markRefs(v string, vars map[string]string, r *role) string {
	return jinja.ReplaceAllStringFunc(v, func(m string) string {
		name := jinja.FindStringSubmatch(m)[1]
		if val, ok := vars[name]; ok {
			return val
		}
		return refMark(r.ref(name))
	})
}

// withItem is args with each {{ item.field }} in its text replaced by
// that field of it, or the field's default. why says which field it lacks.
func withItem(args map[string]*yaml.Node, it map[string]string) (out map[string]*yaml.Node, why string) {
	var fill func(n *yaml.Node) *yaml.Node
	fill = func(n *yaml.Node) *yaml.Node {
		c := *n
		if n.Kind == yaml.ScalarNode {
			c.Value = itemField.ReplaceAllStringFunc(n.Value, func(m string) string {
				sub := itemField.FindStringSubmatch(m)
				if v, ok := it[sub[1]]; ok {
					return v
				}
				if d, ok := itemDefault(sub); ok && d != omitted {
					return d
				} else if ok {
					why = "doesn't have " + sub[1] + ", which default(omit) leaves out, and the converter checks only items that have it"
					return m
				}
				why = "doesn't have " + sub[1]
				return m
			})
			return &c
		}
		c.Content = make([]*yaml.Node, len(n.Content))
		for i, e := range n.Content {
			c.Content[i] = fill(e)
		}
		return &c
	}
	out = map[string]*yaml.Node{}
	for k, v := range args {
		out[k] = fill(v)
	}
	return out, why
}

// mapLoopKey is the field a written loop over maps is keyed by: name if
// the steps need it and it's written out in every item, else the first
// such field in order. why says why there's none, or two items share it.
func mapLoopKey(items []map[string]string, fields map[string]*string) (key, why string) {
	plain := map[string]*string{}
	for f, d := range fields {
		if d != nil || !slices.ContainsFunc(items, func(it map[string]string) bool { return strings.Contains(it[f], "{{") }) {
			plain[f] = d
		}
	}
	if key = loopKey(plain); key == "" {
		return "", "loops over maps, but no field every item has is written out in each, so there's nothing to tell the steps apart by"
	}
	seen := map[string]bool{}
	for _, it := range items {
		if seen[it[key]] {
			return "", fmt.Sprintf("loops over maps with %s %q twice, and a step runs once per %s; write the task once per item", key, it[key], key)
		}
		seen[it[key]] = true
	}
	return key, ""
}

// mapLoopObject is a written loop over maps as for_each: each item by its
// key field, with the fields the steps read, a missing one at its default.
// Plain values are written as they are; any with Jinja make it an HCL
// expression, each {{ name }} a reference.
func mapLoopObject(items []map[string]string, fields map[string]*string, key string, vars map[string]string, r *role) (cty.Value, string) {
	byKey := map[string]cty.Value{}
	var raw []string
	templated := false
	for _, it := range items {
		obj := map[string]cty.Value{}
		var parts []string
		for _, f := range slices.Sorted(maps.Keys(fields)) {
			v, ok := it[f]
			if !ok {
				v = *fields[f]
			}
			obj[f] = cty.StringVal(v)
			m := markRefs(v, vars, r)
			templated = templated || m != v
			parts = append(parts, f+" = "+markTemplate(m))
		}
		byKey[it[key]] = cty.ObjectVal(obj)
		raw = append(raw, fmt.Sprintf("  \"%s\" = { %s }", quoted(it[key]), strings.Join(parts, ", ")))
	}
	if templated {
		return cty.NilVal, "{\n" + strings.Join(raw, "\n") + "\n}"
	}
	return cty.ObjectVal(byKey), ""
}

// loopSteps checks a looping task's steps use item.
func loopSteps(used bool) string {
	if !used {
		return "loops but doesn't use item, so each pass would do the same thing"
	}
	return ""
}

// resolveMarks turns marks in the steps' attributes into HCL references.
// A mark anywhere but a plain string attribute stops the task.
func resolveMarks(steps []step) string {
	refused := func(v, key, how string) string {
		what := "a role default"
		if strings.Contains(v, "item.value") { // a mark, raw or as GoString shows it
			what = "item"
		}
		return "uses " + what + " " + how + " " + key + ", which the converter can't translate yet"
	}
	for _, s := range steps {
		for _, b := range s.blocks {
			for _, a := range b.attrs {
				if v := a.val.GoString(); strings.Contains(v, `\x00`) {
					return refused(v, b.name+"."+a.key, "inside")
				}
			}
		}
		for i, a := range s.attrs {
			if a.raw != "" || a.val.IsNull() {
				if strings.Contains(a.raw, "\x00") {
					return refused(a.raw, a.key, "in")
				}
				continue
			}
			// A list holding facts, and no other marks, is written item by item.
			if a.val.Type().Equals(cty.List(cty.String)) {
				var items []string
				all := ""
				for _, e := range a.val.AsValueSlice() {
					items = append(items, markTemplate(e.AsString()))
					all += e.AsString()
				}
				if strings.Contains(all, "\x00") && !strings.Contains(factWord(all), "\x00") {
					s.attrs[i] = attr{key: a.key, raw: "[" + strings.Join(items, ", ") + "]"}
					continue
				}
			}
			if !a.val.Type().Equals(cty.String) {
				if v := a.val.GoString(); strings.Contains(v, `\x00`) {
					return refused(v, a.key, "inside")
				}
				continue
			}
			if v := a.val.AsString(); strings.Contains(v, "\x00") {
				s.attrs[i] = attr{key: a.key, raw: markTemplate(v)}
			}
		}
	}
	return ""
}

// markTemplate writes a string holding marks as HCL: the expression alone,
// or a quoted template with ${expr} in it.
func markTemplate(v string) string {
	if m := marks.FindStringSubmatch(v); m != nil && m[0] == v {
		return m[1]
	}
	var b strings.Builder
	b.WriteString(`"`)
	last := 0
	for _, m := range marks.FindAllStringSubmatchIndex(v, -1) {
		b.WriteString(quoted(v[last:m[0]]))
		guard(&b)
		b.WriteString("${" + v[m[2]:m[3]] + "}")
		last = m[1]
	}
	b.WriteString(quoted(v[last:]) + `"`)
	return b.String()
}

// guard writes the $ and % that b ends in, which are text, as an
// interpolation of their own when b ends in $, so a ${ written next can't
// join them into HCL's $${ escape. It's the Jinja writer's guard.
func guard(b *strings.Builder) {
	s := b.String()
	if run := s[len(strings.TrimRight(s, "$%")):]; strings.HasSuffix(s, "$") {
		b.Reset()
		b.WriteString(s[:len(s)-len(run)] + `${"` + run + `"}`)
	}
}

// hclString is s as an HCL quoted string. Go's %q escapes for Go: it leaves
// ${ and %{ live, so a role's text would run as an expression in the
// circuit, and it writes escapes HCL doesn't have, such as \a and \x00.
func hclString(s string) string {
	return `"` + quoted(s) + `"`
}

// quoted escapes s for the inside of an HCL string.
func quoted(s string) string {
	q := string(hclwrite.TokensForValue(cty.StringVal(s)).Bytes())
	return q[1 : len(q)-1]
}

// sameForItem reports whether steps built with item as a mark are, with
// value in its place, the steps the module built for value itself.
func sameForItem(marked, got []step, value string) bool {
	return sameWith(marked, got, strings.NewReplacer(itemMark, value))
}

// sameWith reports whether steps built with marks are, with put's values
// in their place, the steps the module built for those values.
func sameWith(marked, got []step, repl *strings.Replacer) bool {
	put := func(v cty.Value) cty.Value {
		out, err := cty.Transform(v, func(_ cty.Path, v cty.Value) (cty.Value, error) {
			if v.IsKnown() && !v.IsNull() && v.Type() == cty.String {
				return cty.StringVal(repl.Replace(v.AsString())), nil
			}
			return v, nil
		})
		if err != nil {
			return cty.NilVal
		}
		return out
	}
	same := func(a, b []attr) bool {
		if len(a) != len(b) {
			return false
		}
		for i := range a {
			if a[i].key != b[i].key || a[i].raw != b[i].raw || a[i].val.IsNull() != b[i].val.IsNull() {
				return false
			}
			if !a[i].val.IsNull() && !put(a[i].val).RawEquals(b[i].val) {
				return false
			}
		}
		return true
	}
	if len(marked) != len(got) {
		return false
	}
	for i := range marked {
		m, g := marked[i], got[i]
		if m.module != g.module || !same(m.attrs, g.attrs) || len(m.blocks) != len(g.blocks) {
			return false
		}
		for j := range m.blocks {
			if m.blocks[j].name != g.blocks[j].name || !same(m.blocks[j].attrs, g.blocks[j].attrs) {
				return false
			}
		}
	}
	return true
}

// defaultedRef matches {{ name | default([]) }}.
var defaultedRef = regexp.MustCompile(`^\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\|\s*default\(\s*\[\s*\]\s*\)\s*\}\}$`)

// loopList is the role list a loop or with_items runs over, or "". A
// default([]) on a list from defaults/ changes nothing: the role always
// defines it. with_items flattens one level, which a list of plain values,
// or of maps, doesn't have.
func (r *role) loopList(v string) string {
	if m := bareRef.FindStringSubmatch(v); m != nil && (r.lists[m[1]] != nil || r.maps[m[1]] != nil || r.listDefaults[m[1]].src != "") {
		return m[1]
	}
	if m := defaultedRef.FindStringSubmatch(v); m != nil && (r.lists[m[1]] != nil || r.maps[m[1]] != nil) {
		return m[1]
	}
	return ""
}

var (
	loopRoot   = regexp.MustCompile(`^\{\{\s*([A-Za-z_][A-Za-z0-9_]*)(.*?)\s*\}\}$`)
	loopFilter = regexp.MustCompile(`\|\s*([A-Za-z_][A-Za-z0-9_.]*(?:\([^)]*\))?)`)
	// The play's inventory, which only Ansible's run has.
	inventoryVars = map[string]bool{"groups": true, "hostvars": true, "play_hosts": true, "ansible_play_hosts": true, "ansible_play_hosts_all": true, "ansible_play_batch": true, "inventory_hostname": true}
)

// loopWhy is why a task's loop, other than one over a written list or a
// role list, stays for review. k is loop or the with_ keyword. "" for a
// loop over a variable leaves the reason to literalLoop.
func (c *converter) loopWhy(k string, t map[string]*yaml.Node, node *yaml.Node) string {
	mod, _ := moduleOf(t)
	switch k {
	case "loop", "with_items":
		if why := c.loopOverWhy(scalar(t[k])); why != "" || k == "loop" {
			return why
		}
		_, why := literalLoop(t[k])
		return why
	case "with_subelements":
		terms := seq(t[k])
		if len(terms) >= 2 {
			if why := c.loopOverWhy(scalar(terms[0])); strings.Contains(why, "registers") {
				return why
			}
			return fmt.Sprintf("uses with_subelements, which pairs each item with each entry of its %s, and the converter loops over one list", scalar(terms[1]))
		}
	case "with_dict":
		if mod == "set_fact" && t[k].Kind == yaml.MappingNode {
			var keys []string
			for _, kv := range pairs(t[k]) {
				keys = append(keys, kv[0].Value)
			}
			if c.role != nil && !c.readElsewhere(keys, node) {
				return fmt.Sprintf("sets %s, named by item.key, which nothing in the role reads: they're for a role later in the play, and a circuit doesn't hand facts to another. Set the values where you call the circuit that reads them", someOf(keys))
			}
			return "sets facts named by item.key, and the converter reads a fact's name only where it's written in the task"
		}
		return "uses with_dict, whose items are item.key and item.value, and the converter's loops are over lists"
	case "with_first_found":
		if mod != "include_vars" {
			return "uses with_first_found on a " + mod + " task; the converter follows it only on include_vars"
		}
		for _, f := range firstFoundNames(t[k]) {
			for _, m := range jinjaExpr.FindAllStringSubmatch(f, -1) {
				if _, ok := nameTemplate(m[0]); !ok {
					return fmt.Sprintf("loads the first vars file it finds of names built from %s, which isn't a host fact, so which file a host loads isn't known when the circuit is written", m[1])
				}
			}
		}
		return "picks a vars file with with_first_found that the converter couldn't match to every host it configures"
	case "with_fileglob":
		if mod != "include_vars" {
			return "uses with_fileglob on a " + mod + " task; the converter follows it only on include_vars over the role's vars/"
		}
		if _, why := c.globTemplates(t[k]); why != "" {
			return why
		}
		return "loads vars files with with_fileglob that the converter couldn't match to every host it configures"
	}
	return fmt.Sprintf("uses %s, Ansible's %s lookup, which the converter doesn't translate", k, strings.TrimPrefix(k, "with_"))
}

// loopOverWhy says why a loop over the expression v can't become for_each,
// or "" when the converter has nothing more to say than literalLoop.
func (c *converter) loopOverWhy(v string) string {
	m := loopRoot.FindStringSubmatch(v)
	if m == nil {
		return ""
	}
	x, rest := m[1], m[2]
	what := strings.TrimSpace(v[2 : len(v)-2])
	switch {
	case c.registeredAt[x] != "":
		return fmt.Sprintf("loops over %s, which %s registers on the host as the play runs, and the converter doesn't read a register as a loop's items", what, c.registeredAt[x])
	case inventoryVars[x]:
		return fmt.Sprintf("loops over %s, the play's inventory, which the converter doesn't read as a loop's items", what)
	}
	if fs := loopFilter.FindAllStringSubmatch(rest, -1); len(fs) > 0 {
		var names []string
		for _, f := range fs {
			names = append(names, f[1])
		}
		return fmt.Sprintf("loops over %s through %s, which the converter doesn't write as for_each", x, joinAnd(names))
	}
	if strings.TrimSpace(rest) != "" || c.role == nil {
		return ""
	}
	if why := c.role.defaultWhy[x]; why != "" {
		// Not its items' text, which can hold a secret (#2220 rescan 22).
		if jinjaItem(c.role.defaultNodes[x]) != "" {
			return fmt.Sprintf("loops over %s, a role default whose items are maps with Jinja in them, and the converter builds a default from others only as text or a list of text", x)
		}
		return fmt.Sprintf("loops over %s, a role default that %s", x, why)
	}
	if files := c.role.varFiles[x]; len(files) > 0 {
		return fmt.Sprintf("loops over %s, a list from %s, and the converter loops over a list from vars/ only when its items are plain values and a set_fact defaults a variable to it", x, someOf(files))
	}
	return ""
}

// someOf is names, or the first and how many more.
func someOf(names []string) string {
	if len(names) > 3 {
		return fmt.Sprintf("%s and %d more", names[0], len(names)-1)
	}
	return joinAnd(names)
}

// jinjaItem is the first value with Jinja in it in a list of maps, or "".
func jinjaItem(n *yaml.Node) string {
	for _, e := range seq(n) {
		for _, kv := range pairs(e) {
			if kv[1].Kind == yaml.ScalarNode && strings.Contains(kv[1].Value, "{{") {
				return kv[1].Value
			}
		}
	}
	return ""
}

// readElsewhere reports whether any of names appears in the role's files
// outside the task node.
func (c *converter) readElsewhere(names []string, node *yaml.Node) bool {
	var all strings.Builder
	for _, f := range c.roleFiles() {
		all.WriteString(f.text + "\n")
	}
	own := nodeText(node)
	for _, x := range names {
		word := regexp.MustCompile(`\b` + regexp.QuoteMeta(x) + `\b`)
		if len(word.FindAllStringIndex(all.String(), -1)) > len(word.FindAllStringIndex(own, -1)) {
			return true
		}
	}
	return false
}

// redactedText is text a reason, a note or the summary quotes from a task,
// with what could be a secret left out, as the body leaves it out (#2220
// rescan 43): every literal inside a Jinja expression, as default('x') or
// a lookup's token='x' has; a URL's user information; and every value
// hideSecretArgs hides, as --password=x has.
func redactedText(s string) string {
	// Plays that alias one task give the same text again and again.
	redactMu.Lock()
	r, ok := redactMemo[s]
	redactMu.Unlock()
	if ok {
		return r
	}
	r = redactedTextOnce(s)
	redactMu.Lock()
	if len(redactMemo) > 1<<14 || len(s) > 4096 {
		redactMemo = map[string]string{}
	}
	if len(s) <= 4096 {
		redactMemo[s] = r
	}
	redactMu.Unlock()
	return r
}

var (
	redactMu   sync.Mutex
	redactMemo = map[string]string{}
)

// redactedTextOnce is redactedText, worked out.
func redactedTextOnce(s string) string {
	s = jinjaReplace(s, func(span string) string {
		return jinjaLiteral.ReplaceAllString(span, "'…'")
	})
	s = urlUserinfo.ReplaceAllString(s, "${1}…@")
	s = cmdSecret.ReplaceAllStringFunc(s, func(m string) string {
		return m[:strings.IndexFunc(m, func(r rune) bool { return r != ' ' && r != '\t' })] + "(secret left out)"
	})
	s = hideSecretArgs(s)
	// The rest of textGate's predicates, word by word: user:password@host
	// and a word that looks like a secret, as a token does, become …
	// (#2220 rescan 47).
	words := wordRe.ReplaceAllStringFunc(s, func(w string) string {
		if urlSecret(w) || convert.LooksSecret(w) {
			return "…"
		}
		return w
	})
	// What the gate trips on as a whole, quoted, split as a shell splits
	// it, or across words, as Bearer x or password = x, that no word
	// shows alone: the whole text goes (#2220 rescan 48).
	if proseCheck(words) || spacedSecretIn(words) {
		return "…"
	}
	return words
}

// redactedWords is redactedText's word by word pass alone, for the
// converter's own prose that quotes a name, as an inventory error does,
// where its flags, as -vault-password-file, would read as a secret's.
func redactedWords(s string) string {
	s = urlUserinfo.ReplaceAllString(s, "${1}…@")
	return wordRe.ReplaceAllStringFunc(s, func(w string) string {
		if urlSecret(w) || convert.LooksSecret(w) {
			return "…"
		}
		return w
	})
}

// spacedSecretIn reports whether s holds spacedSecret with a value that
// isn't a bool or one of the words a module's options take, as
// update_password: on_create.
func spacedSecretIn(s string) bool {
	for _, m := range spacedSecret.FindAllStringSubmatch(s, -1) {
		switch strings.ToLower(strings.Trim(m[1]+m[2], `'".,;`)) {
		case "true", "false", "yes", "no", "on_create", "always", "null", "none", "":
		default:
			return true
		}
	}
	return false
}

// proseCheck is textGate's check on prose, a reason or a note: without
// the shell's split, which an apostrophe, as in can't, would join into
// one word.
func proseCheck(s string) bool {
	for _, t := range []string{s, jinjaOneWord(s), unquoted.Replace(s)} {
		if urlSecret(t) || hideSecretArgs(t) != t || cmdSecret.MatchString(t) {
			return true
		}
	}
	return false
}

// spacedSecret is a secret written across words, as convert.LooksSecret
// reads it in a value but a word can't show alone: Bearer x, Basic x, or
// password = x, but for a bool or a word such as on_create.
var spacedSecret = regexp.MustCompile(`(?i)\b(?:bearer|basic)\s+([A-Za-z0-9._~+/=-]{8,})|\b[a-z_]*(?:password|passwd|secret|token)\s*[:=]\s*['"]?([^\s'"]{4,})`)

var wordRe = regexp.MustCompile(`[^\s'"(),;]+`)

var (
	jinjaLiteral = regexp.MustCompile(`(?s)'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"`) // (?s): a backslash before a line break (rescan 59)
	// urlUserinfo is a URL's user information, scheme:// or a CIFS //, up
	// to its @, with any spaces a reference to it written in a step has: a
	// password there is a secret wherever it's written.
	// A line break or a tab in it counts too, as urlsplit drops them
	// (#2220 rescan 44).
	urlUserinfo = regexp.MustCompile(`(//)[^/@]+@`)
)
