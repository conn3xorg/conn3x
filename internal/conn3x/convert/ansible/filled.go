// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"gopkg.in/yaml.v3"
)

// filledMark is a key of the union a conversion withholds where a value
// filled in anywhere in the tree trips the gate: a review echo then
// leaves out the arguments of every task with Jinja (#2220 rescan 49).
const filledMark = "\x00filled"

// jinjaSpans gives where each Jinja span in s starts and ends: {{ … }},
// {% … %} or {# … #}, read past quoted strings and nested brackets, as
// Jinja's lexer reads {{ {'a': {'b': x}} }} as one. A span with no end
// runs to the end of s.
func jinjaSpans(s string) [][2]int {
	var out [][2]int
	for i := 0; i+1 < len(s); {
		if s[i] != '{' || !strings.ContainsRune("{%#", rune(s[i+1])) {
			i++
			continue
		}
		open, end, depth := s[i+1], len(s), 0
		var quote byte
		for j := i + 2; j < len(s); j++ {
			c := s[j]
			switch {
			case open == '#':
				if c == '#' && j+1 < len(s) && s[j+1] == '}' {
					end = j + 2
				}
			case quote != 0:
				switch c {
				case '\\':
					j++
				case quote:
					quote = 0
				}
			case c == '\'' || c == '"':
				quote = c
			case c == '{' || c == '(' || c == '[':
				depth++
			case depth > 0 && (c == '}' || c == ')' || c == ']'):
				depth--
			case j+1 < len(s) && s[j+1] == '}' && (open == '{' && c == '}' || open == '%' && c == '%'):
				end = j + 2
			}
			if end != len(s) {
				break
			}
		}
		out = append(out, [2]int{i, end})
		i = end
	}
	return out
}

// jinjaReplace is s with each Jinja span replaced by what f gives for it.
func jinjaReplace(s string, f func(span string) string) string {
	spans := jinjaSpans(s)
	if len(spans) == 0 {
		return s
	}
	var b strings.Builder
	last := 0
	for _, sp := range spans {
		b.WriteString(s[last:sp[0]])
		b.WriteString(f(s[sp[0]:sp[1]]))
		last = sp[1]
	}
	b.WriteString(s[last:])
	return b.String()
}

// jinjaOneWord is s with each Jinja span one word, with no space, slash or
// quote, so its shape can't hide what's around it.
func jinjaOneWord(s string) string {
	return jinjaReplace(s, func(string) string { return "J1nja" })
}

// jinjaLiteralWord is s with each Jinja span that is only a string
// literal, as {{ ':' }}, the literal it gives, and each other span one
// word.
func jinjaLiteralWord(s string) string {
	return jinjaReplace(s, func(span string) string {
		if m := literalSpan.FindStringSubmatch(span); m != nil {
			return m[1] + m[2]
		}
		return "J1nja"
	})
}

var (
	freeKV      = regexp.MustCompile(`(?:^|\s)([A-Za-z_][A-Za-z0-9_]*)=(?:"([^"]*)"|'([^']*)'|(\S+))`)
	literalSpan = regexp.MustCompile(`^\{\{-?\s*(?:'([^'\\]*)'|"([^"\\]*)")\s*-?\}\}$`)
	rawBlock    = regexp.MustCompile(`\{%-?\s*raw\b`)
	// spanJoins is an operator or a filter that puts text beside a value
	// inside one span, as cred ~ '@h' or '%s@h' | format(cred) do.
	spanJoins = regexp.MustCompile(`~|\+|%|(?:\|\s*|\.)(?:format|join|regex_replace|replace)\b`)
	// fillPlain is a value a fill can't tell from the word J1nja the gate
	// already reads a span as: three or more letters, digits, _ and the
	// marks a path, a version or a host name has, not starting a flag,
	// with no // and nothing a flag's or a secret's name holds.
	fillPlain  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.,+/-]{2,}$`)
	secretWord = regexp.MustCompile(`(?i)pass|pw|token|secret|key|auth|user|login|cred|bearer|basic`)
)

// The work filledAnywhere may do, one budget a conversion: past any of
// these it trips, so every value is withheld, rather than run long.
const (
	maxFillBytes  = 64 << 20  // bytes of YAML parsed
	maxFillSteps  = 4_000_000 // nodes visited, aliases followed each time
	maxFillValues = 100_000   // values kept, all names
	maxNameValues = 8192      // values one name holds
	maxFillChecks = 60_000    // filled texts the gate reads
	maxFillText   = 4 << 20   // bytes of filled text built and read
	fillWindow    = 256       // bytes of a text's context each side of a filled span
	maxFillRounds = 16        // rounds of filling one var's value from another's
)

// fillScan is what filledAnywhere keeps of the tree: the values each name
// could hold and the Jinja texts to check, each with the loop of the
// task it's in, not the YAML.
type fillScan struct {
	sets      map[string]map[string]bool
	bound     map[string]bool // every name bound, a plain value's too
	unplain   map[string]bool // a name with a value not a plain word
	kinds     map[string]int  // what each value is, read once
	tasks     map[*yaml.Node]bool
	plain     map[string][]string // plain values, by name
	plainSeen map[string]bool
	texts     []scopedText
	looped    []loopedBind
	values    int
	inventory bool // a YAML inventory in the tree
	joined    bool // texts are a command module's, whose lines are one command
	*fillBudget
}

// fillBudget is the work a fill has done: one a tree's scan, one every
// gate in front of a step shares, the conversion through.
type fillBudget struct {
	steps, checks int
	filled        int // bytes of filled text, maxFillText's
	over          bool
}

// loopedBind is a name a looped task binds, set_fact's or its vars', to
// a value that can read the loop's item.
func newFillScan() *fillScan {
	return &fillScan{sets: map[string]map[string]bool{}, bound: map[string]bool{}, unplain: map[string]bool{}, kinds: map[string]int{}, tasks: map[*yaml.Node]bool{}, plain: map[string][]string{}, plainSeen: map[string]bool{}, fillBudget: &fillBudget{}}
}

type loopedBind struct {
	name, value, loopVar string
	loop                 []string
}

type scopedText struct {
	text    string
	loopVar string
	loop    []string
	joined  bool
}

func (s *fillScan) add(k, v string) {
	s.bound[k] = true
	if v == "" || s.sets[k][v] {
		return
	}
	kind := s.kind(v)
	if kind&unplainValue != 0 {
		s.unplain[k] = true
	}
	if kind&fillValue == 0 {
		// Kept apart: filled in only after a word a secret's name holds.
		if s.plainSeen[k+"\x00"+v] {
			return
		}
		s.plainSeen[k+"\x00"+v] = true
		s.plain[k] = append(s.plain[k], v)
		if s.values++; s.values > maxFillValues || len(s.plain[k]) > maxNameValues {
			s.over = true
		}
		return
	}
	if s.sets[k] == nil {
		s.sets[k] = map[string]bool{}
	}
	s.sets[k][v] = true
	s.values++
	if s.values > maxFillValues || len(s.sets[k]) > maxNameValues {
		s.over = true
	}
}

// kind is what a value is, read once however often it's seen.
func (s *fillScan) kind(v string) int {
	kind, ok := s.kinds[v]
	if !ok {
		secret := secretWord.MatchString(v) || convert.LooksSecret(v)
		if shapeIn(v) || secret {
			kind |= unplainValue
		}
		if !fillPlain.MatchString(v) || strings.Contains(v, "//") || secret || jinjaIn(v) {
			kind |= fillValue
		}
		s.kinds[v] = kind
	}
	return kind
}

const (
	unplainValue = 1 << iota // could build a secret's shape beside text
	fillValue                // worth filling in: not a word J1nja reads as
)

// leaves calls f with every scalar under n, keys too, following aliases.
func (s *fillScan) leaves(n *yaml.Node, f func(string)) {
	stack := []*yaml.Node{n}
	for len(stack) > 0 && !s.over {
		n, stack = stack[len(stack)-1], stack[:len(stack)-1]
		if n == nil {
			continue
		}
		if s.steps++; s.steps > maxFillSteps {
			s.over = true
			return
		}
		switch n.Kind {
		case yaml.AliasNode:
			stack = append(stack, n.Alias)
		case yaml.ScalarNode:
			f(n.Value)
		default:
			stack = append(stack, n.Content...)
		}
	}
}

// bind adds every scalar under v as a value of name k.
func (s *fillScan) bind(k string, v *yaml.Node) {
	s.leaves(v, func(x string) { s.add(k, x) })
}

// bindMap binds each key of mapping m to its value's scalars.
func (s *fillScan) bindMap(m *yaml.Node) {
	m = deref(m)
	if m == nil || m.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		s.bind(m.Content[i].Value, m.Content[i+1])
	}
}

// bindFree binds each name=value of a free form.
func (s *fillScan) bindFree(v *yaml.Node) {
	if v = deref(v); v != nil && v.Kind == yaml.ScalarNode {
		for _, m := range freeKV.FindAllStringSubmatch(v.Value, -1) {
			s.add(m[1], m[2]+m[3]+m[4])
		}
	}
}

// textsIn records every Jinja scalar under n, with the loop it's in.
func (s *fillScan) textsIn(n *yaml.Node, loopVar string, loop []string) {
	s.leaves(n, func(x string) {
		if jinjaIn(x) {
			s.texts = append(s.texts, scopedText{x, loopVar, loop, s.joined})
		}
	})
}

// taskLike are the keys of a play, a block or a role entry that hold
// tasks, or roles, rather than a task's own values.
var taskLike = map[string]bool{"block": true, "rescue": true, "always": true, "tasks": true, "pre_tasks": true, "post_tasks": true, "handlers": true, "roles": true}

// bindsParams are modules whose arguments bind names: set_fact's and
// set_stats's are vars, an include's or a role call's are parameters.
var bindsParams = map[string]bool{"add_host": true, "set_fact": true, "set_stats": true, "include_role": true, "import_role": true, "include_tasks": true, "import_tasks": true, "include": true, "include_vars": true}

// doc reads one document: a mapping is vars data, whose keys are names;
// a list is plays or tasks, whose vars, set_fact, includes, role entries
// and loops bind names.
func (s *fillScan) doc(d *yaml.Node) {
	s.tasks = map[*yaml.Node]bool{} // so no node outlives its document
	if d.Kind == yaml.DocumentNode && len(d.Content) > 0 {
		d = d.Content[0]
	}
	switch d.Kind {
	case yaml.MappingNode:
		s.bindMap(d)
		m := mapping(d)
		// A role's meta dependencies are role entries, whose keys and
		// vars are the role's parameters.
		for _, e := range seq(deref(m["dependencies"])) {
			s.bindMap(e)
			s.bindMap(mapping(deref(e))["vars"])
		}
		// A YAML inventory, Ansible's when ansible.cfg or a -i names it,
		// is an inventory signal as -i is.
		for _, v := range m {
			if g := mapping(deref(v)); g["hosts"] != nil || g["children"] != nil {
				s.inventory = true
			}
		}
		s.textsIn(d, "", nil)
	case yaml.SequenceNode:
		for _, e := range d.Content {
			s.task(e)
		}
	default:
		s.textsIn(d, "", nil)
	}
}

// task reads a play, a block, a task or a role entry, and what it holds.
func (s *fillScan) task(n *yaml.Node) {
	if n = deref(n); n == nil || s.over || s.tasks[n] {
		return // an alias back to a task it's in reads nothing new
	}
	s.tasks[n] = true
	if s.steps++; s.steps > maxFillSteps {
		s.over = true
		return
	}
	if n.Kind != yaml.MappingNode {
		s.textsIn(n, "", nil)
		return
	}
	t := mapping(n)
	loopVar := firstOf(scalar(mapping(deref(t["loop_control"]))["loop_var"]), "item")
	var loop []string
	inLoop := map[string]bool{}
	for k, v := range t {
		if k == "loop" || strings.HasPrefix(k, "with_") {
			s.leaves(v, func(x string) {
				if !inLoop[x] {
					inLoop[x] = true
					loop = append(loop, x)
				}
			})
		}
	}
	// Names a looped task binds can read its item: each is filled with
	// the loop's items once every value is known.
	bindLooped := func(m *yaml.Node) {
		m = deref(m)
		if m == nil || m.Kind != yaml.MappingNode {
			return
		}
		s.bindMap(m)
		if len(loop) == 0 {
			return
		}
		for i := 0; i+1 < len(m.Content); i += 2 {
			k := m.Content[i].Value
			s.leaves(m.Content[i+1], func(x string) {
				if jinjaIn(x) {
					s.looped = append(s.looped, loopedBind{k, x, loopVar, loop})
				}
			})
		}
	}
	bindLooped(t["vars"])
	// A play's vars_prompt default.
	for _, e := range seq(deref(t["vars_prompt"])) {
		if m := mapping(deref(e)); m["default"] != nil {
			s.bind(scalar(m["name"]), m["default"])
		}
	}
	mod, args := taskModule(t)
	short := mod[strings.LastIndex(mod, ".")+1:]
	if bindsParams[short] {
		for k, v := range args {
			s.bind(k, v)
		}
		if short == "set_fact" || short == "set_stats" || short == "add_host" {
			am := &yaml.Node{Kind: yaml.MappingNode}
			for k, v := range args {
				am.Content = append(am.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: k}, v)
			}
			bindLooped(am)
		}
		// An include's apply: vars reach what it includes.
		bindLooped(mapping(deref(args["apply"]))["vars"])
		if k := moduleKey(t); k != "" {
			s.bindFree(t[k])
		}
		// A looped include's or role call's items reach what it runs.
		if short != "set_fact" && short != "set_stats" {
			for _, x := range loop {
				s.add(loopVar, x)
			}
		}
	}
	for k, v := range t {
		switch {
		case k == "roles":
			for _, e := range seq(deref(v)) {
				// A role entry's keys are the role's parameters.
				s.bindMap(e)
				s.bindMap(mapping(deref(e))["vars"])
				s.textsIn(e, "", nil)
			}
		case taskLike[k]:
			for _, e := range seq(deref(v)) {
				s.task(e)
			}
		default:
			s.joined = joinsLines[short]
			s.textsIn(v, loopVar, loop)
			s.joined = false
		}
	}
}

// known gives the values the scan found, each var's Jinja filled in from
// the others' until none grows; ok is false past the budget or
// maxFillRounds.
func (s *fillScan) known() (map[string][]string, bool) {
	flat := func() map[string][]string {
		out := make(map[string][]string, len(s.sets))
		for k, vs := range s.sets {
			for v := range vs {
				out[k] = append(out[k], v)
			}
		}
		return out
	}
	known := flat()
	// A looped task's bound values, with its items filled in.
	for _, lb := range s.looped {
		ok := s.fills(lb.value, known, lb.loopVar, lb.loop, 0, 1, func(f string) bool {
			s.add(lb.name, f)
			return true
		})
		if !ok || s.over {
			return nil, false
		}
	}
	s.looped = nil
	known = flat()
	// Every var's Jinja, each round, as a value one round fills in can
	// fill another's the next.
	for round, grew := 0, true; grew; round++ {
		if round == maxFillRounds || s.over {
			return nil, false
		}
		next := map[string][]string{}
		for k, vs := range known {
			for _, v := range vs {
				if !jinjaIn(v) {
					continue
				}
				ok := s.fills(v, known, "", nil, 0, 1, func(f string) bool {
					if !s.sets[k][f] && !s.plainSeen[k+"\x00"+f] {
						s.add(k, f)
						next[k] = append(next[k], f)
					}
					return true
				})
				if !ok || s.over {
					return nil, false
				}
			}
		}
		if grew = len(next) > 0; grew {
			known = flat()
		}
	}
	return known, true
}

// fills calls f with text with one Jinja span at a time filled in with
// each value any name it mentions could have, each other span its
// literal, if it's only one, or one word: so a loop item's field, item.0,
// a nested key or .get() each read every value the name could hold. A
// value that still has Jinja, as "admin:{{ p }}" or "{{ item }}@h", is
// tried as its one-word view and filled once more, with the loop of the
// task that reads it. depth is how deep in such values the text is: at 0
// a plain word, which fills nothing the one-word view doesn't, is
// skipped but after a word a secret's name holds; inside a value it's
// not. With window above 0, only that many bytes each side of the span
// are kept, and a span whose context and expression another had already
// is skipped; as cmdSecret reads a few commands' flags at any distance
// on a line, a span further than the window from one of those words on
// its line can't be read so. A span that puts text beside a known name's
// value, as cred ~ '@h', can't be filled either, nor a raw block: ok is
// false for those, when f returns false, and past the budget, every
// value and byte counted before it's used.
func (s *fillScan) fills(text string, known map[string][]string, loopVar string, loop []string, window, depth int, f func(string) bool) bool {
	spans := jinjaSpans(text)
	if len(spans) == 0 {
		return true
	}
	// The text with every span its literal or one word, and where each
	// span is in it.
	var b strings.Builder
	at := make([][2]int, len(spans))
	last := 0
	for j, o := range spans {
		b.WriteString(text[last:o[0]])
		at[j][0] = b.Len()
		if m := literalSpan.FindStringSubmatch(text[o[0]:o[1]]); m != nil {
			b.WriteString(m[1] + m[2])
		} else {
			b.WriteString("J1nja")
		}
		at[j][1] = b.Len()
		last = o[1]
	}
	b.WriteString(text[last:])
	rendered := b.String()
	if !s.charge(len(rendered)) {
		return false
	}
	contexts := map[string]bool{}
	var far [][]int // farReach's matches in rendered, read once, and an end mark
	for i, sp := range spans {
		span := text[sp[0]:sp[1]]
		if rawBlock.MatchString(span) {
			return false
		}
		pre, suf := rendered[:at[i][0]], rendered[at[i][1]:]
		if window > 0 {
			// Anywhere before the window, as a line can go on past a
			// backslash, or a command module's past a line break.
			if cut := len(pre) - window; cut > 0 {
				if far == nil {
					far = append(farReach.FindAllStringIndex(rendered, -1), []int{len(rendered) + 1, len(rendered) + 1})
				}
				if far[0][0] < cut {
					return false
				}
			}
			pre, suf = pre[max(0, len(pre)-window):], suf[:min(len(suf), window)]
		}
		if key := pre + "\x00" + span + "\x00" + suf; contexts[key] {
			continue
		} else {
			contexts[key] = true
		}
		ids := jinjaWord.FindAllString(span, -1)
		inner := strings.TrimRight(span[2:], "}%#")
		if spanJoins.MatchString(jinjaLiteral.ReplaceAllString(inner, "")) || mapFilter.MatchString(span) {
			for _, id := range ids {
				if (s.bound[id] || len(known[id]) > 0 || id == loopVar && len(loop) > 0) && s.shapes(span, ids) {
					return false
				}
			}
		}
		// A name read by a name, as lookup('vars', 'cr' ~ 'ed') or
		// vars[x], could be any.
		if dynamicName(span) {
			ids = append(ids, "\x00any")
		}
		// After a word a secret's name holds, as Bearer or password =, or
		// inside another value, a plain word is filled in too.
		plain := depth > 0 || secretWord.MatchString(pre[max(0, len(pre)-40):])
		seen := map[string]bool{}
		try := func(v string) bool {
			if s.steps++; s.steps > maxFillSteps {
				s.over = true
				return false
			}
			if seen[v] || !plain && s.kind(v)&fillValue == 0 {
				return true
			}
			seen[v] = true
			if jinjaIn(v) {
				// Its one-word and literal views, and, but past a depth,
				// filled once more with the reading task's loop.
				for _, w := range []string{jinjaOneWord(v), jinjaLiteralWord(v)} {
					if !s.charge(len(pre)+len(w)+len(suf)) || !f(pre+w+suf) {
						return false
					}
				}
				if depth < 2 && !s.fills(v, known, loopVar, loop, 0, depth+1, func(w string) bool {
					return s.charge(len(pre)+len(w)+len(suf)) && f(pre+w+suf)
				}) {
					return false
				}
				return !s.over
			}
			if !s.charge(len(pre) + len(v) + len(suf)) {
				return false
			}
			return f(pre + v + suf)
		}
		// Each value, one at a time, never gathered into a list: every
		// name's once for a name read by a name.
		each := func(vs []string) bool {
			for _, v := range vs {
				if !try(v) {
					return false
				}
			}
			return true
		}
		anyDone := false
		for _, id := range ids {
			ok := true
			switch id {
			case "\x00any":
				if anyDone {
					continue
				}
				anyDone = true
				for n, vs := range known {
					if ok = each(vs) && (!plain || each(s.plain[n])); !ok {
						break
					}
				}
			case loopVar:
				ok = each(known[id]) && each(loop)
			default:
				ok = each(known[id])
			}
			if ok && plain && id != "\x00any" {
				ok = each(s.plain[id])
			}
			if !ok || s.over {
				return false
			}
		}
	}
	return true
}

// together calls f with text with every span filled in at once, each
// with one value of the names it mentions, as lftp {{ cred }}{{ at }}h
// needs. ok is false when f returns false, past the budget, and past
// maxTogether ways, which it can't read all of.
func (s *fillScan) together(text string, known map[string][]string, loopVar string, loop []string, f func(string) bool) bool {
	spans := jinjaSpans(text)
	if len(spans) < 2 {
		return true
	}
	choices := make([][]string, len(spans))
	combos := 1
	for i, sp := range spans {
		span := text[sp[0]:sp[1]]
		if m := literalSpan.FindStringSubmatch(span); m != nil {
			choices[i] = []string{m[1] + m[2]}
			continue
		}
		// A statement or a comment writes no value of its own.
		if !strings.HasPrefix(span, "{{") {
			choices[i] = []string{""}
			continue
		}
		seen := map[string]bool{}
		for _, id := range jinjaWord.FindAllString(span, -1) {
			vs := known[id]
			if id == loopVar {
				vs = append(slices.Clip(vs), loop...)
			}
			for _, v := range vs {
				// A plain word fills nothing the one-word view doesn't.
				if !seen[v] && s.kind(v)&fillValue != 0 {
					seen[v] = true
					choices[i] = append(choices[i], v)
				}
				if len(choices[i]) > maxTogether {
					return false
				}
			}
		}
		if len(choices[i]) == 0 {
			choices[i] = []string{"J1nja"}
		}
		if combos *= len(choices[i]); combos > maxTogether {
			return false
		}
	}
	pick := make([]int, len(spans))
	for {
		var b strings.Builder
		last := 0
		for i, sp := range spans {
			b.WriteString(text[last:sp[0]])
			b.WriteString(choices[i][pick[i]])
			last = sp[1]
		}
		b.WriteString(text[last:])
		if !s.charge(b.Len()) || !f(b.String()) {
			return false
		}
		i := 0
		for ; i < len(pick); i++ {
			if pick[i]++; pick[i] < len(choices[i]) {
				break
			}
			pick[i] = 0
		}
		if i == len(pick) {
			return true
		}
	}
}

// maxTogether is the most fills together tries for one text.
const maxTogether = 64

// joinsLines are modules that split their command line as a shell would
// split one line, a line break as a space.
var joinsLines = map[string]bool{"command": true, "win_command": true}

// farReach is a command cmdSecret reads a password flag after at any
// distance on its line, as mysql's -p is.
var farReach = regexp.MustCompile(`\b(?:login|mongo\w*|useradd|usermod|mysql\w*|mariadb\w*|sshpass)\b`)

// charge counts n bytes of filled text against maxFillText.
func (s *fillScan) charge(n int) bool {
	if s.filled += n; s.filled > maxFillText {
		s.over = true
	}
	return !s.over
}

// withUnread adds to res a review item for a file under the playbook or
// role the converter couldn't read, if unread names one.
func withUnread(res Result, unread string) Result {
	if unread != "" {
		res.Review = append(res.Review, Issue{File: redactedWords(unread), Reason: "can't be read: a link that leads nowhere or out of the directory, a FIFO or a file without read permission can't be, so every value is withheld; fix or remove it"})
	}
	return res
}

// unreadable is p, if it's a file the converter couldn't read for a
// reason worth saying: a link that leads nowhere, a FIFO or another file
// that isn't one, or no permission. A link inside the tree, or one out
// of it, which the review says elsewhere, is "".
func unreadable(root *os.Root, p string, d fs.DirEntry, err error) string {
	if errors.Is(err, fs.ErrPermission) {
		return p
	}
	if d == nil {
		return ""
	}
	if d.Type()&fs.ModeSymlink != 0 {
		if _, serr := root.Stat(p); errors.Is(serr, fs.ErrNotExist) {
			return p
		}
		return ""
	}
	if !d.Type().IsRegular() && !d.IsDir() {
		return p
	}
	return ""
}

// shapes reports whether a span that puts text beside a value could
// build a secret's shape from its parts: a literal with a character a
// URL, a flag or user:password holds, or a word a secret's name holds;
// or a name with a value that isn't a plain word. One that can't builds
// only a word, as J1nja reads it.
func (s *fillScan) shapes(span string, ids []string) bool {
	// A pattern regex_replace or replace takes out isn't text it puts in.
	r := replacePattern.ReplaceAllString(span, "$1")
	inner := strings.TrimLeft(r[2:], "-( \t\n")
	for _, ix := range jinjaLiteral.FindAllStringIndex(r, -1) {
		l := r[ix[0]+1 : ix[1]-1]
		// A dash starts a flag only at the front of what the span gives.
		first := strings.HasPrefix(inner, r[ix[0]:ix[1]])
		if strings.ContainsAny(l, ":@=/\\") || strings.Contains(l, " -") || first && strings.HasPrefix(l, "-") || literalSecret.MatchString(l) {
			return true
		}
	}
	for _, id := range ids {
		if s.unplain[id] {
			return true
		}
	}
	return false
}

// dynamicName reports whether a span reads a var by a name it builds:
// lookup or query of vars or varnames, extract, or vars or hostvars but
// as vars.x, vars['x'] or vars.get('x') with a literal name.
func dynamicName(span string) bool {
	if dynamicLookup.MatchString(span) {
		return true
	}
	for _, ix := range varsName.FindAllStringIndex(span, -1) {
		if !literalKey.MatchString(span[ix[1]:]) {
			return true
		}
	}
	return false
}

var (
	dynamicLookup = regexp.MustCompile(`\b(?:lookup|query|q)\(\s*['"](?:ansible\.builtin\.)?(?:vars|varnames)['"]|\bextract\b`)
	varsName      = regexp.MustCompile(`\b(?:host)?vars\b`)
	literalKey    = regexp.MustCompile(`^\s*(?:\.\s*[A-Za-z_]\w*\b(?:\s*[^\s(]|\s*$)|\[\s*(?:'[^'\\]*'|"[^"\\]*")\s*\]|\.get\(\s*(?:'[^'\\]*'|"[^"\\]*")\s*[,)])`)
	// mapFilter is a filter that puts text beside a value given by name
	// to map, as map('regex_replace', '^', cred) does.
	mapFilter = regexp.MustCompile(`\bmap\(\s*['"](?:ansible\.builtin\.)?(?:format|join|regex_replace|replace)['"]`)
)

// replacePattern is the pattern a regex_replace or a replace starts with.
var replacePattern = regexp.MustCompile(`((?:regex_replace|replace)\(\s*)(?:'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*")`)

// shapeIn reports whether s holds a character a URL or user:password
// holds, or a dash that starts a word, as a flag does.
func shapeIn(s string) bool {
	return strings.ContainsAny(s, ":@=/\\") || flagStart.MatchString(s)
}

var flagStart = regexp.MustCompile(`(?:^|\s)-`)

// literalSecret is a word in a literal a secret's name, or a flag's,
// holds.
var literalSecret = regexp.MustCompile(`(?i)pass|pw|token|secret|bearer|basic|login|auth`)

// filledAnywhere reports whether any text in any YAML file under root, a
// task's in a block, an include, a file nothing includes or a role
// another calls alike, trips the gate with the values the names it reads
// could hold filled in, or can't be checked: then why says what, if it's
// a file it couldn't read. The gate in front of each step sees only the
// task it's on, with the play's vars and the role's defaults; this reads
// every task the converter could reach, whatever path reaches it (#2220
// rescans 49 and 50). Its work is bounded: past the budget it trips.
func filledAnywhere(root *os.Root) (tripped bool, why string) {
	s := newFillScan()
	total := 0
	err := fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			why = unreadable(root, p, d, err)
			return err
		case p == ".git" && d.IsDir():
			return fs.SkipDir // as noLogAnywhere: Ansible reads nothing there
		case d.IsDir():
			return nil
		}
		f, err := convert.OpenRegular(root, p)
		if err != nil {
			why = unreadable(root, p, d, err)
			return err
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, maxGateFile+1))
		if total += len(b); err != nil || len(b) > maxGateFile || total > maxFillBytes {
			return fs.SkipAll // noLogAnywhere trips on the file; the budget here
		}
		dec := yaml.NewDecoder(bytes.NewReader(b))
		for !s.over {
			n := &yaml.Node{}
			if dec.Decode(n) != nil {
				return nil // a template or a binary: noLogAnywhere reads it
			}
			s.doc(n)
		}
		return nil
	})
	if err != nil {
		return true, why
	}
	if total > maxFillBytes {
		return true, ""
	}
	known, ok := s.known()
	if !ok || s.over {
		return true, ""
	}
	if s.inventory {
		return true, ""
	}
	gate := func(text string) bool {
		if s.checks++; s.checks > maxFillChecks {
			s.over = true
			return false
		}
		return textGate([]string{text}) == ""
	}
	seen := map[string]bool{}
	once := func(f string) bool {
		if seen[f] {
			return true
		}
		seen[f] = true
		return gate(f)
	}
	for _, t := range s.texts {
		// The text itself, its one-word and literal views too, in a file
		// the gate in front of a step may never read; a command module's
		// with its lines one command, as it splits them.
		text := t.text
		if t.joined {
			text = strings.ReplaceAll(text, "\n", " ")
		}
		if !once(t.text) || !once(text) {
			return true, ""
		}
		if !s.fills(text, known, t.loopVar, t.loop, fillWindow, 0, once) || !s.together(text, known, t.loopVar, t.loop, once) || s.over {
			return true, ""
		}
	}
	return false, ""
}
