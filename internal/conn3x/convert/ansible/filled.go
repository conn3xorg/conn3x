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
	// already reads a span as: letters, digits and _, three or more, and
	// nothing a flag's or a secret's name holds.
	fillPlain  = regexp.MustCompile(`^[A-Za-z0-9_]{3,}$`)
	secretWord = regexp.MustCompile(`(?i)pass|pw|token|secret|key|auth|user|login|cred|bearer|basic`)
)

// The work filledAnywhere may do, one budget a conversion: past any of
// these it trips, so every value is withheld, rather than run long.
const (
	maxFillBytes  = 64 << 20  // bytes of YAML parsed
	maxFillSteps  = 4_000_000 // nodes visited, aliases followed each time
	maxFillValues = 100_000   // values kept, all names
	maxNameValues = 8192      // values one name holds
	maxFillChecks = 200_000   // filled texts the gate reads
	maxFillRounds = 16        // rounds of filling one var's value from another's
)

// fillScan is what filledAnywhere keeps of the tree: the values each name
// could hold and the Jinja texts to check, each with the loop of the
// task it's in, not the YAML.
type fillScan struct {
	sets                  map[string]map[string]bool
	bound                 map[string]bool // every name bound, a plain value's too
	unplain               map[string]bool // a name with a value not a plain word
	kinds                 map[string]int  // what each value is, read once
	tasks                 map[*yaml.Node]bool
	texts                 []scopedText
	steps, values, checks int
	over                  bool
}

type scopedText struct {
	text    string
	loopVar string
	loop    []string
}

func (s *fillScan) add(k, v string) {
	s.bound[k] = true
	if v == "" || s.sets[k][v] {
		return
	}
	// What a value is, read once however often it's bound.
	kind, ok := s.kinds[v]
	if !ok {
		secret := secretWord.MatchString(v) || convert.LooksSecret(v)
		if shapeIn(v) || secret {
			kind |= unplainValue
		}
		if !fillPlain.MatchString(v) || secret {
			kind |= fillValue
		}
		s.kinds[v] = kind
	}
	if kind&unplainValue != 0 {
		s.unplain[k] = true
	}
	if kind&fillValue == 0 {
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
			s.texts = append(s.texts, scopedText{x, loopVar, loop})
		}
	})
}

// taskLike are the keys of a play, a block or a role entry that hold
// tasks, or roles, rather than a task's own values.
var taskLike = map[string]bool{"block": true, "rescue": true, "always": true, "tasks": true, "pre_tasks": true, "post_tasks": true, "handlers": true, "roles": true}

// bindsParams are modules whose arguments bind names: set_fact's and
// set_stats's are vars, an include's or a role call's are parameters.
var bindsParams = map[string]bool{"set_fact": true, "set_stats": true, "include_role": true, "import_role": true, "include_tasks": true, "import_tasks": true, "include": true, "include_vars": true}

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
	for k, v := range t {
		if k == "loop" || strings.HasPrefix(k, "with_") {
			s.leaves(v, func(x string) { loop = append(loop, x) })
		}
	}
	s.bindMap(t["vars"])
	mod, args := taskModule(t)
	short := mod[strings.LastIndex(mod, ".")+1:]
	if bindsParams[short] {
		for k, v := range args {
			s.bind(k, v)
		}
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
			s.textsIn(v, loopVar, loop)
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
	fresh := known
	for round := 0; len(fresh) > 0; round++ {
		if round == maxFillRounds || s.over {
			return nil, false
		}
		next := map[string][]string{}
		for k, vs := range fresh {
			for _, v := range vs {
				if !jinjaIn(v) {
					continue
				}
				ok := s.fills(v, known, "", nil, func(f string) {
					if !s.sets[k][f] {
						s.add(k, f)
						next[k] = append(next[k], f)
					}
				})
				if !ok || s.over {
					return nil, false
				}
			}
		}
		fresh = next
		if len(next) > 0 {
			known = flat()
		}
	}
	return known, true
}

// fills calls f with s with one Jinja span at a time filled in with each
// value any name it mentions could have, each other span its literal, if
// it's only one, or one word: so a loop item's field, item.0, a nested
// key or .get() each read every value the name could hold. A span that
// puts text beside a known name's value, as cred ~ '@h', can't be filled
// so, and a raw block can't be read: ok is false for those, and past the
// budget.
func (s *fillScan) fills(text string, known map[string][]string, loopVar string, loop []string, f func(string)) bool {
	spans := jinjaSpans(text)
	for i, sp := range spans {
		span := text[sp[0]:sp[1]]
		if rawBlock.MatchString(span) {
			return false
		}
		seen := map[string]bool{}
		ids := jinjaWord.FindAllString(span, -1)
		// A name read by a name, as lookup('vars', 'cr' ~ 'ed') or
		// vars[x], could be any.
		if dynamicVars.MatchString(span) {
			ids = append(ids, "\x00any")
		}
		for _, id := range ids {
			vals := known[id]
			if id == "\x00any" {
				vals = nil
				for _, vs := range known {
					vals = append(vals, vs...)
				}
			}
			if id == loopVar {
				vals = slices.Clip(vals)
				for _, x := range loop {
					vals = append(vals, x)
					// A loop over a var, as "{{ plist }}", gives its
					// values.
					if jinjaIn(x) {
						for _, n := range jinjaWord.FindAllString(x, -1) {
							vals = append(vals, known[n]...)
						}
					}
				}
			}
			if (s.bound[id] || len(vals) > 0) && spanJoins.MatchString(jinjaLiteral.ReplaceAllString(span[2:len(span)-2], "")) && s.shapes(span, jinjaWord.FindAllString(span, -1)) {
				return false
			}
			for _, v := range vals {
				if seen[v] {
					continue
				}
				seen[v] = true
				if s.steps++; s.steps > maxFillSteps {
					s.over = true
					return false
				}
				var b strings.Builder
				last := 0
				for j, o := range spans {
					b.WriteString(text[last:o[0]])
					switch m := literalSpan.FindStringSubmatch(text[o[0]:o[1]]); {
					case j == i:
						b.WriteString(v)
					case m != nil:
						b.WriteString(m[1] + m[2])
					default:
						b.WriteString("J1nja")
					}
					last = o[1]
				}
				b.WriteString(text[last:])
				f(b.String())
			}
		}
	}
	return true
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

// dynamicVars reads a var by a name it builds.
var dynamicVars = regexp.MustCompile(`\b(?:lookup|query|q)\(\s*['"](?:ansible\.builtin\.)?vars['"]|\b(?:host)?vars\s*(?:\[|\.get\b)`)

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
	s := &fillScan{sets: map[string]map[string]bool{}, bound: map[string]bool{}, unplain: map[string]bool{}, kinds: map[string]int{}, tasks: map[*yaml.Node]bool{}}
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
	for _, t := range s.texts {
		seen := map[string]bool{}
		var batch []string
		ok := s.fills(t.text, known, t.loopVar, t.loop, func(f string) {
			if !seen[f] {
				seen[f] = true
				batch = append(batch, f)
			}
		})
		if !ok || s.over {
			return true, ""
		}
		if s.checks += len(batch); s.checks > maxFillChecks {
			return true, ""
		}
		if textGate(batch) != "" {
			return true, ""
		}
	}
	return false, ""
}
