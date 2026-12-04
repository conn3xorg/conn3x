// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"
)

// whenAtom is a role task's one-condition when as a step's when: a
// default, a probe, an installed package, the distribution, the service
// manager, a list's length or whether a name is defined. "" for any other.
func (r *role) whenAtom(cond string) string {
	n := &yaml.Node{Kind: yaml.ScalarNode, Value: cond}
	for _, f := range []func(*yaml.Node) string{r.boolWhen, packagesWhen, distributionWhen, r.lengthWhen, r.definedWhen, r.versionWhen, r.intWhen, r.objectWhen, r.typeWhen} {
		if e := f(n); e != "" {
			return e
		}
	}
	return ""
}

// whenExpr is a role task's when as a step's when, as whenAtom reads it or
// built from those with and, or, not and parentheses, which bind as they
// do in Jinja. A test of the family alone is left to familyWhen, which
// also narrows what the task converts for; inside and or or it reads as
// local.os_family. "" when any part is something else.
func (r *role) whenExpr(n *yaml.Node) string {
	if n == nil || n.Kind != yaml.ScalarNode {
		return ""
	}
	cond, ok := squash(n.Value)
	if !ok {
		return ""
	}
	if e := r.whenAtom(cond); e != "" {
		return e
	}
	if _, _, family := familyWhen(n); family {
		return ""
	}
	return r.combined(cond)
}

func (r *role) combined(cond string) string { return r.combinedBy(cond, r.whenAtom) }

// combinedBy is combined with atom reading each part.
func (r *role) combinedBy(cond string, atom func(string) string) string {
	cond = strings.TrimSpace(cond)
	for _, op := range []struct{ jinja, hcl string }{{" or ", " || "}, {" and ", " && "}} {
		if parts := splitTop(cond, op.jinja); len(parts) > 1 {
			out := make([]string, len(parts))
			for i, p := range parts {
				if out[i] = r.combinedBy(p, atom); out[i] == "" {
					return ""
				}
				out[i] = "(" + out[i] + ")"
			}
			return strings.Join(out, op.hcl)
		}
	}
	if inner, ok := unwrap(cond); ok {
		return r.combinedBy(inner, atom)
	}
	if rest, ok := strings.CutPrefix(cond, "not "); ok {
		if e := r.combinedBy(rest, atom); e != "" {
			return "!(" + e + ")"
		}
		return ""
	}
	if e := atom(cond); e != "" {
		return e
	}
	if m := familyCompare.FindStringSubmatch(cond); m != nil {
		for _, f := range osFamilies {
			if f.ansible == m[2] {
				return fmt.Sprintf(`local.os_family[each.key] %s "%s"`, m[1], f.conn3x)
			}
		}
	}
	return ""
}

// squash evens out the spacing of a Jinja expression: each run of
// whitespace outside a string literal becomes one space, and the ends lose
// theirs. A literal keeps its text byte for byte. It reads one as Jinja's
// lexer does (string_re in jinja2/lexer.py): in ' or ", where \ escapes
// the character after it. ok is false, with s as it was, for a literal
// left open, which Jinja refuses to read.
func squash(s string) (out string, ok bool) {
	var b strings.Builder
	quote, esc, space := rune(0), false, false
	for _, c := range s {
		switch {
		case esc:
			esc = false
		case quote != 0 && c == '\\':
			esc = true
		case quote != 0 && c == quote:
			quote = 0
		case quote != 0:
		case unicode.IsSpace(c):
			space = true
			continue
		case c == '\'' || c == '"':
			quote = c
		}
		if space && b.Len() > 0 {
			b.WriteByte(' ')
		}
		space = false
		b.WriteRune(c)
	}
	if quote != 0 {
		return s, false
	}
	return b.String(), true
}

// splitTop splits s at sep where sep is outside quotes and parentheses.
func splitTop(s, sep string) []string {
	var parts []string
	depth, quote, start := 0, byte(0), 0
	for i := 0; i < len(s); i++ {
		switch ch := s[i]; {
		case quote != 0:
			switch ch {
			case '\\':
				i++ // an escaped character, as Jinja reads one
			case quote:
				quote = 0
			}
		case ch == '\'' || ch == '"':
			quote = ch
		case ch == '(':
			depth++
		case ch == ')':
			depth--
		case depth == 0 && strings.HasPrefix(s[i:], sep):
			parts = append(parts, s[start:i])
			start = i + len(sep)
			i += len(sep) - 1
		}
	}
	return append(parts, s[start:])
}

// unwrap takes off parentheses that wrap all of s.
func unwrap(s string) (string, bool) {
	if !strings.HasPrefix(s, "(") || !strings.HasSuffix(s, ")") {
		return "", false
	}
	depth := 0
	for i := 0; i < len(s)-1; i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
		}
		if depth == 0 {
			return "", false // the first ( closes before the end
		}
	}
	return s[1 : len(s)-1], true
}

var lengthWhenRe = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*) ?\| ?length ?(?:(==|!=|>=|<=|>|<) ?(\d+)|\| ?bool)$`)

// lengthWhen reads a list or text default's length compared to a number,
// as security_sudoers_passwordless | length > 0, or a list's through the
// bool filter, which ansible-core's to_bool finds true for 1 alone: 0 is
// false, and any other number false with a deprecation warning. A list
// becomes a variable for it once the task converts, as for a loop over
// one; see whenListRe. Python counts a text's code points and HCL its
// characters once it has normalized the text to NFC, so a text converts
// only compared with being empty. "" for any other when.
func (r *role) lengthWhen(n *yaml.Node) string {
	cond, ok := squash(n.Value)
	m := lengthWhenRe.FindStringSubmatch(cond)
	if !ok || m == nil {
		return ""
	}
	name := m[1]
	_, isList := r.lists[name]
	d := r.defaults[name]
	// A list of maps with list fields has no map(string) variable.
	list := isList && r.maps[name] == nil || r.mapFields[name] != nil || r.maps[name] != nil && r.mapNested[name] == nil
	text := d != nil && !d.boolean && !d.number
	switch {
	case list && m[2] == "":
		return fmt.Sprintf("length(%s) == 1", r.ref(name))
	case list:
	case !text || !emptinessTest(m[2], m[3]):
		return ""
	}
	return fmt.Sprintf("length(%s) %s %s", r.ref(name), m[2], m[3])
}

// emptinessTest reports whether a length compared with op and n only
// tells whether it's 0.
func emptinessTest(op, n string) bool {
	return n == "0" && op != "" || n == "1" && (op == ">=" || op == "<")
}

// whenListRe finds the lists a converted step reads the length of in its
// when, or joins in an argument.
var whenListRe = regexp.MustCompile(`(?:length\(|join\("(?:[^"\\]|\\.)*", )(?:var|local)\.([A-Za-z_][A-Za-z0-9_]*)\)`)

// checkModeReason is why a task that runs only in check mode stays for
// review.
const checkModeReason = "runs only under ansible-playbook --check, and a circuit's apply never is; conn3x plan is the check"

// dropCheckMode takes ansible_check_mode out of a task, t, as it reads on
// a real run, where it's false: not ansible_check_mode leaves its when,
// and ignore_errors of it, or a written false, goes. It returns
// checkModeReason when the when needs check mode, so the task never runs.
func dropCheckMode(t map[string]*yaml.Node) string {
	if n := deref(t["ignore_errors"]); n != nil && n.Kind == yaml.ScalarNode {
		if v, ok := yamlBool(n); (ok && !v) || isCheckMode(n.Value) {
			delete(t, "ignore_errors")
		}
	}
	w := deref(t["when"])
	if w == nil {
		return ""
	}
	conds := []*yaml.Node{w}
	if w.Kind == yaml.SequenceNode {
		conds = w.Content
	}
	var kept []*yaml.Node
	for _, c := range conds {
		if c.Kind != yaml.ScalarNode {
			kept = append(kept, c)
			continue
		}
		cond, ok := squash(c.Value)
		if !ok {
			kept = append(kept, c)
			continue
		}
		var parts []string
		for _, p := range splitTop(cond, " and ") {
			switch p = strings.TrimSpace(p); {
			case p == "ansible_check_mode":
				return checkModeReason
			case p != "not ansible_check_mode":
				parts = append(parts, p)
			}
		}
		if len(parts) > 0 {
			kept = append(kept, &yaml.Node{Kind: yaml.ScalarNode, Value: strings.Join(parts, " and "), Line: c.Line, Column: c.Column})
		}
	}
	switch {
	case len(kept) == 0:
		delete(t, "when")
	case w.Kind == yaml.SequenceNode:
		t["when"] = &yaml.Node{Kind: yaml.SequenceNode, Content: kept}
	default:
		t["when"] = kept[0]
	}
	return ""
}

// isCheckMode is a template of ansible_check_mode alone.
func isCheckMode(v string) bool {
	return strings.Join(strings.Fields(v), "") == "{{ansible_check_mode}}"
}

// versionOf is name is version(...), or version_compare, or either
// negated with is not.
var versionOf = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*) is (not )?version(?:_compare)?\((.*)\)$`)

// looseDotted is the form of version both sides of a version test must
// have to convert: numbers separated by dots, which LooseVersion
// (ansible.module_utils.compat.version) reads as a list of ints, compared
// the Python way. Its other forms mix in text, and an int against text
// raises in Python 3. 100 digits fit exactly in an HCL number.
var looseDotted = regexp.MustCompile(`^[0-9]{1,100}(?:\.[0-9]{1,100})*$`)

// versionOps are the operators version_compare takes, as HCL compares.
var versionOps = map[string]string{"==": "==", "=": "==", "eq": "==", "<": "<", "lt": "<", "<=": "<=", "le": "<=", ">": ">", "gt": ">", ">=": ">=", "ge": ">=", "!=": "!=", "<>": "!=", "ne": "!="}

// versionArgs reads version_compare's arguments (lib/ansible/plugins/test/
// core.py): the version, then the operator, eq unless given, by position
// or keyword, and strict=False or version_type='loose', which keep
// LooseVersion. ok is false for anything else, such as another
// version_type, a version that isn't a string literal of the looseDotted
// form, or both strict and version_type, which Ansible refuses.
func versionArgs(args string) (lit, op string, ok bool) {
	op = "=="
	var seen []string
	keyword := false
	for i, p := range splitTop(args, ",") {
		p = strings.TrimSpace(p)
		key, val, kw := strings.Cut(p, "=")
		if kw = kw && identifier.MatchString(strings.TrimSpace(key)); kw {
			key, val = strings.TrimSpace(key), strings.TrimSpace(val)
		} else if keyword || i > 1 {
			return "", "", false // a positional after a keyword, or a third
		} else {
			key, val = []string{"version", "operator"}[i], p
		}
		keyword = keyword || kw
		if slices.Contains(seen, key) {
			return "", "", false
		}
		seen = append(seen, key)
		s := tmplLit.FindStringSubmatch(val)
		switch {
		case key == "strict" && (val == "False" || val == "false"):
		case s == nil:
			return "", "", false
		case key == "version":
			lit = s[1] + s[2]
		case key == "operator":
			if op, ok = versionOps[s[1]+s[2]]; !ok {
				return "", "", false
			}
		case key == "version_type" && s[1]+s[2] == "loose":
		default:
			return "", "", false
		}
	}
	if !looseDotted.MatchString(lit) || slices.Contains(seen, "strict") && slices.Contains(seen, "version_type") {
		return "", "", false
	}
	return lit, op, true
}

// versionWhen is a version test of a text default, as a compare in HCL
// that a validation on its variable keeps exact: the first difference
// between the components, as numbers, or else between their counts, so
// 1.2 is less than 1.2.0, as LooseVersion has it.
func (r *role) versionWhen(n *yaml.Node) string {
	m := versionOf.FindStringSubmatch(n.Value)
	if m == nil {
		return ""
	}
	d := r.defaults[m[1]]
	if d == nil || d.boolean || d.number || r.computed[m[1]] != "" || !looseDotted.MatchString(d.value) {
		return ""
	}
	lit, op, ok := versionArgs(m[3])
	if !ok {
		return ""
	}
	parts := strings.Split(lit, ".")
	for i, p := range parts {
		if parts[i] = strings.TrimLeft(p, "0"); parts[i] == "" {
			parts[i] = "0"
		}
	}
	v := fmt.Sprintf(`split(".", var.%s)`, m[1])
	e := fmt.Sprintf(`concat([for d in concat([for i, c in %s : tonumber(c) - [%s][i] if i < %d], [length(%s) - %d]) : d if d != 0], [0])[0] %s 0`, v, strings.Join(parts, ", "), len(parts), v, len(parts), op)
	if m[2] != "" {
		e = "!(" + e + ")"
	}
	return e
}

var (
	sameasRe   = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*) is (not )?sameas(?: (true|True|false|False)| ?\( ?(true|True|false|False) ?\))$`)
	isStringRe = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*) is (not )?string$`)
)

// typeWhen is Jinja's sameas test of a true-or-false default against true
// or false, which is Python's is (jinja2/tests.py test_sameas): the
// variable, whose bool type keeps the caller's value True or False. And
// Jinja's string test, isinstance(value, str) (test_string), of a text
// default or a list one, which the variable's type settles now: a string
// is text, a list never is. A default built from others stays, as Ansible
// could make it any type.
func (r *role) typeWhen(n *yaml.Node) string {
	if m := sameasRe.FindStringSubmatch(n.Value); m != nil {
		if d := r.defaults[m[1]]; d == nil || !d.boolean {
			return ""
		}
		neg := (m[2] != "") != strings.EqualFold(m[3]+m[4], "false")
		return map[bool]string{false: "", true: "!"}[neg] + r.ref(m[1])
	}
	m := isStringRe.FindStringSubmatch(n.Value)
	if m == nil {
		return ""
	}
	text := false
	if d := r.defaults[m[1]]; d != nil && !d.boolean && !d.number && !d.item && r.computed[m[1]] == "" {
		text = true
	} else if _, ok := r.lists[m[1]]; !ok && r.maps[m[1]] == nil {
		return ""
	}
	return fmt.Sprint(text != (m[2] != ""))
}

// versionUseRe finds the defaults versionWhen compares.
var versionUseRe = regexp.MustCompile(`split\("\.", var\.([A-Za-z_][A-Za-z0-9_]*)\)`)

// intCompare is x | int, or x.split('.')[0] | int, the left side in
// parentheses or not, compared with a whole number.
var intCompare = regexp.MustCompile(`^(\()?([A-Za-z_][A-Za-z0-9_]*)(?:\.split\((?:'([^'\\]+)'|"([^"\\]+)")\)\[0\])? ?\| ?int(\))? ?(==|!=|<=|>=|<|>) ?(-?[0-9]{1,15})$`)

// intWhen is a text default read as a whole number by Jinja's int filter,
// whole or the part before the first separator, as roles test a major
// version: solr_version.split('.')[0]|int >= 5. do_int (jinja2/filters.py)
// is int(s), else int(float(s)), else 0; HCL's tonumber, cut toward zero,
// with 0 where it fails, is that for what a version holds. [0] is always
// there after a split, so the try hides no IndexError Ansible would stop on.
// shortcut: Python also takes "1_000" and turns "inf" to 0 where tonumber
// differs; widen if a role's default ever holds such a thing.
func (r *role) intWhen(n *yaml.Node) string {
	m := intCompare.FindStringSubmatch(n.Value)
	if m == nil || (m[1] == "") != (m[5] == "") {
		return ""
	}
	d := r.defaults[m[2]]
	if d == nil || d.boolean || d.number || r.computed[m[2]] != "" {
		return ""
	}
	s := "var." + m[2]
	if sep := m[3] + m[4]; sep != "" {
		s = fmt.Sprintf(`split("%s", %s)[0]`, quoted(sep), s)
	}
	s = "trimspace(" + s + ")"
	num := "tonumber(" + s + ")"
	return fmt.Sprintf(`try(%s < 0 ? ceil(%s) : floor(%s), 0) %s %s`, num, num, num, m[6], m[7])
}
