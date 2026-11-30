// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"fmt"
	"regexp"
	"strings"
)

// sameDefault matches {{ x | default(y) }}; foldSameDefault reads it as
// {{ x }} where y is x: when x is undefined, so is its default, and Ansible
// stops on it either way.
var sameDefault = regexp.MustCompile(`\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\|\s*default\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)\s*\}\}`)

func foldSameDefault(s string) string {
	return sameDefault.ReplaceAllStringFunc(s, func(m string) string {
		sub := sameDefault.FindStringSubmatch(m)
		if sub[1] != sub[2] {
			return m
		}
		return "{{ " + sub[1] + " }}"
	})
}

// itemOrItem matches {{ item.name | default(item) }}, the field or, for
// an item without it, the whole item.
var itemOrItem = regexp.MustCompile(`\{\{\s*item\.([A-Za-z_][A-Za-z0-9_]*)\s*\|\s*default\(\s*item\s*\)\s*\}\}`)

// filtered matches {{ name }} and {{ name | f }} for the filters Conn3x
// can match exactly.
var filtered = regexp.MustCompile(`\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:\|\s*(dirname|basename|lower)\s*)?\}\}`)

// splitFilters writes each {{ name | f }} in s as {{ name }}, and returns
// the filter of each {{ name }} in s in turn, "" for none.
func splitFilters(s string) (string, []string) {
	var fs []string
	s = filtered.ReplaceAllStringFunc(s, func(m string) string {
		sub := filtered.FindStringSubmatch(m)
		fs = append(fs, sub[2])
		if sub[2] == "" {
			return m
		}
		return "{{ " + sub[1] + " }}"
	})
	return s, fs
}

// pyBasename and pyDirname are Python's posixpath.basename and dirname,
// which Ansible's filters are (plugins/filter/core.py). Go's path.Base and
// Dir clean the path first, so differ on such as "a//b" and "/a/".
func pyBasename(p string) string { return p[strings.LastIndex(p, "/")+1:] }

func pyDirname(p string) string {
	head := p[:strings.LastIndex(p, "/")+1]
	if strings.Trim(head, "/") != "" {
		head = strings.TrimRight(head, "/")
	}
	return head
}

// hclBasename and hclDirname are the same in HCL, for any string, on any
// OS. HCL's basename and dirname are Go's filepath.Base and Dir, which
// clean the path and, on Windows, read \ as a separator.
func hclBasename(e string) string { return fmt.Sprintf(`regex("[^/]*$", %s)`, e) }

func hclDirname(e string) string {
	return fmt.Sprintf(`can(regex("(?s)^.*[^/]/+[^/]*$", %[1]s)) ? regex("(?s)^(.*[^/])/+[^/]*$", %[1]s)[0] : regex("^/*", %[1]s)`, e)
}

// filter applies f to v, what {{ name }}, match m, became in argument key,
// or fails. A value known now is filtered now; a role default is filtered
// in HCL. atStart and atEnd say where in the argument it is.
func (in *input) filter(key, f, v, m string, inPath, atStart, atEnd bool) string {
	name := jinja.FindStringSubmatch(m)[1]
	expr := "{{ " + name + " | " + f + " }}"
	if !strings.Contains(v, "\x00") {
		switch f {
		case "dirname":
			return pyDirname(v)
		case "basename":
			return pyBasename(v)
		}
		if !isASCII(v) {
			in.fail(fmt.Sprintf("%s uses %s, and %q isn't ASCII: Python and Conn3x lowercase some other letters differently, such as İ", key, expr, v))
			return m
		}
		return strings.ToLower(v) // ASCII only: A to Z, as Python's str.lower does
	}
	d := in.role.defaultOrNil(name)
	if d == nil || d.boolean || d.number || in.role.computed[name] != "" || v != refMark("var."+name) {
		in.fail(fmt.Sprintf("%s uses %s, and the converter translates the filter %s only on a role default or a value it knows when it converts", key, expr, f))
		return m
	}
	switch {
	case f == "basename" && inPath && atStart:
		in.fail(fmt.Sprintf("%s uses %s, which has no / in it, so it isn't an absolute path", key, expr))
		return m
	case f == "dirname" && inPath && atEnd && (in.mod == "copy" || in.mod == "template"):
		in.fail(fmt.Sprintf("%s ends with %s, which can end in /, and Ansible reads a dest ending in / as a directory to write into", key, expr))
		return m
	case f == "basename":
		return refMark(hclBasename("var." + name))
	case f == "dirname":
		return refMark(hclDirname("var." + name))
	}
	if !isASCII(d.value) {
		in.fail(fmt.Sprintf("%s uses %s, and the role's own value, %q, isn't ASCII: Python and Conn3x lowercase some other letters differently, such as İ", key, expr, d.value))
		return m
	}
	if in.pathRules == nil {
		in.pathRules = map[string][]string{}
	}
	in.pathRules[name] = append(in.pathRules[name], "ascii")
	return refMark("lower(var." + name + ")")
}

var (
	jinjaFirst   = regexp.MustCompile(`(?s)\{\{.*?\}\}|\{%.*?%\}`)
	jinjaFilters = regexp.MustCompile(`\|\s*([A-Za-z_][A-Za-z0-9_]*)`)
	jinjaFact    = regexp.MustCompile(`\b(ansible_facts\b(?:\[[^\]]*\]|\.[A-Za-z_][A-Za-z0-9_]*)*|ansible_[A-Za-z0-9_]+(?:\[[^\]]*\])*)`)
	jinjaIf      = regexp.MustCompile(`\sif\s.*\selse\s`)
	jinjaOp      = regexp.MustCompile(`\s(\+|~)\s`)
	readsItem    = regexp.MustCompile(`\{\{[^}]*\bitem\b`)
)

// jinjaWhy names what in the first expression left in out the converter
// can't translate, for the end of "uses a Jinja expression the converter
// can't translate".
func jinjaWhy(out string) string {
	e := jinjaFirst.FindString(marks.ReplaceAllString(out, ""))
	switch {
	case e == "":
		return ""
	case strings.HasPrefix(e, "{%"):
		return ": the statement " + e
	case itemOrItem.MatchString(e):
		return ": " + e + ", which is the whole item where it has no such field; the converter reads it only in a loop over maps whose fields it knows"
	}
	f := ""
	for _, s := range jinjaFilters.FindAllStringSubmatch(e, -1) {
		if s[1] != "bool" { // as in 'a' if x | bool else 'b', named by its if
			f = s[1]
			break
		}
	}
	if f != "" {
		switch f {
		case "dirname", "basename", "lower":
			return fmt.Sprintf(": the filter %s, in %s, which the converter translates only on a role default or a value it knows when it converts", f, e)
		case "to_nice_json":
			// ansible-core 2.22.0 prints {"a": "é"} as {\n    "a": "é"\n}.
			return fmt.Sprintf(": the filter to_nice_json, in %s, which writes JSON over several lines indented by 4, with keys sorted and non-ASCII escaped, and HCL's jsonencode writes it on one line", e)
		}
		return fmt.Sprintf(": the filter %s, in %s", f, e)
	}
	if jinjaIf.MatchString(e) {
		return ": an inline if, in " + e
	}
	if f := jinjaFact.FindString(e); f != "" {
		return fmt.Sprintf(": the host fact %s, in %s", f, e)
	}
	if op := jinjaOp.FindStringSubmatch(e); op != nil {
		return fmt.Sprintf(": the operator %s, in %s", op[1], e)
	}
	return ": " + e
}
