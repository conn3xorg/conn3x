// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// A role often keeps a list per OS in vars/, such as the packages to
// install, and defaults a variable to it:
//
//	- set_fact:
//	    apache_packages: "{{ __apache_packages | list }}"
//	  when: apache_packages is not defined
//
// The list is read here the way familyVars reads text, by axis entry, and a
// step looping over it gets for_each = the caller's list, or the one the
// host's vars file sets.

// listRef matches {{ name }} or {{ name | list }}.
var listRef = regexp.MustCompile(`^\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:\|\s*list\s*)?\}\}$`)

// listOrDefault matches {{ y | default(name) }}, a set_fact value with no
// when, as in geerlingguy.munin's set_fact of munin_required_packages to
// "{{ munin_packages | default(munin_default_packages) }}": the caller's y
// if it's defined, else the list. With no second argument, default
// replaces only an undefined y, not an empty one.
var listOrDefault = regexp.MustCompile(`^\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\|\s*default\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)\s*\}\}$`)

// familyLists reads the lists of plain values each axis entry's vars files
// set, a later file's keys winning, by entry.
func (c *converter) familyLists(axis []osFamily) map[string]map[string][]string {
	out := map[string]map[string][]string{}
	for _, f := range axis {
		out[f.id()] = map[string][]string{}
		for _, rel := range f.files {
			src, err := c.readFile(c.path(rel))
			var doc yaml.Node
			if err != nil || parse(src, &doc) != nil || len(doc.Content) == 0 {
				continue
			}
			for _, kv := range pairs(doc.Content[0]) {
				delete(out[f.id()], kv[0].Value)
				if items, ok := plainList(kv[1]); ok {
					out[f.id()][kv[0].Value] = items
				}
			}
		}
	}
	return out
}

// listDefault is a variable the caller can set to a list, else the list
// the host's vars file sets as src.
type listDefault struct {
	src    string
	caller string          // the variable the caller sets, when it isn't the name itself
	gaps   map[string]bool // axis entries whose files set no such list
}

// callerVar is the variable the caller sets to replace the list x.
func (d listDefault) callerVar(x string) string { return firstOf(d.caller, x) }

// listDefaults finds the set_fact tasks that default a variable to a list
// from vars/, and records them as defaults.
func (c *converter) listDefaults(tasks []taskAt, vars map[string]string) map[string]listDefault {
	out := map[string]listDefault{}
	r := c.role
	if r == nil || r.familyLists == nil {
		return out
	}
	for i, ta := range tasks {
		t := mapping(ta.node)
		want := 1
		if t["name"] != nil {
			want = 2
		}
		if t["when"] != nil {
			want++
		}
		sf := t["set_fact"]
		if sf == nil {
			sf = t["ansible.builtin.set_fact"]
		}
		if len(t) != want || sf == nil {
			continue
		}
		kv := pairs(sf)
		if len(kv) != 1 || kv[0][1].Kind != yaml.ScalarNode {
			continue
		}
		x := kv[0][0].Value
		if !identifier.MatchString(x) || reserved[x] || r.defaults[x] != nil || has(vars, x) {
			continue
		}
		var m []string
		var caller string
		extra := false
		if t["when"] != nil {
			m = listRef.FindStringSubmatch(strings.TrimSpace(kv[0][1].Value))
			var ok bool
			if ok, extra = c.defaultWhen(ta, x, tasks); m == nil || !ok {
				continue
			}
		} else if m = listOrDefault.FindStringSubmatch(strings.TrimSpace(kv[0][1].Value)); m == nil || !c.callerList(x, m[1], tasks, i) {
			continue
		} else {
			caller, m = m[1], m[1:]
		}
		d := listDefault{src: m[1], caller: caller, gaps: map[string]bool{}}
		some := false
		for _, f := range c.axisFor(osFamilies) {
			if _, ok := r.familyLists[f.id()][m[1]]; ok {
				some = true
			} else {
				d.gaps[f.id()] = true
			}
		}
		// A loop reads its items on every host before its when drops any, so
		// a gap where the extra conditions would skip the read fails anyway.
		// A gap with a caller's y is left out: default's argument is read
		// even when y is defined, which the converter hasn't checked.
		if !some || (len(d.gaps) > 0 && (extra || caller != "" || !r.gapTrusted(m[1]))) {
			continue
		}
		out[x] = d
		r.defaultTasks[taskKey(ta.file, ta.node)] = x
	}
	return out
}

// callerList reports whether y, of a set_fact x: "{{ y | default(list) }}"
// with no when, is a name only the caller can define, x is set by that
// set_fact alone, and none of the tasks ahead of it, tasks[:i], reads x,
// which Ansible would find undefined there. Nothing but this set_fact may
// mention y: a when testing it elsewhere declares it as an any variable
// too, and the circuit wouldn't load with two.
func (c *converter) callerList(x, y string, tasks []taskAt, i int) bool {
	r := c.role
	if k, _ := r.defined(y); k != definedCaller || len(r.setters[x]) != 1 || len(r.varFiles[x]) > 0 || r.varsKeys[x] {
		return false
	}
	if slices.ContainsFunc(tasks[:i], func(t taskAt) bool { return bareMentions(t.node, x) }) {
		return false
	}
	for j, t := range tasks {
		if j != i && bareMentions(t.node, y) {
			return false
		}
	}
	return !c.mentionedOutsideTasks(y)
}

// mentionedOutsideTasks reports whether any file under handlers/ or
// templates/ names y as a whole word.
func (c *converter) mentionedOutsideTasks(y string) bool {
	word := regexp.MustCompile(`\b` + regexp.QuoteMeta(y) + `\b`)
	found := false
	for _, dir := range []string{"handlers", "templates"} {
		_ = filepath.WalkDir(c.path(dir), func(p string, e fs.DirEntry, err error) error {
			if err != nil || e.IsDir() || found {
				return nil
			}
			if c.mentions(p, y, word) {
				found = true
			}
			return nil
		})
	}
	return found
}

// listForEach is the for_each of a step looping over the list default x:
// the caller's list when set, else the host's vars file's. present are the
// axis entries that set it. why is set when an entry's list can't be used.
func (c *converter) listForEach(x string) (expr string, present []osFamily, why string) {
	d := c.role.listDefaults[x]
	// Its items would be written into the step (#2220 rescan 23).
	if c.role.secretDefault(x) || c.role.secretDefault(d.src) || c.role.secretVia[d.src] {
		return "", nil, fmt.Sprintf("loops over %q, a list the role sets for each OS family that the converter withholds, so it doesn't write its items into the circuit; set it yourself", x)
	}
	var parts []string
	for _, f := range c.axisFor(osFamilies) {
		items, ok := c.role.familyLists[f.id()][d.src]
		if !ok {
			continue
		}
		seen := map[string]bool{}
		var quoted []string
		for _, it := range items {
			if seen[it] {
				return "", nil, fmt.Sprintf("loops over %q, which %s lists %s in twice, and a step runs once per item", x, f.where(), c.quotedItem(it))
			}
			seen[it] = true
			quoted = append(quoted, hclString(it))
		}
		parts = append(parts, fmt.Sprintf("%s = [%s]", hclString(f.id()), strings.Join(quoted, ", ")))
		present = append(present, f)
	}
	v := d.callerVar(x)
	return fmt.Sprintf("var.%s != null ? var.%s : { %s }[%s]", v, v, strings.Join(parts, ", "), c.axisExpr()), present, ""
}
