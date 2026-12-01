// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/hashicorp/hcl/v2/hclwrite"
	"gopkg.in/yaml.v3"
)

// Roles that load vars/<family>.yml usually let the caller override each
// setting, with the family's value as the default:
//
//	- set_fact:
//	    nginx_user: "{{ __nginx_user }}"
//	  when: nginx_user is not defined
//
// That becomes a variable the caller can set, null by default, and each use
// of it a choice between the two:
//
//	owner = var.nginx_user != null ? var.nginx_user : { debian = "www-data", redhat = "nginx" }[local.os_family[each.key]]
//
// A caller's value isn't known when converting, so, as with a role default,
// it's kept only where Conn3x uses it exactly as Ansible does.

var bareRef = regexp.MustCompile(`^\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}$`)

// familyDefaults finds the set_fact tasks that default a variable to a
// per-family one. It returns them by task, and the per-family name each
// variable defaults to.
func (c *converter) familyDefaults(tasks []taskAt, vars map[string]string) (map[string]string, map[string]string, map[string]map[string]bool) {
	nodes, alias, missing := map[string]string{}, map[string]string{}, map[string]map[string]bool{}
	r := c.role
	if r == nil || r.familyVars == nil {
		return nodes, alias, missing
	}
	for _, ta := range tasks {
		n := ta.node
		t := mapping(n)
		want := 2
		if t["name"] != nil {
			want = 3
		}
		sf, when := t["set_fact"], t["when"]
		if sf == nil {
			sf = t["ansible.builtin.set_fact"]
		}
		if len(t) != want || sf == nil || when == nil {
			continue
		}
		kv := pairs(sf)
		if len(kv) != 1 || kv[0][1].Kind != yaml.ScalarNode {
			continue
		}
		x := kv[0][0].Value
		m := bareRef.FindStringSubmatch(kv[0][1].Value)
		if m == nil || !identifier.MatchString(x) || reserved[x] || r.defaults[x] != nil || has(vars, x) {
			continue
		}
		if ok, _ := c.defaultWhen(ta, x, tasks); !ok {
			continue
		}
		// An entry whose file doesn't set it is a host Ansible stops on
		// unless the caller sets x, as the steps' precondition says. One
		// that sets it must exist, or there's nothing to default to.
		gaps, some := map[string]bool{}, false
		for _, f := range c.axisFor(osFamilies) {
			if _, ok := r.familyVars[f.id()][m[1]]; ok {
				some = true
			} else {
				gaps[f.id()] = true
			}
		}
		// A gap is only a host Ansible stops on when no file the converter
		// doesn't follow sets the value.
		if !some || (len(gaps) > 0 && !r.gapTrusted(m[1])) {
			continue
		}
		nodes[taskKey(ta.file, n)], alias[x] = x, m[1]
		if len(gaps) > 0 {
			missing[x] = gaps
		}
	}
	return nodes, alias, missing
}

// defaultWhen reports whether the when of ta, a set_fact of x, is
// x is not defined, perhaps with other conditions every other task that
// reads x has too, as the when an include gives each task in its file:
// where those don't hold, nothing reads x, so its value there doesn't
// matter. more is set when the when has such conditions.
func (c *converter) defaultWhen(ta taskAt, x string, tasks []taskAt) (ok, more bool) {
	whens := func(n *yaml.Node) []*yaml.Node {
		if w := mapping(n)["when"]; w == nil || w.Kind == yaml.SequenceNode {
			return seq(w)
		}
		return []*yaml.Node{mapping(n)["when"]}
	}
	// A quote left open keeps its text, which matches only itself.
	norm := func(n *yaml.Node) string { s, _ := squash(scalar(n)); return s }
	var extra []string
	own := false
	for _, cn := range whens(ta.node) {
		if s := norm(cn); s == x+" is not defined" && !own {
			own = true
		} else {
			extra = append(extra, s)
		}
	}
	if !own || len(extra) == 0 {
		return own, false
	}
	followed := map[string]bool{}
	for _, t := range tasks {
		followed[t.file] = true
	}
	if len(c.mentioningFiles(x, followed)) > 0 {
		return false, true // a template, handler or vars file reads it
	}
	for _, t := range tasks {
		if t.node == ta.node || !bareMentions(t.node, x) {
			continue
		}
		has := map[string]bool{}
		for _, cn := range whens(t.node) {
			has[norm(cn)] = true
		}
		for _, e := range extra {
			if !has[e] {
				return false, true
			}
		}
	}
	return true, true
}

// familyValueWhy says why a set_fact of x from src, a value the role's vars
// files set, isn't a default the converter keeps, or "" when src isn't one
// it reads.
func (r *role) familyValueWhy(x, src string) string {
	if r.familyVars == nil || len(r.varFiles[src]) == 0 {
		return ""
	}
	gap := false
	for _, f := range r.axis {
		_, list := r.familyLists[f.id()][src]
		if why := r.familyWhy[f.id()][src]; why != "" && !list {
			return fmt.Sprintf("builds %s from %q, which %s sets to %s, and the converter carries a vars/ value over only as plain text or a list of it", x, src, f.where(), why)
		}
		_, ok := r.familyVars[f.id()][src]
		gap = gap || !ok && !list
	}
	if gap && !r.gapTrusted(src) {
		return fmt.Sprintf("builds %s from %q, which some hosts' vars files don't set, and an include_vars the converter doesn't follow could set it there", x, src)
	}
	for _, f := range r.axis {
		if _, list := r.familyLists[f.id()][src]; list && gap {
			return fmt.Sprintf("builds %s from %q, a list some hosts' vars files don't set, under a when with more conditions; a step's loop reads its items on every host before its when skips any, so the plan would stop where Ansible skips the read", x, src)
		}
	}
	return fmt.Sprintf("builds %s from %q, a value from the role's vars files, and the converter keeps one only where the set_fact's when is %s is not defined, plus conditions every task that reads %s has too", x, src, x, x)
}

// callerKeys checks that a task uses a caller-set variable only where its
// value goes through unchanged, and returns the reason if not.
func callerKeys(mod string, args map[string]*yaml.Node, names []string, alias map[string]string) string {
	for k, v := range args {
		for _, n := range names {
			if _, isDefault := alias[n]; !isDefault || !mentions(v, n) {
				continue
			}
			ok := false
			for _, vk := range verbatim[mod] {
				ok = ok || vk == k
			}
			if !ok {
				return fmt.Sprintf("%s refers to %q, which the caller can set, and the converter keeps a caller's value only where Conn3x uses it exactly as Ansible does; here it would have to check the value first", k, n)
			}
		}
	}
	return ""
}

func mentions(n *yaml.Node, name string) bool {
	if n == nil {
		return false
	}
	if n.Kind == yaml.ScalarNode {
		for _, m := range jinja.FindAllStringSubmatch(n.Value, -1) {
			if m[1] == name {
				return true
			}
		}
	}
	for _, k := range n.Content {
		if mentions(k, name) {
			return true
		}
	}
	return false
}

// withCaller wraps each attribute that carries a caller-set variable in the
// caller run: the caller's value when set, else the family's.
func withCaller(merged []step, callerByFamily map[string][]step, alias map[string]string, fams []osFamily) ([]step, string) {
	first := callerByFamily[fams[0].id()]
	if len(first) != len(merged) {
		return nil, "converts to different steps when the caller sets a value, which the converter can't write as one step yet"
	}
	for i := range merged {
		for _, f := range fams[1:] {
			if len(callerByFamily[f.id()]) != len(first) || len(callerByFamily[f.id()][i].attrs) != len(first[i].attrs) {
				return nil, "converts to different steps when the caller sets a value, which the converter can't write as one step yet"
			}
		}
		if len(first[i].attrs) != len(merged[i].attrs) {
			return nil, "converts to different steps when the caller sets a value, which the converter can't write as one step yet"
		}
		for j, a := range first[i].attrs {
			var used []string
			for x := range alias {
				if regexp.MustCompile(`\bvar\.` + regexp.QuoteMeta(x) + `\b`).MatchString(a.raw) {
					used = append(used, x)
				}
			}
			if len(used) == 0 {
				continue
			}
			if a.key == "vars" && merged[i].module == "template" {
				raw, why := callerVarsLines(merged[i].attrs[j].raw, callerByFamily, i, j, alias, fams)
				if why != "" {
					return nil, why
				}
				merged[i].attrs[j].raw = raw
				continue
			}
			if len(used) > 1 {
				return nil, a.key + " combines several values the caller can set, which the converter can't write yet"
			}
			for _, f := range fams[1:] {
				if o := callerByFamily[f.id()][i].attrs[j]; o.raw != a.raw {
					return nil, a.key + " mixes a value the caller can set with ones that differ by family, which the converter can't write yet"
				}
			}
			fam := merged[i].attrs[j]
			famExpr := fam.raw
			if famExpr == "" {
				famExpr = strings.TrimSpace(string(hclwrite.TokensForValue(fam.val).Bytes()))
			}
			merged[i].attrs[j] = attr{key: a.key, raw: fmt.Sprintf("var.%s != null ? %s : %s", used[0], a.raw, famExpr)}
		}
	}
	return merged, ""
}

// callerVarsLines is withCaller for a template step's vars, a line for
// each name: a line that carries a caller-set variable picks the caller's
// value when set, else the family's line in merged.
func callerVarsLines(merged string, callerByFamily map[string][]step, i, j int, alias map[string]string, fams []osFamily) (string, string) {
	names, famExprs, ok := varsLines(merged)
	differs := "converts to a template step whose vars differ when the caller sets a value, which the converter can't write yet"
	if !ok {
		return "", differs
	}
	_, callerExprs, ok := varsLines(callerByFamily[fams[0].id()][i].attrs[j].raw)
	if !ok || len(callerExprs) != len(names) {
		return "", differs
	}
	lines := make([]string, len(names))
	for k, n := range names {
		lines[k] = n + " = " + famExprs[k]
		var used []string
		for x := range alias {
			if regexp.MustCompile(`\bvar\.` + regexp.QuoteMeta(x) + `\b`).MatchString(callerExprs[k]) {
				used = append(used, x)
			}
		}
		if len(used) == 0 {
			continue
		}
		if len(used) > 1 {
			return "", n + " in vars combines several values the caller can set, which the converter can't write yet"
		}
		for _, f := range fams[1:] {
			_, e, ok := varsLines(callerByFamily[f.id()][i].attrs[j].raw)
			if !ok || len(e) != len(names) || e[k] != callerExprs[k] {
				return "", n + " in vars mixes a value the caller can set with ones that differ by family, which the converter can't write yet"
			}
		}
		lines[k] = fmt.Sprintf("%s = var.%s != null ? %s : %s", n, used[0], callerExprs[k], famExprs[k])
	}
	return "{\n" + strings.Join(lines, "\n") + "\n}", ""
}

// srcNames is templateNames for a src built from per-family values, as
// geerlingguy.ntp's "{{ ntp_config_file | basename }}.j2": each axis
// entry's values fill src in, and the template it names adds the names it
// reads, such as ntp_driftfile, so each entry's run has their values.
func (c *converter) srcNames(names []string, args map[string]*yaml.Node, vars map[string]string) []string {
	if c.role == nil || c.role.familyVars == nil || !strings.Contains(scalar(args["src"]), "{") {
		return names
	}
	for _, f := range c.axisFor(osFamilies) {
		fv := map[string]string{}
		for k, v := range vars {
			fv[k] = v
		}
		for _, n := range names {
			src := n
			if y, isDefault := c.role.defaultOf[n]; isDefault {
				src = y
			}
			if v, ok := c.role.familyVars[f.id()][src]; ok {
				fv[n] = v
			}
		}
		src := c.input("template", args, fv, nil).str("src")
		names = c.templateNames(names, map[string]*yaml.Node{"src": {Kind: yaml.ScalarNode, Value: src}}, vars)
	}
	return names
}
