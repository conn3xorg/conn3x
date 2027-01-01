// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"fmt"
	"maps"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"
	"gopkg.in/yaml.v3"
)

// Cross-distribution roles load their settings by OS family:
//
//	- include_vars: "{{ ansible_facts.os_family }}.yml"
//
// Conn3x reads each host's family with the conn3x_host data source, so a
// task that reads one of those variables is converted once for each family
// Conn3x supports, with that family's values, and becomes one step whose
// values differ by family:
//
//	name = { debian = "apache2", redhat = "httpd" }[local.os_family[each.key]]
//
// Each family's values go through the module's checks as written values do,
// so a path is proved to be a path on both.

// osFamilies are the families conn3x_host reports, by Ansible's name.
// Values per OS are looked up by an axis of these: the families, or, for a
// role with vars files per release, one entry for each file, with key set
// (see axisOf). file is the vars file the entry's values come from.
type osFamily struct {
	ansible, conn3x, key string
	file                 string   // the files it loads, for messages
	files                []string // under the role, in the order they load
}

// id is what the entry's values are found by: its key, or its family.
func (f osFamily) id() string {
	if f.key != "" {
		return f.key
	}
	return f.conn3x
}

// hosts names the entry's hosts for messages: Debian hosts, or the hosts
// that load a file.
func (f osFamily) hosts() string {
	if f.key != "" {
		return "the hosts that load " + f.file
	}
	return f.ansible + " hosts"
}

// axisFor is the role's axis entries for the hosts in fams: fams itself,
// unless values come from vars files per release.
func (c *converter) axisFor(fams []osFamily) []osFamily {
	if c.role == nil || c.role.axis == nil {
		return fams
	}
	var out []osFamily
	for _, a := range c.role.axis {
		for _, f := range fams {
			if a.conn3x == f.conn3x {
				out = append(out, a)
			}
		}
	}
	return out
}

// axisExpr is the lookup a value per axis entry is written with.
func (c *converter) axisExpr() string {
	if c.role != nil && c.role.versioned {
		return "local.vars_file[each.key]"
	}
	return "local.os_family[each.key]"
}

// where names the entry's file for messages: vars/Debian.yml, say.
func (f osFamily) where() string {
	if f.file != "" {
		return f.file
	}
	return "vars/" + f.ansible + ".yml"
}

var osFamilies = []osFamily{{ansible: "Debian", conn3x: "debian"}, {ansible: "RedHat", conn3x: "redhat"}}

// familyNames lists the per-family variables a task's arguments mention.
func (c *converter) familyNames(args map[string]*yaml.Node, vars map[string]string) []string {
	if c.role == nil || c.role.familyVars == nil {
		return nil
	}
	seen := map[string]bool{}
	var walk func(n *yaml.Node)
	walk = func(n *yaml.Node) {
		if n == nil {
			return
		}
		if n.Kind == yaml.ScalarNode {
			for _, m := range jinja.FindAllStringSubmatch(n.Value, -1) {
				if c.familyName(m[1], vars) {
					seen[m[1]] = true
				}
			}
		}
		for _, k := range n.Content {
			walk(k)
		}
	}
	for _, v := range args {
		walk(v)
	}
	names := make([]string, 0, len(seen))
	for n := range seen {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// familyName reports whether name is one a vars file sets per family, or
// a variable defaulted to one, and not a role default or a task's var.
func (c *converter) familyName(name string, vars map[string]string) bool {
	if _, set := vars[name]; set || c.role.defaults[name] != nil {
		return false
	}
	if _, isDefault := c.role.defaultOf[name]; isDefault {
		return true
	}
	for _, f := range c.axisFor(osFamilies) {
		_, ok := c.role.familyVars[f.id()][name]
		_, unusable := c.role.familyWhy[f.id()][name]
		if ok || unusable {
			return true
		}
	}
	return false
}

var (
	tmplTag    = regexp.MustCompile(`(?s)\{[{%](.*?)[}%]\}`)
	tmplQuoted = regexp.MustCompile(`'[^']*'|"[^"]*"|\.[A-Za-z_][A-Za-z0-9_]*`)
)

// templateNames adds to names the per-family variables a template task's
// role template reads in its tags, so the template gets each family's
// value as an argument would. Text in quotes and a field after a dot
// aren't names.
func (c *converter) templateNames(names []string, args map[string]*yaml.Node, vars map[string]string) []string {
	if c.role == nil || c.role.familyVars == nil {
		return names
	}
	src := scalar(args["src"])
	if m := bareRef.FindStringSubmatch(src); m != nil && c.role.defaults[m[1]] != nil && !c.role.secretDefault(m[1]) {
		src = c.role.defaults[m[1]].value
	}
	srcs := familySrcs(src, "")
	if srcs == nil {
		srcs = []string{src}
	}
	for _, src := range srcs {
		if strings.Contains(src, "{") || !filepath.IsLocal(src) {
			return names
		}
		p := filepath.Join(c.dir, "templates", src)
		if _, folded := c.exactlyNamed(p); folded {
			return names // there only in another case: unread, as the template step leaves it (#2553)
		}
		b, err := c.readFile(p)
		if err != nil {
			return names // the template step says why
		}
		for _, tag := range tmplTag.FindAllStringSubmatch(string(b), -1) {
			for _, n := range tmplName.FindAllString(tmplQuoted.ReplaceAllString(tag[1], " "), -1) {
				if !slices.Contains(names, n) && c.familyName(n, vars) {
					names = append(names, n)
				}
			}
		}
	}
	sort.Strings(names)
	return names
}

// familyValues is vars with each of names set to its value for axis entry
// f, for what runs on every host whatever its family, a handler or a
// probe, and so needs each name as plain text in every family's file.
// task is where it runs, for the include_vars before it; nil for any.
// A name a set_fact defaults to a vars/ value takes that value; caller is
// then vars with each such name set to the caller's variable instead, and
// the rest as in fv. caller is nil when no name is one. With gaps, a name
// f's hosts load no vars file to set is added to it and fv is nil, for a
// precondition that stops those hosts as Ansible does; without, it's why.
func (c *converter) familyValues(task *yaml.Node, f osFamily, names []string, vars map[string]string, what string, gaps *[]string) (fv, caller map[string]string, why string) {
	fv = map[string]string{}
	for k, v := range vars {
		fv[k] = v
	}
	var defaults []string
	for _, n := range names {
		src, ref := n, fmt.Sprintf("%q,", n)
		if y, isDefault := c.role.defaultOf[n]; isDefault {
			src, ref = y, fmt.Sprintf("%q, defaulted by a set_fact to %s,", n, y)
			defaults = append(defaults, n)
		}
		v, ok := c.role.familyVars[f.id()][src]
		if why, unusable := c.role.familyWhy[f.id()][src]; unusable {
			return nil, nil, fmt.Sprintf("refers to %s which %s sets to %s, and %s needs it as plain text for every family", ref, f.where(), why, what)
		}
		if !ok && c.role.defaultMissing[n][f.id()] && gaps != nil {
			*gaps = appendNew(*gaps, n)
			return nil, nil, ""
		}
		if !ok && c.role.defaultMissing[n][f.id()] {
			return nil, nil, fmt.Sprintf("refers to %s which some %s hosts load no vars file to set, so Ansible would stop on them unless the caller sets it, and %s can't stop there yet", ref, f.ansible, what)
		}
		if !ok {
			return nil, nil, fmt.Sprintf("refers to %s which %s doesn't set as plain text, and %s needs it for every family", ref, f.where(), what)
		}
		includes := c.role.unfollowedValueChanges(task, f, n, v)
		if src != n {
			includes = append(includes, c.role.unfollowedValueChanges(task, f, src, v)...)
		}
		if len(includes) > 0 {
			return nil, nil, fmt.Sprintf("refers to %q, which an include_vars the converter doesn't follow (%s) can set to a different value, so its value isn't known until the play runs", n, joinAnd(slices.Compact(slices.Sorted(slices.Values(includes)))))
		}
		// The value would be written into the step (#2220 rescan 23).
		if c.role.secretDefault(n) || c.role.secretDefault(src) || c.role.secretVia[src] || secretDefaultText(n, v) {
			return nil, nil, fmt.Sprintf("refers to %q, a secret the role sets for each OS family, which the converter doesn't write into the circuit; set it yourself", n)
		}
		fv[n] = v
	}
	if len(defaults) == 0 {
		return fv, nil, ""
	}
	caller = maps.Clone(fv)
	for _, n := range defaults {
		caller[n] = refMark("var." + n)
	}
	return fv, caller, ""
}

// mergeFamilies joins one task's steps converted for each of fams, axis
// entries, into steps whose differing string values are looked up with
// expr, by the host's family or the vars file it loads. It returns a
// reason when they differ in anything else.
func mergeFamilies(byFamily map[string][]step, fams []osFamily, expr string) ([]step, string) {
	first := byFamily[fams[0].id()]
	differs := "converts to different steps on Debian and Red Hat hosts, which the converter can't write as one step yet"
	for _, f := range fams[1:] {
		if len(byFamily[f.id()]) != len(first) {
			return nil, differs
		}
	}
	out := make([]step, len(first))
	for i, s := range first {
		out[i] = s
		out[i].attrs = append([]attr(nil), s.attrs...)
		for _, f := range fams[1:] {
			o := byFamily[f.id()][i]
			// suffix only tells several steps of one task apart.
			if o.module != s.module || (o.suffix != s.suffix && len(first) > 1) || len(o.attrs) != len(s.attrs) ||
				fmt.Sprint(o.notes) != fmt.Sprint(s.notes) || fmt.Sprintf("%#v", o.blocks) != fmt.Sprintf("%#v", s.blocks) {
				return nil, differs
			}
		}
		for j, a := range s.attrs {
			vals := map[string]cty.Value{}
			same := true
			if a.key == "vars" && a.raw != "" && s.module == "template" {
				raws := map[string]string{}
				for _, f := range fams {
					raws[f.id()] = byFamily[f.id()][i].attrs[j].raw
				}
				merged, ok := mergeVarsLines(raws, fams, expr)
				if !ok {
					return nil, differs
				}
				out[i].attrs[j] = attr{key: a.key, raw: merged}
				continue
			}
			for _, f := range fams {
				o := byFamily[f.id()][i].attrs[j]
				if o.key != a.key || o.raw != a.raw {
					return nil, differs
				}
				vals[f.id()] = o.val
				same = same && o.val.RawEquals(a.val)
			}
			if same {
				continue
			}
			if a.raw != "" || a.val.Type() != cty.String {
				return nil, differs
			}
			exprs := map[string]string{}
			for _, f := range fams {
				exprs[f.id()] = string(hclwrite.TokensForValue(vals[f.id()]).Bytes())
			}
			out[i].attrs[j] = attr{key: a.key, raw: familyLookup(exprs, fams, expr)}
		}
	}
	return out, ""
}

// familyLookup is the HCL that picks each entry's expression with expr.
func familyLookup(exprs map[string]string, fams []osFamily, expr string) string {
	var parts []string
	for _, f := range fams {
		k := f.id()
		if !hclsyntax.ValidIdentifier(k) {
			k = hclString(k)
		}
		parts = append(parts, k+" = "+exprs[f.id()])
	}
	return "{ " + strings.Join(parts, ", ") + " }[" + expr + "]"
}

// varsLines splits a template step's vars, one name = expr line each, as
// the template writes them.
func varsLines(raw string) ([]string, []string, bool) {
	body, ok := strings.CutPrefix(raw, "{\n")
	body, closed := strings.CutSuffix(body, "\n}")
	if !ok || !closed {
		return nil, nil, false
	}
	var names, exprs []string
	for _, l := range strings.Split(body, "\n") {
		n, e, ok := strings.Cut(l, " = ")
		if !ok || !identifier.MatchString(n) {
			return nil, nil, false
		}
		names, exprs = append(names, n), append(exprs, e)
	}
	return names, exprs, true
}

// mergeVarsLines joins a template step's vars that differ by entry, which
// a vars file's value read in the template makes them: each name whose
// value differs is looked up with expr.
func mergeVarsLines(raws map[string]string, fams []osFamily, expr string) (string, bool) {
	names, first, ok := varsLines(raws[fams[0].id()])
	if !ok {
		return "", false
	}
	all := map[string][]string{}
	for _, f := range fams {
		n, e, ok := varsLines(raws[f.id()])
		if !ok || !slices.Equal(n, names) {
			return "", false
		}
		all[f.id()] = e
	}
	lines := make([]string, len(names))
	for i, n := range names {
		lines[i] = n + " = " + first[i]
		exprs := map[string]string{}
		for _, f := range fams {
			exprs[f.id()] = all[f.id()][i]
		}
		for _, f := range fams {
			if exprs[f.id()] != first[i] {
				lines[i] = n + " = " + familyLookup(exprs, fams, expr)
				break
			}
		}
	}
	return "{\n" + strings.Join(lines, "\n") + "\n}", true
}

// familyHostsValidation checks os in host objects, as the official
// circuits do, for a circuit that reads it.
const familyHostsValidation = `
  validation {
    condition     = alltrue([for h in var.hosts : contains(["debian", "ubuntu", "rocky", "almalinux", "rhel", "fedora"], try(h.os, "debian"))])
    error_message = "A host object's os must be one of debian, ubuntu, rocky, almalinux, rhel or fedora. CentOS Linux reached end of life on 30 June 2024: use Rocky Linux."
  }
}
`

// familyBlocks are what a circuit using per-family values needs: each
// host's facts, and its family, from os in its host object when the caller
// gives one, as for a host that doesn't exist yet.
const familyBlocks = `
# Each host's OS family, for the values the role loads per family. A host
# object's os, such as "ubuntu", is used when given, as for a host this
# plan creates; otherwise its facts are read.
data "conn3x_host" "facts" {
  for_each = var.hosts

  ssh {
    host             = try(each.value.address, each.value)
    port             = try(each.value.port, var.ssh_port)
    user             = try(each.value.user, var.ssh_user)
    host_key         = try(each.value.host_key, null)
    container        = try(each.value.container, null)
    private_key_file = var.ssh_private_key_file
    known_hosts_file = var.ssh_known_hosts_file
    become           = var.ssh_become
  }

  lifecycle {
    postcondition {
      condition     = contains(["debian", "redhat"], self.os_family)
      error_message = "Host ${each.key} is ${self.os_family} family. This circuit picks its values for the Debian and Red Hat families only."
    }
    postcondition {
      condition     = try(local.os_families[each.value.os], self.os_family) == self.os_family
      error_message = "Host ${each.key} is ${self.os_family} family, not what its os says."
    }
  }
}

locals {
  os_families = {
    debian = "debian", ubuntu = "debian",
    rhel = "redhat", rocky = "redhat", almalinux = "redhat", fedora = "redhat",
  }
  os_family = { for name, h in var.hosts : name => try(local.os_families[h.os], data.conn3x_host.facts[name].os_family) }
}
`

// packagesBlocks is what a circuit with a when on ansible_facts.packages
// needs: each host's installed packages, read at plan as package_facts did.
const packagesBlocks = `
# Each host's installed packages, for the steps whose when tests one, as
# package_facts did.
data "conn3x_packages" "facts" {
  for_each = var.hosts

  ssh {
    host             = try(each.value.address, each.value)
    port             = try(each.value.port, var.ssh_port)
    user             = try(each.value.user, var.ssh_user)
    host_key         = try(each.value.host_key, null)
    container        = try(each.value.container, null)
    private_key_file = var.ssh_private_key_file
    known_hosts_file = var.ssh_known_hosts_file
    become           = var.ssh_become
  }
}
`

// packagesFact matches Ansible's ways of naming the installed packages.
const packagesFact = `ansible_facts(?:\.packages|\[["']packages["']\])`

var (
	packageIn      = regexp.MustCompile(`^["']([A-Za-z0-9][A-Za-z0-9.+_:-]*)["'] (in|not in) ` + packagesFact + `$`)
	packageDefined = regexp.MustCompile(`^` + packagesFact + `\[["']([A-Za-z0-9][A-Za-z0-9.+_:-]*)["']\] is (defined|not defined)$`)
)

// packagesWhen reads a when that tests whether one package is installed,
// as 'nginx' in ansible_facts.packages or ansible_facts.packages['nginx']
// is defined, as a step's when over the conn3x_packages data source. ""
// for any other when.
func packagesWhen(n *yaml.Node) string {
	if n == nil || n.Kind != yaml.ScalarNode {
		return ""
	}
	cond, ok := squash(n.Value)
	if !ok {
		return ""
	}
	name, not := "", false
	if m := packageIn.FindStringSubmatch(cond); m != nil {
		name, not = m[1], m[2] == "not in"
	} else if m := packageDefined.FindStringSubmatch(cond); m != nil {
		name, not = m[1], m[2] == "not defined"
	} else {
		return ""
	}
	out := fmt.Sprintf(`contains(keys(data.conn3x_packages.facts[each.key].packages), "%s")`, name)
	if not {
		return "!" + out
	}
	return out
}

// distributionIDs maps Ansible's distribution names to os-release IDs,
// which conn3x_host reads as os_id and a host object's os spells the same.
var distributionIDs = map[string]string{
	"Debian": "debian", "Ubuntu": "ubuntu", "RedHat": "rhel", "Rocky": "rocky", "AlmaLinux": "almalinux",
	"Fedora": "fedora", "CentOS": "centos", "OracleLinux": "ol", "Amazon": "amzn", "Archlinux": "arch",
}

// distributionFact and majorFact match Ansible's ways of naming the
// distribution and its major version.
const (
	distributionFact = `ansible_(?:facts\.distribution|facts\[["']distribution["']\]|distribution)`
	majorFact        = `ansible_(?:facts\.distribution_major_version|facts\[["']distribution_major_version["']\]|distribution_major_version)`
	releaseFact      = `ansible_(?:facts\.distribution_release|facts\[["']distribution_release["']\]|distribution_release)`
	serviceMgrFact   = `ansible_(?:facts\.service_mgr|facts\[["']service_mgr["']\]|service_mgr)`
)

var (
	distributionCompare = regexp.MustCompile(`^` + distributionFact + `\s*(==|!=)\s*["'](\w+)["']$`)
	majorCompare        = regexp.MustCompile(`^` + majorFact + `\s*\|\s*int\s*(==|!=|>=|<=|>|<)\s*(\d+)$`)
	releaseCompare      = regexp.MustCompile(`^` + releaseFact + `\s*(==|!=)\s*["']([\w.-]+)["']$`)
	serviceMgrCompare   = regexp.MustCompile(`^` + serviceMgrFact + `\s*(==|!=)\s*["']([\w.-]+)["']$`)
	// system is platform.system(), the kernel's name: Linux on every host
	// a role's circuit runs on, as its conn3x_host read stops at plan on
	// Windows, and its family is Debian or Red Hat.
	systemLinux = regexp.MustCompile(`^ansible_(?:facts\.system|facts\[["']system["']\]|system)\s*==\s*["']Linux["']$`)
)

// hostFacts are the facts a role task's argument can read, by Ansible's
// name, as the HCL that reads the same value for the step's host. A fact
// conn3x_host spells differently from Ansible maps to its reason instead.
// ansible_os_family is spelled Ansible's way for redhat and debian, and
// fails the plan on any other family conn3x_host reads, such as suse; it
// starts with local.os_family[ for factWord.
var hostFacts = map[string]struct{ expr, why string }{
	"ansible_distribution_release": {expr: "data.conn3x_host.facts[each.key].os_codename"},
	"ansible_service_mgr":          {expr: "data.conn3x_host.facts[each.key].service_manager"},
	"ansible_architecture":         {expr: "data.conn3x_host.facts[each.key].arch"},
	"ansible_os_family":            {expr: `local.os_family[each.key] == "redhat" ? "RedHat" : { debian = "Debian" }[local.os_family[each.key]]`},
	"ansible_distribution":         {why: "which Ansible spells as a name, such as Ubuntu, and conn3x_host's os_id as an os-release ID, such as ubuntu"},
	"ansible_distribution_version": {why: "which on Debian Ansible reads with the point release, such as 12.5, and conn3x_host's os_version without it"},
}

// factSpelling matches {{ ansible_facts.x }} and {{ ansible_facts['x'] }},
// which render reads as {{ ansible_x }}.
var factSpelling = regexp.MustCompile(`\{\{\s*ansible_facts(?:\.(\w+)|\[["'](\w+)["']\])\s*\}\}`)

// factArgs lists, by module, the arguments a fact can go in on top of
// verbatim's: the module checks each with the fact's mark as a plain word,
// which conn3x_host makes sure a fact is.
var factArgs = map[string][]string{"deb822_repository": {"name", "suites"}}

// hostFact is the mark for the fact name in argument key, or "" and why
// it can't be read there.
func (in *input) hostFact(key, name string, inPath bool) (string, string) {
	f := hostFacts[name]
	switch {
	case f.why != "":
		return "", fmt.Sprintf("%s reads the host fact %q, %s", key, name, f.why)
	case inPath:
		return "", fmt.Sprintf("%s reads the host fact %q in a path, which the converter can't check", key, name)
	case !slices.Contains(verbatim[in.mod], key) && !slices.Contains(factArgs[in.mod], key):
		return "", fmt.Sprintf("%s reads the host fact %q, and the converter keeps a fact only where Conn3x uses its value exactly as Ansible does; here it would have to check the value first", key, name)
	case name == "ansible_distribution_release" && in.family != "Debian":
		return "", fmt.Sprintf("%s reads the release codename, which conn3x_host leaves empty on hosts without one, such as Rocky Linux; limit the task to Debian-family hosts with when: ansible_facts.os_family == 'Debian'", key)
	}
	return refMark(f.expr), ""
}

// factWord is s with each fact's mark as a word, for a module's checks.
func factWord(s string) string {
	return marks.ReplaceAllStringFunc(s, func(m string) string {
		if strings.HasPrefix(m, "\x00data.conn3x_host.") || strings.HasPrefix(m, "\x00local.os_family[") {
			return "x"
		}
		return m
	})
}

// hostID and hostMajor are a host's os-release ID, from its host object's
// os when given, as for a host this plan creates, and its major version.
const (
	hostID    = `try(var.hosts[each.key].os, data.conn3x_host.facts[each.key].os_id)`
	hostMajor = `try(tonumber(split(".", data.conn3x_host.facts[each.key].os_version)[0]), 0)` // | int gives 0 for what it can't read
)

// distributionWhen reads a when that compares the host's distribution to a
// name, its major version as a number, or its release codename or service
// manager to a name, as a step's when over the conn3x_host data source, and
// a test that the system is Linux as true. "" for any other when, or a
// distribution name it doesn't know.
func distributionWhen(n *yaml.Node) string {
	if n == nil || n.Kind != yaml.ScalarNode {
		return ""
	}
	cond, ok := squash(n.Value)
	if !ok {
		return ""
	}
	if m := distributionCompare.FindStringSubmatch(cond); m != nil {
		id, ok := distributionIDs[m[2]]
		if !ok {
			return ""
		}
		return fmt.Sprintf(`%s %s "%s"`, hostID, m[1], id)
	}
	if m := majorCompare.FindStringSubmatch(cond); m != nil {
		return fmt.Sprintf("%s %s %s", hostMajor, m[1], m[2])
	}
	if m := releaseCompare.FindStringSubmatch(cond); m != nil {
		return fmt.Sprintf(`data.conn3x_host.facts[each.key].os_codename %s "%s"`, m[1], m[2])
	}
	if m := serviceMgrCompare.FindStringSubmatch(cond); m != nil {
		return fmt.Sprintf(`data.conn3x_host.facts[each.key].service_manager %s "%s"`, m[1], m[2])
	}
	if systemLinux.MatchString(cond) {
		return "true"
	}
	return ""
}

// whenReadsFacts reports whether a role task's when reads facts a step
// can't: any condition in it that mentions one and isn't a family test or
// something whenExpr converts.
func (r *role) whenReadsFacts(w *yaml.Node) bool {
	if w == nil {
		return false
	}
	conds := []*yaml.Node{w}
	if w.Kind == yaml.SequenceNode {
		conds = w.Content
	}
	for _, c := range conds {
		if _, _, family := familyWhen(c); !family && r.whenExpr(c) == "" && readsFacts(c) {
			return true
		}
	}
	return false
}

// defaultTask reports whether node is a set_fact that defaults a variable
// to a per-family one, and which variable.
func (r *role) defaultTask(file string, node *yaml.Node) (string, bool) {
	if r == nil {
		return "", false
	}
	x, ok := r.defaultTasks[taskKey(file, node)]
	return x, ok
}

// taskKey names a task by where it is, since a file read twice, once to
// find the defaults and once to convert, gives different nodes.
func taskKey(file string, n *yaml.Node) string {
	return fmt.Sprintf("%s:%d:%d", file, n.Line, n.Column)
}

// familyFact matches Ansible's ways of naming the host's family.
const familyFact = `ansible_(?:facts\.os_family|facts\[["']os_family["']\]|os_family)`

var (
	familyCompare = regexp.MustCompile(`^` + familyFact + `\s*(==|!=)\s*["'](\w+)["']$`)
	familyIn      = regexp.MustCompile(`^` + familyFact + `\s+(in|not in)\s+\[([^\]]*)\]$`)
	quotedWord    = regexp.MustCompile(`^\s*["'](\w+)["']\s*$`)
)

// familyWhen reads a when that only tests the host's family, as a string or
// a list whose items all must hold. It returns the families it allows, and
// ok false when the when tests anything else. A family Conn3x doesn't run
// on is never a Conn3x host's, so != 'Archlinux' allows both families and
// == 'Archlinux' neither.
func familyWhen(n *yaml.Node) (allowed []osFamily, reason string, ok bool) {
	conds := []string{scalar(n)}
	if n.Kind == yaml.SequenceNode {
		conds = nil
		for _, e := range n.Content {
			if e.Kind != yaml.ScalarNode {
				return nil, "", false
			}
			conds = append(conds, e.Value)
		}
	} else if n.Kind != yaml.ScalarNode {
		return nil, "", false
	}
	in := map[string]bool{"debian": true, "redhat": true}
	known := map[string]string{}
	for _, f := range osFamilies {
		known[f.ansible] = f.conn3x
	}
	for _, c := range conds {
		c, sq := squash(c)
		if !sq {
			return nil, "", false
		}
		var op string
		var names []string
		if names = familyOr(c); names != nil {
			op = "in"
		} else if m := familyCompare.FindStringSubmatch(c); m != nil {
			op, names = map[string]string{"==": "in", "!=": "not in"}[m[1]], []string{m[2]}
		} else if m := familyIn.FindStringSubmatch(c); m != nil {
			op = m[1]
			for _, item := range strings.Split(m[2], ",") {
				w := quotedWord.FindStringSubmatch(item)
				if w == nil {
					return nil, "", false
				}
				names = append(names, w[1])
			}
		} else {
			return nil, "", false
		}
		set := map[string]bool{}
		for _, name := range names {
			if f, ok := known[name]; ok {
				set[f] = true
			}
		}
		for f := range in {
			if set[f] != (op == "in") {
				delete(in, f)
			}
		}
	}
	for _, f := range osFamilies {
		if in[f.conn3x] {
			allowed = append(allowed, f)
		}
	}
	return allowed, "", true
}

// familyOr reads os_family == 'A' or os_family == 'B' ..., as nginx's role
// writes its RedHat check, as the families it names, the same as os_family
// in ['A', 'B']. Anything else in the chain, a != or another fact, gives nil.
func familyOr(c string) []string {
	parts := strings.Split(c, " or ")
	if len(parts) < 2 {
		return nil
	}
	var names []string
	for _, p := range parts {
		m := familyCompare.FindStringSubmatch(strings.TrimSpace(p))
		if m == nil || m[1] != "==" {
			return nil
		}
		names = append(names, m[2])
	}
	return names
}

// familyFile matches an include_tasks of a file named by the host's family,
// such as setup-{{ ansible_os_family }}.yml.
var familyFile = regexp.MustCompile(`^([\w./-]*)\{\{\s*` + familyFact + `\s*\}\}([\w./-]*)$`)

// familyInclude inlines the two ways roles include tasks by family. The
// family is the same for the whole run, so including once and giving each
// task the condition mean the same:
//
//   - include_tasks: setup-{{ ansible_os_family }}.yml, as each Conn3x
//     family's file, its tasks given that family as a when;
//   - include_tasks: setup-RedHat.yml with a when that only tests the
//     family, its tasks given that when.
//
// ok is false when the include isn't one of those; a file that is missing,
// or can't be inlined, goes to review in its place.
func (c *converter) familyInclude(n *yaml.Node, args map[string]*yaml.Node, file string, stack []string) ([]taskAt, bool) {
	if c.role == nil {
		return nil, false
	}
	t := mapping(n)
	for _, k := range sortedKeys(t) {
		if keywords[k] && !importKeys[k] && k != "when" {
			return nil, false
		}
	}
	name := scalar(args["file"])
	if raw := scalar(args["_raw"]); raw != "" && len(args) == 1 {
		name = raw
	} else if len(args) != 1 {
		return nil, false
	}
	if w := t["when"]; w != nil {
		// A fixed file, with a when that only tests the family.
		allowed, _, ok := familyWhen(w)
		if !ok || strings.Contains(name, "{{") {
			return nil, false
		}
		if len(allowed) == 0 {
			if c.neverRun == nil {
				c.neverRun = map[string]bool{}
			}
			c.neverRun[path.Join(path.Dir(file), name)] = true
			return []taskAt{{node: n, file: file, reason: "includes " + name + " with a when no Debian or Red Hat family host meets, so none of it would run"}}, true
		}
		conds := []*yaml.Node{w}
		if w.Kind == yaml.SequenceNode {
			conds = w.Content
		}
		sub, tasks, why := c.importFile(withoutWhen(n), map[string]*yaml.Node{"_raw": {Kind: yaml.ScalarNode, Value: name}}, file, stack)
		if why != "" {
			return []taskAt{{node: n, file: file, reason: why}}, true
		}
		var out []taskAt
		for _, ta := range c.flatten(tasks, sub, append(stack, sub)) {
			if ta.reason == "" {
				for _, cnd := range conds {
					ta.node = withWhen(ta.node, cnd.Value)
				}
			}
			out = append(out, ta)
		}
		return out, true
	}
	m := familyFile.FindStringSubmatch(name)
	if m == nil {
		return nil, false
	}
	var out []taskAt
	for _, f := range osFamilies {
		fname := m[1] + f.ansible + m[2]
		sub, tasks, why := c.importFile(n, map[string]*yaml.Node{"_raw": {Kind: yaml.ScalarNode, Value: fname}}, file, stack)
		if why != "" {
			return []taskAt{{node: n, file: file, reason: fmt.Sprintf("includes a file per family, and for %s hosts it %s", f.ansible, why)}}, true
		}
		cond := fmt.Sprintf("ansible_os_family == '%s'", f.ansible)
		for _, t := range c.flatten(tasks, sub, append(stack, sub)) {
			if t.reason == "" {
				t.node = withWhen(t.node, cond)
			}
			out = append(out, t)
		}
	}
	return out, true
}

// withWhen is a copy of a task with cond added to its when.
func withWhen(task *yaml.Node, cond string) *yaml.Node {
	c := &yaml.Node{Kind: yaml.ScalarNode, Value: cond}
	out := *task
	out.Content = nil
	added := false
	for i := 0; i+1 < len(task.Content); i += 2 {
		k, v := task.Content[i], task.Content[i+1]
		if k.Value == "when" {
			list := &yaml.Node{Kind: yaml.SequenceNode, Line: v.Line}
			if v.Kind == yaml.SequenceNode {
				list.Content = append(list.Content, v.Content...)
			} else {
				list.Content = append(list.Content, v)
			}
			list.Content = append(list.Content, c)
			v, added = list, true
		}
		out.Content = append(out.Content, k, v)
	}
	if !added {
		out.Content = append(out.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: "when"}, c)
	}
	return &out
}

// withoutWhen is a copy of a task without its when.
func withoutWhen(task *yaml.Node) *yaml.Node {
	out := *task
	out.Content = nil
	for i := 0; i+1 < len(task.Content); i += 2 {
		if task.Content[i].Value != "when" {
			out.Content = append(out.Content, task.Content[i], task.Content[i+1])
		}
	}
	return &out
}
