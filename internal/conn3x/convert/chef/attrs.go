// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package chef

import (
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"github.com/opentofu/opentofu/internal/conn3x/convert/chef/ruby"
)

// What Cinc 19.4.46 did with the attrs cookbook, on Debian 13 and Rocky
// Linux 10, in testdata/attributes.*.cinc.json, is behind how attributes
// resolve here:
//
//   - Attribute files load cookbook by cookbook, a cookbook's
//     dependencies first, sorted by name at every level whatever order
//     metadata.rb gives, and in each, default.rb first, then the rest
//     sorted by file name, byte by byte.
//   - A read takes the value merged so far, as Chef runs each line, so a
//     resource reads what the recipe set above it, not below.
//   - The same level set again replaces the value. Within default and
//     force_default, and within override and force_override, hashes merge
//     key by key and two arrays become their union, each item once, in
//     order; across default, normal and override, hashes merge and
//     anything else, arrays and nil among them, is replaced.

// levels are Chef's precedence levels below automatic, lowest first, as
// Cinc showed in testdata/repo.cinc.json too: an environment's default
// under a role's, and a role's override under an environment's.
var levels = []string{"default", "env_default", "role_default", "force_default", "normal", "override", "role_override",
	"env_override", "force_override"}

// ohaiKeys are top-level automatic attributes, from Ohai or chef-client,
// which win over every level a cookbook sets and differ by host: those
// Cinc's ohai gave on Debian 13 and Rocky Linux 10, the network and
// cloud ones a host has there, and the ones chef-client sets itself.
//
// shortcut: an Ohai plugin not named here, such as a site's own, could
// set a key a cookbook sets too; extend the list when one is found.
var ohaiKeys = set("block_device", "chef_packages", "cloud", "command", "counters", "cpu", "dmi", "docker", "domain",
	"filesystem", "fips", "fqdn", "hostname", "hostnamectl", "idletime", "idletime_seconds", "init_package", "kernel",
	"keys", "languages", "lsb", "machine_id", "machinename", "memory", "network", "ohai_time", "os", "os_release",
	"os_version", "packages", "platform", "platform_family", "platform_version", "root_group", "shells", "sysconf",
	"time", "uptime", "uptime_seconds", "virtualization", "ipaddress", "ip6address", "macaddress", "current_user",
	"etc", "passwd", "ec2", "gce", "azure", "digital_ocean", "openstack", "linode", "alibaba", "oci", "scaleway",
	"rackspace", "eucalyptus", "vmware", "virtualbox", "lspci", "sessions", "zpools", "systemd_paths", "shard_seed",
	// Set at the automatic level by chef-client itself, not Ohai.
	"name", "chef_environment", "chef_guid", "cookbooks", "recipes", "roles", "expanded_run_list")

// ohaiFacts are Ohai's platform and platform_family by conn3x_host's
// os_id, as Cinc gave them on Debian 13 and Rocky Linux 10. A when on one
// fails the plan for a host whose os_id isn't here, rather than guess.
var ohaiFacts = map[string]map[string]string{
	"platform":        {"debian": "debian", "rocky": "rocky"},
	"platform_family": {"debian": "debian", "rocky": "rhel"},
}

// factExpr is the HCL for Ohai's name on a host, from the circuit's
// conn3x_host data source.
func (c *conv) factExpr(name string) string {
	return fmt.Sprintf(`{ debian = %q, rocky = %q }[data.conn3x_host.%s[each.key].os_id]`, ohaiFacts[name]["debian"], ohaiFacts[name]["rocky"], c.facts)
}

// sym is a Ruby symbol, which Chef keeps apart from text.
type sym string

// unsettled is an attribute whose value the converter can't know, and why.
type unsettled struct {
	path []string
	why  string
}

// attrs are the attributes Chef has set so far in the run, by level.
type attrs struct {
	lv   [9]map[string]any
	auto map[string]any // a node's automatic attributes, over all
	left []unsettled
	// normals are the normal-level sets of the run, each by its file,
	// line, path and place among those alike on the line, found by the
	// passes before this one, with keys their names in order; ran are
	// those this pass has run, nth how many alike it has run, and found
	// says it found one the passes before didn't.
	normals map[string]unsettled
	keys    []string
	ran     map[string]bool
	nth     map[string]int
	found   bool
	cache   map[string]any
}

// maxPasses bounds how often the run is compiled to find its normal
// sets: each pass can find only those a case it leaves unsettled holds.
const maxPasses = 32

// pass starts a pass over the run, knowing normals.
func pass(normals map[string]unsettled) attrs {
	a := attrs{normals: normals, ran: map[string]bool{}, nth: map[string]int{}}
	for k := range normals {
		a.keys = append(a.keys, k)
	}
	sort.Strings(a.keys) // the same reason every time
	return a
}

// merged is the attributes as a read sees them, kept until the next set.
func (a *attrs) merged() map[string]any {
	if a.cache == nil {
		var d, o map[string]any
		for i := range 4 {
			d, o = mergeIn(d, a.lv[i], true), mergeIn(o, a.lv[i+5], true)
		}
		a.cache = mergeIn(mergeIn(mergeIn(d, a.lv[4], false), o, false), a.auto, false)
	}
	return a.cache
}

func mergeIn(a, b map[string]any, union bool) map[string]any {
	out := map[string]any{}
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		switch o := out[k].(type) {
		case map[string]any:
			if m, isMap := v.(map[string]any); isMap {
				v = mergeIn(o, m, union)
			}
		case []any:
			if l, isList := v.([]any); isList && union {
				v = unionOf(o, l)
			}
		}
		out[k] = v
	}
	return out
}

// unionOf is Ruby's a | b, each item found by its canonical form, so it
// stays fast on long lists, of hashes too.
func unionOf(a, b []any) []any {
	var out []any
	seen := map[string]bool{}
	for _, x := range append(append([]any{}, a...), b...) {
		if k := canon(x); !seen[k] {
			seen[k] = true
			out = append(out, x)
		}
	}
	return out
}

// canon is x as text that two values share only when Ruby's eql? holds:
// each kind apart, and a hash's keys sorted, as Ruby compares hashes
// whatever their order.
func canon(x any) string {
	switch x := x.(type) {
	case string:
		return "s" + strconv.Quote(x)
	case sym:
		return "y" + strconv.Quote(string(x))
	case int64:
		return "i" + strconv.FormatInt(x, 10)
	case bool:
		return "b" + strconv.FormatBool(x)
	case float64:
		return "f" + strconv.FormatFloat(x, 'g', -1, 64)
	case []any:
		parts := make([]string, len(x))
		for i, v := range x {
			parts[i] = canon(v)
		}
		return "[" + strings.Join(parts, ",") + "]"
	case map[string]any:
		parts := make([]string, 0, len(x))
		for _, k := range sortedKeys(x) {
			parts = append(parts, strconv.Quote(k)+":"+canon(x[k]))
		}
		return "{" + strings.Join(parts, ",") + "}"
	}
	return "n"
}

func keysOf(path []ruby.Value) []string {
	out := make([]string, len(path))
	for i, k := range path {
		out[i] = k.Str
	}
	return out
}

// nodePath shows path as a read, for a reason.
func nodePath(path []string) string {
	var b strings.Builder
	b.WriteString("node")
	for _, k := range path {
		b.WriteString("['" + quote(k) + "']")
	}
	return b.String()
}

func overlaps(a, b []string) bool {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// read is what Chef reads at path now, or why the converter can't say.
func (c *conv) read(v ruby.Value) (any, string) {
	p := keysOf(v.Path)
	at := fmt.Sprintf("reads %s at line %d, which ", nodePath(p), v.Line)
	// chef-client sets policy_revision only under a policy; elsewhere a
	// cookbook's own policy_revision is read like any attribute.
	if (ohaiKeys[p[0]] || p[0] == "policy_revision" && c.locks != nil) && c.attr.auto[p[0]] == nil {
		return nil, at + "Ohai or chef-client sets at the automatic level, over any level a cookbook sets, and which differs by host"
	}
	c.autoUsed = c.autoUsed || ohaiKeys[p[0]]
	for _, u := range c.attr.left {
		if overlaps(u.path, p) {
			return nil, at + u.why
		}
	}
	// Chef keeps normal attributes on the node, so on every run after the
	// first, a read before a normal set reads what that set wrote.
	for _, k := range c.attr.keys {
		if u := c.attr.normals[k]; !c.attr.ran[k] && overlaps(u.path, p) {
			return nil, at + u.why
		}
	}
	var x any = c.attr.merged()
	for _, k := range p {
		m, ok := x.(map[string]any)
		if !ok {
			return nil, at + "no attribute file or recipe of the run sets"
		}
		if x, ok = m[k]; !ok {
			return nil, at + "no attribute file or recipe of the run sets"
		}
	}
	var left []string
	if _, ok := convert.WithoutSecrets(textOf(x), "", ".", &left); !ok || len(left) > 0 || secretPath(p) {
		return nil, at + "looks like it holds a secret; the converter writes none in the circuit"
	}
	if hasFloat(x) {
		return nil, at + "holds a number with a fraction"
	}
	return x, ""
}

// hasFloat is whether x holds a float, which only node JSON gives, and
// which the converter writes no literal for.
func hasFloat(x any) bool {
	switch x := x.(type) {
	case float64:
		return true
	case []any:
		for _, v := range x {
			if hasFloat(v) {
				return true
			}
		}
	case map[string]any:
		for _, v := range x {
			if hasFloat(v) {
				return true
			}
		}
	}
	return false
}

// textOf is x with each symbol as its text, for the secret checks.
func textOf(x any) any {
	switch x := x.(type) {
	case sym:
		return string(x)
	case map[string]any:
		m := map[string]any{}
		for k, v := range x {
			m[k] = textOf(v)
		}
		return m
	case []any:
		l := make([]any, len(x))
		for i, v := range x {
			l[i] = textOf(v)
		}
		return l
	}
	return x
}

func secretPath(p []string) bool {
	for _, k := range p {
		if convert.Secretish(k) {
			return true
		}
	}
	return false
}

// value is v as Chef holds it in an attribute, with what it reads
// settled now.
func (c *conv) value(v ruby.Value) (any, string) {
	switch v.Kind {
	case ruby.String:
		if v.Parts == nil {
			return v.Str, ""
		}
		var b strings.Builder
		for _, p := range v.Parts {
			if p.Kind == ruby.String {
				b.WriteString(p.Str)
				continue
			}
			x, why := c.value(p)
			if why != "" {
				return nil, why
			}
			switch x := x.(type) {
			case string:
				// Charged before it's copied, as many reads of one large
				// value would make text larger still.
				if !c.hold(0, len(x)) {
					return nil, fmt.Sprintf("puts more in text at line %d than the run may hold", p.Line)
				}
				b.WriteString(x)
			case sym:
				b.WriteString(string(x))
			case int64:
				b.WriteString(strconv.FormatInt(x, 10))
			case bool:
				b.WriteString(strconv.FormatBool(x))
			case nil:
			default:
				return nil, fmt.Sprintf("puts %s, a list or hash, in a string at line %d, which Ruby writes in its own notation", nodePath(keysOf(p.Path)), p.Line)
			}
		}
		return b.String(), ""
	case ruby.Symbol:
		return sym(v.Str), ""
	case ruby.Int:
		return v.Int, ""
	case ruby.Bool:
		return v.Bool, ""
	case ruby.Nil:
		return nil, ""
	case ruby.Array:
		out := []any{}
		for _, it := range v.Items {
			x, why := c.value(it)
			if why != "" {
				return nil, why
			}
			out = append(out, x)
		}
		return out, ""
	case ruby.Hash:
		out := map[string]any{}
		for i, k := range v.Keys {
			if k.Kind != ruby.Symbol && (k.Kind != ruby.String || k.Parts != nil) {
				return nil, fmt.Sprintf("has a hash key at line %d that isn't plain text or a symbol", k.Line)
			}
			x, why := c.value(v.Items[i])
			if why != "" {
				return nil, why
			}
			out[k.Str] = x
		}
		return out, ""
	case ruby.NodeRead:
		x, why := c.read(v)
		return copyOf(x), why
	}
	if v.Kind == ruby.Local {
		return c.value(*c.iter)
	}
	return c.bag(v)
}

func copyOf(x any) any {
	switch x := x.(type) {
	case map[string]any:
		m := map[string]any{}
		for k, v := range x {
			m[k] = copyOf(v)
		}
		return m
	case []any:
		l := make([]any, len(x))
		for i, v := range x {
			l[i] = copyOf(v)
		}
		return l
	}
	return x
}

// assign runs s, which sets an attribute; under is why the converter
// can't say whether Chef runs it.
func (c *conv) assign(rel string, s ruby.Stmt, under string) {
	p := keysOf(s.Path)
	at := fmt.Sprintf("%s sets at line %d", rel, s.Line)
	// Cleared once the level is written, on every way out: the value
	// may read, which fills the cache with what came before this set.
	defer func() { c.attr.cache = nil }()
	if s.Name == "normal" {
		alike := fmt.Sprintf("%s:%d:%s", rel, s.Line, strings.Join(p, "\x00"))
		k := fmt.Sprintf("%s:%d", alike, c.attr.nth[alike])
		c.attr.nth[alike]++
		if _, ok := c.attr.normals[k]; !ok {
			c.attr.normals[k] = unsettled{p, fmt.Sprintf("%s sets at the normal level at line %d, later in the run, and Chef keeps normal attributes on the node, so every run after the first reads that value here", rel, s.Line)}
			c.attr.found = true
		}
		c.attr.ran[k] = true
	}
	if under != "" {
		c.attr.left = append(c.attr.left, unsettled{p, at + ", " + under})
		return
	}
	x, why := c.value(s.Value)
	if why != "" {
		c.attr.left = append(c.attr.left, unsettled{p, at + ", where it " + why})
		return
	}
	lv := 0
	for i, l := range levels {
		if l == s.Name {
			lv = i
		}
	}
	if c.attr.lv[lv] == nil {
		c.attr.lv[lv] = map[string]any{}
	}
	m := c.attr.lv[lv]
	for _, k := range p[:len(p)-1] {
		if m[k] == nil {
			m[k] = map[string]any{}
		}
		sub, ok := m[k].(map[string]any)
		if !ok {
			c.attr.left = append(c.attr.left, unsettled{p, at + ", under a key that holds something other than a hash"})
			return
		}
		m = sub
	}
	m[p[len(p)-1]] = x
}

// mashKey is the Raw of a hash key toRuby writes: the hash was read from
// a node or data bag, a Mash, which a symbol reads as its text.
const mashKey = "mash"

// toRuby is x as the literal a recipe could have written in its place.
func toRuby(x any, line int) ruby.Value {
	v := ruby.Value{Line: line}
	switch x := x.(type) {
	case string:
		v.Kind, v.Str = ruby.String, x
	case sym:
		v.Kind, v.Str = ruby.Symbol, string(x)
	case int64:
		v.Kind, v.Int, v.Raw = ruby.Int, x, strconv.FormatInt(x, 10)
	case bool:
		v.Kind, v.Bool = ruby.Bool, x
	case []any:
		v.Kind = ruby.Array
		for _, it := range x {
			v.Items = append(v.Items, toRuby(it, line))
		}
	case map[string]any:
		v.Kind = ruby.Hash
		for _, k := range sortedKeys(x) {
			v.Keys = append(v.Keys, ruby.Value{Kind: ruby.String, Line: line, Str: k, Raw: mashKey})
			v.Items = append(v.Items, toRuby(x[k], line))
		}
	default:
		v.Kind = ruby.Nil
	}
	return v
}

func sortedKeys(m map[string]any) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// subst is v with each attribute it reads put in as a literal, or why
// it can't be.
func (c *conv) subst(v ruby.Value) (ruby.Value, string) {
	switch {
	case v.Kind == ruby.NodeRead || v.Kind == ruby.DataBag || v.Kind == ruby.Local || v.Kind == ruby.String && v.Parts != nil:
		x, why := c.value(v)
		if s, ok := x.(string); why == "" && ok && convert.LooksSecret(s) {
			why = fmt.Sprintf("puts an attribute in text at line %d that then looks like it holds a secret; the converter writes none in the circuit", v.Line)
		}
		return toRuby(x, v.Line), why
	case v.Kind == ruby.Array || v.Kind == ruby.Hash:
		out := v
		out.Items, out.Keys = make([]ruby.Value, len(v.Items)), make([]ruby.Value, len(v.Keys))
		for i := range v.Items {
			var why string
			if out.Items[i], why = c.subst(v.Items[i]); why != "" {
				return v, why
			}
		}
		for i := range v.Keys {
			var why string
			if out.Keys[i], why = c.subst(v.Keys[i]); why != "" {
				return v, why
			}
		}
		return out, ""
	}
	return v, ""
}

// resolve is s, a resource, with what it reads from attributes settled,
// as Chef does where it compiles s, or why it can't be.
func (c *conv) resolve(s ruby.Stmt) (ruby.Stmt, string) {
	args := func(vs []ruby.Value) ([]ruby.Value, string) {
		out := make([]ruby.Value, len(vs))
		for i, v := range vs {
			var why string
			if out[i], why = c.subst(v); why != "" {
				return nil, why
			}
		}
		return out, ""
	}
	out := s
	var why string
	if out.Args, why = args(s.Args); why != "" {
		return s, why
	}
	out.Body = make([]ruby.Stmt, len(s.Body))
	for i, p := range s.Body {
		out.Body[i] = p
		if out.Body[i].Args, why = args(p.Args); why != "" {
			return s, why
		}
	}
	return out, ""
}

// cond is the HCL for a branch's test on the host's facts; or, where
// it's on an attribute the run sets, whether it holds, as known 1 or -1;
// or why the converter can't say.
func (c *conv) cond(t *ruby.Cond) (hcl string, known int, why string) {
	fact, vals := "", t.Values
	switch t.Func {
	case "platform?":
		fact = "platform"
	case "platform_family?":
		fact = "platform_family"
	default:
		p := keysOf(t.Subject.Path)
		if len(p) == 1 && ohaiFacts[p[0]] != nil {
			fact = p[0]
			break
		}
		at := fmt.Sprintf("is in a case at line %d on %s, which ", t.Subject.Line, nodePath(p))
		if ohaiKeys[p[0]] && c.attr.auto == nil {
			return "", 0, at + "the converter doesn't map to a host fact; it maps platform and platform_family"
		}
		x, why := c.read(*t.Subject)
		if why != "" {
			return "", 0, fmt.Sprintf("is in a case at line %d that %s", t.Subject.Line, why)
		}
		for _, v := range vals {
			// Ruby's ===, as case tests, is == for these.
			if w, _ := c.value(v); reflect.DeepEqual(w, x) {
				return "", 1, ""
			}
		}
		return "", -1, ""
	}
	if v, ok := c.plat[fact]; ok {
		// Every node of the circuit gives the same, so Chef takes the same
		// branch on each.
		c.autoUsed, known = true, -1
		for _, x := range vals {
			if x.Kind == ruby.String && x.Str == v {
				known = 1
			}
		}
		if t.Not {
			known = -known
		}
		return "", known, ""
	}
	// A symbol or number never equals the text Ohai gives.
	var names []string
	for _, v := range vals {
		if v.Kind == ruby.String {
			names = append(names, string(hclwrite.TokensForValue(cty.StringVal(v.Str)).Bytes()))
		}
	}
	switch {
	case names == nil && t.Not:
		return "", 1, ""
	case names == nil:
		return "", -1, ""
	case len(names) == 1:
		hcl = c.factExpr(fact) + " == " + names[0]
	default:
		hcl = "contains([" + strings.Join(names, ", ") + "], " + c.factExpr(fact) + ")"
	}
	if t.Not {
		hcl = "!(" + hcl + ")"
	}
	return hcl, 0, ""
}

// and joins conditions, each in parentheses where it has more than one.
func and(conds ...string) string {
	var parts []string
	for _, c := range conds {
		if c != "" {
			parts = append(parts, c)
		}
	}
	if len(parts) == 1 {
		return parts[0]
	}
	for i, p := range parts {
		parts[i] = "(" + p + ")"
	}
	return strings.Join(parts, " && ")
}

// walk compiles ss, from the recipe or attribute file rel, as Chef does,
// in order: each resource, with the when its platform branches give it,
// and each attribute set. why is why the converter can't say whether
// Chef runs ss at all.
func (c *conv) walk(rel string, ss []ruby.Stmt, when, why string) error {
	for _, s := range ss {
		switch {
		case c.full:
			// The run goes to review, and nothing more is read for it.
			return nil
		case s.Kind == ruby.Assign:
			under := ""
			if why != "" {
				under = "where it " + why
			} else if when != "" {
				under = "in an if or case on the platform, which differs by host"
			}
			c.assign(rel, s, under)
		case s.Kind == ruby.If:
			var prev []string
			unknown := why
			for _, b := range s.Branches {
				h, known := "", 1
				if b.Cond != nil && unknown == "" {
					h, known, unknown = c.cond(b.Cond)
				}
				switch {
				case unknown != "":
					known = 0
				case known < 0:
					continue
				}
				conds := []string{when}
				for _, p := range prev {
					conds = append(conds, "!("+p+")")
				}
				if err := c.walk(rel, b.Body, and(append(conds, h)...), unknown); err != nil {
					return err
				}
				if known > 0 && unknown == "" {
					break
				}
				if h != "" {
					prev = append(prev, h)
				}
			}
		case s.Kind == ruby.Each:
			// Chef runs the body once for each item, in order, as if written
			// out, as Cinc did; a for_each step's items have no order.
			for _, v := range s.Args[0].Items {
				c.iter = &v
				if err := c.walk(rel, s.Body, when, why); err != nil {
					return err
				}
			}
			c.iter = nil
		case s.Name == "include_recipe":
			m := recipeName.FindStringSubmatch(s.Args[0].Str)
			if m[2] == "" {
				m[2] = "default"
			}
			if c.books[m[1]] == nil {
				return fmt.Errorf("%s line %d includes %s, but %s isn't the cookbook converted or one it depends on, so Chef can't find it", rel, s.Line, quote(s.Args[0].Str), quote(m[1]))
			}
			if err := c.recipe(m[1], m[2]); err != nil {
				return err
			}
		default:
			it := item{rel: rel, s: s, raw: s, when: when, why: why}
			if why == "" {
				var w string
				if it.s, w = c.resolve(s); w != "" {
					it.why = w
				}
			}
			// Charged before the step is made, which copies and scans what
			// it holds.
			if !c.hold(1, size([]ruby.Stmt{it.s})+c.readSource(rel, it.s)) {
				return nil
			}
			c.items = append(c.items, it)
		}
	}
	return nil
}
