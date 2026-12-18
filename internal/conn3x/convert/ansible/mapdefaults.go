// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"
	"gopkg.in/yaml.v3"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
)

// objectDefault is a role default that's a map of plain values. It becomes
// a variable once a converted when reads it in a form objectWhen knows.
type objectDefault struct {
	values  map[string]string
	numbers map[string]bool
	where   string
	// read are the keys a converted when compares, which a caller's map
	// must have; used is whether any converted when reads it.
	read map[string]bool
	used bool
}

// objectWhy is why a map default stays out of everything but the whens
// objectWhen converts.
const objectWhy = "is a map, which the converter carries over as a variable only for a when that compares one of its keys with text, as x.key == 'text', or counts the keys of an empty one, as x.keys() | length > 0"

// objectMap reads a default that's a map whose keys Ansible reads as the
// converter does and whose values are plain, as plainValue reads them.
func objectMap(n *yaml.Node) (*objectDefault, bool) {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil, false
	}
	o := &objectDefault{values: map[string]string{}, numbers: map[string]bool{}, read: map[string]bool{}}
	for _, kv := range pairs(n) {
		v, number, why := plainValue(kv[1])
		if why != "" || !identifier.MatchString(kv[0].Value) || yaml11NotText(kv[0]) {
			return nil, false
		}
		o.values[kv[0].Value], o.numbers[kv[0].Value] = v, number
	}
	return o, true
}

var (
	objectFieldRe = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_]*) ?(==|!=) ?(?:'([^'\\]*)'|"([^"\\]*)")$`)
	objectKeysRe  = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)\.keys\(\) ?\| ?length ?(==|!=|>=|<=|>|<) ?(\d+)$`)
	// objectUseRe finds the map defaults a converted when reads.
	objectUseRe = regexp.MustCompile(`var\.([A-Za-z_][A-Za-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_]*) [!=]=|keys\(var\.([A-Za-z_][A-Za-z0-9_]*)\)`)
)

// objectWhen is a when on a map default: a key compared with text, which
// the variable's type makes every caller's map have, as Ansible stops on a
// missing one; or the count of keys of an empty one, typed map(string) so
// a caller's keys all count. "" for any other when.
func (r *role) objectWhen(n *yaml.Node) string {
	cond, ok := squash(n.Value)
	if !ok {
		return ""
	}
	if m := objectFieldRe.FindStringSubmatch(cond); m != nil {
		if r.objects[m[1]] == nil || r.objectFieldWhy(m[1], m[2]) != "" {
			return ""
		}
		return fmt.Sprintf(`var.%s.%s %s "%s"`, m[1], m[2], m[3], quoted(m[4]+m[5]))
	}
	if m := objectKeysRe.FindStringSubmatch(cond); m != nil {
		if o := r.objects[m[1]]; o != nil && len(o.values) == 0 {
			return fmt.Sprintf("length(keys(var.%s)) %s %s", m[1], m[2], m[3])
		}
	}
	return ""
}

// objectFieldWhy is why x.f, for the map default x, doesn't convert; ""
// when it does.
func (r *role) objectFieldWhy(x, f string) string {
	o := r.objects[x]
	switch {
	case dictAttrs[f] || strings.HasPrefix(f, "_"):
		return fmt.Sprintf("reads %s.%s, which Jinja finds as a method of the dict, not its key", x, f)
	case !has(o.values, f):
		return fmt.Sprintf("reads %s.%s, a key the role default %s doesn't have, so Ansible would stop there", x, f, x)
	case o.numbers[f]:
		return fmt.Sprintf("reads %s.%s, a number in the role default, and the converter compares only a key whose default is text", x, f)
	}
	return ""
}

// objectAtomWhy is why the condition a, which reads the map default x,
// doesn't convert.
func (r *role) objectAtomWhy(x, a string) string {
	if m := objectFieldRe.FindStringSubmatch(a); m != nil && m[1] == x {
		return r.objectFieldWhy(x, m[2])
	}
	if m := objectKeysRe.FindStringSubmatch(a); m != nil && m[1] == x {
		return fmt.Sprintf("counts the keys of %s, whose role default isn't empty: its variable is an object, which always has every key it declares, so it can't count a caller's", x)
	}
	return fmt.Sprintf("reads the role default %s as %s; it %s", x, a, objectWhy)
}

// objectUses notes the map defaults and keys a converted when reads.
func (r *role) objectUses(cond string) {
	for _, m := range objectUseRe.FindAllStringSubmatch(cond, -1) {
		if o := r.objects[m[1]+m[3]]; o != nil {
			o.used = true
			if m[2] != "" {
				o.read[m[2]] = true
			}
		}
	}
}

// objectVariables writes a variable for each map default a converted when
// reads, and a comment for the others. A caller's map replaces the default
// whole, as in Ansible, so a key a when reads is required and any other
// optional, null where the caller leaves it out; an empty default is
// map(string), which keeps every key a caller sets.
func (r *role) objectVariables(vb *hclwrite.Body, defaultsFile string) {
	for _, k := range slices.Sorted(maps.Keys(r.objects)) {
		o := r.objects[k]
		vb.AppendNewline()
		if !o.used {
			convert.Comment(vb, o.where+" "+objectWhy+". Tasks that use it are marked TODO(convert).")
			continue
		}
		b := vb.AppendNewBlock("variable", []string{k}).Body()
		desc := "From the role's " + defaultsFile + "."
		if len(o.values) == 0 {
			b.SetAttributeRaw("type", rawTokens("map(string)"))
			b.SetAttributeRaw("default", rawTokens("{}"))
		} else {
			var typ []string
			obj := map[string]cty.Value{}
			for _, f := range slices.Sorted(maps.Keys(o.values)) {
				t := "optional(string)"
				if o.read[f] {
					t = "string"
				}
				typ = append(typ, f+" = "+t)
				obj[f] = cty.StringVal(o.values[f])
			}
			b.SetAttributeRaw("type", rawTokens("object({ "+strings.Join(typ, ", ")+" })"))
			if r.secretDefault(k) {
				r.withheld = append(r.withheld, k)
			} else {
				b.SetAttributeValue("default", cty.ObjectVal(obj))
			}
			desc += fmt.Sprintf(" A map you set replaces this one whole, as in Ansible, so it needs %s, which a task reads.", joinAnd(slices.Sorted(maps.Keys(o.read))))
		}
		b.SetAttributeValue("description", cty.StringVal(desc))
	}
}

// mapJinja is the first value of the map n that uses Jinja, "" for none.
func mapJinja(n *yaml.Node) string {
	for _, kv := range pairs(n) {
		if _, _, why := plainValue(kv[1]); why == "a Jinja expression" {
			return kv[1].Value
		}
	}
	return ""
}

// mapLenVariable writes the variable for a list of maps a converted when
// reads only the length of: list(map(string)), so a caller's items can
// have any keys, as Ansible's can.
func (r *role) mapLenVariable(vb *hclwrite.Body, k, defaultsFile string) {
	b := vb.AppendNewBlock("variable", []string{k}).Body()
	b.SetAttributeRaw("type", rawTokens("list(map(string))"))
	items := make([]cty.Value, len(r.maps[k]))
	for i, it := range r.maps[k] {
		obj := map[string]cty.Value{}
		for f, v := range it {
			obj[f] = cty.StringVal(v)
		}
		items[i] = cty.ObjectVal(obj)
	}
	if r.secretDefault(k) {
		r.withheld = append(r.withheld, k)
	} else {
		b.SetAttributeValue("default", cty.TupleVal(items))
	}
	b.SetAttributeValue("description", cty.StringVal("From the role's "+defaultsFile+"."))
}
