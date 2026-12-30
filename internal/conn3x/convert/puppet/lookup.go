// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"crypto/rand"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"github.com/opentofu/opentofu/internal/conn3x/convert/puppet/pp"
)

// hieraDir is the directory beside the circuit it reads Hiera from at plan
// time, as conn3x convert puppet -hiera -out hieradata writes it.
const hieraDir = "hieradata"

// hostPrefix starts the text that stands in the catalog for a value Hiera
// sets per host, which a step reads from host data at plan time.
var hostPrefix = "C3XHIERA" + rand.Text() + "N"

// hostRead is a value Hiera sets per host.
type hostRead struct {
	key   string
	expr  string   // what reads it from host data, with the default
	cands []string // each value a host may get
	must  bool     // a host Hiera doesn't set it for has no default
}

// hieraGap is what a step that takes a class default, or a lookup() of a
// key no level sets, says of the Hiera the converter read: "" when it read
// all of it but keys it says why it left out.
func (c *catalog) hieraGap() string {
	if c.hiera == nil {
		return "the control repo has no hiera.yaml for the converter to read"
	}
	for _, r := range c.hiera.res.Review {
		// Those are of one key, which fromHiera answers for; a pattern or
		// a level may be of any.
		if t := r.Task; t == "key lookup_options" || !strings.HasPrefix(t, "key ") && (!strings.HasPrefix(t, "lookup_options for ") || strings.HasPrefix(t, "lookup_options for ^")) {
			return "no Hiera level the converter read sets it, though one it left for review may"
		}
	}
	return ""
}

// unsetWhy is why a value Puppet needs from Hiera, key, which no level the
// converter read sets, isn't known.
func (c *catalog) unsetWhy(what, key string) string {
	if gap := c.hieraGap(); gap != "" {
		return what + ", so Puppet takes it from Hiera, and " + gap
	}
	return what + ", and no Hiera level the converter read sets " + key + ", so Puppet fails to compile the catalog unless Hiera's global layer on the server sets it"
}

// hieraParam sets class name's parameter p as Puppet's automatic parameter
// lookup does, from Hiera's name::p, and says whether it did; when no level
// the converter read sets it, bind takes the default.
func (s *scope) hieraParam(name string, p pp.Param) bool {
	var def *pp.Value
	defWhy := ""
	if p.Default != nil {
		s.c.whole = true
		d, why, _ := s.reads(*p.Default)
		def, defWhy = &d, why
	}
	v, why, found := s.fromHiera(name+"::"+p.Name, def, defWhy)
	switch {
	case !found:
		return false
	case why != "":
		s.why[p.Name] = why
	default:
		s.vars[p.Name] = v
	}
	return true
}

// lookupCall settles lookup(name[, type[, merge[, default]]]) as Puppet's
// lookup does from the control repo's Hiera.
func (s *scope) lookupCall(v pp.Value) (pp.Value, string) {
	args := v.Items
	switch {
	case s.c.hiera == nil:
		return v, "calls lookup, and the control repo has no hiera.yaml for the converter to read"
	case len(args) == 0 || len(args) > 4:
		return v, "calls lookup with " + plural(len(args), "argument") + ", which the converter doesn't read"
	case args[0].Kind != pp.String || args[0].Items != nil:
		return v, "calls lookup with a key it computes, or with several, which the converter doesn't follow"
	case len(args) > 1 && args[1].Kind != pp.Undef && (args[1].Kind != pp.Type || args[1].Str != "String" || args[1].Items != nil):
		return v, "calls lookup with a data type other than String, or an options hash, which the converter doesn't read"
	case len(args) > 2 && args[2].Kind != pp.Undef && (args[2].Kind != pp.String || args[2].Items != nil || args[2].Str != "first"):
		return v, "calls lookup with a merge other than first, which host data does only by lookup_options, at plan time"
	}
	key := args[0].Str
	var def *pp.Value
	if len(args) > 3 {
		d, why := s.settle(args[3])
		if why != "" {
			return v, why
		}
		def = &d
	}
	out, why, found := s.fromHiera(key, def, "")
	switch {
	case why != "":
		return v, why
	case !found && def == nil:
		return v, s.c.unsetWhy("looks up "+key+" with no default", key)
	case !found && s.c.hieraGap() != "":
		return v, "looks up " + key + ", and " + s.c.hieraGap()
	case !found:
		out = *def
	}
	if len(args) > 1 && args[1].Kind == pp.Type && out.Kind != pp.String {
		return v, "looks up " + key + " as a String, and its value isn't text, so Puppet fails to compile the catalog"
	}
	return out, ""
}

// fromHiera is what Puppet's lookup of key gives on the circuit's hosts: a
// literal when every host gets the same, else a stand-in a step reads from
// host data at plan time, with def, the default, where Hiera doesn't set
// it, or why the converter can't say. found is false when no level the
// converter read sets key. defWhy is why def can't be settled.
func (s *scope) fromHiera(key string, def *pp.Value, defWhy string) (pp.Value, string, bool) {
	h := s.c.hiera
	as := "is looked up in Hiera as " + key + ", which "
	if why := h.left[key]; why != "" {
		return pp.Value{}, as + why, true
	}
	sets := h.keys[key]
	if len(sets) == 0 {
		return pp.Value{}, "", false
	}
	if s.c.hieraGap() != "" {
		return pp.Value{}, as + "a level the converter left for review may set first", true
	}
	if h.merged[key] {
		return pp.Value{}, as + "lookup_options merge across levels, which the converter doesn't follow at convert time", true
	}
	// Highest priority first.
	rank := func(a setAt) int { return slices.Index(h.lines, h.layerOf[a.file]) }
	sort.SliceStable(sets, func(i, j int) bool { return rank(sets[i]) < rank(sets[j]) })
	var cands []string
	every := false
	for _, at := range sets {
		perHost := strings.Contains(h.layerOf[at.file], "{")
		if !perHost && cands == nil {
			// The first level that sets it is every host's.
			v, why := s.settle(toValue(at.val))
			return v, why, true
		}
		t, ok := at.val.(string)
		if !ok {
			return pp.Value{}, as + at.file + " sets to something other than text, and the converter reads a value that differs by host only as text", true
		}
		cands = append(cands, t)
		if !perHost {
			every = true
			break
		}
	}
	keyHCL := string(hclwrite.TokensForValue(cty.StringVal(key)).Bytes())
	values := `provider::conn3x::hostdata("${path.module}/` + hieraDir + `", ` + h.callVars() + `).values`
	expr := values + "[" + keyHCL + "]"
	switch {
	case every || def == nil && defWhy == "":
		// With no default, a host without the key fails the plan, as Puppet
		// fails to compile its catalog.
	case defWhy != "":
		return pp.Value{}, as + "differs by host, and where it's unset Puppet takes the default, which " + defWhy, true
	case def.Kind != pp.String || def.Secret:
		return pp.Value{}, as + "differs by host, and where it's unset Puppet takes the default, which isn't text, or holds a secret", true
	default:
		cands = append(cands, def.Str)
		expr = "lookup(" + values + ", " + keyHCL + ", " + string(hclwrite.TokensForValue(cty.StringVal(def.Str)).Bytes()) + ")"
	}
	slices.Sort(cands)
	ph := hostPrefix + strconv.Itoa(len(s.c.hostReads)) + "X"
	s.c.hostReads[ph] = &hostRead{key: key, expr: expr, cands: slices.Compact(cands), must: !every && def == nil}
	return pp.Value{Kind: pp.String, Str: ph}, "", true
}

// hostWhy is why v, a value Hiera sets per host, can't be read as what
// says, or "" when it isn't one.
func (s *scope) hostWhy(v pp.Value, what string) string {
	if h := s.c.hostReads[v.Str]; h != nil && v.Kind == pp.String {
		return what + ", which Hiera sets per host as " + h.key + ", and the converter reads that at plan time only as the whole value of an attribute"
	}
	return ""
}

// hostAttr is whether attribute k of a resource of typ may read a value
// Hiera sets per host: not one the catalog finds, orders or checks
// resources by, which needs the value at convert time, nor any of an
// exec's, which the catalog checks.
func hostAttr(typ, k string) bool {
	if ok, _, _ := relMeta(k); ok || typ == "exec" || k == namevar(typ) || k == "name" {
		return false
	}
	switch k {
	case "owner", "group", "gid", "groups", "cwd", "user", "source":
		return false
	}
	return true
}

// callVars is the vars provider::conn3x::hostdata fills the hierarchy's
// placeholders with.
func (h *hiera) callVars() string {
	var parts []string
	for _, k := range slices.Sorted(maps.Keys(h.vars)) {
		v := h.vars[k]
		if k == certname {
			v = "each.key"
		}
		parts = append(parts, k+" = "+v)
	}
	if len(parts) == 0 {
		return "{}"
	}
	return "{ " + strings.Join(parts, ", ") + " }"
}

// toValue is a value read from a data file as Puppet holds it.
func toValue(v any) pp.Value {
	switch x := v.(type) {
	case string:
		return pp.Value{Kind: pp.String, Str: x}
	case bool:
		return pp.Value{Kind: pp.Bool, Bool: x}
	case int64:
		return pp.Value{Kind: pp.Int, Int: x, Str: strconv.FormatInt(x, 10)}
	case float64:
		return pp.Value{Kind: pp.Float, Float: x, Str: strconv.FormatFloat(x, 'g', -1, 64)}
	case []any:
		out := pp.Value{Kind: pp.Array, Items: []pp.Value{}}
		for _, e := range x {
			out.Items = append(out.Items, toValue(e))
		}
		return out
	case map[string]any:
		out := pp.Value{Kind: pp.Hash, Items: []pp.Value{}, Keys: []pp.Value{}}
		for _, k := range slices.Sorted(maps.Keys(x)) {
			out.Keys = append(out.Keys, pp.Value{Kind: pp.String, Str: k})
			out.Items = append(out.Items, toValue(x[k]))
		}
		return out
	}
	return pp.Value{Kind: pp.Undef}
}

// hostStep is step for a resource with an attribute Hiera sets per host:
// the step each value a host may get makes must differ from the others
// only in one attribute, which is that value, and then reads host data.
func (c *catalog) hostStep(r *resource) (string, []attr, string) {
	k, hr := "", (*hostRead)(nil)
	for _, n := range slices.Sorted(maps.Keys(r.attrs)) {
		if h := c.hostReads[r.attrs[n].Str]; h != nil && r.attrs[n].Kind == pp.String {
			if hr != nil {
				return "", nil, "sets " + k + " and " + n + " to values Hiera sets per host, and the converter reads one a step at most"
			}
			k, hr = n, h
		}
	}
	if hr == nil || r.why != "" {
		return c.step(r)
	}
	files := maps.Clone(c.res.Files)
	why := ""
	var all [][]attr
	var block string
	var notes []string
	at := -1
	for i, v := range hr.cands {
		cp := *r
		cp.attrs = maps.Clone(r.attrs)
		cp.attrs[k] = pp.Value{Kind: pp.String, Str: v, Secret: convert.LooksSecret(v)}
		cp.notes = slices.Clone(r.notes)
		b, a, w := c.step(&cp)
		if w != "" {
			why = "with the value Hiera gives one host, it " + w
			break
		}
		if i == 0 {
			block, notes = b, cp.notes
		} else if b != block || len(a) != len(all[0]) || !slices.Equal(cp.notes, notes) {
			why = "the step differs by host in more than that value"
			break
		}
		for j := range a {
			if i > 0 && (a[j].k != all[0][j].k || a[j].raw != all[0][j].raw) {
				why = "the step differs by host in more than that value"
			} else if i > 0 && !a[j].v.RawEquals(all[0][j].v) {
				if at >= 0 && at != j {
					why = "the step differs by host in more than that value"
				}
				at = j
			}
		}
		all = append(all, a)
		if why != "" {
			break
		}
	}
	if why == "" && at < 0 && hr.must {
		// The step must fail where the key is unset: it reads the value.
		for j, a := range all[0] {
			if a.raw == "" && a.v.RawEquals(cty.StringVal(hr.cands[0])) {
				if at >= 0 {
					at = -1
					break
				}
				at = j
			}
		}
		if at < 0 {
			why = "the step can't fail on a host Hiera doesn't set it for, where Puppet fails to compile the catalog"
		}
	}
	for i := 0; why == "" && at >= 0 && i < len(all); i++ {
		if a := all[i][at]; a.raw != "" || !a.v.RawEquals(cty.StringVal(hr.cands[i])) {
			why = "the step differs by host in more than that value"
		}
	}
	if why != "" {
		c.res.Files = files
		return "", nil, "takes " + k + " from Hiera's " + hr.key + ", which differs by host, and " + why
	}
	r.notes = notes
	attrs := all[0]
	if at >= 0 {
		attrs[at] = attr{k: attrs[at].k, raw: hr.expr}
		r.notes = append(r.notes, "reads "+k+" from "+hr.key+" in the host data in "+hieraDir+"/ beside the circuit, as Puppet looks it up in Hiera on each host: write that with conn3x convert puppet -hiera -out "+hieraDir+" CONTROL_REPO")
		c.hostUsed = true
	}
	return block, attrs, ""
}

// hostBlocks adds to body what reading host data needs: conn3x named in
// required_providers, and each host's facts when the hierarchy reads them.
func (c *catalog) hostBlocks(body *hclwrite.Body, hosts string) {
	body.AppendNewline()
	// OpenTofu resolves provider::conn3x:: functions only for a provider
	// named in required_providers.
	rp := body.AppendNewBlock("terraform", nil).Body().AppendNewBlock("required_providers", nil).Body()
	rp.SetAttributeValue("conn3x", cty.ObjectVal(map[string]cty.Value{"source": cty.StringVal("terraform.io/builtin/conn3x")}))
	for k := range c.hiera.vars {
		if k == certname {
			continue
		}
		body.AppendNewline()
		convert.Comment(body, "Each host's facts, for the Hiera levels named by them.")
		db := body.AppendNewBlock("data", []string{"conn3x_host", "facts"}).Body()
		db.SetAttributeRaw("for_each", ident(hosts))
		db.AppendNewline()
		ssh := db.AppendNewBlock("ssh", nil).Body()
		ssh.SetAttributeRaw("host", ident("each.value"))
		ssh.SetAttributeRaw("user", ident("var.ssh_user"))
		ssh.SetAttributeRaw("private_key_file", ident("var.ssh_private_key_file"))
		return
	}
}
