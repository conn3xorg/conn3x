// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"crypto/rand"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"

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
	// as is the variable an assignment outside any branch gave it to,
	// and where, for unreadHost; read is whether a template printed it.
	as   string
	file string
	line int
	read bool
}

// hieraGap is what a step that takes a class default, or a lookup() of a
// key no level sets, says of the Hiera the converter read: "" when it read
// all of it but keys it says why it left out.
func (c *catalog) hieraGap() string {
	if c.hiera == nil {
		return "the control repo has no hiera.yaml for the converter to read"
	}
	return c.hiera.gap()
}

// gap is why a level or lookup_options the converter left for review may
// set a key it read, or "".
func (h *hiera) gap() string {
	// Only what's been added since the last call is read.
	for ; h.gapAt < len(h.res.Review) && h.gapWhy == ""; h.gapAt++ {
		// Those are of one key, which fromHiera answers for; a pattern or
		// a level may be of any.
		// A file only an item host data can't fill names is read past by
		// the host's items, which linePaths says of.
		if t := h.res.Review[h.gapAt].Task; t == "key lookup_options" || t != unnamedFile && !strings.HasPrefix(t, "key ") && (!strings.HasPrefix(t, "lookup_options for ") || strings.HasPrefix(t, "lookup_options for ^")) {
			h.gapWhy = "no Hiera level the converter read sets it, though one it left for review may"
		}
	}
	return h.gapWhy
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
	v, why, found := s.fromHiera(name+"::"+p.Name, def, defWhy, true)
	switch {
	case !found && s.c.hieraGap() != "":
		s.why[p.Name] = "is " + name + "'s parameter $" + p.Name + ", which Puppet looks up in Hiera as " + name + "::" + p.Name + " before it takes the default, and " + s.c.hieraGap()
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
	case len(args) < 4 && (len(args) > 1 && args[1].Kind == pp.Undef || len(args) > 2 && args[2].Kind == pp.Undef):
		// Only lookup's 4-argument form takes undef for these.
		s.c.refusals++
		return v, "calls lookup with undef as the data type or the merge and no default, which Puppet refuses, so it fails to compile the catalog"
	case len(args) > 1 && args[1].Kind != pp.Undef && (args[1].Kind != pp.Type || args[1].Items != nil || args[1].Str != "String" && untextual[args[1].Str] == ""):
		return v, untyped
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
	out, why, found := s.fromHiera(key, def, "", false)
	switch {
	case why != "":
		return v, why
	case !found && def == nil:
		if s.c.hieraGap() == "" {
			s.c.refusals++
		}
		return v, s.c.unsetWhy("looks up "+key+" with no default", key)
	case !found && s.c.hieraGap() != "":
		return v, "looks up " + key + ", and " + s.c.hieraGap()
	case !found:
		out = *def
	}
	if len(args) > 1 && args[1].Kind == pp.Type && args[1].Str != "String" {
		t, is := args[1].Str, kinds[out.Kind]
		if is != "" && is != untextual[t] && (t != "Numeric" || out.Kind != pp.Int && out.Kind != pp.Float) && s.hostWhy(out, "it") == "" {
			// Puppet converts neither, not even an Integer to a Float.
			s.c.refusals++
			of := "its value"
			if !found {
				of = "its default"
			}
			return v, "looks up " + key + " as " + untextual[t] + ", and " + of + " is " + is + ", so Puppet fails to compile the catalog"
		}
		return v, untyped
	}
	if len(args) > 1 && args[1].Kind == pp.Type && out.Kind != pp.String {
		s.c.refusals++
		return v, "looks up " + key + " as a String, and its value isn't text, so Puppet fails to compile the catalog"
	}
	return out, ""
}

// untyped is why lookupCall doesn't read a lookup with a data type other
// than String.
const untyped = "calls lookup with a data type other than String, or an options hash, which the converter doesn't read"

// untextual are the data types no text is of, so a lookup with one of
// them fails where Hiera's value is text; with an article, to name them.
var untextual = map[string]string{"Integer": "an Integer", "Float": "a Float", "Numeric": "a Numeric", "Boolean": "a Boolean"}

// kinds name the kinds of value a lookup() with one of untextual's types
// may get, each as untextual names the type it is of.
var kinds = map[pp.Kind]string{pp.String: "text", pp.Int: "an Integer", pp.Float: "a Float", pp.Bool: "a Boolean", pp.Undef: "undef", pp.Array: "an array", pp.Hash: "a hash"}

// maxHostValues bounds the levels and files a key is read from, each a
// step to make per resource that reads it.
const maxHostValues = 5_000

// maxHostSteps bounds the steps made for all the values hosts may get.
const maxHostSteps = 200_000

// fromHiera is what Puppet's lookup of key gives on the circuit's hosts: a
// literal when every host gets the same, else a stand-in a step reads from
// host data at plan time, with def, the default, where Hiera doesn't set
// it, or why the converter can't say. found is false when no level the
// converter read sets key. defWhy is why def can't be settled. auto is for
// an automatic parameter lookup, which takes the default for a ~ in Hiera,
// where lookup() returns undef, as OpenVox did.
func (s *scope) fromHiera(key string, def *pp.Value, defWhy string, auto bool) (pp.Value, string, bool) {
	h := s.c.hiera
	as := "is looked up in Hiera as " + key + ", which "
	key, dig, why := splitKey(key)
	if why != "" {
		return pp.Value{}, as + why, true
	}
	if why := h.left[key]; why != "" {
		return pp.Value{}, as + why, true
	}
	sets := h.keys[key]
	if why := h.hostWhy[key]; why != "" {
		// Only the host's lookup fills it, which needs its facts.
		if s.c.facts == nil || s.c.hieraGap() != "" || h.merged[key] {
			return pp.Value{}, as + why, true
		}
		// The data as written: filled values are filled once already.
		sets = append(slices.Clone(h.plain[key]), h.raw[key]...)
		if v, why, found, ok := s.hieraOnHosts(key, dig, sets, auto, true); ok {
			return v, why, found
		}
		return pp.Value{}, as + "differs by host once interpolated, and the converter fills interpolations only at convert time", true
	}
	if len(sets) == 0 && s.c.facts != nil && len(h.lists) > 0 && s.c.hieraGap() == "" {
		// A file an item of a mapped list names that the converter
		// doesn't read may set it: the host's items say whether one does.
		if v, why, found, ok := s.hieraOnHosts(key, dig, nil, auto, false); ok {
			return v, why, found
		}
	}
	if len(sets) == 0 {
		if why := h.mappedWhy(nil); why != "" {
			return pp.Value{}, as + why, true
		}
		return pp.Value{}, "", false
	}
	if len(sets) > maxHostValues {
		return pp.Value{}, as + "is set in more than " + strconv.Itoa(maxHostValues) + " data files, more than the converter compares", true
	}
	if def != nil && s.hostWhy(*def, "") != "" {
		return pp.Value{}, as + "has a default that Hiera sets per host, which the converter doesn't read as a default", true
	}
	if s.c.hieraGap() != "" {
		return pp.Value{}, as + "a level the converter left for review may set first", true
	}
	if h.merged[key] {
		return pp.Value{}, as + "lookup_options merge across levels, which the converter doesn't follow at convert time", true
	}
	if s.c.facts != nil {
		if v, why, found, ok := s.hieraOnHosts(key, dig, sets, auto, false); ok {
			return v, why, found
		}
	}
	if why := h.mappedWhy(sets); why != "" {
		return pp.Value{}, as + why, true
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
			v, found, why := digValue(at.val, dig)
			switch {
			case why != "":
				return pp.Value{}, as + why, true
			case !found || v == nil && auto:
				return pp.Value{}, "", false
			}
			pv, why := s.settle(toValue(v))
			return pv, why, true
		}
		t, ok := at.val.(string)
		switch {
		case len(dig) > 0:
			return pp.Value{}, as + "differs by host, and the converter reads a dotted key only from a value every host gets", true
		case at.val == nil:
			return pp.Value{}, as + at.file + " sets to ~, where other hosts get another value, which the converter doesn't read per host", true
		case !ok:
			return pp.Value{}, as + at.file + " sets to something other than text, and the converter reads a value that differs by host only as text", true
		}
		cands = append(cands, t)
		if !perHost {
			every = true
			break
		}
	}
	if len(h.lists) > 0 {
		// Host data reads such a level only from a list passed by hand.
		return pp.Value{}, as + "differs by host, and the hierarchy maps a list fact with mapped_paths, which conn3x_host doesn't read for host data at plan time; -facts settles it where every host gets the same", true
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

// unreadHost fails the catalog where an assignment outside any branch
// takes a value Hiera sets for only some hosts, with no default, and
// nothing reads it: Puppet fails to compile the catalog on the others,
// and no step fails the plan there.
func (c *catalog) unreadHost() {
	read := map[string]bool{}
	for _, r := range c.resources {
		for _, v := range r.attrs {
			read[v.Str] = read[v.Str] || v.Kind == pp.String
		}
	}
	for _, ph := range slices.Sorted(maps.Keys(c.hostReads)) {
		if hr := c.hostReads[ph]; hr.must && hr.as != "" && !hr.read && !read[ph] {
			c.fail(hr.file, hr.line, "assigns $"+hr.as+" a value that looks up "+hr.key+" with no default, which only some hosts' Hiera levels set, so Puppet fails to compile the catalog on the others, and nothing reads $"+hr.as+" for a step to fail the plan there")
			return
		}
	}
}

// splitKey splits a lookup key into the Hiera key and the keys and
// indexes into its value that follow it after dots, as Puppet's split_key
// does; or says why it can't: a quoted part, an empty one, or a space,
// which Puppet strips from each part.
func splitKey(key string) (string, []string, string) {
	if strings.ContainsAny(key, `"'`) {
		return "", nil, "is quoted, which the converter doesn't split"
	}
	parts := strings.Split(key, ".")
	// Ruby's strip! takes NUL as well as spaces.
	if len(parts) > 1 && strings.ContainsFunc(key, func(r rune) bool { return r == 0 || unicode.IsSpace(r) }) {
		return "", nil, "is a dotted key with a space, which Puppet strips from each part and the converter doesn't"
	}
	if slices.Contains(parts, "") {
		return "", nil, "has an empty part between dots, which Puppet refuses"
	}
	if len(parts) > 1 && indexPart.MatchString(parts[0]) {
		return "", nil, "starts with " + parts[0] + ", which Puppet takes as a number and refuses to look up"
	}
	return parts[0], parts[1:], ""
}

// indexPart is the part of a dotted key Puppet reads as an Integer index.
var indexPart = regexp.MustCompile(`^:?[+-]?[0-9]+$`)

// digValue reads the keys and indexes dig into v: found is false when one
// isn't there, which Puppet takes as the key not found.
func digValue(v any, dig []string) (any, bool, string) {
	for _, k := range dig {
		switch x := v.(type) {
		case map[string]any:
			if indexPart.MatchString(k) {
				// Puppet reads the part as a number, which no key of a
				// hash the converter reads is, and OpenVox found nothing.
				return nil, false, "reads " + k + ", which Puppet takes as a number, from a hash, which the converter doesn't follow"
			}
			var ok bool
			if v, ok = x[k]; !ok {
				return nil, false, ""
			}
		case []any:
			if !indexPart.MatchString(k) {
				return nil, false, "reads " + k + " from a list, which Puppet refuses"
			}
			i, err := strconv.Atoi(k)
			if err != nil {
				// Ruby's to_i reads :5 as 0 and keeps any size of number.
				return nil, false, "reads " + k + " from a list, which Puppet takes as a number the converter doesn't follow"
			}
			if i < 0 || i >= len(x) {
				return nil, false, ""
			}
			v = x[i]
		default:
			return nil, false, "reads " + k + " from a value that's neither a hash nor a list, which Puppet refuses"
		}
	}
	return v, true, ""
}

// hostWhy is why v, a value Hiera sets per host, can't be read as what
// says, or "" when it isn't one.
func (s *scope) hostWhy(v pp.Value, what string) string {
	if h := s.c.hostReads[v.Str]; h != nil && v.Kind == pp.String {
		return what + ", which Hiera sets per host as " + h.key + ", and the converter reads that at plan time only as the whole value of a plain attribute, such as a file's content or mode"
	}
	if s.c.renders[v.Str] != nil && v.Kind == pp.String {
		return what + ", which a template renders, and the converter reads that only as the whole of a file's content"
	}
	return ""
}

// hostAttrs are the attributes of a type a value Hiera sets per host may
// fill: plain values, never what the catalog finds, orders or checks
// resources by, nor what a resource fetches, runs or points at. Each has
// the step attribute it becomes as it is, which then reads host data, or
// "" for one that doesn't, which converts only when every value a host may
// get makes the same step.
var hostAttrs = map[string]map[string]string{
	"file":    {"content": "content", "mode": "mode"},
	"service": {"ensure": "", "enable": ""},
	"cron":    {"minute": "", "hour": "", "monthday": "", "month": "", "weekday": ""},
	"host":    {"comment": ""},
	// Never uid, gid, groups or home, which a user step's checks and other
	// steps lean on, nor password, which is never read.
	"user": {"comment": "comment", "shell": "shell"},
}

// hostAttr is whether attribute k of a resource of typ may read a value
// Hiera sets per host: one of hostAttrs, or a parameter of a class or a
// defined type, whose own resources are held to them in turn.
func hostAttr(typ, k string) bool {
	if typ == "class" || !builtin[typ] && forge[typ] == "" {
		ok, _, _ := relMeta(k)
		return !ok && k != "name" && !metaparams[k]
	}
	_, ok := hostAttrs[typ][k]
	return ok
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
		out := pp.Value{Kind: pp.Hash, Items: []pp.Value{}, Keys: []pp.Value{}, Sorted: true}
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
	for _, n := range slices.Sorted(maps.Keys(r.attrs)) {
		if c.renders[r.attrs[n].Str] != nil && r.attrs[n].Kind == pp.String && r.why == "" && (r.typ != "file" || n != "content") {
			return "", nil, "sets " + n + " to what a template renders, which the converter reads only as a file's content"
		}
	}
	if hr == nil || r.why != "" {
		return c.step(r)
	}
	if c.hostSteps += len(hr.cands); c.hostSteps > maxHostSteps {
		return "", nil, "takes " + k + " from Hiera's " + hr.key + ", which differs by host, and the catalog has more values per host than the converter compares, " + strconv.Itoa(maxHostSteps) + " steps' worth"
	}
	target := hostAttrs[r.typ][k]
	files := maps.Clone(c.res.Files)
	why := ""
	var all [][]attr
	var block string
	var notes []string
	at := -1
	// r itself takes each value, as steps compare other resources with it.
	stand, before := r.attrs[k], r.notes
	defer func() { r.attrs[k] = stand }()
	for i, v := range hr.cands {
		r.attrs[k] = pp.Value{Kind: pp.String, Str: v, Secret: convert.LooksSecret(v)}
		r.notes = slices.Clone(before)
		b, a, w := c.step(r)
		got := r.notes
		r.notes = before
		if w != "" {
			why = "with the value Hiera gives one host, it " + w
			break
		}
		if i == 0 {
			block, notes = b, got
		} else if b != block || len(a) != len(all[0]) || !slices.Equal(got, notes) {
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
		at = slices.IndexFunc(all[0], func(a attr) bool { return target != "" && a.k == target })
		if at < 0 {
			why = "the step can't fail on a host Hiera doesn't set it for, where Puppet fails to compile the catalog"
		}
	}
	if why == "" && block == "directory" {
		// Its mode takes search bits added where it reads, which a value
		// read at plan time wouldn't.
		why = "the step is a directory, whose " + k + " the converter doesn't read at plan time"
	}
	if why == "" && at >= 0 && all[0][at].k != target {
		why = k + " doesn't become a step attribute as it is, which is all a value read at plan time can fill"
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

// factsWhy is what reads each host's facts in the catalog, or "".
func (c *catalog) factsWhy() string {
	why := ""
	if c.whenUsed {
		why = "the steps in branches on facts"
	}
	if c.hostUsed {
		for k := range c.hiera.vars {
			if k != certname {
				why = strings.TrimSuffix("the Hiera levels named by them and "+why, " and ")
				break
			}
		}
	}
	return why
}

// hostBlocks adds to body what reading host data needs, conn3x named in
// required_providers when provider is set, and, for why, a conn3x_host
// data source that reads the facts of the hosts lg logs in to.
func hostBlocks(body *hclwrite.Body, provider bool, why string, lg sshLogin) {
	if provider {
		body.AppendNewline()
		// OpenTofu resolves provider::conn3x:: functions only for a provider
		// named in required_providers.
		rp := body.AppendNewBlock("terraform", nil).Body().AppendNewBlock("required_providers", nil).Body()
		rp.SetAttributeValue("conn3x", cty.ObjectVal(map[string]cty.Value{"source": cty.StringVal("terraform.io/builtin/conn3x")}))
	}
	if why == "" {
		return
	}
	body.AppendNewline()
	convert.Comment(body, "Each host's facts, for "+why+".")
	if strings.Contains(why, "branches on facts") {
		convert.Comment(body, "A when reads them in Puppet's spelling, and fails the plan on a host it doesn't name.")
	}
	db := body.AppendNewBlock("data", []string{"conn3x_host", "facts"}).Body()
	db.SetAttributeRaw("for_each", lg.hosts)
	db.AppendNewline()
	ssh := db.AppendNewBlock("ssh", nil).Body()
	ssh.SetAttributeRaw("host", ident("each.value"))
	for _, a := range lg.ssh {
		ssh.SetAttributeRaw(a.k, a.v)
	}
}
