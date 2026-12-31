// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"github.com/opentofu/opentofu/internal/conn3x/convert/puppet/pp"
)

// What OpenVox 9.5.0 did in testdata/facts-*.openvox.json is behind this:
// on Debian 13 and Rocky Linux 10, x86_64 and arm64, each factVars
// expression gives what puppet facts show gives, and the classes of
// testdata/branches, which test facts around whole resources, declare on
// each host the resources whose when holds there.

// maxFacts bounds the -facts file, as maxGrains does Salt's.
const maxFacts = 64 << 20

// ConvertClassFacts is ConvertClass with the facts in the file factsFile,
// or none when it's "": a JSON object of each host's facts, by certname,
// each as puppet facts show prints them. A fact read, a test on facts or a
// Hiera lookup that comes to the same on every host in it settles at
// convert time, with a note.
func ConvertClassFacts(repo, name, factsFile string) (convert.Result, error) {
	if factsFile == "" {
		return ConvertClass(repo, name)
	}
	facts, err := readFacts(factsFile)
	if err != nil {
		return convert.Result{}, err
	}
	return convertClass(repo, name, factsFile, facts)
}

// readFacts reads a -facts file.
func readFacts(path string) (map[string]map[string]any, error) {
	f, err := convert.OpenRegular(nil, path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxFacts+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxFacts {
		return nil, fmt.Errorf("%s is larger than %d MiB", path, maxFacts>>20)
	}
	bad := func(why string) error {
		return fmt.Errorf("%s isn't a JSON object of each host's facts by certname, each as puppet facts show prints them: %s", path, why)
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var raw map[string]any
	if err := d.Decode(&raw); err != nil {
		return nil, bad(err.Error())
	}
	if d.More() {
		return nil, bad("it has more than one JSON value")
	}
	if len(raw) == 0 {
		return nil, bad("it names no host")
	}
	out := map[string]map[string]any{}
	for host, v := range raw {
		m, ok := numbers(v).(map[string]any)
		if host == "" || !ok {
			return nil, bad("each host's facts are an object, under its certname")
		}
		out[host] = m
	}
	return out, nil
}

// numbers makes each json.Number in v an int64, or a float64 when it has a
// fraction or an exponent, as Puppet reads an Integer or a Float.
func numbers(v any) any {
	switch x := v.(type) {
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return i
		}
		f, _ := x.Float64()
		return f
	case []any:
		for i := range x {
			x[i] = numbers(x[i])
		}
	case map[string]any:
		for k := range x {
			x[k] = numbers(x[k])
		}
	}
	return v
}

// isFacts is whether a variable name is $facts.
func isFacts(name string) bool { return strings.TrimPrefix(name, "::") == "facts" }

// factPath is the dotted fact a read of $facts with literal keys names,
// such as os.family for $facts['os']['family'], or "".
func factPath(v pp.Value) string {
	if v.Kind != pp.Var || !isFacts(v.Str) || len(v.Items) == 0 {
		return ""
	}
	parts := make([]string, len(v.Items))
	for i, k := range v.Items {
		if k.Kind != pp.String || k.Items != nil || k.Str == "" || strings.Contains(k.Str, ".") {
			return ""
		}
		parts[i] = k.Str
	}
	return strings.Join(parts, ".")
}

// factRead settles a read of $facts from the -facts file: from the host
// being evaluated, or the value every host in the file has.
func (s *scope) factRead(v pp.Value) (pp.Value, string) {
	c := s.c
	shown := "$" + v.Str
	var keys []pp.Value
	for _, k := range v.Items {
		kv, why := s.settle(k)
		if why != "" {
			return v, why
		}
		if kv.Kind != pp.String && kv.Kind != pp.Int {
			return v, "reads " + shown + " with a key that isn't text or a whole number, which the converter doesn't follow"
		}
		keys = append(keys, kv)
		shown += "[" + strconv.Quote(kv.Str) + "]"
	}
	hosts := []string{c.factHost}
	if c.factHost == "" {
		hosts = slices.Sorted(maps.Keys(c.facts))
	}
	var got any
	for i, h := range hosts {
		val, ok := dig(c.facts[h], keys)
		switch {
		case !ok:
			return v, "reads " + shown + ", which " + c.factsFile + " doesn't have for " + h
		case i > 0 && !reflect.DeepEqual(val, got):
			return v, "reads " + shown + ", which differs between the hosts in " + c.factsFile
		}
		got = val
	}
	if c.factHost == "" && !c.factNoted[shown] {
		if c.factNoted == nil {
			c.factNoted = map[string]bool{}
		}
		c.factNoted[shown] = true
		c.res.Notes = append(c.res.Notes, convert.Issue{Task: shown, File: c.factsFile, Reason: factsNote})
	}
	out, why := s.settle(toValue(got))
	if slices.ContainsFunc(keys, func(k pp.Value) bool { return k.Kind == pp.String && convert.Secretish(k.Str) }) {
		// As for Hiera: a value under a name like a secret's is one.
		out.Secret = true
	}
	return out, why
}

// factsNote is the note on what -facts settles, and factsAgain its end.
const (
	factsAgain = "if a host's facts change, such as after an OS upgrade, or a host that isn't in them joins, convert again"
	factsNote  = "is settled from these facts, the same on every host in them; " + factsAgain
)

// dig reads keys into facts, as Puppet's [] does into a hash or an array.
func dig(facts map[string]any, keys []pp.Value) (any, bool) {
	var v any = facts
	for _, k := range keys {
		switch x := v.(type) {
		case map[string]any:
			if k.Kind != pp.String {
				return nil, false
			}
			var ok bool
			if v, ok = x[k.Str]; !ok {
				return nil, false
			}
		case []any:
			if k.Kind != pp.Int || k.Int < 0 || k.Int >= int64(len(x)) {
				return nil, false
			}
			v = x[k.Int]
		default:
			return nil, false
		}
	}
	return v, true
}

// perHost is the branch every host in the -facts file takes of st, when
// they all take the same one, with a note; or why the converter can't say.
func (s *scope) perHost(st *pp.Stmt, why string) (int, string) {
	c := s.c
	b := -2
	for _, h := range slices.Sorted(maps.Keys(c.facts)) {
		c.factHost = h
		hb, hwhy := s.branchOn(st)
		c.factHost = ""
		switch {
		case hwhy != "":
			return 0, why
		case b != -2 && hb != b:
			return 0, why + "; the hosts in " + c.factsFile + " take different branches of it"
		}
		b = hb
	}
	kw := st.Name
	if st.Kind == pp.Case {
		kw = "case"
	}
	c.res.Notes = append(c.res.Notes, convert.Issue{Task: "the " + kw + " on line " + strconv.Itoa(st.Line), File: s.file, Line: st.Line, Reason: "takes the same branch on every host in " + c.factsFile + "; " + factsAgain})
	return b, ""
}

// factCond is the HCL for test v on the conn3x_host facts, holding on the
// hosts it's true on, or "" when v isn't one: ==, != and in of a fact
// factVars maps, other than processors.count, which is a number, against
// text, and !, and, or of those and what settles at convert time.
func (s *scope) factCond(v pp.Value) string {
	if v.Kind == pp.Op {
		switch v.Str {
		case "!":
			switch x := s.factCond(v.Items[0]); x {
			case "", "true", "false":
				return map[string]string{"": "", "true": "false", "false": "true"}[x]
			default:
				return "!(" + x + ")"
			}
		case "and", "or":
			l, r := s.factCond(v.Items[0]), s.factCond(v.Items[1])
			// One side that settles decides, or leaves the other.
			short, op := "false", " && "
			if v.Str == "or" {
				short, op = "true", " || "
			}
			switch {
			case l == "" || r == "":
				return ""
			case l == short || r == short:
				return short
			case l == "true" || l == "false":
				return r
			case r == "true" || r == "false":
				return l
			}
			return "(" + l + ")" + op + "(" + r + ")"
		case "==", "!=", "in":
			if f := factPath(v.Items[0]); factVars[f] != "" && f != "processors.count" {
				return s.factTest(f, v.Str, v.Items[1])
			}
			if f := factPath(v.Items[1]); v.Str != "in" && factVars[f] != "" && f != "processors.count" {
				return s.factTest(f, v.Str, v.Items[0])
			}
		}
	}
	if factPath(v) != "" || v.Kind == pp.Var && isFacts(v.Str) {
		return ""
	}
	// What settles is true or false on every host.
	sv, why := s.settle(v)
	switch {
	case why != "":
		return ""
	case truthy(sv):
		return "true"
	}
	return "false"
}

// factTest is the HCL for fact op other, where other is text, or for in a
// list of text, compared without regard to case, as Puppet compares text.
func (s *scope) factTest(fact, op string, other pp.Value) string {
	o, why := s.settle(other)
	if why != "" || o.Secret {
		return ""
	}
	expr := "lower(" + factVars[fact] + ")"
	if op == "in" {
		if o.Kind != pp.Array {
			return ""
		}
		var items []cty.Value
		for _, it := range o.Items {
			if it.Kind != pp.String {
				return ""
			}
			items = append(items, cty.StringVal(lower(it.Str)))
		}
		if items == nil {
			return "false"
		}
		return "contains(" + string(hclwrite.TokensForValue(cty.ListVal(items)).Bytes()) + ", " + expr + ")"
	}
	if o.Kind != pp.String {
		return ""
	}
	return expr + " " + op + " " + string(hclwrite.TokensForValue(cty.StringVal(lower(o.Str))).Bytes())
}

// factBranches is, for each branch of an if, unless or case, the HCL for
// the hosts that take it, "" for none, when its tests are on facts as
// factCond reads them, and some test reads one.
func (s *scope) factBranches(st *pp.Stmt) ([]string, bool) {
	conds := make([]string, len(st.Branches))
	var prev []string
	done := false // a branch before is taken on every host
	onFacts := false
	add := func(i int, cur string) {
		onFacts = onFacts || strings.Contains(cur, hostFacts)
		if done || cur == "false" {
			return
		}
		conds[i] = and(append(slices.Clone(prev), cur)...)
		done = cur == "true"
		prev = append(prev, "!("+cur+")")
	}
	if st.Kind == pp.If {
		for i, br := range st.Branches {
			if br.Cond == nil {
				add(i, "true")
				continue
			}
			cur := s.factCond(*br.Cond)
			if cur == "" {
				return nil, false
			}
			if st.Name == "unless" {
				cur = "!(" + cur + ")"
			}
			add(i, cur)
		}
		return conds, onFacts
	}
	def := -1
	for i, br := range st.Branches {
		var opts []string
		for _, m := range br.Matches {
			if m.Kind == pp.Default {
				def = i
				continue
			}
			if m.Kind == pp.Regex || m.Kind == pp.Array {
				// match doesn't take them.
				return nil, false
			}
			cur := s.factCond(pp.Value{Kind: pp.Op, Str: "==", Items: []pp.Value{st.Value, m}})
			if cur == "" {
				return nil, false
			}
			opts = append(opts, cur)
		}
		if len(opts) > 0 {
			add(i, strings.Join(opts, " || "))
		}
	}
	if def >= 0 {
		add(def, "true")
	}
	return conds, onFacts
}

// and joins HCL conditions with &&, leaving out true.
func and(conds ...string) string {
	var parts []string
	for _, c := range conds {
		if c != "" && c != "true" && c != "!(false)" {
			parts = append(parts, "("+c+")")
		}
	}
	switch len(parts) {
	case 0:
		return "true"
	case 1:
		return strings.TrimSuffix(strings.TrimPrefix(parts[0], "("), ")")
	}
	return strings.Join(parts, " && ")
}

// whenApart is why relationship r stays for review when a resource it
// names is in a branch on facts it isn't in, or "": Puppet relates them
// only on the hosts that take the branch.
func (c *catalog) whenApart(r *rel) string {
	for _, x := range append(c.direct(r.from), c.direct(r.to)...) {
		if x.when != r.when {
			return "is in a relationship at " + r.file + " line " + strconv.Itoa(r.line) + " with a resource in a branch on facts the relationship isn't in, which the converter doesn't relate yet"
		}
	}
	return ""
}

// direct are the resources v names itself, not through a class or a
// defined type's instance.
func (c *catalog) direct(v pp.Value) []*resource {
	var out []*resource
	switch v.Kind {
	case pp.Array:
		for _, it := range v.Items {
			out = append(out, c.direct(it)...)
		}
	case pp.Type:
		typ := strings.ToLower(strings.TrimPrefix(v.Str, "::"))
		for _, t := range v.Items {
			switch {
			case t.Kind == pp.Array:
				out = append(out, c.direct(pp.Value{Kind: pp.Type, Str: v.Str, Items: t.Items})...)
			case t.Kind != pp.String || typ == "class" || c.instances[refKey(typ, t.Str)] != nil:
			case c.index[refKey(typ, t.Str)] != nil:
				out = append(out, c.index[refKey(typ, t.Str)])
			}
		}
	}
	return out
}

// joinBranches leaves for review a resource in a branch on facts that
// another resource has the title or name of, and that other: a reference
// to either finds the first, and on the hosts that take the branch Puppet
// may refuse the catalog for a second resource of one name.
func (c *catalog) joinBranches() {
	by := map[string][]*resource{}
	for _, r := range c.resources {
		keys := []string{r.title}
		if n, ok := r.attrs[namevar(r.typ)]; ok && n.Kind == pp.String && namevar(r.typ) != "" && n.Str != r.title {
			keys = append(keys, n.Str)
		}
		for _, k := range keys {
			if r.typ == "file" {
				k = cleanPath(k)
			}
			by[refKey(r.typ, k)] = append(by[refKey(r.typ, k)], r)
		}
	}
	for _, rs := range by {
		if !slices.ContainsFunc(rs, func(r *resource) bool { return r.when != "" }) || len(slices.Compact(slices.Clone(rs))) < 2 {
			continue
		}
		for _, r := range rs {
			if r.why == "" {
				r.why = "has the title or name of another resource, and one of them is in a branch on facts, which the converter doesn't join into one step yet"
			}
		}
	}
	for _, r := range c.resources {
		if r.when != "" {
			c.whenUsed = true
		}
	}
}

// pathValue is what a hierarchy placeholder may be filled with, as
// hostdata's safeValue holds it.
var pathValue = regexp.MustCompile(`^[A-Za-z0-9_.@-]+$`)

// hieraOnHosts is what Puppet's lookup of key, with dig, gives on every
// host in the -facts file, the hierarchy filled with each one's certname
// and facts, when it's the same on all of them; ok is false when it isn't,
// or a placeholder can't be filled.
func (s *scope) hieraOnHosts(key string, dig []string, sets []setAt, auto, fill bool) (v pp.Value, why string, found, ok bool) {
	c := s.c
	at := map[string]any{}
	for _, x := range sets {
		at[x.file] = x.val
	}
	var got any
	for i, h := range slices.Sorted(maps.Keys(c.facts)) {
		val, f, filled, why := c.hieraFor(h, at)
		if why != "" {
			return v, "is looked up in Hiera as " + key + ", which on " + masked(h) + " " + why, true, true
		}
		if !filled {
			return v, "", false, false
		}
		if f && fill && interpolates(val) {
			var why string
			var refuses bool
			if val, why, refuses = c.hiera.fillKey(key, val, c.hiera.ctxFor(false, h, c.facts[h])); why != "" {
				if refuses {
					why += ", so Puppet refuses the catalog on " + masked(h)
				}
				return v, "is looked up in Hiera as " + key + ", which " + why, true, true
			}
		}
		if f {
			var why string
			if val, f, why = digValue(val, dig); why != "" {
				return v, "is looked up in Hiera as " + key + ", which " + why, true, true
			}
		}
		f = f && (val != nil || !auto)
		if i > 0 && (f != found || !reflect.DeepEqual(val, got)) {
			return v, "", false, false
		}
		got, found = val, f
	}
	if !found {
		return v, "", false, true
	}
	if !c.factNoted["lookup "+key] {
		if c.factNoted == nil {
			c.factNoted = map[string]bool{}
		}
		c.factNoted["lookup "+key] = true
		c.res.Notes = append(c.res.Notes, convert.Issue{Task: "Hiera key " + key, File: c.factsFile, Reason: factsNote})
	}
	v, why = s.settle(toValue(got))
	return v, why, true, true
}

// hieraFor is the value of the first level, by priority, that sets the key
// whose values by file are at, on host h; filled is false when one of the
// hierarchy's placeholders can't be filled from h's certname and facts,
// and why is set when a level above the value may read a file the
// converter doesn't.
func (c *catalog) hieraFor(h string, at map[string]any) (val any, found, filled bool, why string) {
	for _, line := range c.hiera.lines {
		ps, ok, why := c.hiera.linePaths(line, h, c.facts[h])
		switch {
		case why != "":
			return nil, false, true, why
		case !ok:
			return nil, false, false, ""
		}
		for _, p := range ps {
			if v, ok := at[p]; ok {
				return v, true, true, ""
			}
		}
	}
	return nil, false, true, ""
}

// mappedWhy is why, without each host's items, the values sets of a key
// may not be what Puppet reads: a mapped level's item, such as .. or
// "../common", can name any data file, so only a value a level above the
// first mapped one sets for every host is sure.
func (h *hiera) mappedWhy(sets []setAt) string {
	if len(h.lists) == 0 {
		return ""
	}
	first := slices.IndexFunc(h.lines, h.mapped)
	for _, a := range sets {
		if r := slices.Index(h.lines, h.layerOf[a.file]); r >= 0 && r < first && !strings.Contains(h.lines[r], "{") {
			return ""
		}
	}
	return "may be set in any data file a mapped level's item names, such as by .. or \"\", where no level above the first mapped one sets it for every host; -facts says what each host's items name"
}

// mapped is whether line is a mapped_paths level's.
func (h *hiera) mapped(line string) bool {
	for k := range h.lists {
		if strings.Contains(line, "{"+k+"}") {
			return true
		}
	}
	return false
}

// maxListItems bounds the items of a list fact a mapped_paths level walks.
const maxListItems = 1000

// pathsMemo is what linePaths found for a line on a host.
type pathsMemo struct {
	paths []string
	ok    bool
	why   string
}

// linePaths are the data files line names on the host certname, with
// facts, in order: one for each item of a list a mapped_paths level walks,
// as mapped.openvox.json records, an item as its text; none where the
// host lacks the fact or it's a hash. ok is false when a placeholder
// can't be filled for want of the host's facts; why is set when an item
// names a file the converter can't read the same, which may set any key.
func (h *hiera) linePaths(line, cert string, facts map[string]any) ([]string, bool, string) {
	id := line + "\x00" + cert
	if m, ok := h.pathsMemo[id]; ok && facts != nil {
		return m.paths, m.ok, m.why
	}
	paths, ok, why := h.walkLine(line, cert, facts)
	if facts != nil {
		h.pathsMemo[id] = pathsMemo{paths, ok, why}
	}
	return paths, ok, why
}

func (h *hiera) walkLine(line, cert string, facts map[string]any) ([]string, bool, string) {
	for _, m := range placeholder.FindAllStringSubmatch(line, -1) {
		fact := h.lists[m[1]]
		if fact == "" {
			continue
		}
		if facts == nil {
			return nil, false, ""
		}
		as := "maps facts." + fact + " at the level " + line + ", "
		var keys []pp.Value
		for _, k := range strings.Split(fact, ".") {
			if n, err := strconv.Atoi(k); err == nil && n >= 0 {
				keys = append(keys, pp.Value{Kind: pp.Int, Int: int64(n)}) // an index, as facts.roles.0
			} else {
				keys = append(keys, pp.Value{Kind: pp.String, Str: k})
			}
		}
		var items []any
		switch x, _ := dig(facts, keys); x := x.(type) {
		case nil, map[string]any:
		case []any:
			items = x
		case string:
			items = []any{x}
		default:
			return nil, true, as + "which is a single number or boolean, where OpenVox fails every lookup"
		}
		h.work += len(items)
		switch {
		case len(items) > maxListItems:
			return nil, true, as + "a list of more than " + strconv.Itoa(maxListItems) + " items, more than the converter walks"
		case h.work > maxInterpWork:
			return nil, true, as + "past the run's " + strconv.Itoa(maxInterpWork>>20) + " MB interpolation budget"
		}
		var out []string
		for _, it := range items {
			var s string
			switch x := it.(type) {
			case string:
				s = x
			case int64:
				s = strconv.FormatInt(x, 10)
			case float64:
				s = rubyFloat(x)
			case bool:
				s = strconv.FormatBool(x)
			}
			switch {
			case strings.ContainsRune(s, 0):
				return nil, true, as + "an item with a NUL, where OpenVox fails every lookup"
			case !pathValue.MatchString(s):
				// Such as "", undef, a list or "my svc", which name files host
				// data can't, as OpenVox reads them.
				return nil, true, as + "an item that names a file other than by letters, digits and _ . @ -, which the converter doesn't read the same"
			}
			p, ok := fillLine(strings.ReplaceAll(line, m[0], s), cert, facts)
			if !ok {
				return nil, false, ""
			}
			if path.Clean(p) != p {
				return nil, true, as + "an item, " + strconv.Quote(s) + ", that names a file by another path, which the converter doesn't follow"
			}
			out = append(out, p)
		}
		return out, true, ""
	}
	p, ok := fillLine(line, cert, facts)
	return []string{p}, ok, ""
}

// fillLine is the data file line names on the host certname, with facts,
// or false when a placeholder can't be filled so.
func fillLine(line, cert string, facts map[string]any) (string, bool) {
	p := line
	for _, m := range placeholder.FindAllStringSubmatch(line, -1) {
		fill := cert
		if m[1] != certname {
			fill = ""
			for fact := range factVars {
				if factVar(fact) != m[1] {
					continue
				}
				var keys []pp.Value
				for _, k := range strings.Split(fact, ".") {
					keys = append(keys, pp.Value{Kind: pp.String, Str: k})
				}
				switch x, _ := dig(facts, keys); x := x.(type) {
				case string:
					fill = x
				case int64:
					fill = strconv.FormatInt(x, 10)
				}
			}
		}
		if !pathValue.MatchString(fill) {
			return "", false
		}
		p = strings.ReplaceAll(p, m[0], fill)
	}
	return p, true
}

// placeholder is a hostdata placeholder in a hierarchy line.
var placeholder = regexp.MustCompile(`\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// maxWhens bounds the distinct whens hostOrders tries every set of.
const maxWhens = 8

// hostOrders leaves for review each resource that Puppet would apply
// before one c.sorted puts ahead of it, on a host that takes some
// branches on facts and not others: the steps go in one order on every
// host. Each when is taken as true or false on its own, which may try
// sets no host has, and so only ever leaves more for review.
func (c *catalog) hostOrders() {
	var whens []string
	for _, r := range c.resources {
		if r.when != "" && !slices.Contains(whens, r.when) {
			whens = append(whens, r.when)
		}
	}
	if len(whens) == 0 {
		return
	}
	pos := map[*resource]int{}
	for i, r := range c.sorted {
		pos[r] = i
	}
	why := "is applied before a resource the circuit puts ahead of it on the hosts that take some of the class's branches on facts and not others, and its step has one place on every host"
	mark := func(r *resource) {
		if r.why == "" {
			r.why = why
		}
	}
	if len(whens) > maxWhens {
		why = "is in a class with more than " + strconv.Itoa(maxWhens) + " distinct tests on facts around resources, more than the converter tries every set of to check the order Puppet applies them in on each host"
		for _, r := range c.resources {
			mark(r)
		}
		return
	}
	for set := 0; set < 1<<len(whens); set++ {
		order := c.order(func(r *resource) bool {
			i := slices.Index(whens, r.when)
			return i < 0 || set&(1<<i) != 0
		})
		// One that comes after another it comes before in c.sorted: what
		// isn't marked then has places in c.sorted that only go up.
		hi := -1
		for _, r := range order {
			hi = max(hi, pos[r])
			if pos[r] < hi {
				mark(r)
			}
		}
	}
}

// order is the catalog as sort orders it with only the resources keep
// takes, and their relationships, as Puppet would on a host that declares
// only those.
func (c *catalog) order(keep func(*resource) bool) []*resource {
	in := make([]int, len(c.nodes))
	has := func(n int) bool { return c.nodes[n].res == nil || keep(c.nodes[n].res) }
	for n := range c.nodes {
		if has(n) {
			for _, o := range c.nodes[n].out {
				in[o]++
			}
		}
	}
	var h []int
	for n := range c.nodes {
		if has(n) && in[n] == 0 {
			h = c.push(h, n)
		}
	}
	var out []*resource
	for len(h) > 0 {
		var n int
		n, h = c.pop(h)
		if r := c.nodes[n].res; r != nil {
			out = append(out, r)
		}
		for _, o := range c.nodes[n].out {
			if in[o]--; in[o] == 0 && has(o) {
				h = c.push(h, o)
			}
		}
	}
	return out
}
