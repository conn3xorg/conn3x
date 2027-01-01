// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"
	"golang.org/x/text/unicode/norm"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"github.com/opentofu/opentofu/internal/conn3x/convert/epp"
	"github.com/opentofu/opentofu/internal/conn3x/convert/erb"
	"github.com/opentofu/opentofu/internal/conn3x/convert/jinja"
	"github.com/opentofu/opentofu/internal/conn3x/convert/puppet/pp"
)

// What OpenVox 9.5.0 rendered, in testdata/templates.openvox.json, is
// behind how an EPP template converts: it sees the parameters it's
// passed, a class's variables by their qualified names and top scope,
// never the local variables of the class that calls it, and Puppet fails
// the catalog for one it can't find; a parameter its tag declares
// without a default, and one it doesn't declare, both fail the catalog;
// "" and 0 are true; and <%= %> prints undef as nothing.

// rendered is a template epp() or template() renders: the .tftpl, the
// vars the step passes it, as HCL, and the notes its step takes.
type rendered struct {
	src   string // the template, as epp() or template() names it
	tftpl []byte
	vars  string
	notes []string
	host  bool // a var reads host data
}

var (
	eppVar  = regexp.MustCompile(`^[a-z_][A-Za-z0-9_]*$`)
	hclWord = map[string]bool{"for": true, "in": true, "if": true, "else": true, "endif": true, "endfor": true, "true": true, "false": true, "null": true}
)

// epp settles epp(path[, params]) as a stand-in for what it renders,
// which a file's content becomes a template step from.
func (s *scope) epp(v pp.Value, whole bool) (pp.Value, string) {
	args := v.Items
	switch {
	case !whole:
		return v, "renders a template where the converter reads one only as the whole of a file's content"
	case len(args) == 0 || len(args) > 2:
		return v, "calls epp with " + plural(len(args), "argument") + ", which Puppet refuses"
	case args[0].Kind != pp.String || args[0].Items != nil:
		return v, "renders a template whose path it computes, which the converter doesn't follow"
	case len(args) == 2 && args[1].Kind != pp.Hash:
		return v, "passes epp parameters that aren't written as a hash"
	}
	name := args[0].Str
	mod, rel, ok := tmplPath(name)
	if !ok {
		return v, "renders the template " + strconv.Quote(name) + ", which isn't a plain path in a module's templates/"
	}
	defer s.c.meter()()
	given := map[string]pp.Value{}
	if len(args) == 2 {
		h := args[1]
		for i, k := range h.Keys {
			if k.Kind != pp.String || k.Items != nil || !eppVar.MatchString(k.Str) {
				return v, "passes epp a parameter whose name isn't plain text, such as a word"
			}
			s.c.whole = true
			pv, why := s.settle(h.Items[i])
			if why != "" {
				return v, "passes epp $" + k.Str + ", which " + why
			}
			pv.Secret = pv.Secret || convert.Secretish(k.Str)
			given[k.Str] = pv
		}
	}
	raw, leave, why := s.c.enter(name, mod, rel)
	defer leave()
	if why != "" {
		return v, why
	}
	t := &eppTmpl{s: newScope(s.c, name, s.file, nil), pass: map[string]string{}, r: &rendered{src: name}, memo: map[string]memo{}}
	t.s.vars = given
	h := epp.Handler{Params: func(code string) string { return t.params(code, given, v.Line) }, Print: t.print, Test: t.test, Each: t.each,
		EndEach: func() { t.loops = t.loops[:len(t.loops)-1] }}
	nodes, why, fatal := epp.Parse("templates/"+mod+"/"+rel, string(raw), h)
	if fatal {
		s.c.fail(s.file, v.Line, "renders "+name+", which "+why+", so Puppet refuses the catalog")
	}
	if s.c.failed != "" {
		return v, "renders " + name + ", and " + s.c.failed
	}
	if why != "" {
		return v, "renders the template " + name + ", which " + why
	}
	k, why := s.c.keep(t, nodes, v.Line)
	if why != "" {
		return v, "renders the template " + name + ", " + why
	}
	return k, ""
}

// tmplPath is the module and path in its templates/ of name, a template
// as epp() or template() names it, if it's a plain one.
func tmplPath(name string) (mod, rel string, ok bool) {
	mod, rel, _ = strings.Cut(name, "/")
	ok = moduleName.MatchString(mod) && rel != "" && !strings.Contains(rel, `\`) && path.Clean(rel) == rel && rel != ".." && !strings.HasPrefix(rel, "../")
	return mod, rel, ok
}

// meter has settle charge what it settles to the class's work, until
// the func it returns is called: everything a template reads is charged,
// the parameters epp() passes it among them.
func (c *catalog) meter() func() {
	metering := c.metering
	c.metering = true
	return func() { c.metering = metering }
}

// enter reads the template name, mod's rel, to render it, charged to the
// class's work, or says why not; leave, always called, ends the render.
func (c *catalog) enter(name, mod, rel string) (raw []byte, leave func(), why string) {
	// A default or a tag can call epp() again, the same template among them.
	switch {
	case slices.Contains(c.eppStack, name):
		return nil, func() {}, "renders " + name + " inside itself, which Puppet never finishes"
	case len(c.eppStack) >= maxEppDepth:
		return nil, func() {}, "renders templates inside templates more than " + strconv.Itoa(maxEppDepth) + " deep, more than the converter follows"
	}
	c.eppStack = append(c.eppStack, name)
	leave = func() { c.eppStack = c.eppStack[:len(c.eppStack)-1] }
	raw, why = c.moduleFile(mod, "templates", rel, "renders the template ")
	switch {
	case why != "":
		return nil, leave, why
	case raw == nil:
		return nil, leave, "renders the template " + strconv.Quote(name) + ", and " + mod + " isn't a module on the modulepath"
	}
	// Defaults that each render more templates multiply, so each render
	// costs some work besides its text.
	if c.lambdas > 0 {
		c.eachWork += eppRenderCost + len(raw)
	}
	return raw, leave, c.charge(eppRenderCost + len(raw))
}

// keep keeps what t rendered, nodes, and is the text that stands for it,
// or why it can't: the written text is checked again for a secret, as a
// tag can split one the template's own text hides.
func (c *catalog) keep(t *eppTmpl, nodes []jinja.Node[struct{}], line int) (pp.Value, string) {
	t.r.tftpl = append([]byte{}, jinja.Write(nodes)...)
	if convert.LooksSecret(string(t.r.tftpl)) {
		return pp.Value{}, "which looks like it holds a secret, such as a private key; a step would copy it into the circuit, its plan and state"
	}
	if len(t.pass) > 0 {
		var b strings.Builder
		b.WriteString("{\n")
		for _, k := range slices.Sorted(maps.Keys(t.pass)) {
			b.WriteString(k + " = " + t.pass[k] + "\n")
		}
		b.WriteString("}")
		t.r.vars = b.String()
	}
	ph := hostPrefix + "T" + strconv.Itoa(len(c.renders)) + "X"
	if c.renders == nil {
		c.renders = map[string]*rendered{}
	}
	c.renders[ph] = t.r
	return pp.Value{Kind: pp.String, Line: line, Str: ph}, ""
}

// eppTmpl reads the Puppet in a template's tags, or with ruby the Ruby
// in an ERB file's: s is the template's own scope, or for ERB the one
// template() is called in, pass what the step passes the .tftpl, by
// name, and loops the names of the each loops around the tag.
type eppTmpl struct {
	s     *scope
	pass  map[string]string
	names convert.Names[string] // pass's names, by the slug of each tag's code
	loops []string
	r     *rendered
	ruby  bool // the tags are Ruby, of a template() ERB file
	// memo is what each tag's code came to, by its kind and code: the
	// template's own scope doesn't change, so the same code gives the
	// same, and a value is walked or printed once however many tags it's in.
	memo map[string]memo
}

type memo struct {
	hcl, why string
	ok       bool
}

// params binds the template's parameters, as its tag declares them, from
// given or their defaults; Puppet fails the catalog without one, or with
// one passed it doesn't declare.
func (t *eppTmpl) params(code string, given map[string]pp.Value, line int) string {
	ps, why := pp.Params(code)
	if why != "" {
		return "has a parameter tag the reader doesn't take: " + why
	}
	t.s.vars = map[string]pp.Value{}
	declared := map[string]bool{}
	for _, p := range ps {
		declared[p.Name] = true
		v, ok := given[p.Name]
		// undef takes the default, as OpenVox did.
		switch {
		case ok && (v.Kind != pp.Undef || p.Default == nil):
		case p.Default == nil:
			t.s.c.fail(t.s.file, line, "renders "+t.r.src+" without $"+p.Name+", which has no default, so Puppet refuses the catalog")
			return "fails"
		default:
			t.s.c.whole = true
			var why string
			if v, why = t.s.settle(*p.Default); why != "" {
				return "has $" + p.Name + "'s default, which " + why
			}
		}
		switch {
		case p.Type == nil:
		case !knownType(*p.Type):
			return "declares $" + p.Name + " with a data type the converter doesn't check, such as one with a size"
		case !typeOK(*p.Type, v):
			t.s.c.fail(t.s.file, line, "gives "+t.r.src+"'s $"+p.Name+" a value that isn't of its data type, "+p.Type.Str+", so Puppet refuses the catalog")
			return "fails"
		}
		t.s.vars[p.Name] = v
	}
	for _, k := range slices.Sorted(maps.Keys(given)) {
		if !declared[k] {
			t.s.c.fail(t.s.file, line, "passes "+t.r.src+" $"+k+", which its parameter tag doesn't declare, so Puppet refuses the catalog")
			return "fails"
		}
	}
	return ""
}

// maxEppDepth bounds templates rendered inside templates' tags and
// defaults.
const maxEppDepth = 8

const (
	// maxEppWork bounds the work the templates of a class take, in bytes
	// of every value they settle, from the parameters epp() passes them
	// to what their tags walk, print and test, and of the templates
	// themselves, each of which costs eppRenderCost besides.
	maxEppWork    = 16 << 20
	eppRenderCost = 4 << 10
)

// charge adds n to the work the class's templates take, and says why
// once that's more than maxEppWork.
func (c *catalog) charge(n int) string {
	if c.eppWork += n; c.eppWork > maxEppWork {
		return "renders templates that take more than " + strconv.Itoa(maxEppWork>>20) + " MB of work in the class, in text and values walked, printed and tested, more than the converter follows"
	}
	return ""
}

// bytesOf is about how much work reading v takes: its text and items.
func bytesOf(v pp.Value) int {
	n := 1 + len(v.Str)
	for _, x := range v.Items {
		n += bytesOf(x)
	}
	for _, x := range v.Keys {
		n += bytesOf(x)
	}
	return n
}

// scalars are the data types a value's kind settles.
var scalars = map[string][]pp.Kind{"String": {pp.String}, "Integer": {pp.Int}, "Float": {pp.Float}, "Numeric": {pp.Int, pp.Float},
	"Boolean": {pp.Bool}, "Hash": {pp.Hash}, "Array": {pp.Array}, "Undef": {pp.Undef}}

// knownType is whether typeOK can check a value against t: Any, a
// scalar, Hash or Array without parameters, Array[T] or Optional[T].
func knownType(t pp.Value) bool {
	switch n := len(t.Items); {
	case t.Kind != pp.Type:
		return false
	case n == 1 && (t.Str == "Array" || t.Str == "Optional"):
		return knownType(t.Items[0])
	case n > 0:
		return false
	}
	return t.Str == "Any" || scalars[t.Str] != nil
}

// typeOK is whether v is of t, a knownType.
func typeOK(t, v pp.Value) bool {
	switch {
	case t.Str == "Any":
		return true
	case t.Str == "Optional":
		return v.Kind == pp.Undef || typeOK(t.Items[0], v)
	case !slices.Contains(scalars[t.Str], v.Kind):
		return false
	}
	for _, it := range v.Items {
		if t.Str == "Array" && len(t.Items) == 1 && !typeOK(t.Items[0], it) {
			return false
		}
	}
	return true
}

// expr reads code, or the loop's item it prints whole, by its name, and
// says why when it reads one any other way.
func (t *eppTmpl) expr(code, what string) (pp.Value, string, string) {
	if t.ruby {
		return t.rubyExpr(code, what)
	}
	v, why := pp.Expr(code)
	if why != "" {
		return v, "", "has Puppet in a tag the reader doesn't take: " + why
	}
	if v.Kind == pp.Var && v.Items == nil && slices.Contains(t.loops, v.Str) && what == "print" {
		return v, v.Str, ""
	}
	if t.readsLoop(v) {
		return v, "", what + loopWhy
	}
	return v, "", ""
}

const loopWhy = "s a loop's item other than printing it whole, which the converter doesn't translate yet"

func (t *eppTmpl) readsLoop(v pp.Value) bool {
	if v.Kind == pp.Var && slices.Contains(t.loops, v.Str) {
		return true
	}
	for _, x := range append(slices.Clone(v.Items), v.Keys...) {
		if t.readsLoop(x) {
			return true
		}
	}
	return v.Of != nil && t.readsLoop(*v.Of)
}

const eppText = "prints a value that isn't text, a whole number, a boolean or undef, such as a list, which Puppet prints in its own format"

func (t *eppTmpl) print(code string, live bool) (string, string) {
	v, loop, why := t.expr(code, "print")
	if loop != "" || why != "" || !live {
		return loop, why
	}
	m, ok := t.memo["="+code]
	if !ok {
		m.hcl, m.why = t.printHCL(code, v)
		t.memo["="+code] = m
	}
	if m.why != "" {
		return "", m.why
	}
	return t.name(code, m.hcl), ""
}

// printHCL is the HCL of what v, code, prints, or why it can't be.
func (t *eppTmpl) printHCL(code string, v pp.Value) (string, string) {
	c := t.s.c
	c.whole = true
	x, why := t.s.settle(v)
	switch {
	case why != "":
		return "", why
	case c.renders[x.Str] != nil && x.Kind == pp.String:
		return "", "prints what another template renders, which the converter doesn't translate"
	case c.hostReads[x.Str] != nil && x.Kind == pp.String:
		hr := c.hostReads[x.Str]
		hr.read = true
		t.r.host = true
		t.r.notes = append(t.r.notes, "renders "+t.name(code, hr.expr)+" from "+hr.key+" in the host data in "+hieraDir+"/ beside the circuit, as Puppet looks it up in Hiera on each host: write that with conn3x convert puppet -hiera -out "+hieraDir+" CONTROL_REPO")
		return hr.expr, ""
	case x.Secret:
		return "", "prints a value that holds a secret; the converter writes none in the circuit"
	}
	s, ok := interpolated(x)
	if !ok {
		return "", eppText
	}
	if why := textWhy(s); why != "" {
		return "", "prints " + why
	}
	return string(hclwrite.TokensForValue(cty.StringVal(s)).Bytes()), ""
}

// textWhy is why text can't be written as a file's content, or "".
func textWhy(s string) string {
	switch {
	case !norm.NFC.IsNormalString(s):
		return notNFC
	case controls(s, "\t\n\r"):
		return binary
	}
	return ""
}

func (t *eppTmpl) test(code string, live bool) (bool, string) {
	v, holds, why := t.cond(code)
	if why != "" || !live {
		return false, why
	}
	m, ok := t.memo["?"+code]
	if !ok {
		t.s.c.whole = false
		var x pp.Value
		if x, m.why = t.s.settle(v); m.why == "" {
			m.ok, m.why = holds(x)
		}
		t.memo["?"+code] = m
	}
	return m.ok, m.why
}

// cond reads the test code, into the value it settles and whether that
// value makes it hold.
func (t *eppTmpl) cond(code string) (pp.Value, func(pp.Value) (bool, string), string) {
	if t.ruby {
		return t.rubyCond(code)
	}
	v, _, why := t.expr(code, "test")
	return v, func(x pp.Value) (bool, string) { return truthy(x), "" }, why
}

func (t *eppTmpl) each(list, name string, live bool) (string, string, string) {
	switch {
	case hclWord[name]:
		return "", "", "names a loop's item " + t.sigil() + name + ", which templatefile reads as something else"
	case convert.Secretish(name):
		return "", "", "names a loop's item " + t.sigil() + name + ", which looks like it holds a secret; the converter writes none in the circuit"
	case t.ruby && name == "scope":
		// It would hide the scope method, which a tag reads variables by.
		return "", "", "names a loop's item scope, which Puppet's templates read variables by"
	}
	v, _, why := t.expr(list, "walk")
	t.loops = append(t.loops, name)
	if why != "" || !live {
		return name, "", why
	}
	m, ok := t.memo["|"+list]
	if !ok {
		m.hcl, m.why = t.walkHCL(v)
		t.memo["|"+list] = m
	}
	if m.why != "" {
		return "", "", m.why
	}
	return name, t.name(list, m.hcl), ""
}

// walkHCL is the HCL of the list v walks, or why it can't be.
func (t *eppTmpl) walkHCL(v pp.Value) (string, string) {
	t.s.c.whole = false
	x, why := t.s.settle(v)
	switch {
	case why != "":
		return "", why
	case x.Kind != pp.Array:
		return "", "walks something other than a list, such as a hash, which the converter doesn't translate yet"
	case x.Secret:
		return "", "walks a list that holds a secret; the converter writes none in the circuit"
	}
	items := []cty.Value{}
	for _, it := range x.Items {
		s, ok := interpolated(it)
		if !ok {
			return "", "walks a list with an item that isn't text, a whole number, a boolean or undef"
		}
		if why := textWhy(s); why != "" {
			return "", "walks a list with " + why
		}
		items = append(items, cty.StringVal(s))
	}
	lv := cty.ListValEmpty(cty.String)
	if len(items) > 0 {
		lv = cty.ListVal(items)
	}
	return string(hclwrite.TokensForValue(lv).Bytes()), ""
}

// name is a name for hcl in what the step passes: code's, unless that's
// taken by another value, a loop's variable or a templatefile keyword.
func (t *eppTmpl) name(code, hcl string) string {
	name := t.names.Name(convert.Slug(code), hcl, func(n string) bool { return hclWord[n] || slices.Contains(t.loops, n) })
	t.pass[name] = hcl
	return name
}

// template makes the template step for a file whose content is r, what
// a template renders, into attrs, which hold its path first.
func (c *catalog) template(res *resource, r *rendered, attrs []attr) []attr {
	attrs[0].k = "destination"
	mod, rel, _ := strings.Cut(r.src, "/")
	if e := path.Ext(rel); e == ".epp" || e == ".erb" {
		rel = strings.TrimSuffix(rel, e)
	}
	out := "templates/" + mod + "/" + rel
	// The same template with other parameters can render other text.
	name := c.tftpls.Name(out, string(r.tftpl), nil) + ".tftpl"
	if c.res.Files == nil {
		c.res.Files = map[string][]byte{}
	}
	c.res.Files[name] = r.tftpl
	step := []attr{attrs[0], {k: "source", raw: `"${path.module}/` + quoted(name) + `"`}}
	if r.vars != "" {
		step = append(step, attr{k: "vars", raw: r.vars})
	}
	attrs = append(step, attrs[1:]...)
	res.notes = append(res.notes, r.notes...)
	c.hostUsed = c.hostUsed || r.host
	return attrs
}

// declaring is the first template or epp call in vs that may run code
// that declares a class, or "". A template whose tags only read, print
// and test variables and walk lists can't, so when the converter can't
// render one, only what it's for stays for review.
func (c *catalog) declaring(vs ...pp.Value) string {
	for _, v := range vs {
		if v.Kind == pp.Call && (v.Str == "template" || v.Str == "epp") && c.mayRun(v) {
			return v.Str
		}
		if f := c.declaring(v.Items...); f != "" {
			return f
		}
		if f := c.declaring(v.Keys...); f != "" {
			return f
		}
		if v.Of != nil {
			if f := c.declaring(*v.Of); f != "" {
				return f
			}
		}
	}
	return ""
}

// mayRun is whether the template or epp call v may run code: a template
// it can't name, find or read counts as one that may.
func (c *catalog) mayRun(v pp.Value) bool {
	files := v.Items
	if v.Str == "epp" && len(files) > 0 {
		// The parameters, declaring walks.
		files = files[:1]
	}
	if len(files) == 0 {
		return true
	}
	for _, f := range files {
		if f.Kind != pp.String || f.Items != nil {
			return true
		}
		key := v.Str + " " + f.Str
		runs, ok := c.tmplRuns[key]
		if !ok {
			runs = true
			if mod, rel, ok := tmplPath(f.Str); ok {
				if raw, why := c.moduleFile(mod, "templates", rel, ""); why == "" && raw != nil {
					runs = tagsRun(string(raw), v.Str == "template")
				}
			}
			if c.tmplRuns == nil {
				c.tmplRuns = map[string]bool{}
			}
			c.tmplRuns[key] = runs
		}
		if runs {
			return true
		}
	}
	return false
}

// tagsRun is whether src, an ERB template with ruby, or else an EPP one,
// may run code: whether it has a tag other than a comment, an if, elsif,
// else, unless, end or each, a print, or a parameter tag, or one whose
// code may call a function. One the readers refuse counts as one that may.
func tagsRun(src string, ruby bool) bool {
	const runs = "runs"
	if ruby {
		var loops []string
		plain := func(code string) string {
			if !plainRuby(code, loops) {
				return runs
			}
			return ""
		}
		_, why := erb.Parse("", src, erb.Handler{Ruby: true,
			Print: func(code string, _ bool) (string, string) { return "", plain(code) },
			Test:  func(code string, _ bool) (bool, string) { return false, plain(code) },
			Each: func(list, name string, _ bool) (string, string, string) {
				// Ruby reads the list outside the block, where its item
				// isn't a local yet but a call.
				why := plain(list)
				loops = append(loops, name)
				return name, "", why
			},
			EndEach: func() { loops = loops[:len(loops)-1] }})
		return why != ""
	}
	plain := func(code string) string {
		if v, why := pp.Expr(code); why != "" || renders(v) != "" {
			return runs
		}
		return ""
	}
	_, why, _ := epp.Parse("", src, epp.Handler{
		Params: func(code string) string {
			ps, why := pp.Params(code)
			for _, p := range ps {
				if p.Default != nil && renders(*p.Default) != "" {
					return runs
				}
			}
			return why
		},
		Print:   func(code string, _ bool) (string, string) { return "", plain(code) },
		Test:    func(code string, _ bool) (bool, string) { return false, plain(code) },
		Each:    func(list, name string, _ bool) (string, string, string) { return name, "", plain(list) },
		EndEach: func() {}})
	return why != ""
}
