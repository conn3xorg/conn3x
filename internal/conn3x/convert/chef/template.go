// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package chef

import (
	"fmt"
	"path"
	"reflect"
	"regexp"
	"strconv"
	"strings"

	"github.com/zclconf/go-cty/cty"
	"golang.org/x/text/unicode/norm"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"github.com/opentofu/opentofu/internal/conn3x/convert/chef/ruby"
	"github.com/opentofu/opentofu/internal/conn3x/convert/erb"
	"github.com/opentofu/opentofu/internal/conn3x/convert/jinja"
)

// What Cinc 19.4.46 did with the templates cookbook, in
// testdata/templates.cinc.json, is behind how a template converts: its
// source defaults to the base name of the resource's title, not its
// path, and .erb; a new file gets mode 0644; and node reads in the
// template see the attributes as the whole run set them, since Chef
// renders it as it converges. A template has no platform_family? or
// platform?: Chef fails on one.

// templateFile reads a template's ERB source from the templates/ of cb,
// the cookbook it's in, into the .tftpl the step renders.
func (c *conv) templateFile(st *step, cb, title string, g given) string {
	if v, line, ok := g.take("cookbook"); ok && (!plain(v) || v.Str != cb) {
		return fmt.Sprintf("takes its source from another cookbook at line %d, which the converter doesn't convert yet", line)
	}
	src := path.Base(title) + ".erb"
	if v, line, ok := g.take("source"); ok {
		if !plain(v) {
			return fmt.Sprintf("gives source something other than one file's name at line %d", line)
		}
		src = v.Str
	}
	t := &erbTmpl{c: c, vars: map[string]ruby.Value{}, pass: map[string]cty.Value{}}
	if v, line, ok := g.take("variables"); ok {
		if v.Kind != ruby.Hash {
			return fmt.Sprintf("gives variables something other than a hash at line %d", line)
		}
		for i, k := range v.Keys {
			// Chef sets @node and @template_finder after variables, over them.
			if k.Str == "node" || k.Str == "template_finder" {
				return fmt.Sprintf("gives variables %s at line %d, which Chef sets itself over it", k.Str, line)
			}
			if !plain(k) && k.Kind != ruby.Symbol || !ivar.MatchString(k.Str) || t.vars[k.Str].Kind != 0 {
				return fmt.Sprintf("gives variables a key at line %d that isn't one name, once", line)
			}
			t.vars[k.Str] = v.Items[i]
		}
	}
	out, data, _, why := c.bookFile(cb, "templates", "source", src)
	if why != "" {
		return why
	}
	nodes, why := erb.Parse("templates/"+strings.TrimPrefix(out, "templates/"+cb+"/"), data, erb.Handler{Print: t.Print, Test: t.Test, Each: t.Each, EndEach: t.EndEach})
	if why != "" {
		return "has a source that " + why
	}
	out = strings.TrimSuffix(out, ".erb")
	tftpl := jinja.Write(nodes)
	// The same source with other variables can take other branches.
	name := out + ".tftpl"
	for i := 2; ; i++ {
		// An empty .tftpl is one too.
		if have, ok := c.tmpls[name]; !ok || have == string(tftpl) {
			break
		}
		name = fmt.Sprintf("%s_%d.tftpl", out, i)
	}
	if c.tmpls == nil {
		c.tmpls = map[string]string{}
	}
	c.tmpls[name] = string(tftpl)
	st.files = map[string][]byte{name: tftpl}
	st.attrs = append(st.attrs, attr{k: "source", raw: `"${path.module}/` + quoted(name) + `"`})
	if len(t.pass) > 0 {
		st.attrs = append(st.attrs, attr{k: "vars", v: cty.ObjectVal(t.pass)})
	}
	if v, line, ok := g.take("sensitive"); ok {
		if v.Kind != ruby.Bool {
			return fmt.Sprintf("gives sensitive something other than true or false at line %d", line)
		}
		if v.Bool {
			st.attrs = append(st.attrs, attr{k: "write_only", v: cty.True})
			st.notes = append(st.notes, "Chef keeps this file out of its logs. With write_only, the rendered file stays out of the plan and state, but its vars don't.")
		}
	}
	return ""
}

// readSource reads the source of s, a cookbook_file or template in the
// recipe rel, as its step will, which charges the run for it, and is the
// size of a template's, which each resource that renders it is charged
// for too. Another node's run, whose steps are never made, reads none.
func (c *conv) readSource(rel string, s ruby.Stmt) int {
	dir, src := map[string]string{"cookbook_file": "files", "template": "templates"}[s.Name], ""
	if dir == "" || c.peer || len(s.Args) != 1 || !plain(s.Args[0]) {
		return 0
	}
	if src = path.Base(s.Args[0].Str); dir == "templates" {
		src += ".erb"
	}
	for _, p := range s.Body {
		if p.Name == "source" && len(p.Args) == 1 && plain(p.Args[0]) {
			src = p.Args[0].Str
		}
	}
	_, data, _, _ := c.bookFile(strings.SplitN(rel, "/", 2)[0], dir, "source", src)
	return len(data)
}

var (
	ivar = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	// ref is a variable, node or a loop's item, with [] reads of text or
	// symbol keys; test is one, alone or == or != a literal.
	ref     = regexp.MustCompile(`^(@?[A-Za-z_][A-Za-z0-9_]*)((?:\[(?:'[^'\\]*'|"[^"\\#]*"|:[A-Za-z_][A-Za-z0-9_]*)\])*)$`)
	refKey  = regexp.MustCompile(`\[(?:'([^']*)'|"([^"]*)"|:(\w+))\]`)
	test    = regexp.MustCompile(`^(.+?)(?: *(==|!=) *('[^'\\]*'|"[^"\\#]*"|:[A-Za-z_][A-Za-z0-9_]*|-?(?:0|[1-9][0-9]*)|true|false|nil))?$`)
	hclWord = set("for", "in", "if", "else", "endif", "endfor", "true", "false", "null")
)

// erbTmpl reads the Ruby in a template's tags: vars are what variables
// gives it, pass what the step passes the .tftpl, and loops the names of
// the each loops around the tag.
type erbTmpl struct {
	c     *conv
	vars  map[string]ruby.Value
	pass  map[string]cty.Value
	loops []string
}

const notSubset = "has Ruby the converter doesn't translate exactly, such as a method call"

// value is what code, a ref, gives, or the loop variable it names.
func (t *erbTmpl) value(code string, live bool) (any, string, string) {
	m := ref.FindStringSubmatch(code)
	if m == nil {
		return nil, "", notSubset
	}
	path := refPath(m[2])
	switch {
	case m[1] == "node" && path != nil:
		if !live {
			return nil, "", ""
		}
		r := ruby.Value{Kind: ruby.NodeRead, Path: path}
		x, why := t.c.read(r)
		for _, p := range t.c.peers {
			// The .tftpl is the same on every host.
			if y, w := p.peerRead(r); why == "" {
				if why = w; w == "" && !reflect.DeepEqual(x, y) {
					why = "reads " + nodePath(keysOf(path)) + ", which differs by node"
				}
			}
		}
		// read names a recipe's line; erb adds the template's.
		return x, "", strings.Replace(why, " at line 0,", ",", 1)
	case m[1][0] != '@':
		for _, l := range t.loops {
			if l == m[1] && path == nil {
				return nil, l, ""
			}
		}
		return nil, "", notSubset
	case !live:
		return nil, "", ""
	}
	v, ok := t.vars[m[1][1:]]
	if !ok {
		return nil, "", "reads " + quote(m[1]) + ", which variables doesn't set"
	}
	for _, k := range path {
		if v.Kind != ruby.Hash {
			return nil, "", "reads a key of " + quote(m[1]) + " that isn't in a hash"
		}
		i := 0
		for i < len(v.Keys) && (v.Keys[i].Kind != k.Kind && v.Keys[i].Raw != mashKey || v.Keys[i].Str != k.Str) {
			i++
		}
		if i == len(v.Keys) {
			// Ruby's Hash gives nil for a key it hasn't, a symbol for text
			// too; a Mash, from a node or data bag read, takes either.
			v = ruby.Value{Kind: ruby.Nil}
		} else {
			v = v.Items[i]
		}
	}
	x, why := t.c.value(v)
	var left []string
	if _, ok := convert.WithoutSecrets(textOf(x), "", ".", &left); why == "" && (!ok || len(left) > 0 || convert.Secretish(m[1]) || secretPath(keysOf(path))) {
		why = "reads " + quote(m[1]) + ", which looks like it holds a secret; the converter writes none in the circuit"
	}
	return x, "", why
}

// refPath is the keys of keys, a ref's [] reads.
func refPath(keys string) []ruby.Value {
	var path []ruby.Value
	for _, k := range refKey.FindAllStringSubmatch(keys, -1) {
		v := ruby.Value{Kind: ruby.String, Str: k[1] + k[2]}
		if k[3] != "" {
			v = ruby.Value{Kind: ruby.Symbol, Str: k[3]}
		}
		path = append(path, v)
	}
	return path
}

// templateReads are the node attributes the templates c's run read could
// read, by their keys joined with NUL: every node read in their tags,
// live or not, as value finds one.
func templateReads(c *conv) map[string][]ruby.Value {
	out := map[string][]ruby.Value{}
	add := func(code string) {
		if m := ref.FindStringSubmatch(code); m != nil && m[1] == "node" {
			if p := refPath(m[2]); p != nil {
				out[strings.Join(keysOf(p), "\x00")] = p
			}
		}
	}
	for key := range c.charged {
		if strings.Split(key, "\x00")[1] != "templates" {
			continue
		}
		erb.Parse("", c.srcs[key].data, erb.Handler{
			Print: func(code string, _ bool) (string, string) { add(code); return "x", "" },
			Test: func(code string, _ bool) (bool, string) {
				if m := test.FindStringSubmatch(code); m != nil {
					add(m[1])
				}
				return true, ""
			},
			Each:    func(list, name string, _ bool) (string, string, string) { add(list); return name, "", "" },
			EndEach: func() {},
		})
	}
	return out
}

// text is x as Ruby's to_s writes it, which <%= %> prints.
func text(x any) (string, bool) {
	switch x := x.(type) {
	case string:
		return x, norm.NFC.IsNormalString(x)
	case sym:
		return string(x), true
	case int64:
		return strconv.FormatInt(x, 10), true
	case bool:
		return strconv.FormatBool(x), true
	case nil:
		return "", true
	}
	return "", false
}

const notText = "prints a list, a hash, or text not in Unicode NFC"

func (t *erbTmpl) Print(code string, live bool) (string, string) {
	x, loop, why := t.value(code, live)
	if loop != "" || why != "" || !live {
		return loop, why
	}
	s, ok := text(x)
	if !ok {
		return "", notText
	}
	return t.name(code, cty.StringVal(s)), ""
}

// name is a name for v in what the step passes: code's, unless that's
// taken by another value, a loop's variable or a templatefile keyword.
func (t *erbTmpl) name(code string, v cty.Value) string {
	base := convert.Slug(code)
	name := base
	for i := 2; ; i++ {
		have, ok := t.pass[name]
		if (!ok || have.Equals(v).True()) && !hclWord[name] && !t.looping(name) {
			t.pass[name] = v
			return name
		}
		name = base + "_" + strconv.Itoa(i)
	}
}

func (t *erbTmpl) looping(name string) bool {
	for _, l := range t.loops {
		if l == name {
			return true
		}
	}
	return false
}

func (t *erbTmpl) Test(code string, live bool) (bool, string) {
	m := test.FindStringSubmatch(code)
	if m == nil {
		return false, notSubset
	}
	x, loop, why := t.value(m[1], live)
	switch {
	case loop != "":
		return false, "tests a loop's item, which the converter doesn't translate yet"
	case why != "" || !live:
		return false, why
	case m[2] == "":
		return x != nil && x != false, ""
	}
	var lit any
	switch l := m[3]; {
	case l[0] == '\'' || l[0] == '"':
		lit = l[1 : len(l)-1]
	case l[0] == ':':
		lit = sym(l[1:])
	case l == "true" || l == "false":
		lit = l == "true"
	case l == "nil":
	default:
		n, err := strconv.ParseInt(l, 10, 64)
		if err != nil {
			return false, notSubset
		}
		lit = n
	}
	return reflect.DeepEqual(x, lit) == (m[2] == "=="), ""
}

func (t *erbTmpl) Each(list, name string, live bool) (string, string, string) {
	// node as an item would hide the node, which value reads first.
	if hclWord[name] || name == "node" {
		return "", "", "names a loop's item " + name + ", which templatefile or Chef reads as something else"
	}
	t.loops = append(t.loops, name)
	x, loop, why := t.value(list, live)
	if loop != "" {
		return "", "", notSubset
	}
	if why != "" || !live {
		return name, "", why
	}
	items, ok := x.([]any)
	if !ok {
		return "", "", "walks something other than a list, such as a hash, whose order the converter doesn't keep yet"
	}
	var out []cty.Value
	for _, it := range items {
		s, ok := text(it)
		if !ok {
			return "", "", notText
		}
		out = append(out, cty.StringVal(s))
	}
	v := cty.ListValEmpty(cty.String)
	if out != nil {
		v = cty.ListVal(out)
	}
	return name, t.name(list, v), ""
}

func (t *erbTmpl) EndEach() { t.loops = t.loops[:len(t.loops)-1] }
