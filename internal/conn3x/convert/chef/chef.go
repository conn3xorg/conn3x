// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

// Package chef converts a Chef recipe, and the recipes it includes, into a
// circuit, without running any Ruby. A file is read with the ruby reader,
// and a recipe converts only when every call in it, at any depth, is one
// the converter knows: include_recipe, and the package and service
// resources with the properties listed in props. Any other call could add,
// drop or change resources as Chef runs it, so the whole file is left for
// review, never just the call.
package chef

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"github.com/opentofu/opentofu/internal/conn3x/convert/chef/ruby"
)

// maxFile is the largest file read, as the reader takes no larger.
const maxFile = 1 << 20

// props are the resources the converter knows, each with the properties it
// takes in the resource's block. version is taken only so that a resource
// setting it goes to review on its own, not with the whole file: it
// doesn't convert yet.
var props = map[string]map[string]bool{
	"package": {"package_name": true, "version": true, "action": true},
	"service": {"service_name": true, "action": true},
}

// metaKeys are the metadata.rb calls that only describe the cookbook.
var metaKeys = map[string]bool{
	"name": true, "maintainer": true, "maintainer_email": true, "license": true, "description": true,
	"long_description": true, "version": true, "chef_version": true, "ohai_version": true, "supports": true,
	"depends": true, "issues_url": true, "source_url": true, "privacy": true,
}

// loaded are the cookbook directories Chef loads Ruby from into every run
// that has the cookbook, before any recipe.
var loaded = []string{"libraries", "resources", "providers", "definitions", "ohai"}

var (
	cookbookName = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	recipeName   = regexp.MustCompile(`^([A-Za-z0-9_.-]+)(?:::([A-Za-z0-9_-]+))?$`)
)

type book struct {
	name, dir string
	deps      []string
}

type conv struct {
	path  []string
	books map[string]*book
	seen  map[string]bool
	used  map[string]int
	body  *hclwrite.Body
	heads []string // TODO(convert) lines on files Chef loads before any recipe
	res   convert.Result
}

// Convert converts recipe, as COOKBOOK or COOKBOOK::RECIPE, from the
// cookbook in dir, finding the cookbooks its metadata.rb depends on in the
// directories of path. An empty recipe is the cookbook's default.
func Convert(dir, recipe string, path []string) (convert.Result, error) {
	c := &conv{path: path, books: map[string]*book{}, seen: map[string]bool{}, used: map[string]int{},
		res: convert.Result{Unit: "resource", NotesOnce: true}}
	root, err := c.load(dir, "")
	if err != nil {
		return convert.Result{}, err
	}
	if recipe == "" {
		recipe = root.name
	}
	m := recipeName.FindStringSubmatch(recipe)
	switch {
	case m == nil:
		return convert.Result{}, fmt.Errorf("%q isn't a recipe name, such as %s or %s::default", recipe, root.name, root.name)
	case m[1] != root.name:
		return convert.Result{}, fmt.Errorf("%s is in the cookbook %s, but %s is the cookbook %s", recipe, m[1], dir, root.name)
	case m[2] == "":
		m[2] = "default"
	}
	run := root.name
	if m[2] != "default" {
		run += "::" + m[2]
	}

	f := hclwrite.NewEmptyFile()
	body := f.Body()
	convert.Comment(body, fmt.Sprintf("Converted from the Chef recipe %s by conn3x convert chef.", run))
	convert.Comment(body, "Search for TODO(convert) to find what still needs a person.")
	body.AppendNewline()
	name := convert.Slug(run)
	for _, v := range []struct{ name, typ, desc string }{
		{name + "_hosts", "map(string)", fmt.Sprintf("Hosts to apply the Chef recipe %s to, as name = address.", run)},
		{"ssh_user", "string", "User Conn3x logs in as."},
		{"ssh_private_key_file", "string", "Private key Conn3x logs in with."},
	} {
		b := body.AppendNewBlock("variable", []string{v.name}).Body()
		b.SetAttributeRaw("type", ident(v.typ))
		b.SetAttributeValue("description", cty.StringVal(v.desc))
		body.AppendNewline()
	}
	cb := body.AppendNewBlock("circuit", []string{name}).Body()
	cb.SetAttributeRaw("hosts", ident("var."+name+"_hosts"))
	cb.AppendNewline()
	ssh := cb.AppendNewBlock("ssh", nil).Body()
	ssh.SetAttributeRaw("user", ident("var.ssh_user"))
	ssh.SetAttributeRaw("private_key_file", ident("var.ssh_private_key_file"))
	// chef-client runs as root.
	ssh.SetAttributeValue("become", cty.True)
	c.body = cb
	if err := c.closure(root); err != nil {
		return convert.Result{}, err
	}
	for _, h := range c.heads {
		cb.AppendNewline()
		convert.Comment(cb, h)
	}
	// Ruby Chef loads before any recipe could change what every recipe
	// does, so none converts.
	if len(c.res.Review) == 0 {
		if err := c.recipe(root.name, m[2]); err != nil {
			return convert.Result{}, err
		}
	}
	c.res.HCL = hclwrite.Format(f.Bytes())
	return c.res, nil
}

// load reads the cookbook in dir, whose name must be want unless want is "".
func (c *conv) load(dir, want string) (*book, error) {
	if _, err := os.Stat(filepath.Join(dir, "metadata.json")); err == nil {
		return nil, fmt.Errorf("%s has a metadata.json, which Chef reads instead of metadata.rb; the converter reads metadata.rb only", dir)
	}
	b := &book{dir: dir}
	src, err := c.readFile(filepath.Join(dir, "metadata.rb"), b)
	if err != nil {
		return nil, err
	}
	f := ruby.Read(src)
	rel := filepath.Base(dir) + "/metadata.rb"
	if why := metaWhy(f, b); why != "" {
		if want == "" {
			want = filepath.Base(dir)
		}
		b.name = want
		c.fileIssue(want, rel, why)
		return b, nil
	}
	switch {
	case b.name == "":
		return nil, fmt.Errorf("%s has no name, which Chef needs", rel)
	case want != "" && b.name != want:
		return nil, fmt.Errorf("%s names the cookbook %s, not %s, the directory Chef finds it in", rel, b.name, want)
	}
	return b, nil
}

// metaWhy reads what f, a metadata.rb, says into b, or says why it can't.
func metaWhy(f ruby.File, b *book) string {
	if len(f.Refused) > 0 {
		return fmt.Sprintf("line %d %s", f.Refused[0].Line, f.Refused[0].Why)
	}
	for _, s := range f.Stmts {
		if s.Kind != ruby.Call || !metaKeys[s.Name] || s.Block {
			return fmt.Sprintf("line %d %s, which the converter doesn't know", s.Line, does(s))
		}
		for _, a := range s.Args {
			if !plain(a) {
				return fmt.Sprintf("line %d gives %s something other than text", s.Line, s.Name)
			}
		}
		switch s.Name {
		case "name":
			if len(s.Args) != 1 || !cookbookName.MatchString(s.Args[0].Str) {
				return fmt.Sprintf("line %d gives name something other than a cookbook name", s.Line)
			}
			b.name = s.Args[0].Str
		case "depends":
			if len(s.Args) < 1 || len(s.Args) > 2 || !cookbookName.MatchString(s.Args[0].Str) {
				return fmt.Sprintf("line %d gives depends something other than a cookbook name and a version", s.Line)
			}
			b.deps = append(b.deps, s.Args[0].Str)
		}
	}
	return ""
}

// plain is text with nothing to resolve.
func plain(v ruby.Value) bool { return v.Kind == ruby.String && v.Parts == nil }

// closure loads every cookbook root depends on, as Chef does for the run,
// and checks the Ruby Chef loads from each before any recipe.
func (c *conv) closure(root *book) error {
	c.books[root.name] = root
	queue := []*book{root}
	for len(queue) > 0 {
		b := queue[0]
		queue = queue[1:]
		if err := c.runFiles(b); err != nil {
			return err
		}
		for _, d := range b.deps {
			if c.books[d] != nil {
				continue
			}
			dir, err := c.find(d, b.name)
			if err != nil {
				return err
			}
			nb, err := c.load(dir, d)
			if err != nil {
				return err
			}
			c.books[d] = nb
			queue = append(queue, nb)
		}
	}
	return nil
}

func (c *conv) find(name, from string) (string, error) {
	for _, p := range c.path {
		dir := filepath.Join(p, name)
		if st, err := os.Stat(dir); err == nil && st.IsDir() {
			// The cookbook may be a link, but not to outside the path.
			_, err := c.inside(dir, &book{dir: p})
			return dir, err
		}
	}
	return "", fmt.Errorf("%s depends on the cookbook %s, which isn't in %s; give the directory it's in with -cookbook-path", from, name, strings.Join(c.path, string(filepath.ListSeparator)))
}

// runFiles checks the files Chef loads from b into the run before any
// recipe: attribute files, which must only set attributes, and libraries,
// custom resources and the like, which the converter doesn't read.
func (c *conv) runFiles(b *book) error {
	for _, d := range loaded {
		if ents, err := c.readDir(filepath.Join(b.dir, d), b); err != nil {
			return err
		} else if len(ents) > 0 {
			c.fileIssue(b.name, b.name+"/"+d+"/", "is Ruby Chef loads into the run before any recipe, which the converter doesn't read")
		}
	}
	ents, err := c.readDir(filepath.Join(b.dir, "attributes"), b)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".rb") {
			continue
		}
		rel := b.name + "/attributes/" + e.Name()
		src, err := c.readFile(filepath.Join(b.dir, "attributes", e.Name()), b)
		if err != nil {
			return err
		}
		f := ruby.Read(src)
		why := ""
		if len(f.Refused) > 0 {
			why = fmt.Sprintf("line %d %s", f.Refused[0].Line, f.Refused[0].Why)
		}
		for _, s := range f.Stmts {
			if why == "" && s.Kind != ruby.Assign {
				why = fmt.Sprintf("line %d %s, where the converter takes only attributes being set", s.Line, does(s))
			}
		}
		if why != "" {
			c.fileIssue(b.name, rel, why+"; Chef loads it into the run before any recipe")
		}
	}
	return nil
}

// fileIssue leaves a file Chef loads before any recipe for review, and
// with it every recipe of the run.
func (c *conv) fileIssue(cookbook, rel, why string) {
	c.res.Review = append(c.res.Review, convert.Issue{Task: "cookbook " + cookbook, File: rel, Reason: why + ", so no recipe of the run converts"})
	c.heads = append(c.heads, fmt.Sprintf("TODO(convert): %s %s, so no recipe of the run converts.", rel, why))
}

// does says what s is, for a reason.
func does(s ruby.Stmt) string {
	switch s.Kind {
	case ruby.Assign:
		return "sets an attribute"
	case ruby.If:
		return "branches on the platform"
	}
	return "calls " + s.Name
}

// recipe converts cb::name where Chef converges it, unless the run has
// already loaded it, as include_recipe does.
func (c *conv) recipe(cb, name string) error {
	key := cb + "::" + name
	if c.seen[key] {
		return nil
	}
	c.seen[key] = true
	b := c.books[cb]
	rel := cb + "/recipes/" + name + ".rb"
	src, err := c.readFile(filepath.Join(b.dir, "recipes", name+".rb"), b)
	if err != nil {
		return fmt.Errorf("Chef can't load the recipe %s: %w", key, err)
	}
	f := ruby.Read(src)
	if line, why := c.check(f); why != "" {
		n := count(f.Stmts)
		task := "recipe[" + key + "]"
		why = fmt.Sprintf("%s; that could add, drop or change resources, so the whole file, with %d %s, is left for review", why, n, plural(n, "resource"))
		c.res.Review = append(c.res.Review, convert.Issue{Task: task, File: rel, Line: line, Reason: why})
		c.body.AppendNewline()
		convert.Comment(c.body, fmt.Sprintf("TODO(convert): Recipe %s (%s line %d) %s.", key, rel, line, why))
		return nil
	}
	for _, s := range f.Stmts {
		if s.Name != "include_recipe" {
			c.resource(rel, s)
			continue
		}
		m := recipeName.FindStringSubmatch(s.Args[0].Str)
		if m[2] == "" {
			m[2] = "default"
		}
		if c.books[m[1]] == nil {
			return fmt.Errorf("%s line %d includes %s, but %s isn't the cookbook converted or one it depends on, so Chef can't find it", rel, s.Line, s.Args[0].Str, m[1])
		}
		if err := c.recipe(m[1], m[2]); err != nil {
			return err
		}
	}
	return nil
}

// check is where and why f goes to review as a whole: a statement the
// reader refused, or a call the converter doesn't know, at any depth.
func (c *conv) check(f ruby.File) (int, string) {
	if len(f.Refused) > 0 {
		r := f.Refused[0]
		return r.Line, r.Why
	}
	for _, s := range f.Stmts {
		switch {
		case s.Kind != ruby.Call:
			return s.Line, does(s) + ", which the converter doesn't convert yet"
		case s.Name == "include_recipe":
			if s.Block || len(s.Args) != 1 || !plain(s.Args[0]) || !recipeName.MatchString(s.Args[0].Str) {
				return s.Line, "calls include_recipe with something other than one recipe's name"
			}
		case props[s.Name] == nil:
			return s.Line, "calls " + s.Name + ", which the converter doesn't know"
		default:
			for _, p := range s.Body {
				if p.Kind != ruby.Call || !props[s.Name][p.Name] || p.Block {
					return p.Line, fmt.Sprintf("%s in a %s block, which the converter doesn't know", does(p), s.Name)
				}
			}
		}
	}
	return 0, ""
}

// count is the resources the reader saw in ss, to say how many a file
// left for review holds.
func count(ss []ruby.Stmt) int {
	n := 0
	for _, s := range ss {
		switch {
		case s.Kind == ruby.If:
			for _, b := range s.Branches {
				n += count(b.Body)
			}
		case s.Kind == ruby.Call && s.Name != "include_recipe":
			n++
		}
	}
	return n
}

func plural(n int, s string) string {
	if n == 1 {
		return s
	}
	return s + "s"
}

// resource converts s, a package or service the check let through, to a
// step, or leaves it for review.
func (c *conv) resource(rel string, s ruby.Stmt) {
	task := s.Name + "[…]"
	if len(s.Args) == 1 && plain(s.Args[0]) {
		task = s.Name + "[" + convert.SecretValue.ReplaceAllString(s.Args[0].Str, "…") + "]"
	}
	attrs, why := attrsOf(s)
	c.body.AppendNewline()
	if why != "" {
		c.res.Review = append(c.res.Review, convert.Issue{Task: task, File: rel, Line: s.Line, Reason: why})
		convert.Comment(c.body, fmt.Sprintf("TODO(convert): Resource %s (%s line %d) %s.", task, rel, s.Line, why))
		return
	}
	c.res.Converted++
	if attrs == nil {
		convert.Comment(c.body, fmt.Sprintf("Chef: %s line %d, %s, has action :nothing, so Chef acts on it only when notified.", rel, s.Line, task))
		return
	}
	convert.Comment(c.body, fmt.Sprintf("Chef: %s line %d, %s", rel, s.Line, task))
	label := convert.Unique(convert.Slug(s.Args[0].Str+"_"+s.Name), c.used)
	bb := c.body.AppendNewBlock("step", []string{label}).Body().AppendNewBlock(s.Name, nil).Body()
	for _, a := range attrs {
		bb.SetAttributeValue(a.k, a.v)
	}
}

type attr struct {
	k string
	v cty.Value
}

// attrsOf is the step block's attributes for s, nil for a resource that
// does nothing, or why s stays for review.
func attrsOf(s ruby.Stmt) ([]attr, string) {
	if len(s.Args) != 1 {
		return nil, fmt.Sprintf("names %d resources, where the converter takes one", len(s.Args))
	}
	if !plain(s.Args[0]) {
		return nil, "has a name that isn't plain text, which the converter doesn't convert yet"
	}
	name := s.Args[0].Str
	var actions []string
	for _, p := range s.Body {
		if len(p.Args) != 1 {
			return nil, fmt.Sprintf("gives %s %d values at line %d", p.Name, len(p.Args), p.Line)
		}
		v := p.Args[0]
		switch p.Name {
		case "package_name", "service_name":
			if !plain(v) {
				return nil, fmt.Sprintf("gives %s something other than plain text at line %d", p.Name, p.Line)
			}
			name = v.Str
		case "action":
			actions = nil
			list := []ruby.Value{v}
			if v.Kind == ruby.Array {
				list = v.Items
			}
			for _, a := range list {
				if a.Kind != ruby.Symbol {
					return nil, fmt.Sprintf("gives action something other than symbols at line %d", p.Line)
				}
				actions = append(actions, a.Str)
			}
		default:
			return nil, fmt.Sprintf("sets %s at line %d, which the converter doesn't convert yet", p.Name, p.Line)
		}
	}
	// The title labels the step, so it mustn't hold a secret either.
	if convert.SecretValue.MatchString(name) || convert.SecretValue.MatchString(s.Args[0].Str) {
		return nil, "has a name that looks like it holds a secret, such as a password in a URL; move the secret out of it"
	}
	if s.Name == "package" {
		return pkg(name, actions)
	}
	return svc(name, actions)
}

func pkg(name string, actions []string) ([]attr, string) {
	if actions == nil {
		actions = []string{"install"}
	}
	if len(actions) != 1 {
		return nil, fmt.Sprintf("has actions %s, where the converter takes one", syms(actions))
	}
	attrs := []attr{{"name", cty.StringVal(name)}}
	switch actions[0] {
	case "nothing":
		return nil, ""
	case "install":
	case "upgrade":
		attrs = append(attrs, attr{"state", cty.StringVal("latest")})
	case "remove":
		attrs = append(attrs, attr{"state", cty.StringVal("absent")})
	default:
		return nil, fmt.Sprintf("has action :%s, which the converter doesn't convert", actions[0])
	}
	return attrs, ""
}

func svc(name string, actions []string) ([]attr, string) {
	if actions == nil {
		actions = []string{"nothing"}
	}
	var state, enabled *attr
	for _, a := range actions {
		switch a {
		case "nothing":
			if len(actions) > 1 {
				return nil, fmt.Sprintf("has actions %s, :nothing among others", syms(actions))
			}
			return nil, ""
		case "start", "stop":
			if state != nil {
				return nil, fmt.Sprintf("has actions %s, which Chef runs one after the other on every converge", syms(actions))
			}
			state = &attr{"state", cty.StringVal(map[string]string{"start": "started", "stop": "stopped"}[a])}
		case "enable", "disable":
			if enabled != nil {
				return nil, fmt.Sprintf("has actions %s, which Chef runs one after the other on every converge", syms(actions))
			}
			enabled = &attr{"enabled", cty.BoolVal(a == "enable")}
		case "restart", "reload":
			return nil, fmt.Sprintf("has action :%s, which Chef runs on every converge and a service step never does", a)
		default:
			return nil, fmt.Sprintf("has action :%s, which the converter doesn't convert", a)
		}
	}
	attrs := []attr{{"name", cty.StringVal(name)}}
	for _, a := range []*attr{state, enabled} {
		if a != nil {
			attrs = append(attrs, *a)
		}
	}
	return attrs, ""
}

func syms(ss []string) string {
	return ":" + strings.Join(ss, ", :")
}

func ident(s string) hclwrite.Tokens {
	return hclwrite.Tokens{{Type: hclsyntax.TokenIdent, Bytes: []byte(s)}}
}

// inside is where path really is, when that's in b's directory or a
// directory of the cookbook path. A cookbook is someone else's code, and a
// link out of it could lead the converter to read, and quote in a reason,
// anything on the machine.
func (c *conv) inside(path string, b *book) (string, error) {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	for _, root := range append([]string{b.dir}, c.path...) {
		top, err := filepath.EvalSymlinks(root)
		if err != nil {
			continue
		}
		if in, err := filepath.Rel(top, real); err == nil && filepath.IsLocal(in) {
			return real, nil
		}
	}
	return "", fmt.Errorf("%s is a link that leads outside the cookbook and the cookbook path, which the converter doesn't follow", path)
}

// readDir lists the directory at path in b, none when it isn't there.
func (c *conv) readDir(path string, b *book) ([]os.DirEntry, error) {
	real, err := c.inside(path, b)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	return os.ReadDir(real)
}

// readFile reads path, in b, when it's a regular file of at most maxFile
// bytes: a FIFO or a device would block or never end.
func (c *conv) readFile(path string, b *book) (string, error) {
	real, err := c.inside(path, b)
	if err != nil {
		return "", err
	}
	// Stat before opening: opening a FIFO blocks.
	if st, err := os.Stat(real); err != nil {
		return "", err
	} else if !st.Mode().IsRegular() {
		return "", fmt.Errorf("%s isn't a regular file, which the converter doesn't read", path)
	}
	f, err := os.Open(real)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return "", err
	}
	if len(data) > maxFile {
		return "", fmt.Errorf("%s is larger than %d MiB, which the converter doesn't read", path, maxFile>>20)
	}
	return string(data), nil
}
