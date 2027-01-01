// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

// Package chef converts a Chef recipe, and the recipes it includes, into a
// circuit, without running any Ruby. A file is read with the ruby reader,
// and a recipe converts only when every call in it, at any depth, is one
// the converter knows: include_recipe, and resources Chef has, with
// properties Chef has for them. A resource or property the converter
// doesn't take leaves just that resource for review. Any other call could
// add, drop or change resources as Chef runs it, so the whole file is
// left for review, never just the call.
package chef

import (
	_ "embed"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"
	"github.com/zclconf/go-cty/cty/function/stdlib"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"github.com/opentofu/opentofu/internal/conn3x/convert/chef/ruby"
)

// maxFile is the largest file read, as the reader takes no larger.
const maxFile = 1 << 20

// maxResources and maxBytes bound what the loops of a run, or of every
// node's run of a chef-repo, make: resources and attribute sets, and the
// bytes of the values they hold. Variables for the tests.
var maxResources, maxBytes = 10000, 16 << 20

// maxHeld and maxHeldBytes bound the resources of a run, or of the run of
// the first node of each run list of a chef-repo, whose steps are made:
// how many, and the bytes they hold once their attribute reads are
// settled, with the text "#{}" builds, each cookbook_file and template
// source read, and a template's source again for each distinct render of
// it, by its variables, counted too. maxFleet and maxFleetBytes bound
// the same for the runs of the other nodes, which are compiled to be
// compared with the first and dropped. Variables for the tests.
var (
	maxHeld, maxHeldBytes   = 250000, 64 << 20
	maxFleet, maxFleetBytes = 20000000, 256 << 20
)

// budget is what loops have made, against maxResources and maxBytes, or
// what resources hold, against maxHeld and maxHeldBytes, or maxFleet and
// maxFleetBytes.
type budget struct{ n, b int }

// props are the resources the converter knows, each with the properties it
// takes in the resource's block. Some, such as version, are taken only so
// that a resource setting them goes to review on its own, not with the
// whole file: they don't convert yet.
var props = map[string]map[string]bool{
	"package":       set("package_name", "version", "action"),
	"service":       set("service_name", "supports", "action"),
	"file":          set("path", "content", "owner", "group", "mode", "sensitive", "backup", "manage_symlink_source", "action"),
	"cookbook_file": set("path", "source", "cookbook", "owner", "group", "mode", "backup", "manage_symlink_source", "action"),
	"template": set("path", "source", "cookbook", "variables", "owner", "group", "mode", "sensitive", "backup", "local",
		"helpers", "atomic_update", "verify", "manage_symlink_source", "action"),
	"remote_file": set("path", "source", "checksum", "owner", "group", "mode", "headers", "backup", "manage_symlink_source",
		"use_conditional_get", "use_etag", "use_last_modified", "remote_user", "remote_password", "remote_domain", "action"),
	"directory": set("path", "owner", "group", "mode", "recursive", "action"),
	"link":      set("target_file", "to", "link_type", "owner", "group", "action"),
	"execute": set("command", "creates", "cwd", "environment", "user", "group", "returns", "umask", "live_stream", "timeout",
		"guard_interpreter", "sensitive", "action"),
	"bash": set("code", "flags", "interpreter", "creates", "cwd", "environment", "user", "group", "returns", "umask", "live_stream",
		"timeout", "guard_interpreter", "sensitive", "action"),
	"user": set("username", "uid", "gid", "home", "shell", "comment", "system", "manage_home", "password", "sensitive",
		"salt", "iterations", "non_unique", "force", "expire_date", "inactive", "action"),
	"group": set("group_name", "gid", "system", "members", "excluded_members", "append", "non_unique", "comment", "action"),
	"cron": set("minute", "hour", "day", "month", "weekday", "time", "command", "user", "mailto", "path", "shell", "home",
		"environment", "time_out", "action"),
	"cron_d": set("cron_name", "minute", "hour", "day", "month", "weekday", "predefined_value", "command", "user", "mailto",
		"path", "shell", "home", "environment", "random_delay", "comment", "mode", "cookbook", "time_out", "action"),
	"apt_repository": set("repo_name", "uri", "distribution", "components", "key", "keyserver", "key_proxy", "arch", "deb_src",
		"trusted", "cache_rebuild", "cache_rebuild_ignore_failure", "cookbook", "signed_by", "options", "action"),
	"yum_repository": set("repositoryid", "baseurl", "gpgkey", "gpgcheck", "enabled", "priority", "description", "make_cache",
		"makecache_fast", "mirrorlist", "metalink", "mode", "clean_headers", "clean_metadata", "cost", "enablegroups", "exclude",
		"failovermethod", "fastestmirror_enabled", "http_caching", "include_config", "includepkgs", "keepalive", "max_retries",
		"metadata_expire", "mirror_expire", "mirrorlist_expire", "options", "password", "proxy", "proxy_password",
		"proxy_username", "repo_gpgcheck", "report_instanceid", "reposdir", "skip_if_unavailable", "source", "sslcacert",
		"sslclientcert", "sslclientkey", "sslverify", "throttle", "timeout", "username", "action"),
	"git": set("destination", "repository", "revision", "depth", "enable_submodules", "user", "group", "checkout_branch",
		"ssh_wrapper", "remote", "environment", "enable_checkout", "additional_remotes", "timeout", "action"),
}

func init() {
	for _, l := range strings.Split(strings.TrimSpace(resourcesTxt), "\n") {
		f := strings.Fields(l)
		chefResources[f[0]] = set(f[1:]...)
	}
	// A guard on any resource leaves just that resource for review, not
	// the file, unless it's a block, and so does a notification the
	// converter can't wire.
	for _, p := range props {
		p["not_if"], p["only_if"], p["notifies"], p["subscribes"], p["ignore_failure"] = true, true, true, true, true
	}
}

// resources.txt is each name Cinc 19 finds a resource for on Linux, a
// line each, with the properties of the resource it finds, as recorded in
// testdata/scope.cinc.json.
//
//go:embed resources.txt
var resourcesTxt string

// chefResources are the properties of each resource Chef has. One the
// converter doesn't take, or one setting a property the converter doesn't
// take, is left for review on its own: a resource is compiled into the
// run and converges after, and a property only holds a value, so neither
// changes what the resources around it are compiled from. Any other name
// could be Ruby that does, and so can a resource that converges while
// Chef compiles the run: see compileTime.
var chefResources = map[string]map[string]bool{}

// compileTime are the resources whose compile_time defaults to true, as
// recorded in testdata/scope.cinc.json. Such a resource, or any with
// compile_time other than false, converges as Chef compiles the run, so
// it can change what later resources read: hostname reloads Ohai, and a
// resource reading node['hostname'] after it reads the new name. It
// leaves the whole file for review.
var compileTime = set("hostname", "ohai_hint")

// elsewhere are the resources Chef has for another platform only, which
// Cinc fails the run at on Debian, as recorded in testdata/scope.cinc.json:
// the steps after one convert, though Chef doesn't reach them there.
var elsewhere = set("windows_feature")

// always are what every resource takes in its block, which Chef has as
// methods, not properties.
var always = set("action", "not_if", "only_if", "notifies", "subscribes")

func set(keys ...string) map[string]bool {
	m := map[string]bool{}
	for _, k := range keys {
		m[k] = true
	}
	return m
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
	cookbookName = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9_.-]*$`)
	recipeName   = regexp.MustCompile(`^([A-Za-z0-9_-][A-Za-z0-9_.-]*)(?:::([A-Za-z0-9_-]+))?$`)
)

// rootRecipes are the files Chef runs, at a cookbook's top, as its default
// recipe in place of recipes/default.rb.
var rootRecipes = []string{"recipe.rb", "recipe.yml", "recipe.yaml", "recipe.json"}

type book struct {
	name, dir, version string
	max                int64 // the largest file read, maxFile when 0
	// root is the cookbook's directory, which every file read is in: a
	// cookbook is someone else's code, and a link out of it could lead the
	// converter to read, and quote in a reason, anything on the machine.
	root    *os.Root
	deps    []string
	recipes map[string]bool // the .rb files in recipes/, by name
	// attrFiles are its attribute files, in the order Chef loads them.
	attrFiles []item
}

type conv struct {
	path  []string
	books map[string]*book
	// locks are a policy's cookbook_locks, each its source in the chef-repo,
	// or "" to find it in path; nil without a policy.
	locks map[string]string
	seen  map[string]bool
	used  map[string]int
	// accounts are the users and groups resources are for, as "user NAME",
	// with where the first resource for each is.
	accounts map[string]string
	// claimed is what cron, repository and git steps write, as "git DEST",
	// and the files on the host cron and repository steps write, as
	// "path P", and file, link, download, directory, git and command
	// creates steps, as "file P"; the directories above any step's files,
	// as "dir D", and a link's or checkout's path, as "link D"; with where
	// every resource that claims each, in order.
	claimed map[string][]claimant
	body    *hclwrite.Body
	heads   []string // TODO(convert) lines on files Chef loads before any recipe
	// items are the resources of the run, in order; whole are the recipes
	// left for review as a whole, with their TODO(convert) lines.
	items []item
	whole []convert.Issue
	res   convert.Result
	// attr is the run's attributes so far; facts names the conn3x_host
	// data source a when reads, which the circuit has when a step it
	// writes has one.
	attr      attrs
	facts     string
	factsUsed bool
	// masks are the os_ids each when runs on, as mask reads them, and
	// parses how many whens it has read.
	masks   map[string]uint
	parses  int
	tmpls   *convert.Names[string] // the .tftpl files written, by path less .tftpl, of each text
	srcs    map[string]source      // what bookFile found, by where it looked
	charged map[string]bool        // the srcs charged to the run in this pass
	renders map[string]*rendered   // the template renders charged in this pass, by source and variables
	metas   map[string]ruby.File   // each cookbook's metadata.rb, by directory
	// For a node of a chef-repo: base are the levels its roles,
	// environment and normal attributes set before any cookbook, auto its
	// automatic attributes, plat the platform facts every node of the
	// circuit shares, autoUsed whether the run read any, peers the other
	// nodes' runs, and vary each attribute a step reads from host data, by
	// its placeholder: the expression, and the read as a reason shows it.
	base     [9]map[string]any
	auto     map[string]any
	plat     map[string]string
	autoUsed bool
	peers    []*conv
	vary     map[string][2]string
	bags     *book                 // the chef-repo, whose data_bags/ data_bag_item reads
	bagItems map[[2]string]bagItem // each item it read, by bag and item
	// prefixes are where a placeholder could start in each file a step
	// writes, by its bytes' address and length; see phCount.
	prefixes map[[2]any][]int
	// iter is the item of the loop being walked, whose variable reads it.
	iter *ruby.Value
	// spent is what the loops of the run, shared by the nodes of a
	// chef-repo, have made; made is this run's part of it in this pass.
	spent *budget
	made  budget
	// held is what the resources of the run, or of the runs it shares a
	// budget with in a chef-repo, hold; holds is this run's part of it in
	// this pass, and full whether it's more than the budget.
	held  *budget
	holds budget
	full  bool
	// peer is whether another node's run makes the steps of this one's,
	// which is compiled only to be compared with it, into diff.
	peer bool
	diff *runDiff
	// reads are what another node's run, once compiled, reads at each
	// path the first node's templates could, by pathKey, kept
	// in place of its attributes.
	reads map[string]peerRead
}

// pathKey is a map key for an attribute path, the same for no two paths:
// a quoted key may hold any byte, NUL too, so a join could collide.
func pathKey(p []string) string { return fmt.Sprintf("%q", p) }

// peerRead is what a read of another node's run gave, and whether it read
// an automatic attribute.
type peerRead struct {
	x    any
	why  string
	auto bool
}

// kept is c, another node's run, compiled, with only what the first
// node's circuit reads of it: how it differs, what's left for review,
// whether it read an automatic attribute, and what it reads at each of
// paths. The rest, its attributes most of all, can go.
func (c *conv) kept(paths map[string][]ruby.Value) *conv {
	k := &conv{peer: true, diff: c.diff, whole: c.whole, autoUsed: c.autoUsed, reads: map[string]peerRead{}}
	for key, p := range paths {
		was := c.autoUsed
		c.autoUsed = false
		x, why := c.read(ruby.Value{Kind: ruby.NodeRead, Path: p})
		k.reads[key], c.autoUsed = peerRead{x, why, c.autoUsed}, was
	}
	return k
}

// peerRead is what c, another node's run, read at r's path once compiled.
func (c *conv) peerRead(r ruby.Value) (any, string) {
	p := keysOf(r.Path)
	k, ok := c.reads[pathKey(p)]
	if !ok {
		// templateReads found every path a template reads; this is a guard.
		return nil, "reads " + nodePath(p) + " at line 0, which differs by node"
	}
	c.autoUsed = c.autoUsed || k.auto
	return k.x, k.why
}

// item is a statement of the run: when is the HCL its platform branches
// give it, and why is why it stays for review before it's converted.
type item struct {
	rel       string
	s, raw    ruby.Stmt // raw is s before its reads were settled
	when, why string
	vary      []string // the placeholders of the reads it takes from host data
}

// Convert converts recipe, as COOKBOOK or COOKBOOK::RECIPE, from the
// cookbook in dir, finding the cookbooks its metadata.rb depends on in the
// directories of path. An empty recipe is the cookbook's default.
func Convert(dir, recipe string, path []string) (convert.Result, error) {
	c, err := convertRun(dir, recipe, path)
	if err != nil {
		return convert.Result{}, err
	}
	return c.res, nil
}

// convertRun is Convert, with the run as the converter read it.
func convertRun(dir, recipe string, path []string) (*conv, error) {
	c := newConv(path)
	defer c.close()
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	root, err := c.load(r, dir, "")
	if err != nil {
		return nil, err
	}
	if recipe == "" {
		recipe = root.name
	}
	m := recipeName.FindStringSubmatch(recipe)
	switch {
	case m == nil:
		return nil, fmt.Errorf("%q isn't a recipe name, such as %s or %s::default", recipe, root.name, root.name)
	case m[1] != root.name:
		return nil, fmt.Errorf("%s is in the cookbook %s, but %s is the cookbook %s", recipe, m[1], dir, root.name)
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
	c.facts = name + "_facts"
	if err := c.compile([]*book{root}, []string{root.name + "::" + m[2]}); err != nil {
		return nil, err
	}
	cf, df := c.circuit(name, ident("var."+name+"_hosts"))
	c.res.HCL = hclwrite.Format(append(append(f.Bytes(), df...), cf...))
	return c, nil
}

func newConv(path []string) *conv {
	return &conv{path: path, spent: &budget{}, held: &budget{}, books: map[string]*book{}, seen: map[string]bool{}, used: map[string]int{},
		res: convert.Result{Unit: "resource", NotesOnce: true}}
}

func (c *conv) close() {
	for _, b := range c.books {
		b.root.Close()
	}
}

// compile reads the run of recipes, each COOKBOOK::RECIPE, from the
// cookbooks roots, in run-list order, and those they depend on, into
// c.items, as Chef compiles it.
func (c *conv) compile(roots []*book, recipes []string) error {
	if err := c.closure(roots...); err != nil {
		return err
	}
	// Ruby Chef loads before any recipe could change what every recipe
	// does, so none converts.
	if len(c.res.Review) > 0 {
		return nil
	}
	// Again until a pass finds no normal-level set the passes before it
	// didn't, which a read before one must know of: knowing one can
	// leave a case unsettled, whose branches hold more.
	normals := map[string]unsettled{}
	for n := 0; n == 0 || c.attr.found; n++ {
		if n == maxPasses {
			// Each pass found more: the run is too tangled to say.
			cb, r, _ := strings.Cut(recipes[0], "::")
			why := fmt.Sprintf("sets normal attributes that decide, through more than %d cases in turn, which other normal attributes the run sets, and the converter stops there rather than guess what every run after the first reads", maxPasses-1)
			c.fileIssue(cb, cb+"/recipes/"+r+".rb", why)
			c.items, c.whole = nil, nil
			break
		}
		c.attr = pass(normals)
		c.attr.auto = c.auto
		for i, m := range c.base {
			if m != nil {
				c.attr.lv[i] = copyOf(m).(map[string]any)
			}
		}
		c.spent.n, c.spent.b = c.spent.n-c.made.n, c.spent.b-c.made.b
		c.held.n, c.held.b = c.held.n-c.holds.n, c.held.b-c.holds.b
		c.seen, c.items, c.whole, c.made, c.holds, c.full, c.charged, c.renders = map[string]bool{}, nil, nil, budget{}, budget{}, false, nil, nil
		// Another node's run may have spent it all already, and then this
		// one reads no file.
		c.hold(0, 0)
		done := map[string]bool{}
		// Cinc loaded run-list cookbooks' attributes in run-list order.
		for _, b := range roots {
			if c.full {
				break
			}
			if err := c.attributes(b, done); err != nil {
				return err
			}
		}
		for _, r := range recipes {
			if c.full {
				break
			}
			cb, name, _ := strings.Cut(r, "::")
			if err := c.recipe(cb, name); err != nil {
				return err
			}
		}
		if c.full {
			c.items, c.whole = nil, []convert.Issue{c.spentIssue(recipes)}
		}
	}
	return nil
}

// circuit writes the circuit name, on hosts, for c's run, and the
// conn3x_host data source its whens read, if any, apart.
func (c *conv) circuit(name string, hosts hclwrite.Tokens) (circuit, data []byte) {
	cf := hclwrite.NewEmptyFile()
	cb := cf.Body().AppendNewBlock("circuit", []string{name}).Body()
	cb.SetAttributeRaw("hosts", hosts)
	cb.AppendNewline()
	ssh := cb.AppendNewBlock("ssh", nil).Body()
	ssh.SetAttributeRaw("user", ident("var.ssh_user"))
	ssh.SetAttributeRaw("private_key_file", ident("var.ssh_private_key_file"))
	// chef-client runs as root.
	ssh.SetAttributeValue("become", cty.True)
	c.body = cb
	for _, h := range c.heads {
		cb.AppendNewline()
		convert.Comment(cb, h)
	}
	// Ruby in a recipe runs as Chef compiles the run, and can add, drop or
	// change resources in any recipe of it, so with one recipe left for
	// review, none converts.
	for _, w := range c.whole {
		c.res.Review = append(c.res.Review, w)
		cb.AppendNewline()
		convert.Comment(cb, fmt.Sprintf("TODO(convert): Recipe %s (%s line %d) %s.", strings.TrimSuffix(strings.TrimPrefix(w.Task, "recipe["), "]"), w.File, w.Line, w.Reason))
	}
	if len(c.whole) == 0 {
		c.run()
	}
	df := hclwrite.NewEmptyFile()
	if c.factsUsed {
		body := df.Body()
		convert.Comment(body, "Each host's facts, for the steps Chef runs on some platforms only. Ohai's platform and")
		convert.Comment(body, "platform_family are read from os_id, for Debian and Rocky Linux; another fails the plan.")
		db := body.AppendNewBlock("data", []string{"conn3x_host", c.facts}).Body()
		db.SetAttributeRaw("for_each", hosts)
		db.AppendNewline()
		dssh := db.AppendNewBlock("ssh", nil).Body()
		dssh.SetAttributeRaw("host", ident("each.value"))
		dssh.SetAttributeRaw("user", ident("var.ssh_user"))
		dssh.SetAttributeRaw("private_key_file", ident("var.ssh_private_key_file"))
		body.AppendNewline()
	}
	return cf.Bytes(), df.Bytes()
}

// load reads the cookbook in r, opened from dir, whose name must be want
// unless want is "".
func (c *conv) load(r *os.Root, dir, want string) (*book, error) {
	b := &book{dir: dir, root: r}
	// Closed with the other books', once it's one of them.
	if want == "" {
		c.books[""] = b
	} else {
		c.books[want] = b
	}
	if _, err := r.Lstat("metadata.json"); err == nil {
		return nil, fmt.Errorf("%s has a metadata.json, which Chef reads instead of metadata.rb; the converter reads metadata.rb only", dir)
	}
	// Read once a conversion, however many nodes' runs load it.
	f, ok := c.metas[dir]
	if !ok {
		src, err := c.readFile(b, "metadata.rb")
		if err != nil {
			return nil, err
		}
		f = ruby.Read(src)
		if c.metas == nil {
			c.metas = map[string]ruby.File{}
		}
		c.metas[dir] = f
	}
	// The base of "." is ".", where the directory's own name is wanted.
	base := filepath.Base(dir)
	if abs, err := filepath.Abs(dir); err == nil {
		base = filepath.Base(abs)
	}
	rel := base + "/metadata.rb"
	if why := metaWhy(f, b); why != "" {
		if want == "" {
			want = base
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
		return fmt.Sprintf("line %d %s", f.Refused[0].Line, mask(f.Refused[0].Why))
	}
	for _, s := range f.Stmts {
		if s.Kind != ruby.Call || !metaKeys[s.Name] || s.Block {
			return fmt.Sprintf("line %d %s, which the converter doesn't know", s.Line, does(s))
		}
		for _, a := range s.Args {
			if !plain(a) {
				return fmt.Sprintf("line %d gives %s something other than text", s.Line, quote(s.Name))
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
		case "version":
			if len(s.Args) == 1 {
				b.version = s.Args[0].Str
			}
		}
	}
	return ""
}

// plain is text with nothing to resolve.
func plain(v ruby.Value) bool { return v.Kind == ruby.String && v.Parts == nil }

// closure loads every cookbook root depends on, as Chef does for the run,
// and checks the Ruby Chef loads from each before any recipe.
func (c *conv) closure(queue ...*book) error {
	delete(c.books, "")
	for _, b := range queue {
		c.books[b.name] = b
	}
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
			r, dir, err := c.find(d, b.name)
			if err != nil {
				return err
			}
			nb, err := c.load(r, dir, d)
			if err != nil {
				return err
			}
			queue = append(queue, nb)
		}
	}
	return nil
}

// find opens the cookbook name, which from depends on, in the cookbook
// path. It's opened once, here, so the directory checked is the one read.
func (c *conv) find(name, from string) (*os.Root, string, error) {
	src, locked := c.locks[name]
	switch {
	case c.locks != nil && !locked:
		return nil, "", bad(from, "depends on the cookbook "+name+", which the policy's cookbook_locks doesn't hold, so Chef fails the run")
	case src != "":
		// Through the chef-repo's root: a link out of it isn't followed.
		// Stat first: opening a FIFO could block.
		var r *os.Root
		if st, err := c.bags.root.Stat(src); err == nil && st.IsDir() {
			r, _ = c.bags.root.OpenRoot(src)
		}
		if r == nil {
			return nil, "", bad("the policy's source for the cookbook "+name+",", src+", isn't a directory in the chef-repo, or leads out of it")
		}
		return r, filepath.Join(c.bags.dir, src), nil
	}
	for _, p := range c.path {
		// The cookbook may be a link, but not to outside the path.
		r, err := os.OpenRoot(p)
		if err != nil {
			continue
		}
		// Stat first: opening a FIFO could block. Not there, or not a
		// directory, is a cookbook still to find.
		st, err := r.Stat(name)
		if err == nil && st.IsDir() {
			// The root opened is what's read, whatever the name is by now.
			var sub *os.Root
			if sub, err = r.OpenRoot(name); err == nil {
				r.Close()
				return sub, filepath.Join(p, name), nil
			}
		}
		r.Close()
		if err == nil || errors.Is(err, os.ErrNotExist) {
			continue
		}
		return nil, "", fmt.Errorf("%s: %w; the converter follows no link out of the cookbook path", filepath.Join(p, name), err)
	}
	return nil, "", fmt.Errorf("%s depends on the cookbook %s, which isn't in %s; give the directory it's in with -cookbook-path", from, name, strings.Join(c.path, string(filepath.ListSeparator)))
}

// runFiles checks the files Chef loads from b into the run before any
// recipe: attribute files, which must only set attributes, and libraries,
// custom resources and the like, which the converter doesn't read.
func (c *conv) runFiles(b *book) error {
	// Chef finds a cookbook's files with Find.find, which doesn't descend
	// into a linked directory, so Chef loads nothing from one.
	for _, d := range append([]string{"recipes", "attributes"}, loaded...) {
		if st, err := b.root.Lstat(d); err == nil && st.Mode()&os.ModeSymlink != 0 {
			// A link out of the cookbook stays an error.
			if _, err := c.readDir(b, d); err != nil {
				return err
			}
			c.fileIssue(b.name, b.name+"/"+d+"/", "is a link to a directory, which Chef doesn't look in, and the converter would")
		}
	}
	for _, d := range loaded {
		if ents, err := c.readDir(b, d); err != nil {
			return err
		} else if len(ents) > 0 {
			c.fileIssue(b.name, b.name+"/"+d+"/", "is Ruby Chef loads into the run before any recipe, which the converter doesn't read")
		}
	}
	for _, n := range rootRecipes {
		if _, err := b.root.Lstat(n); err == nil {
			c.fileIssue(b.name, b.name+"/"+n, "is a recipe Chef runs as the cookbook's default in place of recipes/default.rb, which the converter doesn't read")
		}
	}
	// Chef loads attributes.rb at the top as the default attribute file,
	// and attribute files in attributes/ at any depth.
	if _, err := b.root.Lstat("attributes.rb"); err == nil {
		if err := c.attrFile(b, "attributes.rb"); err != nil {
			return err
		}
	}
	ents, err := c.readDir(b, "attributes")
	if err != nil {
		return err
	}
	// A directory lists its files in no set order; Chef loads them sorted.
	sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
	for _, e := range ents {
		rel := "attributes/" + e.Name()
		if st, err := b.root.Stat(rel); err == nil && st.IsDir() {
			c.fileIssue(b.name, b.name+"/"+rel+"/", "is a directory Chef loads attribute files from too, which the converter doesn't read")
		} else if strings.HasSuffix(e.Name(), ".rb") {
			if err := c.attrFile(b, rel); err != nil {
				return err
			}
		}
	}
	// Chef finds recipes in recipes/ at any depth, by their base name, and
	// in YAML and JSON too. When two share a base name, which one Chef runs
	// is a race in its parallel cookbook sync.
	ents, err = c.readDir(b, "recipes")
	if err != nil {
		return err
	}
	b.recipes = map[string]bool{}
	for _, e := range ents {
		rel := "recipes/" + e.Name()
		ext := filepath.Ext(e.Name())
		if st, err := b.root.Stat(rel); err == nil && st.IsDir() {
			c.fileIssue(b.name, b.name+"/"+rel+"/", "is a directory Chef finds recipes in too, by their base name, which the converter doesn't read")
		} else if ext == ".yml" || ext == ".yaml" || ext == ".json" {
			c.fileIssue(b.name, b.name+"/"+rel, "is a recipe in YAML or JSON, which the converter doesn't read")
		} else if ext == ".rb" {
			b.recipes[strings.TrimSuffix(e.Name(), ".rb")] = true
		}
	}
	return nil
}

// attrFile leaves the run for review unless the attribute file at rel in b
// only sets attributes.
func (c *conv) attrFile(b *book, rel string) error {
	src, err := c.readFile(b, rel)
	if err != nil {
		return err
	}
	f := ruby.Read(src)
	why := ""
	if len(f.Refused) > 0 {
		why = fmt.Sprintf("line %d %s", f.Refused[0].Line, mask(f.Refused[0].Why))
	} else if s, ok := notSetting(f.Stmts); !ok {
		why = fmt.Sprintf("line %d %s, where the converter takes only attributes being set", s.Line, does(s))
	}
	if why != "" {
		c.fileIssue(b.name, b.name+"/"+rel, why+"; Chef loads it into the run before any recipe")
	}
	it := item{rel: b.name + "/" + rel, s: ruby.Stmt{Body: f.Stmts}}
	// Chef loads default.rb first, then the rest in the order of their
	// names, byte by byte, as readDir gives them. attributes.rb, read
	// first, is one Cinc loaded alone, never beside attributes/.
	if len(b.attrFiles) == 1 && b.attrFiles[0].rel == b.name+"/attributes.rb" {
		c.fileIssue(b.name, b.name+"/attributes.rb", "is loaded with the files in attributes/, in an order the converter doesn't know")
	}
	if rel == "attributes/default.rb" {
		b.attrFiles = append([]item{it}, b.attrFiles...)
	} else {
		b.attrFiles = append(b.attrFiles, it)
	}
	return nil
}

// notSetting is the first statement of ss, at any depth of its
// platform branches, that does something other than set an attribute.
func notSetting(ss []ruby.Stmt) (ruby.Stmt, bool) {
	for _, s := range ss {
		switch s.Kind {
		case ruby.Assign:
		case ruby.If:
			for _, b := range s.Branches {
				if s, ok := notSetting(b.Body); !ok {
					return s, false
				}
			}
		default:
			return s, false
		}
	}
	return ruby.Stmt{}, true
}

// attributes runs the attribute files of b and the cookbooks it depends
// on, theirs first, as Chef loads them into the run.
func (c *conv) attributes(b *book, done map[string]bool) error {
	if done[b.name] {
		return nil
	}
	done[b.name] = true
	// Cinc loaded them by name, not in the order metadata.rb gives.
	deps := append([]string{}, b.deps...)
	sort.Strings(deps)
	for _, d := range deps {
		if err := c.attributes(c.books[d], done); err != nil {
			return err
		}
	}
	for _, f := range b.attrFiles {
		if err := c.walk(f.rel, f.s.Body, "", ""); err != nil {
			return err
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
	return "calls " + quote(s.Name)
}

// quote is a name from the cookbook, fit to show in a reason: all of it
// hidden where any of it looks like a secret, since masking only the part
// that matched would leave the rest, such as a crypt hash's salt and
// digest, and cut short.
func quote(s string) string {
	if convert.LooksSecret(s) || convert.CommandURLSecret(s) {
		return "…"
	}
	if utf8.RuneCountInString(s) > 64 {
		s = string([]rune(s)[:64]) + "…"
	}
	return s
}

// mask hides text from the cookbook that looks like it holds a secret: all
// of it, as quote does.
func mask(s string) string {
	if convert.LooksSecret(s) || convert.CommandURLSecret(s) {
		return "…"
	}
	return s
}

// recipe converts cb::name where Chef converges it, unless the run has
// already loaded it, as include_recipe does.
func (c *conv) recipe(cb, name string) error {
	key := cb + "::" + name
	if c.seen[key] || c.full {
		return nil
	}
	c.seen[key] = true
	b := c.books[cb]
	rel := cb + "/recipes/" + name + ".rb"
	// Matched against the directory's own names, as a file system that
	// ignores case would open Default.rb for default.rb.
	if !b.recipes[name] {
		return fmt.Errorf("Chef can't load the recipe %s: %s has no recipes/%s.rb", key, cb, name)
	}
	src, err := c.readFile(b, "recipes/"+name+".rb")
	if err != nil {
		return fmt.Errorf("Chef can't load the recipe %s: %w", key, err)
	}
	f := ruby.Read(src)
	line, why := c.check(f)
	ln, lb := loopCost(f.Stmts)
	if why == "" && ln+lb > 0 && (c.spent.n+ln > maxResources || c.spent.b+lb > maxBytes) {
		line, why = 1, fmt.Sprintf("brings what the loops of the run make to more than %d resources and attribute sets, or %d bytes, the most the converter expands, so no recipe of the run converts", maxResources, maxBytes)
	} else if why != "" {
		n := count(f.Stmts, false)
		held := fmt.Sprintf("%d %s", n, plural(n, "resource"))
		if n > maxResources {
			held = fmt.Sprintf("more than %d resources", maxResources)
		}
		why = fmt.Sprintf("%s; that could add, drop or change resources in it or any recipe of the run, so the whole file, with %s, is left for review, and no recipe of the run converts", why, held)
	}
	if why != "" {
		c.whole = append(c.whole, convert.Issue{Task: "recipe[" + key + "]", File: rel, Line: line, Reason: why})
		return nil
	}
	// Charged only for a file that converts, before it's walked, so no
	// loop is expanded past the budget.
	c.made.n, c.made.b, c.spent.n, c.spent.b = c.made.n+ln, c.made.b+lb, c.spent.n+ln, c.spent.b+lb
	return c.walk(rel, f.Stmts, "", "")
}

// hold charges the run with n resources and b bytes, before they're
// made, and is whether what its resources hold is still in the budget.
func (c *conv) hold(n, b int) bool {
	c.holds.n, c.holds.b, c.held.n, c.held.b = c.holds.n+n, c.holds.b+b, c.held.n+n, c.held.b+b
	mn, mb := c.limits()
	c.full = c.full || c.held.n > mn || c.held.b > mb
	return !c.full
}

// limits are the run's budget for what its resources hold.
func (c *conv) limits() (int, int) {
	if c.peer {
		return maxFleet, maxFleetBytes
	}
	return maxHeld, maxHeldBytes
}

// spentIssue leaves the run of recipes for review, once what its
// resources hold is more than the budget.
func (c *conv) spentIssue(recipes []string) convert.Issue {
	mn, mb := c.limits()
	what := "the resources of the run"
	if c.peer {
		what = "the resources of the runs of nodes that share a run list with another"
	}
	cb, r, _ := strings.Cut(recipes[0], "::")
	why := fmt.Sprintf("brings what %s hold to more than %d resources, or %d bytes once their attribute reads are settled, the most the converter converts, so no recipe of the run converts", what, mn, mb)
	return convert.Issue{Task: "recipe[" + recipes[0] + "]", File: cb + "/recipes/" + r + ".rb", Line: 1, Reason: why}
}

// check is where and why f goes to review as a whole: a statement the
// reader refused, or a call the converter doesn't know, at any depth.
func (c *conv) check(f ruby.File) (int, string) {
	if len(f.Refused) > 0 {
		r := f.Refused[0]
		return r.Line, mask(r.Why)
	}
	return checkStmts(f.Stmts, true)
}

// checkStmts is check for ss, at the top of the recipe or not.
func checkStmts(ss []ruby.Stmt, top bool) (int, string) {
	for _, s := range ss {
		switch {
		case s.Kind == ruby.Assign && !s.Node:
			return s.Line, "sets an attribute without node., which Chef takes only in an attribute file"
		case s.Kind == ruby.Assign:
		case s.Kind == ruby.If:
			for _, b := range s.Branches {
				if line, why := checkStmts(b.Body, false); why != "" {
					return line, why
				}
			}
		case s.Kind == ruby.Each:
			if line, why := checkStmts(s.Body, false); why != "" {
				return line, why
			}
		case s.Name == "include_recipe" && !top:
			return s.Line, "calls include_recipe in an if, case or loop, which the converter doesn't convert yet"
		case s.Name == "include_recipe":
			if s.Block || len(s.Args) != 1 || !plain(s.Args[0]) || !recipeName.MatchString(s.Args[0].Str) {
				return s.Line, "calls include_recipe with something other than one recipe's name"
			}
		case props[s.Name] == nil && chefResources[s.Name] == nil:
			return s.Line, does(s) + ", which the converter doesn't know"
		default:
			now, at := compileTime[s.Name], s.Line
			for _, p := range s.Body {
				if p.Kind != ruby.Call || p.Block || !props[s.Name][p.Name] && !chefResources[s.Name][p.Name] && !always[p.Name] {
					return p.Line, fmt.Sprintf("%s in a %s block, which the converter doesn't know", does(p), s.Name)
				}
				// The last one set wins, as in Chef.
				if p.Name == "compile_time" {
					now, at = len(p.Args) != 1 || p.Args[0].Kind != ruby.Bool || p.Args[0].Bool, p.Line
				}
			}
			if now {
				return at, fmt.Sprintf("makes %s converge as Chef compiles the run, with compile_time, which can change what the resources after it read", s.Name)
			}
		}
	}
	return 0, ""
}

// count is the resources the reader saw in ss, to say how many a file
// left for review holds, and with sets, the attributes it sets too. It
// stops at maxResources+1, so loops nested deep can't overflow it.
func count(ss []ruby.Stmt, sets bool) int {
	n := 0
	for _, s := range ss {
		switch {
		case s.Kind == ruby.If:
			for _, b := range s.Branches {
				n += count(b.Body, sets)
			}
		case s.Kind == ruby.Each && s.Args[0].Kind != ruby.Array:
			// A refused loop, over items the reader can't count: once.
			n += count(s.Body, sets)
		case s.Kind == ruby.Each:
			n += count(s.Body, sets) * len(s.Args[0].Items)
		case s.Kind == ruby.Call && s.Name != "include_recipe", s.Kind == ruby.Assign && sets:
			n++
		}
		n = min(n, maxResources+1)
	}
	return n
}

// loopCost is what the loops of ss make: the resources and attribute sets,
// and the bytes of the values in them, item by item.
func loopCost(ss []ruby.Stmt) (n, b int) {
	for _, s := range ss {
		if k := len(s.Args); s.Kind == ruby.Each && k > 0 {
			k = len(s.Args[0].Items)
			n, b = n+k*count(s.Body, true), b+k*size(s.Body)
		}
		for _, br := range s.Branches {
			n2, b2 := loopCost(br.Body)
			n, b = n+n2, b+b2
		}
	}
	return n, b
}

// size is about how many bytes ss holds.
func size(ss []ruby.Stmt) int {
	n := 0
	for _, s := range ss {
		n += len(s.Name) + vsize(s.Args) + vsize(s.Path) + vsize([]ruby.Value{s.Value}) + size(s.Body)
		for _, br := range s.Branches {
			n += size(br.Body)
		}
	}
	return n
}

func vsize(vs []ruby.Value) int {
	n := 0
	for _, v := range vs {
		n += 1 + len(v.Str) + len(v.Raw) + vsize(v.Items) + vsize(v.Keys) + vsize(v.Path) + vsize(v.Parts)
	}
	return n
}

func plural(n int, s string) string {
	if n == 1 {
		return s
	}
	return s + "s"
}

// commandLike is whether a resource's title is most often its command,
// which can hold a secret no pattern spots, such as mysql -p's, so it's
// never shown: the line says which resource it is. These are execute and
// the resources Cinc 19 builds on it.
func commandLike(kind string) bool { return commandKinds[kind] }

var commandKinds = set("execute", "bash", "script", "ksh", "csh", "perl", "python", "ruby", "batch", "powershell_script")

// taskOf is how a reason names s, as Chef does, type[name].
func taskOf(s ruby.Stmt) string {
	if len(s.Args) == 1 && plain(s.Args[0]) && !commandLike(s.Name) {
		return s.Name + "[" + quote(s.Args[0].Str) + "]"
	}
	return s.Name + "[…]"
}

// write puts r in the circuit: its step, with the handlers it notifies
// and the flush after it, or a comment saying why it's left for review.
func (c *conv) write(r *res) {
	rel, s, st := r.rel, r.s, r.st
	c.body.AppendNewline()
	if r.why != "" {
		c.res.Review = append(c.res.Review, convert.Issue{Task: r.task, File: rel, Line: s.Line, Reason: r.why})
		convert.Comment(c.body, fmt.Sprintf("TODO(convert): Resource %s (%s line %d) %s.", r.task, rel, s.Line, r.why))
		return
	}
	c.res.Converted++
	if st.attrs == nil {
		end := "and no resource that converts notifies it."
		if r.handled {
			end = "and becomes a handler below."
		} else if r.pre {
			end = "and becomes a prereq."
		}
		convert.Comment(c.body, fmt.Sprintf("Chef: %s line %d, %s, does nothing unless notified, %s", rel, s.Line, r.task, end))
		return
	}
	convert.Comment(c.body, fmt.Sprintf("Chef: %s line %d, %s", rel, s.Line, r.task))
	c.notes(r, st.notes)
	if r.probe != "" {
		c.notes(r, []string{"The probe runs on every plan and refresh too."})
		c.body.AppendNewBlock("probe", []string{r.probe}).Body().SetAttributeValue("command", cty.StringVal(st.probe))
	}
	for p, b := range st.files {
		if c.res.Files == nil {
			c.res.Files = map[string][]byte{}
		}
		c.res.Files[p] = b
	}
	sb := c.body.AppendNewBlock("step", []string{r.label}).Body()
	if r.probe != "" {
		// The circuit is named as its facts are.
		sb.SetAttributeRaw("only_if", ident(fmt.Sprintf("data.conn3x_command.%s__%s[each.key].exit_code != 0", strings.TrimSuffix(c.facts, "_facts"), r.probe)))
	}
	c.when(sb, r.when)
	setAttrs(sb.AppendNewBlock(st.block, nil).Body(), st.attrs)
	if r.notify != nil {
		sb.SetAttributeRaw("notify", ident("["+strings.Join(r.notify, ", ")+"]"))
	}
	if r.flush != "" {
		c.body.AppendNewline()
		convert.Comment(c.body, "Chef runs the :immediately notifications of the resource above here.")
		c.body.AppendNewBlock("flush", []string{r.flush})
	}
}

// notes writes notes on r, from Chef's resource there, as TODO(convert)
// lines and in the report.
func (c *conv) notes(r *res, notes []string) {
	for _, n := range notes {
		convert.Comment(c.body, "TODO(convert): "+n)
		c.res.Notes = append(c.res.Notes, convert.Issue{Task: r.task, File: r.rel, Line: r.s.Line, Reason: n})
	}
}

// when sets a step's or handler's when, from its platform branches.
func (c *conv) when(b *hclwrite.Body, when string) {
	if when != "" {
		c.factsUsed = true
		b.SetAttributeRaw("when", ident(when))
	}
}

func setAttrs(b *hclwrite.Body, attrs []attr) {
	for _, a := range attrs {
		if a.raw != "" {
			b.SetAttributeRaw(a.k, ident(a.raw))
		} else {
			b.SetAttributeValue(a.k, a.v)
		}
	}
}

type attr struct {
	k   string
	v   cty.Value
	raw string // an expression written as it is, in place of v
}

// step is what a resource becomes: a step block, with its attributes, or
// none for a resource that does nothing; the notes on it; and the files it
// reads, by their path beside the circuit.
type step struct {
	block string
	name  string // a service's unit, for its handlers
	attrs []attr
	notes []string
	files map[string][]byte
	// probe is shell text that succeeds where Chef's guards skip the
	// resource, for the probe the step's only_if reads.
	probe string
	// creates is the path a command step's creates names, kept for its
	// claim, as a guard folds it into unless.
	creates string
}

// given are the properties set in a resource's block, the last one set
// winning, as in Chef, for the step to take from.
type given struct {
	v     map[string]ruby.Value
	line  map[string]int
	order []string
}

func (g given) take(k string) (ruby.Value, int, bool) {
	v, ok := g.v[k]
	delete(g.v, k)
	return v, g.line[k], ok
}

// left is why the resource stays for review when a property it sets
// wasn't taken.
func (g given) left() string {
	for _, k := range g.order {
		if _, ok := g.v[k]; ok {
			return fmt.Sprintf("sets %s at line %d, which the converter doesn't convert yet", quote(k), g.line[k])
		}
	}
	return ""
}

// nameProp is the property a resource's name stands in for, when unset;
// cron has none.
var nameProp = map[string]string{"package": "package_name", "service": "service_name", "link": "target_file",
	"user": "username", "group": "group_name", "cron": "", "cron_d": "cron_name", "apt_repository": "repo_name",
	"yum_repository": "repositoryid", "git": "destination"}

// claimBy is the attribute that names what a step of each kind writes,
// where a second step for the same one would undo the first.
var claimBy = map[string]string{"cron": "name", "repository": "name", "git": "dest"}

// parse reads the block of s: the properties it sets; its actions, nil
// when none is set, for the resource's default, and empty for action [],
// with which Chef does nothing; and its not_if and only_if calls, in
// order, as each one counts. Notifications are wired apart.
func parse(s ruby.Stmt) (given, []string, []ruby.Stmt, string) {
	g := given{v: map[string]ruby.Value{}, line: map[string]int{}}
	var actions []string
	var guards []ruby.Stmt
	for _, p := range s.Body {
		switch p.Name {
		case "not_if", "only_if":
			guards = append(guards, p)
			continue
		case "notifies", "subscribes":
			continue
		}
		if len(p.Args) != 1 {
			return g, nil, nil, fmt.Sprintf("gives %s %d values at line %d", p.Name, len(p.Args), p.Line)
		}
		v := p.Args[0]
		if p.Name != "action" {
			if _, ok := g.v[p.Name]; !ok {
				g.order = append(g.order, p.Name)
			}
			g.v[p.Name], g.line[p.Name] = v, p.Line
			continue
		}
		actions = []string{}
		list := []ruby.Value{v}
		if v.Kind == ruby.Array {
			list = v.Items
		}
		for _, a := range list {
			if a.Kind != ruby.Symbol {
				return g, nil, nil, fmt.Sprintf("gives action something other than symbols at line %d", p.Line)
			}
			actions = append(actions, a.Str)
		}
	}
	return g, actions, guards, ""
}

// failsHere is whether Chef runs the item's action on every host, as Cinc's
// record did: a platform branch or a guard can skip it, ignore_failure
// carries on past it, and :nothing runs none.
func failsHere(it item) bool {
	if it.when != "" {
		return false
	}
	for _, p := range it.s.Body {
		switch p.Name {
		case "not_if", "only_if", "ignore_failure":
			return false
		case "action":
			if len(p.Args) != 1 || p.Args[0].Kind != ruby.Symbol || p.Args[0].Str == "nothing" {
				return false
			}
		}
	}
	return true
}

// stepOf is the step for s, or why s stays for review.
func (c *conv) stepOf(rel string, s ruby.Stmt) (step, string) {
	if props[s.Name] == nil {
		return step{}, "is a resource the converter doesn't convert yet"
	}
	for _, p := range s.Body {
		if !props[s.Name][p.Name] {
			return step{}, fmt.Sprintf("sets %s at line %d, which the converter doesn't convert yet", quote(p.Name), p.Line)
		}
	}
	if len(s.Args) != 1 {
		return step{}, fmt.Sprintf("names %d resources, where the converter takes one", len(s.Args))
	}
	if !plain(s.Args[0]) {
		return step{}, "has a name that isn't plain text, which the converter doesn't convert yet"
	}
	g, actions, guards, why := parse(s)
	if why != "" {
		return step{}, why
	}
	if v, line, ok := g.take("ignore_failure"); ok && (v.Kind != ruby.Bool || v.Bool) {
		return step{}, fmt.Sprintf("sets ignore_failure at line %d, and a failed step stops the host's later steps", line)
	}
	if s.Name == "execute" || s.Name == "bash" {
		st, why := commandStep(s.Name, s.Args[0].Str, actions, g, guards, false)
		// A resource that does nothing sets nothing either.
		if (why == "" || why == onlyIfOnly) && st.attrs != nil {
			if left := g.left(); left != "" {
				why = left
			}
		}
		return st, why
	}
	// Chef runs these guards with sh in /, as Cinc did, and as a probe's
	// command runs them.
	var probe string
	if len(guards) > 0 {
		if probe, _, why = skipIf(guards, nil, false, false, "/", nil); why != "" {
			return step{}, why
		}
	}
	key, ok := nameProp[s.Name]
	if !ok {
		key = "path"
	}
	name := s.Args[0].Str
	if v, line, ok := g.take(key); ok {
		if !plain(v) {
			return step{}, fmt.Sprintf("gives %s something other than plain text at line %d", key, line)
		}
		name = v.Str
	}
	if name == "" || s.Args[0].Str == "" {
		return step{}, "has an empty name"
	}
	// The title labels the step, so it mustn't hold a secret either.
	if convert.LooksSecret(name) || convert.LooksSecret(s.Args[0].Str) || convert.CommandURLSecret(name) || convert.CommandURLSecret(s.Args[0].Str) {
		return step{}, "has a name that looks like it holds a secret, such as a password in a URL; move the secret out of it"
	}
	account := ""
	if s.Name == "user" || s.Name == "group" {
		// A second resource for one account, by title or by username or
		// group_name, would make a second step undoing the first.
		account = s.Name + " " + name
		if first, ok := c.accounts[account]; ok {
			why := fmt.Sprintf("is for the same %s as the resource at %s, and two steps for one %s would each undo what the other sets; make them one resource", s.Name, first, s.Name)
			if s.Name == "group" && privileged[name] {
				// Merging by deleting this one could drop what it did.
				why += ". If either lists no members, Chef also empties this group on every converge, which a group step can't"
			}
			return step{}, why
		}
	}
	var st step
	switch s.Name {
	case "package":
		st.block = "package"
		st.attrs, why = pkg(name, actions)
	case "service":
		st.block, st.name = "service", name
		if why = supports(g); why == "" {
			st.attrs, why = svc(name, actions)
		}
	case "user":
		st, why = userStep(name, actions, g)
	case "group":
		st, why = groupStep(name, actions, g)
	case "cron", "cron_d":
		st, why = cronStep(s.Name, name, actions, g)
	case "apt_repository":
		st, why = c.aptStep(name, strings.SplitN(rel, "/", 2)[0], actions, g)
	case "yum_repository":
		st, why = c.yumStep(name, actions, g)
	case "git":
		st, why = gitStep(name, actions, g)
	default:
		st, why = c.fileStep(s.Name, s.Args[0].Str, name, rel, actions, g)
	}
	// A resource that does nothing sets nothing either.
	if why == "" && st.attrs != nil {
		why = g.left()
	}
	if probe != "" && why == "" {
		st.probe = probe
		if st.attrs == nil {
			why = "has a guard, which a handler can't have"
		}
	}
	// Only a resource that makes a step claims its account, so a later
	// one isn't said to undo a step that was never written.
	if account != "" && why == "" && st.attrs != nil {
		if c.accounts == nil {
			c.accounts = map[string]string{}
		}
		c.accounts[account] = fmt.Sprintf("%s line %d", rel, s.Line)
	}
	return st, why
}

// claim records that r's step writes what its claimBy attribute names
// and the files on the host it writes, or says why it can't, with the
// first claimant it clashes with: a step before it writes the same. It's
// claimed only once the step is final, in claims, and only when nothing
// clashes.
func (c *conv) claim(r *res) (string, claimant) {
	kind, st, rel, line := r.s.Name, r.st, r.rel, r.s.Line
	m := c.mask(r.when)
	// A claim with no at is only checked, and one that doesn't check is
	// only recorded.
	type claim struct {
		key, at, what string
		check         bool
		// clone marks a checkout's check that nothing is below it yet.
		clone bool
	}
	var cs []claim
	if k := claimBy[st.block]; k != "" {
		for _, a := range st.attrs {
			if a.k == k {
				cs = append(cs, claim{st.block + " " + a.v.AsString(), fmt.Sprintf("the resource at %s line %d", rel, line),
					map[string]string{"cron": "file in /etc/cron.d", "repository": "repository", "git": "checkout"}[st.block], true, false})
			}
		}
	}
	// A cron or repository step owns its files, deleting them when it
	// goes, so no other step may write one. Two file, link or download
	// steps on one path stay: in order, they leave what Chef's resources
	// do, as Cinc's records of the written cookbook show. Paths are clean
	// and absolute here, and Linux keeps case.
	// A link step refuses a real directory at its path, and git clones
	// only into an empty directory, so either clashes with a step before
	// it on any file below it, and with a cron or repository step after it
	// there too. A file, template or download can't have anything below
	// it either, in either order. A step writing below a cron or repository
	// step's file clashes with it. The walks up from a path reach /, which
	// a link or checkout can be. A step that deletes its path puts nothing
	// below it and replaces no directory, so it claims only the path.
	owns := st.block == "cron" || st.block == "repository"
	gone := slices.ContainsFunc(st.attrs, func(a attr) bool { return a.k == "state" && a.v.AsString() == "absent" })
	for _, p := range writes(kind, st) {
		at, what := fmt.Sprintf("the %s resource at %s line %d", kind, rel, line), "file, "+quote(p)+","
		if st.block == "directory" {
			what = "path, " + quote(p) + ","
		}
		if owns {
			cs = append(cs, claim{"path " + p, at, what, true, false}, claim{"file " + p, "", what, true, false}, claim{"dir " + p, "", what, true, false})
			for d := p; d != "/"; {
				d = path.Dir(d)
				dir := "directory, " + quote(d) + ","
				cs = append(cs, claim{"dir " + d, at, dir, false, false}, claim{"link " + d, "", dir, true, false}, claim{"plain " + d, "", dir, true, false})
			}
		} else {
			cs = append(cs, claim{"file " + p, at, what, false, false}, claim{"path " + p, "", what, true, false})
			if gone {
				continue
			}
			// A directory or checkout and a file, template, download or
			// link can't both be at one path, though two of the latter can.
			// A checkout can go through a link made before it, as git
			// clones into a link to an empty directory.
			switch st.block {
			case "directory":
				cs = append(cs, claim{"isdir " + p, at, what, false, false}, claim{"notdir " + p, "", what, true, false})
			case "git":
				cs = append(cs, claim{"isdir " + p, at, what, false, false}, claim{"plain " + p, "", what, true, false})
			case "file", "template", "download", "link":
				cs = append(cs, claim{"notdir " + p, at, what, false, false}, claim{"isdir " + p, "", what, true, false})
			}
			if st.block == "file" || st.block == "template" || st.block == "download" {
				dir := "directory, " + quote(p) + ","
				cs = append(cs, claim{"plain " + p, at, dir, false, false}, claim{"dir " + p, "", dir, true, false})
			}
			for d := p; d != "/"; {
				d = path.Dir(d)
				cs = append(cs, claim{"dir " + d, at, "directory, " + quote(d) + ",", false, false}, claim{"path " + d, "", "path, " + quote(d) + ",", true, false},
					claim{"plain " + d, "", "directory, " + quote(d) + ",", true, false})
			}
			if st.block == "link" || st.block == "git" {
				dir := "directory, " + quote(p) + ","
				cs = append(cs, claim{"link " + p, at, dir, false, false}, claim{"dir " + p, "", dir, true, st.block == "git"})
			}
		}
	}
	ws := writes(kind, st)
	fileLike := (st.block == "file" || st.block == "template" || st.block == "download") && len(ws) == 1
	for _, x := range cs {
		// A file on a path another step needs as a directory, or the
		// other way round: one resource won't fix that.
		prefix, at, _ := strings.Cut(x.key, " ")
		kindClash := prefix == "isdir" || prefix == "notdir" || prefix == "plain" || prefix == "dir" && fileLike && at == ws[0]
		// Each claimant in turn: one in a branch exclusive with r's
		// doesn't hide one after it that isn't.
		for _, cl := range c.claimed[x.key] {
			first := cl.at
			// Two modules' steps in platform branches no host runs both
			// of don't meet.
			if !x.check || (ownModule(r) || ownModule(cl.r)) && m&cl.mask == 0 {
				continue
			}
			if kindClash {
				want, other := "a directory", "a file"
				if prefix == "isdir" || prefix == "dir" {
					want, other = other, want
				}
				if want == "a file" && st.block == "link" {
					want = "a link"
				}
				if other == "a file" && strings.HasPrefix(first, "the link resource") {
					other = "a link"
				}
				return fmt.Sprintf("needs %s to be %s, but %s makes it %s; one path can't be both, so move one of them", quote(at), want, first, other), cl
			} else if x.clone {
				return fmt.Sprintf("checks out into %s, below which %s writes first, and git clones only into an empty directory; check it out into a directory nothing else writes", strings.TrimSuffix(strings.TrimPrefix(x.what, "directory, "), ","), first), cl
			}
			return fmt.Sprintf("writes the same %s as %s, and two steps for it would each undo what the other sets; make them one resource", x.what, first), cl
		}
	}
	for _, x := range cs {
		if x.at != "" {
			c.claimed[x.key] = append(c.claimed[x.key], claimant{x.at, r, m})
		}
	}
	return "", claimant{}
}

// ownModule is whether r's step writes its path through a module other
// than a file, link, download or directory step. A command's creates
// clashes only with a cron or repository step, which is one.
func ownModule(r *res) bool {
	return r.st.block == "cron" || r.st.block == "repository" || r.st.block == "git"
}

// mask is the set of os_ids, as bits in the order of osIDs, on which a
// platform branch with when w runs, read once per when. A when reads only
// os_id, and one on a host with another os_id fails the plan; no when,
// or one it can't read, runs on all of them. Two branches whose masks
// share no bit never run on one host.
//
// shortcut: it knows only the os_ids ohaiFacts has; grow it with them.
// TestOSIDsFitMask fails once they pass the 32 bits a uint holds.
func (c *conv) mask(w string) uint {
	all := uint(1)<<len(osIDs) - 1
	if w == "" {
		return all
	}
	if m, ok := c.masks[w]; ok {
		return m
	}
	c.parses++
	m := all
	e, diags := hclsyntax.ParseExpression([]byte(w), "when", hcl.InitialPos)
	if !diags.HasErrors() {
		m = 0
		for i, id := range osIDs {
			host := cty.MapVal(map[string]cty.Value{"h": cty.ObjectVal(map[string]cty.Value{"os_id": cty.StringVal(id)})})
			ctx := &hcl.EvalContext{
				Variables: map[string]cty.Value{
					"each": cty.ObjectVal(map[string]cty.Value{"key": cty.StringVal("h")}),
					"data": cty.ObjectVal(map[string]cty.Value{"conn3x_host": cty.ObjectVal(map[string]cty.Value{c.facts: host})}),
				},
				Functions: map[string]function.Function{"contains": stdlib.ContainsFunc},
			}
			v, diags := e.Value(ctx)
			if diags.HasErrors() || v.Type() != cty.Bool || !v.IsKnown() || v.IsNull() || v.True() {
				m |= 1 << i
			}
		}
	}
	if c.masks == nil {
		c.masks = map[string]uint{}
	}
	c.masks[w] = m
	return m
}

// osIDs are the os_ids ohaiFacts has, in order.
var osIDs = slices.Sorted(maps.Keys(ohaiFacts["platform"]))

// claimant is a resource that claims a key, described as at, with the
// mask of its platform branch.
type claimant struct {
	at   string
	r    *res
	mask uint
}

// claims claims, in order, what each resource of rs that still makes a
// step writes, leaving for review each one a step before it writes the
// same, and says whether it left any. When either of the two is managed
// by a module of its own, a cron, repository or git step, the
// earlier one goes to review with it, naming the other: two modules
// would manage one file against each other, where two file steps apply
// in order, as Chef's resources do. A resource left for review claims
// nothing in the passes after, but one sent to review with a later one
// keeps what it claimed for the rest of the pass, so a resource after
// that clashes with it goes to review too, naming it: dropping its
// claims could let a clash with the later one through unnamed. A path
// is compared only as the step has it: fileStep leaves one it can't read
// as a clean, absolute path for review anyway.
func (c *conv) claims(rs []*res) bool {
	c.claimed = map[string][]claimant{}
	left := false
	for _, r := range rs {
		if r.why == "" {
			var first claimant
			r.why, first = c.claim(r)
			if first.r != nil && first.r.why == "" && (ownModule(r) || ownModule(first.r)) {
				at := fmt.Sprintf("the %s resource at %s line %d", r.s.Name, r.rel, r.s.Line)
				first.r.why = "goes to review with " + at + ", which " + strings.Replace(r.why, first.at, "this one", 1)
			}
			left = left || r.why != ""
		}
	}
	return left
}

func pkg(name string, actions []string) ([]attr, string) {
	if actions == nil {
		actions = []string{"install"}
	}
	if len(actions) == 0 {
		return nil, ""
	}
	if len(actions) != 1 {
		return nil, fmt.Sprintf("has actions %s, where the converter takes one", syms(actions))
	}
	attrs := []attr{{k: "name", v: cty.StringVal(name)}}
	switch actions[0] {
	case "nothing":
		return nil, ""
	case "install":
	case "upgrade":
		attrs = append(attrs, attr{k: "state", v: cty.StringVal("latest")})
	case "remove":
		attrs = append(attrs, attr{k: "state", v: cty.StringVal("absent")})
	default:
		return nil, fmt.Sprintf("has action :%s, which the converter doesn't convert", actions[0])
	}
	return attrs, ""
}

func svc(name string, actions []string) ([]attr, string) {
	if actions == nil {
		actions = []string{"nothing"}
	}
	if len(actions) == 0 {
		return nil, ""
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
			state = &attr{k: "state", v: cty.StringVal(map[string]string{"start": "started", "stop": "stopped"}[a])}
		case "enable", "disable":
			if enabled != nil {
				return nil, fmt.Sprintf("has actions %s, which Chef runs one after the other on every converge", syms(actions))
			}
			enabled = &attr{k: "enabled", v: cty.BoolVal(a == "enable")}
		case "restart", "reload":
			return nil, fmt.Sprintf("has action :%s, which Chef runs on every converge and a service step never does", a)
		default:
			return nil, fmt.Sprintf("has action :%s, which the converter doesn't convert", a)
		}
	}
	attrs := []attr{{k: "name", v: cty.StringVal(name)}}
	for _, a := range []*attr{state, enabled} {
		if a != nil {
			attrs = append(attrs, *a)
		}
	}
	return attrs, ""
}

// supports takes a service's supports, which Chef's systemd provider
// doesn't read for a restart or a reload, as Cinc showed in
// testdata/notify.cinc.json, or says why it can't.
func supports(g given) string {
	v, line, ok := g.take("supports")
	if !ok {
		return ""
	}
	ok = v.Kind == ruby.Hash && len(v.Keys) > 0
	for i, k := range v.Keys {
		ok = ok && k.Kind == ruby.Symbol && (k.Str == "restart" || k.Str == "reload") && v.Items[i].Kind == ruby.Bool
	}
	if !ok {
		return fmt.Sprintf("gives supports something other than restart: or reload: true or false at line %d", line)
	}
	return ""
}

func syms(ss []string) string {
	return ":" + strings.Join(ss, ", :")
}

func ident(s string) hclwrite.Tokens {
	return hclwrite.Tokens{{Type: hclsyntax.TokenIdent, Bytes: []byte(s)}}
}

// readErr is err, from reading rel in b, naming the path.
func readErr(b *book, rel string, err error) error {
	if errors.Is(err, os.ErrNotExist) {
		return err
	}
	return fmt.Errorf("%s: %w; the converter reads only what's in the cookbook, and follows no link out of it", filepath.Join(b.dir, rel), err)
}

// readDir lists the directory at rel in b, none when it isn't there.
func (c *conv) readDir(b *book, rel string) ([]os.DirEntry, error) {
	// Opened without blocking, as a FIFO would, then checked.
	f, err := b.root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, readErr(b, rel, err)
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil {
		return nil, err
	} else if st.Mode().IsRegular() && rel != "recipes" {
		// Chef doesn't look in a file where a directory would be.
		return nil, nil
	} else if !st.IsDir() {
		return nil, fmt.Errorf("%s isn't a directory, which the converter doesn't read", filepath.Join(b.dir, rel))
	}
	return f.ReadDir(-1)
}

// readFile reads rel in b when it's a regular file of at most maxFile
// bytes. It's opened without blocking, as a FIFO would, then checked: a
// FIFO or a device could block or never end.
func (c *conv) readFile(b *book, rel string) (string, error) {
	f, err := b.root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", readErr(b, rel, err)
	}
	defer f.Close()
	path := filepath.Join(b.dir, rel)
	if st, err := f.Stat(); err != nil {
		return "", err
	} else if !st.Mode().IsRegular() {
		return "", fmt.Errorf("%s isn't a regular file, which the converter doesn't read", path)
	}
	limit := int64(maxFile)
	if b.max > 0 {
		limit = b.max
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return "", err
	}
	if int64(len(data)) > limit {
		return "", fmt.Errorf("%s is larger than %d MiB, which the converter doesn't read", path, limit>>20)
	}
	return string(data), nil
}
