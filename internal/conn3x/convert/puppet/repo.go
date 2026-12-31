// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"github.com/opentofu/opentofu/internal/conn3x/convert/puppet/pp"
)

// nodeDef is a node definition of the main manifest.
type nodeDef struct {
	names []pp.Value // Strings, Regexes and Default
	file  string
	line  int
	decls []decl // the classes it declares, in order
	why   string // why its nodes stay for review, or ""
	used  bool   // a target gets it
	empty bool   // it's noted as giving no classes
	// res are its regexes, compiled, by the index of their name; nil for
	// one the converter may read differently from Puppet.
	res []*regexp.Regexp
	// every is for a main manifest with no node definition, whose
	// top-scope code every node gets.
	every bool
}

func (n *nodeDef) show() string {
	if n.every {
		return "every node, as there's no node definition"
	}
	var names []string
	for _, v := range n.names {
		switch v.Kind {
		case pp.Regex:
			names = append(names, "/"+v.Str+"/")
		case pp.Default:
			names = append(names, "default")
		default:
			names = append(names, "'"+v.Str+"'")
		}
	}
	return "node " + strings.Join(names, ", ")
}

// repoGroup is one circuit: the classes it applies, in order, and who on.
type repoGroup struct {
	name    string
	decls   []decl
	targets []*target  // nil without an inventory
	nodes   []*nodeDef // the node definitions it's for, without one
}

// ctlRepo is a control repo being converted.
type ctlRepo struct {
	dir, inventory string
	res            convert.Result
	head           []string // TODO(convert) lines for the top of the file
	top            []decl   // the classes top-scope code declares
	nodes          []*nodeDef
	exact          map[string]*nodeDef // by lower-case name
	def            *nodeDef            // node default
	everyWhy       string              // why every circuit may lack classes
	stop           string              // why Puppet refuses every catalog, so nothing converts
	// tftpls names the templates of every circuit, which share
	// templates/, so one rendered two ways gets two names.
	tftpls    convert.Names[string]
	hiera     *hiera   // the control repo's Hiera, or nil
	hieraKeys []string // the keys that gave nodes their classes, noted
}

// ConvertRepo converts the control repo at dir, an environment directory:
// its main manifest's node definitions, matched as Puppet matches a
// certname, give each node a list of classes, after those top-scope code
// declares, and each distinct list becomes one circuit, as convert salt
// makes one for each list of SLS files. With an OpenBolt inventory
// (inventory, "" for none), each circuit runs on the targets whose
// certname gets exactly that list; without one, on hosts left to a
// variable, one circuit for each node definition. factsFile, "" for none,
// needs an inventory, and gives each circuit its hosts' facts, as -class
// takes them.
func ConvertRepo(dir, inventory, factsFile string) (convert.Result, error) {
	if factsFile != "" && inventory == "" {
		return convert.Result{}, errors.New("-facts needs -inventory: facts are each host's, and the inventory names the hosts")
	}
	r := &ctlRepo{dir: dir, inventory: inventory, res: convert.Result{Unit: "resource", NotesOnce: true}, exact: map[string]*nodeDef{}}
	if err := r.read(); err != nil {
		return convert.Result{}, err
	}
	var targets []*target
	if inventory != "" && r.stop == "" {
		var whys []string
		var err error
		if targets, whys, err = readInventory(inventory); err != nil {
			return convert.Result{}, err
		}
		for _, why := range whys {
			r.add(true, "inventory", inventory, 0, why)
		}
	}
	var facts map[string]map[string]any
	if factsFile != "" {
		var err error
		if facts, err = readFacts(factsFile); err != nil {
			return convert.Result{}, err
		}
		named := map[string]bool{}
		for _, t := range targets {
			named[t.name] = true
		}
		var extra []string
		for _, h := range slices.Sorted(maps.Keys(facts)) {
			if !named[h] {
				extra = append(extra, masked(h))
			}
		}
		if len(extra) > 0 {
			r.add(false, "facts", factsFile, 0, "has facts for "+some(extra)+", which the inventory doesn't name, so no circuit reads them")
		}
	}
	return r.write(r.group(targets, facts), facts, factsFile)
}

func (r *ctlRepo) add(review bool, task, file string, line int, reason string) {
	i := convert.Issue{Task: task, File: file, Line: line, Reason: reason}
	if review {
		r.res.Review = append(r.res.Review, i)
	} else {
		r.res.Notes = append(r.res.Notes, i)
	}
	where := file
	if line > 0 {
		where += " line " + strconv.Itoa(line)
	}
	r.head = append(r.head, "TODO(convert): "+task+" ("+where+") "+reason+".")
}

// read reads the main manifest's node definitions and what top-scope code
// declares.
func (r *ctlRepo) read() error {
	root, err := os.OpenRoot(r.dir)
	if err != nil {
		return err
	}
	defer root.Close()
	conf, err := envConf(root)
	if err != nil {
		return err
	}
	if r.hiera, err = loadHiera(root); err != nil {
		return fmt.Errorf("reading the control repo's Hiera: %w", err)
	} else if r.hiera.none {
		r.hiera = nil
	}
	files, why, err := mainFiles(root, conf)
	switch {
	case err != nil:
		return err
	case why != "":
		r.stop = why
		return nil
	case len(files) == 0:
		return errors.New("the control repo has no main manifest, manifests/ or the file or directory environment.conf's manifest names, with .pp files in it; to convert one class without it, name it with -class")
	}
	seen := map[string]*nodeDef{}
	for _, p := range files {
		f, err := pp.ReadFile(root, p)
		switch {
		case convert.LinkOut(err):
			r.stop = "the main manifest's " + p + " is a link out of the control repo"
			return nil
		case err != nil:
			return named(p, err)
		case f.Stmts == nil && len(f.Refused) > 0:
			r.stop = "the main manifest's " + p + " can't be read: line " + strconv.Itoa(f.Refused[0].Line) + " " + f.Refused[0].Why
			return nil
		}
		for i := range f.Stmts {
			s := &f.Stmts[i]
			at := p + " line " + strconv.Itoa(s.Line)
			switch s.Kind {
			case pp.Node:
				n := &nodeDef{names: s.Args, file: p, line: s.Line, res: make([]*regexp.Regexp, len(s.Args))}
				n.decls, n.why = nodeClasses(s.Body, p)
				r.nodes = append(r.nodes, n)
				for j, v := range s.Args {
					switch {
					case v.Kind == pp.String && strings.Trim(strings.ToLower(v.Str), "abcdefghijklmnopqrstuvwxyz0123456789_-.") != "":
						// As control.openvox.json records for ctlbadname.
						r.stop = "the main manifest's " + at + " names the node '" + v.Str + "', with characters other than letters, digits, _, - and ., which Puppet refuses, and so refuses every catalog"
						return nil
					case v.Kind == pp.Regex && rubySafe(v.Str):
						n.res[j], _ = regexp.Compile(v.Str)
					}
					key := nodeKey(v)
					if old := seen[key]; old != nil {
						// Puppet refuses every catalog, as control.openvox.json
						// records for ctldup and ctldupname.
						r.stop = "the main manifest's " + at + " defines " + n.show() + ", which Puppet reads as the same node as " + old.show() + " at " + old.file + " line " + strconv.Itoa(old.line) + ", and so refuses every catalog"
						return nil
					}
					seen[key] = n
					switch v.Kind {
					case pp.String:
						r.exact[strings.ToLower(v.Str)] = n
					case pp.Default:
						r.def = n
					}
				}
			case pp.Include:
				if s.Name == "fail" {
					r.stop = "the main manifest's " + at + " calls fail at top scope, so Puppet refuses every catalog"
					return nil
				}
				ds, why := declsOf(s.Args, p, s.Line)
				if why != "" {
					r.every(at + " " + why)
				}
				r.top = append(r.top, ds...)
			case pp.Unknown, pp.Each:
				if cl, why, ok := eachLookup(s); ok {
					if why != "" {
						r.every(at + " " + why)
					} else {
						r.top = append(r.top, decl{hiera: cl, file: p, line: s.Line})
					}
					continue
				}
				if !s.Plain {
					// Such as a node that inherits, which Puppet refuses.
					r.stop = "the main manifest's " + at + " " + s.Why + ", in a statement that can declare classes or resources for any node"
					return nil
				}
				r.every(at + " " + s.Why + ", which may declare classes, as hiera_include or lookup('classes').include classify nodes from Hiera, and the converter doesn't follow it yet")
			case pp.If, pp.Case:
				if declares(s) {
					r.every(at + " has an " + s.Name + " that may declare classes, which the converter doesn't settle for each node")
				}
			case pp.Resource:
				if strings.EqualFold(s.Name, "class") {
					r.every(at + " declares classes with class { } at top scope, which the converter doesn't follow, so no circuit has them")
				}
			}
		}
	}
	if len(r.nodes) == 0 {
		// Puppet gives every node the top-scope code then, as
		// control.openvox.json records for ctlnone.
		r.def = &nodeDef{every: true, file: files[0]}
		r.nodes = []*nodeDef{r.def}
	}
	return nil
}

// every notes the first top-scope code that may declare classes on every
// node that the circuits don't apply.
func (r *ctlRepo) every(why string) {
	if r.everyWhy == "" {
		r.everyWhy = "the main manifest's " + why
	}
}

// declares is whether an if or case may declare a class.
func declares(s *pp.Stmt) bool {
	for _, b := range s.Branches {
		for i := range b.Body {
			t := &b.Body[i]
			if t.Kind == pp.Include || t.Kind == pp.Unknown || t.Kind == pp.Each || t.Kind == pp.Resource && strings.EqualFold(t.Name, "class") ||
				(t.Kind == pp.If || t.Kind == pp.Case) && declares(t) {
				return true
			}
		}
	}
	return false
}

// nodeKey is the name Puppet files a node definition's name under, two of
// which it refuses: lower case, and a regex's word characters, -, : and .,
// without leading dots, after __node_regexp__, as control.openvox.json
// records.
func nodeKey(v pp.Value) string {
	switch v.Kind {
	case pp.Regex:
		var b strings.Builder
		for _, c := range v.Str {
			if c == '_' || c == '-' || c == ':' || c == '.' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
				b.WriteRune(c)
			}
		}
		return "__node_regexp__" + strings.ToLower(strings.TrimLeft(b.String(), "."))
	case pp.Default:
		return "default"
	}
	return strings.ToLower(v.Str)
}

// plainNames are the class names args give as text, and whether every
// arg is text.
func plainNames(args []pp.Value) ([]string, bool) {
	var out []string
	for _, a := range args {
		switch {
		case a.Kind == pp.String && a.Items == nil:
			out = append(out, a.Str)
		case a.Kind == pp.Array:
			names, ok := plainNames(a.Items)
			if !ok {
				return out, false
			}
			out = append(out, names...)
		default:
			return out, false
		}
	}
	return out, true
}

// nodeClasses reads a node definition's body: the classes it declares
// with include, contain, require and class { }, or why its nodes stay for
// review. Node-scope variables and resource defaults reach every class the
// node declares, and its resources are in no class, so the first round
// leaves them for review, as the design on #541 says.
func nodeClasses(body []pp.Stmt, file string) ([]decl, string) {
	var out []decl
	for i := range body {
		s := &body[i]
		at := "has, at " + file + " line " + strconv.Itoa(s.Line) + ", "
		switch {
		case s.Kind == pp.Include && s.Name == "fail":
			return nil, at + "a call to fail, so Puppet refuses the catalog"
		case s.Kind == pp.Include:
			ds, why := declsOf(s.Args, file, s.Line)
			if why != "" {
				return nil, at + "code that " + why
			}
			out = append(out, ds...)
		case s.Kind == pp.Each:
			cl, why, ok := eachLookup(s)
			switch {
			case !ok:
				return nil, at + "code that " + s.Why
			case why != "":
				return nil, at + "code that " + why
			}
			out = append(out, decl{hiera: cl, file: file, line: s.Line})
		case s.Kind == pp.Resource && strings.EqualFold(s.Name, "class"):
			for _, b := range s.Bodies {
				names, ok := plainNames([]pp.Value{b.Title})
				if !ok || len(b.Attrs) > 0 || len(b.Refused) > 0 {
					// shortcut: class { } with parameters at node scope stays
					// for review; take them once a control repo needs it.
					return nil, at + "class { } with parameters or a title that isn't text, which the converter doesn't take at node scope yet"
				}
				for _, n := range names {
					out = append(out, decl{name: n, file: file, line: s.Line})
				}
			}
		case s.Kind == pp.Assign:
			return nil, at + "the node-scope variable $" + s.Name + ", which every class the node declares can read, and the converter doesn't follow yet"
		case s.Kind == pp.Defaults:
			return nil, at + "resource defaults for " + typeName(s.Name) + " at node scope, which reach every class the node declares, and the converter doesn't apply yet"
		case s.Kind == pp.Resource:
			return nil, at + typeName(s.Name) + " declared at node scope, outside any class, which the converter doesn't convert yet"
		case s.Kind == pp.Unknown:
			return nil, at + "code that " + s.Why
		default:
			return nil, at + "code other than include, contain, require and class { }, which the converter doesn't read at node scope yet"
		}
	}
	return out, ""
}

// rubySafe is whether the converter reads the regex p as Puppet does:
// Ruby and RE2 read every construct in it the same, on a certname of
// lower-case letters, digits, _, - and ., which match takes alone, so
// Ruby's ^ and $ at line breaks never differ from RE2's.
// shortcut: only these escapes, no (? but (?:, {,n}, {n}?, possessive
// quantifier, [, && or a range to or from an escape in a class, [] or
// [^] or other than ASCII; widen it when a control repo needs more.
func rubySafe(p string) bool {
	in := false // in a character class
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch {
		case c == '\\':
			if i+1 == len(p) || !strings.ContainsRune(`dDwWsS.\/^$[](){}*+?|-`, rune(p[i+1])) && (in || !strings.ContainsRune("bBAz", rune(p[i+1]))) {
				return false
			}
			// Ruby refuses a range from an escape, such as [\w-z], which
			// RE2 reads as three characters.
			if in && strings.HasPrefix(p[i+2:], "-") && !strings.HasPrefix(p[i+2:], "-]") {
				return false
			}
			i++
		case c >= 0x80:
			return false
		case in:
			// Ruby reads [ in a class as a class within it, and && as an
			// intersection, where RE2 reads them as characters.
			if c == '[' || strings.HasPrefix(p[i:], "&&") || strings.HasPrefix(p[i:], "-\\") {
				return false
			}
			in = c != ']'
		case c == '[':
			if strings.HasPrefix(p[i:], "[]") || strings.HasPrefix(p[i:], "[^]") {
				return false
			}
			in = true
			if strings.HasPrefix(p[i:], "[^") {
				i++
			}
		case strings.HasPrefix(p[i:], "(?") && !strings.HasPrefix(p[i:], "(?:"), strings.HasPrefix(p[i:], "{,"),
			strings.ContainsRune("*+?}", rune(c)) && strings.HasPrefix(p[i+1:], "+"),
			// Ruby reads {n}? as {n} made optional, RE2 as lazy.
			c == '}' && strings.HasPrefix(p[i+1:], "?"):
			return false
		}
	}
	return !in
}

// match is the node definition Puppet gives certname, or why the converter
// can't say (the node definitions page, as control.openvox.json records):
// a name in any case first, then a regex, which a certname in lower case
// must match, then default.
func (r *ctlRepo) match(certname string) (*nodeDef, string) {
	if strings.ToLower(certname) != certname {
		return nil, "has capitals in its name, which Puppet refuses in a certname"
	}
	if strings.Trim(certname, "abcdefghijklmnopqrstuvwxyz0123456789_-.") != "" {
		return nil, "has characters other than letters, digits, _, - and . in its name, which the converter doesn't match node definitions on"
	}
	if n := r.exact[certname]; n != nil {
		return n, ""
	}
	var hits, unsure []string
	var hit *nodeDef
	for _, n := range r.nodes {
		for i, v := range n.names {
			if v.Kind != pp.Regex {
				continue
			}
			at := "/" + v.Str + "/ (" + n.file + " line " + strconv.Itoa(n.line) + ")"
			switch re := n.res[i]; {
			case re == nil:
				unsure = append(unsure, at)
			case re.MatchString(certname):
				hits, hit = append(hits, at), n
			}
		}
	}
	switch {
	case len(unsure) > 0:
		return nil, "may match the regex " + convert.And(unsure) + ", which Ruby, as Puppet, and the converter may read differently, or Puppet may refuse"
	case len(hits) > 1:
		// OpenVox took the first it read, but Puppet's docs don't say which.
		return nil, "matches the regexes " + convert.And(hits) + ", and Puppet doesn't promise which node definition it takes"
	case hit != nil:
		return hit, ""
	case r.def != nil:
		return r.def, ""
	}
	return nil, "matches no node definition, and there's no node default, so Puppet refuses its catalog"
}

// group gives each target the classes of the node definition it matches,
// after the top-scope ones, and groups them by that list. Without
// targets, each node definition's list is a group.
func (r *ctlRepo) group(targets []*target, facts map[string]map[string]any) []*repoGroup {
	if r.stop != "" {
		r.add(true, "main manifest", r.dir, 0, r.stop+"; nothing converts")
		return nil
	}
	var groups []*repoGroup
	byList := map[string]*repoGroup{}
	put := func(n *nodeDef, t *target) {
		cert := ""
		if t != nil {
			cert = t.name
		}
		all, why := r.expand(append(append([]decl(nil), r.top...), n.decls...), cert, facts[cert])
		switch {
		case why != "" && t != nil:
			r.add(true, "target "+t.shown, r.inventory, t.line, why+"; it isn't in any circuit")
			return
		case why != "":
			r.add(true, n.show(), n.file, n.line, why+"; its nodes aren't in any circuit")
			return
		}
		var ds []decl
		var names []string
		seen := map[string]bool{}
		for _, d := range all {
			d.name = strings.ToLower(strings.TrimPrefix(d.name, "::"))
			if !seen[d.name] {
				seen[d.name] = true
				ds, names = append(ds, d), append(names, d.name)
			}
		}
		if len(ds) == 0 {
			if !n.empty {
				n.empty = true
				r.add(false, n.show(), n.file, n.line, "declares no class, nor does top-scope code, so it's in no circuit")
			}
			return
		}
		var quoted []string
		for _, n := range names {
			quoted = append(quoted, strconv.Quote(n))
		}
		// Quoted, so no name, even one with a NUL, which Puppet refuses,
		// reads as two.
		key := strings.Join(quoted, ",")
		g := byList[key]
		if g == nil {
			g = &repoGroup{decls: ds}
			byList[key] = g
			groups = append(groups, g)
		}
		if t != nil {
			g.targets = append(g.targets, t)
		} else {
			g.nodes = append(g.nodes, n)
		}
	}
	for _, n := range r.nodes {
		if n.why != "" {
			r.add(true, n.show(), n.file, n.line, n.why+"; its nodes aren't in any circuit")
		}
	}
	switch {
	case r.inventory == "":
		for _, n := range r.nodes {
			if n.why == "" {
				put(n, nil)
			}
		}
		if len(groups) > 0 {
			r.add(false, "main manifest", r.dir, 0, "is converted without -inventory, so each circuit's hosts are a variable to set; give each the certnames its node definition matches, the way Puppet matches them: a name first, then a regex, then default")
		}
	case len(targets) == 0:
		r.add(false, "inventory", r.inventory, 0, "names no target, so no circuit is written")
	}
	var noted []string
	notes := map[string][]string{}
	for _, t := range targets {
		for _, why := range t.review {
			r.add(true, "target "+t.shown, r.inventory, t.line, why+"; it isn't in any circuit")
		}
		for _, n := range t.notes {
			if notes[n] == nil {
				noted = append(noted, n)
			}
			notes[n] = append(notes[n], t.shown)
		}
		if len(t.review) > 0 {
			continue
		}
		n, why := r.match(t.name)
		switch {
		case why != "":
			r.add(true, "target "+t.shown, r.inventory, t.line, why+"; it isn't in any circuit")
		case n.why != "":
			n.used = true
		default:
			n.used = true
			put(n, t)
		}
	}
	for _, n := range noted {
		task := "targets "
		if len(notes[n]) == 1 {
			task = "target "
		}
		r.add(false, task+some(notes[n]), r.inventory, 0, n)
	}
	if len(targets) > 0 {
		for _, n := range r.nodes {
			if !n.used {
				r.add(false, n.show(), n.file, n.line, "matches no target in the inventory, so it's in no circuit")
			}
		}
	}
	used := map[string]int{}
	for _, g := range groups {
		var names []string
		for _, d := range g.decls {
			names = append(names, d.name)
		}
		g.name = convert.Unique(convert.Slug(strings.Join(names, "_")), used)
	}
	return groups
}

// targetLogin is how a circuit logs in to the targets ts: a setting they
// all share, or a variable, and why for each they don't agree on.
func targetLogin(ts []*target) (sshLogin, []string) {
	var whys []string
	common := func(what string, get func(*target) string) (string, bool) {
		var vals []string
		unset := false
		for _, t := range ts {
			switch v := get(t); {
			case v == "":
				unset = true
			case !slices.Contains(vals, v):
				vals = append(vals, v)
			}
		}
		if len(vals) == 1 && !unset {
			return vals[0], true
		}
		if len(vals) > 0 {
			if unset {
				vals = append(vals, "OpenBolt's default")
			}
			whys = append(whys, "have different "+what+" ("+strings.Join(vals, ", ")+"); a circuit logs in to all its hosts the same way, so split them into one circuit each")
		}
		return "", false
	}
	hosts := map[string]cty.Value{}
	for _, t := range ts {
		hosts[t.name] = cty.StringVal(t.host)
	}
	lg := sshLogin{hosts: hclwrite.TokensForValue(cty.ObjectVal(hosts))}
	if user, ok := common("users", func(t *target) string { return t.user }); ok {
		lg.ssh = append(lg.ssh, loginAttr{"user", hclwrite.TokensForValue(cty.StringVal(user))})
	} else {
		lg.ssh = append(lg.ssh, loginAttr{"user", ident("var.ssh_user")})
	}
	if port, ok := common("ports", func(t *target) string { return t.port }); ok {
		lg.ssh = append(lg.ssh, loginAttr{"port", ident(port)})
	}
	if key, ok := common("keys", func(t *target) string { return t.key }); ok {
		lg.ssh = append(lg.ssh, loginAttr{"private_key_file", hclwrite.TokensForValue(cty.StringVal(key))})
	} else {
		lg.ssh = append(lg.ssh, loginAttr{"private_key_file", ident("var.ssh_private_key_file")})
	}
	return lg, whys
}

// write converts each group into a circuit, under one header.
func (r *ctlRepo) write(groups []*repoGroup, facts map[string]map[string]any, factsFile string) (convert.Result, error) {
	var unsetUser, unsetKey []string
	for _, g := range groups {
		for _, t := range g.targets {
			if t.user == "" {
				unsetUser = append(unsetUser, t.shown)
			}
			if t.key == "" {
				unsetKey = append(unsetKey, t.shown)
			}
		}
	}
	// OpenBolt logs in as the user the URI or config sets, else the User
	// ~/.ssh/config gives the host, else the local login name, with
	// net-ssh's own keys when it sets no private-key
	// (lib/bolt/transport/ssh/connection.rb).
	if len(unsetUser) > 0 {
		r.add(false, "inventory", r.inventory, 0, "sets no user for "+some(unsetUser)+", which OpenBolt then takes from your SSH config, or your local login name; the converter used var.ssh_user")
	}
	if len(unsetKey) > 0 {
		r.add(false, "inventory", r.inventory, 0, "sets no private-key for "+some(unsetKey)+", which OpenBolt then takes from your SSH config or agent; the converter used var.ssh_private_key_file")
	}
	if r.everyWhy != "" && len(groups) > 0 {
		r.add(true, "main manifest", r.dir, 0, r.everyWhy+"; each circuit may lack classes Puppet gives its nodes")
	}
	f := hclwrite.NewEmptyFile()
	body := f.Body()
	from := "the Puppet control repo's main manifest"
	if r.inventory != "" {
		from += " and the OpenBolt inventory " + r.inventory
	}
	convert.Comment(body, "Converted from "+from+" by conn3x convert puppet.")
	convert.Comment(body, "Search for TODO(convert) to find what still needs a person.")
	for _, h := range r.head {
		body.AppendNewline()
		convert.Comment(body, h)
	}
	var circuits bytes.Buffer
	var vars []string
	provider := false
	var whys []string
	var factsHosts []hclwrite.Tokens
	var factsLogin *sshLogin
	shown := false
	for _, g := range groups {
		var lg sshLogin
		var title string
		var whyLogin []string
		var hostFacts map[string]map[string]any
		if g.targets == nil {
			var shows []string
			for _, n := range g.nodes {
				shows = append(shows, n.show())
			}
			title = convert.And(shows)
			lg = varLogin(ident("var." + g.name + "_hosts"))
			vars = append(vars, g.name+"_hosts", "Hosts to apply what the main manifest gives "+title+" to, as certname = address.")
		} else {
			var names []string
			for _, t := range g.targets {
				names = append(names, t.shown)
			}
			title = some(names)
			lg, whyLogin = targetLogin(g.targets)
			if facts != nil {
				hostFacts = map[string]map[string]any{}
				for _, t := range g.targets {
					if facts[t.name] == nil {
						hostFacts = nil
						r.add(false, "circuit "+g.name, factsFile, 0, "has no facts for "+t.shown+", so the circuit is converted without -facts")
						break
					}
					hostFacts[t.name] = facts[t.name]
				}
			}
		}
		c, err := compileClasses(r.dir, g.decls, true, factsFile, hostFacts)
		if err != nil {
			return convert.Result{}, err
		}
		cf := hclwrite.NewEmptyFile()
		cb := cf.Body()
		cb.AppendNewline()
		var classes []string
		for _, d := range g.decls {
			classes = append(classes, d.name)
		}
		what := "The class " + classes[0]
		if len(classes) > 1 {
			what = "The classes " + convert.And(classes) + ", in that order"
		}
		convert.Comment(cb, what+", which the main manifest gives "+title+".")
		for _, why := range whyLogin {
			c.res.Review = append(c.res.Review, convert.Issue{Task: "targets " + title, File: r.inventory, Reason: why})
			cb.AppendNewline()
			convert.Comment(cb, "TODO(convert): targets "+title+" ("+r.inventory+") "+why+".")
		}
		c.tftpls = &r.tftpls
		ok := c.circuit(cb, g.name, "circuit "+g.name, lg)
		c.root.Close()
		circuits.Write(cf.Bytes())
		if ok {
			provider = provider || c.hostUsed
			if why := c.factsWhy(); why != "" {
				if !slices.Contains(whys, why) {
					whys = append(whys, why)
				}
				factsHosts = append(factsHosts, lg.hosts)
				if factsLogin == nil {
					factsLogin = &lg
				} else if !sameLogin(*factsLogin, lg) {
					// shortcut: one conn3x_host data source reads every host's
					// facts with one login; give it a login per host when a
					// control repo with fact levels and mixed logins needs it.
					c.res.Review = append(c.res.Review, convert.Issue{Task: "circuit " + g.name, File: r.inventory, Reason: "reads its hosts' facts with the one conn3x_host data source the file has, which logs in as the first circuit that reads facts does, and its hosts log in differently"})
				}
			}
		}
		r.res.Converted += c.res.Converted
		for _, i := range c.res.Review {
			i.Task = "circuit " + g.name + ", " + i.Task
			r.res.Review = append(r.res.Review, i)
			shown = shown || strings.Contains(i.Reason, hostPrefix)
		}
		for _, i := range c.res.Notes {
			i.Task = "circuit " + g.name + ", " + i.Task
			r.res.Notes = append(r.res.Notes, i)
			shown = shown || strings.Contains(i.Reason, hostPrefix)
		}
		for p, b := range c.res.Files {
			if r.res.Files == nil {
				r.res.Files = map[string][]byte{}
			}
			if old, ok := r.res.Files[p]; ok && !bytes.Equal(old, b) {
				return convert.Result{}, errors.New("two circuits would write different " + p + "; please report this")
			}
			r.res.Files[p] = b
		}
	}
	if bytes.Contains(circuits.Bytes(), []byte("var.ssh_user")) {
		vars = append(vars, "ssh_user", "User Conn3x logs in as.")
	}
	if bytes.Contains(circuits.Bytes(), []byte("var.ssh_private_key_file")) {
		vars = append(vars, "ssh_private_key_file", "Private key Conn3x logs in with.")
	}
	for i := 0; i < len(vars); i += 2 {
		body.AppendNewline()
		b := body.AppendNewBlock("variable", []string{vars[i]}).Body()
		typ := "string"
		if strings.HasSuffix(vars[i], "_hosts") {
			typ = "map(string)"
		}
		b.SetAttributeRaw("type", ident(typ))
		b.SetAttributeValue("description", cty.StringVal(vars[i+1]))
	}
	out := append(f.Bytes(), circuits.Bytes()...)
	tail := hclwrite.NewEmptyFile()
	lg := sshLogin{}
	if factsLogin != nil {
		lg = *factsLogin
		lg.hosts = factsHosts[0]
		if len(factsHosts) > 1 {
			lg.hosts = ident("merge(" + string(bytes.Join(tokensBytes(factsHosts), []byte(", "))) + ")")
		}
	}
	hostBlocks(tail.Body(), provider, convert.And(whys), lg)
	out = hclwrite.Format(append(out, tail.Bytes()...))
	// A stand-in for a value Hiera sets per host is never written.
	if shown || strings.Contains(string(out), hostPrefix) {
		return convert.Result{}, errors.New("converting the control repo would write a value Hiera sets per host where it doesn't read it; please report this")
	}
	if err := tooBig(out); err != nil {
		return convert.Result{}, err
	}
	r.res.HCL = out
	return r.res, nil
}

func tokensBytes(ts []hclwrite.Tokens) [][]byte {
	out := make([][]byte, len(ts))
	for i, t := range ts {
		out[i] = t.Bytes()
	}
	return out
}

func sameLogin(a, b sshLogin) bool {
	return slices.EqualFunc(a.ssh, b.ssh, func(x, y loginAttr) bool { return x.k == y.k && bytes.Equal(x.v.Bytes(), y.v.Bytes()) })
}

// some lists names as a, b and c, the first 10 of a long list and how
// many more.
func some(names []string) string {
	if len(names) > 10 {
		return strings.Join(names[:10], ", ") + " and " + strconv.Itoa(len(names)-10) + " more"
	}
	return convert.And(names)
}
