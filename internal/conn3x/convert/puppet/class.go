// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"github.com/opentofu/opentofu/internal/conn3x/convert/puppet/pp"
)

// FailNote heads every circuit convert puppet -class writes: Puppet goes
// on past a failed resource, as order.openvox.json records, and a circuit
// doesn't.
const FailNote = "Puppet carries on past a failed resource with every resource that doesn't depend on it; this circuit stops a host at its first failed step."

// builtin are Puppet's own resource types, and the ones its agent package
// bundles; any other type is a defined type, or a custom type in a
// module's lib/, which the converter doesn't read.
var builtin = map[string]bool{}

func init() {
	for _, t := range strings.Fields(`augeas computer cron exec file filebucket group host interface k5login macauthorization
		mailalias maillist mcx mount nagios_command notify package resources router schedule scheduled_task selboolean
		selmodule service ssh_authorized_key sshkey stage tidy user vlan whit yumrepo zfs zone zpool`) {
		builtin[t] = true
	}
}

// relMeta says whether name is a metaparameter that makes a
// relationship, and if so whether it points from the resource (before,
// notify) and whether it refreshes (notify, subscribe).
func relMeta(name string) (ok, out, refresh bool) {
	switch name {
	case "before":
		return true, true, false
	case "notify":
		return true, true, true
	case "require":
		return true, false, false
	case "subscribe":
		return true, false, true
	}
	return false, false, false
}

// ConvertClass converts the class name in the control repo at repo, an
// environment directory, into a circuit: its resources and those of the
// classes and defined types it declares, sorted as Puppet applies them.
func ConvertClass(repo, name string) (convert.Result, error) {
	return convertClass(repo, name, "", nil)
}

func convertClass(repo, name, factsFile string, facts map[string]map[string]any) (convert.Result, error) {
	c, err := compileClass(repo, name, factsFile, facts)
	if err != nil {
		return convert.Result{}, err
	}
	// write reads file resources' sources through it.
	defer c.root.Close()
	c.write(name)
	// A stand-in for a value Hiera sets per host is never written.
	shown := strings.Contains(string(c.res.HCL), hostPrefix)
	for _, is := range append(c.res.Review, c.res.Notes...) {
		shown = shown || strings.Contains(is.Reason, hostPrefix)
	}
	if shown {
		return convert.Result{}, errors.New("converting " + name + " would write a value Hiera sets per host where it doesn't read it; please report this")
	}
	if err := tooBig(c.res.HCL); err != nil {
		return convert.Result{}, err
	}
	return c.res, nil
}

// maxCircuit bounds the circuit file the converter writes.
const maxCircuit = 64 << 20

// tooBig says, for a circuit file past maxCircuit, that it isn't written.
func tooBig(hcl []byte) error {
	if len(hcl) > maxCircuit {
		return fmt.Errorf("the circuits would be %d MB, more than the %d MB the converter writes; convert fewer classes at a time, or look for a Hiera value many resources read", len(hcl)>>20, maxCircuit>>20)
	}
	return nil
}

// compileClass builds the catalog of class name as Puppet would, and
// sorts it, with the hosts' facts from factsFile when facts isn't nil.
// The caller closes the catalog's root.
func compileClass(repo, name, factsFile string, facts map[string]map[string]any) (c *catalog, err error) {
	name = strings.ToLower(strings.TrimPrefix(name, "::"))
	if !pp.ClassName(name) {
		return nil, errors.New(strconv.Quote(name) + " isn't a class name, such as ntp or profile::base")
	}
	return compileClasses(repo, []decl{{name: name}}, false, factsFile, facts)
}

// decl is a class the main manifest declares for a node, and where.
type decl struct {
	name, file string
	line       int
	hiera      *classLookup // the classes Hiera gives each node, in place of name
}

// compileClasses is compileClass for the classes decls, in order, as a
// node's catalog when inRepo: the main manifest's node definitions are
// then read apart, and a class that isn't found refuses the catalog.
func compileClasses(repo string, decls []decl, inRepo bool, factsFile string, facts map[string]map[string]any) (c *catalog, err error) {
	root, err := os.OpenRoot(repo)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			root.Close()
		}
	}()
	c = &catalog{root: root, res: convert.Result{Unit: "resource"}, files: map[string]*pp.File{},
		classes: map[string]*class{}, index: map[string]*resource{}, titled: map[string]*resource{}, defaults: map[string]string{},
		facts: facts, factsFile: factsFile, inRepo: inRepo, tftpls: &convert.Names[string]{}}
	conf, err := envConf(root)
	if err != nil {
		return nil, err
	}
	c.mods = modulepath(conf, &c.res)
	if c.hiera, err = loadHiera(root); err != nil {
		return nil, fmt.Errorf("reading the control repo's Hiera: %w", err)
	} else if c.hiera.none {
		c.hiera = nil
	} else {
		c.res.Notes = append(c.res.Notes, convert.Issue{Task: "global layer", File: "hiera.yaml", Reason: GlobalLayer})
	}
	c.hostReads = map[string]*hostRead{}
	if err := c.mainManifest(conf); err != nil {
		return nil, err
	}
	for _, d := range decls {
		if _, err := c.declare(d.name, nil, nil, nil, nil, nil, d.file, d.line, false, nil); err != nil {
			return nil, err
		}
	}
	// Puppet evaluates defined types once the classes are done, in the
	// order they were declared, as order.openvox.json records.
	for len(c.pending) > 0 && c.failed == "" {
		in := c.pending[0]
		c.pending = c.pending[1:]
		if err := c.evalDefine(in); err != nil {
			return nil, err
		}
	}
	if c.failed == "" {
		c.unreadHost()
	}
	if c.failed == "" {
		c.distrust()
		c.qualify()
		c.joinBranches()
	}
	if c.failed == "" {
		c.relate()
	}
	if c.failed == "" {
		c.sort()
		c.hostOrders()
	}
	return c, nil
}

type catalog struct {
	root    *os.Root
	mods    []string
	res     convert.Result
	files   map[string]*pp.File
	classes map[string]*class
	// resources are in the order Puppet adds them to the catalog, which is
	// the order it applies unrelated ones in.
	resources []*resource
	index     map[string]*resource // by refKey, of title and name
	dirs      map[string]bool      // the paths of directory steps, once dirStep asks
	shadows   map[string]string    // shadowWhy's answer, by Forge type, once asked
	titled    map[string]*resource // by refKey, of title
	keys      map[string]*resource // by the key Puppet holds unique, of the types unique checks
	instNames map[string]*instance // instances outside branches, by refKey of title and name
	// keyDefaults counts the resource defaults for a key attribute, by type.
	keyDefaults map[string]int
	pending     []*instance
	rels        []rel
	defaults    map[string]string // a type whose resource defaults the converter doesn't apply: what, and where
	// refusals counts the values settle said Puppet fails to evaluate,
	// such as a lookup() it refuses: an assignment of one fails the
	// catalog even when nothing reads the variable.
	refusals int
	// failed is why Puppet would refuse the catalog, and then nothing
	// converts.
	failed       string
	failFile     string
	failLine     int
	reviewing    bool // some class is for review, and may declare what's missing
	classIssues  []convert.Issue
	nodes        []node
	sorted       []*resource
	usedDefaults []string // class parameters read from their defaults, for the resource being read
	instances    map[string]*instance
	edges        int
	titles       int // bytes of the titles declared so far
	text         int // bytes of the text settled so far
	// unknownDefaults is why the converter can't say which resource
	// defaults the main manifest sets, and then every resource may take
	// some.
	unknownDefaults string
	hiera           *hiera                    // the control repo's Hiera, or nil
	hostReads       map[string]*hostRead      // by the text that stands for each
	hostUsed        bool                      // a step reads host data
	hostSteps       int                       // steps made for values hosts may get
	whole           bool                      // the value settle is given may be a host read, or what a template renders
	renders         map[string]*rendered      // what epp() renders, by the text that stands for each
	eppStack        []string                  // the templates being rendered, outermost first
	tmplRuns        map[string]bool           // whether a template, by its call and name, may run code that declares
	tftpls          *convert.Names[string]    // the .tftpl files' names, by the template's path, of each text; ConvertRepo's circuits share one
	eppWork         int                       // the work the class's templates took so far, as charge counts it
	metering        bool                      // settle charges what it settles to eppWork: a template is being rendered
	keyMaps         map[keysID]*keyMap        // the keys of each hash with many that indexKey has read
	facts           map[string]map[string]any // each host's facts, by certname, from -facts, or nil
	factsFile       string
	factHost        string          // the host whose facts a fact read reads, when perHost asks
	factNoted       map[string]bool // the fact reads noted as settled
	whenUsed        bool            // a step has a when on the hosts' facts
	// skipped is the first code left for review that may declare a class,
	// skippedTypes the types it may set resource defaults for, "*" for
	// any, and seenDefaults those resource defaults are set for.
	skipped      string
	skippedTypes map[string]bool
	seenDefaults map[string]bool
	skipSeen     map[string]bool // the classes and defines skip walked, by kind and name
	defaultWork  int             // what takeDefaults walked, for maxDefaultWork
	eachWork     int             // what lambdas evaluated, for maxEachWork
	unseen       int             // resources whose titles the converter can't settle
	lambdas      int             // lambdas running, which charge what they evaluate to eachWork
	// firstDefaults counts, by type, the scopes that set defaults for it.
	firstDefaults map[string]int
	inRepo        bool // a node's catalog, which ConvertRepo reads node definitions for
}

const (
	// maxResources bounds the resources and defined type instances of a
	// catalog, and maxEdges its relationships, so a define that declares
	// itself, or arrays of references on both sides of an arrow, can't
	// hold the converter.
	maxResources = 20_000
	maxEdges     = 1_000_000
	maxTitles    = 16 << 20
	maxAllText   = 16 << 20
)

// container is a class or a defined type's instance, which a relationship
// with reaches every resource in, through its start and end nodes.
type container struct {
	start, end int
	reach      []*resource // what within found
	reached    bool
}

type class struct {
	name   string
	c      *container
	scope  *scope
	review string
	file   string
	line   int
}

type instance struct {
	typ, title string
	def        *pp.Stmt
	defFile    string
	params     map[string]pp.Value
	unsettled  map[string]string
	defs       map[string][]string // the class defaults each parameter's value read
	cond       []string            // the defaults the branches it's declared in read
	scope      *scope              // the scope that declares it
	secret     bool                // its title holds a secret, so it's never shown
	c          *container
	parent     *container
	file       string
	line       int
	review     string
}

type resource struct {
	typ, title string
	file       string
	line       int
	attrs      map[string]pp.Value
	why        string
	notes      []string
	node       int
	refreshed  string      // what refreshes it
	notifiers  []*resource // the resources whose changes refresh it
	notifies   bool        // it refreshes another resource
	handler    *handler    // what a refresh of it runs, once step settles it
	prio       int
	secret     bool   // its title holds a secret, so it's never shown
	inBranch   bool   // it's in a branch the converter can't settle
	when       string // the HCL for the hosts that take the branches on facts it's in, or ""
	retry      []attr
	afterSkip  *scope // a class whose scope it's in that was declared after code left for review, which may declare it first
}

// rel is a relationship, from the end of one to the start of the other.
type rel struct {
	from, to   pp.Value
	refresh    bool
	file       string
	line       int
	src        *resource // the resource whose metaparameter it is, if any
	fromC, toC *container
	branch     string // why it's in a branch the converter can't settle
	when       string // the when of the branches on facts it's in
}

type node struct {
	prio int
	res  *resource
	// typ and title name a container, for a cycle.
	typ, title string
	end        bool // a container's end
	out        []int
	in         int
}

func refKey(typ, title string) string { return typ + "\x00" + title }

func (c *catalog) newNode(r *resource) int {
	prio := -1
	if r != nil {
		prio = len(c.nodes)
	}
	c.nodes = append(c.nodes, node{prio: prio, res: r})
	return len(c.nodes) - 1
}

func (c *catalog) edge(from, to int) {
	if c.edges++; c.edges > maxEdges {
		c.fail("", 0, "has more than "+strconv.Itoa(maxEdges)+" relationships, more than the converter follows")
		return
	}
	c.nodes[from].out = append(c.nodes[from].out, to)
	c.nodes[to].in++
}

func (c *catalog) newContainer(parent *container, typ, title string) *container {
	k := &container{start: c.newNode(nil), end: c.newNode(nil)}
	c.nodes[k.start].typ, c.nodes[k.start].title = typ, title
	c.nodes[k.end].typ, c.nodes[k.end].title = typ, title
	c.nodes[k.end].end = true
	// Both ends take the place it's declared at, as Puppet orders a
	// container among the resources ready with it.
	c.nodes[k.start].prio, c.nodes[k.end].prio = k.start, k.start
	c.edge(k.start, k.end)
	if parent != nil {
		c.edge(parent.start, k.start)
		c.edge(k.end, parent.end)
	}
	return k
}

func (c *catalog) fail(file string, line int, why string) {
	if c.failed == "" {
		c.failed, c.failFile, c.failLine = why, file, line
	}
}

// maxConf is the largest environment.conf the converter reads.
const maxConf = 64 << 10

// envConf reads the control repo's environment.conf, which Puppet reads as
// lines of setting = value, into settings.
func envConf(root *os.Root) (map[string]string, error) {
	out := map[string]string{}
	f, err := convert.OpenRegular(root, "environment.conf")
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	} else if err != nil {
		return nil, named("environment.conf", err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxConf+1))
	if err != nil {
		return nil, named("environment.conf", err)
	}
	if len(b) > maxConf {
		return nil, errors.New("environment.conf is larger than " + strconv.Itoa(maxConf) + " bytes")
	}
	for _, line := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out, nil
}

// named makes err name the file p, if it doesn't already.
func named(p string, err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return err
	}
	return &fs.PathError{Op: "read", Path: p, Err: err}
}

// local is whether dir, from environment.conf, is a directory in the
// control repo.
func local(dir string) bool {
	return dir != "" && !strings.Contains(dir, "$") && fs.ValidPath(path.Clean(dir)) && !path.IsAbs(dir)
}

// modulepath lists the module directories of the control repo, from
// environment.conf's modulepath, as Puppet reads it.
func modulepath(conf map[string]string, res *convert.Result) []string {
	mp, ok := conf["modulepath"]
	if !ok {
		mp = "modules:$basemodulepath"
	}
	var out []string
	for _, dir := range strings.Split(mp, ":") {
		switch {
		case dir == "" || dir == "$basemodulepath":
		case !local(dir):
			res.Notes = append(res.Notes, convert.Issue{Task: "modulepath", File: "environment.conf",
				Reason: "lists " + dir + ", which isn't a directory in the control repo, so classes in it aren't found"})
		default:
			out = append(out, path.Clean(dir))
		}
	}
	return out
}

// mainFiles lists the files of the main manifest, environment.conf's
// manifest, manifests/ when it sets none, in the order Puppet reads them:
// a file, or every .pp file in a directory and those below it, sorted by
// path, so a.pp before a/z.pp, which a walk takes first, as
// control.openvox.json records. It says why instead when the converter
// can't read it.
func mainFiles(root *os.Root, conf map[string]string) ([]string, string, error) {
	m, ok := conf["manifest"]
	if !ok {
		m = "manifests"
	}
	if !local(m) {
		return nil, "environment.conf sets the main manifest to " + m + ", which isn't in the control repo", nil
	}
	m = path.Clean(m)
	var files []string
	st, err := root.Stat(m)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, "", nil
	case convert.LinkOut(err):
		return nil, "the main manifest, " + m + ", is a link out of the control repo", nil
	case err != nil:
		return nil, "", named(m, err)
	case st.IsDir():
		err = fs.WalkDir(root.FS(), m, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			// OpenVox's **/*.pp skips dotfiles and dot directories, as
			// control.openvox.json records.
			if p != m && strings.HasPrefix(d.Name(), ".") {
				if d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if !d.IsDir() && strings.HasSuffix(p, ".pp") {
				files = append(files, p)
			}
			if len(files) > maxManifests {
				return errors.New(m + " has more than " + strconv.Itoa(maxManifests) + " .pp files")
			}
			return nil
		})
		if err != nil {
			return nil, "", named(m, err)
		}
		slices.Sort(files)
	default:
		files = []string{m}
	}
	return files, "", nil
}

// maxManifests bounds the files of the main manifest the converter reads.
const maxManifests = 1000

// mainManifest reads the resource defaults the main manifest sets outside
// any class, which Puppet applies to the resources of every class, as
// they're in top scope or a node's. The main manifest is environment.conf's
// manifest, manifests/ when it sets none: a file, or every .pp file in a
// directory and those below it.
func (c *catalog) mainManifest(conf map[string]string) error {
	// What the converter can't read there may set defaults for any type.
	unknown := func(why string) {
		if c.unknownDefaults == "" {
			c.unknownDefaults = why
		}
	}
	files, why, err := mainFiles(c.root, conf)
	if err != nil {
		return err
	}
	if why != "" {
		unknown(why)
		return nil
	}
	for _, p := range files {
		f, err := pp.ReadFile(c.root, p)
		if err == nil {
			c.files[p] = &f // for shadowWhy, which looks for defines in every file read
		}
		if err != nil {
			if convert.LinkOut(err) {
				unknown("the main manifest's " + p + " is a link out of the control repo")
				continue
			}
			return named(p, err)
		}
		if f.Stmts == nil && len(f.Refused) > 0 {
			unknown("the main manifest's " + p + " can't be read: line " + strconv.Itoa(f.Refused[0].Line) + " " + f.Refused[0].Why)
			continue
		}
		// The main manifest is trusted only as far as its statements are
		// ones that can't change a class's resources: include, contain
		// and require, assignments of plain values, resource defaults,
		// which only their type is distrusted for, nodes and branches of
		// those, and statements the reader skips that are plain. Any
		// other statement distrusts every resource.
		var walk func([]pp.Stmt)
		walk = func(ss []pp.Stmt) {
			for i := range ss {
				s := &ss[i]
				at := "the main manifest's " + p + " line " + strconv.Itoa(s.Line)
				switch s.Kind {
				case pp.Defaults:
					c.typeDefaults(s, nil)
					if _, ok := c.defaults[strings.ToLower(s.Name)]; !ok {
						c.defaults[strings.ToLower(s.Name)] = "the resource defaults for " + typeName(s.Name) + " at " + p + " line " + strconv.Itoa(s.Line)
					}
				case pp.Include:
					if s.Name == "fail" {
						unknown(at + " calls fail, which refuses the catalog on the nodes that reach it")
					} else if !plainValues(s.Args...) {
						unknown(at + " " + s.Name + "s a reference or a type")
					} else if f := renders(s.Args...); f != "" {
						unknown(at + " " + s.Name + "s what " + f + " renders, and a template can declare resources")
					}
				case pp.Assign:
					if !plainValues(s.Value) {
						unknown(at + " assigns $" + s.Name + " a reference or a type")
					} else if f := renders(s.Value); f != "" {
						unknown(at + " assigns $" + s.Name + " what " + f + " renders, and a template can declare resources")
					}
				case pp.Unknown, pp.Each:
					if !s.Plain {
						unknown(at + " " + s.Why + ", in a statement that can declare, override, collect or relate resources")
					}
				case pp.Node:
					// ConvertRepo reads each node's own, which are only classes.
					if !c.inRepo {
						walk(s.Body)
					}
				case pp.If, pp.Case:
					if s.Kind == pp.Case && !plainValues(s.Value) {
						unknown(at + " has a case on a reference or a type")
					} else if f := renders(s.Value); s.Kind == pp.Case && f != "" {
						unknown(at + " has a case on what " + f + " renders, and a template can declare resources")
					}
					for _, b := range s.Branches {
						if b.Cond != nil && !plainValues(*b.Cond) || !plainValues(b.Matches...) {
							unknown(at + " has a test with a reference or a type")
						} else if f := renders(b.Matches...); f != "" || b.Cond != nil && renders(*b.Cond) != "" {
							unknown(at + " has a test on what a template renders, and a template can declare resources")
						}
						walk(b.Body)
					}
				case pp.Resource:
					unknown(at + " declares " + typeName(s.Name) + " at top scope, which convert puppet -class doesn't follow")
				case pp.Chain:
					unknown(at + " has a relationship at top scope, which convert puppet -class doesn't follow")
				default:
					unknown(at + " has a statement at top scope convert puppet -class doesn't follow")
				}
			}
		}
		walk(f.Stmts)
	}
	return nil
}

// plainValues is whether vs name no type but a data type: no reference,
// which a relationship or an override could follow.
func plainValues(vs ...pp.Value) bool {
	for _, v := range vs {
		if v.Kind == pp.Type && !pp.DataType(v.Str) || !plainValues(v.Items...) || !plainValues(v.Keys...) {
			return false
		}
		if v.Of != nil && !plainValues(*v.Of) {
			return false
		}
	}
	return true
}

// renders is the name of the first template or epp call in vs, or "":
// an ERB or EPP template can call functions, create_resources among them,
// so the main manifest's values can't render one. lookup and file can't.
func renders(vs ...pp.Value) string {
	for _, v := range vs {
		if v.Kind == pp.Call && (v.Str == "template" || v.Str == "epp") {
			return v.Str
		}
		if f := renders(v.Items...); f != "" {
			return f
		}
		if f := renders(v.Keys...); f != "" {
			return f
		}
		if v.Of != nil {
			if f := renders(*v.Of); f != "" {
				return f
			}
		}
	}
	return ""
}

// distrust leaves for review what resource defaults, in the main
// manifest or a class, may change in ways the converter doesn't apply:
// everything a defined type with defaults declares, and everything when
// Class has them.
func (c *catalog) distrust() {
	mark := func(rs []*resource, why string) {
		for _, x := range rs {
			if x.why == "" {
				x.why = why
			}
		}
	}
	for _, r := range c.resources {
		if r.afterSkip != nil && (c.seenDefaults[r.typ] || c.skippedTypes[r.typ] || c.skippedTypes["*"]) {
			mark([]*resource{r}, "may take resource defaults by dynamic scope from "+r.afterSkip.afterSkip+" which may declare "+r.afterSkip.class+" first; the converter can't say which")
		}
	}
	if by, ok := c.defaults["class"]; ok && c.unknownDefaults == "" {
		c.unknownDefaults = by + "; for Class, that can set metaparameters such as noop for every class"
	}
	for _, typ := range sortedKeys(c.defaults) {
		for _, key := range sortedInstances(c.instances) {
			if in := c.instances[key]; in.typ == typ {
				mark(c.within(in.c), "is declared by "+in.ref()+", which may be changed by "+c.defaults[typ]+"; convert puppet -class doesn't apply those yet")
			}
		}
	}
}

// typeName is a type as Puppet writes it, each part capitalized.
func typeName(typ string) string {
	ref := refOf(strings.ToLower(strings.TrimPrefix(typ, "::")), "")
	return ref[:len(ref)-2]
}

func sortedInstances(m map[string]*instance) []string {
	keys := map[string]string{}
	for k := range m {
		keys[k] = ""
	}
	return sortedKeys(keys)
}

// ref is the instance as Puppet writes a reference to it.
func (in *instance) ref() string {
	if in.secret {
		return refOf(in.typ, hidden)
	}
	return refOf(in.typ, in.title)
}

// autoload are the files Puppet looks for name in.
func (c *catalog) autoload(name string) []string {
	segs := strings.Split(name, "::")
	rel := "manifests/init.pp"
	if len(segs) > 1 {
		rel = "manifests/" + strings.Join(segs[1:], "/") + ".pp"
	}
	var out []string
	for _, m := range c.mods {
		out = append(out, m+"/"+segs[0]+"/"+rel)
	}
	return out
}

// find reads the file Puppet autoloads name from, and returns its class or
// define of that name.
func (c *catalog) find(name string, kind pp.StmtKind) (*pp.Stmt, string, error) {
	for _, p := range c.autoload(name) {
		f, ok := c.files[p]
		if !ok {
			got, err := pp.ReadFile(c.root, p)
			switch {
			case errors.Is(err, fs.ErrNotExist):
				c.files[p] = nil
				continue
			case err != nil:
				return nil, p, named(p, err)
			}
			f = &got
			c.files[p] = f
		}
		if f == nil {
			continue
		}
		for i := range f.Stmts {
			if s := &f.Stmts[i]; s.Kind == kind && s.Name == name {
				return s, p, nil
			}
		}
		if f.Stmts == nil && len(f.Refused) > 0 {
			return nil, p, nil
		}
	}
	return nil, "", nil
}

// fileWhy is why a file found for name can't be read, or "".
func (c *catalog) fileWhy(p string) string {
	if f := c.files[p]; f != nil && f.Stmts == nil && len(f.Refused) > 0 {
		r := f.Refused[0]
		return "is in " + p + ", which the reader can't read: line " + strconv.Itoa(r.Line) + " " + r.Why
	}
	return ""
}

// unknown is the first statement in ss the reader didn't take, at any
// depth, and how many resources the reader saw around it.
func unknown(ss []pp.Stmt) (*pp.Stmt, int) {
	var first *pp.Stmt
	n := 0
	var walk func([]pp.Stmt)
	walk = func(ss []pp.Stmt) {
		for i := range ss {
			s := &ss[i]
			switch s.Kind {
			case pp.Unknown:
				if first == nil {
					first = s
				}
			case pp.Resource:
				n += len(s.Bodies)
			}
			walk(s.Body)
			for _, b := range s.Branches {
				walk(b.Body)
			}
		}
	}
	walk(ss)
	return first, n
}

// declare declares class name, from container from and scope by, with
// params when declared as a resource, and contains it in from when
// contain is set.
func (c *catalog) declare(name string, params map[string]pp.Value, unsettled map[string]string, defs map[string][]string, cond []string, from *container, file string, line int, contain bool, by *scope) (*class, error) {
	name = strings.ToLower(strings.TrimPrefix(name, "::"))
	if !pp.ClassName(name) {
		c.fail(file, line, "declares the class "+strconv.Quote(name)+", which isn't a name Puppet takes for a class, so Puppet refuses the catalog")
		return &class{name: name, c: &container{}}, nil
	}
	if k := c.classes[name]; k != nil {
		if params != nil {
			c.fail(file, line, "declares class "+name+" with parameters after it's already declared, which Puppet refuses")
		}
		if contain && from != nil {
			c.edge(from.start, k.c.start)
			c.edge(k.c.end, from.end)
		}
		return k, nil
	}
	var parent *container
	if contain {
		parent = from
	}
	k := &class{name: name, c: c.newContainer(parent, "class", name), file: file, line: line}
	c.classes[name] = k
	def, p, err := c.find(name, pp.Class)
	if err != nil {
		return nil, err
	}
	if def == nil {
		if why := c.fileWhy(p); why != "" {
			c.reviewClass(k, p, 1, why, 0)
			return k, nil
		}
		if from == nil && !c.inRepo {
			return nil, errors.New("class " + name + " isn't in any module on the modulepath; Puppet looks for it in " + strings.Join(c.autoload(name), " or "))
		}
		c.fail(file, line, "declares class "+name+", which isn't in any module on the modulepath, so Puppet refuses the catalog")
		return k, nil
	}
	k.file, k.line = p, def.Line
	if u, n := unknown(def.Body); u != nil {
		c.reviewClass(k, p, u.Line, u.Why, n)
		return k, nil
	}
	if len(def.Refused) > 0 {
		_, n := unknown(def.Body)
		c.reviewClass(k, p, def.Refused[0].Line, "has a parameter the reader doesn't take: "+def.Refused[0].Why, n)
		return k, nil
	}
	var inherits *scope
	if def.Parent != "" {
		var why string
		if inherits, why, err = c.inherit(def, p, cond, from, by); err != nil || c.failed != "" {
			return k, err
		}
		if why != "" {
			_, n := unknown(def.Body)
			c.reviewClass(k, p, def.Line, why, n)
			return k, nil
		}
	}
	s := newScope(c, name, p, cond)
	s.up, s.inherits, s.afterSkip = by, inherits, c.skipped
	s.vars["title"] = pp.Value{Kind: pp.String, Str: name}
	s.vars["name"] = s.vars["title"]
	k.scope = s
	if !s.bind(def.Params, params, unsettled, defs, true, name, file, line) {
		return k, nil
	}
	return k, s.eval(def.Body, k.c, "")
}

// reviewClass leaves class k for review: nothing in it converts, and
// nothing it would declare is declared.
func (c *catalog) reviewClass(k *class, file string, line int, why string, n int) {
	k.review = why
	c.reviewing = true
	c.skipClass(k.name, "Class["+k.name+"], left for review,")
	reason := why
	if n > 0 {
		reason += "; the reader can't say what the class declares, so its " + stay(n)
	} else {
		reason += "; the reader can't say what the class declares"
	}
	c.classIssues = append(c.classIssues, convert.Issue{Task: "Class[" + k.name + "]", File: file, Line: line, Reason: reason})
}

// stay says that n resources stay for review.
func stay(n int) string {
	if n == 1 {
		return "1 resource stays for review"
	}
	return plural(n, "resource") + " stay for review"
}

func plural(n int, s string) string {
	if n == 1 {
		return "1 " + s
	}
	return strconv.Itoa(n) + " " + s + "s"
}

// scope is a class's or defined type instance's variables.
type scope struct {
	c        *catalog
	class    string // the class, or the defined type, the code is in
	vars     map[string]pp.Value
	why      map[string]string   // variables the converter can't settle, and why
	defaults map[string]bool     // class parameters set from their defaults
	defs     map[string][]string // the class defaults each variable's value read
	file     string
	cond     []string // the defaults read by the tests of the branches being evaluated
	// keyDefaults are the resource defaults it sets for key attributes, by
	// type and attribute, so far.
	keyDefaults map[string]string
	// when is the HCL for the hosts that take the branches on facts being
	// evaluated, and inWhen whether the statements being evaluated are in
	// them and no branch the converter can't settle.
	when   string
	inWhen bool
	// up is the scope that declared it, whose resource defaults reach it
	// by dynamic scope; define is whether it's a defined type's instance;
	// inherits is the scope of the class it inherits, whose variables it
	// sees.
	up       *scope
	define   bool
	inherits *scope
	rdefs    map[string]map[string]*rdefault // its resource defaults so far, by type and attribute
	rdefVer  int                             // how many times rdefs grew
	dkeys    map[string]sortedDefaults       // defaultKeys' answers, by type
	nears    map[string]nearDefaults         // near's answers, by type
	// skipFirst is skippedClass's answer for the scope after it, once
	// skipDone.
	skipFirst *scope
	skipDone  bool
	// afterSkip is c.skipped when it was declared: code left for review
	// before it, which may have declared it first.
	afterSkip string
	// lam is the running lambda's own scope, or nil outside one.
	lam *lambda
}

func newScope(c *catalog, class, file string, cond []string) *scope {
	return &scope{c: c, class: class, vars: map[string]pp.Value{}, why: map[string]string{}, defaults: map[string]bool{},
		defs: map[string][]string{}, file: file, cond: cond}
}

// reads runs settle on v and returns, besides, the class defaults it read.
func (s *scope) reads(v pp.Value) (pp.Value, string, []string) {
	mark := len(s.c.usedDefaults)
	out, why := s.settle(v)
	s.ran(v, why)
	read := append([]string(nil), s.c.usedDefaults[mark:]...)
	return out, why, read
}

// bind sets the parameters of a class or instance: given, else the
// default, else, for a class, unsettled, since Puppet would look it up in
// Hiera. defs are the class defaults each given value read. Puppet looks
// up a class's parameters in Hiera, and never a defined type's, so a
// class's defaults are marked, for the steps that read them to say so.
func (s *scope) bind(params []pp.Param, given map[string]pp.Value, unsettled map[string]string, defs map[string][]string, class bool, name, file string, line int) bool {
	known := map[string]bool{}
	for _, p := range params {
		known[p.Name] = true
		if _, ok := given[p.Name]; class && !ok && unsettled[p.Name] == "" && s.c.hiera != nil && s.hieraParam(name, p) {
			continue
		}
		switch v, ok := given[p.Name]; {
		case ok:
			s.vars[p.Name] = v
			s.defs[p.Name] = defs[p.Name]
		case unsettled[p.Name] != "":
			s.why[p.Name] = unsettled[p.Name]
		case p.Default != nil:
			s.c.whole = true
			mark := s.c.refusals
			v, why, read := s.reads(*p.Default)
			if why != "" && s.c.refusals > mark {
				// Puppet evaluates the default, read or not.
				s.c.fail(s.file, p.Line, "defaults $"+p.Name+" to a value that "+why)
				return false
			} else if why != "" {
				s.why[p.Name] = why
				continue
			}
			s.vars[p.Name] = v
			s.defs[p.Name] = read
			s.defaults[p.Name] = class
		case class:
			s.why[p.Name] = s.c.unsetWhy("is "+name+"'s parameter $"+p.Name+", which has no default", name+"::"+p.Name)
		default:
			s.c.fail(file, line, "declares "+name+" without $"+p.Name+", which has no default, so Puppet refuses the catalog")
			return false
		}
	}
	for k := range given {
		if !known[k] {
			s.c.fail(file, line, "sets "+k+" on "+name+", which has no parameter of that name, so Puppet refuses the catalog")
			return false
		}
	}
	for k := range unsettled {
		if !known[k] {
			s.c.fail(file, line, "sets "+k+" on "+name+", which has no parameter of that name, so Puppet refuses the catalog")
			return false
		}
	}
	return true
}

// eval evaluates statements in container k. branch is why they're in a
// branch the converter can't settle, or "": what's in such a branch stays
// for review.
func (s *scope) eval(ss []pp.Stmt, k *container, branch string) error {
	for i := range ss {
		if s.c.failed != "" {
			return nil
		}
		st := &ss[i]
		switch st.Kind {
		case pp.Assign:
			if s.lam != nil {
				// A lambda's variables are its own, and may hide the scope's.
				if _, ok := s.lam.vars[st.Name]; ok || s.lam.why[st.Name] != "" {
					s.c.fail(s.file, st.Line, "assigns $"+st.Name+" a second time, which Puppet refuses")
					return nil
				}
				s.c.whole = true
				mark := s.c.refusals
				if v, why, read := s.reads(st.Value); branch != "" {
					s.lam.why[st.Name] = "is set " + branch
				} else if why != "" && s.c.refusals > mark {
					s.c.fail(s.file, st.Line, "assigns $"+st.Name+" a value that "+why)
					return nil
				} else if why != "" {
					s.lam.why[st.Name] = why
				} else {
					s.lam.vars[st.Name] = v
					s.lam.defs[st.Name] = append(append([]string(nil), s.cond...), read...)
				}
				continue
			}
			if branch != "" {
				// Each branch may set it, and only one runs.
				s.why[st.Name] = "is set " + branch
				continue
			}
			if _, ok := s.vars[st.Name]; ok || s.why[st.Name] != "" {
				s.c.fail(s.file, st.Line, "assigns $"+st.Name+" a second time, which Puppet refuses")
				return nil
			}
			s.c.whole = true
			mark := s.c.refusals
			v, why, read := s.reads(st.Value)
			if why != "" && s.c.refusals > mark {
				// Puppet evaluates every assignment, read or not.
				s.c.fail(s.file, st.Line, "assigns $"+st.Name+" a value that "+why)
				return nil
			} else if why != "" {
				s.why[st.Name] = why
			} else {
				s.vars[st.Name] = v
				s.defs[st.Name] = append(append([]string(nil), s.cond...), read...)
				if hr := s.c.hostReads[v.Str]; hr != nil && v.Kind == pp.String && hr.as == "" && !s.inWhen && len(s.cond) == 0 {
					hr.as, hr.file, hr.line = st.Name, s.file, st.Line
				}
			}
		case pp.Resource:
			if _, err := s.resource(st, k, branch); err != nil {
				return err
			}
		case pp.Defaults:
			s.c.typeDefaults(st, s)
			if typ := strings.ToLower(st.Name); typ == "class" || !builtin[typ] && forge[typ] == "" {
				if _, ok := s.c.defaults[typ]; !ok {
					s.c.defaults[typ] = "the resource defaults for " + typeName(st.Name) + " at " + s.file + " line " + strconv.Itoa(st.Line)
				}
			} else {
				s.setDefaults(st, typ, branch)
			}
		case pp.Include:
			if err := s.include(st, k, branch); err != nil {
				return err
			}
		case pp.If, pp.Case:
			s.c.usedDefaults = nil
			b, why := s.branch(st)
			read := s.c.usedDefaults
			inWhen := branch != "" && s.inWhen
			if why != "" && (branch == "" || inWhen) {
				if conds, ok := s.factBranches(st); ok {
					if err := s.evalWhen(st, conds, k, why); err != nil {
						return err
					}
					continue
				}
			}
			if branch != "" && !inWhen {
				why = branch
			}
			if why != "" {
				// What's in it is in no when, as no host is sure to take it.
				outer := s.inWhen
				s.inWhen = false
				for _, br := range st.Branches {
					if err := s.eval(br.Body, k, why); err != nil {
						s.inWhen = outer
						return err
					}
				}
				s.inWhen = outer
			} else if b >= 0 {
				// What a branch declares depends on the defaults its test read.
				outer := s.cond
				s.cond = append(append([]string(nil), outer...), read...)
				err := s.eval(st.Branches[b].Body, k, branch)
				s.cond = outer
				if err != nil {
					return err
				}
			}
		case pp.Chain:
			if err := s.chain(st, k, branch); err != nil {
				return err
			}
		case pp.Each:
			if err := s.each(st, k, branch); err != nil {
				return err
			}
		}
	}
	return nil
}

// branch is the branch of an if or case Puppet takes, -1 for none, or why
// the converter can't tell; with -facts, the one every host takes.
func (s *scope) branch(st *pp.Stmt) (int, string) {
	b, why := s.branchOn(st)
	if why != "" && s.c.facts != nil && s.c.factHost == "" {
		return s.perHost(st, why)
	}
	return b, why
}

// evalWhen evaluates each branch of st that some host takes, with conds,
// the HCL for those hosts: its resources' steps get them as when, and
// anything else in it stays for review, as in a branch the converter
// can't settle, for why.
func (s *scope) evalWhen(st *pp.Stmt, conds []string, k *container, why string) error {
	outer, outerIn := s.when, s.inWhen
	defer func() { s.when, s.inWhen = outer, outerIn }()
	for i, br := range st.Branches {
		if conds[i] == "" {
			continue
		}
		s.when, s.inWhen = and(outer, conds[i]), true
		if s.when == "true" {
			s.when = ""
		}
		if err := s.eval(br.Body, k, why); err != nil {
			return err
		}
	}
	return nil
}

func (s *scope) branchOn(st *pp.Stmt) (int, string) {
	if st.Kind == pp.If {
		for i, br := range st.Branches {
			if br.Cond == nil {
				return i, ""
			}
			v, why := s.settle(*br.Cond)
			s.ran(*br.Cond, why)
			if why != "" {
				return 0, "in an " + st.Name + " on line " + strconv.Itoa(br.Line) + " whose test " + why
			}
			if truthy(v) != (st.Name == "unless") {
				return i, ""
			}
		}
		return -1, ""
	}
	subject, why := s.settle(st.Value)
	s.ran(st.Value, why)
	if why != "" {
		return 0, "in a case on line " + strconv.Itoa(st.Line) + " whose subject " + why
	}
	def := -1
	for i, br := range st.Branches {
		for _, m := range br.Matches {
			if m.Kind == pp.Default {
				def = i
				continue
			}
			ok, why := s.match(subject, m)
			if why != "" {
				return 0, "in a case on line " + strconv.Itoa(br.Line) + " whose option " + why
			}
			if ok {
				return i, ""
			}
		}
	}
	return def, ""
}

// match is whether a case option or selector case m matches v.
func (s *scope) match(v, m pp.Value) (bool, string) {
	if m.Kind == pp.Regex {
		return false, "is a regex, which the converter doesn't match yet"
	}
	mv, why := s.settle(m)
	if why != "" {
		return false, why
	}
	s.c.walked(v, mv)
	if mv.Kind == pp.Array {
		return false, "is an array, which the converter doesn't match yet"
	}
	return equal(v, mv)
}

func (s *scope) include(st *pp.Stmt, k *container, branch string) error {
	if st.Name == "fail" {
		msg := ""
		if len(st.Args) > 0 {
			if v, why := s.settle(st.Args[0]); why == "" && v.Kind == pp.String && !v.Secret {
				msg = ": " + strconv.Quote(v.Str)
			}
		}
		if branch != "" {
			// A fail() stops the whole catalog on the hosts that take its
			// branch, so the circuit can't apply the rest there either.
			s.c.fail(s.file, st.Line, "calls fail"+msg+" "+branch+", so on the hosts that take that branch Puppet refuses the whole catalog")
			return nil
		}
		s.c.fail(s.file, st.Line, "calls fail"+msg+", so Puppet refuses the catalog")
		return nil
	}
	var names []string
	cond := append([]string(nil), s.cond...)
	for _, a := range st.Args {
		v, why, read := s.reads(a)
		cond = append(cond, read...)
		if why != "" {
			s.c.classIssues = append(s.c.classIssues, convert.Issue{Task: st.Name, File: s.file, Line: st.Line, Reason: st.Name + "s a class that " + why + ", so what it declares stays for review"})
			s.c.reviewing = true
			s.c.skip("the "+st.Name+" at "+s.file+" line "+strconv.Itoa(st.Line)+", left for review,", nil)
			continue
		}
		if v.Secret {
			s.c.classIssues = append(s.c.classIssues, convert.Issue{Task: st.Name, File: s.file, Line: st.Line, Reason: st.Name + "s a class whose name holds a secret, which isn't shown, so what it declares stays for review"})
			s.c.reviewing = true
			s.c.skip("the "+st.Name+" at "+s.file+" line "+strconv.Itoa(st.Line)+", left for review,", nil)
			continue
		}
		names = append(names, classNames(v)...)
	}
	for _, n := range names {
		if branch != "" {
			s.c.classIssues = append(s.c.classIssues, convert.Issue{Task: "Class[" + n + "]", File: s.file, Line: st.Line, Reason: "is declared " + branch + ", so what it declares stays for review"})
			s.c.reviewing = true
			s.c.skipClass(n, "Class["+n+"], declared at "+s.file+" line "+strconv.Itoa(st.Line)+" and left for review,")
			continue
		}
		kc, err := s.c.declare(n, nil, nil, nil, cond, k, s.file, st.Line, st.Name == "contain", s)
		if err != nil {
			return err
		}
		if st.Name == "require" {
			s.c.rels = append(s.c.rels, rel{fromC: kc.c, toC: k, file: s.file, line: st.Line, branch: branch})
		}
	}
	return nil
}

// classNames are the classes an include's argument names.
func classNames(v pp.Value) []string {
	switch v.Kind {
	case pp.String:
		return []string{v.Str}
	case pp.Array:
		var out []string
		for _, it := range v.Items {
			out = append(out, classNames(it)...)
		}
		return out
	case pp.Type:
		if strings.EqualFold(v.Str, "class") {
			return classNames(pp.Value{Kind: pp.Array, Items: v.Items})
		}
	}
	return nil
}

// resource declares what a resource statement declares, and returns the
// references to it, for a chain.
func (s *scope) resource(st *pp.Stmt, k *container, branch string) ([]pp.Value, error) {
	typ := strings.ToLower(st.Name)
	var refs []pp.Value
	for bi := range st.Bodies {
		b := &st.Bodies[bi]
		s.c.usedDefaults = append([]string(nil), s.cond...)
		tv, why := s.settle(b.Title)
		s.ran(b.Title, why)
		titles, ok := titlesOf(tv)
		if why == "" && !ok {
			why = "isn't text or a list of text"
		}
		if why != "" {
			// What it declares is unknown, and could be what something else
			// refers to.
			if s.c.unseen++; len(s.c.resources)+len(s.c.instances)+s.c.unseen >= maxResources {
				s.c.fail(s.file, b.Line, "declares more than "+strconv.Itoa(maxResources)+" resources, more than the converter follows")
				return nil, nil
			}
			s.c.reviewing = true
			s.c.classIssues = append(s.c.classIssues, convert.Issue{Task: refOf(typ, "?"), File: s.file, Line: b.Line, Reason: "has a title that " + why + ", so the converter can't say what it declares"})
			if typ == "class" || !builtin[typ] && forge[typ] == "" {
				s.c.skip(refOf(typ, "?")+" at "+s.file+" line "+strconv.Itoa(b.Line)+", left for review,", nil)
			}
			continue
		}
		// What declares it, and so whether it's there at all, read these.
		cond := append([]string(nil), s.c.usedDefaults...)
		attrs := map[string]pp.Value{}
		unsettled := map[string]string{}
		undef := map[string]bool{} // set to undef, which no resource default replaces
		defs := map[string][]string{}
		var rels []rel
		var bwhy, secret string
		if len(b.Refused) > 0 {
			bwhy = "has an attribute the reader doesn't take: " + b.Refused[0].Why
			s.c.skipRuns(b, typeName(st.Name)+" at "+s.file+" line "+strconv.Itoa(b.Line))
		}
		for _, a := range b.Attrs {
			s.c.whole = hostAttr(typ, a.Name)
			if typ == "user" && a.Name == "password" {
				// Only whether it's set is kept, so the hash lands nowhere.
				if v, why, _ := s.reads(a.Value); why != "" || v.Kind != pp.Undef {
					attrs[a.Name] = pp.Value{Kind: pp.String}
				}
				continue
			}
			v, why, read := s.reads(a.Value)
			if why == "" && v.Secret && secret == "" {
				secret = "sets " + a.Name + " to a value that holds a secret, which isn't shown"
			}
			if ok, out, refresh := relMeta(a.Name); ok {
				if why != "" {
					bwhy = "sets " + a.Name + " to a value that " + why
					continue
				}
				r := rel{refresh: refresh, file: s.file, line: a.Line, branch: branch}
				if branch != "" && s.inWhen {
					r.branch, r.when = "", s.when
				}
				if out {
					r.to = v
				} else {
					r.from = v
				}
				rels = append(rels, r)
				continue
			}
			if why != "" {
				unsettled[a.Name] = why
				continue
			}
			defs[a.Name] = read
			if v.Kind != pp.Undef {
				attrs[a.Name] = v
			} else {
				undef[a.Name] = true
			}
		}
		if tv.Secret {
			secret = "has a title that holds a secret, which isn't shown"
		}
		var dwhy string
		var afterSkip *scope
		if builtin[typ] || forge[typ] != "" {
			var read []string
			var drels []rel
			dwhy, read, drels = s.takeDefaults(typ, attrs, b.Attrs, branch)
			rels = append(rels, drels...)
			s.c.usedDefaults = append(s.c.usedDefaults, read...)
			afterSkip = s.skippedClass()
		}
		used := s.c.usedDefaults
		for _, title := range titles {
			ref := pp.Value{Kind: pp.Type, Str: st.Name, Items: []pp.Value{{Kind: pp.String, Str: title, Secret: tv.Secret}}, Secret: tv.Secret}
			refs = append(refs, ref)
			if s.c.titles += len(title); len(s.c.resources)+len(s.c.instances) >= maxResources || s.c.titles > maxTitles {
				s.c.fail(s.file, b.Line, "declares more than "+strconv.Itoa(maxResources)+" resources, or titles longer than "+strconv.Itoa(maxTitles)+" bytes in all, more than the converter follows")
				return nil, nil
			}
			var ctr *container
			switch {
			case typ == "class" && tv.Secret:
				s.c.classIssues = append(s.c.classIssues, convert.Issue{Task: "Class[" + hidden + "]", File: s.file, Line: b.Line, Reason: "is declared with a class { } whose name holds a secret, which isn't shown, so what it declares stays for review"})
				s.c.reviewing = true
				s.c.skip("the class { } at "+s.file+" line "+strconv.Itoa(b.Line)+", left for review,", nil)
				continue
			case typ == "class":
				if branch != "" {
					s.c.classIssues = append(s.c.classIssues, convert.Issue{Task: "Class[" + title + "]", File: s.file, Line: b.Line, Reason: "is declared " + branch + ", so what it declares stays for review"})
					s.c.reviewing = true
					s.c.skipClass(title, "Class["+title+"], declared at "+s.file+" line "+strconv.Itoa(b.Line)+" and left for review,")
					continue
				}
				if bwhy == "" {
					bwhy = metaparam(attrs, unsettled)
				}
				if bwhy != "" {
					s.c.classIssues = append(s.c.classIssues, convert.Issue{Task: "Class[" + title + "]", File: s.file, Line: b.Line, Reason: "is declared with a class { } that " + bwhy + ", so what it declares stays for review"})
					s.c.reviewing = true
					s.c.skipClass(title, "Class["+title+"], declared at "+s.file+" line "+strconv.Itoa(b.Line)+" and left for review,")
					continue
				}
				kc, err := s.c.declare(title, attrs, unsettled, defs, cond, k, s.file, b.Line, false, s)
				if err != nil {
					return nil, err
				}
				ctr = kc.c
			case !builtin[typ] && forge[typ] == "":
				def, p, err := s.c.find(typ, pp.Define)
				if err != nil {
					return nil, err
				}
				if def != nil {
					shown := title
					if tv.Secret {
						shown = hidden
					}
					in := &instance{typ: typ, title: title, secret: tv.Secret, def: def, defFile: p, params: attrs, unsettled: unsettled, defs: defs, cond: cond, scope: s, parent: k, file: s.file, line: b.Line}
					in.c = s.c.newContainer(k, typ, shown)
					if bwhy == "" {
						bwhy = metaparam(attrs, unsettled)
					}
					switch {
					case branch != "":
						in.review = "is declared " + branch
					case bwhy != "":
						in.review = bwhy
					}
					if s.c.instances == nil {
						s.c.instances = map[string]*instance{}
					}
					key := refKey(typ, title)
					if s.c.instances[key] != nil && branch == "" {
						s.c.fail(s.file, b.Line, "declares "+refOf(typ, shown)+" a second time, which Puppet refuses")
						return nil, nil
					}
					if !s.c.instanceNamed(in, branch) {
						return nil, nil
					}
					s.c.instances[key] = in
					s.c.pending = append(s.c.pending, in)
					ctr = in.c
					break
				}
				r := s.c.add(typ, title, tv.Secret, s.file, b.Line, attrs, k, branch)
				if r == nil {
					return nil, nil
				}
				switch why := s.c.fileWhy(p); {
				case r.why != "":
				case secret != "":
					r.why = secret
				case why != "":
					r.why = "is a " + typ + ", which " + why
				default:
					r.why = "is a " + typ + ", which is neither one of Puppet's own types nor a defined type in a module on the modulepath; custom types in lib/puppet/type stay for review"
				}
				continue
			default:
				r := s.c.add(typ, title, tv.Secret, s.file, b.Line, attrs, k, branch)
				if r == nil || !s.unique(r, unsettled, undef) {
					return nil, nil
				}
				r.afterSkip = afterSkip
				if branch != "" && s.inWhen {
					r.why, r.when = "", s.when
				}
				switch {
				case r.why != "":
				case secret != "":
					r.why = secret
				case bwhy != "":
					r.why = bwhy
				case dwhy != "":
					r.why = dwhy
				case len(unsettled) > 0:
					for _, n := range sortedKeys(unsettled) {
						r.why = "sets " + n + " to a value that " + unsettled[n]
						break
					}
				}
				seen := map[string]bool{}
				for _, u := range used {
					if gap := s.c.hieraGap(); !seen[u] && gap != "" {
						seen[u] = true
						r.notes = append(r.notes, "takes $"+u+" from the class's default; Puppet looks it up in Hiera first, and "+gap)
					}
				}
				for _, rr := range rels {
					rr.src = r
					if rr.to.Kind != 0 {
						rr.from = ref
					} else {
						rr.to = ref
					}
					s.c.rels = append(s.c.rels, rr)
				}
				continue
			}
			for _, rr := range rels {
				if rr.to.Kind != 0 {
					rr.fromC = ctr
				} else {
					rr.toC = ctr
				}
				s.c.rels = append(s.c.rels, rr)
			}
		}
	}
	return refs, nil
}

// hidden stands in for a title that holds a secret, wherever one is shown.
const hidden = "(a title that holds a secret)"

// metaparams are Puppet's metaparameters other than the relationship
// ones, which a class or defined type takes besides its parameters.
var metaparams = map[string]bool{"alias": true, "audit": true, "loglevel": true, "noop": true, "schedule": true, "stage": true, "tag": true}

// metaparam says why a class or defined type declared with one of them
// stays for review, or "".
func metaparam(attrs map[string]pp.Value, unsettled map[string]string) string {
	for k := range attrs {
		if metaparams[k] {
			return "sets the metaparameter " + k + ", which the converter doesn't convert"
		}
	}
	for k := range unsettled {
		if metaparams[k] {
			return "sets the metaparameter " + k + ", which the converter doesn't convert"
		}
	}
	return ""
}

func sortedKeys(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// titlesOf is a title, or an array of them, as text.
func titlesOf(v pp.Value) ([]string, bool) {
	switch v.Kind {
	case pp.String:
		return []string{v.Str}, true
	case pp.Int:
		return []string{strconv.FormatInt(v.Int, 10)}, true
	case pp.Array:
		var out []string
		for _, it := range v.Items {
			t, ok := titlesOf(it)
			if !ok || it.Kind == pp.Array {
				return nil, false
			}
			out = append(out, t...)
		}
		return out, true
	}
	return nil, false
}

// add adds a resource of a type that isn't a defined type to the catalog.
func (c *catalog) add(typ, title string, secret bool, file string, line int, attrs map[string]pp.Value, k *container, branch string) *resource {
	key := refKey(typ, title)
	r := &resource{typ: typ, title: title, file: file, line: line, attrs: attrs, secret: secret, inBranch: branch != ""}
	// By title alone: unique checks the name, path or command it's known by.
	if old := c.titled[key]; old != nil && branch == "" && !old.inBranch {
		c.fail(file, line, "declares "+r.ref()+" a second time, which Puppet refuses; the first is at "+old.file+" line "+strconv.Itoa(old.line))
		return nil
	}
	if branch != "" {
		r.why = "is " + branch
	}
	r.node = c.newNode(r)
	r.prio = len(c.resources)
	c.resources = append(c.resources, r)
	// A title takes the entry from another's name, as Puppet finds a
	// resource by its title first; a name never takes one from a title.
	if old := c.index[key]; old == nil || old.title != title {
		c.index[key] = r
	}
	if c.titled[key] == nil {
		c.titled[key] = r
	}
	if n, ok := attrs[namevar(typ)]; ok && n.Kind == pp.String && namevar(typ) != "" {
		if ak := refKey(typ, n.Str); c.index[ak] == nil {
			c.index[ak] = r
		}
	}
	if k != nil {
		c.edge(k.start, r.node)
		c.edge(r.node, k.end)
	}
	return r
}

// namevar is the attribute Puppet also finds a resource of typ by, or
// "" for none. An exec isn't found by its command, as alias.openvox.json
// records: Puppet refuses a reference to one by its command, and finds
// an exec titled with another's command by that title alone.
func namevar(typ string) string {
	switch typ {
	case "file", "tidy", "vcsrepo":
		return "path"
	case "exec":
		return ""
	}
	return "name"
}

func (c *catalog) evalDefine(in *instance) error {
	def := in.def
	if in.review == "" {
		if u, _ := unknown(def.Body); u != nil {
			in.review = "is a " + in.typ + ", whose definition in " + in.defFile + " line " + strconv.Itoa(u.Line) + " " + u.Why
		} else if len(def.Refused) > 0 {
			in.review = "is a " + in.typ + ", whose definition has a parameter the reader doesn't take: " + def.Refused[0].Why
		}
	}
	if in.review != "" {
		_, n := unknown(def.Body)
		c.reviewing = true
		c.skip(in.ref()+", left for review,", []pp.Stmt{})
		c.skipStmt(def)
		reason := in.review + "; the converter can't say what it declares"
		if n > 0 {
			reason += ", so its " + stay(n)
		}
		shown := in.title
		if in.secret {
			shown = hidden
		}
		c.classIssues = append(c.classIssues, convert.Issue{Task: refOf(in.typ, shown), File: in.file, Line: in.line, Reason: reason})
		return nil
	}
	s := newScope(c, in.typ, in.defFile, in.cond)
	s.up, s.define = in.scope, true
	s.vars["title"] = pp.Value{Kind: pp.String, Str: in.title, Secret: in.secret}
	s.vars["name"] = s.vars["title"]
	params := in.params
	if n, ok := params["name"]; ok {
		s.vars["name"] = n
		params = map[string]pp.Value{}
		for k, v := range in.params {
			if k != "name" {
				params[k] = v
			}
		}
	}
	if !s.bind(def.Params, params, in.unsettled, in.defs, false, in.typ, in.file, in.line) {
		return nil
	}
	return s.eval(def.Body, in.c, "")
}

func (s *scope) chain(st *pp.Stmt, k *container, branch string) error {
	var sides [][]pp.Value
	for i := range st.Body {
		o := &st.Body[i]
		if o.Kind == pp.Resource {
			refs, err := s.resource(o, k, branch)
			if err != nil {
				return err
			}
			sides = append(sides, refs)
			continue
		}
		v, why := s.settle(o.Value)
		if why != "" {
			s.c.fail(s.file, o.Line, "chains a reference that "+why)
			return nil
		}
		sides = append(sides, []pp.Value{v})
	}
	if s.c.failed != "" {
		return nil
	}
	for i, a := range st.Arrows {
		from, to := sides[i], sides[i+1]
		if a == "<-" || a == "<~" {
			from, to = to, from
		}
		// A relationship between arrays is one between every pair, which
		// relate expands; it's kept whole here.
		f, t := pp.Value{Kind: pp.Array, Items: from}, pp.Value{Kind: pp.Array, Items: to}
		r := rel{from: f, to: t, refresh: a == "~>" || a == "<~", file: s.file, line: st.Line, branch: branch}
		if branch != "" && s.inWhen {
			r.branch, r.when = "", s.when
		}
		s.c.rels = append(s.c.rels, r)
	}
	return nil
}

// ends are the start and end nodes of what a reference names, in pairs,
// and the resources a refresh of it reaches.
func (c *catalog) ends(v pp.Value) ([]int, []*resource, string) {
	var out []int
	var reach []*resource
	switch v.Kind {
	case pp.Array:
		for _, it := range v.Items {
			o, r, why := c.ends(it)
			if why != "" {
				return nil, nil, why
			}
			out, reach = append(out, o...), append(reach, r...)
		}
		return out, reach, ""
	case pp.Type:
	default:
		return nil, nil, "isn't a reference to a resource"
	}
	typ := strings.ToLower(strings.TrimPrefix(v.Str, "::"))
	for _, t := range v.Items {
		if t.Kind == pp.Array {
			o, r, why := c.ends(pp.Value{Kind: pp.Type, Str: v.Str, Items: t.Items})
			if why != "" {
				return nil, nil, why
			}
			out, reach = append(out, o...), append(reach, r...)
			continue
		}
		if t.Kind != pp.String {
			return nil, nil, "isn't a reference to a resource"
		}
		title := t.Str
		var k *container
		switch {
		case typ == "class":
			if kc := c.classes[strings.ToLower(strings.TrimPrefix(title, "::"))]; kc != nil {
				k = kc.c
			}
		case c.instances[refKey(typ, title)] != nil:
			k = c.instances[refKey(typ, title)].c
		default:
			if r := c.index[refKey(typ, title)]; r != nil {
				out = append(out, r.node, r.node)
				reach = append(reach, r)
				continue
			}
		}
		if k == nil {
			if t.Secret || v.Secret {
				title = hidden
			}
			if !t.Secret && !v.Secret && c.mayFind(typ, t.Str) {
				return nil, nil, "names " + refOf(v.Str, title) + ", which the converter doesn't find, though Puppet may, " + mayFind
			}
			return nil, nil, "names " + refOf(v.Str, title) + ", which isn't in the catalog"
		}
		out = append(out, k.start, k.end)
		reach = append(reach, c.within(k)...)
	}
	return out, reach, ""
}

// within are the resources container k reaches. relate asks once the
// catalog is complete, so the answer is kept.
func (c *catalog) within(k *container) []*resource {
	if k.reached {
		return k.reach
	}
	k.reached = true
	var out []*resource
	seen := make([]bool, len(c.nodes))
	var walk func(int)
	walk = func(n int) {
		if seen[n] {
			return
		}
		seen[n] = true
		if r := c.nodes[n].res; r != nil {
			out = append(out, r)
			return
		}
		// A relationship leaves a container from its end, so the walk
		// stops at every end, its own and those of the ones it contains.
		if c.nodes[n].end {
			return
		}
		for _, o := range c.nodes[n].out {
			walk(o)
		}
	}
	walk(k.start)
	k.reach = out
	return out
}

// relate adds the relationships and autorequires to the graph.
func (c *catalog) relate() {
	for i := range c.rels {
		if c.failed != "" {
			return
		}
		r := &c.rels[i]
		if r.branch != "" {
			c.inBranch(r)
			continue
		}
		if why := c.whenApart(r); why != "" {
			c.reviewRel(r, why)
			continue
		}
		var from, to []int
		var reach, by []*resource
		var why string
		if r.fromC != nil {
			from, by = []int{r.fromC.start, r.fromC.end}, c.within(r.fromC)
		} else if from, by, why = c.ends(r.from); why != "" {
			c.badRef(r, why)
			continue
		}
		if r.toC != nil {
			to = []int{r.toC.start, r.toC.end}
			reach = c.within(r.toC)
		} else if to, reach, why = c.ends(r.to); why != "" {
			c.badRef(r, why)
			continue
		}
		for f := 1; f < len(from) && c.failed == ""; f += 2 {
			for t := 0; t < len(to) && c.failed == ""; t += 2 {
				c.edge(from[f], to[t])
			}
		}
		if r.refresh {
			at := "a relationship at " + r.file + " line " + strconv.Itoa(r.line)
			for _, x := range reach {
				if x.refreshed == "" {
					x.refreshed = at
				}
				x.notifiers = append(x.notifiers, by...)
			}
			for _, n := range by {
				n.notifies = n.notifies || len(reach) > 0
			}
		}
	}
	c.autorequire()
}

// inBranch leaves both ends of a relationship in a branch the converter
// can't settle for review: Puppet orders them only on the hosts that take
// the branch.
func (c *catalog) inBranch(r *rel) {
	why := "is in a relationship at " + r.file + " line " + strconv.Itoa(r.line) + " " + r.branch
	for _, side := range []pp.Value{r.from, r.to} {
		if side.Kind == 0 {
			continue
		}
		_, reach, _ := c.ends(side)
		for _, x := range reach {
			if x.why == "" {
				x.why = why
			}
		}
	}
	for _, k := range []*container{r.fromC, r.toC} {
		if k != nil {
			for _, x := range c.within(k) {
				if x.why == "" {
					x.why = why
				}
			}
		}
	}
}

// badRef handles a relationship with something not in the catalog, which
// Puppet refuses the catalog for, unless a class left for review could
// have declared it.
func (c *catalog) badRef(r *rel, why string) {
	if strings.Contains(why, mayFind) {
		// Puppet may find it, so the catalog stands and what it names
		// stays for review.
		if r.src != nil && r.src.why == "" {
			r.src.why = "has a relationship that " + why
		}
		if r.src == nil {
			c.reviewRel(r, "is in a relationship at "+r.file+" line "+strconv.Itoa(r.line)+" that "+why)
		}
		return
	}
	if !c.reviewing {
		c.fail(r.file, r.line, "has a relationship that "+why+", so Puppet refuses the catalog")
		return
	}
	if r.src != nil && r.src.why == "" {
		r.src.why = "has a relationship that " + why + ", which a class left for review may declare"
	}
	if r.src == nil {
		c.reviewRel(r, "is in a relationship at "+r.file+" line "+strconv.Itoa(r.line)+" that "+why+", which a class left for review may declare")
	}
}

// reviewRel leaves what a chain names on either side that is in the
// catalog for review, as a chain names no resource of its own.
func (c *catalog) reviewRel(r *rel, at string) {
	var reach []*resource
	for _, side := range []pp.Value{r.from, r.to} {
		reach = append(reach, c.found(side)...)
	}
	for _, k := range []*container{r.fromC, r.toC} {
		if k != nil {
			reach = append(reach, c.within(k)...)
		}
	}
	for _, x := range reach {
		if x.why == "" {
			x.why = at
		}
	}
}

// mayFind ends the reason for a reference Puppet may find where the
// converter doesn't.
const mayFind = "by an alias, another spelling of a file's path, or a defined type's name"

// mayFind is whether Puppet may find typ[title], which the converter
// doesn't: a file whose path is title spelled another way, a resource of
// typ with an alias, or an instance of typ with a name parameter.
func (c *catalog) mayFind(typ, title string) bool {
	for _, r := range c.resources {
		switch {
		case r.typ != typ:
		case r.attrs["alias"].Kind != 0:
			return true
		case typ == "file":
			p := r.title
			if v, ok := r.attrs["path"]; ok && v.Kind == pp.String {
				p = v.Str
			}
			if cleanPath(p) == cleanPath(title) {
				return true
			}
		}
	}
	for _, in := range c.instances {
		if in.typ == typ && in.params["name"].Kind != 0 {
			return true
		}
	}
	return false
}

// found are the resources the references in v reach that are in the
// catalog, leaving out those that aren't.
func (c *catalog) found(v pp.Value) []*resource {
	if v.Kind == pp.Array {
		var out []*resource
		for _, it := range v.Items {
			out = append(out, c.found(it)...)
		}
		return out
	}
	if _, reach, why := c.ends(v); why == "" {
		return reach
	}
	return nil
}

// autorequire adds the relationships Puppet adds by itself, where it
// manages both ends: a file on its parent directories, owner and group;
// a user on its groups; an exec on its cwd, user, group and command's
// file; and a package on its source.
func (c *catalog) autorequire() {
	str := func(r *resource, k string) string {
		if v, ok := r.attrs[k]; ok && v.Kind == pp.String {
			return v.Str
		}
		return ""
	}
	find := func(typ, title string) *resource {
		if title == "" {
			return nil
		}
		return c.index[refKey(typ, title)]
	}
	file := func(p string) *resource {
		if p != "/" {
			p = strings.TrimRight(p, "/")
		}
		return find("file", p)
	}
	for _, r := range c.resources {
		var need []*resource
		switch r.typ {
		case "file":
			p := str(r, "path")
			if p == "" {
				p = r.title
			}
			for d := path.Dir(strings.TrimRight(p, "/")); strings.HasPrefix(p, "/") && d != "."; d = path.Dir(d) {
				need = append(need, file(d))
				if d == "/" {
					break
				}
			}
			need = append(need, find("user", str(r, "owner")), find("group", str(r, "group")))
		case "user":
			need = append(need, find("group", str(r, "gid")))
			if g, ok := r.attrs["groups"]; ok {
				for _, n := range classNames(g) {
					need = append(need, find("group", n))
				}
			}
		case "exec":
			cmd, _, _ := strings.Cut(str(r, "command"), " ")
			if cmd == "" {
				cmd, _, _ = strings.Cut(r.title, " ")
			}
			need = append(need, file(str(r, "cwd")), find("user", str(r, "user")), find("group", str(r, "group")))
			if strings.HasPrefix(cmd, "/") {
				need = append(need, file(cmd))
			}
		case "package":
			if s := str(r, "source"); strings.HasPrefix(s, "/") {
				need = append(need, file(s))
			}
		}
		for _, n := range need {
			if n != nil && n != r {
				c.edge(n.node, r.node)
			}
		}
	}
}

// sort orders the catalog as Puppet applies it: of the resources whose
// dependencies are done, the one added to the catalog first, as
// order.openvox.json records.
func (c *catalog) sort() {
	in := make([]int, len(c.nodes))
	for i := range c.nodes {
		in[i] = c.nodes[i].in
	}
	var h []int
	for i := range c.nodes {
		if in[i] == 0 {
			h = c.push(h, i)
		}
	}
	done := 0
	for len(h) > 0 {
		var n int
		n, h = c.pop(h)
		done++
		if r := c.nodes[n].res; r != nil {
			c.sorted = append(c.sorted, r)
		}
		for _, o := range c.nodes[n].out {
			if in[o]--; in[o] == 0 {
				h = c.push(h, o)
			}
		}
	}
	if done < len(c.nodes) {
		text, first := c.cycle(in)
		c.sorted = nil
		file, line := "", 0
		if first != nil {
			file, line = first.file, first.line
		}
		c.fail(file, line, "is in a dependency cycle, "+text+", so Puppet refuses the catalog")
	}
}

// cycle finds a cycle among the nodes left with dependencies and names
// it as Puppet does, as order.openvox.json records: the shortest one
// through the first resource declared that's on one, each class or
// defined type it passes through named as it goes in and as it comes out.
func (c *catalog) cycle(in []int) (string, *resource) {
	var cands []int
	for i, n := range c.nodes {
		if in[i] > 0 && n.res != nil {
			cands = append(cands, i)
		}
	}
	sortBy(cands, func(a, b int) bool { return c.nodes[a].prio < c.nodes[b].prio })
	var path []int
	for i, n := range cands {
		if path = c.loop(n, in); path != nil || i >= 64 {
			break
		}
	}
	// With no resource on one, the class or instance declared first.
	for i, tried := 0, 0; path == nil && i < len(c.nodes) && tried < 64; i++ {
		if in[i] > 0 && c.nodes[i].res == nil {
			tried++
			path = c.loop(i, in)
		}
	}
	if path == nil {
		// Walk back along dependencies still undone to a node on a cycle:
		// every node left has one, so the walk must come round.
		back := make([]int, len(c.nodes))
		n := -1
		for i, nd := range c.nodes {
			for _, o := range nd.out {
				if in[i] > 0 && in[o] > 0 {
					back[o] = i
					n = o
				}
			}
		}
		seen := make([]bool, len(c.nodes))
		for ; !seen[n]; n = back[n] {
			seen[n] = true
		}
		path = c.loop(n, in)
	}
	var names []string
	var first *resource
	for _, n := range append(path, path[0]) {
		if r := c.nodes[n].res; r != nil {
			if first == nil {
				first = r
			}
			names = append(names, r.ref())
			continue
		}
		names = append(names, containerRef(c.nodes[n].typ, c.nodes[n].title))
	}
	return strings.Join(names, " => "), first
}

// loop is the shortest path from n back to n through the nodes left with
// dependencies, or nil.
func (c *catalog) loop(n int, in []int) []int {
	from := make([]int, len(c.nodes))
	for i := range from {
		from[i] = -1
	}
	queue := []int{n}
	for len(queue) > 0 {
		at := queue[0]
		queue = queue[1:]
		for _, o := range c.nodes[at].out {
			if in[o] == 0 {
				continue
			}
			if o == n {
				path := []int{at}
				for p := at; p != n; {
					p = from[p]
					path = append(path, p)
				}
				for i, j := 0, len(path)-1; i < j; i, j = i+1, j-1 {
					path[i], path[j] = path[j], path[i]
				}
				return path
			}
			if from[o] < 0 {
				from[o] = at
				queue = append(queue, o)
			}
		}
	}
	return nil
}

func sortBy(s []int, less func(a, b int) bool) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && less(s[j], s[j-1]); j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// containerRef is a class or defined type's instance as Puppet names it
// in a cycle: a class by its name with each part capitalized.
func containerRef(typ, title string) string {
	if typ == "class" {
		segs := strings.Split(title, "::")
		for i, s := range segs {
			if s != "" {
				segs[i] = strings.ToUpper(s[:1]) + s[1:]
			}
		}
		title = strings.Join(segs, "::")
	}
	return refOf(typ, title)
}

// ref is the resource as Puppet writes a reference to it.
func (r *resource) ref() string {
	if r.secret {
		return refOf(r.typ, hidden)
	}
	return refOf(r.typ, r.title)
}

func refOf(typ, title string) string {
	// An exec's title is its command unless it sets one, so one that may
	// hold a secret is never shown, wherever a reason names it.
	if strings.EqualFold(typ, "exec") && secretTitle(title) {
		title = hidden
	}
	segs := strings.Split(typ, "::")
	for i, s := range segs {
		segs[i] = strings.ToUpper(s[:1]) + s[1:]
	}
	return strings.Join(segs, "::") + "[" + title + "]"
}

// before is whether node a goes before node b among the ready ones: the
// one added to the catalog first, and containers' nodes, which apply
// nothing, at once.
func (c *catalog) before(a, b int) bool {
	if pa, pb := c.nodes[a].prio, c.nodes[b].prio; pa != pb {
		return pa < pb
	}
	return a < b
}

// push and pop keep h a binary heap of ready nodes, by before.
func (c *catalog) push(h []int, n int) []int {
	h = append(h, n)
	for i := len(h) - 1; i > 0; {
		p := (i - 1) / 2
		if !c.before(h[i], h[p]) {
			break
		}
		h[i], h[p] = h[p], h[i]
		i = p
	}
	return h
}

func (c *catalog) pop(h []int) (int, []int) {
	n := h[0]
	last := len(h) - 1
	h[0] = h[last]
	h = h[:last]
	for i := 0; ; {
		m, l, r := i, 2*i+1, 2*i+2
		if l < len(h) && c.before(h[l], h[m]) {
			m = l
		}
		if r < len(h) && c.before(h[r], h[m]) {
			m = r
		}
		if m == i {
			return n, h
		}
		h[i], h[m] = h[m], h[i]
		i = m
	}
}

// write writes the circuit for class name.
func (c *catalog) write(name string) {
	f := hclwrite.NewEmptyFile()
	body := f.Body()
	convert.Comment(body, "Converted from the Puppet class "+name+" by conn3x convert puppet.")
	convert.Comment(body, "Search for TODO(convert) to find what still needs a person.")
	body.AppendNewline()
	slug := convert.Slug(name)
	vars := []string{
		slug + "_hosts", "map(string)", "Hosts to apply the Puppet class " + name + " to, as name = address.",
		"ssh_user", "string", "User Conn3x logs in as.",
		"ssh_private_key_file", "string", "Private key Conn3x logs in with.",
	}
	for i := 0; i < len(vars); i += 3 {
		b := body.AppendNewBlock("variable", []string{vars[i]}).Body()
		b.SetAttributeRaw("type", ident(vars[i+1]))
		b.SetAttributeValue("description", cty.StringVal(vars[i+2]))
		body.AppendNewline()
	}
	if c.circuit(body, slug, "Class["+name+"]", varLogin(ident("var."+slug+"_hosts"))) {
		hostBlocks(body, c.hostUsed, c.factsWhy(), varLogin(ident("var."+slug+"_hosts")))
		c.res.NotesOnce = true
	}
	c.res.HCL = hclwrite.Format(f.Bytes())
}

// sshLogin is how a circuit logs in to its hosts: each attribute of its ssh
// block, in order, and the hosts.
type sshLogin struct {
	hosts hclwrite.Tokens
	ssh   []loginAttr
}

type loginAttr struct {
	k string
	v hclwrite.Tokens
}

// varLogin logs in to hosts with the ssh_user and ssh_private_key_file
// variables.
func varLogin(hosts hclwrite.Tokens) sshLogin {
	return sshLogin{hosts: hosts, ssh: []loginAttr{{"user", ident("var.ssh_user")}, {"private_key_file", ident("var.ssh_private_key_file")}}}
}

// circuit writes the circuit named slug into body, and says whether it
// has steps, as task when the catalog is refused.
func (c *catalog) circuit(body *hclwrite.Body, slug, task string, lg sshLogin) bool {
	cb := body.AppendNewBlock("circuit", []string{slug}).Body()
	cb.SetAttributeRaw("hosts", lg.hosts)
	cb.AppendNewline()
	ssh := cb.AppendNewBlock("ssh", nil).Body()
	for _, a := range lg.ssh {
		ssh.SetAttributeRaw(a.k, a.v)
	}
	// The Puppet agent runs as root.
	ssh.SetAttributeValue("become", cty.True)
	cb.AppendNewline()
	convert.Comment(cb, FailNote)
	for _, n := range c.res.Notes {
		cb.AppendNewline()
		convert.Comment(cb, "TODO(convert): "+n.Task+" ("+n.File+") "+n.Reason+".")
	}
	if c.failed != "" {
		c.res.Review = append(c.res.Review, convert.Issue{Task: task, File: c.failFile, Line: c.failLine, Reason: c.failed})
		cb.AppendNewline()
		at := ""
		if c.failFile != "" {
			at = " (" + c.failFile + " line " + strconv.Itoa(c.failLine) + ")"
		}
		convert.Comment(cb, "TODO(convert): The catalog"+at+" "+c.failed+".")
		return false
	}
	for _, is := range c.classIssues {
		c.res.Review = append(c.res.Review, is)
		cb.AppendNewline()
		convert.Comment(cb, "TODO(convert): "+is.Task+" ("+is.File+" line "+strconv.Itoa(is.Line)+") "+is.Reason+".")
	}
	items := c.wire()
	for i, r := range c.sorted {
		it := items[i]
		if it.why != "" {
			cb.AppendNewline()
			c.res.Review = append(c.res.Review, convert.Issue{Task: r.ref(), File: r.file, Line: r.line, Reason: it.why})
			convert.Comment(cb, "TODO(convert): Resource "+r.ref()+" ("+r.file+" line "+strconv.Itoa(r.line)+") "+it.why+".")
			continue
		}
		c.res.Converted++
		if it.block != "" || r.handler == nil {
			cb.AppendNewline()
			c.heading(cb, r)
		}
		if it.block != "" {
			sb := cb.AppendNewBlock("step", []string{it.label}).Body()
			c.module(sb, r, it.block, it.attrs)
			if it.notify != nil {
				sb.SetAttributeRaw("notify", ident("["+strings.Join(it.notify, ", ")+"]"))
			}
		}
		if it.flush != "" {
			cb.AppendNewline()
			at := "Puppet refreshes " + convert.And(it.flushed) + " here."
			if it.late != nil {
				at += " The flush also runs the handler of " + convert.And(it.late) + ", which Puppet refreshed earlier."
			}
			convert.Comment(cb, at)
			cb.AppendNewBlock("flush", []string{it.flush})
		}
	}
	for i, r := range c.sorted {
		if it := items[i]; it.why == "" && r.handler != nil {
			cb.AppendNewline()
			if it.block == "" {
				c.heading(cb, r)
			}
			c.module(cb.AppendNewBlock("handler", []string{it.label}).Body(), r, r.handler.block, r.handler.attrs)
		}
	}
	return true
}

func ident(s string) hclwrite.Tokens {
	return hclwrite.Tokens{{Type: hclsyntax.TokenIdent, Bytes: []byte(s)}}
}

type attr struct {
	k   string
	v   cty.Value
	raw string // an expression written as it is, in place of v
}

// step is the step a resource becomes, or why it stays for review.
func (c *catalog) step(r *resource) (string, []attr, string) {
	if r.why != "" {
		return "", nil, r.why
	}
	if c.unknownDefaults != "" {
		return "", nil, "may be changed by what the converter can't follow: " + c.unknownDefaults
	}
	if by, ok := c.defaults[r.typ]; ok {
		return "", nil, "may be changed by " + by + "; convert puppet -class doesn't apply those yet"
	}
	switch r.typ {
	case "package":
		return c.pkg(r)
	case "service":
		return c.svc(r)
	case "file":
		return c.file(r)
	case "exec":
		return c.exec(r)
	case "cron":
		return c.cron(r)
	case "host":
		return c.host(r)
	case "yumrepo":
		return c.yumrepo(r)
	case "apt::source":
		return c.aptSource(r)
	case "vcsrepo":
		return c.vcsrepo(r)
	case "user":
		return c.user(r)
	case "group":
		return c.group(r)
	}
	return "", nil, "is a " + r.typ + ", which convert puppet doesn't convert yet"
}

// other is the first attribute of r not in take, for the reason r stays
// for review.
func other(r *resource, take ...string) string {
	var names []string
	for k := range r.attrs {
		known := false
		for _, t := range take {
			known = known || k == t
		}
		if !known {
			names = append(names, k)
		}
	}
	if len(names) == 0 {
		return ""
	}
	m := map[string]string{}
	for _, n := range names {
		m[n] = ""
	}
	return "sets " + sortedKeys(m)[0] + ", which the converter doesn't convert"
}

// text is an attribute's value as text, if it's text.
func text(r *resource, k string) (string, bool, string) {
	v, ok := r.attrs[k]
	if !ok {
		return "", false, ""
	}
	switch v.Kind {
	case pp.String:
		return v.Str, true, ""
	case pp.Bool:
		return strconv.FormatBool(v.Bool), true, ""
	}
	return "", false, "sets " + k + " to something other than text"
}

func (c *catalog) pkg(r *resource) (string, []attr, string) {
	if why := other(r, "ensure", "name"); why != "" {
		return "", nil, why
	}
	name := r.title
	if n, ok, why := text(r, "name"); why != "" {
		return "", nil, why
	} else if ok {
		name = n
	}
	attrs := []attr{{k: "name", v: cty.StringVal(name)}}
	ensure, ok, why := text(r, "ensure")
	if why != "" {
		return "", nil, why
	}
	switch {
	case !ok, ensure == "present", ensure == "installed":
	case ensure == "latest":
		attrs = append(attrs, attr{k: "state", v: cty.StringVal("latest")})
	case ensure == "absent":
		attrs = append(attrs, attr{k: "state", v: cty.StringVal("absent")})
	case ensure == "purged", ensure == "held", ensure == "disabled", ensure == "true", ensure == "false":
		return "", nil, "has ensure => " + ensure + ", which the converter doesn't convert"
	default:
		attrs = append(attrs, attr{k: "version", v: cty.StringVal(ensure)})
	}
	return "package", attrs, ""
}

func (c *catalog) svc(r *resource) (string, []attr, string) {
	take := []string{"ensure", "enable", "name"}
	if r.refreshed != "" {
		take = append(take, "hasrestart", "restart")
	}
	if why := other(r, take...); why != "" {
		return "", nil, why
	}
	name := r.title
	if n, ok, why := text(r, "name"); why != "" {
		return "", nil, why
	} else if ok {
		name = n
	}
	attrs := []attr{{k: "name", v: cty.StringVal(name)}}
	ensure, hasEnsure, why := text(r, "ensure")
	if why != "" {
		return "", nil, why
	}
	enable, hasEnable, why := text(r, "enable")
	if why != "" {
		return "", nil, why
	}
	if !hasEnsure && !hasEnable && r.refreshed == "" {
		return "", nil, "sets neither ensure nor enable, and nothing refreshes it, so it leaves a step nothing to do"
	}
	if hasEnsure {
		switch ensure {
		case "running", "true":
			attrs = append(attrs, attr{k: "state", v: cty.StringVal("started")})
		case "stopped", "false":
			attrs = append(attrs, attr{k: "state", v: cty.StringVal("stopped")})
		default:
			return "", nil, "has ensure => " + ensure + ", which the converter doesn't convert"
		}
	}
	if hasEnable {
		switch enable {
		case "true", "false":
			attrs = append(attrs, attr{k: "enabled", v: cty.BoolVal(enable == "true")})
		case "mask":
			if ensure == "running" || ensure == "true" {
				return "", nil, "has enable => mask with ensure => " + ensure + ", which a masked unit can't be"
			}
			attrs = append(attrs, attr{k: "masked", v: cty.True})
		default:
			return "", nil, "has enable => " + enable + ", which the converter doesn't convert"
		}
	}
	if r.refreshed != "" {
		if why := svcHandler(r, name, ensure, hasEnsure); why != "" {
			return "", nil, why
		}
		if !hasEnsure && !hasEnable {
			if r.handler == nil {
				return "", nil, "sets neither ensure nor enable, and what refreshes it holds no resource, so it leaves a step nothing to do"
			}
			return "", nil, ""
		}
	}
	return "service", attrs, ""
}
