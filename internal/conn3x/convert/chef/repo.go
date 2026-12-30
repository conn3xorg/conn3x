// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package chef

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"
	"gopkg.in/yaml.v3"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"github.com/opentofu/opentofu/internal/conn3x/convert/chef/ruby"
)

// What Cinc 19.4.46 did with the chef-repo in testdata, its roles/,
// environments/ and nodes/, in testdata/repo.cinc.json, is behind how a
// run list expands here:
//
//   - Roles expand in run-list order, depth first. A role already
//     expanded, as when a second role nests it, adds nothing, and a recipe
//     already listed stays where it first was; recipe[x] is x::default.
//   - A role's env_run_lists entry for the environment, even an empty
//     one, replaces its run_list.
//   - A role's attributes merge in after the roles it nests, so the outer
//     role's win, and arrays become their union.
//   - -E wins over the node's chef_environment.
//   - A missing role, recipe, cookbook or environment fails the run, and
//     so does a cookbook_versions pin the tree doesn't meet. A role cycle
//     doesn't: Chef skips the role already expanded. The converter
//     refuses one all the same.

// maxNode and maxNodes bound one node's JSON and all of them together.
// maxNodes is a variable for tests.
const maxNode = 16 << 20

var maxNodes = 256 << 20

var (
	runItem  = regexp.MustCompile(`^(?:recipe\[(.+)\]|role\[([A-Za-z0-9_-]+)\]|([^\[\]]+))$`)
	chefName = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	// hostName is a node name host data can name a file by, as hostdata
	// takes {host}, and not a dot file.
	hostName = regexp.MustCompile(`^[A-Za-z0-9_@-][A-Za-z0-9_.@-]{0,249}$`)
	dnsName  = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	// phPrefix starts each placeholder for a read from host data; random,
	// so no text in a cookbook can be taken for one.
	phPrefix = "C3XATTR" + rand.Text() + "P"
)

// hostdataDir is the host data directory beside the circuit.
const hostdataDir = "attributes"

// node is one node of -nodes, or the run list of -run-list, unnamed.
type node struct {
	name, rel, env, addr, why string
	list                      []string
	normal, auto              map[string]any
}

// expansion is a run list as Chef expands it: its recipes, as COOKBOOK::RECIPE,
// and its roles' attributes.
type expansion struct {
	recipes   []string
	def, over map[string]any
}

type chefRepo struct {
	dir  *book // to read roles/ and environments/ from
	docs map[string]doc
	pol  *policy // the policy -policy converts, or nil
}

type doc struct {
	m   map[string]any
	why string
}

// ConvertRepo converts the chef-repo dir: with nodes "", the run list
// runList, comma-separated, into one circuit whose hosts are a variable;
// otherwise each node in the directory nodes, as knife node show -l -F
// json prints it, into one circuit for each distinct list of recipes the
// nodes' run lists expand to. env, when set, wins over a node's
// chef_environment, as chef-client's -E does. Cookbooks are found in path,
// or dir/cookbooks without it.
func ConvertRepo(dir, runList, nodes, env string, path []string) (convert.Result, error) {
	return convertRepo(dir, runList, nodes, env, path, nil)
}

// convertRepo is ConvertRepo, or with pol, ConvertPolicy.
func convertRepo(dir, runList, nodes, env string, path []string, pol *policy) (convert.Result, error) {
	res := convert.Result{Unit: "resource", NotesOnce: true}
	if len(path) == 0 {
		path = []string{filepath.Join(dir, "cookbooks")}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return res, err
	}
	defer root.Close()
	r := &chefRepo{dir: &book{dir: dir, root: root}, docs: map[string]doc{}, pol: pol}
	var heads []string
	add := func(review bool, i convert.Issue) {
		if review {
			res.Review = append(res.Review, i)
		} else {
			res.Notes = append(res.Notes, i)
		}
		heads = append(heads, fmt.Sprintf("TODO(convert): %s (%s) %s.", i.Task, i.File, i.Reason))
	}
	ns := []*node{{list: strings.Split(runList, ","), env: "_default", rel: "-run-list"}}
	title, label := runList, "run list "+runList
	if pol != nil {
		ns, title, label = []*node{pol.n}, pol.name, "policy "+pol.name
	}
	if nodes != "" {
		if ns, err = readNodes(nodes); err != nil {
			return res, err
		}
	}
	type group struct {
		recipes []string
		nodes   []*node
		runs    []*expansion
	}
	var groups []*group
	byList := map[string]*group{}
	for _, n := range ns {
		if env != "" {
			n.env = env
		}
		x, why, err := r.expand(n.list, n.env)
		if err != nil && n.name != "" {
			err = fmt.Errorf("node %s: %w", n.name, err)
		}
		task := "node " + n.name
		if nodes == "" {
			task = label
		}
		switch {
		case err != nil:
			return res, err
		case n.why == "" && why != "":
			n.why = why
		case n.why == "" && len(x.recipes) == 0:
			add(false, convert.Issue{Task: task, File: n.rel, Reason: "converges no recipe, so it's in no circuit"})
			continue
		}
		if n.why != "" {
			add(true, convert.Issue{Task: task, File: n.rel, Reason: n.why})
			continue
		}
		key := strings.Join(x.recipes, " ")
		g := byList[key]
		if g == nil {
			g = &group{recipes: x.recipes}
			byList[key] = g
			groups = append(groups, g)
		}
		g.nodes, g.runs = append(g.nodes, n), append(g.runs, x)
	}
	// Every node's run spends from one budget, so many nodes can't
	// expand more loops than one run may. The first node of each run list
	// spends from one for what the resources of the runs whose steps are
	// made hold, and the others from one for theirs.
	spent, held, fleet, srcs, metas := &budget{}, &budget{}, &budget{}, map[string]source{}, map[string]ruby.File{}
	var datas, circuits []byte
	used := map[string]int{}
	hd := map[string]map[string]any{}
	needAddr, runName, tmpls := false, "", &convert.Names[string]{}
	for _, g := range groups {
		t := title
		if nodes != "" {
			t = strings.Join(g.recipes, "_")
		}
		name := convert.Unique(convert.Slug(t), used)
		runName = name
		var cs []*conv
		var names []string
		var hosts strings.Builder
		hosts.WriteString("{\n")
		plat := map[string]string{}
		for _, f := range []string{"platform", "platform_family"} {
			v, _ := g.nodes[0].auto[f].(string)
			for _, n := range g.nodes {
				if w, _ := n.auto[f].(string); w != v {
					v = ""
				}
			}
			if v != "" {
				plat[f] = v
			}
		}
		// Closed here, not deferred, so no node's run is kept past its
		// circuit.
		closeAll := func() {
			for _, o := range cs {
				o.close()
			}
		}
		var reads map[string][]ruby.Value
		for i, n := range g.nodes {
			c := newConv(path)
			if pol != nil {
				c.locks = pol.locks
			}
			// Nodes with the same recipes make the same loops: the first
			// node's run is charged for them all.
			c.held, c.peer = held, i > 0
			if i == 0 {
				c.spent = spent
			} else {
				c.held = fleet
			}
			cs, names = append(cs, c), append(names, n.name)
			// One table of .tftpl files for every circuit, which share
			// templates/, and each source and metadata.rb read once for all.
			c.facts, c.plat, c.tmpls, c.srcs, c.metas = name+"_facts", plat, tmpls, srcs, metas
			var err error
			if c.hold(0, 0) {
				err = r.compile(c, n, g.runs[i])
			} else {
				// Spent by the runs before it: nothing of this one is read.
				c.whole = []convert.Issue{c.spentIssue(g.runs[i].recipes)}
			}
			if i > 0 {
				// Only what differs from the first node's run is kept, and
				// what the first node's templates read of this one's
				// attributes, so no node's attributes outlive its compile;
				// only the first node's run reads cookbook files from here on.
				if reads == nil {
					reads = templateReads(cs[0])
				}
				c.diff = diffRun(cs[0], c)
				c.close()
				cs[i] = c.kept(reads)
			}
			if err != nil {
				closeAll()
				if n.name != "" {
					err = fmt.Errorf("node %s: %w", n.name, err)
				}
				return res, err
			}
			q := hclwrite.TokensForValue(cty.StringVal(n.name)).Bytes()
			switch {
			case nodes == "":
			case n.addr != "":
				fmt.Fprintf(&hosts, "%s = %s\n", q, hclwrite.TokensForValue(cty.StringVal(n.addr)).Bytes())
			default:
				needAddr = true
				fmt.Fprintf(&hosts, "%s = var.node_addresses[%s]\n", q, q)
				add(false, convert.Issue{Task: "node " + n.name, File: n.rel, Reason: "has no ipaddress or fqdn in its automatic attributes; set its address in var.node_addresses"})
			}
		}
		c := cs[0]
		// A run left for review on one node, such as once the budget
		// is spent, is left for review on all.
		for _, o := range cs[1:] {
			for _, w := range o.whole {
				if !slices.Contains(c.whole, w) {
					c.whole = append(c.whole, w)
				}
			}
		}
		if len(c.whole) == 0 {
			mergeRuns(names, cs, hd)
		}
		hosts.WriteString("}")
		h := ident(hosts.String())
		what := "The " + label + ", which Chef expands to " + strings.Join(g.recipes, ", ")
		if nodes == "" {
			h = ident("var." + name + "_hosts")
		} else {
			what = "The recipes " + strings.Join(g.recipes, ", ") + ", which the nodes " + strings.Join(names, ", ") + " converge"
		}
		cf, df := c.circuit(name, h)
		for _, o := range cs {
			c.autoUsed = c.autoUsed || o.autoUsed
			o.close()
		}
		// A policy's automatic keys come from the lock, not a node's export.
		if c.autoUsed && pol == nil {
			c.res.Notes = append(c.res.Notes, convert.Issue{Task: "Ohai", File: nodes, Reason: "is read from each node's automatic attributes, as they were when you exported them; convert again when a host changes, such as after an OS upgrade"})
		}
		for _, n := range g.nodes {
			if err := r.pins(c, n.env); err != nil {
				closeAll()
				return res, err
			}
		}
		f := hclwrite.NewEmptyFile()
		// The variables and data sources above end in a blank line already.
		if len(circuits) > 0 {
			f.Body().AppendNewline()
		}
		convert.Comment(f.Body(), what+".")
		datas = append(datas, df...)
		circuits = append(circuits, append(f.Bytes(), cf...)...)
		res.Converted += c.res.Converted
		for _, l := range []*[]convert.Issue{&c.res.Review, &c.res.Notes} {
			for _, i := range *l {
				if nodes != "" {
					i.Task = "circuit " + name + ", " + i.Task
				}
				if l == &c.res.Review {
					res.Review = append(res.Review, i)
				} else {
					res.Notes = append(res.Notes, i)
				}
			}
		}
		for p, b := range c.res.Files {
			if res.Files == nil {
				res.Files = map[string][]byte{}
			}
			if have, ok := res.Files[p]; ok && !bytes.Equal(have, b) {
				return res, fmt.Errorf("two circuits write %s differently", p)
			}
			res.Files[p] = b
		}
	}
	if len(hd) > 0 {
		add(false, convert.Issue{Task: "host data", File: hostdataDir + "/hosts", Reason: "holds the attributes that differ by node, in plain text; check it before you commit it"})
		if res.Files == nil {
			res.Files = map[string][]byte{}
		}
		res.Files[hostdataDir+"/hierarchy.yaml"] = []byte("# Each node's attributes that its circuit's steps read and that differ by node.\nhierarchy:\n  - \"hosts/{host}.yaml\"\n")
		for host, m := range hd {
			var b bytes.Buffer
			enc := yaml.NewEncoder(&b)
			enc.SetIndent(2)
			if err := enc.Encode(convert.HostdataYAML(m)); err != nil {
				return res, err
			}
			res.Files[hostdataDir+"/hosts/"+host+".yaml"] = b.Bytes()
		}
	}
	f := hclwrite.NewEmptyFile()
	body := f.Body()
	convert.Comment(body, "Converted from a chef-repo by conn3x convert chef.")
	convert.Comment(body, "Search for TODO(convert) to find what still needs a person.")
	for _, h := range heads {
		body.AppendNewline()
		convert.Comment(body, h)
	}
	// OpenTofu resolves provider::conn3x:: functions only for a provider
	// named in required_providers.
	if len(hd) > 0 {
		body.AppendNewline()
		rp := body.AppendNewBlock("terraform", nil).Body().AppendNewBlock("required_providers", nil).Body()
		rp.SetAttributeValue("conn3x", cty.ObjectVal(map[string]cty.Value{"source": cty.StringVal("terraform.io/builtin/conn3x")}))
	}
	body.AppendNewline()
	vars := []string{"ssh_user", "string", "User Conn3x logs in as.", "ssh_private_key_file", "string", "Private key Conn3x logs in with."}
	if nodes == "" && len(groups) > 0 {
		vars = append(vars, runName+"_hosts", "map(string)", "Hosts to apply the Chef "+label+" to, as name = address.")
	}
	if needAddr {
		vars = append(vars, "node_addresses", "map(string)", "Addresses of the nodes whose JSON gives none, by node name.")
	}
	for i := 0; i < len(vars); i += 3 {
		b := body.AppendNewBlock("variable", []string{vars[i]}).Body()
		b.SetAttributeRaw("type", ident(vars[i+1]))
		b.SetAttributeValue("description", cty.StringVal(vars[i+2]))
		body.AppendNewline()
	}
	res.HCL = hclwrite.Format(append(append(f.Bytes(), datas...), circuits...))
	return res, nil
}

// compile compiles x, n's run list expanded, into c, with the levels n's
// environment, roles, and normal attributes set, and n's automatic
// attributes.
func (r *chefRepo) compile(c *conv, n *node, x *expansion) error {
	c.bags = r.dir
	d, why, err := r.doc("environments", n.env)
	if err != nil {
		return err
	}
	if why != "" {
		// Any attribute the run reads could be the environment's.
		why += ", so no recipe of the run converts"
		c.res.Review = append(c.res.Review, convert.Issue{Task: "environment " + n.env, File: "environments/" + n.env, Reason: why})
		c.heads = append(c.heads, "TODO(convert): "+why+".")
	}
	c.base[1], c.base[7] = d["default_attributes"].(map[string]any), d["override_attributes"].(map[string]any)
	c.base[2], c.base[6], c.base[4] = x.def, x.over, n.normal
	if n.auto != nil {
		c.auto = copyOf(n.auto).(map[string]any)
		c.auto["name"], c.auto["chef_environment"] = n.name, n.env
		// chef-client sets these for the run, from its run list.
		for _, k := range []string{"recipes", "roles", "expanded_run_list", "cookbooks"} {
			delete(c.auto, k)
		}
	}
	if r.pol != nil {
		// chef-client sets these at the automatic level under a policy.
		c.auto = map[string]any{"policy_name": r.pol.name, "policy_group": r.pol.group, "chef_environment": r.pol.group}
	}
	var roots []*book
	for _, rc := range x.recipes {
		cb, _, _ := strings.Cut(rc, "::")
		if c.books[cb] != nil {
			continue
		}
		rr, d, err := c.find(cb, "the run list")
		if err != nil {
			return err
		}
		b, err := c.load(rr, d, cb)
		if err != nil {
			return err
		}
		roots = append(roots, b)
	}
	return c.compile(roots, x.recipes)
}

// pins notes each cookbook of c's run the environment env pins to a
// version the one in the tree doesn't meet.
func (r *chefRepo) pins(c *conv, env string) error {
	d, _, err := r.doc("environments", env)
	pins, _ := d["cookbook_versions"].(map[string]any)
	task, file, say := "environment "+env, "environments/"+env, "pins the cookbook %s to %s, which the version here, %s, doesn't meet; the converter reads the cookbook here, where chef-client takes the pinned version, or fails without one"
	if r.pol != nil {
		pins, task, file, say = r.pol.versions, "policy "+r.pol.name, r.pol.n.rel, "locks the cookbook %s at %s, and the converter reads the one here, %s; run chef update, or cinc update, to lock what's here"
	}
	for _, cb := range sortedKeys(pins) {
		want, _ := pins[cb].(string)
		if b := c.books[cb]; b != nil && !meets(b.version, want) {
			c.res.Notes = append(c.res.Notes, convert.Issue{Task: task, File: file, Reason: fmt.Sprintf(say, cb, quote(want), quote(b.version))})
		}
	}
	return err
}

// meets is whether the version v meets the constraint c, such as
// "~> 1.2", as Chef reads one.
func meets(v, c string) bool {
	op, want, ok := strings.Cut(strings.TrimSpace(c), " ")
	if !ok {
		op, want = "=", op
	}
	ver := func(s string) []int {
		var out []int
		for _, p := range strings.Split(strings.TrimSpace(s), ".") {
			n, err := strconv.Atoi(p)
			if err != nil {
				return nil
			}
			out = append(out, n)
		}
		for len(out) < 3 {
			out = append(out, 0)
		}
		return out
	}
	a, b := ver(v), ver(want)
	if a == nil || b == nil || len(a) > 3 || len(b) > 3 {
		return false
	}
	d := slices.Compare(a, b)
	switch op {
	case "=":
		return d == 0
	case ">":
		return d > 0
	case ">=":
		return d >= 0
	case "<":
		return d < 0
	case "<=":
		return d <= 0
	case "~>":
		hi := []int{b[0] + 1, 0, 0}
		if strings.Count(want, ".") == 2 {
			hi = []int{b[0], b[1] + 1, 0}
		}
		return d >= 0 && slices.Compare(a, hi) < 0
	}
	return false
}

// runDiff is what a node's run has that differs from the first node's,
// kept so its resources needn't be: other is the file of the first
// resource that isn't the same, and otherwise whys are why each resource
// left for review is, args which are named otherwise, and vals the
// values of properties that differ, by resource, property and value.
type runDiff struct {
	other string
	whys  map[int]string
	args  map[int]bool
	vals  map[[3]int]ruby.Value
}

// diffRun is how o's run differs from c's, the first node's.
func diffRun(c, o *conv) *runDiff {
	d := &runDiff{whys: map[int]string{}, args: map[int]bool{}, vals: map[[3]int]ruby.Value{}}
	for i := 0; i < len(c.items) || i < len(o.items); i++ {
		if i < len(c.items) && i < len(o.items) {
			a, b := c.items[i], o.items[i]
			// Two branches can hold a resource on the same line.
			if a.rel == b.rel && a.when == b.when && reflect.DeepEqual(a.raw, b.raw) {
				continue
			}
		}
		its := c.items
		if i >= len(its) {
			its = o.items
		}
		d.other = its[i].rel
		return d
	}
	for i, it := range c.items {
		b := o.items[i]
		if b.why != "" {
			d.whys[i] = b.why
		}
		if !reflect.DeepEqual(b.s.Args, it.s.Args) {
			d.args[i] = true
		}
		for k, p := range it.s.Body {
			for j, v := range p.Args {
				if w := b.s.Body[k].Args[j]; !reflect.DeepEqual(w, v) {
					d.vals[[3]int{i, k, j}] = w
				}
			}
		}
	}
	return d
}

// mergeRuns makes cs[0], the run of the first of the nodes names, the
// circuit's, from how each other run differs from it. A property that
// reads an attribute differing on another node's run reads it from host
// data instead, which hd gets, by node.
func mergeRuns(names []string, cs []*conv, hd map[string]map[string]any) {
	c := cs[0]
	c.peers, c.vary = cs[1:], map[string][2]string{}
	for k, o := range c.peers {
		if rel := o.diff.other; rel != "" {
			c.fileIssue(strings.Split(rel, "/")[0], rel, fmt.Sprintf("compiles to other resources on node %s than on node %s, as an if or case takes another branch there; give them circuits of their own", names[k+1], names[0]))
			c.items = nil
			return
		}
	}
	for i := range c.items {
		it := &c.items[i]
		for k, o := range c.peers {
			if w := o.diff.whys[i]; it.why == "" && w != "" {
				it.why = w + " on node " + names[k+1]
			}
			if it.why == "" && o.diff.args[i] {
				it.why = "has a name that differs by node"
			}
		}
		for b := 0; b < len(it.s.Body) && it.why == ""; b++ {
			p := it.s.Body[b]
			for j := 0; j < len(p.Args) && it.why == ""; j++ {
				var vals []string
				same, text := true, true
				for _, o := range cs {
					// The first node's, or another's that differs from it.
					v := p.Args[j]
					if o.diff != nil {
						if w, ok := o.diff.vals[[3]int{i, b, j}]; ok {
							v = w
						}
					}
					same = same && reflect.DeepEqual(v, p.Args[j])
					text = text && v.Kind == ruby.String
					vals = append(vals, v.Str)
				}
				if same {
					continue
				}
				raw := it.raw.Body[b].Args[j]
				if raw.Kind != ruby.NodeRead || !text {
					it.why = fmt.Sprintf("reads an attribute at line %d that differs by node, and isn't text, or isn't all of the value", p.Line)
					break
				}
				path := keysOf(raw.Path)
				ph := fmt.Sprintf("%s%dX", phPrefix, len(c.vary))
				expr := `provider::conn3x::hostdata("${path.module}/` + hostdataDir + `", { host = each.key }).values`
				for _, k := range path {
					expr += "[" + string(hclwrite.TokensForValue(cty.StringVal(k)).Bytes()) + "]"
				}
				for n, name := range names {
					if !put(hd, name, path, vals[n]) {
						it.why = fmt.Sprintf("reads %s at line %d, which differs by node, and gives it another value elsewhere in the run", nodePath(path), p.Line)
					}
				}
				c.vary[ph] = [2]string{expr, nodePath(path)}
				it.s.Body[b].Args[j] = ruby.Value{Kind: ruby.String, Line: p.Line, Str: ph}
				it.vary = append(it.vary, ph)
			}
		}
	}
}

// put sets path to v in host's host data, unless it holds another value.
func put(hd map[string]map[string]any, host string, path []string, v string) bool {
	if hd[host] == nil {
		hd[host] = map[string]any{}
	}
	m := hd[host]
	for _, k := range path[:len(path)-1] {
		if m[k] == nil {
			m[k] = map[string]any{}
		}
		sub, ok := m[k].(map[string]any)
		if !ok {
			return false
		}
		m = sub
	}
	k := path[len(path)-1]
	if old, ok := m[k]; ok && old != v {
		return false
	}
	m[k] = v
	return true
}

// varied checks st, it's step, uses each read it takes from host data as
// a whole text attribute, which then reads it from there, or says why it
// can't.
func (c *conv) varied(it item, st *step, why string) string {
	// What the step writes, in order, as strings.Count would read it
	// joined; a file, which steps rendering one template share, is never
	// copied, and is scanned once for each placeholder, in phCount.
	var text []string
	var files [][]byte
	text = append(text, st.name)
	text = append(text, st.notes...)
	for _, f := range st.files {
		files = append(files, f)
	}
	tail := []string{st.probe}
	for _, a := range st.attrs {
		tail = append(tail, a.raw)
		if a.raw == "" {
			tail = append(tail, string(hclwrite.TokensForValue(a.v).Bytes()))
		}
	}
	for _, ph := range it.vary {
		x := c.vary[ph]
		if why != "" {
			why = strings.ReplaceAll(why, ph, x[1])
			continue
		}
		n := 0
		for i, a := range st.attrs {
			if a.raw == "" && a.v.Type() == cty.String && a.v.AsString() == ph {
				st.attrs[i].raw = x[0]
				n++
			}
		}
		if n == 0 || c.phCount(ph, text, files, tail) != n {
			why = fmt.Sprintf("reads %s, which differs by node, where host data can't stand in", x[1])
		}
	}
	return why
}

// phCount is strings.Count(ph) over text, files and tail joined, without
// joining them: a KMP scan that starts over after each match, as Count's
// leftmost, non-overlapping one does. A file, shared by the steps that
// render one template, is searched once for the placeholders' prefix,
// and then only where that is.
func (c *conv) phCount(ph string, text []string, files [][]byte, tail []string) int {
	fail := make([]int, len(ph))
	for i, k := 1, 0; i < len(ph); i++ {
		for k > 0 && ph[i] != ph[k] {
			k = fail[k-1]
		}
		if ph[i] == ph[k] {
			k++
		}
		fail[i] = k
	}
	state, total := 0, 0
	step := func(b byte) {
		for state > 0 && b != ph[state] {
			state = fail[state-1]
		}
		if b == ph[state] {
			state++
		}
		if state == len(ph) {
			total, state = total+1, 0
		}
	}
	scan := func(b string) {
		for i := 0; i < len(b); i++ {
			step(b[i])
		}
	}
	for _, t := range text {
		scan(t)
	}
	for _, f := range files {
		// A match running in from before the file is scanned out.
		i := 0
		for ; i < len(f) && state > 0; i++ {
			step(f[i])
		}
		if len(f)-i < len(ph) || !strings.HasPrefix(ph, phPrefix) {
			scan(string(f[i:]))
			continue
		}
		// Every match after that starts with phPrefix; Count takes them
		// leftmost first, each past the last's end.
		end := i
		for _, o := range c.prefixesIn(f) {
			if o >= end && o+len(ph) <= len(f) && string(f[o:o+len(ph)]) == ph {
				total, end = total+1, o+len(ph)
			}
		}
		// The state the scan ends in: the longest end of the file, after
		// the last match, that starts ph. What's left of the file is as
		// long as ph, so no such end reaches back before it.
		for k := len(ph) - 1; k > 0; k-- {
			if len(f)-k >= end && string(f[len(f)-k:]) == ph[:k] {
				state = k
				break
			}
		}
	}
	for _, t := range tail {
		scan(t)
	}
	return total
}

// prefixesIn is where phPrefix is in f, found once for each file's bytes.
func (c *conv) prefixesIn(f []byte) []int {
	k := [2]any{&f[0], len(f)}
	if at, ok := c.prefixes[k]; ok {
		return at
	}
	var at []int
	for o := 0; ; o++ {
		i := bytes.Index(f[o:], []byte(phPrefix))
		if i < 0 {
			break
		}
		o += i
		at = append(at, o)
	}
	if c.prefixes == nil {
		c.prefixes = map[[2]any][]int{}
	}
	c.prefixes[k] = at
	return at
}

// expand expands list, a run list, for the environment env, as Chef does.
func (r *chefRepo) expand(list []string, env string) (*expansion, string, error) {
	x := &expansion{}
	seen, done := map[string]bool{}, map[string]bool{}
	var walk func(list, stack []string) (string, error)
	walk = func(list, stack []string) (string, error) {
		for _, it := range list {
			if r.pol != nil && !strings.HasPrefix(it, "recipe[") {
				return "", fmt.Errorf("%s has %s in its run list, and Chef runs only recipe[NAME] from a policy", r.pol.n.rel, quote(it))
			}
			m := runItem.FindStringSubmatch(it)
			if m == nil {
				return fmt.Sprintf("has %s in a run list, which isn't recipe[NAME] or role[NAME]", quote(it)), nil
			}
			if name := m[2]; name != "" {
				if slices.Contains(stack, name) {
					return fmt.Sprintf("has roles that include each other, %s; Chef skips a role it has expanded, and the converter refuses a cycle", strings.Join(append(stack, name), " > ")), nil
				}
				if done[name] {
					continue
				}
				done[name] = true
				d, why, err := r.doc("roles", name)
				if why != "" || err != nil {
					return why, err
				}
				// env_run_lists' _default, then the environment's entry,
				// over run_list.
				l, ok := strList(d["run_list"])
				for _, k := range []string{"_default", env} {
					if e, has := d["env_run_lists"].(map[string]any)[k]; has {
						l, ok = strList(e)
					}
				}
				if !ok {
					return "roles/" + name + " has a run list that isn't a list of text", nil
				}
				if why, err := walk(l, append(stack, name)); why != "" || err != nil {
					return why, err
				}
				// After the roles it nests, so its own win.
				x.def = mergeIn(x.def, d["default_attributes"].(map[string]any), true)
				x.over = mergeIn(x.over, d["override_attributes"].(map[string]any), true)
				continue
			}
			rm := recipeName.FindStringSubmatch(m[1] + m[3])
			if rm == nil {
				return fmt.Sprintf("has %s in a run list, which isn't a recipe's name, such as one with a version", quote(it)), nil
			}
			if rm[2] == "" {
				rm[2] = "default"
			}
			if k := rm[1] + "::" + rm[2]; !seen[k] {
				seen[k] = true
				x.recipes = append(x.recipes, k)
			}
		}
		return "", nil
	}
	why, err := walk(list, nil)
	if r.pol != nil {
		x.def, x.over = r.pol.def, r.pol.over
	}
	return x, why, err
}

func strList(x any) ([]string, bool) {
	l, ok := x.([]any)
	out := []string{}
	for _, v := range l {
		s, isText := v.(string)
		ok = ok && isText
		out = append(out, s)
	}
	return out, ok || x == nil
}

// docKeys are the keys a role or environment may have, by kind.
var docKeys = map[string]map[string]bool{
	"roles":        set("name", "description", "json_class", "chef_type", "run_list", "env_run_lists", "default_attributes", "override_attributes"),
	"environments": set("name", "description", "json_class", "chef_type", "cookbook_versions", "default_attributes", "override_attributes"),
}

// doc reads the role or environment name, kind its directory, from its
// JSON or its Ruby, or says why it can't: a reason, or an error where
// chef-client fails. _default, Chef's own environment, sets nothing.
func (r *chefRepo) doc(kind, name string) (map[string]any, string, error) {
	key := kind + "/" + name
	if d, ok := r.docs[key]; ok {
		return d.m, d.why, nil
	}
	if !chefName.MatchString(name) {
		return nil, "", fmt.Errorf("a name in %s/ isn't one chef-client takes", kind)
	}
	m, why := map[string]any{}, ""
	js, jerr := (&conv{}).readFile(r.dir, key+".json")
	rb, rerr := (&conv{}).readFile(r.dir, key+".rb")
	switch {
	case key == "environments/_default":
		// Chef never loads one, though knife download writes it.
	case jerr == nil && rerr == nil:
		why = "is both .json and .rb"
	case jerr == nil:
		m, why = fromJSON(js)
	case rerr == nil:
		m, why = fromRuby(rb)
	case errors.Is(jerr, os.ErrNotExist) && errors.Is(rerr, os.ErrNotExist):
		return nil, "", fmt.Errorf("the repo has no %s, so chef-client fails", key)
	case errors.Is(jerr, os.ErrNotExist):
		return nil, "", rerr
	default:
		return nil, "", jerr
	}
	for _, k := range sortedKeys(m) {
		ok := docKeys[kind][k]
		switch k {
		case "name":
			ok = m[k] == name
		case "run_list":
			_, isList := m[k].([]any)
			ok = ok && isList
		case "description", "json_class", "chef_type":
		default:
			_, isMap := m[k].(map[string]any)
			ok = ok && isMap
		}
		if !ok && why == "" {
			why = "has " + quote(k) + ", which the converter doesn't read, or of a kind Chef doesn't take"
		}
	}
	if m == nil {
		m = map[string]any{}
	}
	for _, k := range []string{"default_attributes", "override_attributes", "env_run_lists"} {
		if _, ok := m[k].(map[string]any); !ok {
			m[k] = map[string]any{}
		}
	}
	if why != "" {
		why = key + " " + why
	}
	r.docs[key] = doc{m, why}
	return m, why, nil
}

// bag is what v, data_bag_item(BAG, ITEM)[...], reads from the item's
// JSON in data_bags/, or why the converter can't say. Chef reads the item
// by its file's name, gives its id, or that name without one, and reads
// a symbol key as text. An item is someone else's data: it's read as a
// role is, and nothing of an encrypted one, or of chef-vault's keys,
// reaches the circuit or a reason.
func (c *conv) bag(v ruby.Value) (any, string) {
	var n [2]string
	for i, a := range v.Items {
		x, why := c.value(a)
		if why != "" {
			return nil, why
		}
		s, _ := x.(string)
		if n[i] = s; !cookbookName.MatchString(s) {
			return nil, fmt.Sprintf("names a data bag or item at line %d that Chef doesn't take", v.Line)
		}
	}
	p := keysOf(v.Path)
	at := fmt.Sprintf("reads data_bag_item('%s', '%s')%s at line %d, which ", n[0], n[1], strings.TrimPrefix(nodePath(p), "node"), v.Line)
	if c.bags == nil {
		return nil, at + "Chef reads from a chef-repo's data_bags/; convert the repo with -run-list or -nodes"
	}
	it, ok := c.bagItems[n]
	if !ok {
		it.m, it.why = c.bagItem(n)
		if c.bagItems == nil {
			c.bagItems = map[[2]string]bagItem{}
		}
		c.bagItems[n] = it
	}
	if it.why != "" {
		return nil, at + it.why
	}
	m := it.m
	if len(p) == 0 {
		return nil, at + "is the whole item, a Chef object rather than a hash"
	}
	var x any = m
	for _, k := range p {
		h, _ := x.(map[string]any)
		if x, ok = h[k]; !ok {
			return nil, at + "the item doesn't hold"
		}
	}
	var left []string
	if _, ok := convert.WithoutSecrets(x, "", ".", &left); !ok || len(left) > 0 || secretPath(append(n[:], p...)) {
		return nil, at + "looks like it holds a secret; the converter writes none in the circuit"
	}
	if hasFloat(x) {
		return nil, at + "holds a number with a fraction"
	}
	// A copy, as the item is read again by the next read of it.
	return copyOf(x), ""
}

// bagItem is the item n, data_bag_item(BAG, ITEM), as Chef reads it,
// or why the converter reads nothing of it, read once a conversion by
// bag, which copies what it gives from it.
func (c *conv) bagItem(n [2]string) (map[string]any, string) {
	src, err := c.readFile(c.bags, "data_bags/"+n[0]+"/"+n[1]+".json")
	if errors.Is(err, os.ErrNotExist) {
		return nil, "isn't in data_bags/, so Chef fails the run"
	} else if err != nil {
		return nil, "the converter can't read: " + err.Error()
	}
	// The read went through the filesystem's case; Chef's on Linux doesn't.
	if !c.listed("data_bags", n[0]) || !c.listed("data_bags/"+n[0], n[1]+".json") {
		return nil, "isn't in data_bags/ by that exact name, so Chef fails the run"
	}
	m, why := fromJSON(src)
	if why != "" {
		return nil, why
	}
	// chef-zero gives the raw_data of an item written as the object,
	// whatever it holds, if it's neither null nor false.
	if rd := m["raw_data"]; m["json_class"] == "Chef::DataBagItem" && rd != nil && rd != false {
		if m, _ = rd.(map[string]any); m == nil {
			return nil, "has a raw_data that isn't an object, which Chef doesn't read as an item"
		}
	}
	// DataBagItem.from_hash then takes any raw_data key as the item,
	// json_class or not, which the converter doesn't follow.
	if _, ok := m["raw_data"]; ok {
		return nil, "has a raw_data key, which Chef reads as the item itself"
	}
	// DataBagItem.from_hash deletes these from the item, so Chef reads
	// nil from them.
	delete(m, "chef_type")
	delete(m, "json_class")
	delete(m, "data_bag")
	if m["id"] == nil {
		m["id"] = n[1]
	}
	if sealed(m) || m["admins"] != nil && m["clients"] != nil {
		return nil, "is encrypted, or chef-vault's; the converter decrypts nothing"
	}
	// An item encrypted in format 0 holds each value as bare base64 of AES
	// blocks, with line breaks, which Go's decoder skips. Any one such
	// value sends the item to review: a plain value shaped so is rare,
	// and reviewing it costs less than writing ciphertext.
	for k, x := range m {
		s, _ := x.(string)
		// A hex digest decodes so too; Chef's base64 never is all hex.
		hex := strings.Trim(s, "0123456789abcdef") == ""
		if b, err := base64.StdEncoding.DecodeString(s); k != "id" && !hex && err == nil && len(b) > 0 && len(b)%16 == 0 {
			return nil, "has a value that looks like ciphertext; the converter decrypts nothing"
		}
	}
	return m, ""
}

// bagItem is what bagItem gave, kept for the conversion; m is never
// changed.
type bagItem struct {
	m   map[string]any
	why string
}

// listed is whether dir in the chef-repo lists name, exactly.
func (c *conv) listed(dir, name string) bool {
	es, _ := c.readDir(c.bags, dir)
	for _, e := range es {
		if e.Name() == name {
			return true
		}
	}
	return false
}

// sealed is whether x holds an encrypted value, which data_bag_item
// gives as its ciphertext when the item has a plain value too.
func sealed(x any) bool {
	switch x := x.(type) {
	case map[string]any:
		if _, ok := x["encrypted_data"]; ok {
			return true
		}
		for _, v := range x {
			if sealed(v) {
				return true
			}
		}
	case []any:
		for _, v := range x {
			if sealed(v) {
				return true
			}
		}
	}
	return false
}

// fromJSON reads a JSON object, numbers as Ruby's JSON reads them.
func fromJSON(src string) (map[string]any, string) {
	d := json.NewDecoder(strings.NewReader(src))
	d.UseNumber()
	var x any
	if err := d.Decode(&x); err != nil {
		return nil, "isn't JSON"
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, "has more than one JSON value"
	}
	m, ok := jsonVal(x).(map[string]any)
	if !ok {
		return nil, "isn't a JSON object"
	}
	return m, ""
}

func jsonVal(x any) any {
	switch x := x.(type) {
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return i
		}
		f, _ := x.Float64()
		return f
	case []any:
		for i := range x {
			x[i] = jsonVal(x[i])
		}
	case map[string]any:
		for k, v := range x {
			x[k] = jsonVal(v)
		}
	}
	return x
}

// fromRuby reads a role or environment in Ruby: only calls of its
// keywords with literal values, as the JSON form's keys, run_list's
// values flattened, as Chef takes them.
func fromRuby(src string) (map[string]any, string) {
	f := ruby.Read(src)
	if len(f.Refused) > 0 {
		return nil, fmt.Sprintf("line %d %s", f.Refused[0].Line, mask(f.Refused[0].Why))
	}
	m := map[string]any{}
	for _, s := range f.Stmts {
		var vals []any
		ok := s.Kind == ruby.Call && !s.Block && (len(s.Args) == 1 || s.Name == "run_list")
		for _, a := range s.Args {
			v, isLit := lit(a)
			if l, isList := v.([]any); isList && s.Name == "run_list" {
				vals = append(vals, l...)
			} else {
				vals = append(vals, v)
			}
			ok = ok && isLit
		}
		if !ok {
			return nil, fmt.Sprintf("line %d %s, which the converter doesn't read here", s.Line, does(s))
		}
		// run_list sets env_run_lists' _default, and env_run_lists, which
		// must have one, sets run_list, whichever comes last winning.
		erl, _ := m["env_run_lists"].(map[string]any)
		switch {
		case s.Name == "run_list" && len(vals) == 0:
			// Without arguments, it only reads the list.
		case s.Name == "run_list":
			m[s.Name] = append([]any{}, vals...)
			if erl != nil {
				erl["_default"] = m[s.Name]
			}
		case s.Name == "env_run_lists":
			erl, _ = vals[0].(map[string]any)
			// Chef asks the hash as written for the string "_default",
			// so a symbol :_default doesn't count; with both, the symbol's
			// list is the one Chef runs, which the converter can't hold.
			str, sym := false, false
			for _, k := range s.Args[0].Keys {
				str = str || k.Kind == ruby.String && k.Str == "_default"
				sym = sym || k.Kind == ruby.Symbol && k.Str == "_default"
			}
			if sym && str {
				return nil, fmt.Sprintf("line %d gives env_run_lists both \"_default\" and :_default, which the converter doesn't read", s.Line)
			}
			if erl["_default"] == nil || !str {
				return nil, fmt.Sprintf("line %d gives env_run_lists no _default, which Chef refuses", s.Line)
			}
			m[s.Name], m["run_list"] = erl, erl["_default"]
		default:
			m[s.Name] = vals[0]
		}
	}
	return m, ""
}

// lit is v, which must be a literal, as Chef holds it.
func lit(v ruby.Value) (any, bool) {
	switch v.Kind {
	case ruby.String:
		return v.Str, v.Parts == nil
	case ruby.Symbol:
		// Chef keeps a role or environment as JSON, which holds a
		// symbol as text.
		return v.Str, true
	case ruby.Int:
		return v.Int, true
	case ruby.Bool:
		return v.Bool, true
	case ruby.Nil:
		return nil, true
	case ruby.Array:
		l := []any{}
		for _, it := range v.Items {
			x, ok := lit(it)
			if !ok {
				return nil, false
			}
			l = append(l, x)
		}
		return l, true
	case ruby.Hash:
		m := map[string]any{}
		for i, k := range v.Keys {
			x, ok := lit(v.Items[i])
			if !ok || k.Kind != ruby.Symbol && (k.Kind != ruby.String || k.Parts != nil) {
				return nil, false
			}
			m[k.Str] = x
		}
		return m, true
	}
	return nil, false
}

// readNodes reads each node's JSON in dir, as knife node show -l -F json
// prints it, sorted by file name. A node's JSON is someone else's data:
// each file is bounded, and must be in dir.
func readNodes(dir string) ([]*node, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	b := &book{dir: dir, root: root, max: maxNode}
	ents, err := (&conv{}).readDir(b, ".")
	if err != nil {
		return nil, err
	}
	sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
	var ns []*node
	total := 0
	lower := map[string]bool{}
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		src, err := (&conv{}).readFile(b, e.Name())
		if err != nil {
			return nil, err
		}
		n := &node{rel: filepath.Join(dir, e.Name()), env: "_default"}
		if total += len(src); total > maxNodes {
			return nil, fmt.Errorf("the nodes in %s are more than %d MiB, which the converter doesn't read", dir, maxNodes>>20)
		}
		m, why := fromJSON(src)
		if why != "" {
			return nil, fmt.Errorf("%s %s", n.rel, why)
		}
		n.name, _ = m["name"].(string)
		if !hostName.MatchString(n.name) || lower[strings.ToLower(n.name)] {
			return nil, fmt.Errorf("%s has no name, or one another node has, or one a host data file can't take", n.rel)
		}
		lower[strings.ToLower(n.name)] = true
		if s, ok := m["chef_environment"].(string); ok {
			n.env = s
		}
		var ok bool
		n.list, ok = strList(m["run_list"])
		n.normal, _ = m["normal"].(map[string]any)
		n.auto, _ = m["automatic"].(map[string]any)
		switch {
		case !ok || n.normal == nil && m["normal"] != nil || n.auto == nil && m["automatic"] != nil:
			n.why = "has a run_list, normal or automatic of a kind Chef doesn't take"
		case m["policy_name"] != nil || m["policy_group"] != nil:
			n.why = "uses a Policyfile; convert its Policyfile.lock.json with -policy"
		}
		if n.auto == nil {
			n.auto = map[string]any{}
		}
		a, _ := n.auto["ipaddress"].(string)
		if p, err := netip.ParseAddr(a); err == nil && p.Zone() == "" {
			n.addr = a
		} else if f, _ := n.auto["fqdn"].(string); dnsName.MatchString(f) {
			n.addr = f
		}
		ns = append(ns, n)
	}
	return ns, nil
}
