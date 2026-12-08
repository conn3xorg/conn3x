// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package salt

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"
	"gopkg.in/yaml.v3"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
)

// entry is one target in top.sls's base environment.
type entry struct {
	target, match string
	line          int
	sls           []string
	show          string   // the target as reasons show it (showTarget)
	why           string   // why it stays for review, "" when it converts
	hits          []string // the minions it matches
	addr          bool     // whether it matches on addresses
	grain         bool     // whether it matches on grains
	pillarTop     bool     // whether it's in the pillar top file
}

// minion is one target in a salt-ssh roster.
type minion struct {
	id, host         string
	line             int
	user, port, priv string // "" when the roster doesn't set it
	sudo             bool
	review, notes    []string       // what its settings leave for a person
	sls              []string       // the SLS files top.sls gives it, in order
	grains           map[string]any // nil when the converter has none
	pillar           map[string]any // its compiled pillar; nil for none
	noGrains         string         // why there are none
	noPillar         string
}

// group is one circuit: the SLS files it runs, in order, and who on.
type group struct {
	name    string
	sls     []string
	minions []*minion // nil without a roster
	targets []string  // the targets it's for, without a roster
}

type top struct {
	dir, roster string
	master      string     // the master config, "" for none
	grains      string     // the grains file, "" for none
	defaults    *yaml.Node // its roster_defaults, nil for none
	res         convert.Result
	head        []string
	entries     []*entry
	minions     []*minion // nil without a roster
	groups      []*group
	pillar      *pillars // nil without -pillar
}

// ConvertTop converts the highstate dir/top.sls gives: one circuit for each
// distinct list of SLS files, in the order Salt runs them. With a salt-ssh
// roster, each circuit runs on the minions top.sls gives exactly that list;
// without one ("" for roster), on hosts left to a variable. With a pillar
// tree too (pillar, "" for none), each minion's pillar is written as host
// data, and states read it from there.
func ConvertTop(dir, roster, pillar string) (convert.Result, error) {
	return ConvertTopMaster(dir, roster, pillar, "")
}

// ConvertTopMaster is ConvertTop with the roster_defaults of the Salt
// master config master ("" for none) under each roster entry's settings.
func ConvertTopMaster(dir, roster, pillar, master string) (convert.Result, error) {
	return ConvertTopGrains(dir, roster, pillar, master, "")
}

// ConvertTopGrains is ConvertTopMaster with each roster minion's grains read
// from grains ("" for none), as salt '*' grains.items --out=json prints
// them, to match grain targets with.
func ConvertTopGrains(dir, roster, pillar, master, grains string) (convert.Result, error) {
	tp, err := readTop(dir, roster, pillar, master, grains)
	if err != nil {
		return convert.Result{}, err
	}
	return tp.write()
}

func readTop(dir, roster, pillar, master, grains string) (*top, error) {
	tp := &top{dir: dir, roster: roster, master: master, grains: grains, res: convert.Result{Unit: "state", NotesOnce: true}}
	if grains != "" && roster == "" {
		return nil, errors.New("-grains needs -roster: grains are each minion's, and the roster names the minions")
	}
	if master != "" {
		if roster == "" {
			return nil, errors.New("-master-config needs -roster: only its roster_defaults is read, and they're settings for the roster's minions")
		}
		if err := tp.readDefaults(); err != nil {
			return nil, err
		}
	}
	var un unrendered
	if roster != "" {
		err := tp.readRoster()
		switch {
		case errors.As(err, &un):
			why := un.why + "; Salt renders it before reading its minions, so no host is written from it, and each circuit's hosts are a variable to set"
			if pillar != "" {
				why += ", and no minion's pillar is compiled"
			}
			tp.add(true, "roster", roster, 0, why)
		case err != nil:
			return nil, err
		}
		if err := tp.setGrains(); err != nil {
			return nil, err
		}
	}
	doc, err := readYAML(filepath.Join(dir, "top.sls"), dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, fmt.Errorf("no top.sls in %s; to convert one SLS without it, name it with -sls", dir)
	case errors.As(err, &un):
		why := un.why + "; Salt renders it for each minion, and the converter doesn't guess what that gives, so no circuit is written from it"
		if pillar != "" {
			why += ", nor any minion's pillar"
		}
		tp.add(true, "top.sls", "top.sls", 0, why)
		return tp, nil
	case err != nil:
		return nil, err
	}
	for i := 0; i+1 < len(doc.Content); i += 2 {
		k, v := doc.Content[i], doc.Content[i+1]
		if k.Value != "base" {
			tp.add(true, "environment "+k.Value, "top.sls", k.Line, "is an environment other than base; which environments Salt reads, and how it merges their top files, is set in the master config, which the converter doesn't read, so its targets aren't converted")
			continue
		}
		if v.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("top.sls line %d: base isn't a mapping of targets", v.Line)
		}
		for j := 0; j+1 < len(v.Content); j += 2 {
			tp.entries = append(tp.entries, readEntry(v.Content[j], v.Content[j+1], tp.minions != nil))
		}
	}
	if pillar != "" {
		if roster == "" {
			return nil, errors.New("-pillar needs -roster: Salt compiles pillar for each minion, and the roster names them")
		}
		if tp.minions != nil {
			// Before top.sls is resolved: its pillar targets match on it.
			if err := tp.readPillar(pillar); err != nil {
				return nil, err
			}
			for _, m := range tp.minions {
				if m.pillar = tp.pillar.of[m.id].data; m.pillar == nil {
					m.noPillar = fmt.Sprintf("targets by pillar, and %s's pillar isn't compiled (see its note)", m.id)
				}
			}
		}
	}
	tp.resolve()
	return tp, nil
}

// setGrains gives each roster minion its grains from the grains file, or
// why it has none.
func (tp *top) setGrains() error {
	var all map[string]map[string]any
	if tp.grains != "" {
		var err error
		if all, err = readGrains(tp.grains); err != nil {
			return err
		}
	}
	for _, m := range tp.minions {
		g, ok := all[m.id]
		switch {
		case tp.grains == "":
			m.noGrains = "targets by grain, which converts only with -grains, each minion's grains as salt '*' grains.items --out=json prints them"
		case !ok:
			m.noGrains = fmt.Sprintf("targets by grain, and %s has no grains in %s", m.id, tp.grains)
		case g == nil:
			m.noGrains = fmt.Sprintf("targets by grain, and %s has no grains in %s (it isn't a mapping of grains)", m.id, tp.grains)
		default:
			m.grains = g
		}
		m.noPillar = "targets by pillar, which converts only with -pillar"
	}
	return nil
}

// unrendered is a top file or roster Salt renders with something the
// converter doesn't, and why.
type unrendered struct{ path, why string }

func (e unrendered) Error() string { return e.path + " " + e.why }

// readYAML reads a top file or roster, which Salt renders with Jinja then
// YAML, as a mapping: a regular file in the state or pillar tree root, or
// one named on the command line (root "", readRegular).
func readYAML(path, root string) (*yaml.Node, error) {
	b, err := readRegular(path, path, root, maxSLS)
	if err != nil {
		return nil, err
	}
	text := string(b)
	first, _, _ := strings.Cut(text, "\n")
	switch {
	case strings.HasPrefix(first, "#!") && strings.TrimSpace(first[2:]) != "yaml":
		return nil, unrendered{path, fmt.Sprintf("starts with the renderer line %s, and only YAML converts", strings.TrimSpace(first))}
	case strings.Contains(text, "{%") || strings.Contains(text, "{{") || strings.Contains(text, "{#"):
		return nil, unrendered{path, "has Jinja, which the converter doesn't render in a top file or roster yet"}
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("%s isn't YAML the converter can read: %w", path, err)
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s isn't a mapping", path)
	}
	if anchored(doc.Content[0]) {
		return nil, fmt.Errorf("%s uses YAML anchors or aliases, which the converter doesn't read yet", path)
	}
	return doc.Content[0], nil
}

// matchers are Salt's top file matchers, salt/matchers/*_match.py, by why
// one stays for review when the converter resolves it against a roster.
var matchers = map[string]string{
	"compound": "", "glob": "", "list": "", "pcre": "", "ipcidr": "",
	"grain": "", "grain_pcre": "", "pillar": "", "pillar_pcre": "", "pillar_exact": "",
	"compound_pillar_exact": "has match: compound_pillar_exact, which a top file can't use: salt/matchers/compound_pillar_exact_match.py has no match function, only the master's mmatch",
	"nodegroup":             "targets a nodegroup, which the master config defines, and the converter doesn't read it",
	"range":                 "targets by range, which asks a range server",
	"data":                  "targets by the minion's data store, which the converter can't read",
	"cache":                 "targets by the master's cache, which the converter can't read",
	"resource":              "targets Salt resources, which the converter doesn't read",
	"managing_minion":       "targets Salt resources, which the converter doesn't read",
}

// readEntry reads one target and its list: SLS names, and match: to name
// the matcher, compound unless one does (confirm_top.py).
func readEntry(k, v *yaml.Node, resolving bool) *entry {
	e := &entry{target: k.Value, match: "compound", line: k.Line}
	stay := func(why string) {
		if e.why == "" {
			e.why = why
		}
	}
	if _, ok := text1(k); !ok {
		stay("isn't text to Salt's YAML loader, so Salt matches no minion with it")
	}
	items := v.Content
	switch v.Kind {
	case yaml.ScalarNode:
		items = []*yaml.Node{v}
	case yaml.SequenceNode:
	default:
		stay("isn't a list of SLS files")
	}
	for _, it := range items {
		if s, ok := text1(it); ok {
			switch {
			case strings.ContainsAny(s, "*?["):
				stay(fmt.Sprintf("names SLS files by the pattern %s, which Salt matches against its file server's list, and the converter doesn't yet", s))
			case !slsName.MatchString(s):
				stay(fmt.Sprintf("names %q, which isn't an SLS name", s))
			default:
				e.sls = append(e.sls, s)
			}
			continue
		}
		if it.Kind == yaml.MappingNode && len(it.Content) == 2 && it.Content[0].Value == "match" {
			if m, ok := text1(it.Content[1]); ok {
				e.match = m
				continue
			}
		}
		stay(fmt.Sprintf("has the item %s (line %d), and the converter reads only SLS names and match:", show(it), it.Line))
	}
	why, ok := matchers[e.match]
	switch {
	case !ok:
		stay(fmt.Sprintf("has match: %s, which isn't a matcher Salt has", e.match))
	case e.match == "compound_pillar_exact" || resolving && why != "":
		stay(why)
	}
	e.show = showTarget(e.target, e.match)
	return e
}

var digits = regexp.MustCompile(`^[0-9]+$`)

// readRoster reads a flat salt-ssh roster: minion ID to the host, or to its
// settings (salt/roster/flat.py, salt/utils/roster_matcher.py get_data).
func (tp *top) readRoster() error {
	doc, err := readYAML(tp.roster, "")
	if err != nil {
		return err
	}
	tp.minions = []*minion{}
	for i := 0; i+1 < len(doc.Content); i += 2 {
		k, v := doc.Content[i], doc.Content[i+1]
		// salt-ssh reaches a minion without a host by its ID (salt/client/ssh).
		m := &minion{id: k.Value, host: k.Value, line: k.Line}
		switch {
		case v.Kind == yaml.ScalarNode && v.Tag != "!!null":
			v = &yaml.Node{Kind: yaml.MappingNode, Content: []*yaml.Node{{Kind: yaml.ScalarNode, Value: "host"}, v}}
		case v.Kind == yaml.MappingNode && (len(v.Content) > 0 || tp.defaults != nil):
		default:
			tp.add(false, "minion "+m.id, tp.roster, m.line, "has no host or settings, so salt-ssh skips it, and so does the converter")
			continue
		}
		// roster_defaults first, then the entry's own settings over them, key
		// by key: dict.update in get_data, salt/utils/roster_matcher.py.
		if tp.defaults != nil {
			d := &yaml.Node{Kind: yaml.MappingNode}
			for j := 0; j+1 < len(tp.defaults.Content); j += 2 {
				set := false
				for i := 0; i+1 < len(v.Content); i += 2 {
					set = set || v.Content[i].Value == tp.defaults.Content[j].Value
				}
				if !set {
					d.Content = append(d.Content, tp.defaults.Content[j:j+2]...)
				}
			}
			r, n := len(m.review), len(m.notes)
			m.settings(d)
			for i := r; i < len(m.review); i++ {
				m.review[i] += " (from roster_defaults in " + tp.master + ")"
			}
			for i := n; i < len(m.notes); i++ {
				m.notes[i] += " (from roster_defaults in " + tp.master + ")"
			}
		}
		m.settings(v)
		tp.minions = append(tp.minions, m)
	}
	slices.SortFunc(tp.minions, func(a, b *minion) int { return strings.Compare(a.id, b.id) })
	var unset, ids []string
	for _, m := range tp.minions {
		for f, v := range map[string]string{"user": m.user, "port": m.port, "priv": m.priv} {
			if v == "" && !slices.Contains(unset, f) {
				unset = append(unset, f)
			}
		}
		if m.user == "" || m.port == "" || m.priv == "" {
			ids = append(ids, m.id)
		}
	}
	if len(ids) > 0 {
		slices.Sort(unset)
		from := "the master config's roster_defaults, which -master-config reads, or else "
		if tp.master != "" {
			from = ""
		}
		tp.add(false, "roster", tp.roster, 0, fmt.Sprintf("leaves %s unset for %s; salt-ssh fills them from %sits ssh_user, ssh_port and ssh_priv options, by default root, 22 and salt-ssh.rsa in the master's pki_dir; the converter assumed root, through var.ssh_user, port 22, and the key in var.ssh_private_key_file", listed(unset...), listed(ids...), from))
	}
	return nil
}

// readDefaults reads roster_defaults, and nothing else, from the master
// config, which Salt reads as plain YAML, with no renderer
// (_read_conf_file in salt/config/__init__.py).
func (tp *top) readDefaults() error {
	b, err := readRegular(tp.master, tp.master, "", maxSLS)
	if err != nil {
		return err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return fmt.Errorf("%s isn't YAML the converter can read: %w", tp.master, err)
	}
	if len(doc.Content) == 0 {
		return nil
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return fmt.Errorf("%s isn't a mapping", tp.master)
	}
	conf, _ := filepath.Glob(filepath.Join(filepath.Dir(tp.master), "master.d", "*.conf"))
	others := len(conf) > 0
	for i := 0; i+1 < len(root.Content); i += 2 {
		k, v := root.Content[i], root.Content[i+1]
		switch k.Value {
		case "include", "default_include":
			others = true
		case "roster_defaults":
			switch {
			case v.Tag == "!!null":
			case v.Kind != yaml.MappingNode:
				return fmt.Errorf("%s line %d: roster_defaults isn't a mapping", tp.master, v.Line)
			case anchored(v):
				return fmt.Errorf("%s line %d: roster_defaults uses YAML anchors or aliases, which the converter doesn't read yet", tp.master, v.Line)
			case len(v.Content) > 0:
				tp.defaults = v
			}
		}
	}
	if others {
		// master_config in salt/config/__init__.py: an included file's
		// roster_defaults replaces this one's whole.
		tp.add(false, "master config", tp.master, 0, "names other files Salt reads after it, with include or default_include, or there are some in master.d beside it, and a roster_defaults in one of them replaces this file's; the converter reads only "+tp.master)
	}
	return nil
}

// settings reads a minion's roster settings, by the names salt-ssh 3008.6
// reads them by: Single's arguments and kwargs in salt/client/ssh/__init__.py.
// A value that could be a secret is never copied, nor written in a reason.
func (m *minion) settings(v *yaml.Node) {
	for j := 0; j+1 < len(v.Content); j += 2 {
		f, x := v.Content[j].Value, v.Content[j+1]
		switch f {
		case "host":
			h, ok := text1(x)
			if !ok {
				m.review = append(m.review, "sets host to something other than text, so salt-ssh can't reach it by that")
				continue
			}
			m.host = h
		case "user":
			m.user = x.Value
		case "port":
			// salt-ssh hands ssh Port= as it reads it, and none for 0; YAML
			// reads an unquoted 0022 as octal, 18, and ssh a quoted one as 22.
			n, err := strconv.Atoi(x.Value)
			if x.Kind != yaml.ScalarNode || !digits.MatchString(x.Value) || x.Value[0] == '0' || err != nil || n > 65535 {
				m.review = append(m.review, "sets port to something other than a number from 1 to 65535 without a leading 0, which salt-ssh and the converter could read differently")
				continue
			}
			m.port = x.Value
		case "priv":
			if x.Value == "agent-forwarding" {
				m.review = append(m.review, "logs in through ssh agent forwarding (priv: agent-forwarding); set the circuit's login yourself")
				continue
			}
			m.priv = x.Value
		case "sudo":
			b, ok := boolOf(x)
			if !ok {
				m.review = append(m.review, "sets sudo to something the converter can't read as true or false the same way Salt does")
			}
			m.sudo = b
		case "passwd":
			m.review = append(m.review, "has a password (passwd), which the converter never copies into a circuit; log in with a key, and give sudo a password with become_password_file if it needs one")
		case "priv_passwd":
			m.review = append(m.review, "has a passphrase for its key (priv_passwd), which the converter never copies into a circuit; give Conn3x a key it can read without one")
		case "sudo_user":
			m.review = append(m.review, fmt.Sprintf("runs Salt as %s through sudo (sudo_user), and the circuit's steps run as root", x.Value))
		case "ssh_options", "minion_opts", "set_path", "cmd_umask", "ssh_pre_hook", "ssh_pre_flight", "ssh_pre_flight_args", "winrm":
			m.review = append(m.review, fmt.Sprintf("sets %s, which changes how salt-ssh reaches the host or runs Salt there, and isn't carried over", f))
		case "tty", "timeout", "thin_dir", "identities_only", "keepalive", "keepalive_interval", "keepalive_count_max", "mine", "mine_functions", "relenv", "disable_wipe", "remote_port_forwards", "ssh_python_env":
			m.notes = append(m.notes, fmt.Sprintf("sets %s, which only tunes salt-ssh itself, so it isn't carried over", f))
		default:
			m.notes = append(m.notes, fmt.Sprintf("sets %s, which the converter doesn't know as a salt-ssh roster setting, so it isn't carried over", f))
		}
	}
}

// resolve gives each minion the SLS files of every target that matches it,
// in top-file order (BaseHighState.top_matches in salt/state.py), and
// groups minions by that list, as render_highstate reads it: an SLS named
// again is rendered once. Without a roster, each target's list is a group.
func (tp *top) resolve() {
	byList := map[string]*group{}
	put := func(sls []string, m *minion, target string) {
		var l []string
		for _, s := range sls {
			if !slices.Contains(l, s) {
				l = append(l, s)
			}
		}
		if len(l) == 0 {
			return
		}
		key := strings.Join(l, " ")
		g := byList[key]
		if g == nil {
			g = &group{sls: l}
			byList[key] = g
			tp.groups = append(tp.groups, g)
		}
		if m != nil {
			g.minions = append(g.minions, m)
		} else {
			g.targets = append(g.targets, target)
		}
	}
	for _, e := range tp.entries {
		if e.why != "" || tp.minions == nil {
			continue
		}
		var sure, unsure, whys []string
		for _, m := range tp.minions {
			r, why := e.matches(m)
			switch r {
			case yes:
				sure = append(sure, m.id)
			case unknown:
				unsure = append(unsure, m.id)
				if !slices.Contains(whys, why) {
					whys = append(whys, why)
				}
			}
		}
		if len(unsure) > 0 {
			e.why = strings.Join(whys, "; ")
			if len(sure) > 0 {
				e.why += "; it matches at least " + listed(sure...)
			}
			continue
		}
		e.hits = sure
		for _, m := range tp.minions {
			if slices.Contains(sure, m.id) {
				m.sls = append(m.sls, e.sls...)
			}
		}
	}
	if tp.minions == nil {
		for _, e := range tp.entries {
			if e.why == "" {
				put(e.sls, nil, e.show)
			}
		}
	}
	for _, m := range tp.minions {
		put(m.sls, m, "")
	}
	used := map[string]int{}
	for _, g := range tp.groups {
		g.name = convert.Unique(convert.Slug(strings.Join(g.sls, "_")), used)
	}
}

type tri int8

const (
	no tri = iota
	yes
	unknown
)

func of(b bool) tri {
	if b {
		return yes
	}
	return no
}

// matches says whether e matches m, as the matcher Salt's confirm_top
// picks would, or why it can't know.
func (e *entry) matches(m *minion) (tri, string) {
	switch e.match {
	case "glob":
		return of(fnmatch(e.target, m.id)), ""
	case "list":
		return of(inList(e.target, m.id)), ""
	case "pcre":
		return pcre(e.target, m.id)
	case "ipcidr":
		e.addr = true
		return ipcidr(e.target, m)
	case "grain":
		return e.byData('G', 'g', e.target, ":", m)
	case "grain_pcre":
		return e.byData('G', 'p', e.target, ":", m)
	case "pillar":
		return e.byData('I', 'g', e.target, ":", m)
	case "pillar_pcre":
		return e.byData('I', 'p', e.target, ":", m)
	case "pillar_exact":
		return e.byData('I', 'e', e.target, ":", m)
	}
	return e.compound(m)
}

// inList is salt/matchers/list_match.py on a string target, quirks and all:
// "a, b" doesn't list b.
func inList(tgt, id string) bool {
	return strings.Contains(tgt, ","+id+",") || strings.HasPrefix(tgt, id+",") || strings.HasSuffix(tgt, ","+id) || id == tgt
}

// pcre is salt/matchers/pcre_match.py: Python's re.match, anchored at the
// start only.
func pcre(tgt, id string) (tri, string) {
	if why := convert.UnprovableRegexp("pattern", tgt); why != "" {
		why, _, _ = strings.Cut(why, ";")
		return unknown, "is a pcre target that " + why
	}
	re, err := regexp.Compile(`^(?:` + tgt + `)`)
	if err != nil {
		return unknown, "is a pcre target Go can't compile: " + err.Error()
	}
	return of(re.MatchString(id)), ""
}

// ipcidr is salt/matchers/ipcidr_match.py, with the minion's roster host as
// its only address: the converter can't know the others.
func ipcidr(tgt string, m *minion) (tri, string) {
	var net netip.Prefix
	addr, err := netip.ParseAddr(tgt)
	if err != nil {
		if net, err = netip.ParsePrefix(tgt); err != nil || net != net.Masked() {
			return unknown, fmt.Sprintf("has the ipcidr target %s, which isn't an address or network the converter reads", tgt)
		}
	}
	host, err := netip.ParseAddr(m.host)
	if err != nil {
		return unknown, fmt.Sprintf("matches by address, and %s's roster host %s isn't an IP address", m.id, m.host)
	}
	if addr.IsValid() {
		return of(addr == host), ""
	}
	return of(net.Contains(host)), ""
}

// compound is salt/matchers/compound_match.py: each word is matched, and
// what's left, True and False with and, or, not and parentheses, is
// evaluated as Python does. A word the roster can't settle is unknown, and
// the evaluation is Kleene's, so a minion matched either way still is.
func (e *entry) compound(m *minion) (tri, string) {
	bad := func(why string) (tri, string) {
		return unknown, fmt.Sprintf("isn't a compound target Salt can read (%s), so Salt matches no minion with it", why)
	}
	var toks []string
	var whys []string
	for _, w := range strings.Fields(e.target) {
		switch w {
		case "and", "or", "not", "(", ")":
			if len(toks) == 0 {
				if w != "(" && w != "not" {
					return bad("it starts with " + w)
				}
			} else {
				last := toks[len(toks)-1]
				if last == "(" && (w == "and" || w == "or") {
					return bad(w + " follows (")
				}
				if w == "not" && last != "and" && last != "or" && last != "(" {
					toks = append(toks, "and")
				}
			}
			toks = append(toks, w)
			continue
		}
		r, why := e.word(w, m)
		toks = append(toks, string(rune('0'+r)))
		if r == unknown && !slices.Contains(whys, why) {
			whys = append(whys, why)
		}
	}
	p := &parser{toks: toks}
	r, ok := p.or()
	if !ok || p.i != len(toks) {
		return bad("its and, or, not and parentheses don't make an expression")
	}
	return r, strings.Join(whys, "; ")
}

// word matches one word of a compound target, by its engine: the letter
// before @, as parse_target in salt/utils/minions.py reads it.
func (e *entry) word(w string, m *minion) (tri, string) {
	engine, delim, pattern := parseWord(w)
	switch engine {
	case 0:
		return of(fnmatch(pattern, m.id)), ""
	case 'L':
		return of(inList(pattern, m.id)), ""
	case 'E':
		return pcre(pattern, m.id)
	case 'S':
		e.addr = true
		return ipcidr(pattern, m)
	case 'G':
		return e.byData('G', 'g', pattern, delim, m)
	case 'P':
		return e.byData('G', 'p', pattern, delim, m)
	case 'I':
		return e.byData('I', 'g', pattern, delim, m)
	case 'J':
		return e.byData('I', 'p', pattern, delim, m)
	case 'N':
		return unknown, "names a nodegroup, which the master config defines, and the converter doesn't read it"
	case 'R':
		return unknown, "targets by range, which asks a range server"
	}
	return unknown, "targets Salt resources, which the converter doesn't read"
}

// parser evaluates a compound target's words, with Python's precedence:
// not, then and, then or.
type parser struct {
	toks []string
	i    int
}

func (p *parser) peek() string {
	if p.i < len(p.toks) {
		return p.toks[p.i]
	}
	return ""
}

func (p *parser) or() (tri, bool) {
	a, ok := p.and()
	for ok && p.peek() == "or" {
		p.i++
		var b tri
		b, ok = p.and()
		switch {
		case a == yes || b == yes:
			a = yes
		case a == unknown || b == unknown:
			a = unknown
		}
	}
	return a, ok
}

func (p *parser) and() (tri, bool) {
	a, ok := p.not()
	for ok && p.peek() == "and" {
		p.i++
		var b tri
		b, ok = p.not()
		switch {
		case a == no || b == no:
			a = no
		case a == unknown || b == unknown:
			a = unknown
		}
	}
	return a, ok
}

func (p *parser) not() (tri, bool) {
	if p.peek() != "not" {
		return p.atom()
	}
	p.i++
	a, ok := p.not()
	if a != unknown {
		a = yes - a
	}
	return a, ok
}

func (p *parser) atom() (tri, bool) {
	t := p.peek()
	p.i++
	switch t {
	case "(":
		a, ok := p.or()
		if !ok || p.peek() != ")" {
			return 0, false
		}
		p.i++
		return a, true
	case "0", "1", "2":
		return tri(t[0] - '0'), true
	}
	return 0, false
}

// add records an issue on the whole conversion, written at the top.
func (tp *top) add(review bool, task, file string, line int, reason string) {
	i := convert.Issue{Task: task, File: file, Line: line, Reason: reason}
	if review {
		tp.res.Review = append(tp.res.Review, i)
	} else {
		tp.res.Notes = append(tp.res.Notes, i)
	}
	where := file
	if line > 0 {
		where = fmt.Sprintf("%s line %d", file, line)
	}
	tp.head = append(tp.head, fmt.Sprintf("TODO(convert): %s (%s) %s.", task, where, reason))
}

// listed lists names as a, b and c.
func listed(names ...string) string {
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

// login is how a circuit logs in to the minions ms: a setting they all
// share, or a variable, and a reason for each they don't agree on.
func login(ms []*minion) (on, []string) {
	var whys []string
	common := func(what string, get func(*minion) string) (string, bool) {
		var vals []string
		unset := false
		for _, m := range ms {
			switch v := get(m); {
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
				vals = append(vals, "Salt's default")
			}
			whys = append(whys, fmt.Sprintf("have different %s (%s); a circuit logs in to all its hosts the same way, so split them into one circuit each", what, strings.Join(vals, ", ")))
		}
		return "", false
	}
	hosts := map[string]cty.Value{}
	sudo := 0
	for _, m := range ms {
		hosts[m.id] = cty.StringVal(m.host)
		if m.sudo {
			sudo++
		}
	}
	o := on{hosts: hclwrite.TokensForValue(cty.ObjectVal(hosts))}
	user, userOK := common("users", func(m *minion) string { return m.user })
	if userOK {
		o.login = append(o.login, [2]any{"user", hclwrite.TokensForValue(cty.StringVal(user))})
	} else {
		o.login = append(o.login, [2]any{"user", ident1("var.ssh_user")})
	}
	if port, ok := common("ports", func(m *minion) string { return m.port }); ok {
		o.login = append(o.login, [2]any{"port", ident1(port)})
	}
	if priv, ok := common("keys", func(m *minion) string { return m.priv }); ok {
		o.login = append(o.login, [2]any{"private_key_file", hclwrite.TokensForValue(cty.StringVal(priv))})
	} else {
		o.login = append(o.login, [2]any{"private_key_file", ident1("var.ssh_private_key_file")})
	}
	// salt-ssh runs Salt as the user it logs in as, through sudo with sudo:
	// True; its default user is root, which the variable stands for.
	switch sudo {
	case len(ms):
		o.become = true
	case 0:
		o.become = !userOK
	default:
		o.become = true
		whys = append(whys, "mix sudo and no sudo; a circuit runs all its hosts' steps as the same user, so split them into one circuit each")
	}
	return o, whys
}

// write converts each group into a circuit, under one header.
func (tp *top) write() (convert.Result, error) {
	for _, e := range tp.entries {
		switch {
		case e.why != "":
			tp.add(true, "target "+e.show, "top.sls", e.line, e.why)
		case tp.minions != nil && len(e.hits) == 0:
			tp.add(false, "target "+e.show, "top.sls", e.line, "matches no minion in the roster")
		case e.addr:
			tp.add(false, "target "+e.show, "top.sls", e.line, "is matched on each minion's roster host only; Salt matches every address a minion has, such as a second interface's, so check no other minion has one in the range")
		case e.grain:
			tp.add(false, "target "+e.show, "top.sls", e.line, grainsNote(tp.grains))
		}
	}
	if tp.minions == nil && len(tp.groups) > 0 {
		without := "-roster"
		if tp.roster != "" {
			without = "the roster's minions"
		}
		tp.add(false, "top.sls", "top.sls", 0, "is converted without "+without+", so each circuit's hosts are a variable to set; a minion two targets match needs one circuit with the states of both, in top-file order, where these run in no set order")
	}
	for _, m := range tp.minions {
		if len(m.sls) == 0 {
			tp.add(false, "minion "+m.id, tp.roster, m.line, "isn't in any circuit: no target in top.sls that converts matches it")
		}
	}
	if err := tp.writePillar(); err != nil {
		return convert.Result{}, err
	}
	var circuits []byte
	var vars []string
	needs := map[string]bool{}
	for _, g := range tp.groups {
		pv := &pillarView{}
		if tp.pillar != nil {
			pv.of = tp.pillar.of
		}
		for _, m := range g.minions {
			pv.hosts = append(pv.hosts, m.id)
		}
		t := loadAll(tp.dir, g.sls, g.name+"_facts", pv)
		var o on
		var title string
		if g.minions == nil {
			vars = append(vars, g.name+"_hosts", fmt.Sprintf("Hosts top.sls gives the Salt states %s, with the target %s, as name = address.", strings.Join(g.sls, ", "), listed(quote(g.targets)...)))
			o = on{hosts: ident1("var." + g.name + "_hosts"), login: [][2]any{{"user", ident1("var.ssh_user")}, {"private_key_file", ident1("var.ssh_private_key_file")}}, become: true}
			title = "the targets " + listed(quote(g.targets)...)
		} else {
			var ids []string
			for _, m := range g.minions {
				ids = append(ids, m.id)
				for _, r := range m.review {
					t.fileIssue("minion "+m.id, tp.roster, m.line, r)
				}
				for _, n := range m.notes {
					tp.add(false, "minion "+m.id, tp.roster, m.line, n)
				}
			}
			title = listed(ids...)
			var whys []string
			o, whys = login(g.minions)
			for _, why := range whys {
				t.fileIssue("minions "+title, tp.roster, 0, why)
			}
		}
		for _, a := range o.login {
			if v := string(a[1].(hclwrite.Tokens).Bytes()); strings.HasPrefix(v, "var.") {
				needs[v] = true
			}
		}
		chunks, err := t.compile()
		if err != nil {
			return convert.Result{}, err
		}
		f := hclwrite.NewEmptyFile()
		f.Body().AppendNewline()
		what := "The SLS file " + g.sls[0]
		if len(g.sls) > 1 {
			what = "The SLS files " + listed(g.sls...) + ", in that order"
		}
		convert.Comment(f.Body(), fmt.Sprintf("%s, which top.sls gives %s.", what, title))
		t.circuit(f.Body(), g.name, o, chunks)
		circuits = append(circuits, f.Bytes()...)
		tp.res.Converted += t.res.Converted
		// An SLS in several circuits is in the summary once for each, by name.
		for _, i := range t.res.Review {
			i.Task = "circuit " + g.name + ", " + i.Task
			tp.res.Review = append(tp.res.Review, i)
		}
		for _, i := range t.res.Notes {
			i.Task = "circuit " + g.name + ", " + i.Task
			tp.res.Notes = append(tp.res.Notes, i)
		}
		for p, b := range t.res.Files {
			if tp.res.Files == nil {
				tp.res.Files = map[string][]byte{}
			}
			tp.res.Files[p] = b
		}
	}
	f := hclwrite.NewEmptyFile()
	body := f.Body()
	from := "the Salt top file top.sls"
	if tp.roster != "" {
		from += " and the roster " + tp.roster
	}
	convert.Comment(body, fmt.Sprintf("Converted from %s by conn3x convert salt.", from))
	convert.Comment(body, "Search for TODO(convert) to find what still needs a person.")
	convert.Comment(body, "Salt carries on past a failed state that nothing requires; a circuit runs no later step once one fails.")
	for _, h := range tp.head {
		body.AppendNewline()
		convert.Comment(body, h)
	}
	// OpenTofu resolves provider::conn3x:: functions, such as the pillar's
	// hostdata, only for a provider named in required_providers.
	if bytes.Contains(circuits, []byte("provider::conn3x::")) {
		body.AppendNewline()
		rp := body.AppendNewBlock("terraform", nil).Body().AppendNewBlock("required_providers", nil).Body()
		rp.SetAttributeValue("conn3x", cty.ObjectVal(map[string]cty.Value{"source": cty.StringVal("terraform.io/builtin/conn3x")}))
	}
	if needs["var.ssh_user"] {
		vars = append(vars, "ssh_user", "User Conn3x logs in as.")
	}
	if needs["var.ssh_private_key_file"] {
		vars = append(vars, "ssh_private_key_file", "Private key Conn3x logs in with.")
	}
	for i := 0; i < len(vars); i += 2 {
		body.AppendNewline()
		b := body.AppendNewBlock("variable", []string{vars[i]}).Body()
		typ := "string"
		if strings.HasSuffix(vars[i], "_hosts") {
			typ = "map(string)"
		}
		b.SetAttributeRaw("type", ident1(typ))
		b.SetAttributeValue("description", cty.StringVal(vars[i+1]))
	}
	tp.res.HCL = hclwrite.Format(append(f.Bytes(), circuits...))
	return tp.res, nil
}

func quote(ss []string) []string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = fmt.Sprintf("%q", s)
	}
	return out
}

// grainsNote is the note on a target matched on the grains file.
func grainsNote(file string) string {
	return "is matched on the grains in " + file + ", as they were when you collected them; if a minion's grains change, such as after an OS upgrade, convert again"
}
