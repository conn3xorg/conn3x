// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"fmt"
	"io"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
)

// Puppet has no inventory: agents check in by certname. -inventory is an
// OpenBolt inventory.yaml (#541, question 2, as the design proposes), the
// nearest thing a Puppet shop keeps, and readInventory is the only place
// that choice lives. A target's name is its certname, as OpenBolt names
// the node it compiles a catalog for (compile in lib/bolt/applicator.rb).
// The key names are OpenBolt's own: version 2's top-level group, groups,
// targets with name, uri and alias (lib/bolt/inventory/group.rb), and the
// ssh transport's host, user, port, private-key, password, run-as and the
// rest (lib/bolt/config/transport/ssh.rb and options.rb), read at
// github.com/OpenVoxProject/openbolt 535aaf94.

// maxInventory bounds the -inventory file.
const maxInventory = 16 << 20

// target is one OpenBolt target, as the converter logs in to it.
type target struct {
	name, host      string
	shown           string // name as reasons show it (masked)
	user, port, key string // "" when unset
	line            int
	review, notes   []string
}

// invTarget is a target as the inventory defines it.
type invTarget struct {
	name, uri string
	config    *yaml.Node // its own config, or nil
	line      int
	defs      int // the groups that define it with a mapping
}

// invGroup is a group: its config, and the targets it lists itself.
type invGroup struct {
	config  *yaml.Node
	targets []string
	has     map[string]bool // targets, as a set
	strs    []*yaml.Node    // targets listed by a string, resolved once every group is read
	groups  []*invGroup
}

type inventory struct {
	path    string
	targets map[string]*invTarget
	aliases map[string]string
	review  []string // why targets may be missing from it
}

// readInventory reads the OpenBolt inventory at path into its targets,
// sorted by name, and why it may be missing some.
func readInventory(path string) ([]*target, []string, error) {
	f, err := convert.OpenRegular(nil, path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxInventory+1))
	if err != nil {
		return nil, nil, err
	}
	if len(b) > maxInventory {
		return nil, nil, fmt.Errorf("%s is larger than %d MiB", path, maxInventory>>20)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, nil, fmt.Errorf("%s isn't YAML the converter can read: %w", path, err)
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, nil, fmt.Errorf("%s isn't an OpenBolt inventory: it isn't a mapping", path)
	}
	if anchored(doc.Content[0]) {
		return nil, nil, fmt.Errorf("%s uses YAML anchors or aliases, which the converter doesn't read yet", path)
	}
	if v := get(doc.Content[0], "version"); v != nil && v.Value != "2" {
		return nil, nil, fmt.Errorf("%s line %d: OpenBolt reads inventory version 2 only", path, v.Line)
	}
	inv := &inventory{path: path, targets: map[string]*invTarget{}, aliases: map[string]string{}}
	top, err := inv.group(doc.Content[0])
	if err != nil {
		return nil, nil, err
	}
	inv.resolve(top)
	var out []*target
	for _, name := range slices.Sorted(maps.Keys(inv.targets)) {
		out = append(out, inv.target(top, inv.targets[name]))
	}
	return out, inv.review, nil
}

// anchored is whether n holds a YAML anchor or alias.
func anchored(n *yaml.Node) bool {
	if n.Anchor != "" || n.Kind == yaml.AliasNode {
		return true
	}
	for _, c := range n.Content {
		if anchored(c) {
			return true
		}
	}
	return false
}

// get is the value of key in the mapping m, or nil.
func get(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

// plugin is whether n is an OpenBolt plugin reference, which OpenBolt
// resolves by running the plugin, or holds one.
func plugin(n *yaml.Node) bool {
	if n == nil {
		return false
	}
	if get(n, "_plugin") != nil {
		return true
	}
	for _, c := range n.Content {
		if plugin(c) {
			return true
		}
	}
	return false
}

// group reads a group, the top-level one first, and its targets
// (Group#initialize in lib/bolt/inventory/group.rb).
func (inv *inventory) group(n *yaml.Node) (*invGroup, error) {
	g := &invGroup{config: get(n, "config"), has: map[string]bool{}}
	if ts := get(n, "targets"); ts != nil {
		if plugin(ts) && ts.Kind != yaml.SequenceNode {
			inv.review = append(inv.review, fmt.Sprintf("line %d lists a group's targets with an OpenBolt plugin, which the converter doesn't run, so they aren't in any circuit", ts.Line))
		} else if ts.Kind == yaml.SequenceNode {
			for _, t := range ts.Content {
				switch {
				case t.Kind == yaml.ScalarNode:
					g.strs = append(g.strs, t)
				case plugin(get(t, "name")) || plugin(get(t, "uri")) || get(t, "_plugin") != nil:
					inv.review = append(inv.review, fmt.Sprintf("line %d defines a target with an OpenBolt plugin, which the converter doesn't run, so it isn't in any circuit", t.Line))
				case t.Kind == yaml.MappingNode:
					name, uri := scalar(get(t, "name")), scalar(get(t, "uri"))
					if name == "" {
						name = uri
					}
					if name == "" {
						return nil, fmt.Errorf("%s line %d: a target has no name or uri", inv.path, t.Line)
					}
					if g.has[name] {
						continue // OpenBolt ignores a duplicate in one group
					}
					it := inv.targets[name]
					if it == nil {
						it = &invTarget{name: name, uri: uri, config: get(t, "config"), line: t.Line}
						inv.targets[name] = it
					}
					it.defs++
					for _, a := range strs(get(t, "alias")) {
						inv.aliases[a] = name
					}
					g.targets, g.has[name] = append(g.targets, name), true
				default:
					return nil, fmt.Errorf("%s line %d: a target isn't a string or a mapping", inv.path, t.Line)
				}
			}
		} else {
			return nil, fmt.Errorf("%s line %d: targets isn't a list", inv.path, ts.Line)
		}
	}
	if gs := get(n, "groups"); gs != nil {
		if gs.Kind != yaml.SequenceNode {
			inv.review = append(inv.review, fmt.Sprintf("line %d lists groups the converter can't read, such as with an OpenBolt plugin, so their targets aren't in any circuit", gs.Line))
			return g, nil
		}
		for _, c := range gs.Content {
			if c.Kind != yaml.MappingNode || plugin(get(c, "targets")) && get(c, "targets").Kind != yaml.SequenceNode {
				inv.review = append(inv.review, fmt.Sprintf("line %d has a group the converter can't read, such as one from an OpenBolt plugin, so its targets aren't in any circuit", c.Line))
				continue
			}
			sub, err := inv.group(c)
			if err != nil {
				return nil, err
			}
			g.groups = append(g.groups, sub)
		}
	}
	return g, nil
}

// resolve turns each target a group lists by a string into a name: one a
// group defines, the target an alias names, or else a new target whose
// name and uri are the string (resolve_string_targets).
func (inv *inventory) resolve(g *invGroup) {
	for _, s := range g.strs {
		name := s.Value
		if _, ok := inv.targets[name]; !ok {
			if a, ok := inv.aliases[name]; ok {
				name = a
			} else {
				inv.targets[name] = &invTarget{name: name, uri: name, line: s.Line}
			}
		}
		if !g.has[name] {
			g.targets, g.has[name] = append(g.targets, name), true
		}
	}
	for _, c := range g.groups {
		inv.resolve(c)
	}
}

// collect is the config of the groups that hold target name, merged as
// OpenBolt merges them: a group's children over it, and of its children
// the earlier over the later (group_collect), or nil when none holds it.
func collect(g *invGroup, name string) map[string]*yaml.Node {
	var kids map[string]*yaml.Node
	for _, c := range g.groups {
		m := collect(c, name)
		if m == nil {
			continue
		}
		if kids == nil {
			kids = map[string]*yaml.Node{}
		}
		for k, v := range m {
			if _, ok := kids[k]; !ok {
				kids[k] = v
			}
		}
	}
	if kids == nil && !g.has[name] {
		return nil
	}
	out := settings(g.config)
	for k, v := range kids {
		out[k] = v
	}
	return out
}

// settings are the ssh settings of config, by name, and its transport,
// under "transport".
func settings(config *yaml.Node) map[string]*yaml.Node {
	out := map[string]*yaml.Node{}
	if get(config, "_plugin") != nil {
		out["config"] = config
		return out
	}
	if t := get(config, "transport"); t != nil {
		out["transport"] = t
	}
	if ssh := get(config, "ssh"); ssh != nil && ssh.Kind == yaml.MappingNode && get(ssh, "_plugin") == nil {
		for i := 0; i+1 < len(ssh.Content); i += 2 {
			out[ssh.Content[i].Value] = ssh.Content[i+1]
		}
	} else if ssh != nil {
		out["ssh"] = ssh
	}
	return out
}

func scalar(n *yaml.Node) string {
	if n == nil || n.Kind != yaml.ScalarNode || n.Tag == "!!null" {
		return ""
	}
	return n.Value
}

func strs(n *yaml.Node) []string {
	if n == nil {
		return nil
	}
	if n.Kind == yaml.ScalarNode {
		return []string{n.Value}
	}
	var out []string
	for _, c := range n.Content {
		out = append(out, c.Value)
	}
	return out
}

// target is how the converter logs in to it: its URI, then its own
// config, then its groups' (Target#host, #user, #port and
// #transport_config in lib/bolt/inventory/target.rb). A value that could
// be a secret is never copied, nor written in a reason.
func (inv *inventory) target(top *invGroup, it *invTarget) *target {
	t := &target{name: it.name, shown: masked(it.name), line: it.line}
	if t.shown != t.name {
		t.review = append(t.review, "has what may be a password in its name, which the converter never shows or copies into a circuit")
		return t
	}
	cfg := collect(top, it.name)
	if cfg == nil {
		cfg = map[string]*yaml.Node{}
	}
	for k, v := range settings(it.config) {
		cfg[k] = v
	}
	if it.defs > 1 {
		// shortcut: OpenBolt merges a target's definitions in several groups
		// (target_collect); read them apart when an inventory needs it.
		t.review = append(t.review, "is defined with settings in more than one group, which OpenBolt merges and the converter doesn't")
		return t
	}
	transport := scalar(cfg["transport"])
	if transport == "" {
		transport = "ssh"
	}
	if it.name == "localhost" {
		transport = "local"
	}
	u := &url.URL{}
	if it.uri != "" {
		s := it.uri
		if !uriScheme.MatchString(s) {
			s = "//" + s
		}
		var err error
		if u, err = url.Parse(s); err != nil {
			t.review = append(t.review, "has a uri the converter can't read")
			return t
		}
	}
	// OpenBolt's remote transport takes the remote scheme or config
	// over any other scheme (Target#transport).
	if u.Scheme != "" && transport != "remote" {
		transport = u.Scheme
	}
	if transport != "ssh" {
		t.review = append(t.review, "connects with OpenBolt's "+transport+" transport, not ssh")
		return t
	}
	if _, ok := u.User.Password(); ok {
		t.review = append(t.review, "has a password in its uri, which the converter never copies into a circuit; log in with a key")
	}
	t.host, t.user = u.Hostname(), u.User.Username()
	if p := u.Port(); p != "" && !portOK(p) {
		t.review = append(t.review, "has a port in its uri other than a number from 1 to 65535")
	} else {
		t.port = p
	}
	if it.name == it.uri && t.name != t.host {
		t.notes = append(t.notes, "has no name, so OpenBolt names it, and Puppet takes its certname, by its whole uri; give it a name that's its certname")
	}
	for _, k := range slices.Sorted(maps.Keys(cfg)) {
		v := cfg[k]
		if plugin(v) {
			t.review = append(t.review, "sets "+k+" with an OpenBolt plugin, which the converter doesn't run")
			continue
		}
		if v.Tag == "!!null" {
			// OpenBolt's validator takes no option without a value
			// (valid_type? in lib/bolt/validator.rb).
			t.review = append(t.review, "sets "+k+" to nothing, which OpenBolt refuses")
			continue
		}
		switch k {
		case "transport":
		case "host":
			if t.host == "" {
				t.host = scalar(v)
			}
		case "user":
			if t.user == "" {
				t.user = scalar(v)
			}
		case "port":
			switch {
			case t.port != "":
			case v.Kind != yaml.ScalarNode || !portOK(v.Value):
				t.review = append(t.review, "sets port to something other than a number from 1 to 65535")
			default:
				t.port = v.Value
			}
		case "private-key":
			if v.Kind == yaml.ScalarNode {
				t.key = v.Value
			} else {
				t.review = append(t.review, "has its private key's contents in the inventory (private-key: key-data), which the converter never copies into a circuit; give Conn3x a key file")
			}
		case "password":
			t.review = append(t.review, "has a password, which the converter never copies into a circuit; log in with a key")
		case "sudo-password":
			t.review = append(t.review, "has a password for run-as (sudo-password), which the converter never copies into a circuit; give become a password with become_password_file if it needs one")
		case "run-as":
			if v.Value != "root" {
				t.review = append(t.review, "runs commands as "+v.Value+" (run-as), and the circuit's steps run as root, as the Puppet agent does")
			}
		case "proxyjump", "native-ssh", "ssh-command", "copy-command", "ssh":
			t.review = append(t.review, "sets "+k+", which changes how OpenBolt reaches the host, and isn't carried over")
		case "run-as-command", "sudo-executable":
			t.notes = append(t.notes, "sets "+k+", which isn't carried over; become runs sudo")
		case "batch-mode", "cleanup", "connect-timeout", "disconnect-timeout", "encryption-algorithms", "extensions",
			"host-key-algorithms", "host-key-check", "interpreters", "kex-algorithms", "load-config", "login-shell",
			"mac-algorithms", "script-dir", "tmpdir", "tty":
			t.notes = append(t.notes, "sets "+k+", which only tunes OpenBolt's own connection, so it isn't carried over")
		default:
			t.notes = append(t.notes, "sets "+k+", which the converter doesn't know as an OpenBolt ssh option, so it isn't carried over")
		}
	}
	if t.host == "" {
		t.review = append(t.review, "has no uri or host, so OpenBolt can't reach it")
	}
	return t
}

// portOK is whether p is a port as written: digits, 1 to 65535, no
// leading 0.
func portOK(p string) bool {
	n, err := strconv.Atoi(p)
	return err == nil && p[0] >= '1' && p[0] <= '9' && strings.Trim(p, "0123456789") == "" && n <= 65535
}

// uriScheme is OpenBolt's test for a uri with a scheme
// (Target.parse_uri in lib/bolt/inventory/target.rb): without one, it
// reads the uri as //uri, so root:pw@db1/:// is user root, password pw.
var uriScheme = regexp.MustCompile(`^[^:]+://`)

// masked is s as the converter shows it: what may be a password, the text
// from the first : that doesn't start :// up to each @, never shown, as
// OpenBolt leaves a uri's password out of a target's safe_name.
func masked(s string) string {
	var b strings.Builder
	for {
		at := strings.IndexByte(s, '@')
		if at < 0 {
			b.WriteString(s)
			return b.String()
		}
		seg := s[:at]
		for i := 0; i < len(seg); i++ {
			if seg[i] == ':' && !strings.HasPrefix(seg[i:], "://") {
				seg = seg[:i+1] + "(hidden)"
				break
			}
		}
		b.WriteString(seg + "@")
		s = s[at+1:]
	}
}
