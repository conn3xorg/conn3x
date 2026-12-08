// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package salt

import (
	"path"
	"regexp"
	"strings"

	"github.com/zclconf/go-cty/cty"
	"gopkg.in/yaml.v3"
)

// cmdArgs are the cmd.run arguments a command step takes, as cmd.run in
// Salt 3008.6's salt/states/cmd.py and _run_check in salt/state.py read
// them. Any other stays for review.
var cmdArgs = set("cwd", "env", "creates", "unless", "onlyif")

var (
	shellWord = regexp.MustCompile(`^[A-Za-z0-9_./=:@%+-]+$`)
	envName   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

// shq quotes s for sh when it needs it.
func shq(s string) string {
	if shellWord.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// cmdState makes cmd.run a command step and returns its command line.
// Salt runs the command, and each guard, with sh in cwd, which is root's
// home when unset (_run in salt/modules/cmdmod.py), with env exported. It
// skips the command when any onlyif fails, every unless succeeds or every
// creates path exists, where a command step skips it only when all its
// guards hold; so all but a lone creates path become one unless.
func cmdState(d *decl, s *step, name string) (string, string) {
	cwd := "/root"
	if n := d.get("cwd"); n != nil {
		v, ok := text1(n)
		if !ok || !path.IsAbs(v) {
			return "", "sets cwd to something other than an absolute path"
		}
		cwd = v
	}
	// cmdmod fails the state when cwd isn't a directory.
	cd := "cd " + shq(cwd) + " || exit; "
	if n := d.get("env"); n != nil {
		env := map[string]cty.Value{}
		pairs := []*yaml.Node{n}
		if n.Kind == yaml.SequenceNode {
			pairs = n.Content
		}
		for _, p := range pairs {
			for i := 0; p.Kind == yaml.MappingNode && i+1 < len(p.Content); i += 2 {
				v, ok := text1(p.Content[i+1])
				if !ok || !envName.MatchString(p.Content[i].Value) {
					return "", "sets env to something other than variable names and text values"
				}
				env[p.Content[i].Value] = cty.StringVal(v)
			}
			if p.Kind != yaml.MappingNode {
				return "", "sets env to something other than variable names and text values"
			}
		}
		if len(env) > 0 {
			s.attrs = append(s.attrs, [2]any{"environment", cty.MapVal(env)})
		}
	}
	var terms, created []string
	for _, k := range []string{"onlyif", "unless", "creates"} {
		n := d.get(k)
		if n == nil {
			continue
		}
		items := []*yaml.Node{n}
		if n.Kind == yaml.SequenceNode {
			items = n.Content
		}
		var parts []string
		for _, it := range items {
			v, ok := text1(it)
			switch {
			case !ok:
				return "", "sets " + k + " to something other than text or a list of it, such as a fun: call"
			case k == "creates" && !path.IsAbs(v):
				return "", "has a creates path that isn't absolute, which Salt tests from the minion's own directory"
			case k == "creates":
				parts, created = append(parts, "[ -e "+shq(v)+" ]"), append(created, v)
			case strings.ContainsAny(v, "\n#"):
				return "", "has an " + k + " command with more than one line or a #, which the converter doesn't join with the other guards yet"
			default:
				parts = append(parts, "( "+v+" )")
			}
		}
		term := strings.Join(parts, " && ")
		if len(parts) > 1 {
			term = "( " + term + " )"
		}
		if k == "onlyif" {
			term = "! " + term
		}
		terms = append(terms, term)
	}
	onchanges := d.get("onchanges") != nil || d.get("onchanges_any") != nil
	switch {
	case terms == nil && !onchanges:
		return "", "has no creates, unless, onlyif or onchanges; Salt runs it on every highstate, a command step only once"
	case terms != nil && onchanges:
		return "", "uses onchanges with creates, unless or onlyif; Salt runs it only after a change, and a command step also whenever its guards stop holding"
	case len(terms) == 1 && len(created) == 1:
		s.attrs = append(s.attrs, [2]any{"creates", created[0]})
	case terms != nil:
		s.attrs = append(s.attrs, [2]any{"unless", cd + strings.Join(terms, " || ")})
	}
	if terms != nil {
		s.notes = append(s.notes, "Where the command ran and creates, unless and onlyif still say to run it, Salt runs it again on the next highstate; Conn3x fails the step.")
	}
	return cd + name, ""
}
