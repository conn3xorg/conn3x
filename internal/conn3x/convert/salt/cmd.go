// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package salt

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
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
	if why := cmdSecret(d, name); why != "" {
		return "", why
	}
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
		// _run_check in salt/state.py: an empty onlyif or unless list never
		// sets the comment Salt then reads, and all([]) holds for creates.
		if len(items) == 0 && k == "creates" {
			return "", "sets creates to an empty list, which Salt takes as every path there, so it never runs the command"
		}
		if len(items) == 0 {
			return "", "sets " + k + " to an empty list, which Salt 3008.6 fails the state on"
		}
		var parts []string
		for _, it := range items {
			v, ok := text1(it)
			switch {
			case ok && k != "creates" && strings.TrimSpace(v) == "":
				// cmd.retcode fails on it: _log_cmd takes its first word.
				return "", "has an empty " + k + " command, which Salt 3008.6 fails the state on"
			case !ok:
				return "", "sets " + k + " to something other than text or a list of it, such as a fun: call"
			case k == "creates" && !path.IsAbs(v):
				return "", "has a creates path that isn't absolute, which Salt tests from the minion's own directory"
			case k == "creates":
				parts, created = append(parts, "[ -e "+shq(v)+" ]"), append(created, v)
			case strings.ContainsAny(v, "\n#"):
				return "", "has an " + k + " command with more than one line or a #, which the converter doesn't join with the other guards yet"
			case !shellWhole(v):
				// Salt runs it alone and skips or runs on its failure; joined,
				// it breaks the whole unless, which then always runs the command.
				return "", "has an " + k + " command that isn't whole shell text, such as an unclosed quote or a trailing backslash, which would break the other guards it's joined with"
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

// shellWhole says whether s is shell text that stays whole inside ( ... ):
// quotes, backquotes and parentheses closed, no trailing backslash, and
// no ;, | or & at the start or a | or && at the end.
// shortcut: a case pattern's lone ) reads as unclosed and goes to review;
// use a real sh parser if guards like that turn up.
func shellWhole(s string) bool {
	depth := 0
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote == '\'':
			if c == '\'' {
				quote = 0
			}
		case c == '\\':
			if i == len(s)-1 {
				return false
			}
			i++
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"' || c == '`':
			quote = c
		case c == '(':
			depth++
		case c == ')':
			if depth--; depth < 0 {
				return false
			}
		}
	}
	t := strings.TrimSpace(s)
	return quote == 0 && depth == 0 && strings.IndexAny(t, ";|&") != 0 && !strings.HasSuffix(t, "|") && !strings.HasSuffix(t, "&&")
}

// cmdSecret is why a cmd.run state with a credential in it stays for
// review: its command, env or guards would be in plans and state, and a
// command line in ps on the host. It names where, never the value.
func cmdSecret(d *decl, name string) string {
	const wo = "; a command step's command, environment and guards are in plans and state, so pass the secret in stdin_wo, from an ephemeral variable, and have the command read it from standard input"
	if convert.SecretValue.MatchString(name) {
		return "has a command line that looks like it holds a secret, such as a password in a URL or an API token" + wo
	}
	for _, k := range []string{"onlyif", "unless", "creates", "cwd"} {
		if n := d.get(k); n != nil && secretIn(n) {
			article := "a "
			if k == "onlyif" || k == "unless" {
				article = "an "
			}
			return "has " + article + k + " that looks like it holds a secret; a command step's guards and working directory are in plans and state, and stdin_wo never reaches them, so keep the secret out of them"
		}
	}
	n := d.get("env")
	if n == nil {
		return ""
	}
	pairs := []*yaml.Node{n}
	if n.Kind == yaml.SequenceNode {
		pairs = n.Content
	}
	for _, p := range pairs {
		for i := 0; p.Kind == yaml.MappingNode && i+1 < len(p.Content); i += 2 {
			switch k := p.Content[i].Value; {
			case convert.Secretish(k):
				return "sets env " + k + ", a name that looks like a secret's" + wo
			case secretIn(p.Content[i+1]):
				return "sets env " + k + " to a value that looks like a secret" + wo
			}
		}
	}
	return ""
}

// secretIn says whether any text in n looks like a secret (convert.SecretValue).
func secretIn(n *yaml.Node) bool {
	if n.Kind == yaml.ScalarNode {
		return convert.SecretValue.MatchString(n.Value)
	}
	return slices.ContainsFunc(n.Content, secretIn)
}
