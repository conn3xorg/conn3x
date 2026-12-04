// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/zclconf/go-cty/cty"
)

// conn3x run fills in {{ name }} in -a from each host's variables, as
// ansible does for an ad-hoc command, so rm -rf /srv/{{ app }} doesn't run
// with the braces as typed (#1745). Only plain names: a filter or any other
// expression is refused before a host runs, rather than sent as typed.
// {% raw %}...{% endraw %}, Ansible's own way to send braces through, as in
// docker ps --format '{% raw %}{{.Names}}{% endraw %}', passes its text on.

var (
	rawBlock    = regexp.MustCompile(`(?s)\{%-?\s*raw\s*-?%\}(.*?)\{%-?\s*endraw\s*-?%\}`)
	templateRef = regexp.MustCompile(`\{\{(.*?)\}\}`)
	plainName   = regexp.MustCompile(`^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(\|\s*quote\s*)?$`)
	tightNames  = regexp.MustCompile(`\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:\|\s*(quote)\s*)?\}\}`)
	shellSafe   = regexp.MustCompile(`^[\w@%+=:,./-]+$`)
)

// templatePart is a piece of a templated text: literal text, or a name to
// fill in.
type templatePart struct {
	text, name string
	quote      bool // {{ name | quote }}: quoted for the shell, as Ansible's quote filter does
}

// parseTemplate splits s into text and names, or says why it can't.
func parseTemplate(s string) ([]templatePart, error) {
	var parts []templatePart
	for s != "" {
		raw := rawBlock.FindStringSubmatchIndex(s)
		ref := templateRef.FindStringSubmatchIndex(s)
		switch {
		case raw != nil && (ref == nil || raw[0] <= ref[0]):
			if err := checkPlain(s[:raw[0]]); err != nil {
				return nil, err
			}
			parts = append(parts, templatePart{text: s[:raw[0]]}, templatePart{text: s[raw[2]:raw[3]]})
			s = s[raw[1]:]
		case ref != nil:
			if err := checkPlain(s[:ref[0]]); err != nil {
				return nil, err
			}
			m := plainName.FindStringSubmatch(s[ref[2]:ref[3]])
			if m == nil {
				return nil, fmt.Errorf("%s isn't a plain variable name; conn3x run fills in {{ name }} and {{ name | quote }} only, so write the value out, or wrap text meant for the host in {%% raw %%}...{%% endraw %%}", s[ref[0]:ref[1]])
			}
			parts = append(parts, templatePart{text: s[:ref[0]]}, templatePart{name: m[1], quote: m[2] != ""})
			s = s[ref[1]:]
		default:
			if err := checkPlain(s); err != nil {
				return nil, err
			}
			parts = append(parts, templatePart{text: s})
			s = ""
		}
	}
	return parts, nil
}

// checkPlain refuses Jinja that isn't {{ name }} or a raw block: a {% %}
// statement, a {# #} comment, or a brace pair left open.
func checkPlain(s string) error {
	for _, open := range []string{"{%", "{#", "{{"} {
		if i := strings.Index(s, open); i >= 0 {
			return fmt.Errorf("%q holds %s, which conn3x run doesn't evaluate; it fills in {{ name }} and {{ name | quote }} only, so wrap text meant for the host in {%% raw %%}...{%% endraw %%}", s, open)
		}
	}
	return nil
}

// fillTemplate fills parts in from a host's variables.
func fillTemplate(parts []templatePart, host string, vars map[string]string) (string, error) {
	var b strings.Builder
	for _, p := range parts {
		if p.name == "" {
			b.WriteString(p.text)
			continue
		}
		v, ok := vars[p.name]
		switch p.name {
		case "inventory_hostname":
			v, ok = host, true
		case "inventory_hostname_short":
			v, _, _ = strings.Cut(host, ".")
			ok = true
		}
		if !ok {
			return "", fmt.Errorf("%s is undefined", p.name)
		}
		if p.quote {
			v = shellQuote(v)
		}
		b.WriteString(v)
	}
	return b.String(), nil
}

// tighten writes a {{ name }} or {{ name | quote }} without spaces, so a
// module's -a split as a shell would keeps it one word.
func tighten(ref string) string {
	m := tightNames.FindStringSubmatch(ref)
	if m[2] != "" {
		return "{{" + m[1] + "|quote}}"
	}
	return "{{" + m[1] + "}}"
}

// shellQuote quotes s for a POSIX shell as Ansible's quote filter does,
// which is Python's shlex.quote: ” for nothing, s itself when every
// character is safe, else s in single quotes, each ' written '"'"'.
func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	if shellSafe.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

// templatedArgs parses every string argument, so a bad template stops the
// run before any host, and returns the ones holding a name to fill in.
func templatedArgs(args map[string]cty.Value) (map[string][]templatePart, error) {
	out := map[string][]templatePart{}
	for k, v := range args {
		if v.IsNull() || !v.IsKnown() || v.Type() != cty.String {
			continue
		}
		parts, err := parseTemplate(v.AsString())
		if err != nil {
			return nil, fmt.Errorf("-a: %s", err)
		}
		for _, p := range parts {
			if p.name != "" || len(parts) > 1 {
				out[k] = parts
				break
			}
		}
	}
	return out, nil
}

// argsFor is args with each templated one filled in for host.
func argsFor(args map[string]cty.Value, tmpl map[string][]templatePart, host string, vars map[string]string) (map[string]cty.Value, error) {
	if len(tmpl) == 0 {
		return args, nil
	}
	out := make(map[string]cty.Value, len(args))
	for k, v := range args {
		out[k] = v
	}
	for k, parts := range tmpl {
		s, err := fillTemplate(parts, host, vars)
		if err != nil {
			return nil, err
		}
		out[k] = cty.StringVal(s)
	}
	return out, nil
}
