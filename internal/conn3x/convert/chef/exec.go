// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package chef

import (
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"github.com/opentofu/opentofu/internal/conn3x/convert/chef/ruby"
	"github.com/opentofu/opentofu/internal/conn3x/modules/schedule"
)

// What Cinc 19.4.46 did with the guards cookbook, in
// testdata/guards.cinc.json, is behind each note and reason here that
// says what Chef does:
//
//   - Any not_if that succeeds, or any only_if that fails, skips the
//     command, and so does creates, whatever the guards say.
//   - Chef runs a command, and a guard, in / unless cwd says otherwise.
//   - An execute's guards inherit its cwd, environment and user, as
//     guard_interpreter :execute, its default, has them; with :default,
//     bash's default, they inherit none of them. A guard's own cwd: or
//     environment: replaces what it would inherit.
//   - guard_interpreter :bash runs the guard with bash, inheriting them.
//   - bash runs the code with no -e or other flags set, so it goes on past
//     a failing line, as bash -c does; execute runs a string with sh -c.
//   - With user, Chef keeps chef-client's own HOME.

const wo = "; a command step's command, environment and guards are in plans and state, so pass the secret in stdin_wo, from an ephemeral variable, and have the command read it from standard input"

var (
	userName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]*\$?$`)
	uidText  = regexp.MustCompile(`^[0-9]+$`)
)

// onlyIfOnly is why a command whose only guards are only_if stays for
// review. TestGuardsMatchCinc still checks the step it would have been.
const onlyIfOnly = "has only only_if guards, which say when it may run, not when it's done: a command step checks its guards again after the command runs and fails while they still say to run it, so one that stays true, such as which docker, would fail every apply; add a not_if or creates that holds once the command has done its job"

// commandStep converts an execute or bash resource, titled title, with
// the guards in its block, to a command step. A command step runs its
// command once, and then only while its guards don't hold, so one with no
// guard stays for review, as Chef runs it on every converge. With handler,
// it's the command block of a handler Chef's notifications run instead,
// whatever its actions.
func commandStep(kind, title string, actions []string, g given, guards []ruby.Stmt, handler bool) (step, string) {
	switch {
	case handler:
	case actions != nil && len(actions) == 0:
		return step{}, ""
	case len(actions) > 1:
		return step{}, fmt.Sprintf("has actions %s, where the converter takes one", syms(actions))
	case len(actions) == 1 && actions[0] == "nothing":
		return step{}, ""
	case len(actions) == 1 && actions[0] != "run":
		return step{}, fmt.Sprintf("has action :%s, which the converter doesn't convert", actions[0])
	}
	switch {
	case title == "":
		return step{}, "has an empty name"
	case convert.LooksSecret(title) || convert.CommandURLSecret(title):
		return step{}, "has a name that looks like it holds a secret, such as a password in a URL; move the secret out of it"
	}
	cmd := title
	if kind == "execute" {
		if v, line, ok := g.take("command"); ok {
			if !plain(v) {
				return step{}, fmt.Sprintf("gives command something other than plain text at line %d, such as a list of arguments, which Chef runs with no shell", line)
			}
			cmd = v.Str
		}
	} else {
		v, line, ok := g.take("code")
		switch {
		case !ok:
			return step{}, "has no code, which Chef needs"
		case !plain(v):
			return step{}, fmt.Sprintf("gives code something other than plain text at line %d", line)
		}
		cmd = v.Str
	}
	switch {
	case strings.TrimSpace(cmd) == "":
		return step{}, "has an empty command"
	case strings.ContainsRune(cmd, 0):
		return step{}, "has a NUL byte in its command, which a command step can't pass to sh"
	case convert.LooksSecret(cmd) || credentialCommand(cmd):
		return step{}, "has a command that looks like it holds a secret, such as a password in a URL or an API token" + wo
	}
	if kind == "bash" {
		cmd = "bash -c " + convert.Shq(cmd)
	}
	cwd := "/"
	if v, line, ok := g.take("cwd"); ok {
		var why string
		if cwd, why = cleanPath(v, "cwd", line); why != "" {
			return step{}, why
		}
	}
	user := ""
	if v, line, ok := g.take("user"); ok {
		switch {
		case plain(v) && userName.MatchString(v.Str):
			user = v.Str
		case v.Kind == ruby.Int || plain(v) && uidText.MatchString(v.Str):
			// runuser -u looks the user up by name only (util-linux on
			// Debian 13 and Rocky Linux 10: "user 65534 does not exist").
			return step{}, fmt.Sprintf("gives user a numeric uid at line %d, which a command step's runuser doesn't take; give the user's name", line)
		default:
			return step{}, fmt.Sprintf("gives user something other than a user's name or uid at line %d", line)
		}
	}
	env, why := envOf(g, "environment", "sets environment")
	if why != "" {
		return step{}, why
	}
	if v, line, ok := g.take("returns"); ok && (v.Kind != ruby.Int || v.Int != 0) {
		return step{}, fmt.Sprintf("sets returns at line %d to something other than 0, and a command step fails on any other exit status", line)
	}
	// inherit is whether the guards get the resource's cwd, environment and
	// user; bash is whether they run with bash.
	inherit, bash := kind == "execute", false
	if v, line, ok := g.take("guard_interpreter"); ok {
		switch {
		case v.Kind == ruby.Symbol && v.Str == "default":
			inherit = false
		case v.Kind == ruby.Symbol && v.Str == "bash":
			inherit, bash = true, true
		case v.Kind == ruby.Symbol && v.Str == "execute" && kind == "execute":
		default:
			return step{}, fmt.Sprintf("sets guard_interpreter at line %d to something other than :default or :bash", line)
		}
	}
	var creates string
	if v, line, ok := g.take("creates"); ok {
		if creates, why = cleanPath(v, "creates", line); why != "" {
			return step{}, why
		}
	}
	if handler {
		switch {
		case len(guards) > 0:
			return step{}, fmt.Sprintf("has %s at line %d, which Chef checks when notified too, and a command handler has no guards", an(guards[0].Name), guards[0].Line)
		case creates != "":
			return step{}, "has creates, which Chef checks when notified too, and a command handler has no guards"
		}
		st := step{block: "command", attrs: []attr{{k: "command", v: cty.StringVal("cd " + convert.Shq(cwd) + " || exit; " + cmd)}}}
		return withRunAs(st, user, env), ""
	}
	if len(guards) > 0 && inherit && user != "" {
		return step{}, fmt.Sprintf("runs as %s, and Chef runs its %s at line %d as that user too, where a command step's unless runs as the login", quote(user), guards[0].Name, guards[0].Line)
	}
	var pre []string
	if creates != "" {
		pre = []string{"[ -e " + convert.Shq(creates) + " ]"}
	}
	unless, notIfs, why := skipIf(guards, pre, inherit, bash, cwd, env)
	if why != "" {
		return step{}, why
	}
	if creates == "" && len(guards) == 0 {
		return step{}, "has no not_if, only_if or creates; Chef runs it on every converge, a command step only once"
	}
	st := step{block: "command", attrs: []attr{{k: "command", v: cty.StringVal("cd " + convert.Shq(cwd) + " || exit; " + cmd)}}}
	if len(guards) == 0 {
		st.attrs = append(st.attrs, attr{k: "creates", v: cty.StringVal(creates)})
	} else {
		st.attrs = append(st.attrs, attr{k: "unless", v: cty.StringVal(unless)})
	}
	st = withRunAs(st, user, env)
	st.creates = creates
	if creates != "" && (schedule.Cron{Name: path.Base(creates)}).Path() == creates {
		st.notes = append(st.notes, fmt.Sprintf("creates names %s, a file in /etc/cron.d, so the command likely writes a cron job there, which the converter can't see; check what it writes, and make it a cron step if it's a job.", quote(creates)))
	}
	st.notes = slices.Insert(st.notes, len(st.notes)-1, "Where the command ran and its not_if, only_if or creates still say to run it, Chef runs it again on the next converge; Conn3x fails the step.")
	if notIfs == 0 {
		return st, onlyIfOnly
	}
	return st, ""
}

// withRunAs gives st, a command step or handler, the user and environment
// its command runs with, and the notes every command takes.
func withRunAs(st step, user string, env map[string]string) step {
	if user != "" {
		st.attrs = append(st.attrs, attr{k: "user", v: cty.StringVal(user)})
		st.notes = append(st.notes, "Chef runs the command as this user with chef-client's own HOME, as Cinc did with root's; a command step runs it through runuser, which sets the user's own HOME. Set HOME in environment if the command needs chef-client's.")
	}
	if len(env) > 0 {
		m := map[string]cty.Value{}
		for k, v := range env {
			m[k] = cty.StringVal(v)
		}
		st.attrs = append(st.attrs, attr{k: "environment", v: cty.MapVal(m)})
	}
	st.notes = append(st.notes, "Chef stops the command after 3600 seconds, its default timeout; a command step has no timeout to set.")
	return st
}

// guardTerm is a not_if or only_if as a term of the step's unless, which
// runs in / with the step's environment, as the login. Chef runs each
// guard in a shell of its own, so each term does too: there, a syntax
// error, set -e or a bare exit is that guard's alone, never the unless's.
func guardTerm(gd ruby.Stmt, inherit, bash bool, cwd string, env map[string]string) (string, string) {
	k := gd.Name
	if len(gd.Args) == 0 || len(gd.Args) > 2 || !plain(gd.Args[0]) || len(gd.Args) == 2 && gd.Args[1].Kind != ruby.Hash {
		return "", fmt.Sprintf("gives %s something other than a command in plain text at line %d", k, gd.Line)
	}
	text := gd.Args[0].Str
	switch {
	case strings.TrimSpace(text) == "":
		return "", fmt.Sprintf("has an empty %s command at line %d", k, gd.Line)
	case strings.ContainsRune(text, 0):
		return "", fmt.Sprintf("has a NUL byte in its %s at line %d, which a command step can't pass to sh", k, gd.Line)
	case convert.LooksSecret(text) || credentialCommand(text):
		return "", fmt.Sprintf("has %s at line %d that looks like it holds a secret; a command step's guards are in plans and state, and stdin_wo never reaches them, so keep the secret out of them", an(k), gd.Line)
	}
	gcwd, genv := "/", map[string]string(nil)
	if inherit {
		gcwd, genv = cwd, env
	}
	if len(gd.Args) == 2 {
		opts := given{v: map[string]ruby.Value{}, line: map[string]int{}}
		h := gd.Args[1]
		for i, key := range h.Keys {
			if key.Kind != ruby.Symbol {
				return "", fmt.Sprintf("gives %s an option at line %d that isn't a symbol", k, gd.Line)
			}
			opts.v[key.Str], opts.line[key.Str] = h.Items[i], gd.Line
			opts.order = append(opts.order, key.Str)
		}
		if _, _, ok := opts.take("user"); ok {
			return "", fmt.Sprintf("runs its %s at line %d as another user, where the step's guard runs as the login", k, gd.Line)
		}
		if v, line, ok := opts.take("cwd"); ok {
			var why string
			if gcwd, why = cleanPath(v, k+"'s cwd", line); why != "" {
				return "", why
			}
		}
		if _, ok := opts.v["environment"]; ok {
			var why string
			if genv, why = envOf(opts, "environment", "gives its "+k+" an environment"); why != "" {
				return "", why
			}
		}
		for _, o := range opts.order {
			if _, ok := opts.v[o]; ok {
				return "", fmt.Sprintf("gives %s the option %s at line %d, which the converter doesn't convert", k, quote(o), gd.Line)
			}
		}
	}
	if !maps.Equal(genv, env) {
		return "", fmt.Sprintf("has %s at line %d that Chef runs with an environment other than the resource's, where the step's guard gets the resource's; give the guard the resource's environment", an(k), gd.Line)
	}
	shell := "sh"
	if bash {
		shell = "bash"
	}
	term := shell + " -c " + convert.Shq(text)
	if gcwd != "/" {
		term = "( cd " + convert.Shq(gcwd) + " || exit; " + term + " )"
	}
	return term, ""
}

// skipIf is shell text, run in /, that succeeds where Chef skips the
// resource: where any only_if fails, or any not_if, or any of pre,
// succeeds. Chef checks the only_ifs, then the not_ifs, and stops at the
// first that skips, so no guard runs here that Chef wouldn't run; pre,
// creates, comes last. n counts the terms that say it's done: the not_ifs
// and pre.
func skipIf(guards []ruby.Stmt, pre []string, inherit, bash bool, cwd string, env map[string]string) (text string, n int, why string) {
	var notIf, onlyIf []string
	for _, gd := range guards {
		term, why := guardTerm(gd, inherit, bash, cwd, env)
		if why != "" {
			return "", 0, why
		}
		if gd.Name == "not_if" {
			notIf = append(notIf, term)
		} else {
			onlyIf = append(onlyIf, term)
		}
	}
	var terms []string
	switch len(onlyIf) {
	case 0:
	case 1:
		terms = []string{"! " + onlyIf[0]}
	default:
		terms = []string{"! ( " + strings.Join(onlyIf, " && ") + " )"}
	}
	terms = append(append(terms, notIf...), pre...)
	return "cd / || exit; " + strings.Join(terms, " || "), len(notIf) + len(pre), ""
}

// cleanPath is v, given to prop at line, as an absolute, clean path.
func cleanPath(v ruby.Value, prop string, line int) (string, string) {
	switch {
	case plain(v) && strings.ContainsRune(v.Str, 0):
		return "", fmt.Sprintf("gives %s a path with a NUL byte at line %d", prop, line)
	case !plain(v) || v.Str == "" || strings.Contains(v.Str, `\`) || !path.IsAbs(v.Str) || path.Clean(v.Str) != v.Str:
		return "", fmt.Sprintf("gives %s something other than an absolute, clean path at line %d", prop, line)
	case convert.LooksSecret(v.Str):
		return "", fmt.Sprintf("gives %s a path at line %d that looks like it holds a secret, which a command step would put in plans and state", prop, line)
	}
	return v.Str, ""
}

// envOf takes the environment key from g as variable names and plain text,
// or says why it can't, with what, such as "sets environment", saying
// where.
func envOf(g given, key, what string) (map[string]string, string) {
	v, line, ok := g.take(key)
	if !ok {
		return nil, ""
	}
	if v.Kind != ruby.Hash {
		return nil, fmt.Sprintf("%s to something other than a hash of variable names and text at line %d", what, line)
	}
	env := map[string]string{}
	for i, k := range v.Keys {
		val := v.Items[i]
		switch {
		case !plain(k) || !convert.EnvName.MatchString(k.Str) || !plain(val):
			return nil, fmt.Sprintf("%s to something other than a hash of variable names and text at line %d", what, line)
		case strings.ContainsRune(val.Str, 0):
			return nil, fmt.Sprintf("%s at line %d with a NUL byte in %s, which a command step can't pass", what, line, quote(k.Str))
		case convert.Secretish(k.Str):
			return nil, fmt.Sprintf("%s at line %d with %s, a name that looks like a secret's%s", what, line, quote(k.Str), wo)
		case convert.LooksSecret(val.Str):
			return nil, fmt.Sprintf("%s at line %d with %s set to a value that looks like a secret%s", what, line, quote(k.Str), wo)
		}
		env[k.Str] = val.Str
	}
	if len(env) == 0 {
		return nil, ""
	}
	return env, ""
}

// an is the guard k with its article.
func an(k string) string {
	if k == "only_if" {
		return "an only_if"
	}
	return "a " + k
}
