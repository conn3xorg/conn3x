// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"github.com/opentofu/opentofu/internal/conn3x/convert/puppet/pp"
)

// What OpenVox 9.5.0 did with the guards fixtures, in
// testdata/guards.openvox.json, is behind each note and reason here that
// says what Puppet does:
//
//   - creates is checked first, then each unless, then each onlyif, and
//     the first that says so skips the command.
//   - The guards run in cwd, with path's PATH and with environment, and a
//     PATH in environment wins over path's.
//   - Without cwd, a command runs in the directory Puppet runs from, which
//     is / for the agent's service.
//   - Commands and guards run with HOME, USER and LOGNAME unset, as root
//     and with user alike.
//   - tries runs the command again after a failure, the guards checked
//     once before the first try.
//   - A guard that exits 127, as for a program that isn't there, fails
//     the resource.
//   - Without path, a command or guard that isn't fully qualified fails
//     the catalog; with path, the first word is looked up on it as a
//     program, so a shell builtin such as export fails the resource.

const (
	execWo       = "; a command step's command, environment and guards are in plans and state, so pass the secret in stdin_wo, from an ephemeral variable, and have the command read it from standard input"
	timeoutNote  = "Puppet stops the command after 300 seconds, its default timeout; a command step has no timeout to set."
	homeNote     = "Puppet runs the command and its guards with HOME, USER and LOGNAME unset, as OpenVox did; a command step passes the login's. Unset them at the front of the command if it reads them."
	userHomeNote = "Puppet runs the command with HOME, USER and LOGNAME unset, as OpenVox did as nobody; a command step runs it through runuser, which sets them to the user's own."
	againNote    = "Where the command ran and its creates, unless or onlyif still say to run it, Puppet runs it again on the next run; Conn3x fails the step."
	retryNote    = "Puppet checks the guards once, as OpenVox did, and tries the command again only while it fails, up to tries times. A command step checks the guards before each try, and also tries again, up to attempts times, when the command succeeds but its guards still don't hold, where Puppet runs it once."
	plainNote    = "Puppet kept this command in its catalog as plain text, and this step writes it, its guards and environment into this circuit file, and keeps them in plans and state too: check they hold no secret, such as a password a tool takes as a plain argument, before you apply."
	cwdNote      = "Puppet runs the command and its guards in the directory it was started from, / for the agent's service, as OpenVox did; this step runs them in /. Set cwd if they need another."
	missingNote  = "Puppet fails the resource when a guard exits 127, as for a program that isn't there, as OpenVox did; the step's unless takes that as the guard failing, so the command runs where an unless exits 127 and is skipped where an onlyif does."
	// maxTries and maxSleep bound tries and try_sleep, to what a retry
	// block takes.
	maxTries      = 1000
	maxSleep      = 86400
	onlyIfOnlyWhy = "has only onlyif guards, which say when it may run, not when it's done: a command step checks its guards again after the command runs and fails while they still say to run it, so one that stays true would fail every apply; add an unless or creates that holds once the command has done its job"
)

var (
	plainWord = regexp.MustCompile(`^[A-Za-z0-9_./+-]+$`)
	envEntry  = regexp.MustCompile(`(?s)^([A-Za-z_][A-Za-z0-9_]*)=(.*)$`)
	// program is a first word Puppet looks up on path.
	program  = regexp.MustCompile(`^[A-Za-z0-9_.+-]+$`)
	execUser = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_.-]*\$?|[0-9]+)$`)
	// shBuiltin are words sh runs itself that hosts have no program for,
	// so Puppet, which looks the first word up on path, fails them.
	shBuiltin = map[string]bool{}
)

func init() {
	for _, w := range strings.Fields(`. : alias break case cd continue do done elif else esac eval exec exit export fi for
		function getopts hash if local read readonly return select set shift source then times trap type ulimit umask
		unalias unset until wait while { } ! [[`) {
		shBuiltin[w] = true
	}
}

// exe is the program Puppet's posix provider takes cmd to run: the first
// word, split at spaces, or what's in quotes at the front.
func exe(cmd string) string {
	if len(cmd) > 1 && (cmd[0] == '"' || cmd[0] == '\'') {
		if i := strings.IndexByte(cmd[1:], cmd[0]); i > 0 {
			return cmd[1 : i+1]
		}
	}
	return strings.Split(cmd, " ")[0]
}

// texts is attribute k as one or more strings, as Puppet takes a string
// or an array of them.
func texts(r *resource, k string) ([]string, bool, string) {
	v, ok := r.attrs[k]
	switch {
	case !ok:
		return nil, false, ""
	case v.Kind == pp.String:
		return []string{v.Str}, true, ""
	case v.Kind != pp.Array:
		return nil, false, "sets " + k + " to something other than text or a list of it"
	}
	var out []string
	for _, it := range v.Items {
		if it.Kind != pp.String {
			return nil, false, "sets " + k + " to something other than text or a list of it"
		}
		out = append(out, it.Str)
	}
	return out, true, ""
}

// unqualified is the first command or guard of the exec r that Puppet
// refuses the catalog for, as it isn't fully qualified and r has no path,
// or "".
func unqualified(r *resource) string {
	if _, ok := r.attrs["path"]; ok || r.why != "" {
		return ""
	}
	if p, ok := r.attrs["provider"]; ok && (p.Kind != pp.String || p.Str != "posix") {
		return ""
	}
	words := []string{exe(r.title)}
	if v, ok := r.attrs["command"]; ok {
		words = nil
		switch {
		case v.Kind == pp.String:
			words = []string{exe(v.Str)}
		case v.Kind == pp.Array && len(v.Items) > 0 && v.Items[0].Kind == pp.String:
			words = []string{v.Items[0].Str}
		}
	}
	for _, k := range []string{"unless", "onlyif"} {
		gs, _, _ := texts(r, k)
		for _, g := range gs {
			words = append(words, exe(g))
		}
	}
	for _, e := range words {
		if !path.IsAbs(e) {
			return "has " + shown(e, "a first word") + " to run, which isn't fully qualified, and no path, so Puppet refuses the catalog"
		}
	}
	return ""
}

// shown is s quoted, for a reason, when it's plain words that can't hold
// a secret, such as a program's name or path, and otherwise what, as a
// word with = in it may be a variable set to one, such as PGPASSWORD=x.
func shown(s, what string) string {
	if !plainWord.MatchString(s) || convert.LooksSecret(s) || credential(s) {
		return what
	}
	return strconv.Quote(s)
}

// secretTitle is whether an exec's title is never shown: one credential
// finds a secret in, or that holds a NAME=value pair.
func secretTitle(t string) bool {
	if credential(t) || convert.LooksSecret(t) {
		return true
	}
	for _, w := range strings.Fields(t) {
		if envEntry.MatchString(strings.TrimLeft(w, `'"`)) {
			return true
		}
	}
	return false
}

// qualify refuses the catalog, as Puppet does, for an exec whose command
// or guard isn't fully qualified when it has no path. Resource defaults
// may give it one, and leave it for review anyway. First, it hides the
// title of an exec with a password on its command line, and leaves it for
// review, before any reason names it.
func (c *catalog) qualify() {
	for _, r := range c.resources {
		if r.typ != "exec" {
			continue
		}
		lines := []string{r.title}
		for _, k := range []string{"command", "unless", "onlyif", "environment"} {
			ts, _, _ := texts(r, k)
			lines = append(lines, strings.Join(ts, " "))
		}
		for _, l := range lines {
			if credential(l) && r.why == "" {
				r.why = "has a command or guard that may pass a secret on its command line, such as a password flag or a variable named like one" + execWo
			}
		}
		if secretTitle(r.title) && r.why == "" {
			r.why = "has a title that holds NAME=value or what may be a secret, which isn't shown; give it a plain title and set command"
		}
	}
	if _, ok := c.defaults["exec"]; ok || c.unknownDefaults != "" {
		return
	}
	for _, r := range c.resources {
		if r.typ == "exec" && !r.inBranch {
			if why := unqualified(r); why != "" {
				c.fail(r.file, r.line, r.ref()+" "+why)
				return
			}
		}
	}
}

// onPath is why Puppet, with path, fails e, the first word of what, which
// it looks up there as a program, where a command step's sh would run it,
// or "".
func onPath(e, what string) string {
	if path.IsAbs(e) || program.MatchString(e) && !shBuiltin[e] {
		return ""
	}
	return "has " + what + " that starts with " + shown(e, "a word") + ", which Puppet looks up on path as a program and fails where there's none, as OpenVox did with export; a command step's sh would run it"
}

// guard is one unless or onlyif as a term of the step's unless. Puppet
// runs each guard alone, so each term has a shell of its own: in a ( )
// beside the others, set -e and a bare exit would mean something else.
func guard(k, g string) (string, string) {
	switch {
	case strings.TrimSpace(g) == "":
		return "", "has an empty " + k
	case strings.ContainsRune(g, 0):
		return "", "has a NUL byte in its " + k + ", which a command step can't pass to sh"
	}
	return "/bin/sh -c " + convert.Shq(g), ""
}

// asHandler is a note on an exec's step said of its handler.
var asHandler = strings.NewReplacer("this step", "this handler", "a command step", "the handler", "the step's unless", "the handler's test")

// exec converts an exec resource to a command step. A command step runs
// its command once, and then only while its guards don't hold, so one with
// no guard stays for review, as Puppet runs it on every run. A refreshonly
// one becomes a command handler instead, through the same checks.
func (c *catalog) exec(r *resource) (string, []attr, string) {
	only := false
	if v, ok := r.attrs["refreshonly"]; ok {
		switch {
		case v.Kind == pp.Bool:
			only = v.Bool
		case v.Kind == pp.String && (v.Str == "true" || v.Str == "false"):
			only = v.Str == "true"
		default:
			return "", nil, "sets refreshonly to something other than true or false"
		}
	}
	switch {
	case only && r.refreshed == "":
		return "", nil, "has refreshonly and nothing refreshes it, so Puppet never runs it"
	case only && r.notifies:
		return "", nil, "has refreshonly and refreshes another resource when it runs, and a handler can't notify"
	case !only && r.refreshed != "":
		return "", nil, "is refreshed by " + r.refreshed + " without refreshonly, so Puppet runs it when its guards say to and again on each refresh, as OpenVox did; a command step runs it once"
	}
	if why := other(r, "command", "creates", "unless", "onlyif", "cwd", "path", "environment", "user", "tries", "try_sleep", "provider", "returns", "logoutput", "refreshonly"); why != "" {
		return "", nil, why
	}
	posix := true
	if p, ok, why := str(r, "provider"); why != "" {
		return "", nil, why
	} else if ok {
		switch p {
		case "posix":
		case "shell":
			posix = false
		default:
			return "", nil, "has a provider other than posix or shell, which the converter doesn't convert"
		}
	}
	if v, ok := r.attrs["returns"]; ok {
		if v.Kind == pp.Array && len(v.Items) == 1 {
			v = v.Items[0]
		}
		if (v.Kind != pp.Int || v.Int != 0) && (v.Kind != pp.String || v.Str != "0") {
			return "", nil, "sets returns to something other than 0, and a command step fails on any other exit status"
		}
	}
	_, hasPath := r.attrs["path"]
	cmd := r.title
	first := exe(cmd)
	if v, ok := r.attrs["command"]; ok {
		switch {
		case v.Kind == pp.String:
			cmd, first = v.Str, exe(v.Str)
		case v.Kind == pp.Array && len(v.Items) > 0 && posix:
			// Puppet runs an array with no shell; quoted, sh hands the
			// program the same words, as convert ansible writes argv.
			words := []string{"exec"}
			for _, w := range v.Items {
				if w.Kind != pp.String {
					return "", nil, "gives command a list with something other than text in it"
				}
				words = append(words, "'"+strings.ReplaceAll(w.Str, "'", `'\''`)+"'")
			}
			cmd, first = strings.Join(words, " "), v.Items[0].Str
		default:
			return "", nil, "gives command something other than text or a list of words"
		}
	}
	switch {
	case strings.TrimSpace(cmd) == "":
		return "", nil, "has an empty command"
	case strings.ContainsRune(cmd, 0):
		return "", nil, "has a NUL byte in its command, which a command step can't pass to sh"
	}
	if posix && hasPath {
		if why := onPath(first, "a command"); why != "" {
			return "", nil, why
		}
	}
	env := map[string]cty.Value{}
	if ps, ok, why := texts(r, "path"); why != "" {
		return "", nil, why
	} else if ok {
		env["PATH"] = cty.StringVal(strings.Join(ps, ":"))
	}
	es, _, why := texts(r, "environment")
	if why != "" {
		return "", nil, why
	}
	for _, e := range es {
		m := envEntry.FindStringSubmatch(e)
		switch {
		case m == nil:
			return "", nil, "sets environment to something other than NAME=value entries"
		case strings.ContainsRune(e, 0):
			return "", nil, "sets environment with a NUL byte in " + m[1] + ", which a command step can't pass"
		// A value that looks like a secret is marked so, and stays for
		// review, before here; a name isn't.
		case convert.Secretish(m[1]):
			return "", nil, "sets environment " + m[1] + ", a name that looks like a secret's" + execWo
		case credential(m[2]):
			return "", nil, "sets environment " + shown(m[1], "a variable") + " to a value that may pass a secret on a command line, such as a password flag" + execWo
		}
		// A PATH here wins over path's, as OpenVox did, with a warning.
		env[m[1]] = cty.StringVal(m[2])
	}
	// The agent's service runs from /, and a command without cwd runs in
	// the directory Puppet runs from.
	cwd, hasCwd := "/", false
	if v, ok, why := str(r, "cwd"); why != "" {
		return "", nil, why
	} else if ok {
		if !path.IsAbs(v) || path.Clean(v) != v {
			return "", nil, "has the cwd " + shown(v, "one") + ", which isn't absolute and clean"
		}
		cwd, hasCwd = v, true
	}
	cd := "cd " + convert.Shq(cwd) + " || exit; "
	user, hasUser, why := str(r, "user")
	if v, ok := r.attrs["user"]; ok && v.Kind == pp.Int {
		user, hasUser, why = strconv.FormatInt(v.Int, 10), true, ""
	}
	if why != "" || hasUser && !execUser.MatchString(user) {
		return "", nil, "gives user something other than a user's name or uid"
	}
	var terms []string
	creates, hasCreates, why := str(r, "creates")
	switch {
	case why != "":
		return "", nil, "gives creates something other than one path, where the converter takes one"
	case hasCreates && (!path.IsAbs(creates) || path.Clean(creates) != creates):
		return "", nil, "has the creates path " + shown(creates, "one") + ", which isn't absolute and clean"
	case hasCreates:
		terms = append(terms, "[ -e "+convert.Shq(creates)+" ]")
	}
	var onlyIf []string
	nGuards := 0
	for _, k := range []string{"unless", "onlyif"} {
		gs, _, why := texts(r, k)
		if why != "" {
			return "", nil, why
		}
		for _, g := range gs {
			term, why := guard(k, g)
			if why == "" && posix && hasPath {
				why = onPath(exe(g), "an "+k)
			}
			if why != "" {
				return "", nil, why
			}
			nGuards++
			if k == "unless" {
				terms = append(terms, term)
			} else {
				onlyIf = append(onlyIf, term)
			}
		}
	}
	switch {
	case only:
		// The handler's command runs the guards, as that user.
	case nGuards > 0 && hasUser:
		return "", nil, "runs as " + user + ", and Puppet runs its unless and onlyif as that user too, where a command step's unless runs as the login"
	case len(terms) == 0 && len(onlyIf) == 0:
		return "", nil, "has no unless, onlyif, creates or refreshonly; Puppet runs it on every run, a command step only once"
	}
	attrs := []attr{{k: "command", v: cty.StringVal(cd + cmd)}}
	doneTerms := len(terms)
	switch len(onlyIf) {
	case 0:
	case 1:
		terms = append(terms, "! "+onlyIf[0])
	default:
		terms = append(terms, "! ( "+strings.Join(onlyIf, " && ")+" )")
	}
	if nGuards == 0 {
		attrs = append(attrs, attr{k: "creates", v: cty.StringVal(creates)})
	} else {
		attrs = append(attrs, attr{k: "unless", v: cty.StringVal(cd + strings.Join(terms, " || "))})
	}
	if hasUser {
		attrs = append(attrs, attr{k: "user", v: cty.StringVal(user)})
	}
	if len(env) > 0 {
		attrs = append(attrs, attr{k: "environment", v: cty.MapVal(env)})
	}
	if why := tries(r); why != "" {
		return "", nil, why
	}
	notes := []string{plainNote, againNote, timeoutNote}
	if only {
		notes = []string{plainNote, timeoutNote}
	}
	if hasUser {
		notes = append(notes, userHomeNote)
	} else {
		notes = append(notes, homeNote)
	}
	if !hasCwd {
		notes = append(notes, cwdNote)
	}
	if nGuards > 0 {
		notes = append(notes, missingNote)
	}
	if r.retry != nil && !only {
		notes = append(notes, retryNote)
	}
	if only && len(r.notifiers) == 0 {
		// What refreshes it holds no resource, so Puppet never runs it.
		r.notes = append(r.notes, neverRuns)
		return "", nil, ""
	}
	if only {
		if r.retry != nil {
			notes = append(notes, handlerRetryNote)
		}
		for _, n := range notes {
			r.notes = append(r.notes, asHandler.Replace(n))
		}
		// The guards fold into the command, and user and environment carry
		// over.
		execHandler(r, cd, cmd, terms, slices.DeleteFunc(attrs, func(a attr) bool { return a.k != "user" && a.k != "environment" }))
		return "", nil, ""
	}
	r.notes = append(r.notes, notes...)
	if doneTerms == 0 {
		return "command", attrs, onlyIfOnlyWhy
	}
	return "command", attrs, ""
}

// tries sets r's retry from tries and try_sleep, or says why it can't.
func tries(r *resource) string {
	n := func(k string, most int64) (int64, bool, string) {
		v, ok := r.attrs[k]
		switch {
		case !ok:
			return 0, false, ""
		case v.Kind == pp.Int && v.Int >= 0 && v.Int <= most:
			return v.Int, true, ""
		case v.Kind == pp.String:
			if i, err := strconv.ParseInt(v.Str, 10, 64); err == nil && i >= 0 && i <= most {
				return i, true, ""
			}
		}
		return 0, false, "sets " + k + " to something other than a whole number from 0 to " + strconv.FormatInt(most, 10)
	}
	try, ok, why := n("tries", maxTries)
	if why == "" && ok && try < 1 {
		why = "sets tries to 0, which Puppet refuses"
	}
	if why != "" {
		return why
	}
	sleep, _, why := n("try_sleep", maxSleep)
	if why != "" {
		return why
	}
	if ok && try > 1 {
		r.retry = []attr{{k: "attempts", v: cty.NumberIntVal(try)}, {k: "delay", v: cty.StringVal(strconv.FormatInt(sleep, 10) + "s")}}
	}
	return ""
}
