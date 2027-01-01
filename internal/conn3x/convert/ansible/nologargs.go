// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	_ "embed"
	"maps"
	"strconv"
	"strings"
	"sync"
)

// noLogArgsText is every module Ansible can load, from ansible-core and
// the collections scripts/gen_ansible_nolog.py read, with the arguments
// its argspec marks no_log (#2220). It's text, read once, as a map
// literal this size would cost far more of the binary.
//
//go:embed nologargs.txt
var noLogArgsText string

// noLogArgs is each fully qualified module's arguments, its collection's
// shared ones too. The text's form is in scripts/gen_ansible_nolog.py.
var noLogArgs = sync.OnceValue(func() map[string]map[string]bool {
	t := map[string]map[string]bool{}
	var names []string
	var sets [][]string
	num := func(s string) int {
		n, err := strconv.ParseInt(s, 36, 32)
		if err != nil {
			panic("nologargs.txt: " + err.Error()) // generated: a test reads it whole
		}
		return int(n)
	}
	coll, prev := "", ""
	var shared []string
	for _, line := range strings.Split(noLogArgsText, "\n") {
		f := strings.Split(line, "\t")
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
		case strings.HasPrefix(line, "!"):
			names = strings.Split(line[1:], ",")
		case strings.HasPrefix(line, "%"), strings.HasPrefix(line, "?"):
			// Kept under keys no module's name can be (noLogEnvs, routedAway).
			set := map[string]bool{}
			for _, n := range strings.Split(line[1:], ",") {
				if line[0] == '%' {
					n = strings.ToUpper(n) // matched in any case (envSignal)
				}
				set[n] = n != ""
			}
			t[line[:1]] = set
		case strings.HasPrefix(line, "="):
			var set []string
			for _, i := range strings.Split(line[1:], ",") {
				if i != "" {
					set = append(set, names[num(i)])
				}
			}
			sets = append(sets, set)
		case strings.HasPrefix(line, "@"):
			coll, prev, shared = f[0][1:], "", sets[num(f[1])]
		default:
			name := prev[:num(f[0])] + f[1]
			args := map[string]bool{}
			add := func(set []string) {
				for _, a := range set {
					// A ^ marks a suboption's: the module has some, which
					// the key "^" records (moduleSignal).
					if s, ok := strings.CutPrefix(a, "^"); ok {
						args[s], args["^"] = true, true
					} else {
						args[a] = true
					}
				}
			}
			if len(f) > 2 {
				add(sets[num(f[2])])
			}
			// Its own, without its collection's, under = (moduleOwnNoLogArgs).
			t["="+coll+"."+name] = maps.Clone(args)
			add(shared)
			t[coll+"."+name] = args
			prev = name
		}
	}
	return t
})

// moduleNoLogArgs is the arguments the module a task names, as written,
// may hide, and whether it's a module the table knows. A bare name, or
// ansible.legacy's, is ansible.builtin's, or where its routing sends it,
// which the table holds as ansible.builtin's too: a collections: keyword,
// which could send it elsewhere, already withholds every name, as does a
// library/ beside the playbook.
func moduleNoLogArgs(name string) (map[string]bool, bool) { return lookupNoLog(name, "") }

// moduleOwnNoLogArgs is moduleNoLogArgs without the arguments the module's
// collection shares: what this module's own argspec, and what it imports,
// hides.
func moduleOwnNoLogArgs(name string) map[string]bool {
	args, _ := lookupNoLog(name, "=")
	return args
}

// lookupNoLog is moduleNoLogArgs from the table's entries under prefix.
func lookupNoLog(name, prefix string) (map[string]bool, bool) {
	// A name the table lacks walks all of it: keep each answer, as a
	// playbook of thousands of set_fact tasks asks for one again and
	// again (#2220 rescan 60, D14). Callers only read the map.
	key := prefix + "\x00" + name
	noLogMu.Lock()
	r, done := noLogMemo[key]
	noLogMu.Unlock()
	if done {
		return r.args, r.ok
	}
	if worked != nil {
		worked(1)
	}
	args, ok := lookupNoLogOnce(name, prefix)
	noLogMu.Lock()
	if len(noLogMemo) > 1<<14 {
		noLogMemo = map[string]noLogAnswer{}
	}
	noLogMemo[key] = noLogAnswer{args, ok}
	noLogMu.Unlock()
	return args, ok
}

// noLogAnswer is lookupNoLog's answer for a name.
type noLogAnswer struct {
	args map[string]bool
	ok   bool
}

var (
	noLogMu   sync.Mutex
	noLogMemo = map[string]noLogAnswer{}
)

// lookupNoLogOnce is lookupNoLog, looked up.
func lookupNoLogOnce(name, prefix string) (map[string]bool, bool) {
	if bare, ok := strings.CutPrefix(name, "ansible.legacy."); ok {
		name = bare
	}
	short := !strings.Contains(name, ".")
	if short {
		name = "ansible.builtin." + name
	}
	args, ok := noLogArgs()[prefix+name]
	if !ok && short && !routedAway(strings.TrimPrefix(name, "ansible.builtin.")) {
		// One Ansible can't find, which the converter still translates as
		// a collection's, as win_powershell is: every module of that name.
		bare := strings.TrimPrefix(name, "ansible.builtin.")
		for fq, a := range noLogArgs() {
			if strings.HasSuffix(fq, "."+bare) && strings.HasPrefix(fq, prefix) && (prefix != "" || !strings.HasPrefix(fq, "=")) {
				args, ok = maps.Clone(args), true
				if args == nil {
					args = map[string]bool{}
				}
				maps.Copy(args, a)
			}
		}
	}
	return args, ok
}

// noLogEnvs is every environment variable a no_log argument falls back
// to, as google.cloud's service_account_contents does to
// GCP_SERVICE_ACCOUNT_CONTENTS: an environment: that sets one gives a
// module that secret (#2220 rescan 41).
func noLogEnvs() map[string]bool { return noLogArgs()["%"] }

// routedAway reports whether ansible-core routes ansible.builtin's name to
// a collection that wasn't installed when the table was made, as it does
// junos_config: the converter can't know that module's arguments.
func routedAway(name string) bool { return noLogArgs()["?"][name] }
