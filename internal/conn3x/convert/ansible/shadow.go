// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"fmt"
	"maps"
	"slices"

	"gopkg.in/yaml.v3"
)

// Ansible looks a notify up among all of a play's handlers, the roles'
// included, and runs the last one loaded with that name, then every one
// listening for it. A role's roles list entry loads its handlers before
// the play's, and an import_role or include_role after them. A role's
// circuit only has its own handlers, and the play's circuits only the
// play's, so a role call is refused where that would run another handler.

// handlerSet is the names and listen topics of a list of handlers.
type handlerSet struct{ names, listens map[string]bool }

// handlersOf reads a handlers list.
func handlersOf(nodes []*yaml.Node) handlerSet {
	s := handlerSet{names: map[string]bool{}, listens: map[string]bool{}}
	for _, h := range nodes {
		m := mapping(h)
		if n := scalar(m["name"]); n != "" {
			s.names[n] = true
		}
		for _, l := range listOf(m["listen"]) {
			s.listens[l] = true
		}
	}
	return s
}

// notifiesIn adds what tasks written in file notify to c.playNotifies,
// those in blocks and in the files import_tasks and include_tasks read
// included. A file it can't read before the run goes in c.playUnread, as
// one that may notify anything.
func (c *converter) notifiesIn(nodes []*yaml.Node, file string, stack []string) {
	for _, n := range nodes {
		m := mapping(n)
		for _, k := range []string{"block", "rescue", "always"} {
			c.notifiesIn(seq(m[k]), file, stack)
		}
		for _, name := range listOf(m["notify"]) {
			c.playNotifies[name] = true
		}
		switch mod, args := moduleOf(m); mod {
		case "import_tasks", "include_tasks", "include":
			// Only the file matters here, not what the task sets on it.
			sub, tasks, why := c.importFile(&yaml.Node{Kind: yaml.MappingNode}, args, file, stack)
			if why != "" {
				if c.playUnread == "" {
					c.playUnread = fmt.Sprintf("%s line %d", file, n.Line)
				}
				continue
			}
			c.notifiesIn(tasks, sub, append(slices.Clone(stack), sub))
		}
	}
}

// shadowWhy says why a call to r would run another handler than Ansible
// does, or "" when it wouldn't.
func (c *converter) shadowWhy(call *roleCall, r *convertedRole) string {
	how := "from its roles list"
	if call.task {
		mod, _ := moduleOf(mapping(call.node))
		how = "with " + mod
	}
	for _, n := range slices.Sorted(maps.Keys(r.notified)) {
		switch {
		case !call.task && c.playHandlers.names[n]:
			return fmt.Sprintf("runs the role %s %s, whose tasks notify %q, a handler the play defines too: Ansible runs the play's %q, loaded after the role's, and the role's circuit would run the role's", call.role, how, hideName(n), hideName(n))
		case c.playHandlers.listens[n]:
			return fmt.Sprintf("runs the role %s %s, whose tasks notify %q, which a handler of the play listens for: Ansible runs that handler too, and the role's circuit can't notify it", call.role, how, hideName(n))
		}
	}
	// shortcut: an include_role's handlers count from where its role runs, so a
	// play that flushes a notify before then runs its own; refused all the same.
	for _, n := range slices.Sorted(maps.Keys(c.playNotifies)) {
		switch {
		case call.task && r.handlers.names[n] && c.playHandlers.names[n]:
			return fmt.Sprintf("runs the role %s %s, and the play notifies %q, a handler the role defines too: Ansible runs the role's %q, loaded after the play's, and the play's circuit would run the play's", call.role, how, hideName(n), hideName(n))
		case r.handlers.listens[n]:
			return fmt.Sprintf("runs the role %s %s, and the play notifies %q, which a handler of the role listens for: Ansible runs that handler too, and the play's circuit can't notify it", call.role, how, hideName(n))
		}
	}
	if c.playUnread == "" {
		return ""
	}
	// A needless refusal is safe; a wrong handler isn't.
	for _, n := range slices.Sorted(maps.Keys(r.handlers.names)) {
		if call.task && c.playHandlers.names[n] {
			return fmt.Sprintf("runs the role %s %s, and the play includes tasks at %s that can't be read before the run, so they may notify %q, a handler the role defines too: Ansible would run the role's %q, loaded after the play's, and the play's circuit the play's", call.role, how, c.playUnread, hideName(n), hideName(n))
		}
	}
	if l := slices.Sorted(maps.Keys(r.handlers.listens)); len(l) > 0 {
		n := l[0]
		return fmt.Sprintf("runs the role %s %s, and the play includes tasks at %s that can't be read before the run, so they may notify %q, which a handler of the role listens for: Ansible would run that handler too, and the play's circuit can't notify it", call.role, how, c.playUnread, hideName(n))
	}
	return ""
}
