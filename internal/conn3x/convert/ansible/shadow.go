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

// notifiesIn adds what the tasks in n, blocks included, notify.
// shortcut: tasks an import_tasks file holds aren't read; read them through
// c.flatten if a playbook needs it.
func notifiesIn(n *yaml.Node, into map[string]bool) {
	if n == nil {
		return
	}
	if n.Kind == yaml.MappingNode {
		for k, v := range mapping(n) {
			if k == "notify" {
				for _, name := range listOf(v) {
					into[name] = true
				}
			}
		}
	}
	for _, e := range n.Content {
		notifiesIn(e, into)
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
			return fmt.Sprintf("runs the role %s %s, whose tasks notify %q, a handler the play defines too: Ansible runs the play's %q, loaded after the role's, and the role's circuit would run the role's", call.role, how, n, n)
		case c.playHandlers.listens[n]:
			return fmt.Sprintf("runs the role %s %s, whose tasks notify %q, which a handler of the play listens for: Ansible runs that handler too, and the role's circuit can't notify it", call.role, how, n)
		}
	}
	// shortcut: an include_role's handlers count from where its role runs, so a
	// play that flushes a notify before then runs its own; refused all the same.
	for _, n := range slices.Sorted(maps.Keys(c.playNotifies)) {
		switch {
		case call.task && r.handlers.names[n] && c.playHandlers.names[n]:
			return fmt.Sprintf("runs the role %s %s, and the play notifies %q, a handler the role defines too: Ansible runs the role's %q, loaded after the play's, and the play's circuit would run the play's", call.role, how, n, n)
		case r.handlers.listens[n]:
			return fmt.Sprintf("runs the role %s %s, and the play notifies %q, which a handler of the role listens for: Ansible runs that handler too, and the play's circuit can't notify it", call.role, how, n)
		}
	}
	return ""
}
