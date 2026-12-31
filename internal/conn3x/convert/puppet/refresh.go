// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
)

// What OpenVox 9.5.0 did with the refresh fixtures, in
// testdata/refresh.openvox.json, is behind each note and reason here that
// says what Puppet does:
//
//   - A resource refreshes at its own place in the order, once however
//     many of its notifiers changed, and not at all when none did.
//   - A service with ensure => running is restarted, unless the same run
//     started it.
//   - A service with ensure => stopped isn't restarted or started.
//   - A service without ensure is restarted only while it's running.
//   - A refreshonly exec runs, its guards checked first.
//   - An exec without refreshonly runs when its guards say to, and again
//     when it's refreshed.
//   - A refresh of a class reaches the resources it contains, and not
//     those of a class it only includes.
//   - A refreshed package, exec or service passes the refresh on to
//     what it notifies; a file, user, group, cron, host, yumrepo,
//     apt::source or vcsrepo doesn't, and nor does a class or defined
//     type's instance but through what it contains.

const (
	firstHandler     = "On the first apply the steps that notify this handler are new to Conn3x, so it runs once even where Puppet would find nothing changed."
	handlerRetryNote = "Puppet checks the guards once, as OpenVox did, and tries the command again only while it fails, up to tries times; the handler checks them again before each try."
	neverRuns        = "Puppet never runs this command: it has refreshonly, and what refreshes it holds no resource, so the circuit has nothing for it."
	extraRestart     = "Puppet doesn't restart the service when the same run started it, as OpenVox did; the handler still runs then, so that apply restarts it once more."
)

// keepsRefresh are the types a refresh doesn't pass through, as OpenVox
// recorded in refresh.openvox.json and, for the types from modules,
// passes.openvox.json; it passed one through a package, an exec and a
// service, and any type not recorded is taken to.
var keepsRefresh = map[string]bool{"file": true, "user": true, "group": true,
	"cron": true, "host": true, "yumrepo": true, "apt::source": true, "vcsrepo": true}

// handler is what a refresh of a resource runs, a handler's module block.
type handler struct {
	block string
	attrs []attr
	verb  string // what the flush after it is named for
}

// reload is a restart command that reloads the service through systemctl.
var reload = regexp.MustCompile(`^(?:/usr/bin/|/bin/)?systemctl reload (\S+)$`)

// svcHandler gives the refreshed service r its handler, or says why it
// can't have one. A stopped service has none: Puppet doesn't restart it.
func svcHandler(r *resource, name, ensure string, hasEnsure bool) string {
	if r.notifies {
		return "is refreshed by " + r.refreshed + " and refreshes another resource when Puppet restarts it, and a handler can't notify"
	}
	if len(r.notifiers) == 0 {
		// What refreshes it holds no resource, so nothing ever does.
		return ""
	}
	running := ensure == "running" || ensure == "true"
	if hasEnsure && !running {
		return ""
	}
	action := "restart"
	if !hasEnsure {
		// Puppet restarts it only while it's running.
		action = "try-restart"
	}
	if h, ok, why := text(r, "hasrestart"); why != "" || ok && h != "true" && h != "false" {
		return "sets hasrestart to something other than true or false"
	}
	if cmd, ok, why := text(r, "restart"); why != "" {
		return why
	} else if ok {
		m := reload.FindStringSubmatch(cmd)
		switch {
		case m == nil || m[1] != name && m[1] != name+".service":
			return "has a restart command other than systemctl reload of the service, which the converter doesn't convert"
		case !running:
			return "has a restart command and no ensure, so Puppet reloads it only while it's running, which a handler can't do"
		}
		action = "reload"
	}
	verb := map[bool]string{true: "reload", false: "restart"}[action == "reload"]
	r.handler = &handler{block: "service", verb: verb, attrs: []attr{{k: "name", v: cty.StringVal(name)}, {k: "action", v: cty.StringVal(action)}}}
	r.notes = append(r.notes, firstHandler)
	if running {
		r.notes = append(r.notes, extraRestart)
	}
	return ""
}

// item is what write writes for one resource of the sorted catalog.
type item struct {
	block   string
	attrs   []attr
	why     string
	label   string   // its step's and its handler's
	notify  []string // the handlers its step notifies
	flush   string   // the flush after it
	flushed []string // the resources Puppet refreshes there
	late    []string // those it refreshed earlier, whose handlers the flush runs too
}

// wire settles each resource's step and handler, gives each notifier's
// step a notify, and gives each handler a flush right after its resource,
// where Puppet refreshes it, when no other handler waits there that the
// flush would run early: the rule convert salt and convert chef follow,
// in convert.Pending.
func (c *catalog) wire() []item {
	used := map[string]int{}
	items := make([]item, len(c.sorted))
	at := map[*resource]int{}
	last := -1 // the last item with a step
	for i, r := range c.sorted {
		at[r] = i
		it := &items[i]
		it.block, it.attrs, it.why = c.hostStep(r)
		if it.why == "" && r.notifies && len(r.notifiers) > 0 && !keepsRefresh[r.typ] {
			// Puppet passes a refresh on, and a step changes only for its
			// own changes.
			it.why = "is refreshed by " + r.refreshed + " and refreshes another resource, and Puppet passes a refresh on through a " + r.typ + ", as OpenVox did through a package, an exec and a service, which neither a step nor a handler can"
		}
		if it.why == "" && r.handler != nil {
			for _, n := range r.notifiers {
				if j, ok := at[n]; !ok || items[j].why != "" || items[j].block == "" {
					it.why = "is refreshed by " + n.ref() + ", which has no step in the circuit to notify its handler"
					break
				}
			}
		}
		if it.why != "" {
			r.handler = nil
			continue
		}
		it.label = convert.Unique(convert.Slug(r.typ+"_"+r.title), used)
		if it.block != "" {
			last = i
		}
	}
	notifies := map[*resource][]*resource{}
	for i, r := range c.sorted {
		if r.handler == nil {
			continue
		}
		for _, n := range r.notifiers {
			if j := at[n]; !slices.Contains(notifies[n], r) {
				notifies[n] = append(notifies[n], r)
				items[j].notify = append(items[j].notify, "handler."+items[i].label)
			}
		}
	}
	// group are the handlers placed since the last step, which a flush
	// after the last of them runs in Puppet's order, and late those a
	// step has already passed, which a flush may as well run too.
	var pending convert.Pending[*resource]
	var group, late, early []*resource
	for i, r := range c.sorted {
		if items[i].why != "" {
			continue
		}
		if items[i].block != "" && group != nil {
			for _, g := range group {
				what := map[bool]string{true: "refreshes the service", false: "runs the command"}[g.typ == "service"]
				var others []string
				for _, h := range early {
					if !slices.Contains(group, h) {
						others = append(others, h.ref())
					}
				}
				g.notes = append(g.notes, "Puppet "+what+" at this point in the run; the handler runs at the next flush, or once every step is done, since a flush here would also run the handler of "+convert.And(others)+" early.")
			}
			late, group = append(late, group...), nil
		}
		pending.Add(notifies[r]...)
		if r.handler == nil || i >= last {
			continue
		}
		group = append(group, r)
		var ok bool
		if early, ok = pending.Flush(append(slices.Clone(late), group...)...); ok {
			items[i].flush = convert.Unique(r.handler.verb+"_"+items[i].label, used)
			for _, g := range group {
				items[i].flushed = append(items[i].flushed, g.ref())
			}
			for _, g := range late {
				items[i].late = append(items[i].late, g.ref())
			}
			group, late = nil, nil
		} else if early == nil {
			// Nothing notifies it: no flush, and nothing runs late.
			group = group[:len(group)-1]
		}
	}
	return items
}

// execHandler is the handler of the refreshonly exec r: its command, the
// guards Puppet checks before it folded in front, as a handler takes none.
func execHandler(r *resource, cd, cmd string, terms []string, attrs []attr) {
	if len(terms) > 0 {
		cmd = "if " + strings.Join(terms, " || ") + "; then exit 0; fi; " + cmd
	}
	r.handler = &handler{block: "command", verb: "run", attrs: append([]attr{{k: "command", v: cty.StringVal(cd + cmd)}}, attrs...)}
	r.notes = append(r.notes, firstHandler)
}

// heading writes the comment above r's step, or its handler when it has
// none, with its notes.
func (c *catalog) heading(cb *hclwrite.Body, r *resource) {
	convert.Comment(cb, "Puppet: "+r.file+" line "+strconv.Itoa(r.line)+", "+r.ref())
	for _, n := range r.notes {
		convert.Comment(cb, "TODO(convert): "+n)
		c.res.Notes = append(c.res.Notes, convert.Issue{Task: r.ref(), File: r.file, Line: r.line, Reason: n})
	}
}

// module writes r's retry, when it has one, and its module block into the
// step or handler b.
func (c *catalog) module(b *hclwrite.Body, r *resource, block string, attrs []attr) {
	if r.when != "" {
		b.SetAttributeRaw("when", ident(r.when))
	}
	if r.retry != nil {
		rb := b.AppendNewBlock("retry", nil).Body()
		for _, a := range r.retry {
			rb.SetAttributeValue(a.k, a.v)
		}
	}
	bb := b.AppendNewBlock(block, nil).Body()
	for _, a := range attrs {
		if a.raw != "" {
			bb.SetAttributeRaw(a.k, ident(a.raw))
		} else {
			bb.SetAttributeValue(a.k, a.v)
		}
	}
}
