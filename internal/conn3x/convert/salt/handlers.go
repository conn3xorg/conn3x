// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package salt

import (
	"fmt"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
)

// heard is what one state listens to, or why the converter can't tell.
type heard struct {
	targets []*decl
	why     string
}

// listening lists the states that listen, in the order Salt calls their
// mod_watch, and what each listens to. call_listen in Salt 3008.6's
// salt/state.py reads, in the order the states ran, each state's own
// listen, then its listen_in, which names another state as the listener,
// and calls mod_watch once per listener, at its first entry with a target
// that changed. That order is fixed only while each listener's entries
// come together.
func (t *tree) listening(chunks []*chunk) ([]*decl, map[*decl]*heard) {
	out := map[*decl]*heard{}
	var seq []*decl
	hear := func(by *decl, of []*decl, why string) {
		h := out[by]
		if h == nil {
			h = &heard{}
			out[by] = h
		}
		h.targets = append(h.targets, of...)
		if h.why == "" {
			h.why = why
		}
		seq = append(seq, by)
	}
	seen := map[*decl]bool{}
	for _, c := range chunks {
		d := c.d
		if seen[d] {
			continue
		}
		seen[d] = true
		if l := d.get("listen"); l != nil {
			own := slices.DeleteFunc(slices.Clone(l.Content), func(n *yaml.Node) bool { return t.fromIn[n] })
			for _, n := range own {
				of, why := listenTarget(n, chunks)
				hear(d, of, why)
			}
		}
		for _, a := range d.args {
			if a.key != "listen_in" {
				continue
			}
			items := a.val.Content
			if a.val.Kind == yaml.MappingNode {
				items = []*yaml.Node{a.val}
			}
			for _, n := range items {
				// requisiteIn has already given the listener this listen.
				for _, by := range func() []*decl { ds, _ := t.inTargets(n); return ds }() {
					hear(by, []*decl{d}, "")
				}
			}
		}
	}
	var order []*decl
	for i, by := range seq {
		if !slices.Contains(order, by) {
			order = append(order, by)
		} else if seq[i-1] != by && out[by].why == "" {
			out[by].why = "listens to states Salt reads among another listener's, so the order Salt calls them in depends on which changed"
		}
	}
	return order, out
}

// listenTarget finds the states one listen entry names, as call_listen
// does: a bare ID or name means the first state that has it, and only
// that state's module.
func listenTarget(n *yaml.Node, chunks []*chunk) ([]*decl, string) {
	key, val := "", n.Value
	if n.Kind == yaml.MappingNode && len(n.Content) == 2 {
		key, _, _ = strings.Cut(n.Content[0].Value, ".")
		val = n.Content[1].Value
	} else if n.Kind != yaml.ScalarNode {
		return nil, "listens to " + show(n) + ", which isn't a state"
	}
	switch {
	case key == "sls":
		return nil, "listens to " + show(n) + ", and Salt's listen names states, not SLS files"
	case strings.ContainsAny(val, "*?[]"):
		return nil, "listens to " + show(n) + ", and Salt's listen takes no patterns"
	}
	if key == "" {
		for _, c := range chunks {
			if c.d.id == val || c.name == val {
				key, val = c.d.mod, c.d.id
				break
			}
		}
	}
	var out []*decl
	for _, c := range chunks {
		if key != "" && matches(c, key, val) && !slices.Contains(out, c.d) {
			out = append(out, c.d)
		}
	}
	if out == nil {
		return nil, "listens to " + show(n) + ", which isn't among the states the converter could read"
	}
	return out, ""
}

// reacts says why d, a step, can't react to the states it watches, listens
// to or has onchanges on, or records them in o.react.
//
// Salt calls a watching service.running's mod_watch, which restarts it, or
// reloads it with reload: True, right after the state, when a state it
// watches changed and the state itself didn't (call_chunk and
// service.mod_watch in Salt 3008.6). A listening one's it calls once all
// states ran, whatever the state itself did (call_listen). Either becomes a
// handler. watch on a module with no mod_watch, or on service.dead, a
// guarded cmd.run or pkg, only orders: Salt moves the first to require,
// service.mod_watch stops a dead service only if it runs, cmd.run reports
// changes whenever it runs and skips mod_watch when a guard holds, and
// pkg.mod_watch calls the state again, which has just found nothing to
// change. onchanges on cmd.run runs it when a target changed.
func reacts(d *decl, o *block, heard map[*decl]*heard, isStep func(*decl) bool) string {
	o.react, o.listen = nil, false
	by := func(ws ...int) []*decl {
		var out []*decl
		for _, dp := range d.deps {
			if slices.Contains(ws, dp.w) && !slices.Contains(out, dp.d) {
				out = append(out, dp.d)
			}
		}
		return out
	}
	verb := "watches"
	switch d.mod + "." + d.fun {
	case "cmd.run":
		o.react, verb = by(5, 6), "has onchanges on"
	case "service.running":
		o.react = by(7)
		if h := heard[d]; h != nil {
			switch {
			case h.why != "":
				return h.why
			case o.react != nil:
				return "uses both watch and listen, and Salt restarts it at two moments where a handler has one"
			}
			o.react, o.listen, verb = h.targets, true, "listens to"
		}
		if o.react != nil && o.s.forEach != nil {
			return "has names, and a handler acts on one service"
		}
	}
	for _, x := range o.react {
		switch {
		case !isStep(x):
			return fmt.Sprintf("%s %s, which isn't a step the circuit has", verb, hide(x.id))
		case d.mod == "cmd" && x.when != "":
			return fmt.Sprintf("has onchanges on %s, which is in a Jinja if, and triggers can't read a step a host doesn't have", hide(x.id))
		case d.mod == "cmd" && slices.ContainsFunc(x.args, func(a *arg) bool { return a.key == "names" || a.key == "pkgs" }):
			return fmt.Sprintf("has onchanges on %s, which becomes a step for each name, and the converter doesn't write triggers on those yet", hide(x.id))
		}
	}
	return ""
}

// Notes that may sit on several states, written once.
const (
	extraRestart = "Salt doesn't restart or reload the service when this state itself changed something, such as starting it; the handler still runs then, so that apply restarts or reloads it once more."
	firstHandler = "On the first apply the steps that notify this handler are new to Conn3x, so it runs once even where Salt would find nothing changed."
	firstTrigger = "On the first apply the steps in triggers are new to Conn3x, so this runs once even where Salt would find nothing changed."
)

// wire gives each handler's targets a notify, and each watch handler a
// flush right after its step, where Salt calls mod_watch, when no other
// handler waits there that the flush would run early. It returns the
// handlers in the order Salt calls them: watch, in the order the steps
// run, then listen, in listeners' order.
func wire(decls []*decl, outs map[*decl]*block, listeners []*decl, used map[string]int) []*decl {
	var handlers, steps []*decl
	for _, d := range decls {
		if o := outs[d]; o.why == "" && o.kind == "step" {
			steps = append(steps, d)
			if d.mod == "service" && o.react != nil && !o.listen {
				handlers = append(handlers, d)
			}
		}
	}
	for _, d := range listeners {
		if o := outs[d]; o.why == "" && o.listen {
			handlers = append(handlers, d)
		}
	}
	notifies := map[*decl][]*decl{}
	for _, h := range handlers {
		o := outs[h]
		o.s.notes = append(o.s.notes, firstHandler)
		if !o.listen {
			o.s.notes = append(o.s.notes, extraRestart)
		}
		for _, x := range o.react {
			if !slices.Contains(notifies[x], h) {
				notifies[x] = append(notifies[x], h)
				outs[x].notify = append(outs[x].notify, "handler."+o.labels[0])
			}
		}
	}
	var pending []*decl
	for i, d := range steps {
		o := outs[d]
		if d.mod == "cmd" && o.react != nil {
			o.s.notes = append(o.s.notes, firstTrigger)
		}
		for _, h := range notifies[d] {
			if !slices.Contains(pending, h) {
				pending = append(pending, h)
			}
		}
		if !slices.Contains(handlers, d) || o.listen || i == len(steps)-1 {
			continue
		}
		verb := map[bool]string{true: "reloads", false: "restarts"}[reloads(d)]
		if len(pending) == 1 && pending[0] == d {
			o.flush = convert.Unique(strings.TrimSuffix(verb, "s")+"_"+o.labels[0], used)
			pending = nil
			continue
		}
		var others []string
		for _, h := range pending {
			if h != d {
				others = append(others, hide(h.id))
			}
		}
		if n := len(others); n > 1 {
			others = append(others[:n-2], others[n-2]+" and "+others[n-1])
		}
		o.s.notes = append(o.s.notes, fmt.Sprintf("Salt %s the service right after this state; the handler runs once every step is done, since a flush here would also run the handler of %s early.", verb, strings.Join(others, ", ")))
	}
	return handlers
}

func reloads(d *decl) bool {
	b, _ := boolOf(d.get("reload"))
	return b
}
