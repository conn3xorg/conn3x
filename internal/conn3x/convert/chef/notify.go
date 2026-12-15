// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package chef

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"github.com/opentofu/opentofu/internal/conn3x/convert/chef/ruby"
)

// What Cinc 19.4.46 did with the notify cookbook, in
// testdata/notify.cinc.json, is behind each note and reason here that
// says what Chef does:
//
//   - Chef queues a delayed notification once, however many resources
//     queue it, and runs the queue at the end of the run, in the order a
//     resource that changed first queued each one.
//   - A resource's notifications queue in the order Chef compiled them: a
//     subscribes from a resource above it, its own notifies, then a
//     subscribes from a resource below it.
//   - :immediately runs the action right after the resource, in the order
//     the resource's block gives them, and a delayed notification of the
//     same action still runs at the end.
//   - When a resource fails, Chef still runs the delayed notifications
//     queued before it.
//   - On systemd, :restart runs systemctl restart, with supports
//     restart: false too, and :reload runs systemctl reload, with
//     supports reload: false too, leaves a stopped unit alone, and fails
//     on a unit that can't reload.

// Notes on every handler, written once.
const (
	firstHandler = "On the first apply the steps that notify this handler are new to Conn3x, so it runs once even where Chef would find nothing changed."
	failedRun    = "When a resource fails, Chef still runs the delayed notifications queued before it, and when one of them fails, the rest. Conn3x runs this handler on the next apply in which every step above it succeeds, so a step that keeps failing holds it back where Chef runs it on every failed run, and a handler that fails stops the handlers after it on that host until then. If the circuit's first apply fails, the handler isn't created, and the next apply creates it without running it: restart the service or run the command by hand, or conn3x taint the handler once an apply has created it."
	tryReload    = "Chef's :reload fails the run on a unit that can't reload; the handler's try-reload restarts it instead. Both leave a stopped unit stopped."
)

// res is a resource of the run, with what it converts to.
type res struct {
	item
	task, why string
	st        step
	label     string
	notify    []string   // the handlers its step notifies
	flush     string     // the flush after its step
	handled   bool       // a handler acts for it
	pre       bool       // a prereq acts for it
	pres      []*handler // the prereqs before its step
	probe     string     // the probe its step's only_if reads
	// each are the items of the for_each its step takes for a loop, and
	// merged is whether another resource's step stands for it so.
	each   []cty.Value
	merged bool
}

// notif is one notification: when from's step changes, Chef runs action
// on to, at the end of the run or, with now, right away. by is the
// resource whose block says so, at line, in its n-th statement; verb is
// notifies or subscribes.
type notif struct {
	from, to, by, line, n int
	action, verb          string
	now                   bool
	before                bool
	h                     *handler
}

// pos is where Chef queues n among the notifications of the run: by from,
// then by, then n.
//
// shortcut: a run of 1<<20 resources or more would sort wrong; no run
// comes near.
func (n notif) pos() int { return n.from<<40 | n.by<<20 | n.n }

// key is n's entry among the notifications pending: its handler, and
// whether it's :immediately.
func (n notif) key() int {
	if n.now {
		return n.h.order*2 + 1
	}
	return n.h.order * 2
}

// handler is what Chef's notifications run action on to become.
type handler struct {
	to     int
	action string
	label  string
	st     step
	why    string
	order  int
}

var refType = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)

// run converts the resources of the run, with their notifications, and
// writes them.
func (c *conv) run() {
	rs := make([]*res, len(c.items))
	for i, it := range c.items {
		rs[i] = &res{item: it, task: taskOf(it.s), why: it.why}
		if it.why == "" {
			rs[i].st, rs[i].why = c.stepOf(it.rel, it.s)
			if it.vary != nil {
				rs[i].why = c.varied(it, &rs[i].st, rs[i].why)
			}
			if rs[i].why == "" && rs[i].st.probe != "" && it.when != "" {
				rs[i].why = "has a guard in an if or case, and a probe runs on every host"
			}
		}
	}
	ns := c.settle(rs, c.notifs(rs))
	for i := 0; i < len(rs); i++ {
		if j := i + 1; rs[i].one {
			for j < len(rs) && rs[j].loop == rs[i].loop {
				j++
			}
			forEach(rs, i, j, ns)
			i = j - 1
		}
	}
	for _, r := range rs {
		if r.why == "" && r.st.attrs != nil && !r.merged {
			name := r.s.Args[0].Str + "_" + r.s.Name
			if commandLike(r.s.Name) {
				name = fmt.Sprintf("%s_line_%d", r.s.Name, r.s.Line)
			} else if r.each != nil {
				name = r.raw.Args[0].Str + "_" + r.s.Name
			}
			r.label = convert.Unique(convert.Slug(name), c.used)
			if r.st.probe != "" {
				// A probe named with __ would read as another circuit's.
				r.probe = convert.Unique(strings.ReplaceAll(r.label, "__", "_")+"_guards", c.used)
			}
		}
	}
	// A :before notification becomes a prereq, not a handler.
	var pre []notif
	k := 0
	for _, n := range ns {
		if n.before {
			pre = append(pre, n)
		} else {
			ns[k] = n
			k++
		}
	}
	hs := c.handlers(rs, ns[:k])
	for _, n := range pre {
		rs[n.from].pres = append(rs[n.from].pres, n.h)
		rs[n.to].pre = true
	}
	for _, r := range rs {
		for _, h := range r.pres {
			t := rs[h.to]
			c.block("prereq", convert.Unique(convert.Slug(fmt.Sprintf("%s_line_%d_before", t.s.Name, t.s.Line)), c.used), t, h, r.label)
		}
		c.write(r)
	}
	for _, h := range hs {
		c.block("handler", h.label, rs[h.to], h, "")
	}
}

// block writes h, for Chef's notifications to t, as a handler, or as a
// prereq before the step before.
func (c *conv) block(kind, label string, t *res, h *handler, before string) {
	c.body.AppendNewline()
	convert.Comment(c.body, fmt.Sprintf("Chef: %s line %d, %s, when notified to :%s", t.rel, t.s.Line, t.task, h.action))
	notes := h.st.notes
	if before != "" {
		notes = append([]string{beforeNote}, notes...)
	}
	c.notes(t, notes)
	b := c.body.AppendNewBlock(kind, []string{label}).Body()
	if before != "" {
		b.SetAttributeRaw("before", ident("[step."+before+"]"))
	}
	c.when(b, t.when)
	setAttrs(b.AppendNewBlock(h.st.block, nil).Body(), h.st.attrs)
}

// notifs reads the notifications of each resource that converts, leaving
// one for review when it can't tell which resource a notification is for.
func (c *conv) notifs(rs []*res) []notif {
	var out []notif
	for i, r := range rs {
		if r.why != "" {
			continue
		}
		var mine []notif
		for k, p := range r.s.Body {
			if p.Name != "notifies" && p.Name != "subscribes" {
				continue
			}
			n, why := notifOf(rs, i, k, p)
			if why != "" {
				r.why = why
				break
			}
			mine = append(mine, n)
		}
		if r.why == "" {
			out = append(out, mine...)
		}
	}
	return out
}

// notifOf reads p, the k-th statement in the block of rs[i], finding the
// resource it names as Chef does, by type and name exactly. A name Chef
// could read another way, or one that's in the run more than once, is
// one the converter doesn't guess at.
func notifOf(rs []*res, i, k int, p ruby.Stmt) (notif, string) {
	at := fmt.Sprintf("has %s at line %d", p.Name, p.Line)
	a := p.Args
	if len(a) < 2 || len(a) > 3 || a[0].Kind != ruby.Symbol || !plain(a[1]) || len(a) == 3 && a[2].Kind != ruby.Symbol {
		return notif{}, at + " with something other than an action, one resource as 'type[name]' and a timer"
	}
	n := notif{from: i, to: i, by: i, line: p.Line, n: k, action: a[0].Str, verb: p.Name}
	if len(a) == 3 {
		switch a[2].Str {
		case "delayed":
		case "immediately", "immediate":
			n.now = true
		case "before":
			n.before = true
		default:
			return n, at + " with a timer Chef doesn't have"
		}
	}
	typ, name, ok := strings.Cut(a[1].Str, "[")
	name, closed := strings.CutSuffix(name, "]")
	switch {
	case !ok || !closed || !refType.MatchString(typ) || name == "":
		return n, at + " naming something other than one resource as 'type[name]'"
	case strings.ContainsAny(name, ",[]") || strings.TrimSpace(name) != name:
		return n, at + " naming a resource with a comma, a bracket or a space at an end of its name, which Chef can read as another name or more than one resource"
	}
	var found []int
	for j, o := range rs {
		if o.s.Name == typ && len(o.s.Args) == 1 && plain(o.s.Args[0]) && o.s.Args[0].Str == name {
			found = append(found, j)
		}
	}
	switch {
	case len(found) == 0:
		return n, at + " naming a resource that isn't in the run as the converter read it"
	case len(found) > 1:
		return n, fmt.Sprintf("%s naming a resource the run has %d of, and the converter doesn't guess which one Chef finds", at, len(found))
	case p.Name == "notifies":
		n.to = found[0]
	default:
		n.from = found[0]
	}
	return n, ""
}

// settle leaves for review each resource with a notification that can't
// become a handler, until none is left: one that leaves a resource for
// review can leave the notifications to or from it without a step or a
// handler. It returns the notifications that stay, with their handlers.
func (c *conv) settle(rs []*res, ns []notif) []notif {
	type key struct {
		to     int
		action string
		before bool
	}
	hs := map[key]*handler{}
	for changed := true; changed; {
		changed = false
		for i, n := range ns {
			if rs[n.by].why != "" {
				continue
			}
			k := key{n.to, n.action, n.before}
			if hs[k] == nil && rs[n.to].why == "" {
				hs[k] = handlerOf(rs[n.to], n.action)
				hs[k].to = n.to
			}
			ns[i].h = hs[k]
			if why := notifWhy(rs, n, hs[k]); why != "" {
				rs[n.by].why, changed = why, true
			}
		}
	}
	var out []notif
	for _, n := range ns {
		if rs[n.by].why == "" {
			out = append(out, n)
		}
	}
	return out
}

// notifWhy is why n, with the handler h it becomes, can't convert.
func notifWhy(rs []*res, n notif, h *handler) string {
	at := fmt.Sprintf("has %s at line %d", n.verb, n.line)
	other := rs[n.to]
	if n.verb == "subscribes" {
		other = rs[n.from]
	}
	switch {
	case other.why != "":
		return fmt.Sprintf("%s for the resource at %s line %d, which is left for review", at, other.rel, other.s.Line)
	case rs[n.to].when != "" && rs[n.to].when != rs[n.from].when:
		return fmt.Sprintf("%s for the resource at %s line %d, and the handler would run on hosts the platform branches around the two differ on", at, other.rel, other.s.Line)
	case rs[n.from].st.attrs == nil && n.verb == "notifies":
		return at + ", and the resource does nothing unless notified, where a handler can't notify another"
	case rs[n.from].st.attrs == nil:
		return fmt.Sprintf("%s for the resource at %s line %d, which does nothing unless notified, where a handler can't notify another", at, other.rel, other.s.Line)
	case n.before && !commandLike(rs[n.to].s.Name):
		return at + " with :before for other than an execute or bash"
	case h.why != "":
		return at + ", and " + h.why
	case n.before && guarded(rs[n.from].s):
		return at + " with :before on a guarded resource"
	}
	return ""
}

// handlerOf is the handler for Chef's action on t: a service's restart or
// reload, or an execute's or bash's run, when that's all it does.
func handlerOf(t *res, action string) *handler {
	h := &handler{action: action}
	switch {
	case t.s.Name == "service" && (action == "restart" || action == "reload"):
		act := "restart"
		if action == "reload" {
			act = "try-reload"
			h.st.notes = []string{tryReload}
		}
		h.st.block, h.st.attrs = "service", []attr{{k: "name", v: cty.StringVal(t.st.name)}, {k: "action", v: cty.StringVal(act)}}
	case commandLike(t.s.Name) && action == "run":
		g, actions, guards, why := parse(t.s)
		switch {
		case why != "":
			h.why = why
		case !slices.Equal(actions, []string{"nothing"}) && (actions == nil || len(actions) > 0):
			h.why = fmt.Sprintf("the %s it notifies runs where it is too, which a command handler can't; give it action :nothing", t.s.Name)
		default:
			h.st, h.why = commandStep(t.s.Name, t.s.Args[0].Str, nil, g, guards, true)
			if h.why == "" {
				h.why = g.left()
			}
			if h.why != "" {
				h.why = fmt.Sprintf("the %s it notifies, at line %d, %s", t.s.Name, t.s.Line, h.why)
			}
		}
	default:
		h.why = fmt.Sprintf("asks %s for :%s, where a handler only restarts or reloads a service, or runs an execute or bash", t.task, action)
	}
	return h
}

// handlers names the handlers of ns in the order Chef first queues them,
// gives each step what it notifies, and a flush after it where Chef runs
// its :immediately notifications and nothing else is pending, and notes
// where Chef and the circuit differ.
func (c *conv) handlers(rs []*res, ns []notif) []*handler {
	// sort's, not slices', to keep generic code for notif out of the binary.
	sort.SliceStable(ns, func(i, j int) bool { return ns[i].pos() < ns[j].pos() })
	var hs []*handler
	for _, n := range ns {
		if h := n.h; !slices.Contains(hs, h) {
			hs = append(hs, h)
			t := rs[h.to]
			t.handled = true
			name := t.st.name + "_" + h.action
			if commandLike(t.s.Name) {
				name = fmt.Sprintf("%s_line_%d", t.s.Name, t.s.Line)
			}
			h.order, h.label = len(hs), convert.Unique(convert.Slug(name), c.used)
		}
	}
	// flushed are the steps whose :immediately notifications a flush
	// after them runs, or the end of the circuit right after them.
	flushed := map[int]bool{}
	var pending convert.Pending[int]
	var last *res
	for _, r := range rs {
		if r.label != "" {
			last = r
		}
	}
	for i, r := range rs {
		if r.label == "" {
			continue
		}
		// Each handler the step notifies, in the order written, and those
		// it notifies :immediately.
		var now []int
		var names []string
		for _, h := range hs {
			notifies, immediately := false, false
			for _, n := range ns {
				if n.from == i && n.h == h {
					notifies, immediately = true, immediately || n.now
					pending.Add(n.key())
				}
			}
			if notifies {
				r.notify = append(r.notify, "handler."+h.label)
			}
			if immediately {
				now, names = append(now, h.order*2+1), append(names, "handler."+h.label)
			}
		}
		if now == nil {
			continue
		}
		// Chef runs them in the order the block gives them, and a flush in
		// the order written.
		var declared []string
		for _, n := range ns {
			if s := "handler." + n.h.label; n.from == i && n.now && !slices.Contains(declared, s) {
				declared = append(declared, s)
			}
		}
		if !slices.Equal(declared, names) {
			r.st.notes = append(r.st.notes, fmt.Sprintf("Chef runs %s right after this resource changes, in that order, and the handlers are written in another, which a flush would run them in; the circuit runs them once every step is done.", convert.And(declared)))
			continue
		}
		early, ok := pending.Flush(now...)
		if ok {
			flushed[i] = true
			if r != last {
				r.flush = convert.Unique(convert.Slug("after_"+r.label), c.used)
			}
			continue
		}
		var others []string
		again := ""
		for _, k := range early {
			switch s := "handler." + hs[k/2-1].label; {
			case slices.Contains(names, s):
				again = "for a delayed notification Chef runs at the end of the run"
			case !slices.Contains(others, s):
				others = append(others, s)
			}
		}
		it := "it"
		if len(names) > 1 {
			it = "them"
		}
		var also []string
		if others != nil {
			also = append(also, convert.And(others)+" early")
		}
		if again != "" {
			also = append(also, it+" "+again)
		}
		r.st.notes = append(r.st.notes, fmt.Sprintf("Chef runs %s right after this resource changes; the circuit runs %s once every step is done, since a flush here would also run %s.", convert.And(names), it, strings.Join(also, ", and ")))
	}
	// A handler that runs only at flushes, as Chef does, runs before a
	// resource below can fail.
	late := map[*handler]bool{}
	for _, n := range ns {
		late[n.h] = late[n.h] || !n.now || !flushed[n.from]
	}
	for _, h := range hs {
		first := []string{firstHandler}
		if late[h] {
			first = append(first, failedRun)
		}
		h.st.notes = append(first, h.st.notes...)
	}
	// Chef runs its delayed notifications in the order they were first
	// queued by a resource that changed, and handlers run in the order
	// written: the same, whatever changes, unless the notifications of two
	// handlers interleave.
	for i, a := range hs {
		for _, b := range hs[i+1:] {
			if interleave(ns, a, b) {
				a.st.notes = append(a.st.notes, fmt.Sprintf("Chef runs delayed notifications in the order resources that changed first queued them, and the resources that notify this handler and handler.%s queue them in turn, so Chef can run that one first; handlers run in the order written.", b.label))
			}
		}
	}
	return hs
}

// interleave is whether a delayed notification of b is queued before one
// of a, where a is the handler written first.
func interleave(ns []notif, a, b *handler) bool {
	lastA := -1
	for i, n := range ns {
		if !n.now && n.h == a {
			lastA = i
		}
	}
	for i, n := range ns {
		if !n.now && n.h == b && i < lastA {
			return true
		}
	}
	return false
}

// beforeNote is on every prereq: what Cinc showed of :before, in
// testdata/loops.cinc.json, against what a prereq does.
const beforeNote = "Chef runs :before just before the resource, where it changes; a prereq runs before any step, where the plan shows its step changing, and everywhere on the first apply. The apply stops if the plan then differs."

// guarded is whether s, a resource, has a guard.
func guarded(s ruby.Stmt) bool {
	for _, p := range s.Body {
		if p.Name == "not_if" || p.Name == "only_if" || p.Name == "creates" {
			return true
		}
	}
	return false
}

// forEach makes rs[i:j], the resources a loop made of the one resource in
// its body, one step with for_each, when each of their steps differs from
// the others only by attributes that are the item as a whole: Cinc
// converged them item by item, in order, as for_each does. One with a
// guard or a notification, or a list with an item twice, which for_each
// refuses, stays a step per item.
func forEach(rs []*res, i, j int, ns []notif) {
	for _, n := range ns {
		if n.from >= i && n.from < j || n.to >= i && n.to < j {
			return
		}
	}
	var items []cty.Value
	keys, seen := map[string]bool{}, map[string]bool{}
	for _, r := range rs[i:j] {
		key := strings.Join(r.st.notes, "\n")
		for _, a := range r.st.attrs {
			v := a.raw
			if v == "" {
				v = "item.value"
				if !a.v.RawEquals(cty.StringVal(r.iter)) {
					v = a.v.GoString()
				}
			}
			key += "\x00" + a.k + "=" + v
		}
		if r.why != "" || r.st.attrs == nil || r.st.probe != "" || r.st.files != nil || seen[r.iter] || !strings.Contains(key, "=item.value") {
			return
		}
		seen[r.iter], keys[key] = true, true
		items = append(items, cty.StringVal(r.iter))
	}
	if len(items) < 2 || len(keys) > 1 {
		return
	}
	for k, a := range rs[i].st.attrs {
		if a.raw == "" && a.v.RawEquals(items[0]) {
			rs[i].st.attrs[k].raw = "item.value"
		}
	}
	rs[i].each = items
	for _, r := range rs[i+1 : j] {
		r.merged = true
	}
}
