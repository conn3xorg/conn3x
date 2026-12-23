// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/zclconf/go-cty/cty"
	"gopkg.in/yaml.v3"

	"github.com/opentofu/opentofu/internal/conn3x/modules/eos"
	"github.com/opentofu/opentofu/internal/conn3x/modules/ios"
	"github.com/opentofu/opentofu/internal/conn3x/modules/junos"
	"github.com/opentofu/opentofu/internal/conn3x/modules/netroute"
	"github.com/opentofu/opentofu/internal/conn3x/modules/vyos"
)

// Ansible's network resource modules (eos_vlans, junos_interfaces, ...)
// take a config, one object or a list of them, and a state. merged, the
// default, adds what the play names and leaves the rest, as a Conn3x step
// does for one value or a whole object it creates, but not for a list the
// step owns as a set (see addsToLists). replaced does the same for a single
// object such as the hostname, and sets each named object's lists whole. overridden and deleted remove what the play doesn't name, and
// gathered, rendered and parsed don't change the device, so those stay for
// review.
func resourceState(in *input, single bool) string {
	st := in.str("state")
	if st == "" || st == "merged" || (single && st == "replaced") {
		return ""
	}
	return "sets state: " + st + ", which removes or reads configuration the play doesn't name; a Conn3x step only adds what it's given"
}

// addsToLists reports whether a task merges, which adds a list's items to
// what the device has. A step's list, such as a route's next_hops, is all
// of them, so a merged list would delete the rest; replaced sets the whole
// list for each object it names, as the step does.
func addsToLists(in *input) bool {
	st := in.str("state")
	return st == "" || st == "merged"
}

// resourceItems is config as a list of objects, each as its keys' scalars.
// A value that isn't a scalar is left out, so its key is reported unknown.
func resourceItems(in *input) ([]map[string]*yaml.Node, string) {
	n, ok := in.args["config"]
	if !ok {
		return nil, "sets no config"
	}
	in.used["config"] = true
	var nodes []*yaml.Node
	if n.Kind == yaml.MappingNode {
		nodes = []*yaml.Node{n}
	} else {
		nodes = seq(n)
	}
	var items []map[string]*yaml.Node
	for _, e := range nodes {
		if e.Kind != yaml.MappingNode {
			return nil, "has a config item that isn't an object"
		}
		items = append(items, mapping(e))
	}
	if len(items) == 0 {
		return nil, "sets no config"
	}
	return items, ""
}

// itemValue reads one key of a config item as text, with play variables
// filled in like any other argument.
func itemValue(in *input, item map[string]*yaml.Node, key string) (string, bool) {
	n, ok := item[key]
	if !ok {
		return "", false
	}
	return in.render("config", scalar(n)), true
}

// unknownKeys names an item's keys outside allowed, so a setting the step
// can't express isn't dropped quietly.
func unknownKeys(item map[string]*yaml.Node, allowed ...string) string {
	var extra []string
	for k := range item {
		if !contains(allowed, k) {
			extra = append(extra, k)
		}
	}
	sort.Strings(extra)
	return strings.Join(extra, ", ")
}

func contains(list []string, s string) bool {
	for _, l := range list {
		if l == s {
			return true
		}
	}
	return false
}

var nonName = regexp.MustCompile(`[^A-Za-z0-9]+`)

// itemSuffix tells several steps from one task apart, from what names an
// item: vlan_10, ge_0_0_1.
func itemSuffix(prefix, v string) string {
	return prefix + strings.Trim(nonName.ReplaceAllString(strings.ToLower(v), "_"), "_")
}

// networkHostname converts eos_hostname, junos_hostname and vyos_hostname.
func networkHostname(platform string) func(*input) ([]step, string) {
	return func(in *input) ([]step, string) {
		if reason := resourceState(in, true); reason != "" {
			return nil, reason
		}
		items, reason := resourceItems(in)
		if reason != "" {
			return nil, reason
		}
		if len(items) != 1 {
			return nil, "sets more than one hostname"
		}
		if extra := unknownKeys(items[0], "hostname"); extra != "" {
			return nil, "sets " + extra + " in config, which a " + platform + "_hostname step doesn't take"
		}
		name, ok := itemValue(in, items[0], "hostname")
		if in.problem != "" {
			return nil, in.problem
		}
		if !ok || name == "" {
			return nil, "has no hostname in config"
		}
		// A name from a variable is checked when the circuit is validated.
		if !strings.Contains(name, "${") {
			if err := hostnameRules[platform](name); err != nil {
				return nil, "sets a hostname the " + platform + "_hostname step refuses: " + err.Error()
			}
		}
		return one(platform+"_hostname", []attr{s("name", name)})
	}
}

// iosBanner converts ios_banner into an ios_banner step: banner becomes
// type and text carries over. multiline_delimiter only changes how the
// banner is typed, and Conn3x picks its own. state: absent stays, since
// removing a banner is deleting its step with on_remove = "delete".
func iosBanner(in *input) ([]step, string) {
	in.ignore("multiline_delimiter")
	if st := in.str("state"); st != "" && st != "present" {
		return nil, "sets state: " + st + "; to take a banner off, delete its ios_banner step with on_remove = \"delete\""
	}
	typ, text := in.str("banner"), in.str("text")
	if in.problem != "" {
		return nil, in.problem
	}
	if typ == "" || text == "" {
		return nil, "has no banner or no text"
	}
	if !strings.Contains(typ+text, "${") {
		if err := (ios.Banner{Type: typ, Text: text}).Validate(); err != nil {
			return nil, "sets a banner the ios_banner step refuses: " + err.Error()
		}
	}
	return one("ios_banner", []attr{s("type", typ), s("text", text)})
}

// hostnameRules are each platform's hostname step's own check, so a name
// the step would refuse stays for review instead of failing validate.
var hostnameRules = map[string]func(string) error{
	"eos":   eos.ValidateHostname,
	"ios":   ios.ValidateHostname,
	"junos": junos.ValidateHostname,
	"vyos":  vyos.ValidateHostname,
}

// vlanRules are each platform's VLAN step's own check, so a VLAN the step
// would refuse stays for review instead of failing validate.
var vlanRules = map[string]func(id int, name string) error{
	"eos": func(id int, name string) error { return eos.VLAN{ID: id, Name: name}.Validate() },
	"ios": func(id int, name string) error { return ios.VLAN{ID: id, Name: name}.Validate() },
}

// networkVLANs converts eos_vlans and junos_vlans, a step per VLAN.
func networkVLANs(platform string) func(*input) ([]step, string) {
	return func(in *input) ([]step, string) {
		if reason := resourceState(in, true); reason != "" {
			return nil, reason
		}
		items, reason := resourceItems(in)
		if reason != "" {
			return nil, reason
		}
		allowed := []string{"vlan_id", "name"}
		if platform == "eos" || platform == "ios" {
			allowed = append(allowed, "state")
		}
		var steps []step
		for _, item := range items {
			if extra := unknownKeys(item, allowed...); extra != "" {
				return nil, "sets " + extra + " on a VLAN, which a " + platform + "_vlan step doesn't take"
			}
			if st, _ := itemValue(in, item, "state"); st != "" && st != "active" {
				return nil, "sets a VLAN's state to " + st + ", which a " + platform + "_vlan step doesn't take"
			}
			idText, hasID := itemValue(in, item, "vlan_id")
			name, _ := itemValue(in, item, "name")
			if in.problem != "" {
				return nil, in.problem
			}
			id, err := strconv.Atoi(idText)
			if !hasID || err != nil || id < 1 || id > 4094 {
				return nil, fmt.Sprintf("has a VLAN without a vlan_id from 1 to 4094 (%q), which a %s_vlan step needs", idText, platform)
			}
			attrs := []attr{{key: "vlan_id", val: cty.NumberIntVal(int64(id))}}
			if platform == "junos" {
				if name == "" {
					return nil, "has a VLAN without a name, which a junos_vlan step needs"
				}
				attrs = []attr{s("name", name), attrs[0]}
			} else if name != "" {
				attrs = append(attrs, s("name", name))
			} else if addsToLists(in) {
				// merged leaves a VLAN's name as it is, and a step without
				// one takes it back to the switch's default.
				return nil, fmt.Sprintf("sets VLAN %d without a name under state: merged, which leaves the name it has; a %s_vlan step without name takes it back to the default, so set name, or use state: replaced", id, platform)
			}
			if check := vlanRules[platform]; check != nil && !strings.Contains(name, "${") {
				if err := check(id, name); err != nil {
					return nil, err.Error()
				}
			}
			steps = append(steps, step{module: platform + "_vlan", attrs: attrs, suffix: itemSuffix("vlan_", idText)})
		}
		return steps, ""
	}
}

// networkInterfaces converts eos_interfaces, junos_interfaces and
// vyos_interfaces: name, description, mtu and enabled. Junos and VyOS
// default enabled to true, so an item without it still enables the
// interface, and the step says so.
func networkInterfaces(platform string) func(*input) ([]step, string) {
	return func(in *input) ([]step, string) {
		if reason := resourceState(in, false); reason != "" {
			return nil, reason
		}
		items, reason := resourceItems(in)
		if reason != "" {
			return nil, reason
		}
		var steps []step
		for _, item := range items {
			allowed := []string{"name", "description", "mtu", "enabled"}
			if platform == "vyos" {
				// vyos_interfaces also takes enable.
				allowed = append(allowed, "enable")
				if _, ok := item["enabled"]; !ok && item["enable"] != nil {
					item["enabled"] = item["enable"]
				}
			}
			if extra := unknownKeys(item, allowed...); extra != "" {
				return nil, "sets " + extra + " on an interface, which a " + platform + "_interface step doesn't take"
			}
			name, _ := itemValue(in, item, "name")
			if name == "" {
				return nil, "has an interface without a name"
			}
			attrs := []attr{s("name", name)}
			if d, ok := itemValue(in, item, "description"); ok {
				attrs = append(attrs, s("description", d))
			}
			if e, ok := itemValue(in, item, "enabled"); ok {
				attrs = append(attrs, attr{key: "enabled", val: cty.BoolVal(truthy(e))})
			} else if platform != "eos" && platform != "ios" {
				attrs = append(attrs, attr{key: "enabled", val: cty.True})
			}
			if m, ok := itemValue(in, item, "mtu"); ok {
				n, err := strconv.Atoi(m)
				if err != nil || n < 1 {
					return nil, fmt.Sprintf("sets mtu %q on %s, which isn't a whole number", m, name)
				}
				attrs = append(attrs, attr{key: "mtu", val: cty.NumberIntVal(int64(n))})
			}
			if in.problem != "" {
				return nil, in.problem
			}
			if platform == "ios" && !strings.Contains(name, "${") {
				// Ansible expands a short name such as Gi1/0/1; the step
				// takes the name as show running-config prints it.
				if err := (ios.Interface{Name: name}).Validate(); err != nil {
					return nil, err.Error()
				}
			}
			steps = append(steps, step{module: platform + "_interface", attrs: attrs, suffix: itemSuffix("", name)})
		}
		return steps, ""
	}
}

// iosL2Interfaces converts ios_l2_interfaces into ios_interface's switchport
// settings, a step per interface: mode access or trunk, access.vlan and
// trunk.encapsulation dot1q. A trunk's allowed_vlans stays for review under
// merged, since merged adds to the list and the step owns all of it; so do a
// native VLAN, an ISL or negotiated encapsulation, a voice VLAN and the other
// switchport settings.
func iosL2Interfaces(in *input) ([]step, string) {
	if reason := resourceState(in, true); reason != "" {
		return nil, reason
	}
	items, reason := resourceItems(in)
	if reason != "" {
		return nil, reason
	}
	var steps []step
	for _, item := range items {
		if extra := unknownKeys(item, "name", "mode", "access", "trunk"); extra != "" {
			return nil, "sets " + extra + " on an interface, which an ios_interface step doesn't take"
		}
		name, _ := itemValue(in, item, "name")
		if name == "" {
			return nil, "has an interface without a name"
		}
		want := ios.Interface{Name: name}
		attrs := []attr{s("name", name)}
		if m, ok := itemValue(in, item, "mode"); ok {
			if m != "access" && m != "trunk" {
				return nil, fmt.Sprintf("sets mode %s on %s; an ios_interface step takes access or trunk", m, name)
			}
			want.Mode = m
			attrs = append(attrs, s("mode", m))
		}
		if a := item["access"]; a != nil {
			access := mapping(a)
			if extra := unknownKeys(access, "vlan"); extra != "" {
				return nil, "sets access " + extra + " on " + name + ", which an ios_interface step doesn't take"
			}
			v, _ := itemValue(in, access, "vlan")
			n, err := strconv.Atoi(v)
			if err != nil {
				return nil, fmt.Sprintf("sets access vlan %q on %s, which isn't a VLAN number", v, name)
			}
			want.AccessVLAN = n
			attrs = append(attrs, attr{key: "access_vlan", val: cty.NumberIntVal(int64(n))})
		}
		if t := item["trunk"]; t != nil {
			trunk := mapping(t)
			if extra := unknownKeys(trunk, "allowed_vlans", "encapsulation"); extra != "" {
				return nil, "sets trunk " + extra + " on " + name + ", which an ios_interface step doesn't take"
			}
			if trunk["encapsulation"] != nil {
				e, _ := itemValue(in, trunk, "encapsulation")
				if e != "dot1q" {
					return nil, fmt.Sprintf("sets trunk encapsulation %s on %s; an ios_interface step takes dot1q", e, name)
				}
				want.Encapsulation = e
				attrs = append(attrs, s("encapsulation", e))
			}
			if trunk["allowed_vlans"] != nil {
				if addsToLists(in) {
					return nil, "sets trunk allowed_vlans on " + name + " under state: merged, which adds them to the trunk's list; an ios_interface step's allowed_vlans is the whole list, so write every VLAN the trunk should carry, or use state: replaced"
				}
				var vlans []int
				for _, e := range seq(trunk["allowed_vlans"]) {
					list := in.render("config", scalar(e))
					for _, part := range strings.Split(list, ",") {
						lo, hi, isRange := strings.Cut(strings.TrimSpace(part), "-")
						a, errA := strconv.Atoi(lo)
						b, errB := a, error(nil)
						if isRange {
							b, errB = strconv.Atoi(hi)
						}
						// Bounded before expanding, so a typo can't make millions.
						if errA != nil || errB != nil || a < 1 || b < a || b > 4094 {
							return nil, fmt.Sprintf("sets allowed_vlans %q on %s, which isn't a list of VLANs and ranges from 1 to 4094", list, name)
						}
						for v := a; v <= b; v++ {
							vlans = append(vlans, v)
						}
					}
				}
				slices.Sort(vlans)
				vlans = slices.Compact(vlans)
				if len(vlans) == 0 {
					return nil, "sets trunk allowed_vlans on " + name + " without a VLAN"
				}
				want.AllowedVLANs = vlans
				vals := make([]cty.Value, len(vlans))
				for n, v := range vlans {
					vals[n] = cty.NumberIntVal(int64(v))
				}
				attrs = append(attrs, attr{key: "allowed_vlans", val: cty.ListVal(vals)})
			}
		}
		if in.problem != "" {
			return nil, in.problem
		}
		if len(attrs) == 1 {
			return nil, "sets nothing on " + name + " that an ios_interface step takes"
		}
		if !strings.Contains(name, "${") {
			if err := want.Validate(); err != nil {
				return nil, err.Error()
			}
		}
		steps = append(steps, step{module: "ios_interface", attrs: attrs, suffix: itemSuffix("", name)})
	}
	return steps, ""
}

// networkL3Interfaces converts eos_l3_interfaces and junos_l3_interfaces
// into the interface step's addresses, a step per interface (and unit, on
// Junos). Only replaced converts: merged adds to the addresses the step
// owns whole. On EOS a secondary address follows the primary, as the step
// writes them; a virtual address, DHCP and the other settings stay for
// review.
func networkL3Interfaces(platform string) func(*input) ([]step, string) {
	return func(in *input) ([]step, string) {
		if reason := resourceState(in, true); reason != "" {
			return nil, reason
		}
		items, reason := resourceItems(in)
		if reason != "" {
			return nil, reason
		}
		keys := []string{"name", "ipv4", "ipv6"}
		if platform == "junos" {
			keys = append(keys, "unit")
		}
		addrKeys := map[string][]string{"ipv4": {"address"}, "ipv6": {"address"}}
		if platform == "eos" {
			addrKeys["ipv4"] = []string{"address", "secondary"}
		}
		var steps []step
		for _, item := range items {
			if extra := unknownKeys(item, keys...); extra != "" {
				return nil, "sets " + extra + " on an interface, which a " + platform + "_interface step doesn't take"
			}
			name, _ := itemValue(in, item, "name")
			if name == "" {
				return nil, "has an interface without a name"
			}
			unit := 0
			if u, ok := itemValue(in, item, "unit"); ok {
				n, err := strconv.Atoi(u)
				if err != nil {
					return nil, fmt.Sprintf("sets unit %q on %s, which isn't a whole number", u, name)
				}
				unit = n
			}
			var primary, rest []string
			for _, fam := range []string{"ipv4", "ipv6"} {
				for _, a := range seq(item[fam]) {
					m := mapping(a)
					if extra := unknownKeys(m, addrKeys[fam]...); extra != "" {
						return nil, "sets " + extra + " on an " + fam + " address of " + name + ", which a " + platform + "_interface step doesn't take"
					}
					v, _ := itemValue(in, m, "address")
					if v == "" || v == "dhcp" {
						return nil, "has an " + fam + " address of " + name + " that isn't a fixed address, which a " + platform + "_interface step needs"
					}
					if sec, _ := itemValue(in, m, "secondary"); fam == "ipv4" && !truthy(sec) {
						primary = append(primary, v)
					} else {
						rest = append(rest, v)
					}
				}
			}
			if in.problem != "" {
				return nil, in.problem
			}
			if len(primary) > 1 && platform == "eos" {
				return nil, "has more than one primary IPv4 address on " + name + "; mark the others secondary"
			}
			addrs := append(primary, rest...)
			if len(addrs) == 0 {
				return nil, "sets no address on " + name
			}
			if addsToLists(in) {
				return nil, "sets addresses on " + name + " under state: merged, which adds them to the ones it has; a " + platform + "_interface step's addresses are all of them, so write every address " + name + " should have, or use state: replaced"
			}
			var err error
			if platform == "eos" {
				err = eos.Interface{Name: name, Addresses: addrs}.Validate()
			} else {
				err = junos.Interface{Name: name, Unit: unit, Addresses: addrs}.Validate()
			}
			if err != nil && !strings.Contains(name+strings.Join(addrs, ""), "${") {
				return nil, err.Error()
			}
			attrs := []attr{s("name", name)}
			suffix := itemSuffix("", name)
			if unit != 0 {
				attrs = append(attrs, attr{key: "unit", val: cty.NumberIntVal(int64(unit))})
				suffix = itemSuffix("", fmt.Sprintf("%s_%d", name, unit))
			}
			attrs = append(attrs, attr{key: "addresses", val: strList(addrs)})
			steps = append(steps, step{module: platform + "_interface", attrs: attrs, suffix: suffix})
		}
		return steps, ""
	}
}

// vyosL3Interfaces converts vyos_l3_interfaces into vyos_interface's
// addresses, a step per interface. Sub-interfaces (vifs) stay for review.
func vyosL3Interfaces(in *input) ([]step, string) {
	if reason := resourceState(in, true); reason != "" {
		return nil, reason
	}
	items, reason := resourceItems(in)
	if reason != "" {
		return nil, reason
	}
	var steps []step
	for _, item := range items {
		if extra := unknownKeys(item, "name", "ipv4", "ipv6"); extra != "" {
			return nil, "sets " + extra + " on an interface, which a vyos_interface step doesn't take"
		}
		name, _ := itemValue(in, item, "name")
		if name == "" {
			return nil, "has an interface without a name"
		}
		var addrs []string
		for _, fam := range []string{"ipv4", "ipv6"} {
			for _, a := range seq(item[fam]) {
				m := mapping(a)
				if extra := unknownKeys(m, "address"); extra != "" {
					return nil, "sets " + extra + " on an " + fam + " address of " + name + ", which a vyos_interface step doesn't take"
				}
				if v, ok := itemValue(in, m, "address"); ok && v != "" {
					addrs = append(addrs, v)
				}
			}
		}
		if in.problem != "" {
			return nil, in.problem
		}
		if len(addrs) == 0 {
			return nil, "sets no address on " + name
		}
		if addsToLists(in) {
			return nil, "sets addresses on " + name + " under state: merged, which adds them to the ones it has; a vyos_interface step's addresses are all of them, so write every address " + name + " should have, or use state: replaced"
		}
		steps = append(steps, step{module: "vyos_interface", attrs: []attr{s("name", name), {key: "addresses", val: strList(addrs)}}, suffix: itemSuffix("", name)})
	}
	return steps, ""
}

// networkStaticRoutes converts eos_, ios_, junos_ and vyos_static_routes: a
// step per destination, its next hops' forward_router_address as
// next_hops. A VRF, an interface or blackhole next hop, IPv6 on Junos and
// VyOS, and a Junos metric (not the step's preference, which is Junos's
// route preference) stay for review.
func networkStaticRoutes(platform string) func(*input) ([]step, string) {
	return func(in *input) ([]step, string) {
		if reason := resourceState(in, true); reason != "" {
			return nil, reason
		}
		items, reason := resourceItems(in)
		if reason != "" {
			return nil, reason
		}
		hopKey, hopKeys, distKey := "next_hop", []string{"forward_router_address"}, ""
		routeKeys := []string{"dest", "next_hop", "metric"}
		switch platform {
		case "vyos", "eos":
			distKey = "admin_distance"
		case "ios":
			distKey = "distance_metric"
		}
		if distKey != "" {
			hopKey, hopKeys = "next_hops", []string{"forward_router_address", distKey}
			routeKeys = []string{"dest", "next_hops"}
		}
		// IOS and EOS steps take IPv6 routes and go through netroute, and
		// their modules' replaced clears the address family's other routes.
		iosOrEOS := platform == "ios" || platform == "eos"
		var steps []step
		for _, item := range items {
			if extra := unknownKeys(item, "address_families"); extra != "" {
				return nil, "sets " + extra + " on a route set, which a " + platform + "_static_route step doesn't take"
			}
			for _, fam := range seq(item["address_families"]) {
				f := mapping(fam)
				if afi, _ := itemValue(in, f, "afi"); afi != "ipv4" && (!iosOrEOS || afi != "ipv6") {
					if iosOrEOS {
						return nil, fmt.Sprintf("sets afi %q, and an %s_static_route step takes ipv4 and ipv6", afi, platform)
					}
					return nil, fmt.Sprintf("sets afi %q, and a %s_static_route step takes IPv4 routes only", afi, platform)
				}
				for _, r := range seq(f["routes"]) {
					route := mapping(r)
					if extra := unknownKeys(route, routeKeys...); extra != "" {
						return nil, "sets " + extra + " on a route, which a " + platform + "_static_route step doesn't take"
					}
					if _, ok := route["metric"]; ok {
						return nil, "sets metric on a route, which Junos keeps apart from the preference a junos_static_route step sets"
					}
					dest, _ := itemValue(in, route, "dest")
					var hops []string
					distance := ""
					for i, h := range seq(route[hopKey]) {
						hop := mapping(h)
						if extra := unknownKeys(hop, hopKeys...); extra != "" {
							return nil, "sets " + extra + " on a next hop of " + dest + ", which a " + platform + "_static_route step doesn't take"
						}
						addr, _ := itemValue(in, hop, "forward_router_address")
						if addr == "" {
							return nil, "has a next hop of " + dest + " without a forward_router_address"
						}
						hops = append(hops, addr)
						// The step's distance is the route's, so every next hop
						// has to have the same one.
						d, _ := itemValue(in, hop, distKey)
						if i > 0 && d != distance {
							return nil, "sets a different " + distKey + " on next hops of " + dest + ", and a " + platform + "_static_route step has one distance for the route"
						}
						distance = d
					}
					if in.problem != "" {
						return nil, in.problem
					}
					if dest == "" || len(hops) == 0 {
						return nil, "has a route without a dest and a next hop"
					}
					if addsToLists(in) {
						return nil, "sets next hops for " + dest + " under state: merged, which adds them to the ones the route has; a " + platform + "_static_route step's next_hops are all of them, so write every next hop the route should have, or use state: replaced"
					}
					attrs := []attr{s("prefix", dest), {key: "next_hops", val: strList(hops)}}
					n := 0
					if distance != "" {
						var err error
						if n, err = strconv.Atoi(distance); err != nil {
							return nil, fmt.Sprintf("sets %s %q on %s, which isn't a whole number", distKey, distance, dest)
						}
						attrs = append(attrs, attr{key: "distance", val: cty.NumberIntVal(int64(n))})
					}
					if iosOrEOS && !strings.Contains(dest+strings.Join(hops, ""), "${") {
						// The step's own check, so a route it would refuse stays
						// here rather than failing validate.
						r := netroute.StaticRoute{Prefix: dest, NextHops: hops, Distance: n}
						if err := r.Validate(); err != nil {
							return nil, err.Error()
						}
					}
					steps = append(steps, step{module: platform + "_static_route", attrs: attrs, suffix: itemSuffix("route_", dest)})
				}
			}
		}
		if len(steps) == 0 {
			return nil, "sets no routes"
		}
		if iosOrEOS {
			// IOS's and EOS's replaced also removes the address family's
			// other static routes, which one step per route leaves alone.
			steps[0].notes = append(steps[0].notes, "TODO(convert): Ansible's replaced also removed the other static routes in this task's address families. These steps leave them, so add a step with on_remove = \"delete\" for any route that should still go.")
		}
		return steps, ""
	}
}

// networkUser converts eos_user, junos_user and vyos_user, one account. A
// password is never read: the step gets a TODO to set password_wo from a
// secret instead, as a Linux user's does.
func networkUser(platform string) func(*input) ([]step, string) {
	return func(in *input) ([]step, string) {
		for _, k := range []string{"aggregate", "purge"} {
			if in.has(k) {
				return nil, "sets " + k + ", which works on every account at once; a " + platform + "_user step manages one"
			}
		}
		if st := in.str("state"); st != "" && st != "present" && (platform != "ios" || st != "absent") {
			return nil, "has state " + st + "; a " + platform + "_user step removes its account when the step is removed, with on_remove"
		}
		if in.has("encrypted_password") {
			return nil, "sets encrypted_password, a hash a " + platform + "_user step can't take; set password_wo from a secret instead"
		}
		if u := in.str("update_password"); u == "on_create" {
			return nil, "sets update_password: on_create, and a " + platform + "_user step sets password_wo whenever it changes"
		}
		name := in.str("name")
		if name == "" {
			return nil, "has no name"
		}
		attrs := []attr{s("name", name)}
		switch platform {
		case "eos":
			if in.has("privilege") {
				attrs = append(attrs, in.number("privilege"))
			}
			attrs = in.optional(attrs, "role", "role")
			attrs = in.optional(attrs, "ssh_key", "sshkey")
			if in.has("nopassword") {
				attrs = append(attrs, attr{key: "nopassword", val: cty.BoolVal(in.bool("nopassword", false))})
			}
		case "junos":
			role := in.str("role")
			if role == "" {
				return nil, "has no role, and a junos_user step needs its class"
			}
			attrs = append(attrs, s("class", role))
			if in.has("sshkey") {
				// junos_user merges the key in, and the step's ssh_keys are all
				// of them: converted, the account's other keys would be deleted.
				return nil, "sets sshkey, which junos_user adds to the account's keys; a junos_user step's ssh_keys are all of them, so list every key the account should have"
			}
			if in.has("full_name") {
				return nil, "sets full_name, which a junos_user step doesn't take"
			}
			if in.has("active") && !in.bool("active", true) {
				return nil, "sets active: false, and a junos_user step keeps its account active"
			}
		case "ios":
			if in.str("state") == "absent" {
				attrs = append(attrs, s("state", "absent"))
				break
			}
			for _, k := range []string{"hashed_password", "nopassword"} {
				if in.has(k) {
					return nil, "sets " + k + ", which an ios_user step doesn't take; set password_wo from a secret instead"
				}
			}
			if t := in.str("password_type"); t != "" && t != "secret" {
				return nil, "has password_type " + t + ", which keeps a password the device can decrypt; an ios_user step sends a type 9 secret"
			}
			in.ignore("password_type")
			if in.has("privilege") {
				attrs = append(attrs, in.number("privilege"))
			}
			attrs = in.optional(attrs, "view", "view")
			if in.has("sshkey") {
				// Without purge_keys, ios_user adds the keys to the account's,
				// and the step's ssh_keys are all of them.
				if !in.bool("purge_keys", false) {
					return nil, "sets sshkey without purge_keys, which ios_user adds to the account's keys; an ios_user step's ssh_keys are all of them, so list every key the account should have and set purge_keys: true"
				}
				keys := in.list("sshkey")
				if len(keys) > 2 {
					return nil, "sets more than two sshkey entries, and IOS XE keeps at most two keys per account"
				}
				attrs = append(attrs, attr{key: "ssh_keys", val: strList(keys)})
			}
			in.ignore("purge_keys")
		case "vyos":
			attrs = in.optional(attrs, "full_name", "full_name")
			var keys []string
			for _, k := range seq(in.args["public_keys"]) {
				m := mapping(k)
				typ, key, comment := in.render("public_keys", scalar(m["type"])), in.render("public_keys", scalar(m["key"])), in.render("public_keys", scalar(m["name"]))
				if typ == "" || key == "" {
					return nil, "has a public key without its type and key"
				}
				keys = append(keys, strings.TrimSpace(typ+" "+key+" "+comment))
			}
			in.ignore("public_keys")
			if len(keys) > 0 {
				attrs = append(attrs, attr{key: "ssh_keys", val: strList(keys)})
			}
		}
		if in.problem != "" {
			return nil, in.problem
		}
		var notes []string
		if in.has("configured_password") {
			in.ignore("configured_password", "update_password")
			notes = append(notes, "TODO(convert): Set password_wo from an ephemeral variable holding the task's configured_password. It isn't copied here.")
		}
		in.ignore("update_password")
		return one(platform+"_user", attrs, notes...)
	}
}
