// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package configs

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/addrs"
)

// Circuits are Conn3x's playbooks. A circuit names a set of hosts and an
// ordered list of steps; each step uses one host module. Rather than adding
// a new kind of object to the graph, every step is lowered to an ordinary
// managed resource of the built-in conn3x provider:
//
//	circuit "web" { step "motd" { file { ... } } }
//
// becomes resource "conn3x_file" "web__motd", repeated with for_each over
// the circuit's hosts, with an ssh block whose host is each.value, and
// depending on the step before it. Plan, apply, state, references and drift
// detection then work exactly as they do for any other resource.

const circuitFileExt = ".circuit.hcl"

// circuitModules maps a step's module block name to its resource type.
var circuitModules = map[string]string{
	"authorized_key":       "conn3x_authorized_key",
	"known_hosts":          "conn3x_known_hosts",
	"mysql_database":       "conn3x_mysql_database",
	"mysql_variable":       "conn3x_mysql_variable",
	"mysql_user":           "conn3x_mysql_user",
	"postgresql_database":  "conn3x_postgresql_database",
	"postgresql_extension": "conn3x_postgresql_extension",
	"postgresql_schema":    "conn3x_postgresql_schema",
	"postgresql_setting":   "conn3x_postgresql_setting",
	"postgresql_role":      "conn3x_postgresql_role",
	"limit":                "conn3x_limit",
	"pam_rule":             "conn3x_pam_rule",
	"command":              "conn3x_command",
	"script":               "conn3x_script",
	"cron":                 "conn3x_cron",
	"crontab":              "conn3x_crontab",
	"timer":                "conn3x_timer",
	"sysctl":               "conn3x_sysctl",
	"debconf":              "conn3x_debconf",
	"acl":                  "conn3x_acl",
	"file_capabilities":    "conn3x_file_capabilities",
	"fetch":                "conn3x_fetch",
	"supervisor_program":   "conn3x_supervisor_program",
	"patch":                "conn3x_patch",
	"hostname":             "conn3x_hostname",
	"timezone":             "conn3x_timezone",
	"locale":               "conn3x_locale",
	"locale_gen":           "conn3x_locale_gen",
	"firewalld":            "conn3x_firewalld",
	"ufw":                  "conn3x_ufw_rule",
	"ufw_settings":         "conn3x_ufw_settings",
	"nftables":             "conn3x_nftables",
	"iptables_rule":        "conn3x_iptables_rule",
	"selinux_boolean":      "conn3x_selinux_boolean",
	"selinux_fcontext":     "conn3x_selinux_fcontext",
	"selinux_mode":         "conn3x_selinux_mode",
	"selinux_permissive":   "conn3x_selinux_permissive",
	"selinux_port":         "conn3x_selinux_port",
	"repository":           "conn3x_repository",
	"package_sources":      "conn3x_package_sources",
	"rhel_subscription":    "conn3x_rhel_subscription",
	"realm_join":           "conn3x_realm_join",
	"kernel_args":          "conn3x_kernel_args",
	"download":             "conn3x_download",
	"tls_private_key":      "conn3x_tls_private_key",
	"tls_dh_params":        "conn3x_tls_dh_params",
	"ssh_keypair":          "conn3x_ssh_keypair",
	"ssh_certificate":      "conn3x_ssh_certificate",
	"tls_self_signed_cert": "conn3x_tls_self_signed_cert",
	"tls_csr":              "conn3x_tls_csr",
	"archive":              "conn3x_archive",
	"pack":                 "conn3x_pack",
	"git":                  "conn3x_git",
	"modprobe":             "conn3x_modprobe",
	"container":            "conn3x_container",
	"container_image":      "conn3x_container_image",
	"container_network":    "conn3x_container_network",
	"container_volume":     "conn3x_container_volume",
	"compose_project":      "conn3x_compose_project",
	"mount":                "conn3x_mount",
	"swap":                 "conn3x_swap",
	"alternatives":         "conn3x_alternatives",
	"snap":                 "conn3x_snap",
	"flatpak":              "conn3x_flatpak",
	"filesystem":           "conn3x_filesystem",
	"lvm_volume_group":     "conn3x_lvm_volume_group",
	"lvm_logical_volume":   "conn3x_lvm_logical_volume",
	"partition":            "conn3x_partition",
	"luks_device":          "conn3x_luks_device",
	"zfs_dataset":          "conn3x_zfs_dataset",
	"sudoers":              "conn3x_sudoers",
	"nm_connection":        "conn3x_nm_connection",
	"wait_for":             "conn3x_wait_for",
	"uri":                  "conn3x_uri",
	"reboot":               "conn3x_reboot",
	"directory":            "conn3x_directory",
	"link":                 "conn3x_link",
	"line":                 "conn3x_line",
	"block":                "conn3x_block",
	"ini":                  "conn3x_ini",
	"xml_value":            "conn3x_xml_value",
	"json_value":           "conn3x_json_value",
	"yaml_value":           "conn3x_yaml_value",
	"replace":              "conn3x_replace",
	"htpasswd":             "conn3x_htpasswd",
	"file":                 "conn3x_file",
	"directory_copy":       "conn3x_directory_copy",
	"package":              "conn3x_package",
	"package_hold":         "conn3x_package_hold",
	"pip":                  "conn3x_pip",
	"pipx":                 "conn3x_pipx",
	"npm":                  "conn3x_npm",
	"gem":                  "conn3x_gem",
	"service":              "conn3x_service",
	"service_action":       "conn3x_service_action",
	"user":                 "conn3x_user",
	"group":                "conn3x_group",

	"eos_config":                   "conn3x_eos_config",
	"eos_hostname":                 "conn3x_eos_hostname",
	"eos_static_route":             "conn3x_eos_static_route",
	"eos_vlan":                     "conn3x_eos_vlan",
	"eos_interface":                "conn3x_eos_interface",
	"eos_user":                     "conn3x_eos_user",
	"junos_config":                 "conn3x_junos_config",
	"junos_hostname":               "conn3x_junos_hostname",
	"junos_vlan":                   "conn3x_junos_vlan",
	"junos_interface":              "conn3x_junos_interface",
	"junos_static_route":           "conn3x_junos_static_route",
	"junos_user":                   "conn3x_junos_user",
	"vyos_config":                  "conn3x_vyos_config",
	"vyos_hostname":                "conn3x_vyos_hostname",
	"vyos_interface":               "conn3x_vyos_interface",
	"vyos_static_route":            "conn3x_vyos_static_route",
	"vyos_user":                    "conn3x_vyos_user",
	"ios_config":                   "conn3x_ios_config",
	"ios_hostname":                 "conn3x_ios_hostname",
	"ios_banner":                   "conn3x_ios_banner",
	"ios_interface":                "conn3x_ios_interface",
	"ios_vlan":                     "conn3x_ios_vlan",
	"ios_static_route":             "conn3x_ios_static_route",
	"ios_user":                     "conn3x_ios_user",
	"windows_acl":                  "conn3x_windows_acl",
	"windows_ad_domain":            "conn3x_windows_ad_domain",
	"windows_ad_domain_controller": "conn3x_windows_ad_domain_controller",
	"windows_ad_forest":            "conn3x_windows_ad_forest",
	"windows_ad_group":             "conn3x_windows_ad_group",
	"windows_ad_ou":                "conn3x_windows_ad_ou",
	"windows_ad_user":              "conn3x_windows_ad_user",
	"windows_directory":            "conn3x_windows_directory",
	"windows_dns_client":           "conn3x_windows_dns_client",
	"windows_domain_membership":    "conn3x_windows_domain_membership",
	"windows_feature":              "conn3x_windows_feature",
	"windows_line":                 "conn3x_windows_line",
	"windows_firewall_profile":     "conn3x_windows_firewall_profile",
	"windows_timezone":             "conn3x_windows_timezone",
	"windows_download":             "conn3x_windows_download",
	"windows_archive":              "conn3x_windows_archive",
	"windows_hotfix":               "conn3x_windows_hotfix",
	"windows_hostname":             "conn3x_windows_hostname",
	"windows_optional_feature":     "conn3x_windows_optional_feature",
	"windows_file":                 "conn3x_windows_file",
	"windows_group":                "conn3x_windows_group",
	"windows_user_right":           "conn3x_windows_user_right",
	"windows_audit_policy":         "conn3x_windows_audit_policy",
	"windows_security_policy":      "conn3x_windows_security_policy",
	"windows_volume":               "conn3x_windows_volume",
	"windows_dsc":                  "conn3x_windows_dsc",
	"windows_pagefile":             "conn3x_windows_pagefile",
	"windows_iis_app_pool":         "conn3x_windows_iis_app_pool",
	"windows_iis_site":             "conn3x_windows_iis_site",
	"windows_firewall_rule":        "conn3x_windows_firewall_rule",
	"windows_package":              "conn3x_windows_package",
	"windows_choco_package":        "conn3x_windows_choco_package",
	"windows_powershell":           "conn3x_windows_powershell",
	"windows_reboot":               "conn3x_windows_reboot",
	"windows_update":               "conn3x_windows_update",
	"windows_registry_value":       "conn3x_windows_registry_value",
	"windows_environment":          "conn3x_windows_environment",
	"windows_path":                 "conn3x_windows_path",
	"windows_share":                "conn3x_windows_share",
	"windows_certificate":          "conn3x_windows_certificate",
	"windows_dns_record":           "conn3x_windows_dns_record",
	"windows_scheduled_task":       "conn3x_windows_scheduled_task",
	"windows_service":              "conn3x_windows_service",
	"windows_user":                 "conn3x_windows_user",
	"windows_wait_for":             "conn3x_windows_wait_for",
	"tls_locally_signed_cert":      "conn3x_tls_locally_signed_cert",
}

// Conn3xStepModules maps each circuit step module to its resource type.
func Conn3xStepModules() map[string]string {
	out := make(map[string]string, len(circuitModules))
	for name, rt := range circuitModules {
		out[name] = rt
	}
	return out
}

// Conn3xStepResourceTypes lists the resource types circuit steps lower to.
func Conn3xStepResourceTypes() []string {
	types := make([]string, 0, len(circuitModules))
	for _, rt := range circuitModules {
		types = append(types, rt)
	}
	return types
}

var circuitSchema = &hcl.BodySchema{
	Attributes: []hcl.AttributeSchema{
		{Name: "hosts", Required: true},
		{Name: "strategy"},
		{Name: "batch_size"},
		{Name: "max_failures"},
		{Name: "device_backup_dir"},
	},
	Blocks: []hcl.BlockHeaderSchema{
		{Type: "ssh"},
		{Type: "step", LabelNames: []string{"name"}},
		{Type: "probe", LabelNames: []string{"name"}},
		{Type: "handler", LabelNames: []string{"name"}},
		{Type: "flush", LabelNames: []string{"name"}},
		{Type: "rescue", LabelNames: []string{"name"}},
		{Type: "always", LabelNames: []string{"name"}},
		{Type: "prereq", LabelNames: []string{"name"}},
	},
}

// circuitFileExtOf reports whether path is a circuit file.
func circuitFileExtOf(path string) string {
	if strings.HasSuffix(path, circuitFileExt) {
		return circuitFileExt
	}
	return ""
}

// CircuitSourceFiles lists the files in dir that the config loader reads
// circuits from: every native-syntax configuration file, .tf, .tofu and
// .circuit.hcl alike, picked the same way the loader picks them. JSON files
// can't hold circuits, so they are left out.
func CircuitSourceFiles(dir string) ([]string, hcl.Diagnostics) {
	primary, override, _, diags := NewParser(nil).ConfigDirFiles(dir)
	var out []string
	for _, path := range append(primary, override...) {
		if !strings.HasSuffix(path, ".json") {
			out = append(out, path)
		}
	}
	return out, diags
}

// decodeCircuitBlock lowers one circuit block to managed resources, and
// its probes to data sources. seen
// tracks circuit names already declared in the same file.
func decodeCircuitBlock(block *hcl.Block, seen map[string]hcl.Range) ([]*Resource, []*Import, hcl.Diagnostics) {
	var diags hcl.Diagnostics
	name := block.Labels[0]
	if !validCircuitName(name) {
		diags = append(diags, &hcl.Diagnostic{
			Severity: hcl.DiagError,
			Summary:  "Invalid circuit name",
			Detail:   "A circuit name must be a valid identifier without a double underscore, which Conn3x uses to separate circuit and step names.",
			Subject:  &block.LabelRanges[0],
		})
		return nil, nil, diags
	}
	if prev, dup := seen[name]; dup {
		diags = append(diags, &hcl.Diagnostic{
			Severity: hcl.DiagError,
			Summary:  "Duplicate circuit",
			Detail:   fmt.Sprintf("A circuit named %q was already declared at %s. Circuit names must be unique within a module.", name, prev),
			Subject:  &block.DefRange,
		})
		return nil, nil, diags
	}
	seen[name] = block.DefRange

	content, moreDiags := block.Body.Content(circuitSchema)
	diags = append(diags, moreDiags...)
	if moreDiags.HasErrors() {
		return nil, nil, diags
	}
	hosts := content.Attributes["hosts"].Expr
	perHost, strategyDiags := circuitStrategy(content.Attributes["strategy"])
	diags = append(diags, strategyDiags...)
	if strategyDiags.HasErrors() {
		return nil, nil, diags
	}
	if batch, batchDiags := circuitBatch(name, content, perHost); batch != nil || batchDiags.HasErrors() {
		diags = append(diags, batchDiags...)
		diags = append(diags, batchRefusesRunOnce(content.Blocks.OfType("step"))...)
		if diags.HasErrors() {
			return nil, nil, diags
		}
	}

	var sshAttrs hclsyntax.Attributes
	var sshRange hcl.Range
	switch n := len(content.Blocks.OfType("ssh")); {
	case n == 0:
		diags = append(diags, &hcl.Diagnostic{
			Severity: hcl.DiagError,
			Summary:  "Missing ssh block",
			Detail:   "A circuit needs an ssh block that says how to log in to its hosts.",
			Subject:  &block.DefRange,
		})
		return nil, nil, diags
	case n > 1:
		second := content.Blocks.OfType("ssh")[1]
		diags = append(diags, &hcl.Diagnostic{
			Severity: hcl.DiagError,
			Summary:  "Duplicate ssh block",
			Detail:   "A circuit has one ssh block.",
			Subject:  &second.DefRange,
		})
		return nil, nil, diags
	default:
		ssh := content.Blocks.OfType("ssh")[0]
		sshRange = ssh.DefRange
		body, ok := ssh.Body.(*hclsyntax.Body)
		if !ok {
			diags = append(diags, nativeSyntaxRequired(ssh.DefRange))
			return nil, nil, diags
		}
		if attr, ok := body.Attributes["host"]; ok {
			rng := attr.SrcRange
			diags = append(diags, &hcl.Diagnostic{
				Severity: hcl.DiagError,
				Summary:  "Unexpected host in a circuit's ssh block",
				Detail:   "Each host's address comes from hosts, so the circuit's ssh block must not set host.",
				Subject:  &rng,
			})
			return nil, nil, diags
		}
		if attr, ok := body.Attributes["controller"]; ok {
			rng := attr.SrcRange
			diags = append(diags, &hcl.Diagnostic{
				Severity: hcl.DiagError,
				Summary:  "Unexpected controller in a circuit's ssh block",
				Detail:   `A step runs on the machine Conn3x runs on with on = "controller", not through the circuit's ssh block.`,
				Subject:  &rng,
			})
			return nil, nil, diags
		}
		for _, name := range []string{"retry_attempts", "retry_delay"} {
			if attr, ok := body.Attributes[name]; ok {
				diags = append(diags, &hcl.Diagnostic{
					Severity: hcl.DiagError,
					Summary:  "Unexpected " + name + " in a circuit's ssh block",
					Detail:   "A step retries with a retry block of its own, such as retry { attempts = 3, delay = \"10s\" }, not through the circuit's ssh block.",
					Subject:  attr.SrcRange.Ptr(),
				})
				return nil, nil, diags
			}
		}
		sshAttrs = body.Attributes
	}

	var resources []*Resource
	var imports []*Import
	steps := map[string]hcl.Range{}
	// A handler is a conn3x_service_action named after it, so a
	// service_action step can't share its name.
	actionSteps := map[string]hcl.Range{}
	var chain []*Resource                 // the steps the next step waits for
	var earlier []*Resource               // every step so far, for a reboot that watches them
	var flushed []*Resource               // every flush's handler actions so far, which a probe waits for
	notifiers := map[string][]*Resource{} // handler name => steps that notify it
	notifyRefs := map[string][]hcl.Range{}
	// pending is what each handler's next run watches: the steps that
	// notified it since a flush last ran it.
	pending := map[string][]pendingNotify{}
	flushes := map[string]hcl.Range{}
	reported := map[string]bool{} // handlers whose errors are already in diags
	probes := map[string]hcl.Range{}
	probeReads := map[string][]probeRead{} // probe name => reads at flushes above it
	diags = append(diags, exclusiveKeyClash(content.Blocks.OfType("step"))...)
	for _, step := range content.Blocks {
		if step.Type == "flush" {
			rs, next, fDiags := lowerFlush(name, step, flushes, content.Blocks.OfType("handler"), pending, reported, probeReads, hosts, sshAttrs, sshRange, chain, perHost)
			diags = append(diags, fDiags...)
			resources = append(resources, rs...)
			flushed = append(flushed, rs...)
			chain = next
			continue
		}
		if step.Type == "probe" {
			pName := step.Labels[0]
			if !validCircuitName(pName) {
				diags = append(diags, &hcl.Diagnostic{
					Severity: hcl.DiagError,
					Summary:  "Invalid probe name",
					Detail:   "A probe name must be a valid identifier without a double underscore.",
					Subject:  &step.LabelRanges[0],
				})
				continue
			}
			if prev, dup := probes[pName]; dup {
				diags = append(diags, &hcl.Diagnostic{
					Severity: hcl.DiagError,
					Summary:  "Duplicate probe",
					Detail:   fmt.Sprintf("Circuit %q already has a probe named %q, declared at %s.", name, pName, prev),
					Subject:  &step.DefRange,
				})
				continue
			}
			probes[pName] = step.DefRange
			diags = append(diags, probeBelowFlush(pName, probeReads[pName])...)
			r, probeDiags := lowerProbe(name, step, hosts, sshAttrs, sshRange, append(slices.Clip(earlier), flushed...), perHost)
			diags = append(diags, probeDiags...)
			if r != nil {
				resources = append(resources, r)
				// The steps after it wait for it, as Ansible runs the tasks
				// after a command once it has returned, and not if it failed.
				chain = chainAfter(chain, r, perHost)
			}
			continue
		}
		if step.Type != "step" {
			continue
		}
		stepName := step.Labels[0]
		if !validCircuitName(stepName) {
			diags = append(diags, &hcl.Diagnostic{
				Severity: hcl.DiagError,
				Summary:  "Invalid step name",
				Detail:   "A step name must be a valid identifier without a double underscore.",
				Subject:  &step.LabelRanges[0],
			})
			continue
		}
		if prev, dup := steps[stepName]; dup {
			diags = append(diags, &hcl.Diagnostic{
				Severity: hcl.DiagError,
				Summary:  "Duplicate step",
				Detail:   fmt.Sprintf("Circuit %q already has a step named %q, declared at %s.", name, stepName, prev),
				Subject:  &step.DefRange,
			})
			continue
		}
		steps[stepName] = step.DefRange

		stepHosts := hosts
		if len(earlier) == 0 {
			// Checked on the first step only, so a bad host is reported once.
			stepHosts = &checkedHosts{hosts}
		}
		r, imp, stepDiags := lowerStep(name, step, stepHosts, sshAttrs, sshRange, chain, perHost)
		diags = append(diags, stepDiags...)
		if imp != nil {
			imports = append(imports, imp)
		}
		if r != nil && r.Type == "conn3x_service_action" {
			actionSteps[stepName] = step.DefRange
		}
		if r != nil {
			// A reboot that only runs when one is pending learns when an
			// earlier step is about to change, since that step can leave a
			// reboot pending after the plan read the marker. So does a file
			// system that grows with its device, which an earlier step can
			// grow after the plan read its size, and a fetch, whose file an
			// earlier step can write.
			if body, ok := r.Config.(*hclsyntax.Body); ok && len(earlier) > 0 && (r.Type == "conn3x_windows_reboot" || r.Type == "conn3x_fetch" || r.Type == "conn3x_filesystem" && body.Attributes["resize"] != nil) {
				rng := step.DefRange
				body.Attributes["earlier_revisions"] = &hclsyntax.Attribute{Name: "earlier_revisions", Expr: hostRevisions(earlier, rng, false), SrcRange: rng, NameRange: rng, EqualsRange: rng}
			}
			earlier = append(earlier, r)
			resources = append(resources, r)
			chain = chainAfter(chain, r, perHost)
			notified, notifyDiags := stepNotify(step)
			diags = append(diags, notifyDiags...)
			for _, n := range notified {
				notifiers[n.name] = append(notifiers[n.name], r)
				pending[n.name] = append(pending[n.name], pendingNotify{step: r})
				notifyRefs[n.name] = append(notifyRefs[n.name], n.rng)
			}
		}
	}

	diags = append(diags, warnOnConflictingEdits(content.Blocks.OfType("step"))...)

	// Network devices commit once per device per circuit: EOS through a
	// config session, Junos, VyOS and IOS through lines the provider holds
	// until then.
	for _, kind := range []string{"eos", "junos", "vyos", "ios"} {
		var deviceSteps []*Resource
		for _, r := range resources {
			if strings.HasPrefix(r.Type, "conn3x_"+kind+"_") {
				deviceSteps = append(deviceSteps, r)
			}
		}
		if len(deviceSteps) == 0 {
			continue
		}
		removals := lowerEOSRemovals(kind, name, block, hosts, sshAttrs, sshRange)
		for _, r := range deviceSteps {
			// A switch's config session holds one circuit's lines at a
			// time: the steps and the commit say whose they are.
			if body, ok := r.Config.(*hclsyntax.Body); ok {
				body.Attributes["circuit"] = eosCircuitAttr(name, block.TypeRange)
			}
			rng := block.TypeRange
			if perHost {
				rng = r.DeclRange // so Conn3xHostEdge keeps it to the step's host
			}
			r.DependsOn = append(r.DependsOn, hcl.Traversal{
				hcl.TraverseRoot{Name: removals.Type, SrcRange: rng},
				hcl.TraverseAttr{Name: removals.Name, SrcRange: rng},
			})
		}
		commit := lowerEOSCommit(kind, name, block, hosts, sshAttrs, sshRange, deviceSteps, chain, removals, perHost)
		if dir, ok := content.Attributes["device_backup_dir"]; ok {
			if expr, ok := dir.Expr.(hclsyntax.Expression); ok {
				commit.Config.(*hclsyntax.Body).Attributes["backup_dir"] = &hclsyntax.Attribute{Name: "backup_dir", Expr: expr, SrcRange: dir.Range, NameRange: dir.NameRange}
			}
		}
		resources = append(resources, removals, commit)
	}

	handlers := map[string]bool{}
	// Handlers run in the order written, as Ansible runs them in definition
	// order: each waits for the handler before it on the same host, so one
	// that fails, such as a config check, stops the ones after it there.
	var handlerChain, restarts []*Resource
	for _, h := range content.Blocks.OfType("handler") {
		hName := h.Labels[0]
		if !validCircuitName(hName) {
			diags = append(diags, &hcl.Diagnostic{
				Severity: hcl.DiagError,
				Summary:  "Invalid handler name",
				Detail:   "A handler name must be a valid identifier without a double underscore.",
				Subject:  &h.LabelRanges[0],
			})
			continue
		}
		if handlers[hName] {
			diags = append(diags, &hcl.Diagnostic{
				Severity: hcl.DiagError,
				Summary:  "Duplicate handler",
				Detail:   fmt.Sprintf("Circuit %q already has a handler named %q.", name, hName),
				Subject:  &h.DefRange,
			})
			continue
		}
		handlers[hName] = true
		if prev, clash := actionSteps[hName]; clash && !handlerCommand(h) {
			diags = append(diags, &hcl.Diagnostic{
				Severity: hcl.DiagError,
				Summary:  "Handler and step share a name",
				Detail:   fmt.Sprintf("Circuit %q has a service_action step named %q, declared at %s, and a handler of the same name. Both become a service action, so rename one.", name, hName, prev),
				Subject:  &h.DefRange,
			})
			continue
		}
		if len(notifiers[hName]) == 0 {
			diags = append(diags, &hcl.Diagnostic{
				Severity: hcl.DiagWarning,
				Summary:  "Unused handler",
				Detail:   fmt.Sprintf("No step in circuit %q notifies handler %q, so it never runs.", name, hName),
				Subject:  &h.DefRange,
			})
			continue
		}
		if len(pending[hName]) == 0 {
			continue // a flush ran it after its last notifier
		}
		r, hDiags := lowerHandler(name, h, hosts, sshAttrs, sshRange, pending[hName], "", chain, perHost)
		if !reported[hName] {
			diags = append(diags, hDiags...)
		}
		if r != nil {
			for _, prev := range handlerChain {
				r.DependsOn = append(r.DependsOn, waitOn(prev, chainRange(h, perHost)))
			}
			restarts = supersedeReload(h, r, restarts, chainRange(h, perHost))
			handlerChain = chainAfter(handlerChain, r, perHost)
			resources = append(resources, r)
		}
	}
	stepNames := map[string]bool{}
	for n := range steps {
		stepNames[n] = true
	}
	taken := map[string]bool{}
	for _, kind := range rescueKinds {
		rs, rsDiags := lowerRescues(name, content.Blocks.OfType(kind), stepNames, handlers, taken, hosts, sshAttrs, sshRange, perHost)
		diags = append(diags, rsDiags...)
		resources = append(resources, rs...)
	}
	for hName, ranges := range notifyRefs {
		if !handlers[hName] {
			for _, rng := range ranges {
				rng := rng
				diags = append(diags, &hcl.Diagnostic{
					Severity: hcl.DiagError,
					Summary:  fmt.Sprintf("No handler %q", hName),
					Detail:   fmt.Sprintf("Circuit %q has no handler named %q.", name, hName),
					Subject:  &rng,
				})
			}
		}
	}
	return resources, imports, diags
}

func lowerStep(circuit string, step *hcl.Block, hosts hcl.Expression, sshAttrs hclsyntax.Attributes, sshRange hcl.Range, chain []*Resource, perHost bool) (*Resource, *Import, hcl.Diagnostics) {
	var diags hcl.Diagnostics
	body, ok := step.Body.(*hclsyntax.Body)
	if !ok {
		return nil, nil, append(diags, nativeSyntaxRequired(step.DefRange))
	}
	for attrName, attr := range body.Attributes {
		if attrName != "depends_on" && attrName != "notify" && attrName != "for_each" && attrName != "import" && attrName != "when" && attrName != "only_if" && attrName != "run_once" && attrName != "on" {
			rng := attr.SrcRange
			diags = append(diags, &hcl.Diagnostic{
				Severity: hcl.DiagError,
				Summary:  "Unsupported argument in step",
				Detail:   fmt.Sprintf("A step takes only for_each, when, only_if, run_once, on, depends_on, notify, import, one module block, a retry block and a lifecycle block, not %q.", attrName),
				Subject:  &rng,
			})
		}
	}
	var modules, lifecycles, retries hclsyntax.Blocks
	for _, block := range body.Blocks {
		switch block.Type {
		case "lifecycle":
			lifecycles = append(lifecycles, block)
		case "retry":
			retries = append(retries, block)
		default:
			modules = append(modules, block)
		}
	}
	if len(modules) > 1 {
		unsupported := false
		for _, block := range modules {
			if _, ok := circuitModules[block.Type]; ok || block.Type == "template" {
				continue
			}
			unsupported = true
			rng := block.TypeRange
			diags = append(diags, &hcl.Diagnostic{
				Severity: hcl.DiagError,
				Summary:  "Unsupported block in step",
				Detail:   fmt.Sprintf("A step takes only for_each, when, only_if, run_once, on, depends_on, notify, import, one module block, a retry block and a lifecycle block, not %q.", block.Type),
				Subject:  &rng,
			})
		}
		if unsupported {
			return nil, nil, diags
		}
	}
	if len(modules) != 1 {
		rng := step.DefRange
		return nil, nil, append(diags, &hcl.Diagnostic{
			Severity: hcl.DiagError,
			Summary:  "A step needs exactly one module",
			Detail:   fmt.Sprintf("Each step contains exactly one module block, such as %s.", moduleList()),
			Subject:  &rng,
		})
	}
	module := modules[0]
	resourceType, ok := circuitModules[module.Type]
	moduleAttrs := module.Body.Attributes
	if module.Type == "template" {
		attrs, templateDiags := lowerTemplate(module)
		diags = append(diags, templateDiags...)
		if templateDiags.HasErrors() {
			return nil, nil, diags
		}
		resourceType, ok, moduleAttrs = "conn3x_file", true, attrs
	}
	if module.Type == "script" {
		attrs, scriptDiags := lowerScript(module)
		diags = append(diags, scriptDiags...)
		if scriptDiags.HasErrors() {
			return nil, nil, diags
		}
		moduleAttrs = attrs
	}
	if !ok {
		rng := module.TypeRange
		return nil, nil, append(diags, &hcl.Diagnostic{
			Severity: hcl.DiagError,
			Summary:  fmt.Sprintf("Unknown module %q", module.Type),
			Detail:   fmt.Sprintf("Supported modules are %s.", moduleList()),
			Subject:  &rng,
		})
	}
	items, looping := body.Attributes["for_each"]
	diags = append(diags, loopRefs(moduleAttrs, module.Body.Blocks, looping)...)
	if diags.HasErrors() {
		return nil, nil, diags
	}
	forEach, hostPath := hosts, []string{"value"}
	if looping {
		forEach, hostPath = &hostItemProduct{hosts: hosts, items: items.Expr}, []string{"value", "host"}
	}
	if when, ok := body.Attributes["when"]; ok {
		// each and item mean in when what they mean in the module's arguments.
		diags = append(diags, loopRefs(hclsyntax.Attributes{"when": when}, nil, looping)...)
		if diags.HasErrors() {
			return nil, nil, diags
		}
		forEach = &whenFilter{instances: forEach, cond: when.Expr}
	}
	once, onceDiags := stepRunOnce(body)
	diags = append(diags, onceDiags...)
	if onceDiags.HasErrors() {
		return nil, nil, diags
	}
	if once {
		var on hcl.Expression
		if a, ok := body.Attributes["on"]; ok {
			on = a.Expr
		}
		forEach = &onceFilter{instances: forEach, on: on, looping: looping}
	}

	ssh := sshBlockFor(sshAttrs, sshRange, hostPath)
	if a, ok := body.Attributes["on"]; ok && !once {
		// Without run_once, on delegates: each host's step runs over the
		// connection of the host on names, like Ansible's delegate_to.
		block, onDiags := delegatedSSH(a, hosts, sshAttrs, sshRange, module.Type)
		diags = append(diags, onDiags...)
		if onDiags.HasErrors() {
			return nil, nil, diags
		}
		ssh = block
	}
	if len(retries) > 0 {
		retryDiags := stepRetry(ssh, retries)
		diags = append(diags, retryDiags...)
		if retryDiags.HasErrors() {
			return nil, nil, diags
		}
	}
	if a, ok := moduleAttrs["only_if"]; ok {
		return nil, nil, append(diags, &hcl.Diagnostic{
			Severity: hcl.DiagError,
			Summary:  "only_if belongs on the step",
			Detail:   fmt.Sprintf("Set only_if on the step, beside when, not inside its %s block.", module.Type),
			Subject:  a.SrcRange.Ptr(),
		})
	}
	configAttrs := moduleAttrs
	if cond, ok := body.Attributes["only_if"]; ok {
		onlyIfDiags := stepOnlyIf(cond, module, resourceType, looping)
		diags = append(diags, onlyIfDiags...)
		if onlyIfDiags.HasErrors() {
			return nil, nil, diags
		}
		// only_if goes to the resource as an argument, so unlike when it may
		// wait for the apply. The import ID is built from moduleAttrs alone.
		configAttrs = hclsyntax.Attributes{"only_if": cond}
		for k, v := range moduleAttrs {
			configAttrs[k] = v
		}
	}
	config := &hclsyntax.Body{
		Attributes: configAttrs,
		Blocks:     append(append(hclsyntax.Blocks{}, module.Body.Blocks...), ssh),
		SrcRange:   module.Body.SrcRange,
		EndRange:   module.Body.EndRange,
	}

	r := &Resource{
		Mode:      addrs.ManagedResourceMode,
		Type:      resourceType,
		Name:      circuit + "__" + step.Labels[0],
		Config:    config,
		ForEach:   forEach,
		DeclRange: step.DefRange,
		TypeRange: module.TypeRange,
		Managed:   &ManagedResource{},
	}
	if attr, ok := body.Attributes["depends_on"]; ok {
		deps, depsDiags := decodeDependsOn(attr.AsHCLAttribute())
		diags = append(diags, depsDiags...)
		r.DependsOn = append(r.DependsOn, deps...)
	}
	for _, previous := range chain {
		rng := chainRange(step, perHost)
		if stepOnce(previous.ForEach) || stepOnce(forEach) {
			// A whole-resource edge: every host waits for a run_once step,
			// and it waits for every host, as Ansible's does.
			rng = step.TypeRange
		}
		r.DependsOn = append(r.DependsOn, waitOn(previous, rng))
	}
	if len(lifecycles) > 0 {
		diags = append(diags, stepLifecycle(r, module, lifecycles, looping)...)
	}
	var imp *Import
	if attr, ok := body.Attributes["import"]; ok {
		var importDiags hcl.Diagnostics
		imp, importDiags = stepImport(r, attr, moduleAttrs, module.Body.Blocks, ssh)
		diags = append(diags, importDiags...)
	}
	return r, imp, diags
}

// sshBlockFor is a step's ssh block: the circuit's settings plus this
// host's address, each.value.
// hostOverrides are the ssh settings a host object in hosts may set for
// itself, over the circuit's ssh block.
var hostOverrides = []string{"user", "port", "private_key_file", "host_key", "jump_hosts", "legacy_algorithms", "container"}

// sshOnly are the ssh settings a host object can't set. Naming one in a host
// object is an error, because it would otherwise do nothing; any other field
// is the user's own data, read with each.value.
var sshOnly = []string{"host", "controller", "ssh_config_file", "proxy_command", "known_hosts_file", "become", "become_method", "become_password_file", "password_file", "agent", "timeout", "confirm_after", "container_engine", "kube_namespace", "kube_context", "retry_attempts", "retry_delay"}

// Conn3xSSHSettings lists every ssh setting circuits know about, so the
// provider can check it against its schema.
func Conn3xSSHSettings() []string {
	return append(append([]string{}, hostOverrides...), sshOnly...)
}

// sshBlockFor builds a step's ssh block. A host in hosts is either an
// address or an object with an address and any of hostOverrides:
//
//	host = try(each.value.address, each.value)
//	port = try(each.value.port, <the circuit's port, or null>)
//
// hostPath is where the host's entry sits under each: ["value"] for a plain
// step, ["value", "host"] for a looping one.
func sshBlockFor(sshAttrs hclsyntax.Attributes, sshRange hcl.Range, hostPath []string) *hclsyntax.Block {
	ssh := hclsyntax.Attributes{}
	for k, v := range sshAttrs {
		if len(hostPath) > 1 {
			// A looping step's each is the instance; the ssh block means the host.
			v = &hclsyntax.Attribute{Name: v.Name, Expr: eachMeansHost(v.Expr, v.SrcRange), SrcRange: v.SrcRange, NameRange: v.NameRange, EqualsRange: v.EqualsRange}
		}
		ssh[k] = v
	}
	return sshBlockWith(ssh, sshRange, func(names ...string) hclsyntax.Expression {
		return eachPath(sshRange, append(hostPath[:len(hostPath):len(hostPath)], names...)...)
	})
}

// sshBlockOn is the ssh block of a step delegated with on: it reaches the
// host hosts[on] rather than the one the instance is for.
func sshBlockOn(sshAttrs hclsyntax.Attributes, sshRange hcl.Range, hosts, on hclsyntax.Expression) *hclsyntax.Block {
	ssh := hclsyntax.Attributes{}
	for k, v := range sshAttrs {
		ssh[k] = v
	}
	return sshBlockWith(ssh, sshRange, func(names ...string) hclsyntax.Expression {
		var e hclsyntax.Expression = &hclsyntax.IndexExpr{Collection: hosts, Key: on, SrcRange: sshRange, OpenRange: sshRange, BracketRange: sshRange}
		if len(names) == 0 {
			return e
		}
		var t hcl.Traversal
		for _, n := range names {
			t = append(t, hcl.TraverseAttr{Name: n, SrcRange: sshRange})
		}
		return &hclsyntax.RelativeTraversalExpr{Source: e, Traversal: t, SrcRange: sshRange}
	})
}

// sshBlockWith fills in an ssh block's host and per-host overrides from
// host, which gives the host's value, or with names one of its fields.
func sshBlockWith(ssh hclsyntax.Attributes, sshRange hcl.Range, host func(names ...string) hclsyntax.Expression) *hclsyntax.Block {
	attr := func(name string, expr hclsyntax.Expression) *hclsyntax.Attribute {
		return &hclsyntax.Attribute{Name: name, Expr: expr, SrcRange: sshRange, NameRange: sshRange}
	}
	try := func(args ...hclsyntax.Expression) hclsyntax.Expression {
		return &hclsyntax.FunctionCallExpr{Name: "try", Args: args, NameRange: sshRange, OpenParenRange: sshRange, CloseParenRange: sshRange}
	}
	ssh["host"] = attr("host", try(host("address"), host()))
	for _, name := range hostOverrides {
		var fallback hclsyntax.Expression = &hclsyntax.LiteralValueExpr{Val: cty.NullVal(cty.DynamicPseudoType), SrcRange: sshRange}
		if a, ok := ssh[name]; ok {
			fallback = a.Expr
		}
		ssh[name] = attr(name, try(host(name), fallback))
	}
	return &hclsyntax.Block{
		Type:            "ssh",
		Body:            &hclsyntax.Body{Attributes: ssh, SrcRange: sshRange, EndRange: sshRange},
		TypeRange:       sshRange,
		OpenBraceRange:  sshRange,
		CloseBraceRange: sshRange,
	}
}

// eachPath is each.<path...>.
func eachPath(rng hcl.Range, path ...string) *hclsyntax.ScopeTraversalExpr {
	t := hcl.Traversal{hcl.TraverseRoot{Name: "each", SrcRange: rng}}
	for _, p := range path {
		t = append(t, hcl.TraverseAttr{Name: p, SrcRange: rng})
	}
	return &hclsyntax.ScopeTraversalExpr{Traversal: t, SrcRange: rng}
}

func eachTraversal(attr string, rng hcl.Range) *hclsyntax.ScopeTraversalExpr {
	return &hclsyntax.ScopeTraversalExpr{
		Traversal: hcl.Traversal{hcl.TraverseRoot{Name: "each", SrcRange: rng}, hcl.TraverseAttr{Name: attr, SrcRange: rng}},
		SrcRange:  rng,
	}
}

type notifyRef struct {
	name string
	rng  hcl.Range
}

// stepNotify reads a step's notify = [handler.<name>, ...].
func stepNotify(step *hcl.Block) ([]notifyRef, hcl.Diagnostics) {
	body, ok := step.Body.(*hclsyntax.Body)
	if !ok {
		return nil, nil
	}
	attr, ok := body.Attributes["notify"]
	if !ok {
		return nil, nil
	}
	var diags hcl.Diagnostics
	exprs, listDiags := hcl.ExprList(attr.Expr)
	diags = append(diags, listDiags...)
	var refs []notifyRef
	for _, e := range exprs {
		tr, trDiags := hcl.AbsTraversalForExpr(e)
		if trDiags.HasErrors() || len(tr) != 2 || tr.RootName() != "handler" {
			rng := e.Range()
			diags = append(diags, &hcl.Diagnostic{
				Severity: hcl.DiagError,
				Summary:  "Invalid notify reference",
				Detail:   "notify takes a list of handler.<name> references to handlers in the same circuit.",
				Subject:  &rng,
			})
			continue
		}
		refs = append(refs, notifyRef{name: tr[1].(hcl.TraverseAttr).Name, rng: e.Range()})
	}
	return refs, diags
}

var handlerServiceSchema = &hcl.BodySchema{
	Attributes: []hcl.AttributeSchema{{Name: "name", Required: true}, {Name: "action"}, {Name: "serial"}},
}

// handlerCommandSchema is a command handler's command block: a command
// step's command, user and environment. It has no guards, since its
// notifiers say when it runs, and no stdin_wo.
var handlerCommandSchema = &hcl.BodySchema{
	Attributes: []hcl.AttributeSchema{{Name: "command", Required: true}, {Name: "user"}, {Name: "environment"}},
}

// handlerActionTypes are the resource types a handler's block lowers to.
var handlerActionTypes = map[string]string{"service": "conn3x_service_action", "command": "conn3x_command_action"}

const handlerForms = "A handler restarts or reloads a service, handler \"name\" { service { name = \"nginx\" } }, with an optional action = \"reload\" and serial = true, or runs a command, handler \"name\" { command { command = \"exportfs -ra\" } }. Beside the block it takes an optional when and retry block."

// handlerCommand reports whether h is a handler that runs a command.
func handlerCommand(h *hcl.Block) bool {
	body, ok := h.Body.(*hclsyntax.Body)
	return ok && slices.ContainsFunc(body.Blocks, func(b *hclsyntax.Block) bool { return b.Type == "command" })
}

// lowerHandler turns a handler into a conn3x_service_action, or for a
// command block a conn3x_command_action, whose triggers are the notifying
// steps on the same host, so it runs only after one of them changed, and
// always after them. at names the flush it runs at, or is "" for its run
// at the end of the circuit.
func lowerHandler(circuit string, h *hcl.Block, hosts hcl.Expression, sshAttrs hclsyntax.Attributes, sshRange hcl.Range, notifiers []pendingNotify, at string, chain []*Resource, perHost bool) (*Resource, hcl.Diagnostics) {
	var diags hcl.Diagnostics
	body, ok := h.Body.(*hclsyntax.Body)
	if !ok {
		return nil, append(diags, nativeSyntaxRequired(h.DefRange))
	}
	when, hasWhen := body.Attributes["when"]
	others := len(body.Attributes)
	if hasWhen {
		others--
	}
	var action *hclsyntax.Block
	var retries hclsyntax.Blocks
	bad := others != 0
	for _, b := range body.Blocks {
		switch {
		case b.Type == "retry":
			retries = append(retries, b)
		case handlerActionTypes[b.Type] != "" && action != nil && action.Type != b.Type:
			rng := b.TypeRange
			return nil, append(diags, &hcl.Diagnostic{
				Severity: hcl.DiagError,
				Summary:  "A handler has a service block or a command block, not both",
				Detail:   handlerForms + " To do both, write two handlers and notify each.",
				Subject:  &rng,
			})
		case handlerActionTypes[b.Type] != "" && action == nil:
			action = b
		default:
			bad = true
		}
	}
	if bad || action == nil {
		rng := h.DefRange
		return nil, append(diags, &hcl.Diagnostic{
			Severity: hcl.DiagError,
			Summary:  "A handler needs exactly one service or command block",
			Detail:   handlerForms,
			Subject:  &rng,
		})
	}
	schema := handlerServiceSchema
	if action.Type == "command" {
		schema = handlerCommandSchema
	}
	if _, contentDiags := action.Body.Content(schema); contentDiags.HasErrors() {
		return nil, append(diags, contentDiags...)
	}
	forEach := hosts
	if hasWhen {
		// A handler's when picks hosts as a step's does. Where it's false
		// the handler has no instance, so nothing runs there.
		if whenDiags := loopRefs(hclsyntax.Attributes{"when": when}, nil, false); whenDiags.HasErrors() {
			return nil, append(diags, whenDiags...)
		}
		forEach = &whenFilter{instances: hosts, cond: when.Expr}
	}

	rng := chainRange(h, perHost)
	triggers := notifyTriggers(notifiers, rng)
	name, key := circuit+"__"+h.Labels[0], circuit+"__"+h.Labels[0]
	if at != "" {
		name, key = name+"__"+at, key+"@"+at
	}
	attrs := hclsyntax.Attributes{}
	for k, v := range action.Body.Attributes {
		attrs[k] = v
	}
	attrs["triggers"] = &hclsyntax.Attribute{
		Name:      "triggers",
		Expr:      triggers,
		SrcRange:  rng,
		NameRange: rng,
	}
	// A new handler then waits for a notifier to change (#1579). Its name
	// tells its own replace from another handler's, or another run of
	// this one at a flush, on the same host.
	attrs["handler"] = &hclsyntax.Attribute{
		Name:      "handler",
		Expr:      &hclsyntax.LiteralValueExpr{Val: cty.StringVal(key), SrcRange: rng},
		SrcRange:  rng,
		NameRange: rng,
	}
	ssh := sshBlockFor(sshAttrs, sshRange, []string{"value"})
	if len(retries) > 0 {
		if retryDiags := stepRetry(ssh, retries); retryDiags.HasErrors() {
			return nil, append(diags, retryDiags...)
		}
	}
	r := &Resource{
		Mode:      addrs.ManagedResourceMode,
		Type:      handlerActionTypes[action.Type],
		Name:      name,
		Config:    &hclsyntax.Body{Attributes: attrs, Blocks: hclsyntax.Blocks{ssh}, SrcRange: action.Body.SrcRange, EndRange: action.Body.EndRange},
		ForEach:   forEach,
		DeclRange: h.DefRange,
		TypeRange: action.TypeRange,
		Managed:   &ManagedResource{},
	}
	// Like Ansible, handlers run after every step above them: in the
	// circuit, or above the flush.
	for _, last := range chain {
		lrng := rng
		if stepOnce(last.ForEach) {
			lrng = h.TypeRange // every host's handler waits for the one
		}
		r.DependsOn = append(r.DependsOn, waitOn(last, lrng))
	}
	return r, diags
}

// hostRevisions is the revisions of steps on this host, each.key: what a
// handler or an EOS commit watches, since a step's revision changes whenever
// Conn3x changes something there. withRemoval, for a handler, adds what
// removing a looping or when-filtered instance does; see hostInstances.
func hostRevisions(steps []*Resource, rng hcl.Range, withRemoval bool) *hclsyntax.TupleConsExpr {
	var revisions []hclsyntax.Expression
	for _, n := range steps {
		step := &hclsyntax.ScopeTraversalExpr{
			Traversal: hcl.Traversal{hcl.TraverseRoot{Name: n.Type, SrcRange: rng}, hcl.TraverseAttr{Name: n.Name, SrcRange: rng}},
			SrcRange:  rng,
		}
		// A step that loops, or has when, may have no instance on this
		// host, so it's read through a filter rather than indexed by the host.
		if stepLoops(n.ForEach) {
			revisions = append(revisions, hostInstances(step, rng, withRemoval))
			continue
		}
		if stepFiltered(n.ForEach) {
			revisions = append(revisions, hostInstance(step, rng, withRemoval))
			continue
		}
		revisions = append(revisions, &hclsyntax.RelativeTraversalExpr{
			Source: &hclsyntax.IndexExpr{
				Collection:   step,
				Key:          eachTraversal("key", rng),
				SrcRange:     rng,
				OpenRange:    rng,
				BracketRange: rng,
			},
			Traversal: hcl.Traversal{hcl.TraverseAttr{Name: "revision", SrcRange: rng}},
			SrcRange:  rng,
		})
	}
	return &hclsyntax.TupleConsExpr{Exprs: revisions, SrcRange: rng, OpenRange: rng}
}

// lowerEOSCommit adds a circuit's conn3x_<kind>_commit, for kind eos or
// junos; what follows says it for EOS. One per switch, after
// every step on it, watching the eos steps' revisions. The eos steps only
// stage their lines in a config session; this commits that session once,
// so a switch waits confirm_after once per apply, not once per step.
//
// It also reads removals' id: a commit with one has a conn3x_eos_removals
// after it on destroy, which commits what the steps' removals staged.
func lowerEOSCommit(kind, circuit string, block *hcl.Block, hosts hcl.Expression, sshAttrs hclsyntax.Attributes, sshRange hcl.Range, eosSteps, chain []*Resource, removals *Resource, perHost bool) *Resource {
	rng := chainRange(block, perHost)
	removalsID := &hclsyntax.RelativeTraversalExpr{
		Source: &hclsyntax.IndexExpr{
			Collection: &hclsyntax.ScopeTraversalExpr{
				Traversal: hcl.Traversal{hcl.TraverseRoot{Name: removals.Type, SrcRange: rng}, hcl.TraverseAttr{Name: removals.Name, SrcRange: rng}},
				SrcRange:  rng,
			},
			Key:          eachTraversal("key", rng),
			SrcRange:     rng,
			OpenRange:    rng,
			BracketRange: rng,
		},
		Traversal: hcl.Traversal{hcl.TraverseAttr{Name: "id", SrcRange: rng}},
		SrcRange:  rng,
	}
	r := &Resource{
		Mode: addrs.ManagedResourceMode,
		Type: "conn3x_" + kind + "_commit",
		Name: circuit + "__commit", // the type keeps it apart from a step named commit
		Config: &hclsyntax.Body{
			Attributes: hclsyntax.Attributes{
				"triggers": {Name: "triggers", Expr: hostRevisions(eosSteps, rng, false), SrcRange: rng, NameRange: rng},
				"removals": {Name: "removals", Expr: removalsID, SrcRange: rng, NameRange: rng},
				"circuit":  eosCircuitAttr(circuit, rng),
			},
			Blocks:   hclsyntax.Blocks{sshBlockFor(sshAttrs, sshRange, []string{"value"})},
			SrcRange: block.DefRange,
			EndRange: block.DefRange,
		},
		ForEach:   hosts,
		DeclRange: block.DefRange,
		TypeRange: block.TypeRange,
		Managed:   &ManagedResource{},
	}
	for _, last := range chain {
		r.DependsOn = append(r.DependsOn, waitOn(last, rng))
	}
	return r
}

// eosCircuitAttr is the circuit attribute of an eos step, commit or removals.
func eosCircuitAttr(circuit string, rng hcl.Range) *hclsyntax.Attribute {
	return &hclsyntax.Attribute{Name: "circuit", Expr: &hclsyntax.LiteralValueExpr{Val: cty.StringVal(circuit), SrcRange: rng}, SrcRange: rng, NameRange: rng}
}

// lowerEOSRemovals adds a circuit's conn3x_<kind>_removals: one per switch,
// before every eos step, so that destroying the circuit removes it last.
// Destroy runs the commit first, and each step's removal after it, so the
// removals stage into one session that this commits: a switch waits
// confirm_after once, not once per removed step.
func lowerEOSRemovals(kind, circuit string, block *hcl.Block, hosts hcl.Expression, sshAttrs hclsyntax.Attributes, sshRange hcl.Range) *Resource {
	return &Resource{
		Mode: addrs.ManagedResourceMode,
		Type: "conn3x_" + kind + "_removals",
		Name: circuit + "__removals",
		Config: &hclsyntax.Body{
			Attributes: hclsyntax.Attributes{"circuit": eosCircuitAttr(circuit, block.TypeRange)},
			Blocks:     hclsyntax.Blocks{sshBlockFor(sshAttrs, sshRange, []string{"value"})},
			SrcRange:   block.DefRange,
			EndRange:   block.DefRange,
		},
		ForEach:   hosts,
		DeclRange: block.DefRange,
		TypeRange: block.TypeRange,
		Managed:   &ManagedResource{},
	}
}

var templateSchema = &hcl.BodySchema{
	Attributes: []hcl.AttributeSchema{
		{Name: "source", Required: true},
		{Name: "destination", Required: true},
		{Name: "vars"},
		{Name: "mode"},
		{Name: "owner"},
		{Name: "group"},
		{Name: "on_remove"},
		{Name: "write_only"},
		{Name: "validate"},
		{Name: "confirm_after"},
		{Name: "reload"},
		{Name: "backup"},
		{Name: "backup_keep"},
	},
}

// lowerTemplate turns a template module into conn3x_file arguments. The
// template renders on the controller with templatefile(), so only the
// finished bytes travel to the host:
//
//	template { source = S, destination = D, vars = V }
//	  => path = D, content = templatefile(S, V)
//
// With write_only = true the rendered file goes to content_wo instead, so it
// stays out of state.
func lowerTemplate(module *hclsyntax.Block) (hclsyntax.Attributes, hcl.Diagnostics) {
	_, diags := module.Body.Content(templateSchema)
	if diags.HasErrors() {
		return nil, diags
	}
	in := module.Body.Attributes
	out := hclsyntax.Attributes{}
	for _, name := range []string{"mode", "owner", "group", "on_remove", "validate", "confirm_after", "reload", "backup", "backup_keep"} {
		if a, ok := in[name]; ok {
			out[name] = a
		}
	}
	dest := in["destination"]
	out["path"] = &hclsyntax.Attribute{Name: "path", Expr: dest.Expr, SrcRange: dest.SrcRange, NameRange: dest.NameRange, EqualsRange: dest.EqualsRange}

	src := in["source"]
	var vars hclsyntax.Expression = &hclsyntax.ObjectConsExpr{SrcRange: src.SrcRange, OpenRange: src.SrcRange}
	if v, ok := in["vars"]; ok {
		vars = v.Expr
	}
	content := "content"
	if wo, ok := in["write_only"]; ok {
		v, valDiags := wo.Expr.Value(nil)
		if valDiags.HasErrors() || !v.Type().Equals(cty.Bool) || v.IsNull() {
			return nil, hcl.Diagnostics{{
				Severity: hcl.DiagError,
				Summary:  "write_only must be true or false",
				Detail:   "write_only decides how the file is stored before anything is evaluated, so it takes a literal true or false.",
				Subject:  wo.Expr.Range().Ptr(),
			}}
		}
		if v.True() {
			content = "content_wo"
		}
	}
	out[content] = &hclsyntax.Attribute{
		Name: content,
		Expr: &hclsyntax.FunctionCallExpr{
			Name:            "templatefile",
			Args:            []hclsyntax.Expression{src.Expr, vars},
			NameRange:       src.NameRange,
			OpenParenRange:  src.SrcRange,
			CloseParenRange: src.SrcRange,
		},
		SrcRange:  src.SrcRange,
		NameRange: src.NameRange,
	}
	return out, nil
}

var scriptSchema = &hcl.BodySchema{
	Attributes: []hcl.AttributeSchema{
		{Name: "source", Required: true},
		{Name: "interpreter"},
		{Name: "args"},
		{Name: "args_wo"},
		{Name: "on_remove"},
	},
}

// lowerScript turns a script module into conn3x_script arguments: the
// program is read on the controller, and the arguments travel as JSON:
//
//	script { source = S, args = A, args_wo = W }
//	  => program = file(S), args = jsonencode(A), args_wo = jsonencode(W)
func lowerScript(module *hclsyntax.Block) (hclsyntax.Attributes, hcl.Diagnostics) {
	_, diags := module.Body.Content(scriptSchema)
	if diags.HasErrors() {
		return nil, diags
	}
	in := module.Body.Attributes
	out := hclsyntax.Attributes{}
	for _, name := range []string{"interpreter", "on_remove"} {
		if a, ok := in[name]; ok {
			out[name] = a
		}
	}
	call := func(to, fn string, from *hclsyntax.Attribute) {
		out[to] = &hclsyntax.Attribute{
			Name: to,
			Expr: &hclsyntax.FunctionCallExpr{
				Name: fn, Args: []hclsyntax.Expression{from.Expr},
				NameRange: from.NameRange, OpenParenRange: from.SrcRange, CloseParenRange: from.SrcRange,
			},
			SrcRange: from.SrcRange, NameRange: from.NameRange,
		}
	}
	call("program", "file", in["source"])
	for _, name := range []string{"args", "args_wo"} {
		if a, ok := in[name]; ok {
			call(name, "jsonencode", a)
		}
	}
	return out, nil
}

// warnOnConflictingEdits warns when a step writes a whole file that another
// step edits in part: each apply, one undoes the other.
func warnOnConflictingEdits(steps hcl.Blocks) hcl.Diagnostics {
	var diags hcl.Diagnostics
	whole := map[string]hcl.Range{}
	parts := map[string]hcl.Range{}
	for _, step := range steps {
		body, ok := step.Body.(*hclsyntax.Body)
		if !ok {
			continue
		}
		var module *hclsyntax.Block
		for _, b := range body.Blocks {
			if b.Type != "lifecycle" && b.Type != "retry" {
				if module != nil {
					module = nil
					break
				}
				module = b
			}
		}
		if module == nil {
			continue
		}
		attr := module.Body.Attributes["path"]
		if module.Type == "template" {
			attr = module.Body.Attributes["destination"]
		}
		if attr == nil {
			continue
		}
		v, valDiags := attr.Expr.Value(nil)
		if valDiags.HasErrors() || !v.Type().Equals(cty.String) || v.IsNull() {
			continue // only literal paths can be compared here
		}
		switch module.Type {
		case "file", "template":
			whole[v.AsString()] = step.DefRange
		case "line", "block", "ini", "replace", "limit":
			parts[v.AsString()] = step.DefRange
		}
	}
	for path, rng := range parts {
		if wholeRange, ok := whole[path]; ok {
			rng := rng
			diags = append(diags, &hcl.Diagnostic{
				Severity: hcl.DiagWarning,
				Summary:  "File is both edited and written whole",
				Detail:   fmt.Sprintf("%s is written in full by the step at %s and edited by this step, so every apply undoes the other. Put the edit into the file's content instead.", path, wholeRange),
				Subject:  &rng,
			})
		}
	}
	return diags
}

// checkCircuitNames reports a circuit declared in more than one of a
// module's files. decodeCircuitBlock catches a repeat within one file;
// across files, the circuit headers are read again from the parsed sources,
// so a circuit with no steps still counts and the error points at the
// repeated header. The later file's resources for that circuit are dropped,
// so they aren't also reported as duplicate resources.
func checkCircuitNames(sources map[string]*hcl.File, paths []string, files []*File) hcl.Diagnostics {
	var diags hcl.Diagnostics
	declaredIn := map[string]string{}
	dropped := map[string]map[string]bool{} // filename => circuits to drop
	for _, path := range paths {
		src := sources[path]
		if src == nil {
			continue // unreadable; already reported
		}
		content, _, _ := src.Body.PartialContent(circuitHeaderSchema)
		for _, block := range content.Blocks {
			circuit := block.Labels[0]
			if !validCircuitName(circuit) {
				continue // already reported by decodeCircuitBlock
			}
			first, seen := declaredIn[circuit]
			if !seen {
				declaredIn[circuit] = path
				continue
			}
			if first == path || dropped[path][circuit] {
				continue // a repeat within one file is decodeCircuitBlock's to report
			}
			if dropped[path] == nil {
				dropped[path] = map[string]bool{}
			}
			dropped[path][circuit] = true
			rng := block.DefRange
			diags = append(diags, &hcl.Diagnostic{
				Severity: hcl.DiagError,
				Summary:  "Duplicate circuit",
				Detail:   fmt.Sprintf("A circuit named %q was already declared in %s. Circuit names must be unique within a module.", circuit, first),
				Subject:  &rng,
			})
		}
	}
	if len(dropped) == 0 {
		return diags
	}
	for _, file := range files {
		kept := make([]*Resource, 0, len(file.ManagedResources))
		for _, r := range file.ManagedResources {
			circuit, _, lowered := strings.Cut(r.Name, "__")
			if lowered && strings.HasPrefix(r.Type, "conn3x_") && dropped[r.DeclRange.Filename][circuit] {
				continue
			}
			kept = append(kept, r)
		}
		file.ManagedResources = kept
	}
	return diags
}

// circuitHeaderSchema picks out a file's circuit blocks and nothing else.
var circuitHeaderSchema = &hcl.BodySchema{
	Blocks: []hcl.BlockHeaderSchema{{Type: "circuit", LabelNames: []string{"name"}}},
}

func validCircuitName(name string) bool {
	return hclsyntax.ValidIdentifier(name) && !strings.Contains(name, "__")
}

func moduleList() string {
	names := []string{`"template"`}
	for name := range circuitModules {
		names = append(names, fmt.Sprintf("%q", name))
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

func nativeSyntaxRequired(rng hcl.Range) *hcl.Diagnostic {
	return &hcl.Diagnostic{
		Severity: hcl.DiagError,
		Summary:  "Circuits need native syntax",
		Detail:   "Circuits can be written in .circuit.hcl, .tf or .tofu files, but not in JSON.",
		Subject:  &rng,
	}
}

// stepRunOnce reads a step's run_once and checks on goes with it. run_once
// is written as true or false; with when it's an error for now, since it's
// unclear which should pick first.
func stepRunOnce(body *hclsyntax.Body) (bool, hcl.Diagnostics) {
	a, ok := body.Attributes["run_once"]
	if !ok {
		return false, nil // on alone delegates, see delegatedSSH
	}
	v, diags := a.Expr.Value(nil)
	if diags.HasErrors() || v.Type() != cty.Bool || v.IsNull() {
		return false, hcl.Diagnostics{{Severity: hcl.DiagError, Summary: "Invalid run_once in step",
			Detail: "run_once is written as true or false.", Subject: a.Expr.Range().Ptr()}}
	}
	if v.False() {
		return false, nil
	}
	if w, ok := body.Attributes["when"]; ok {
		return false, hcl.Diagnostics{{Severity: hcl.DiagError, Summary: "run_once with when",
			Detail: "A step takes run_once or when, not both, for now: it isn't settled whether when should pick the host or decide whether the one host runs it.", Subject: w.NameRange.Ptr()}}
	}
	if n, ok := body.Attributes["notify"]; ok {
		// As in Ansible, the handler runs where the step ran, and "migrate
		// once, then restart everywhere" restarts one host (#564).
		return true, hcl.Diagnostics{{Severity: hcl.DiagWarning, Summary: "run_once notifies one host's handler",
			Detail: "A run_once step runs on one host, so the handlers it notifies run on that host only, as in Ansible. To run a handler on every host, notify it from a step that runs on every host, such as a command step after this one.", Subject: n.NameRange.Ptr()}}
	}
	return true, nil
}

// delegatedSSH is the ssh block for a step with on and no run_once. The
// name "controller" means the machine Conn3x runs on.
func delegatedSSH(on *hclsyntax.Attribute, hosts hcl.Expression, sshAttrs hclsyntax.Attributes, sshRange hcl.Range, module string) (*hclsyntax.Block, hcl.Diagnostics) {
	if v, diags := on.Expr.Value(nil); !diags.HasErrors() && v.Type() == cty.String && v.IsKnown() && !v.IsNull() && v.AsString() == "controller" {
		if module != "command" {
			return nil, hcl.Diagnostics{{Severity: hcl.DiagError, Summary: "Only command steps run on the controller",
				Detail: fmt.Sprintf(`on = "controller" runs a step on the machine Conn3x runs on, and works on command steps for now, not %s. Use a command step, or on to name another host in hosts.`, module), Subject: on.Expr.Range().Ptr()}}
		}
		return controllerSSH(sshRange), nil
	}
	if c, ok := hosts.(*checkedHosts); ok {
		hosts = c.Expression
	}
	h, ok := hosts.(hclsyntax.Expression)
	if !ok {
		return nil, hcl.Diagnostics{{Severity: hcl.DiagError, Summary: "Invalid on in step",
			Detail: "on can delegate only when the circuit's hosts is written in native syntax.", Subject: on.NameRange.Ptr()}}
	}
	for _, a := range sshAttrs {
		for _, t := range a.Expr.Variables() {
			if t.RootName() == "each" {
				rng := a.SrcRange
				return nil, hcl.Diagnostics{{Severity: hcl.DiagError, Summary: "on with each in ssh",
					Detail: fmt.Sprintf("The circuit's ssh %s uses each, which in a step with on would still mean this host, not the host on names. Set it in the host object instead.", a.Name), Subject: &rng}}
			}
		}
	}
	return sshBlockOn(sshAttrs, sshRange, h, on.Expr), nil
}

// controllerSSH is the ssh block of a step that runs on the controller. It
// has no connection, so nothing of the circuit's ssh block carries over,
// become included: the command runs as whoever runs Conn3x.
func controllerSSH(rng hcl.Range) *hclsyntax.Block {
	attr := func(name string, v cty.Value) *hclsyntax.Attribute {
		return &hclsyntax.Attribute{Name: name, Expr: &hclsyntax.LiteralValueExpr{Val: v, SrcRange: rng}, SrcRange: rng, NameRange: rng}
	}
	return &hclsyntax.Block{
		Type: "ssh",
		Body: &hclsyntax.Body{Attributes: hclsyntax.Attributes{
			"host":       attr("host", cty.StringVal("controller")),
			"controller": attr("controller", cty.True),
		}, SrcRange: rng, EndRange: rng},
		TypeRange: rng, OpenBraceRange: rng, CloseBraceRange: rng,
	}
}

// CircuitStepType is the resource type a step's module block becomes, such
// as conn3x_file for template, so other tools can name a step's address.
func CircuitStepType(module string) (string, bool) {
	if module == "template" {
		return "conn3x_file", true
	}
	t, ok := circuitModules[module]
	return t, ok
}

// exclusiveKeyClash refuses an exclusive authorized_key step whose user
// another authorized_key step in the circuit also has keys for, or that
// repeats with for_each: on every apply each would take away the other's
// keys. A crontab step owns a user's whole crontab, so it's held to the same
// rule against another crontab step. Only a user written as a literal can
// be told apart here; steps whose user is computed aren't checked.
func exclusiveKeyClash(steps hcl.Blocks) hcl.Diagnostics {
	return append(ownerClash(steps, "authorized_key"), ownerClash(steps, "crontab")...)
}

// ownerClash is exclusiveKeyClash for one module. Every crontab step is
// exclusive; an authorized_key step is when it says so.
func ownerClash(steps hcl.Blocks, module string) hcl.Diagnostics {
	type keyStep struct {
		name      string
		user      string
		exclusive bool
		repeated  bool
		rng       hcl.Range
	}
	var all []keyStep
	for _, step := range steps {
		body, ok := step.Body.(*hclsyntax.Body)
		if !ok || len(step.Labels) == 0 {
			continue
		}
		for _, b := range body.Blocks {
			if b.Type != module {
				continue
			}
			ua, ok := b.Body.Attributes["user"]
			if !ok {
				continue
			}
			v, d := ua.Expr.Value(nil)
			if d.HasErrors() || !v.IsWhollyKnown() || v.IsNull() || !v.Type().Equals(cty.String) {
				continue
			}
			ks := keyStep{name: step.Labels[0], user: v.AsString(), rng: step.DefRange, exclusive: module == "crontab"}
			if ea, ok := b.Body.Attributes["exclusive"]; ok {
				if e, d := ea.Expr.Value(nil); !d.HasErrors() && e.IsWhollyKnown() && !e.IsNull() && e.Type().Equals(cty.Bool) && e.True() {
					ks.exclusive = true
				}
			}
			_, ks.repeated = body.Attributes["for_each"]
			all = append(all, ks)
		}
	}
	var diags hcl.Diagnostics
	for _, ex := range all {
		if !ex.exclusive {
			continue
		}
		rng := ex.rng
		if ex.repeated {
			summary, detail := "An exclusive authorized_key step can't repeat", fmt.Sprintf("Step %q makes %s's keys exclusive and repeats with for_each, so each instance would remove the others' keys. Put all of %s's keys in key, one per line, and drop for_each.", ex.name, ex.user, ex.user)
			if module == "crontab" {
				summary, detail = "A crontab step can't repeat", fmt.Sprintf("Step %q is %s's whole crontab and repeats with for_each, so each instance would remove the others' jobs. Put all of %s's jobs in one crontab step, and drop for_each.", ex.name, ex.user, ex.user)
			}
			diags = append(diags, &hcl.Diagnostic{Severity: hcl.DiagError, Summary: summary, Detail: detail, Subject: &rng})
		}
		for _, other := range all {
			if other.name == ex.name || other.user != ex.user {
				continue
			}
			summary, detail := "Two authorized_key steps for one user, one of them exclusive", fmt.Sprintf("Step %q makes %s's keys exclusive, and step %q (%s) also adds a key for %s, so each apply would remove the other's key. Put all of %s's keys in step %q.", ex.name, ex.user, other.name, other.rng, ex.user, ex.user, ex.name)
			if module == "crontab" {
				summary, detail = "Two crontab steps for one user", fmt.Sprintf("Step %q is %s's whole crontab, and so is step %q (%s), so each apply would remove the other's jobs. Put all of %s's jobs in one crontab step.", ex.name, ex.user, other.name, other.rng, ex.user)
			}
			diags = append(diags, &hcl.Diagnostic{Severity: hcl.DiagError, Summary: summary, Detail: detail, Subject: &rng})
		}
	}
	return diags
}

var retrySchema = &hcl.BodySchema{Attributes: []hcl.AttributeSchema{{Name: "attempts", Required: true}, {Name: "delay"}}}

// stepRetry puts a step's retry block on its ssh block, as retry_attempts
// and retry_delay, which the provider reads at apply: every module gets it
// that way. attempts counts every try, the first included, so Ansible's
// retries: 5 is attempts = 6. Values known here are checked here; the
// provider checks the rest.
func stepRetry(ssh *hclsyntax.Block, retries hclsyntax.Blocks) hcl.Diagnostics {
	if len(retries) > 1 {
		return hcl.Diagnostics{{Severity: hcl.DiagError, Summary: "Duplicate retry block",
			Detail: "A step has one retry block.", Subject: retries[1].TypeRange.Ptr()}}
	}
	content, diags := retries[0].Body.Content(retrySchema)
	if diags.HasErrors() {
		return diags
	}
	bad := func(a *hcl.Attribute, summary, detail string) hcl.Diagnostics {
		return append(diags, &hcl.Diagnostic{Severity: hcl.DiagError, Summary: summary, Detail: detail, Subject: a.Expr.Range().Ptr()})
	}
	if a := content.Attributes["attempts"]; a != nil {
		if v, vd := a.Expr.Value(nil); !vd.HasErrors() && v.IsWhollyKnown() &&
			(v.Type() != cty.Number || v.IsNull() || !v.AsBigFloat().IsInt() || v.AsBigFloat().Sign() <= 0) {
			return bad(a, "Invalid retry attempts", "attempts is how many times an apply tries the step, the first try included: a whole number of at least 1.")
		}
	}
	if a := content.Attributes["delay"]; a != nil {
		if v, vd := a.Expr.Value(nil); !vd.HasErrors() && v.IsWhollyKnown() {
			if d, err := time.ParseDuration(stringOrEmpty(v)); err != nil || d < 0 {
				return bad(a, "Invalid retry delay", "delay is how long to wait between tries, as a duration such as \"10s\" or \"1m\".")
			}
		}
	}
	for name, a := range content.Attributes {
		ssh.Body.Attributes["retry_"+name] = &hclsyntax.Attribute{Name: "retry_" + name, Expr: a.Expr.(hclsyntax.Expression), SrcRange: a.Range, NameRange: a.NameRange}
	}
	return diags
}

// stringOrEmpty is v as a string, or "" for anything else.
func stringOrEmpty(v cty.Value) string {
	if v.Type() != cty.String || v.IsNull() {
		return ""
	}
	return v.AsString()
}
