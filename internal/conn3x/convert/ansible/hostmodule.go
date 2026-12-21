// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	_ "embed"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/zclconf/go-cty/cty"
	"gopkg.in/yaml.v3"
)

// With Options.HostModules, a task whose module has no Conn3x step becomes
// a script step that runs the module the user installed on the host,
// through HostModuleFile, our own program. Nothing from Ansible is copied.

// HostModuleFile is the name of the program written beside the circuits.
const HostModuleFile = "conn3x_ansible_module.py"

//go:embed hostmodule.py
var hostModuleSource []byte

// controllerSide are builtin names Ansible runs on the controller, as action
// plugins, so the host has no module of that name to run.
var controllerSide = map[string]bool{
	"add_host": true, "assert": true, "fail": true, "group_by": true, "meta": true, "pause": true,
	"set_stats": true, "wait_for_connection": true, "reboot": true, "async_status": true,
	"include": true, "include_tasks": true, "import_tasks": true, "include_role": true, "import_role": true,
	"import_playbook": true, "include_vars": true, "set_fact": true, "gather_facts": true,
}

// controllerCollections are collections whose modules don't run as Python
// on the host: PowerShell ones for Windows, and network ones Ansible runs
// from the controller over the device's CLI.
var controllerCollections = []string{
	"ansible.windows.", "community.windows.", "microsoft.", "chocolatey.",
	"ansible.netcommon.", "cisco.", "arista.", "junipernetworks.", "vyos.", "community.network.",
}

// hostModuleName is the name the program runs for the task's module key,
// or why it can't run it. A short name stays short: which collection
// Ansible routes it to depends on the ansible-core installed, so the
// program resolves it on the host.
func hostModuleName(key string) (string, string) {
	short := key[strings.LastIndex(key, ".")+1:]
	// A secret store, such as docker_secret, takes its secret in an
	// argument with a plain name, such as data.
	if !publicKeyModule[short] && secretArgName(short) {
		return "", "uses the " + key + " module, which by its name stores a secret, and a script step's args are in the plan and state; -host-modules can't pass a secret to check mode yet"
	}
	full := key
	switch parts := strings.Split(key, "."); {
	case len(parts) == 1:
	case len(parts) == 3 && parts[0] == "ansible" && (parts[1] == "builtin" || parts[1] == "legacy"):
		full = "ansible.builtin." + short
	case len(parts) != 3:
		return "", "uses the " + key + " module, which isn't NAME or NAMESPACE.COLLECTION.NAME, so -host-modules can't find it"
	}
	if strings.HasPrefix(short, "win_") || (full == short || strings.HasPrefix(full, "ansible.builtin.")) && controllerSide[short] {
		return "", "uses the " + key + " module, which Ansible runs on the controller or as PowerShell, so there's no Python module on the host for -host-modules to run"
	}
	for _, p := range controllerCollections {
		if strings.HasPrefix(full, p) {
			return "", "uses the " + key + " module, which Ansible runs on the controller or as PowerShell, so there's no Python module on the host for -host-modules to run"
		}
	}
	return full, ""
}

// hostModule converts a task to a script step that runs the module full
// names on the host, with its arguments as they are. collections are the
// play's collections keyword, which the program searches first for a
// short name, as Ansible does.
func hostModule(full string, collections []string) func(*input) ([]step, string) {
	return func(in *input) ([]step, string) {
		if in.loop {
			return nil, "loops, and the converter doesn't loop a module run by -host-modules yet; write the task once per item"
		}
		in.passThrough = true
		if raw := in.args["_raw"]; raw != nil {
			// key=value text: every word must have been read as one.
			words, split := splitArgs(raw.Value)
			for _, w := range words {
				if !split || !strings.Contains(w, "=") {
					return nil, "writes its arguments as a line the converter can't split into key=value pairs; write them as a map"
				}
			}
			in.used["_raw"] = true
		}
		var params []string
		for _, k := range sortedKeys(in.args) {
			if k == "_raw" {
				continue
			}
			in.used[k] = true
			v, why := in.hostValue(k, in.args[k])
			if why == "" {
				why = in.problem
			}
			if why != "" {
				return nil, why
			}
			params = append(params, hclKey(k)+" = "+v)
		}
		args := "{\n module = " + hclString(full) + "\n"
		note := fmt.Sprintf("TODO(convert): This runs %s on the host through %s, so each host needs ansible-core and the collection the module is in, with any Python library the module needs. Drift is only what the module's check mode can see.", full, HostModuleFile)
		if !strings.Contains(full, ".") {
			if len(collections) > 0 {
				quoted := make([]string, len(collections))
				for i, c := range collections {
					quoted[i] = hclString(c)
				}
				args += " collections = [" + strings.Join(quoted, ", ") + "]\n"
			}
			note += fmt.Sprintf(" The task names %s without its collection, so the program finds it on the host as Ansible does: in any collections the play lists, then in ansible-core, then where ansible-core's routing sends the name.", full)
		}
		args += " params = {\n" + strings.Join(params, "\n") + "\n}\n}"
		return one("script", []attr{
			{key: "source", raw: `"${path.module}/` + HostModuleFile + `"`},
			{key: "interpreter", val: cty.ListVal([]cty.Value{cty.StringVal("python3")})},
			{key: "args", raw: args},
		}, note)
	}
}

// hostValue writes an argument's YAML value as HCL, typed as Ansible's
// YAML 1.1 reads it, or says why it can't.
func (in *input) hostValue(key string, n *yaml.Node) (string, string) {
	const inState = ", and a script step's args are in the plan and state; -host-modules can't pass a secret to check mode yet"
	if secretArgValue(key, n) {
		return "", "passes " + key + ", which looks like a secret" + inState
	}
	switch n.Kind {
	case yaml.SequenceNode:
		items := make([]string, 0, len(n.Content))
		for _, e := range n.Content {
			v, why := in.hostValue(key, e)
			if why != "" {
				return "", why
			}
			items = append(items, v)
		}
		return "[" + strings.Join(items, ", ") + "]", ""
	case yaml.MappingNode:
		var fields []string
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Value == "<<" {
				return "", key + " merges in or builds keys, which the converter can't write out"
			}
		}
		for _, kv := range pairs(n) {
			if kv[0].Kind != yaml.ScalarNode {
				return "", key + " merges in or builds keys, which the converter can't write out"
			}
			v, why := in.hostValue(kv[0].Value, kv[1])
			if why != "" {
				return "", why
			}
			fields = append(fields, hclKey(kv[0].Value)+" = "+v)
		}
		return "{ " + strings.Join(fields, ", ") + " }", ""
	case yaml.ScalarNode:
	default:
		return "", key + " uses a YAML anchor or alias, which the converter can't write out"
	}
	if n.Style == 0 && n.Tag != "" && !strings.Contains(n.Value, "{{") {
		switch kind, passed := yaml11Scalar(n.Value); kind {
		case "bool":
			return strconv.FormatBool(passed == "True"), ""
		case "int":
			return passed, ""
		case "float":
			if f, err := strconv.ParseFloat(passed, 64); err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
				return "", key + " is " + n.Value + ", a number HCL can't write"
			}
			return passed, ""
		case "null":
			return "null", ""
		}
	}
	// The value is read as written out, play variables filled in, so a
	// secret one of them holds counts too.
	v := in.render(key, n.Value)
	if secretText(v) {
		return "", "passes " + key + " a value that looks like a secret" + inState
	}
	return markTemplate(v), ""
}

// hclKey is k as an object key: bare when it's an identifier HCL doesn't
// read as something else, such as the for of a for expression.
func hclKey(k string) string {
	if identifier.MatchString(k) && k != "for" && k != "true" && k != "false" && k != "null" {
		return k
	}
	return hclString(k)
}
