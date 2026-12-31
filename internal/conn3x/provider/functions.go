// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/opentofu/opentofu/internal/conn3x/hostdata"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/conn3x/convert/ansible"
	"github.com/opentofu/opentofu/internal/conn3x/importid"
	"github.com/opentofu/opentofu/internal/providers"
)

// import_id lets a root import block adopt a step inside a module, such as
// an official circuit, where a step's own import can't reach:
//
//	import {
//	  for_each = local.hosts
//	  to       = module.web.conn3x_file.nginx__conf[each.key]
//	  id       = provider::conn3x::import_id(each.key, { host = each.value, user = "root" }, { path = "/etc/nginx/nginx.conf" })
//	}
//
// inventory reads a group's hosts from an Ansible inventory, for a
// circuit's hosts:
//
//	hosts = provider::conn3x::inventory("${path.module}/inventory.ini", "webservers")
var functions = map[string]providers.FunctionSpec{
	"inventory": {
		Parameters: []providers.FunctionParameterSpec{
			{Name: "path", Type: cty.String, Description: "The inventory file (INI, YAML or JSON), or a directory of them, read as ansible -i reads one. A relative path is relative to where conn3x runs; start it with path.module to make it relative to the configuration."},
			{Name: "group", Type: cty.String, Description: "The group whose hosts to return, with its child groups' hosts, or \"all\"."},
		},
		Return:  cty.DynamicPseudoType,
		Summary: "A group's hosts from an Ansible inventory, as a circuit's hosts.",
		Description: "Each host's key is its inventory name. Its address is ansible_host or ansible_ssh_host, or the name. " +
			"ansible_port, ansible_user and ansible_private_key_file (or their ansible_ssh_ names) become port, user and private_key_file, where they're set. Where a host sets both names of a pair, the later one wins, as conn3x run reads them. " +
			"vars holds every plain variable the host has, from the inventory and the group_vars and host_vars directories beside the file or inside the directory, resolved as Ansible resolves them.",
	},
	"hostdata": {
		Parameters: []providers.FunctionParameterSpec{
			{Name: "dir", Type: cty.String, Description: "The data directory, with hierarchy.yaml in it. Start it with path.module to make it relative to the configuration."},
			{Name: "vars", Type: cty.DynamicPseudoType, Description: "What fills the hierarchy's {placeholders}: a map or object of strings, or lists of strings for a placeholder that names several layers, such as a host's groups."},
		},
		Return:  cty.DynamicPseudoType,
		Summary: "Layered host data, as Hiera reads it: each key from the first layer that sets it, or merged as lookup_options asks.",
		Description: "values holds every top-level key, each from the highest-priority layer that sets it, as YAML types, unless a layer's lookup_options sets merge: unique, hash or deep for it, as Hiera's does. lookup_options itself isn't returned. " +
			"from maps each key to the file it came from, or for a key lookup_options merges, its files, highest priority first, joined by \", \", so a plan or an output can say why a host got a value.",
	},
	"import_id": {
		Parameters: []providers.FunctionParameterSpec{
			{Name: "key", Type: cty.String, Description: "The host's key in the circuit's hosts, such as web1."},
			{Name: "ssh", Type: cty.DynamicPseudoType, Description: "The circuit's ssh settings, with the host's address as host."},
			{Name: "args", Type: cty.DynamicPseudoType, Description: "The step's module arguments as the circuit sets them; content, content_wo and validate are left out."},
		},
		Return:  cty.String,
		Summary: "The import ID for one host of a step, as a step's import = true would write it.",
	},
}

func (p *Provider) GetFunctions(context.Context) providers.GetFunctionsResponse {
	return providers.GetFunctionsResponse{Functions: functions}
}

func (p *Provider) CallFunction(_ context.Context, req providers.CallFunctionRequest) providers.CallFunctionResponse {
	if req.Name == "inventory" {
		return inventory(req.Arguments)
	}
	if req.Name == "hostdata" {
		return hostData(req.Arguments)
	}
	if req.Name != "import_id" {
		return providers.CallFunctionResponse{Error: fmt.Errorf("the conn3x provider has no function %q", req.Name)}
	}
	if len(req.Arguments) != 3 {
		return providers.CallFunctionResponse{Error: fmt.Errorf("import_id takes 3 arguments, key, ssh and args, not %d", len(req.Arguments))}
	}
	key := req.Arguments[0]
	if key.IsNull() {
		return providers.CallFunctionResponse{Error: &providers.CallFunctionArgumentError{Text: "key can't be null", FunctionArgument: 0}}
	}
	id, err := importid.Build(key.AsString(), req.Arguments[1], req.Arguments[2])
	if err != nil {
		return providers.CallFunctionResponse{Error: fmt.Errorf("import_id: %w", err)}
	}
	return providers.CallFunctionResponse{Result: cty.StringVal(id)}
}

// sshVars are the inventory variables a host object carries as its own
// connection settings, each with the older ansible_ssh_ name.
var sshVars = []struct {
	names []string
	to    string
}{
	{[]string{"ansible_user", "ansible_ssh_user"}, "user"},
	{[]string{"ansible_port", "ansible_ssh_port"}, "port"},
	{[]string{"ansible_private_key_file", "ansible_ssh_private_key_file"}, "private_key_file"},
}

// lastVar returns the value and name of the last configured name in the order
// read by the ssh connection plugin. When an inventory sets both ansible_user
// and the older ansible_ssh_user, the later name wins. A vault-encrypted value
// counts as unset, since run can't decrypt it. The value follows lastVar in
// cmd/conn3x, which reads the same settings for run.
func lastVar(vars map[string]string, names ...string) (value, name string) {
	for _, n := range names {
		if s := vars[n]; s != "" && !ansible.Encrypted(s) {
			value, name = s, n
		}
	}
	return value, name
}

func inventory(args []cty.Value) providers.CallFunctionResponse {
	if len(args) != 2 {
		return providers.CallFunctionResponse{Error: fmt.Errorf("inventory takes 2 arguments, path and group, not %d", len(args))}
	}
	for i, a := range args {
		if a.IsNull() {
			return providers.CallFunctionResponse{Error: &providers.CallFunctionArgumentError{Text: "can't be null", FunctionArgument: i}}
		}
	}
	path, name := args[0].AsString(), args[1].AsString()
	inv, err := ansible.ReadInventory(path)
	if err == nil {
		err = inv.LinksOutErr()
	}
	if err != nil {
		return providers.CallFunctionResponse{Error: fmt.Errorf("inventory: %w", err)}
	}
	g := inv.Group(name)
	if g == nil {
		return providers.CallFunctionResponse{Error: &providers.CallFunctionArgumentError{
			Text:             fmt.Sprintf("%s has no group %q; it has %s", path, name, strings.Join(append(slices.DeleteFunc(inv.GroupNames(), func(n string) bool { return n == "all" }), "all"), ", ")),
			FunctionArgument: 1,
		}}
	}
	hosts := map[string]cty.Value{}
	for _, h := range g.Names() {
		vars := g.Vars(h)
		obj := map[string]cty.Value{"address": cty.StringVal(h)}
		if a, _ := lastVar(vars, "ansible_host", "ansible_ssh_host"); a != "" {
			obj["address"] = cty.StringVal(a)
		}
		for _, s := range sshVars {
			v, varName := lastVar(vars, s.names...)
			if v == "" {
				continue
			}
			obj[s.to] = cty.StringVal(v)
			if s.to == "port" {
				n, err := strconv.Atoi(v)
				if err != nil || n < 1 || n > 65535 {
					return providers.CallFunctionResponse{Error: fmt.Errorf("inventory: %s sets %s for %s to %q, which isn't a port number", path, varName, h, v)}
				}
				obj[s.to] = cty.NumberIntVal(int64(n))
			}
		}
		vm := map[string]cty.Value{}
		for k, v := range vars {
			if !ansible.Encrypted(v) {
				vm[k] = cty.StringVal(v)
			}
		}
		obj["vars"] = cty.MapValEmpty(cty.String)
		if len(vm) > 0 {
			obj["vars"] = cty.MapVal(vm)
		}
		hosts[h] = cty.ObjectVal(obj)
	}
	if len(hosts) == 0 {
		return providers.CallFunctionResponse{Result: cty.EmptyObjectVal}
	}
	return providers.CallFunctionResponse{Result: cty.ObjectVal(hosts)}
}

// hostDataVars reads hostdata's vars: each a string or a list of strings.
// why says what's wrong, "" when nothing is.
func hostDataVars(v cty.Value) (map[string][]string, string) {
	vars := map[string][]string{}
	if v.IsNull() {
		return vars, ""
	}
	if !v.Type().IsObjectType() && !v.Type().IsMapType() {
		return nil, "vars must be a map or object, such as { host = each.key, group = [\"web\"] }"
	}
	for k, e := range v.AsValueMap() {
		switch {
		case e.IsNull():
		case e.Type() == cty.String:
			vars[k] = []string{e.AsString()}
		case e.CanIterateElements():
			// An empty list fills its layers with none, not an unset var;
			// an empty map stays an error, as it isn't a list.
			if ty := e.Type(); ty.IsListType() || ty.IsTupleType() || ty.IsSetType() {
				vars[k] = []string{}
			}
			for it := e.ElementIterator(); it.Next(); {
				_, item := it.Element()
				if item.Type() != cty.String || item.IsNull() {
					return nil, fmt.Sprintf("vars.%s must be a string or a list of strings", k)
				}
				vars[k] = append(vars[k], item.AsString())
			}
		default:
			return nil, fmt.Sprintf("vars.%s must be a string or a list of strings", k)
		}
	}
	return vars, ""
}

// hostDataResult is hostdata's result: values, and the file each came from.
func hostDataResult(res hostdata.Result) (values, from cty.Value) {
	f := map[string]cty.Value{}
	for k, file := range res.From {
		f[k] = cty.StringVal(file)
	}
	if len(res.Values) == 0 {
		return cty.EmptyObjectVal, cty.MapValEmpty(cty.String)
	}
	return cty.ObjectVal(res.Values), cty.MapVal(f)
}

// hostData is provider::conn3x::hostdata.
func hostData(args []cty.Value) providers.CallFunctionResponse {
	if len(args) != 2 {
		return providers.CallFunctionResponse{Error: fmt.Errorf("hostdata takes 2 arguments, dir and vars, not %d", len(args))}
	}
	if args[0].IsNull() {
		return providers.CallFunctionResponse{Error: &providers.CallFunctionArgumentError{Text: "dir can't be null", FunctionArgument: 0}}
	}
	// At validate, each.key and friends aren't known yet.
	if !args[0].IsKnown() || !args[1].IsWhollyKnown() {
		return providers.CallFunctionResponse{Result: cty.DynamicVal}
	}
	vars, why := hostDataVars(args[1])
	if why != "" {
		return providers.CallFunctionResponse{Error: &providers.CallFunctionArgumentError{Text: why, FunctionArgument: 1}}
	}
	res, err := hostdata.Load(args[0].AsString(), vars)
	if err != nil {
		return providers.CallFunctionResponse{Error: fmt.Errorf("hostdata: %w", err)}
	}
	values, fromVal := hostDataResult(res)
	return providers.CallFunctionResponse{Result: cty.ObjectVal(map[string]cty.Value{"values": values, "from": fromVal})}
}
