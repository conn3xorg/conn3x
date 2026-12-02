// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/providers"
)

func TestInventoryFunction(t *testing.T) {
	p, _ := New()
	if _, ok := p.GetProviderSchema(ctx).Functions["inventory"]; !ok {
		t.Fatal("inventory isn't in the provider schema")
	}
	call := func(path, group string) providers.CallFunctionResponse {
		return p.CallFunction(ctx, providers.CallFunctionRequest{Name: "inventory", Arguments: []cty.Value{cty.StringVal(path), cty.StringVal(group)}})
	}
	for _, file := range []string{"hosts.ini", "hosts.yml"} {
		path := filepath.Join("..", "convert", "ansible", "testdata", "inv", file)
		resp := call(path, "prod")
		if resp.Error != nil {
			t.Fatalf("%s: %v", file, resp.Error)
		}
		hosts := resp.Result
		web2, db := hosts.GetAttr("web2"), hosts.GetAttr("db1.example.com")
		if web2.GetAttr("address").AsString() != "203.0.113.11" || web2.GetAttr("user").AsString() != "deploy" || web2.Type().HasAttribute("port") {
			t.Errorf("%s: web2 = %#v", file, web2)
		}
		if db.GetAttr("address").AsString() != "db1.example.com" || !db.GetAttr("port").Equals(cty.NumberIntVal(2222)).True() || db.GetAttr("user").AsString() != "admin" {
			t.Errorf("%s: db1 = %#v", file, db)
		}
		if db.GetAttr("vars").Index(cty.StringVal("ansible_user")).AsString() != "admin" {
			t.Errorf("%s: db1's vars = %#v", file, db.GetAttr("vars"))
		}
		if n := len(hosts.Type().AttributeTypes()); n != 3 {
			t.Errorf("%s: prod has %d hosts, want 3", file, n)
		}
		if resp := call(path, "nope"); resp.Error == nil || !strings.Contains(resp.Error.Error(), `has no group "nope"; it has db, prod, `) {
			t.Errorf("%s: unknown group: %v", file, resp.Error)
		}
	}
	if resp := call("does-not-exist.ini", "all"); resp.Error == nil {
		t.Error("a missing file should be an error")
	}
}

// TestInventoryFunctionOlderSSHNames checks that the older ansible_ssh_*
// names count, and that when a host sets both names of a pair the later
// one wins, as conn3x run reads them.
func TestInventoryFunctionOlderSSHNames(t *testing.T) {
	ini := `[prod]
web1 ansible_ssh_host=10.0.0.5 ansible_ssh_user=ops ansible_ssh_port=2200 ansible_ssh_private_key_file=/keys/old
web2 ansible_host=10.0.0.6 ansible_ssh_host=10.0.0.9 ansible_user=a ansible_ssh_user=b ansible_port=2201 ansible_ssh_port=2202
`
	path := filepath.Join(t.TempDir(), "hosts.ini")
	if err := os.WriteFile(path, []byte(ini), 0o600); err != nil {
		t.Fatal(err)
	}
	p, _ := New()
	resp := p.CallFunction(ctx, providers.CallFunctionRequest{Name: "inventory", Arguments: []cty.Value{cty.StringVal(path), cty.StringVal("prod")}})
	if resp.Error != nil {
		t.Fatal(resp.Error)
	}
	str := func(v cty.Value, k string) string {
		if !v.Type().HasAttribute(k) {
			return "<unset>"
		}
		return v.GetAttr(k).AsString()
	}
	web1, web2 := resp.Result.GetAttr("web1"), resp.Result.GetAttr("web2")
	if got := str(web1, "address"); got != "10.0.0.5" {
		t.Errorf("web1 address = %q, want \"10.0.0.5\"", got)
	}
	if got := str(web1, "user"); got != "ops" {
		t.Errorf("web1 user = %q, want \"ops\"", got)
	}
	if got := str(web1, "private_key_file"); got != "/keys/old" {
		t.Errorf("web1 private_key_file = %q, want \"/keys/old\"", got)
	}
	if !web1.Type().HasAttribute("port") || !web1.GetAttr("port").Equals(cty.NumberIntVal(2200)).True() {
		t.Errorf("web1 port is not 2200")
	}
	if got := str(web2, "address"); got != "10.0.0.9" {
		t.Errorf("web2 address = %q, want \"10.0.0.9\" (ansible_ssh_host is read last)", got)
	}
	if got := str(web2, "user"); got != "b" {
		t.Errorf("web2 user = %q, want \"b\" (ansible_ssh_user is read last)", got)
	}
	if !web2.Type().HasAttribute("port") || !web2.GetAttr("port").Equals(cty.NumberIntVal(2202)).True() {
		t.Errorf("web2 port is not 2202 (ansible_ssh_port is read last)")
	}
}

func TestInventoryFunctionInvalidPortNamesVariable(t *testing.T) {
	for _, tc := range []struct {
		name string
		vars string
		want string
	}{
		{name: "new name", vars: "ansible_port=abc", want: "ansible_port"},
		{name: "older name", vars: "ansible_ssh_port=abc", want: "ansible_ssh_port"},
		{name: "later alias wins", vars: "ansible_port=2200 ansible_ssh_port=abc", want: "ansible_ssh_port"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "hosts.ini")
			ini := "[prod]\nweb1 " + tc.vars + "\n"
			if err := os.WriteFile(path, []byte(ini), 0o600); err != nil {
				t.Fatal(err)
			}
			p, _ := New()
			resp := p.CallFunction(ctx, providers.CallFunctionRequest{Name: "inventory", Arguments: []cty.Value{cty.StringVal(path), cty.StringVal("prod")}})
			if resp.Error == nil || !strings.Contains(resp.Error.Error(), "sets "+tc.want+" for web1") {
				t.Fatalf("error = %v, want port error naming %q", resp.Error, tc.want)
			}
		})
	}
}
