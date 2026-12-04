// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// -list-hosts prints what a pattern matches and connects to nothing: the
// hosts below have no address that answers.
func TestRunListHosts(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	unsorted := write("unsorted.ini", "[web]\nweb[01:03].example.com\ndb-[a:c]\nweb0 ansible_host=192.0.2.9\n")
	inv := write("inventory.ini", "[web]\nweb1 ansible_host=192.0.2.1\nweb2 ansible_host=192.0.2.2\nweb3 ansible_host=192.0.2.3\n[db]\ndb1 ansible_host=192.0.2.9\n")
	ports := write("ports.ini", "[web]\nweb1 ansible_port=bad ansible_ssh_port=65535\nweb2 ansible_connection=local ansible_port=bad\n")
	write("t.task.hcl", "task \"t\" {\n  step \"s\" {\n    command {\n      command = \"true\"\n    }\n  }\n}\n")
	plan := write("p.plan.hcl", "plan \"p\" {\n  run \"app\" {\n    task  = \"t.task.hcl\"\n    hosts = \"web*:!web3\"\n  }\n  run \"data\" {\n    task  = \"t.task.hcl\"\n    hosts = \"db\"\n  }\n}\n")
	circuits := filepath.Join(dir, "circuits")
	if err := os.Mkdir(circuits, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(circuits, "web.circuit.hcl"), []byte("circuit \"web\" {\n  hosts = { w1 = \"192.0.2.1\", w2 = \"192.0.2.2\" }\n  ssh {\n    user = \"root\"\n  }\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		name string
		o    runOptions
		want string
	}{
		{"pattern", runOptions{inventory: inv, pattern: "web*:!web3"}, "  hosts (2):\n    web1\n    web2\n"},
		{"no match", runOptions{inventory: inv, pattern: "cache"}, "  hosts (0):\n"},
		{"json", runOptions{inventory: inv, pattern: "web*:!web3", json: true}, `["web1","web2"]` + "\n"},
		{"json, no match", runOptions{inventory: inv, pattern: "cache", json: true}, "[]\n"},
		{"circuits", runOptions{circuits: circuits, pattern: "web"}, "  hosts (2):\n    w1\n    w2\n"},
		{"plan", runOptions{inventory: inv, plan: plan, pattern: "all"}, "run app, task t:\n  hosts (2):\n    web1\n    web2\nrun data, task t:\n  hosts (1):\n    db1\n"},
		{"-a is ignored", runOptions{inventory: inv, pattern: "db", args: "uptime"}, "  hosts (1):\n    db1\n"},
		{"host list", runOptions{inventory: "192.0.2.1,192.0.2.2,", pattern: "all"}, "  hosts (2):\n    192.0.2.1\n    192.0.2.2\n"},
		{"one host, trailing comma", runOptions{inventory: "192.0.2.1,", pattern: "all"}, "  hosts (1):\n    192.0.2.1\n"},
		{"host list, pattern", runOptions{inventory: "web1, web2,,web1", pattern: "web2"}, "  hosts (1):\n    web2\n"},
		{"ports by connection", runOptions{inventory: ports, pattern: "all", json: true}, "[\"web1\",\"web2\"]\n"},
		{"inventory order", runOptions{inventory: unsorted, pattern: "all"}, "  hosts (7):\n    web01.example.com\n    web02.example.com\n    web03.example.com\n    db-a\n    db-b\n    db-c\n    web0\n"},
		{"inventory order, pattern", runOptions{inventory: unsorted, pattern: "web0:db-b:web02.example.com"}, "  hosts (3):\n    web02.example.com\n    db-b\n    web0\n"},
	} {
		c.o.listHosts = true
		var out, errOut bytes.Buffer
		if code := runRun(context.Background(), c.o, &out, &errOut); code != 0 || out.String() != c.want {
			t.Errorf("%s: exit %d, stdout:\n%s\nstderr: %s\nwant:\n%s", c.name, code, out.String(), errOut.String(), c.want)
		}
	}

	var out, errOut bytes.Buffer
	if code := runRun(context.Background(), runOptions{inventory: inv, plan: plan, pattern: "all", json: true, listHosts: true}, &out, &errOut); code != 0 {
		t.Fatalf("plan, json: exit %d: %s", code, errOut.String())
	}
	var runs []struct {
		Run   string   `json:"run"`
		Hosts []string `json:"hosts"`
	}
	if err := json.Unmarshal(out.Bytes(), &runs); err != nil || len(runs) != 2 || runs[0].Run != "app" || len(runs[0].Hosts) != 2 || runs[1].Hosts[0] != "db1" {
		t.Errorf("plan, json: %v %+v:\n%s", err, runs, out.String())
	}
}

func TestRunListHostsWarnsAboutUnknownInventoryKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hosts.yml")
	if err := os.WriteFile(path, []byte("web:\n  hosts:\n    web1: {}\n  host: {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	o := runOptions{inventory: path, pattern: "web", json: true, listHosts: true}
	if code := runRun(context.Background(), o, &out, &errOut); code != 0 || out.String() != "[\"web1\"]\n" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), errOut.String())
	}
	want := "Warning: " + path + `: group "web" has key "host", which was skipped: a group takes hosts, vars and children; did you mean "hosts"?` + "\n"
	if errOut.String() != want {
		t.Errorf("stderr = %q, want %q", errOut.String(), want)
	}
}

// -i takes a host list as Ansible's host_list plugin does: a port after the
// name, or after a bracketed IPv6 address, and a bare IPv6 address as is.
func TestInventoryHostList(t *testing.T) {
	for _, c := range []struct {
		in   string
		want []listedHost
	}{
		{"web1,web2,", []listedHost{{name: "web1"}, {name: "web2"}}},
		{" web1 , ,web1,", []listedHost{{name: "web1"}}},
		{"web1:2222,", []listedHost{{name: "web1", port: "2222"}}},
		{"[2001:db8::1]:2222,web2", []listedHost{{name: "2001:db8::1", port: "2222"}, {name: "web2"}}},
		{"[2001:db8::1],", []listedHost{{name: "2001:db8::1"}}},
		{"2001:db8::1,", []listedHost{{name: "2001:db8::1"}}},
	} {
		got, ok, err := inventoryHostList(c.in)
		if err != nil || !ok || !slices.Equal(got, c.want) {
			t.Errorf("%q: %v %v %v, want %v", c.in, got, ok, err, c.want)
		}
	}
	for _, in := range []string{"inventory.ini", ""} {
		if got, ok, err := inventoryHostList(in); ok || err != nil || got != nil {
			t.Errorf("%q is not a list: %v %v %v", in, got, ok, err)
		}
	}
	for in, want := range map[string]string{
		"web1:ssh,":          "isn't a number from 1 to 65535",
		"web1:0,":            "isn't a number from 1 to 65535",
		"web1:70000,":        "isn't a number from 1 to 65535",
		"[2001:db8::1:2222,": "opens [ without closing it",
		"[2001:db8::1]2222,": "only :PORT can go",
		":2222,":             "has a port but no host",
	} {
		if _, _, err := inventoryHostList(in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", in, err, want)
		}
	}
}
