// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"
)

// A role default that's a map of plain values, or a list of maps, becomes
// a typed variable where a when reads it in a form that keeps Ansible's
// meaning, checked against ansible-core 2.22.0; each other form stays and
// says why.
func TestRoleMapDefaults(t *testing.T) {
	task := func(when string) string {
		return "- name: T\n  lineinfile: {path: /etc/t, line: x, create: true}\n  when: " + when + "\n"
	}
	net := "net:\n  cni: 'flannel'\n  cidr: '10.244.0.0/16'\n  port: 80\n"
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  []string // in main.circuit.hcl and variables.tf
		not   []string
		why   string // the one review reason, "" for none
	}{
		{
			// A caller's map replaces the default whole, and a missing cni
			// stops Ansible: "object of type 'dict' has no attribute 'cni'".
			name:  "a key compared with text",
			files: map[string]string{"defaults/main.yml": net, "tasks/main.yml": task("net.cni == 'flannel'")},
			want:  []string{`when = var.net.cni == "flannel"`, "object({ cidr = optional(string), cni = string, port = optional(string) })", `cni  = "flannel"`},
		},
		{
			name:  "a key compared with text, not equal",
			files: map[string]string{"defaults/main.yml": net, "tasks/main.yml": task(`net.cidr != "x"`)},
			want:  []string{`when = var.net.cidr != "x"`, "cidr = string, cni = optional(string)"},
		},
		{
			name:  "keys of an empty map counted",
			files: map[string]string{"defaults/main.yml": "opts: {}\n", "tasks/main.yml": task("opts.keys() | length > 0")},
			want:  []string{"when = length(keys(var.opts)) > 0", "map(string)", "default     = {}"},
		},
		{
			name:  "keys of an empty map against another number",
			files: map[string]string{"defaults/main.yml": "opts: {}\n", "tasks/main.yml": task("opts.keys()|length == 2")},
			want:  []string{"when = length(keys(var.opts)) == 2"},
		},
		{
			// An object always has every attribute its type declares.
			name:  "keys of a map that isn't empty",
			files: map[string]string{"defaults/main.yml": net, "tasks/main.yml": task("net.keys() | length > 0")},
			why:   "counts the keys of net, whose role default isn't empty",
		},
		{
			name:  "a key the default doesn't have",
			files: map[string]string{"defaults/main.yml": net, "tasks/main.yml": task("net.mtu == '1500'")},
			why:   "reads net.mtu, a key the role default net doesn't have, so Ansible would stop there",
		},
		{
			// {items: S}: net.items == 'S' is False in ansible-core 2.22.0.
			name:  "a key named as a dict method",
			files: map[string]string{"defaults/main.yml": "net: {items: S}\n", "tasks/main.yml": task("net.items == 'S'")},
			why:   "reads net.items, which Jinja finds as a method of the dict, not its key",
		},
		{
			name:  "a key whose default is a number",
			files: map[string]string{"defaults/main.yml": net, "tasks/main.yml": task("net.port == '80'")},
			why:   "reads net.port, a number in the role default",
		},
		{
			name:  "another form",
			files: map[string]string{"defaults/main.yml": net, "tasks/main.yml": task(`"'flan' in net.cni"`)},
			why:   "reads the role default net as 'flan' in net.cni; it is a map, which the converter carries over as a variable only for a when that compares",
		},
		{
			name:  "a map default printed through to_nice_json",
			files: map[string]string{"defaults/main.yml": "opts: {}\n", "tasks/main.yml": "- name: T\n  lineinfile: {path: /etc/t, line: \"{{ opts | to_nice_json }}\", create: true}\n"},
			why:   "the filter to_nice_json, in {{ opts | to_nice_json }}, which writes JSON over several lines indented by 4",
		},
		{
			name:  "a map default no task reads",
			files: map[string]string{"defaults/main.yml": net, "tasks/main.yml": "- name: T\n  lineinfile: {path: /etc/t, line: x, create: true}\n"},
			want:  []string{`# Default "net" (defaults/main.yml line 1) is a map, which`},
			not:   []string{`variable "net"`},
		},
		{
			name:  "a map default vars/main.yml also sets",
			files: map[string]string{"defaults/main.yml": net, "vars/main.yml": net, "tasks/main.yml": task("net.cni == 'flannel'")},
			why:   "reads the role default net; it is a list, a map or an alias",
		},
		{
			// PyYAML reads on: as True, so net.on isn't there in Ansible.
			name:  "a map with a YAML 1.1 bool key",
			files: map[string]string{"defaults/main.yml": "net: {on: x}\n", "tasks/main.yml": task("net.cni == 'x'")},
			why:   "reads the role default net; it is a list, a map or an alias",
		},
		{
			name:  "the length of a list of maps",
			files: map[string]string{"defaults/main.yml": "hba:\n  - {type: local, user: all}\n  - {type: host, address: '::1/128'}\n", "tasks/main.yml": task("hba | length > 0")},
			want:  []string{"when = length(var.hba) > 0", "list(map(string))", `address = "::1/128"`},
		},
		{
			name:  "a list of maps with Jinja in it",
			files: map[string]string{"defaults/main.yml": "m: md5\nhba:\n  - {type: local, method: \"{{ m }}\"}\n", "tasks/main.yml": task("hba | length > 0")},
			why:   `reads the role default hba; it is a list of maps whose values use Jinja, such as "{{ m }}"`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := ConvertRole(writeRole(t, tc.files))
			if err != nil {
				t.Fatal(err)
			}
			out := string(res.Files["main.circuit.hcl"]) + string(res.Files["variables.tf"])
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("missing %s in\n%s", w, out)
				}
			}
			for _, w := range tc.not {
				if strings.Contains(out, w) {
					t.Errorf("has %s in\n%s", w, out)
				}
			}
			got := reasons(res)
			switch {
			case tc.why == "" && len(res.Review) > 0:
				t.Errorf("review:\n%s", got)
			case tc.why != "" && !strings.Contains(got, tc.why):
				t.Errorf("review is\n%s\nwant %q", got, tc.why)
			}
		})
	}
}

// The role in testdata/role/mapdef, which the e2e test applies, converts
// in full, and the same each time.
func TestRoleMapDefaultsGolden(t *testing.T) {
	res := goldenRole(t, "mapdef")
	if len(res.Review) != 0 || res.Converted != 4 {
		t.Errorf("converted %d, review %+v", res.Converted, res.Review)
	}
}
