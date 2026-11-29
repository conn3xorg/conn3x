// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestCPUInfoProbe runs the probe on each /proc/cpuinfo in
// testdata/cpuinfo. want is processor_vcpus as ansible-core 2.22.0's
// get_cpu_facts reads it from the same file, or "" where it raises.
// A hybrid CPU, with cores of two kinds, gets more than it has: siblings
// over cpu cores rounds up to two threads a core.
func TestCPUInfoProbe(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	for _, c := range []struct {
		name string
		xen  bool
		arch string
		want string
		cpus int // processor lines, as nproc would count them
	}{
		{"x86-2socket-ht", false, "x86_64", "8", 8},
		{"x86-hybrid-2p2e", false, "x86_64", "8", 6},
		{"x86-hybrid-3p2e", false, "x86_64", "10", 8},
		{"xen-pv", true, "x86_64", "3", 3},
		{"aarch64", false, "aarch64", "4", 4},
		{"s390x", false, "s390x", "4", 0},
		{"bad-number", false, "x86_64", "", 1},
	} {
		dir := t.TempDir()
		xen := filepath.Join(dir, "xen")
		if c.xen {
			xen = filepath.Join("testdata", "cpuinfo") // any path that exists
		}
		script := strings.NewReplacer(
			"/proc/cpuinfo", filepath.Join("testdata", "cpuinfo", c.name),
			"/proc/xen", xen,
			"/sys/hypervisor/type", filepath.Join(dir, "type"),
			"$(uname -m)", c.arch,
		).Replace(cpuinfoProbe)
		out, err := exec.Command(sh, "-c", script).Output()
		got := strings.TrimSuffix(string(out), "\n")
		if err != nil {
			got = ""
		}
		if got != c.want {
			t.Errorf("%s: probe printed %q (%v), Ansible reads %q", c.name, got, err, c.want)
		}
	}
}

func TestFactExpr(t *testing.T) {
	const vcpus = `${nonsensitive(chomp(data.conn3x_command.ansible_processor_vcpus[each.key].stdout))}`
	for src, want := range map[string]string{
		">-\n  \"{{ ansible_facts.processor_vcpus | default(ansible_facts.processor_count) }}\"": `"\"` + vcpus + `\""`,
		`"{{ ansible_facts['processor_vcpus'] }}"`:                                               `"` + vcpus + `"`,
		`"x {{ ansible_processor_vcpus }} ${y} %{z}"`:                                            `"x ` + vcpus + ` $${y} %%{z}"`,
		`"{{ ansible_facts.processor_count }}"`:                                                  "", // not read exactly yet
		`"{{ ansible_facts.processor_vcpus | default(2) }}"`:                                     "",
		`"{{ ansible_facts.processor_vcpus | int }}"`:                                            "",
		`"{{ ansible_facts.processor_vcpus }} {{ name }}"`:                                       "",
		`"{{ name }}"`: "",
	} {
		var doc yaml.Node
		if err := yaml.Unmarshal([]byte("k: "+src), &doc); err != nil {
			t.Fatal(err)
		}
		if got, _ := factExpr(doc.Content[0].Content[1]); got != want {
			t.Errorf("%s:\n got %s\nwant %s", src, got, want)
		}
	}
}
