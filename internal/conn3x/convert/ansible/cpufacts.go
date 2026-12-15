// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"fmt"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// A role default can be built from a host fact:
//
//	nginx_worker_processes: >-
//	  "{{ ansible_facts.processor_vcpus | default(ansible_facts.processor_count) }}"
//
// A template that prints it gets the value for the step's host, worked
// out the way Ansible works it out, and the caller can still set it.
// Only facts the converter reads exactly as Ansible does count.
//
// processor_vcpus isn't nproc, getconf _NPROCESSORS_ONLN or conn3x_host's
// cpus. ansible-core (module_utils/facts/hardware/linux.py,
// get_cpu_facts) reads only /proc/cpuinfo: threads per core, rounded the
// Python way, times sockets times cores per socket, from the first
// socket's "cpu cores" and the first core's "siblings". So it ignores the
// CPU affinity nproc reads, counts every CPU of the machine in a container
// that /proc/cpuinfo shows them all to, and on a CPU with cores of two
// kinds can differ from the count of CPUs. On ARM and POWER it counts the
// "processor" lines; on Xen paravirt, the model name lines; on s390x, it
// reads "# processors". cpuinfoProbe runs that same count on the host at
// plan time; TestCPUInfoProbe holds it to what get_cpu_facts reads from
// sample files.

// factDefault is a default built from host facts: the HCL of its value on
// the step's host, whether that reads processor_vcpus, and the comment
// written in its place when no converted template prints it.
type factDefault struct {
	expr, note string
	cpu        bool
}

// factExpr is the HCL for the text a default built only from text and
// exact host facts takes on the step's host, or "".
func factExpr(n *yaml.Node) (expr string, cpu bool) {
	if n == nil || n.Kind != yaml.ScalarNode || n.Tag == "!!binary" {
		return "", false
	}
	v := n.Value
	refs := factRef.FindAllStringSubmatchIndex(v, -1)
	if len(refs) == 0 {
		return "", false
	}
	var b strings.Builder
	last := 0
	for _, m := range refs {
		lit := v[last:m[0]]
		if strings.Contains(lit, "{{") || strings.Contains(lit, "{%") || strings.Contains(lit, "{#") {
			return "", false
		}
		b.WriteString(quoted(lit))
		group := func(i int) string {
			if m[i] < 0 {
				return ""
			}
			return v[m[i]:m[i+1]]
		}
		name, alt := group(2)+group(4)+group(6), group(8)+group(10)+group(12)
		e, ok := exactFacts[name]
		switch {
		case !ok:
			return "", false
		case alt != "" && (name != "processor_vcpus" || alt != "processor_count"):
			// Ansible sets processor_vcpus wherever it sets processor_count.
			return "", false
		}
		cpu = cpu || name == "processor_vcpus"
		guard(&b)
		b.WriteString("${" + e + "}")
		last = m[1]
	}
	lit := v[last:]
	if strings.Contains(lit, "{{") || strings.Contains(lit, "{%") || strings.Contains(lit, "{#") {
		return "", false
	}
	b.WriteString(quoted(lit))
	return `"` + b.String() + `"`, cpu
}

// factSpell matches one of Ansible's spellings of a fact: ansible_facts.x,
// ansible_facts['x'] or ansible_x.
const factSpell = `(?:ansible_facts\.(\w+)|ansible_facts\[["'](\w+)["']\]|ansible_(\w+))`

// factRef is a {{ }} of a fact, alone or through default of another.
var factRef = regexp.MustCompile(`\{\{\s*` + factSpell + `(?:\s*\|\s*default\(\s*` + factSpell + `\s*\))?\s*\}\}`)

// exactFacts are the facts a default can be built from, by Ansible's
// name without ansible_, as the HCL that reads the same text for the step's
// host. A fact the circuit reads differently from Ansible isn't here.
var exactFacts = map[string]string{
	"processor_vcpus": `nonsensitive(chomp(data.conn3x_command.ansible_processor_vcpus[each.key].stdout))`,
}

// cpuinfoProbe prints processor_vcpus as ansible-core 2.22's
// get_cpu_facts works it out on Linux, or exits 1 where that would stop
// the play: /proc/cpuinfo unreadable, or a count that isn't a whole number.
// It refuses bytes other than printable ASCII, tabs and line breaks, where
// Python's splitlines and strip would cut the lines differently. physid and
// coreid start as Python's int 0, a key no text read from the file equals.
const cpuinfoProbe = `[ -r /proc/cpuinfo ] || { echo "/proc/cpuinfo can't be read, so Ansible has no processor_vcpus" >&2; exit 1; }
xen=0
if [ -e /proc/xen ]; then
  xen=1
elif [ -r /sys/hypervisor/type ]; then
  if LC_ALL=C grep -q '[^[:print:][:blank:]]' /sys/hypervisor/type; then echo "/sys/hypervisor/type has bytes the probe doesn't read as Ansible does" >&2; exit 1; fi
  if [ "$(LC_ALL=C awk 'NF { sub(/^[ \t]+/, ""); sub(/[ \t]+$/, ""); print; exit }' /sys/hypervisor/type)" = xen ]; then xen=1; fi
fi
if LC_ALL=C grep -q '[^[:print:][:blank:]]' /proc/cpuinfo; then echo "/proc/cpuinfo has bytes the probe doesn't read as Ansible does" >&2; exit 1; fi
LC_ALL=C awk -v xen="$xen" -v arch="$(uname -m)" '
function strip(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
function num(s) { if (s !~ /^[0-9]+$/) { print "/proc/cpuinfo has " key ": " s ", which Ansible cannot read as a number" > "/dev/stderr"; bad = 1; exit 1 } return s + 0 }
function pyround(a, b,   q, r) { q = int(a / b); r = a - q * b; if (2 * r > b || 2 * r == b && q % 2 == 1) q++; return q }
BEGIN { physid = SUBSEP; coreid = SUBSEP }
{
  p = index($0, ":")
  if (p) { key = strip(substr($0, 1, p - 1)); val = strip(substr($0, p + 1)) } else { key = strip($0); val = "" }
  if (xen && key == "flags" && index(val, "vme") == 0) pv = 1
  if (key == "model name" || key == "Processor" || key == "vendor_id" || key == "cpu" || key == "Vendor" || key == "processor") {
    if (key == "vendor_id") vendor++
    if (key == "model name") model++
    if (key == "processor") proc++
    i++
  } else if (key == "physical id") {
    physid = val
    if (!(physid in sockets)) { sockets[physid] = 1; sorder[++ns] = physid }
  } else if (key == "core id") {
    coreid = val
    if (!(coreid in sockets)) { if (!(coreid in cores)) corder[++nc] = coreid; cores[coreid] = 1 }
  } else if (key == "cpu cores") {
    if (!(physid in sockets)) sorder[++ns] = physid
    sockets[physid] = num(val)
  } else if (key == "siblings") {
    if (!(coreid in cores)) corder[++nc] = coreid
    cores[coreid] = num(val)
  } else if (key == "# processors") zp = num(val)
  else if (key == "max thread id") zmt = num(val) + 1
  else if (key == "ncpus active") i = num(val)
}
END {
  if (bad) exit 1
  if (vendor > 0 && vendor == model) i = vendor
  if (arch ~ /^(armv|aarch|ppc)/) i = proc
  if (arch == "s390x") { if (zmt == 0) { print "/proc/cpuinfo has no max thread id, where Ansible divides by it" > "/dev/stderr"; exit 1 } print zp + 0; exit }
  if (pv) { print i + 0; exit }
  count = ns ? ns : i
  c = ns && sockets[sorder[1]] ? sockets[sorder[1]] : 1
  t = nc ? pyround(cores[corder[1]], c) : pyround(1, c)
  print t * count * c
}' /proc/cpuinfo
`

// cpuinfoBlock is the data source that runs cpuinfoProbe on every host.
func cpuinfoBlock() string {
	return fmt.Sprintf(`
# Each host's processor_vcpus, counted from /proc/cpuinfo as Ansible's
# fact gathering counts it, which can differ from nproc. Read at plan time,
# so the host has to be up then.
data "conn3x_command" "ansible_processor_vcpus" {
  for_each = var.hosts
  command  = <<-EOT
%sEOT

  ssh {
    host             = try(each.value.address, each.value)
    port             = try(each.value.port, var.ssh_port)
    user             = try(each.value.user, var.ssh_user)
    host_key         = try(each.value.host_key, null)
    container        = try(each.value.container, null)
    private_key_file = var.ssh_private_key_file
    known_hosts_file = var.ssh_known_hosts_file
    become           = var.ssh_become
  }

  lifecycle {
    postcondition {
      condition     = self.exit_code == 0
      error_message = "Counting the CPUs in /proc/cpuinfo exited ${self.exit_code} on host ${each.key}, where Ansible would have no processor_vcpus."
    }
  }
}
`, cpuinfoProbe)
}
