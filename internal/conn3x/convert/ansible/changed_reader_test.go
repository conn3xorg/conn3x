package ansible

import (
	"strings"
	"testing"
)

// A command task that reads only whether another task changed runs on
// triggers over that task's step's revision, with the conditions of that
// step's when too, as Ansible's is changed is false where the task was
// skipped. That holds only where the revision changes exactly when Ansible
// reports changed: a command or a package. Every other reader or source
// stays with a reason naming what's in the way.
func TestRoleChangedReaders(t *testing.T) {
	reader := `
- name: After.
  command: /usr/bin/after
  when: src is changed
`
	for _, tc := range []struct {
		name, tasks, want string
		hcl               []string
	}{
		{
			name: "a package with a when",
			tasks: `
- name: Install.
  package: { name: tree }
  register: src
  when: flag | bool
` + reader,
			hcl: []string{"step \"after\" {\n    when = var.flag\n    command {\n      command  = \"exec /usr/bin/after\"\n      triggers = [conn3x_package.n_"},
		},
		{
			name: "apt on one family, read by a command with its own when",
			tasks: `
- name: Install.
  apt: { name: tree, state: present }
  register: src
  when: ansible_facts.os_family == 'Debian'
- name: After.
  shell: /usr/bin/after
  when:
    - src is changed
    - flag | bool
`,
			hcl: []string{"when = var.flag && local.os_family[each.key] == \"debian\"\n", "triggers = [conn3x_package.n_"},
		},
		{
			name: "dnf, read as R.changed | bool",
			tasks: `
- name: Install.
  dnf: { name: tree, state: latest }
  register: src
- name: After.
  command: /usr/bin/after
  when: src.changed | bool
`,
			hcl: []string{"triggers = [conn3x_package.n_"},
		},
		{
			name: "the source stays for review",
			tasks: `
- name: Install.
  package: { name: tree }
  register: src
  become: true
` + reader,
			want: "reads whether src changed, and the task that registers it, at tasks/main.yml line 2, stays for review, so there's no step whose revision says whether it changed",
		},
		{
			name: "the source loops",
			tasks: `
- name: Install.
  package: { name: "{{ item }}" }
  loop: [tree, jq]
  register: src
` + reader,
			want: "loops, so it becomes a step per item, where Ansible's changed holds when any item changed",
		},
		{
			name: "the source's revision isn't checked against Ansible's changed",
			tasks: `
- name: Write.
  lineinfile: {path: /etc/x, line: "x", mode: "0644", create: true}
  register: src
` + reader,
			want: "at tasks/main.yml line 2, runs lineinfile, and the converter reads a step's revision as Ansible's changed only for command, shell, package, apt, dnf and yum",
		},
		{
			name: "the source is in a block with a rescue",
			tasks: `
- block:
    - name: Install.
      package: { name: tree }
      register: src
  rescue:
    - name: Say so.
      command: /usr/bin/notify
` + reader,
			want: "is in a block, whose steps the converter doesn't read revisions from yet",
		},
		{
			name: "the source is gated by only_if",
			tasks: `
- name: Install.
  package: { name: tree }
- name: Check.
  command: which tree
  changed_when: false
  failed_when: false
  register: probe
- name: Build.
  command: /usr/bin/build
  args: { creates: /tmp/built }
  when: probe.rc == 0
  register: src
` + reader,
			want: "runs only where its only_if holds, and the converter doesn't read a gated step's revision yet",
		},
		{
			name: "the source runs on the controller",
			tasks: `
- name: Build.
  command: /usr/bin/build
  args: { creates: /tmp/built }
  delegate_to: localhost
  register: src
` + reader,
			want: "delegates to controller, so its step isn't each host's own",
		},
		{
			name: "the source is only a cache refresh",
			tasks: `
- name: Refresh.
  apt: { update_cache: true }
  register: src
  when: flag | bool
` + reader,
			want: "at tasks/main.yml line 2, became no step before this one, whose revision triggers could read",
		},
		{
			name: "the reader restarts a service",
			tasks: `
- name: Install.
  package: { name: tree }
  register: src
- name: Restart.
  service: { name: app, state: restarted }
  when: src is changed
`,
			want: "reads whether src changed, and this service task takes no triggers: a circuit reruns a step when another changed only as a command step's triggers on that step's revision; for a restart or reload, notify a handler from the task that registers src",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := ConvertRole(writeRole(t, map[string]string{
				"defaults/main.yml": "flag: true\n",
				"tasks/main.yml":    tc.tasks,
			}))
			if err != nil {
				t.Fatal(err)
			}
			hcl := string(res.Files["main.circuit.hcl"])
			if tc.want == "" && len(res.Review) != 0 {
				t.Fatalf("review %+v", res.Review)
			}
			if got := reasons(res); !strings.Contains(got, tc.want) {
				t.Errorf("review: want %q in %q", tc.want, got)
			}
			for _, want := range tc.hcl {
				if !strings.Contains(hcl, want) {
					t.Errorf("want %q in:\n%s", want, hcl)
				}
			}
		})
	}
}
