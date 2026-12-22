// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"
)

// The role in testdata/role/setfact, which the e2e test applies, converts
// in full, and the same each time. Its per-family includes are literal,
// each under a when: one named with Jinja would withhold every name
// (#2220), as TestSecretPathsJinjaIncludes and TestRoleSetFact cover.
func TestRoleSetFactGolden(t *testing.T) {
	res := goldenRole(t, "setfact")
	// The tool is read in a line, free text the structural rule withholds
	// (#2220), so its set_facts and the lines stay for review.
	if len(res.Review) != 4 || res.Converted != 3 {
		t.Errorf("converted %d, review %+v", res.Converted, res.Review)
	}
}

// The role in testdata/role/famfact, which the e2e test applies: defaults
// from vars/<family>.yml under an include's when, one starting with a
// digit, convert in full, and the same each time.
func TestRoleFamilySetFactGolden(t *testing.T) {
	res := goldenRole(t, "famfact")
	// The file's name is read in a line, free text the structural rule
	// withholds (#2220), so that task stays for review.
	if len(res.Review) != 1 || res.Converted != 4 {
		t.Errorf("converted %d, review %+v", res.Converted, res.Review)
	}
}

// A set_fact whose values and when the plan can know becomes a local the
// steps after it read; each reason it can't stays for review.
func TestRoleSetFact(t *testing.T) {
	// How it translates, not what the structural rule withholds (#2220).
	noFreeTextRule(t)
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  []string // in main.circuit.hcl and variables.tf
		not   []string
		why   []string // the first review reasons, in order
	}{
		{
			name: "per host, from facts, no default",
			files: map[string]string{"tasks/main.yml": `- set_fact: {tool: dnf-automatic}
  when: ansible_facts.distribution_major_version | int >= 8
- set_fact: {tool: yum-cron}
  when: ansible_facts.distribution_major_version | int <= 7
- name: Install
  package: {name: "{{ tool }}"}
- name: Mark
  lineinfile: {path: /etc/tool, line: "{{ tool }}", create: true}
`},
			want: []string{
				// Alone, a null would leave the name out: quoted, it stops the plan.
				`name = "${local.tool[each.key]}"`,
				`line   = "${local.tool[each.key]}"`,
				`tool = { for name, h in var.hosts : name => (try(tonumber(split(".", data.conn3x_host.facts[name].os_version)[0]), 0) <= 7) ? "yum-cron" : (try(tonumber(split(".", data.conn3x_host.facts[name].os_version)[0]), 0) >= 8) ? "dnf-automatic" : null }`,
				`data "conn3x_host" "facts"`,
				"a host none of them holds for stops at plan",
			},
		},
		{
			name: "over a role default, after it only",
			files: map[string]string{
				"defaults/main.yml": "gems: rubygems\n",
				"tasks/main.yml": `- name: Before
  apt: {name: "{{ gems }}"}
- set_fact: {gems: rubygems-integration}
  when: ansible_facts.distribution == 'Ubuntu' and ansible_facts.distribution_release == 'trusty'
- name: After
  apt: {name: "{{ gems }}"}
`},
			want: []string{
				`name = var.gems`,
				`name = local.gems[each.key]`,
				`: var.gems }`,
				"else the role default",
				// The default still goes in a package name after the set_fact.
				`condition     = !strcontains(var.gems, ",")`,
			},
		},
		{
			name: "from a default's when, built from a default",
			files: map[string]string{
				"defaults/main.yml": "method: package\ndir: /opt/app\n",
				"tasks/main.yml": `- set_fact: {script: "{{ dir }}/run"}
  when: method == 'source'
- set_fact: {script: /usr/bin/app}
  when: method == 'package'
- name: Note
  lineinfile: {path: /etc/app-script, line: "{{ script }}", create: true}
`},
			want: []string{
				`script = (var.method == "package") ? "/usr/bin/app" : (var.method == "source") ? "${var.dir}/run" : null`,
				`line   = "${local.script}"`,
			},
		},
		{
			name: "a step between two set_facts reads its own local",
			files: map[string]string{"tasks/main.yml": `- set_fact: {msg: one}
- name: First
  lineinfile: {path: /etc/one, line: "{{ msg }}", create: true}
- set_fact: {msg: two}
- name: Second
  lineinfile: {path: /etc/two, line: "{{ msg }}", create: true}
`},
			want: []string{`line   = local.msg_1`, `line   = local.msg`, `msg_1 = "one"`, `msg   = "two"`},
		},
		{
			name: "in a path, the values held to it",
			files: map[string]string{
				"defaults/main.yml": "conf: /etc/app.conf\n",
				"tasks/main.yml": `- set_fact: {conf: /etc/app/app.conf}
  when: ansible_os_family == 'RedHat' and ansible_facts.distribution_major_version | int >= 9
- name: Conf
  file: {path: "{{ conf }}", state: directory}
`},
			want: []string{`path = local.conf[each.key]`, `condition     = startswith(var.conf, "/")`},
		},
		{
			// An include named with Jinja could be any file, so every
			// name is withheld and the fact isn't written out (#2220).
			name: "plain text in a family's file, read there, is withheld",
			files: map[string]string{
				"tasks/main.yml": "- include_tasks: \"setup-{{ ansible_os_family }}.yml\"\n",
				"tasks/setup-Debian.yml": `- set_fact: {repo: "https://example.com/deb"}
- name: Mark
  lineinfile: {path: /etc/repo, line: "{{ repo }}", create: true}
`,
				"tasks/setup-RedHat.yml": "- name: Nothing\n  file: {path: /srv/x, state: directory}\n",
			},
			not: []string{`line   = "https://example.com/deb"`},
			why: []string{"uses the set_fact module"},
		},
		{
			name: "built from a registered result",
			files: map[string]string{"tasks/main.yml": `- command: haproxy -v
  register: out
  changed_when: false
- set_fact: {ver: "{{ out.stdout_lines[0] | regex_replace('x', 'y') }}"}
- name: Use
  lineinfile: {path: /etc/v, line: "{{ ver }}", create: true}
`},
			why: []string{"builds ver from out, which a task registers as the play runs; a step's arguments are fixed when Conn3x plans, and only a when or an only_if can read a probe's result"},
		},
		{
			name: "built with a filter",
			files: map[string]string{
				"defaults/main.yml": "version: \"6.6\"\n",
				"tasks/main.yml":    "- set_fact: {repo: \"v{{ version | replace('.', '') }}\"}\n- name: Use\n  lineinfile: {path: /etc/v, line: \"{{ repo }}\", create: true}\n",
			},
			why: []string{"builds repo with the replace filter, which the converter can't translate yet"},
		},
		{
			name:  "built with a lookup",
			files: map[string]string{"tasks/main.yml": "- set_fact: {k: \"{{ lookup('env', 'HOME') }}\"}\n- name: Use\n  lineinfile: {path: /etc/v, line: \"{{ k }}\", create: true}\n"},
			why:   []string{"builds k with a lookup, which the converter can't translate yet"},
		},
		{
			name:  "nothing reads it",
			files: map[string]string{"tasks/main.yml": "- set_fact: {for_later: x}\n  when: ansible_os_family == 'RedHat'\n"},
			why:   []string{"sets for_later, which nothing in the role reads: it's for a role later in the play, and a circuit doesn't hand facts to another"},
		},
		{
			name:  "cacheable",
			files: map[string]string{"tasks/main.yml": "- set_fact: {k: x, cacheable: true}\n- name: Use\n  lineinfile: {path: /etc/v, line: \"{{ k }}\", create: true}\n"},
			why:   []string{"sets cacheable, which keeps the facts for later plays, and a circuit has no fact cache"},
		},
		{
			name:  "a when the plan can't know",
			files: map[string]string{"tasks/main.yml": "- set_fact: {k: x}\n  when: other | int > 3\n- name: Use\n  lineinfile: {path: /etc/v, line: \"{{ k }}\", create: true}\n"},
			why:   []string{"sets k only where its when holds, and the converter can't work that when out at plan"},
		},
		{
			name: "read by a template",
			files: map[string]string{
				"tasks/main.yml": "- set_fact: {k: x}\n  when: ansible_os_family == 'RedHat'\n- name: Use\n  template: {src: a.j2, dest: /etc/a}\n",
				"templates/a.j2": "{{ k }}\n",
			},
			why: []string{"sets k, but templates/a.j2 reads it, where a step can't take a value a set_fact picks per host"},
		},
		{
			name: "read by a handler, which runs after every task",
			files: map[string]string{
				"tasks/main.yml":    "- set_fact: {svc: nginx}\n  when: ansible_os_family == 'RedHat'\n",
				"handlers/main.yml": "- name: restart\n  service: {name: \"{{ svc }}\", state: restarted}\n",
			},
			// Handlers convert first.
			why: []string{`name refers to "svc"`, "sets svc, but handlers/main.yml reads it"},
		},
		{
			name: "over a default, left for review: what reads it after can't take the default",
			files: map[string]string{
				"defaults/main.yml": "pkg: nginx\n",
				"tasks/main.yml":    "- name: Before\n  apt: {name: \"{{ pkg }}\"}\n- set_fact: {pkg: \"{{ pkg | upper }}\"}\n- name: After\n  apt: {name: \"{{ pkg }}\"}\n",
			},
			want: []string{"name = var.pkg"},
			why:  []string{"builds pkg with the upper filter", `name reads "pkg" after a set_fact of it that stays for review, so its value here isn't known`},
		},
		{
			name:  "read in a when",
			files: map[string]string{"tasks/main.yml": "- set_fact: {k: x}\n  when: ansible_os_family == 'RedHat'\n- name: Use\n  file: {path: /etc/a, state: directory}\n  when: k == 'x'\n"},
			why:   []string{`sets k, but task "Use" reads it in its when (tasks/main.yml line 3), which the converter can't read a set_fact's value in yet`},
		},
		{
			name:  "true or false",
			files: map[string]string{"tasks/main.yml": "- set_fact: {k: true}\n  when: ansible_os_family == 'RedHat'\n- name: Use\n  lineinfile: {path: /etc/v, line: \"{{ k }}\", create: true}\n"},
			why:   []string{"sets k to true or false, which Ansible prints as True or False and Conn3x as true or false"},
		},
		{
			name: "a vars file sets it too",
			files: map[string]string{
				"vars/main.yml":  "k: \"{{ other }}\"\n",
				"tasks/main.yml": "- set_fact: {k: x}\n  when: ansible_os_family == 'RedHat'\n- name: Use\n  lineinfile: {path: /etc/v, line: \"{{ k }}\", create: true}\n",
			},
			why: []string{"sets k, which the role's vars files also set, so its value depends on which loaded last"},
		},
		{
			name: "built from a default, in a path",
			files: map[string]string{
				"defaults/main.yml": "dir: /opt\n",
				"tasks/main.yml":    "- set_fact: {p: \"{{ dir }}/x\"}\n  when: ansible_os_family == 'RedHat'\n- name: Use\n  file: {path: \"{{ p }}\", state: directory}\n",
			},
			// The set_fact converts; the step reading it is what stays.
			want: []string{"sets p where its when holds"},
			why:  []string{`path reads "p", which a set_fact builds from role defaults, in a path, which the converter can't check yet`},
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
			// The set_fact's reason comes first; a step reading what it
			// would set can't convert either.
			if len(res.Review) < len(tc.why) || len(tc.why) == 0 && len(res.Review) > 0 {
				t.Fatalf("review:\n%s", reasons(res))
			}
			for i, w := range tc.why {
				if !strings.Contains(res.Review[i].Reason, w) {
					t.Errorf("review %d is %q, want %q", i, res.Review[i].Reason, w)
				}
			}
		})
	}
}

// A set_fact whose when reads a probe's result stays, and says why: the
// probe, not "a registered result that isn't from a probe". The late case
// is geerlingguy.kubernetes' kubelet-setup.yml.
func TestSetFactWhenReadsProbe(t *testing.T) {
	stat := "- name: S\n  stat: {path: /etc/default/kubelet}\n  register: env\n"
	facts := "- set_fact: {args_path: /etc/default/kubelet}\n  when: env.stat.exists\n" +
		"- set_fact: {args_path: /etc/k.conf}\n  when: not env.stat.exists\n" +
		"- name: L\n  lineinfile: {path: \"{{ args_path }}\", line: x}\n"
	for _, tc := range []struct {
		name, before, why string
	}{
		{
			name:   "a late probe",
			before: "- name: P\n  package: {name: curl}\n" + stat,
			why:    "sets args_path only where its when holds, which reads env, the result of the probe at tasks/main.yml line 3: that probe runs during the apply, and a set_fact the converter keeps picks its value when Conn3x plans",
		},
		{
			name:   "an early probe",
			before: stat,
			why:    "sets args_path only where its when holds, which reads env, the result of the probe at tasks/main.yml line 1, and the converter reads a probe's result only in a step's when, not in a set_fact's yet",
		},
		{
			name:   "a probe that stays",
			before: "- name: S\n  stat: {path: ~/k}\n  register: env\n",
			why:    "sets args_path only where its when holds, which reads env, the result of the probe at tasks/main.yml line 1, which stays for review",
		},
		{
			// The set_fact reads the later task's result, not the probe's.
			name:   "a probe a later task registers over",
			before: stat + "- name: R\n  command: /bin/true\n  register: env\n",
			why:    "which reads env, not the result of the probe at tasks/main.yml line 1; a task after that probe registers env again, and the converter reads a registered result in a when only from a probe",
		},
		{
			name:   "a register that isn't a probe",
			before: "- name: R\n  command: /bin/true\n  register: env\n",
			why:    "which reads env, which tasks/main.yml line 1 registers, and the converter reads a registered result in a when only from a probe",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := ConvertRole(writeRole(t, map[string]string{"tasks/main.yml": tc.before + facts}))
			if err != nil {
				t.Fatal(err)
			}
			n := 0
			for _, rv := range res.Review {
				if strings.HasPrefix(rv.Reason, "sets args_path") {
					n++
					if !strings.Contains(rv.Reason, tc.why) {
						t.Errorf("review is %q, want %q", rv.Reason, tc.why)
					}
				}
			}
			if n != 2 {
				t.Errorf("%d set_facts in review, want 2:\n%s", n, reasons(res))
			}
		})
	}
}
