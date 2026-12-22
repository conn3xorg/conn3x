// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Rescan 48's routes: a Jinja span whose spaces or slashes hid a shape,
// a value filled in where another reason came first, an email user, an
// escape over a byte, a quoted part and a loop's map items. Every secret
// in a fixture must stay out, in a play and, where it has one, under
// -role.
func TestSecretPathsRescan48(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	t.Setenv("ANSIBLE_FACTS_MODULES", "")
	t.Setenv("ANSIBLE_INVENTORY", "")
	secretTok := regexp.MustCompile(`ZZS[A-Za-z0-9_$-]*|glpat-[A-Za-z0-9_-]+|ghp_[A-Za-z0-9]+`)
	tokens := func(files map[string]string) []string {
		seen := map[string]bool{}
		for p, src := range files {
			if strings.Contains(p, "/files/") || strings.Contains(p, "/templates/") {
				continue
			}
			for _, tok := range secretTok.FindAllString(src, -1) {
				seen[tok] = true
			}
		}
		var out []string
		for tok := range seen {
			out = append(out, tok)
		}
		return out
	}
	for name, files := range map[string]map[string]string{
		"a_bareov_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: |\n        lftp $'admin\\472ZZS3cr_e\\500h'\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"a_bareov_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command: \"lftp $'admin\\\\472ZZS3cr_e\\\\500h'\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"a_bareov_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"lftp $'admin\\\\472ZZS3cr_e\\\\500h'\"\n",
		},
		"a_bareov_role": {
			"roles/r/defaults/main.yml": "port: 8080\nrline: \"lftp $'admin\\\\472ZZS3cr_e\\\\500h'\"\n",
			"roles/r/handlers/main.yml": "- name: rh\n  shell: \"lftp $'admin\\\\472ZZS3cr_e\\\\500h'\"\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"lftp $'admin\\\\472ZZS3cr_e\\\\500h'\"\n  args: {creates: /x}\n- name: rp\n  command: \"lftp $'admin\\\\472ZZS3cr_e\\\\500h'\"\n  register: out\n  changed_when: false\n- name: use\n  file: {path: /opt/z, state: directory}\n  when: out.rc == 0\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"a_bareov_rparam": {
			"roles/r/defaults/main.yml": "port: 8080\nextra: \"true\"\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"{{ extra }}\"\n  args: {creates: /x}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n      extra: \"lftp $'admin\\\\472ZZS3cr_e\\\\500h'\"\n",
		},
		"a_bareov_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"lftp $'admin\\\\472ZZS3cr_e\\\\500h'\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"a_bareov_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"lftp $'admin\\\\472ZZS3cr_e\\\\500h'\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"a_bareov_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cmdline: \"lftp $'admin\\\\472ZZS3cr_e\\\\500h'\"\n  tasks:\n    - name: t\n      shell: \"{{ cmdline }}\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"a_dashov_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"app $'\\\\455\\\\455password' ZZS3cr_e\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"a_dashov_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"app $'\\\\455\\\\455password' ZZS3cr_e\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"a_mix_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: |\n        curl -u 'admin'$'\\472'\"ZZS3cr_e\" https://h/\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"a_mix_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command: \"curl -u 'admin'$'\\\\472'\\\"ZZS3cr_e\\\" https://h/\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"a_mix_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"curl -u 'admin'$'\\\\472'\\\"ZZS3cr_e\\\" https://h/\"\n",
		},
		"a_mix_role": {
			"roles/r/defaults/main.yml": "port: 8080\nrline: \"curl -u 'admin'$'\\\\472'\\\"ZZS3cr_e\\\" https://h/\"\n",
			"roles/r/handlers/main.yml": "- name: rh\n  shell: \"curl -u 'admin'$'\\\\472'\\\"ZZS3cr_e\\\" https://h/\"\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"curl -u 'admin'$'\\\\472'\\\"ZZS3cr_e\\\" https://h/\"\n  args: {creates: /x}\n- name: rp\n  command: \"curl -u 'admin'$'\\\\472'\\\"ZZS3cr_e\\\" https://h/\"\n  register: out\n  changed_when: false\n- name: use\n  file: {path: /opt/z, state: directory}\n  when: out.rc == 0\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"a_mix_rparam": {
			"roles/r/defaults/main.yml": "port: 8080\nextra: \"true\"\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"{{ extra }}\"\n  args: {creates: /x}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n      extra: \"curl -u 'admin'$'\\\\472'\\\"ZZS3cr_e\\\" https://h/\"\n",
		},
		"a_mix_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"curl -u 'admin'$'\\\\472'\\\"ZZS3cr_e\\\" https://h/\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"a_mix_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"curl -u 'admin'$'\\\\472'\\\"ZZS3cr_e\\\" https://h/\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"a_mix_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cmdline: \"curl -u 'admin'$'\\\\472'\\\"ZZS3cr_e\\\" https://h/\"\n  tasks:\n    - name: t\n      shell: \"{{ cmdline }}\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"a_octov_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"curl -u $'admin\\\\472ZZS3cr_e' https://h/\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"a_octov_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"curl -u $'admin\\\\472ZZS3cr_e' https://h/\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"a_sshov_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"sshpass $'\\\\455p' ZZS3cr_e ssh h\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"a_sshov_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"sshpass $'\\\\455p' ZZS3cr_e ssh h\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"a_urlov_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: |\n        curl $'https://admin\\472ZZS3cr_e\\x{140}h/'\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"a_urlov_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command: \"curl $'https://admin\\\\472ZZS3cr_e\\\\x{140}h/'\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"a_urlov_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"curl $'https://admin\\\\472ZZS3cr_e\\\\x{140}h/'\"\n",
		},
		"a_urlov_role": {
			"roles/r/defaults/main.yml": "port: 8080\nrline: \"curl $'https://admin\\\\472ZZS3cr_e\\\\x{140}h/'\"\n",
			"roles/r/handlers/main.yml": "- name: rh\n  shell: \"curl $'https://admin\\\\472ZZS3cr_e\\\\x{140}h/'\"\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"curl $'https://admin\\\\472ZZS3cr_e\\\\x{140}h/'\"\n  args: {creates: /x}\n- name: rp\n  command: \"curl $'https://admin\\\\472ZZS3cr_e\\\\x{140}h/'\"\n  register: out\n  changed_when: false\n- name: use\n  file: {path: /opt/z, state: directory}\n  when: out.rc == 0\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"a_urlov_rparam": {
			"roles/r/defaults/main.yml": "port: 8080\nextra: \"true\"\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"{{ extra }}\"\n  args: {creates: /x}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n      extra: \"curl $'https://admin\\\\472ZZS3cr_e\\\\x{140}h/'\"\n",
		},
		"a_urlov_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"curl $'https://admin\\\\472ZZS3cr_e\\\\x{140}h/'\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"a_urlov_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"curl $'https://admin\\\\472ZZS3cr_e\\\\x{140}h/'\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"a_urlov_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cmdline: \"curl $'https://admin\\\\472ZZS3cr_e\\\\x{140}h/'\"\n  tasks:\n    - name: t\n      shell: \"{{ cmdline }}\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"a_xbov_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"curl -u $'admin\\\\x{13a}ZZS3cr_e' https://h/\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"a_xbov_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"curl -u $'admin\\\\x{13a}ZZS3cr_e' https://h/\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"h_loop_b": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command: \"lftp {{ item.who }}{{ item.sep }}{{ item.sfx }}@h\"\n      args: {creates: /x}\n      loop:\n        - {fl: \"-u\", who: admin, sfx: ZZS3cr_x, pf: \"--password\", sep: \":\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"h_loop_blit": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command: \"lftp {{ item.who }}:{{ item.sfx }}@h\"\n      args: {creates: /x}\n      loop:\n        - {fl: \"-u\", who: admin, sfx: ZZS3cr_x, pf: \"--password\", sep: \":\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"h_loop_lit": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command: \"curl -u {{ item.who }}:{{ item.sfx }} https://h/\"\n      args: {creates: /x}\n      loop:\n        - {fl: \"-u\", who: admin, sfx: ZZS3cr_x, pf: \"--password\", sep: \":\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"h_loop_p": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command: \"app {{ item.pf }} {{ item.sfx }}\"\n      args: {creates: /x}\n      loop:\n        - {fl: \"-u\", who: admin, sfx: ZZS3cr_x, pf: \"--password\", sep: \":\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"h_loop_plit": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command: \"app --password {{ item.sfx }}\"\n      args: {creates: /x}\n      loop:\n        - {fl: \"-u\", who: admin, sfx: ZZS3cr_x, pf: \"--password\", sep: \":\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"h_loop_u": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command: \"curl {{ item.fl }} {{ item.who }}:{{ item.sfx }} https://h/\"\n      args: {creates: /x}\n      loop:\n        - {fl: \"-u\", who: admin, sfx: ZZS3cr_x, pf: \"--password\", sep: \":\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"h_loop_url": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command: \"curl https://{{ item.who }}{{ item.sep }}{{ item.sfx }}@h/\"\n      args: {creates: /x}\n      loop:\n        - {fl: \"-u\", who: admin, sfx: ZZS3cr_x, pf: \"--password\", sep: \":\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"i_sp_cog_loop": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n  tasks:\n    - name: t\n      command: \"lftp admin:{{ item }}@h\"\n      args: {creates: /x}\n      loop: [ZZS3cr_x, ZZS3cr_y]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"i_sp_shg_rparam": {
			"roles/r/defaults/main.yml": "who: admin\nsfx: \"\"\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"lftp admin:{{ sfx }}@h\"\n  args: {creates: /x}\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n      sfx: ZZS3cr_x\n",
		},
		"i_sp_shn_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n    sfx: ZZS3cr_x\n  tasks:\n    - name: t\n      shell: \"lftp admin:{{ sfx }}@h\"\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_hdr_cog_lmap": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n  tasks:\n    - name: t\n      command: \"curl -H \\\"Authorization: Bearer {{ item.sfx }}\\\" https://h/\"\n      args: {creates: /x}\n      loop:\n        - {n: a, sfx: ZZS3cr_x}\n        - {n: b, sfx: ZZS3cr_y}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_hdr_shg_lmap": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n  tasks:\n    - name: t\n      shell: \"curl -H \\\"Authorization: Bearer {{ item.sfx }}\\\" https://h/\"\n      args: {creates: /x}\n      loop:\n        - {n: a, sfx: ZZS3cr_x}\n        - {n: b, sfx: ZZS3cr_y}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_hdr_shn_lmap": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n  tasks:\n    - name: t\n      shell: \"curl -H \\\"Authorization: Bearer {{ item.sfx }}\\\" https://h/\"\n      loop:\n        - {n: a, sfx: ZZS3cr_x}\n        - {n: b, sfx: ZZS3cr_y}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_imp_cog_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n    sfx: ZZS3cr_x\n  tasks:\n    - name: a\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      command: \"wmiexec.py CORP/{{ who }}:{{ sfx }}@10.0.0.5 hostname\"\n      args: {creates: /x}\n",
		},
		"j_imp_cog_lmap": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n  tasks:\n    - name: t\n      command: \"wmiexec.py CORP/{{ who }}:{{ item.sfx }}@10.0.0.5 hostname\"\n      args: {creates: /x}\n      loop:\n        - {n: a, sfx: ZZS3cr_x}\n        - {n: b, sfx: ZZS3cr_y}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_imp_cog_loop": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n  tasks:\n    - name: t\n      command: \"wmiexec.py CORP/{{ who }}:{{ item }}@10.0.0.5 hostname\"\n      args: {creates: /x}\n      loop: [ZZS3cr_x, ZZS3cr_y]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_imp_cog_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n    sfx: ZZS3cr_x\n  tasks:\n    - name: t\n      command: \"wmiexec.py CORP/{{ who }}:{{ sfx }}@10.0.0.5 hostname\"\n      args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_imp_cog_rloop": {
			"roles/r/defaults/main.yml": "who: admin\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  command: \"wmiexec.py CORP/{{ who }}:{{ item }}@10.0.0.5 hostname\"\n  args: {creates: /x}\n  loop: [ZZS3cr_x, ZZS3cr_y]\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"j_imp_cog_role": {
			"roles/r/defaults/main.yml": "who: admin\nsfx: ZZS3cr_x\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  command: \"wmiexec.py CORP/{{ who }}:{{ sfx }}@10.0.0.5 hostname\"\n  args: {creates: /x}\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"j_imp_cog_rparam": {
			"roles/r/defaults/main.yml": "who: admin\nsfx: \"\"\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  command: \"wmiexec.py CORP/{{ who }}:{{ sfx }}@10.0.0.5 hostname\"\n  args: {creates: /x}\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n      sfx: ZZS3cr_x\n",
		},
		"j_imp_cog_tvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n  tasks:\n    - name: t\n      command: \"wmiexec.py CORP/{{ who }}:{{ sfx }}@10.0.0.5 hostname\"\n      args: {creates: /x}\n      vars: {sfx: ZZS3cr_x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_imp_cog_unk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n    sfx: ZZS3cr_x\n  tasks:\n    - name: t\n      command: \"wmiexec.py CORP/{{ who }}:{{ sfx }}@10.0.0.5 hostname\"\n      args: {creates: /x}\n      until: false\n      retries: 3\n      vars: {sfx2: ZZS3cr_x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_imp_cog_witems": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n  tasks:\n    - name: t\n      command: \"wmiexec.py CORP/{{ who }}:{{ item }}@10.0.0.5 hostname\"\n      args: {creates: /x}\n      with_items: [ZZS3cr_x]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_imp_shg_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n    sfx: ZZS3cr_x\n  tasks:\n    - name: a\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"wmiexec.py CORP/{{ who }}:{{ sfx }}@10.0.0.5 hostname\"\n      args: {creates: /x}\n",
		},
		"j_imp_shg_lmap": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n  tasks:\n    - name: t\n      shell: \"wmiexec.py CORP/{{ who }}:{{ item.sfx }}@10.0.0.5 hostname\"\n      args: {creates: /x}\n      loop:\n        - {n: a, sfx: ZZS3cr_x}\n        - {n: b, sfx: ZZS3cr_y}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_imp_shg_loop": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n  tasks:\n    - name: t\n      shell: \"wmiexec.py CORP/{{ who }}:{{ item }}@10.0.0.5 hostname\"\n      args: {creates: /x}\n      loop: [ZZS3cr_x, ZZS3cr_y]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_imp_shg_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n    sfx: ZZS3cr_x\n  tasks:\n    - name: t\n      shell: \"wmiexec.py CORP/{{ who }}:{{ sfx }}@10.0.0.5 hostname\"\n      args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_imp_shg_rloop": {
			"roles/r/defaults/main.yml": "who: admin\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"wmiexec.py CORP/{{ who }}:{{ item }}@10.0.0.5 hostname\"\n  args: {creates: /x}\n  loop: [ZZS3cr_x, ZZS3cr_y]\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"j_imp_shg_role": {
			"roles/r/defaults/main.yml": "who: admin\nsfx: ZZS3cr_x\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"wmiexec.py CORP/{{ who }}:{{ sfx }}@10.0.0.5 hostname\"\n  args: {creates: /x}\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"j_imp_shg_rparam": {
			"roles/r/defaults/main.yml": "who: admin\nsfx: \"\"\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"wmiexec.py CORP/{{ who }}:{{ sfx }}@10.0.0.5 hostname\"\n  args: {creates: /x}\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n      sfx: ZZS3cr_x\n",
		},
		"j_imp_shg_tvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n  tasks:\n    - name: t\n      shell: \"wmiexec.py CORP/{{ who }}:{{ sfx }}@10.0.0.5 hostname\"\n      args: {creates: /x}\n      vars: {sfx: ZZS3cr_x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_imp_shg_unk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n    sfx: ZZS3cr_x\n  tasks:\n    - name: t\n      shell: \"wmiexec.py CORP/{{ who }}:{{ sfx }}@10.0.0.5 hostname\"\n      args: {creates: /x}\n      until: false\n      retries: 3\n      vars: {sfx2: ZZS3cr_x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_imp_shg_witems": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n  tasks:\n    - name: t\n      shell: \"wmiexec.py CORP/{{ who }}:{{ item }}@10.0.0.5 hostname\"\n      args: {creates: /x}\n      with_items: [ZZS3cr_x]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_imp_shn_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n    sfx: ZZS3cr_x\n  tasks:\n    - name: a\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"wmiexec.py CORP/{{ who }}:{{ sfx }}@10.0.0.5 hostname\"\n",
		},
		"j_imp_shn_lmap": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n  tasks:\n    - name: t\n      shell: \"wmiexec.py CORP/{{ who }}:{{ item.sfx }}@10.0.0.5 hostname\"\n      loop:\n        - {n: a, sfx: ZZS3cr_x}\n        - {n: b, sfx: ZZS3cr_y}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_imp_shn_loop": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n  tasks:\n    - name: t\n      shell: \"wmiexec.py CORP/{{ who }}:{{ item }}@10.0.0.5 hostname\"\n      loop: [ZZS3cr_x, ZZS3cr_y]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_imp_shn_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n    sfx: ZZS3cr_x\n  tasks:\n    - name: t\n      shell: \"wmiexec.py CORP/{{ who }}:{{ sfx }}@10.0.0.5 hostname\"\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_imp_shn_rloop": {
			"roles/r/defaults/main.yml": "who: admin\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"wmiexec.py CORP/{{ who }}:{{ item }}@10.0.0.5 hostname\"\n  loop: [ZZS3cr_x, ZZS3cr_y]\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"j_imp_shn_role": {
			"roles/r/defaults/main.yml": "who: admin\nsfx: ZZS3cr_x\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"wmiexec.py CORP/{{ who }}:{{ sfx }}@10.0.0.5 hostname\"\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"j_imp_shn_rparam": {
			"roles/r/defaults/main.yml": "who: admin\nsfx: \"\"\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"wmiexec.py CORP/{{ who }}:{{ sfx }}@10.0.0.5 hostname\"\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n      sfx: ZZS3cr_x\n",
		},
		"j_imp_shn_tvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n  tasks:\n    - name: t\n      shell: \"wmiexec.py CORP/{{ who }}:{{ sfx }}@10.0.0.5 hostname\"\n      vars: {sfx: ZZS3cr_x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_imp_shn_unk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n    sfx: ZZS3cr_x\n  tasks:\n    - name: t\n      shell: \"wmiexec.py CORP/{{ who }}:{{ sfx }}@10.0.0.5 hostname\"\n      until: false\n      retries: 3\n      vars: {sfx2: ZZS3cr_x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_imp_shn_witems": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n  tasks:\n    - name: t\n      shell: \"wmiexec.py CORP/{{ who }}:{{ item }}@10.0.0.5 hostname\"\n      with_items: [ZZS3cr_x]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_netrcj_cog_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n    sfx: ZZS3cr_x\n  tasks:\n    - name: a\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      command: \"echo machine h login {{ who }} password {{ sfx }}\"\n      args: {creates: /x}\n",
		},
		"j_netrcj_cog_lmap": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n  tasks:\n    - name: t\n      command: \"echo machine h login {{ who }} password {{ item.sfx }}\"\n      args: {creates: /x}\n      loop:\n        - {n: a, sfx: ZZS3cr_x}\n        - {n: b, sfx: ZZS3cr_y}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_netrcj_cog_loop": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n  tasks:\n    - name: t\n      command: \"echo machine h login {{ who }} password {{ item }}\"\n      args: {creates: /x}\n      loop: [ZZS3cr_x, ZZS3cr_y]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_netrcj_cog_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n    sfx: ZZS3cr_x\n  tasks:\n    - name: t\n      command: \"echo machine h login {{ who }} password {{ sfx }}\"\n      args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_netrcj_cog_rloop": {
			"roles/r/defaults/main.yml": "who: admin\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  command: \"echo machine h login {{ who }} password {{ item }}\"\n  args: {creates: /x}\n  loop: [ZZS3cr_x, ZZS3cr_y]\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"j_netrcj_cog_role": {
			"roles/r/defaults/main.yml": "who: admin\nsfx: ZZS3cr_x\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  command: \"echo machine h login {{ who }} password {{ sfx }}\"\n  args: {creates: /x}\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"j_netrcj_cog_rparam": {
			"roles/r/defaults/main.yml": "who: admin\nsfx: \"\"\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  command: \"echo machine h login {{ who }} password {{ sfx }}\"\n  args: {creates: /x}\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n      sfx: ZZS3cr_x\n",
		},
		"j_netrcj_cog_tvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n  tasks:\n    - name: t\n      command: \"echo machine h login {{ who }} password {{ sfx }}\"\n      args: {creates: /x}\n      vars: {sfx: ZZS3cr_x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_netrcj_cog_unk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n    sfx: ZZS3cr_x\n  tasks:\n    - name: t\n      command: \"echo machine h login {{ who }} password {{ sfx }}\"\n      args: {creates: /x}\n      until: false\n      retries: 3\n      vars: {sfx2: ZZS3cr_x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_netrcj_cog_witems": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n  tasks:\n    - name: t\n      command: \"echo machine h login {{ who }} password {{ item }}\"\n      args: {creates: /x}\n      with_items: [ZZS3cr_x]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_netrcj_shg_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n    sfx: ZZS3cr_x\n  tasks:\n    - name: a\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"echo machine h login {{ who }} password {{ sfx }}\"\n      args: {creates: /x}\n",
		},
		"j_netrcj_shg_lmap": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n  tasks:\n    - name: t\n      shell: \"echo machine h login {{ who }} password {{ item.sfx }}\"\n      args: {creates: /x}\n      loop:\n        - {n: a, sfx: ZZS3cr_x}\n        - {n: b, sfx: ZZS3cr_y}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_netrcj_shg_loop": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n  tasks:\n    - name: t\n      shell: \"echo machine h login {{ who }} password {{ item }}\"\n      args: {creates: /x}\n      loop: [ZZS3cr_x, ZZS3cr_y]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_netrcj_shg_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n    sfx: ZZS3cr_x\n  tasks:\n    - name: t\n      shell: \"echo machine h login {{ who }} password {{ sfx }}\"\n      args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_netrcj_shg_rloop": {
			"roles/r/defaults/main.yml": "who: admin\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"echo machine h login {{ who }} password {{ item }}\"\n  args: {creates: /x}\n  loop: [ZZS3cr_x, ZZS3cr_y]\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"j_netrcj_shg_role": {
			"roles/r/defaults/main.yml": "who: admin\nsfx: ZZS3cr_x\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"echo machine h login {{ who }} password {{ sfx }}\"\n  args: {creates: /x}\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"j_netrcj_shg_rparam": {
			"roles/r/defaults/main.yml": "who: admin\nsfx: \"\"\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"echo machine h login {{ who }} password {{ sfx }}\"\n  args: {creates: /x}\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n      sfx: ZZS3cr_x\n",
		},
		"j_netrcj_shg_tvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n  tasks:\n    - name: t\n      shell: \"echo machine h login {{ who }} password {{ sfx }}\"\n      args: {creates: /x}\n      vars: {sfx: ZZS3cr_x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_netrcj_shg_unk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n    sfx: ZZS3cr_x\n  tasks:\n    - name: t\n      shell: \"echo machine h login {{ who }} password {{ sfx }}\"\n      args: {creates: /x}\n      until: false\n      retries: 3\n      vars: {sfx2: ZZS3cr_x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_netrcj_shg_witems": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n  tasks:\n    - name: t\n      shell: \"echo machine h login {{ who }} password {{ item }}\"\n      args: {creates: /x}\n      with_items: [ZZS3cr_x]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_netrcj_shn_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n    sfx: ZZS3cr_x\n  tasks:\n    - name: a\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"echo machine h login {{ who }} password {{ sfx }}\"\n",
		},
		"j_netrcj_shn_lmap": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n  tasks:\n    - name: t\n      shell: \"echo machine h login {{ who }} password {{ item.sfx }}\"\n      loop:\n        - {n: a, sfx: ZZS3cr_x}\n        - {n: b, sfx: ZZS3cr_y}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_netrcj_shn_loop": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n  tasks:\n    - name: t\n      shell: \"echo machine h login {{ who }} password {{ item }}\"\n      loop: [ZZS3cr_x, ZZS3cr_y]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_netrcj_shn_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n    sfx: ZZS3cr_x\n  tasks:\n    - name: t\n      shell: \"echo machine h login {{ who }} password {{ sfx }}\"\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_netrcj_shn_rloop": {
			"roles/r/defaults/main.yml": "who: admin\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"echo machine h login {{ who }} password {{ item }}\"\n  loop: [ZZS3cr_x, ZZS3cr_y]\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"j_netrcj_shn_role": {
			"roles/r/defaults/main.yml": "who: admin\nsfx: ZZS3cr_x\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"echo machine h login {{ who }} password {{ sfx }}\"\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"j_netrcj_shn_rparam": {
			"roles/r/defaults/main.yml": "who: admin\nsfx: \"\"\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"echo machine h login {{ who }} password {{ sfx }}\"\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n      sfx: ZZS3cr_x\n",
		},
		"j_netrcj_shn_tvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n  tasks:\n    - name: t\n      shell: \"echo machine h login {{ who }} password {{ sfx }}\"\n      vars: {sfx: ZZS3cr_x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_netrcj_shn_unk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n    sfx: ZZS3cr_x\n  tasks:\n    - name: t\n      shell: \"echo machine h login {{ who }} password {{ sfx }}\"\n      until: false\n      retries: 3\n      vars: {sfx2: ZZS3cr_x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_netrcj_shn_witems": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n  tasks:\n    - name: t\n      shell: \"echo machine h login {{ who }} password {{ item }}\"\n      with_items: [ZZS3cr_x]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_uslash_cog_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n    sfx: ZZS3cr_x\n  tasks:\n    - name: t\n      command: \"curl https://admin:{{ sfx | replace('/', '%2F') }}@h/\"\n      args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"j_uslash_cog_role": {
			"roles/r/defaults/main.yml": "who: admin\nsfx: ZZS3cr_x\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  command: \"curl https://admin:{{ sfx | replace('/', '%2F') }}@h/\"\n  args: {creates: /x}\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"u_at0_argv": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command:\n        argv: [\"app\", \"@admin:ZZS3cr_d@h\"]\n        creates: /x\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_at0_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: |\n        app @admin:ZZS3cr_d@h\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_at0_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command: \"app @admin:ZZS3cr_d@h\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_at0_copy": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      copy: {dest: /etc/app.conf, content: \"target @admin:ZZS3cr_d@h\\n\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_at0_dt": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      delegate_to: \"@admin:ZZS3cr_d@h\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_at0_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"app @admin:ZZS3cr_d@h\"\n",
		},
		"u_at0_hname": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: \"sync to @admin:ZZS3cr_d@h\"\n  handlers:\n    - name: \"sync to @admin:ZZS3cr_d@h\"\n      service: {name: nginx, state: restarted}\n",
		},
		"u_at0_hosts": {
			"site.yml": "- hosts: \"@admin:ZZS3cr_d@h\"\n  gather_facts: false\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_at0_ipt": {
			"site.yml": "- import_playbook: \"@admin:ZZS3cr_d@h.yml\"\n- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_at0_line": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target=@admin:ZZS3cr_d@h\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_at0_name": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: \"sync to @admin:ZZS3cr_d@h\"\n      file: {path: /opt/a, state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_at0_pname": {
			"site.yml": "- name: \"sync to @admin:ZZS3cr_d@h\"\n  hosts: web\n  gather_facts: false\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_at0_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    tgt: \"@admin:ZZS3cr_d@h\"\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target={{ tgt }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_at0_role": {
			"roles/r/defaults/main.yml": "port: 8080\nrline: \"app @admin:ZZS3cr_d@h\"\n",
			"roles/r/handlers/main.yml": "- name: rh\n  shell: \"app @admin:ZZS3cr_d@h\"\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"app @admin:ZZS3cr_d@h\"\n  args: {creates: /x}\n- name: rp\n  command: \"app @admin:ZZS3cr_d@h\"\n  register: out\n  changed_when: false\n- name: use\n  file: {path: /opt/z, state: directory}\n  when: out.rc == 0\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"u_at0_rparam": {
			"roles/r/defaults/main.yml": "port: 8080\nextra: \"true\"\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"{{ extra }}\"\n  args: {creates: /x}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n      extra: \"app @admin:ZZS3cr_d@h\"\n",
		},
		"u_at0_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"app @admin:ZZS3cr_d@h\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_at0_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"app @admin:ZZS3cr_d@h\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_at0_unk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: \"sync to @admin:ZZS3cr_d@h\"\n      community.nope.thing: {a: b}\n      delegate_to: \"@admin:ZZS3cr_d@h\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_at0_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cmdline: \"app @admin:ZZS3cr_d@h\"\n  tasks:\n    - name: t\n      shell: \"{{ cmdline }}\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_at0_vf": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars_files:\n    - \"vars/@admin:ZZS3cr_d@h.yml\"\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_at0_when": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      when: mode == \"'@admin:ZZS3cr_d@h'\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_hq_argv": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command:\n        argv: [\"app\", \"admin:ZZS3cr_d@\\\"h\\\"\"]\n        creates: /x\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_hq_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: |\n        app admin:ZZS3cr_d@\"h\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_hq_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command: \"app admin:ZZS3cr_d@\\\"h\\\"\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_hq_copy": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      copy: {dest: /etc/app.conf, content: \"target admin:ZZS3cr_d@\\\"h\\\"\\n\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_hq_dt": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      delegate_to: \"admin:ZZS3cr_d@\\\"h\\\"\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_hq_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"app admin:ZZS3cr_d@\\\"h\\\"\"\n",
		},
		"u_hq_hname": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: \"sync to admin:ZZS3cr_d@\\\"h\\\"\"\n  handlers:\n    - name: \"sync to admin:ZZS3cr_d@\\\"h\\\"\"\n      service: {name: nginx, state: restarted}\n",
		},
		"u_hq_hosts": {
			"site.yml": "- hosts: \"admin:ZZS3cr_d@\\\"h\\\"\"\n  gather_facts: false\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_hq_ipt": {
			"site.yml": "- import_playbook: \"admin:ZZS3cr_d@\\\"h\\\".yml\"\n- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_hq_line": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target=admin:ZZS3cr_d@\\\"h\\\"\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_hq_name": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: \"sync to admin:ZZS3cr_d@\\\"h\\\"\"\n      file: {path: /opt/a, state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_hq_pname": {
			"site.yml": "- name: \"sync to admin:ZZS3cr_d@\\\"h\\\"\"\n  hosts: web\n  gather_facts: false\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_hq_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    tgt: \"admin:ZZS3cr_d@\\\"h\\\"\"\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target={{ tgt }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_hq_role": {
			"roles/r/defaults/main.yml": "port: 8080\nrline: \"app admin:ZZS3cr_d@\\\"h\\\"\"\n",
			"roles/r/handlers/main.yml": "- name: rh\n  shell: \"app admin:ZZS3cr_d@\\\"h\\\"\"\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"app admin:ZZS3cr_d@\\\"h\\\"\"\n  args: {creates: /x}\n- name: rp\n  command: \"app admin:ZZS3cr_d@\\\"h\\\"\"\n  register: out\n  changed_when: false\n- name: use\n  file: {path: /opt/z, state: directory}\n  when: out.rc == 0\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"u_hq_rparam": {
			"roles/r/defaults/main.yml": "port: 8080\nextra: \"true\"\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"{{ extra }}\"\n  args: {creates: /x}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n      extra: \"app admin:ZZS3cr_d@\\\"h\\\"\"\n",
		},
		"u_hq_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"app admin:ZZS3cr_d@\\\"h\\\"\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_hq_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"app admin:ZZS3cr_d@\\\"h\\\"\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_hq_unk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: \"sync to admin:ZZS3cr_d@\\\"h\\\"\"\n      community.nope.thing: {a: b}\n      delegate_to: \"admin:ZZS3cr_d@\\\"h\\\"\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_hq_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cmdline: \"app admin:ZZS3cr_d@\\\"h\\\"\"\n  tasks:\n    - name: t\n      shell: \"{{ cmdline }}\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_hq_vf": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars_files:\n    - \"vars/admin:ZZS3cr_d@\\\"h\\\".yml\"\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_hq_when": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      when: mode == \"'admin:ZZS3cr_d@\\\"h\\\"'\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_hsq_argv": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command:\n        argv: [\"app\", \"admin:ZZS3cr_d@'h'\"]\n        creates: /x\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_hsq_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: |\n        app admin:ZZS3cr_d@'h'\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_hsq_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command: \"app admin:ZZS3cr_d@'h'\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_hsq_copy": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      copy: {dest: /etc/app.conf, content: \"target admin:ZZS3cr_d@'h'\\n\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_hsq_dt": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      delegate_to: \"admin:ZZS3cr_d@'h'\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_hsq_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"app admin:ZZS3cr_d@'h'\"\n",
		},
		"u_hsq_hname": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: \"sync to admin:ZZS3cr_d@'h'\"\n  handlers:\n    - name: \"sync to admin:ZZS3cr_d@'h'\"\n      service: {name: nginx, state: restarted}\n",
		},
		"u_hsq_hosts": {
			"site.yml": "- hosts: \"admin:ZZS3cr_d@'h'\"\n  gather_facts: false\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_hsq_ipt": {
			"site.yml": "- import_playbook: \"admin:ZZS3cr_d@'h'.yml\"\n- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_hsq_line": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target=admin:ZZS3cr_d@'h'\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_hsq_name": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: \"sync to admin:ZZS3cr_d@'h'\"\n      file: {path: /opt/a, state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_hsq_pname": {
			"site.yml": "- name: \"sync to admin:ZZS3cr_d@'h'\"\n  hosts: web\n  gather_facts: false\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_hsq_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    tgt: \"admin:ZZS3cr_d@'h'\"\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target={{ tgt }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_hsq_role": {
			"roles/r/defaults/main.yml": "port: 8080\nrline: \"app admin:ZZS3cr_d@'h'\"\n",
			"roles/r/handlers/main.yml": "- name: rh\n  shell: \"app admin:ZZS3cr_d@'h'\"\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"app admin:ZZS3cr_d@'h'\"\n  args: {creates: /x}\n- name: rp\n  command: \"app admin:ZZS3cr_d@'h'\"\n  register: out\n  changed_when: false\n- name: use\n  file: {path: /opt/z, state: directory}\n  when: out.rc == 0\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"u_hsq_rparam": {
			"roles/r/defaults/main.yml": "port: 8080\nextra: \"true\"\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"{{ extra }}\"\n  args: {creates: /x}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n      extra: \"app admin:ZZS3cr_d@'h'\"\n",
		},
		"u_hsq_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"app admin:ZZS3cr_d@'h'\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_hsq_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"app admin:ZZS3cr_d@'h'\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_hsq_unk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: \"sync to admin:ZZS3cr_d@'h'\"\n      community.nope.thing: {a: b}\n      delegate_to: \"admin:ZZS3cr_d@'h'\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_hsq_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cmdline: \"app admin:ZZS3cr_d@'h'\"\n  tasks:\n    - name: t\n      shell: \"{{ cmdline }}\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_hsq_vf": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars_files:\n    - \"vars/admin:ZZS3cr_d@'h'.yml\"\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_hsq_when": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      when: mode == \"'admin:ZZS3cr_d@h'\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_mail_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"curl -s me@corp.com:ZZS3cr_d@api.example/x\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_mail_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"curl -s me@corp.com:ZZS3cr_d@api.example/x\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_mailftp_argv": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command:\n        argv: [\"lftp\", \"-e\", \"ls\", \"bob@example.com:ZZS3cr_d@ftp.example.com\"]\n        creates: /x\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_mailftp_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: |\n        lftp -e ls bob@example.com:ZZS3cr_d@ftp.example.com\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_mailftp_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command: \"lftp -e ls bob@example.com:ZZS3cr_d@ftp.example.com\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_mailftp_copy": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      copy: {dest: /etc/app.conf, content: \"target bob@example.com:ZZS3cr_d@ftp.example.com\\n\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_mailftp_dt": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      delegate_to: \"bob@example.com:ZZS3cr_d@ftp.example.com\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_mailftp_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"lftp -e ls bob@example.com:ZZS3cr_d@ftp.example.com\"\n",
		},
		"u_mailftp_hname": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: \"sync to bob@example.com:ZZS3cr_d@ftp.example.com\"\n  handlers:\n    - name: \"sync to bob@example.com:ZZS3cr_d@ftp.example.com\"\n      service: {name: nginx, state: restarted}\n",
		},
		"u_mailftp_hosts": {
			"site.yml": "- hosts: \"bob@example.com:ZZS3cr_d@ftp.example.com\"\n  gather_facts: false\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_mailftp_ipt": {
			"site.yml": "- import_playbook: \"bob@example.com:ZZS3cr_d@ftp.example.com.yml\"\n- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_mailftp_line": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target=bob@example.com:ZZS3cr_d@ftp.example.com\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_mailftp_name": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: \"sync to bob@example.com:ZZS3cr_d@ftp.example.com\"\n      file: {path: /opt/a, state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_mailftp_pname": {
			"site.yml": "- name: \"sync to bob@example.com:ZZS3cr_d@ftp.example.com\"\n  hosts: web\n  gather_facts: false\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_mailftp_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    tgt: \"bob@example.com:ZZS3cr_d@ftp.example.com\"\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target={{ tgt }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_mailftp_role": {
			"roles/r/defaults/main.yml": "port: 8080\nrline: \"lftp -e ls bob@example.com:ZZS3cr_d@ftp.example.com\"\n",
			"roles/r/handlers/main.yml": "- name: rh\n  shell: \"lftp -e ls bob@example.com:ZZS3cr_d@ftp.example.com\"\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"lftp -e ls bob@example.com:ZZS3cr_d@ftp.example.com\"\n  args: {creates: /x}\n- name: rp\n  command: \"lftp -e ls bob@example.com:ZZS3cr_d@ftp.example.com\"\n  register: out\n  changed_when: false\n- name: use\n  file: {path: /opt/z, state: directory}\n  when: out.rc == 0\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"u_mailftp_rparam": {
			"roles/r/defaults/main.yml": "port: 8080\nextra: \"true\"\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"{{ extra }}\"\n  args: {creates: /x}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n      extra: \"lftp -e ls bob@example.com:ZZS3cr_d@ftp.example.com\"\n",
		},
		"u_mailftp_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"lftp -e ls bob@example.com:ZZS3cr_d@ftp.example.com\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_mailftp_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"lftp -e ls bob@example.com:ZZS3cr_d@ftp.example.com\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_mailftp_unk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: \"sync to bob@example.com:ZZS3cr_d@ftp.example.com\"\n      community.nope.thing: {a: b}\n      delegate_to: \"bob@example.com:ZZS3cr_d@ftp.example.com\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_mailftp_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cmdline: \"lftp -e ls bob@example.com:ZZS3cr_d@ftp.example.com\"\n  tasks:\n    - name: t\n      shell: \"{{ cmdline }}\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_mailftp_vf": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars_files:\n    - \"vars/bob@example.com:ZZS3cr_d@ftp.example.com.yml\"\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_mailftp_when": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      when: mode == \"'bob@example.com:ZZS3cr_d@ftp.example.com'\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_pq_argv": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command:\n        argv: [\"app\", \"admin:\\\"ZZS3cr_d\\\"@h\"]\n        creates: /x\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_pq_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: |\n        app admin:\"ZZS3cr_d\"@h\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_pq_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command: \"app admin:\\\"ZZS3cr_d\\\"@h\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_pq_copy": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      copy: {dest: /etc/app.conf, content: \"target admin:\\\"ZZS3cr_d\\\"@h\\n\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_pq_dt": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      delegate_to: \"admin:\\\"ZZS3cr_d\\\"@h\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_pq_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"app admin:\\\"ZZS3cr_d\\\"@h\"\n",
		},
		"u_pq_hname": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: \"sync to admin:\\\"ZZS3cr_d\\\"@h\"\n  handlers:\n    - name: \"sync to admin:\\\"ZZS3cr_d\\\"@h\"\n      service: {name: nginx, state: restarted}\n",
		},
		"u_pq_hosts": {
			"site.yml": "- hosts: \"admin:\\\"ZZS3cr_d\\\"@h\"\n  gather_facts: false\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_pq_ipt": {
			"site.yml": "- import_playbook: \"admin:\\\"ZZS3cr_d\\\"@h.yml\"\n- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_pq_line": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target=admin:\\\"ZZS3cr_d\\\"@h\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_pq_name": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: \"sync to admin:\\\"ZZS3cr_d\\\"@h\"\n      file: {path: /opt/a, state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_pq_pname": {
			"site.yml": "- name: \"sync to admin:\\\"ZZS3cr_d\\\"@h\"\n  hosts: web\n  gather_facts: false\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_pq_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    tgt: \"admin:\\\"ZZS3cr_d\\\"@h\"\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target={{ tgt }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_pq_role": {
			"roles/r/defaults/main.yml": "port: 8080\nrline: \"app admin:\\\"ZZS3cr_d\\\"@h\"\n",
			"roles/r/handlers/main.yml": "- name: rh\n  shell: \"app admin:\\\"ZZS3cr_d\\\"@h\"\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"app admin:\\\"ZZS3cr_d\\\"@h\"\n  args: {creates: /x}\n- name: rp\n  command: \"app admin:\\\"ZZS3cr_d\\\"@h\"\n  register: out\n  changed_when: false\n- name: use\n  file: {path: /opt/z, state: directory}\n  when: out.rc == 0\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"u_pq_rparam": {
			"roles/r/defaults/main.yml": "port: 8080\nextra: \"true\"\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"{{ extra }}\"\n  args: {creates: /x}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n      extra: \"app admin:\\\"ZZS3cr_d\\\"@h\"\n",
		},
		"u_pq_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"app admin:\\\"ZZS3cr_d\\\"@h\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_pq_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"app admin:\\\"ZZS3cr_d\\\"@h\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_pq_unk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: \"sync to admin:\\\"ZZS3cr_d\\\"@h\"\n      community.nope.thing: {a: b}\n      delegate_to: \"admin:\\\"ZZS3cr_d\\\"@h\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_pq_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cmdline: \"app admin:\\\"ZZS3cr_d\\\"@h\"\n  tasks:\n    - name: t\n      shell: \"{{ cmdline }}\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_pq_vf": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars_files:\n    - \"vars/admin:\\\"ZZS3cr_d\\\"@h.yml\"\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_pq_when": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      when: mode == \"'admin:\\\"ZZS3cr_d\\\"@h'\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_uq_argv": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command:\n        argv: [\"app\", \"\\\"admin\\\":ZZS3cr_d@h\"]\n        creates: /x\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_uq_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: |\n        app \"admin\":ZZS3cr_d@h\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_uq_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command: \"app \\\"admin\\\":ZZS3cr_d@h\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_uq_copy": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      copy: {dest: /etc/app.conf, content: \"target \\\"admin\\\":ZZS3cr_d@h\\n\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_uq_dt": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      delegate_to: \"\\\"admin\\\":ZZS3cr_d@h\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_uq_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"app \\\"admin\\\":ZZS3cr_d@h\"\n",
		},
		"u_uq_hname": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: \"sync to \\\"admin\\\":ZZS3cr_d@h\"\n  handlers:\n    - name: \"sync to \\\"admin\\\":ZZS3cr_d@h\"\n      service: {name: nginx, state: restarted}\n",
		},
		"u_uq_hosts": {
			"site.yml": "- hosts: \"\\\"admin\\\":ZZS3cr_d@h\"\n  gather_facts: false\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_uq_ipt": {
			"site.yml": "- import_playbook: \"\\\"admin\\\":ZZS3cr_d@h.yml\"\n- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_uq_line": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target=\\\"admin\\\":ZZS3cr_d@h\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_uq_name": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: \"sync to \\\"admin\\\":ZZS3cr_d@h\"\n      file: {path: /opt/a, state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_uq_pname": {
			"site.yml": "- name: \"sync to \\\"admin\\\":ZZS3cr_d@h\"\n  hosts: web\n  gather_facts: false\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_uq_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    tgt: \"\\\"admin\\\":ZZS3cr_d@h\"\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target={{ tgt }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_uq_role": {
			"roles/r/defaults/main.yml": "port: 8080\nrline: \"app \\\"admin\\\":ZZS3cr_d@h\"\n",
			"roles/r/handlers/main.yml": "- name: rh\n  shell: \"app \\\"admin\\\":ZZS3cr_d@h\"\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"app \\\"admin\\\":ZZS3cr_d@h\"\n  args: {creates: /x}\n- name: rp\n  command: \"app \\\"admin\\\":ZZS3cr_d@h\"\n  register: out\n  changed_when: false\n- name: use\n  file: {path: /opt/z, state: directory}\n  when: out.rc == 0\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"u_uq_rparam": {
			"roles/r/defaults/main.yml": "port: 8080\nextra: \"true\"\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"{{ extra }}\"\n  args: {creates: /x}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n      extra: \"app \\\"admin\\\":ZZS3cr_d@h\"\n",
		},
		"u_uq_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"app \\\"admin\\\":ZZS3cr_d@h\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_uq_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"app \\\"admin\\\":ZZS3cr_d@h\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_uq_unk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: \"sync to \\\"admin\\\":ZZS3cr_d@h\"\n      community.nope.thing: {a: b}\n      delegate_to: \"\\\"admin\\\":ZZS3cr_d@h\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_uq_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cmdline: \"app \\\"admin\\\":ZZS3cr_d@h\"\n  tasks:\n    - name: t\n      shell: \"{{ cmdline }}\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_uq_vf": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars_files:\n    - \"vars/\\\"admin\\\":ZZS3cr_d@h.yml\"\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"u_uq_when": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      when: mode == \"'\\\"admin\\\":ZZS3cr_d@h'\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"w_bearer_vf": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars_files:\n    - \"vars/Bearer ZZS3crAbCdEfGh1234.yml\"\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"w_pweq_vf": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars_files:\n    - \"vars/password = ZZS3cr_hunter2.yml\"\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeRole(t, files)
			res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Roles: true})
			if err != nil {
				t.Fatal(err)
			}
			for _, tok := range tokens(files) {
				leaks(t, res, tok)
			}
			if _, ok := files["roles/r/tasks/main.yml"]; ok {
				if res, err = ConvertRole(filepath.Join(dir, "roles", "r")); err != nil {
					t.Fatal(err)
				}
				for f := range res.Files {
					if strings.HasPrefix(f, "files/") || strings.HasPrefix(f, "templates/") {
						delete(res.Files, f)
					}
				}
				for _, tok := range tokens(files) {
					leaks(t, res, tok)
				}
			}
		})
	}
	// A role's default filled into a shell line another reason would stop
	// first (proof/e2e3).
	res, err := ConvertRole(writeRole(t, map[string]string{"tasks/main.yml": "- shell: \"lftp admin:{{ sfx }}@h\"\n", "defaults/main.yml": "sfx: ZZS_x\n"}))
	if err != nil {
		t.Fatal(err)
	}
	leaks(t, res, "ZZS")
	for _, v := range []string{"lftp admin:{{ sfx }}@h", "psexec.py CORP/{{ who }}:{{ pw }}@h", "printf 'login {{ u }} password {{ p }}'", "curl https://admin:{{ s | replace('/', '%2F') }}@h/", "curl -s me@corp.com:x@h", `curl -u admin$'\472'x https://h/`, `admin:"x"@h`, "https://h.example/p/x@y?u=a:ZZS_q@z"} {
		if textGate([]string{v}) == "" {
			t.Errorf("textGate(%q) = \"\"", v)
		}
	}
	for _, v := range []string{"sync to admin:s3,cr3t@h", "Bearer abcdefghijkl", "password = hunter2x"} {
		if redactedText(v) != "…" {
			t.Errorf("redactedText(%q) = %q", v, redactedText(v))
		}
	}
}
