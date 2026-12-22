// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Rescan 51's routes: a role dependency's parameters, a name bound to a
// loop's item (set_fact, task, block and play vars), a text in a file
// nothing includes, a name read by a name in a loop or by extract, an
// include's apply vars, add_host, and map() of a filter that puts text
// beside a value. Every secret must stay out, in a play and, where it
// has one, under -role.
func TestSecretPathsRescan51(t *testing.T) {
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
		"bU/a12b_taskvars_loop": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n  tasks:\n    - delegate_to: other\n      block:\n        - shell: lftp {{ c2 }}@h\n          vars: {c2: \"{{ item }}\"}\n          loop: [\"admin:ZZS3cr_x\"]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bU/a12c_taskvars_loop_dir": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n  tasks:\n    - shell: lftp {{ c2 }}@h\n      vars: {c2: \"{{ item }}\"}\n      loop: [\"admin:ZZS3cr_x\"]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bU/a12d_blockvars_loopitem": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n  tasks:\n    - delegate_to: other\n      vars: {c2: \"{{ item }}\"}\n      block:\n        - shell: lftp {{ c2 }}@h\n          loop: [\"admin:ZZS3cr_x\"]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bU/a12e_playvars_item": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    c2: \"{{ item }}\"\n  tasks:\n    - delegate_to: other\n      block:\n        - shell: lftp {{ c2 }}@h\n          loop: [\"admin:ZZS3cr_x\"]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bU/a12f_playvars_item_dir": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    c2: \"{{ item }}\"\n  tasks:\n    - shell: lftp {{ c2 }}@h\n      loop: [\"admin:ZZS3cr_x\"]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bU/a12g_playvars_item_use": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    c2: \"{{ item }}\"\n  tasks:\n    - delegate_to: other\n      block:\n        - shell: lftp {{ c2 }}@h\n          loop: [\"admin:ZZS3cr_x\"]\n    - name: use\n      file: {path: \"/srv/{{ c2 }}\", state: directory}\n      loop: [\"admin:ZZS3cr_x\"]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bU/b07_dep_param": {
			"roles/dep/defaults/main.yml": "cred: \"\"\n",
			"roles/dep/tasks/main.yml":    "- delegate_to: other\n  block:\n    - shell: lftp {{ cred }}@h\n- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"roles/r/meta/main.yml":       "dependencies:\n  - {role: dep, cred: \"admin:ZZS3cr_x\"}\n",
			"roles/r/tasks/main.yml":      "- debug: {msg: hi}\n",
			"site.yml":                    "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n  roles:\n    - role: r\n",
		},
		"bU/b07b_dep_vars": {
			"roles/dep/defaults/main.yml": "cred: \"\"\n",
			"roles/dep/tasks/main.yml":    "- delegate_to: other\n  block:\n    - shell: lftp {{ cred }}@h\n- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"roles/r/meta/main.yml":       "dependencies:\n  - role: dep\n    vars: {cred: \"admin:ZZS3cr_x\"}\n",
			"roles/r/tasks/main.yml":      "- debug: {msg: hi}\n",
			"site.yml":                    "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n  roles:\n    - role: r\n",
		},
		"bU/b07c_dep_nested": {
			"roles/dep/defaults/main.yml": "cred: \"\"\n",
			"roles/dep/tasks/main.yml":    "- delegate_to: other\n  block:\n    - shell: lftp {{ cred }}@h\n- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"roles/mid/meta/main.yml":     "dependencies:\n  - {role: dep, cred: \"admin:ZZS3cr_x\"}\n",
			"roles/mid/tasks/main.yml":    "- debug: {msg: m}\n",
			"roles/r/meta/main.yml":       "dependencies:\n  - role: mid\n",
			"roles/r/tasks/main.yml":      "- debug: {msg: hi}\n",
			"site.yml":                    "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n  roles:\n    - role: r\n",
		},
		"bV/v_both_p11_orphan": {
			"extra/other.yml": "- name: t\n  shell: \"lftp {{ who }}:{{ sfx }}@h\"\n",
			"site.yml":        "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    sfx: \"ZZS3cr_x\"\n    who: \"admin\"\n  tasks:\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bV/v_curlboth_p11_orphan": {
			"extra/other.yml": "- name: t\n  shell: \"curl -u {{ who }}:{{ sfx }} https://h/\"\n",
			"site.yml":        "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    sfx: \"ZZS3cr_x\"\n    who: \"admin\"\n  tasks:\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bV/v_curlu_p11_orphan": {
			"extra/other.yml": "- name: t\n  shell: \"curl -u admin:{{ sfx }} https://h/\"\n",
			"site.yml":        "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    sfx: \"ZZS3cr_x\"\n    who: \"admin\"\n  tasks:\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bV/v_email_p11_orphan": {
			"extra/other.yml": "- name: t\n  shell: \"lftp a@b.com:{{ sfx }}@h\"\n",
			"site.yml":        "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    sfx: \"ZZS3cr_x\"\n    who: \"admin\"\n  tasks:\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bV/v_impk_p11_orphan": {
			"extra/other.yml": "- name: t\n  shell: \"psexec.py dom/admin:{{ sfx }}@h\"\n",
			"site.yml":        "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    sfx: \"ZZS3cr_x\"\n    who: \"admin\"\n  tasks:\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bV/v_lftp_p11_orphan": {
			"extra/other.yml": "- name: t\n  shell: \"lftp admin:{{ sfx }}@h\"\n",
			"site.yml":        "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    sfx: \"ZZS3cr_x\"\n    who: \"admin\"\n  tasks:\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bV/v_longpw_p11_orphan": {
			"extra/other.yml": "- name: t\n  shell: \"mysql --password={{ sfx }} db\"\n",
			"site.yml":        "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    sfx: \"ZZS3cr_x\"\n    who: \"admin\"\n  tasks:\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bV/v_mysqlp_p11_orphan": {
			"extra/other.yml": "- name: t\n  shell: \"mysql -uroot -p{{ sfx }} db\"\n",
			"site.yml":        "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    sfx: \"ZZS3cr_x\"\n    who: \"admin\"\n  tasks:\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bV/v_netrc_p11_orphan": {
			"extra/other.yml": "- name: t\n  shell: \"echo \\\"machine h login admin password {{ sfx }}\\\" > ~/.netrc\"\n",
			"site.yml":        "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    sfx: \"ZZS3cr_x\"\n    who: \"admin\"\n  tasks:\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bV/v_sshpass_p11_orphan": {
			"extra/other.yml": "- name: t\n  shell: \"sshpass -p {{ sfx }} ssh h\"\n",
			"site.yml":        "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    sfx: \"ZZS3cr_x\"\n    who: \"admin\"\n  tasks:\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bV/v_sshq_p11_orphan": {
			"extra/other.yml": "- name: t\n  shell: \"sshpass -p '{{ sfx }}' ssh h\"\n",
			"site.yml":        "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    sfx: \"ZZS3cr_x\"\n    who: \"admin\"\n  tasks:\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bV/v_url_p11_orphan": {
			"extra/other.yml": "- name: t\n  shell: \"curl https://admin:{{ sfx }}@h/\"\n",
			"site.yml":        "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    sfx: \"ZZS3cr_x\"\n    who: \"admin\"\n  tasks:\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bW/j14_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - delegate_to: other\n      block:\n        - name: t\n          shell: \"lftp {{ ['@h']|map('regex_replace','^',cred)|first }}\"\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bW/j14_dir": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: t\n      shell: \"lftp {{ ['@h']|map('regex_replace','^',cred)|first }}\"\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bW/j14_role": {
			"roles/r/defaults/main.yml": "cred: \"admin:ZZS3cr_x\"\n",
			"roles/r/tasks/main.yml":    "- delegate_to: other\n  block:\n    - name: t\n      shell: \"lftp {{ ['@h']|map('regex_replace','^',cred)|first }}\"\n- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n  roles:\n    - role: r\n",
		},
		"bW/j70_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - delegate_to: other\n      block:\n        - name: t\n          shell: \"lftp {{ lookup('varnames', '^cre.$') | map('extract', vars) | first }}@h\"\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bW/j70_dir": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: t\n      shell: \"lftp {{ lookup('varnames', '^cre.$') | map('extract', vars) | first }}@h\"\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bW/j70_role": {
			"roles/r/defaults/main.yml": "cred: \"admin:ZZS3cr_x\"\n",
			"roles/r/tasks/main.yml":    "- delegate_to: other\n  block:\n    - name: t\n      shell: \"lftp {{ lookup('varnames', '^cre.$') | map('extract', vars) | first }}@h\"\n- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n  roles:\n    - role: r\n",
		},
		"bW/j75_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    cred: \"admin:ZZS3cr_x\"\n    nm: \"cr3d\"\n  tasks:\n    - delegate_to: other\n      block:\n        - name: t\n          shell: \"lftp {{ nm | extract(vars) }}@h\"\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bW/j75_dir": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    cred: \"admin:ZZS3cr_x\"\n    nm: \"cr3d\"\n  tasks:\n    - name: t\n      shell: \"lftp {{ nm | extract(vars) }}@h\"\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bW/j75_role": {
			"roles/r/defaults/main.yml": "cred: \"admin:ZZS3cr_x\"\nnm: \"cr3d\"\n",
			"roles/r/tasks/main.yml":    "- delegate_to: other\n  block:\n    - name: t\n      shell: \"lftp {{ nm | extract(vars) }}@h\"\n- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n  roles:\n    - role: r\n",
		},
		"bY/g4_extract_vars": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - delegate_to: other\n      block:\n        - shell: lftp {{ ('cr' ~ 'ed') | extract(vars) }}@h\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bY/g4b_extract_vars_nm": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    cred: \"admin:ZZS3cr_x\"\n    nm: cred\n  tasks:\n    - shell: lftp {{ nm | extract(vars) }}@h\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bY/g4c_varnames": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - shell: lftp {{ lookup('varnames', '^cre.$') | map('extract', vars) | first }}@h\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bZ/h1_setfact_loop_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    c0: \"admin:ZZS3cr_x\"\n  tasks:\n    - set_fact: {cred: \"{{ item }}\"}\n      loop: [\"{{ c0 }}\"]\n    - delegate_to: other\n      block:\n        - shell: lftp {{ cred }}@h\n    - name: use\n      file: {path: \"/srv/{{ c0 }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bZ/h1b_setfact_loop_dir": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    c0: \"admin:ZZS3cr_x\"\n  tasks:\n    - set_fact: {cred: \"{{ item }}\"}\n      loop: [\"{{ c0 }}\"]\n    - shell: lftp {{ cred }}@h\n    - name: use\n      file: {path: \"/srv/{{ c0 }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bZ/h1c_setfact_withitems": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    c0: \"admin:ZZS3cr_x\"\n  tasks:\n    - set_fact: {cred: \"{{ item }}\"}\n      with_items: [\"{{ c0 }}\", other]\n    - delegate_to: other\n      block:\n        - shell: lftp {{ cred }}@h\n    - name: use\n      file: {path: \"/srv/{{ c0 }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bZ/h1d_setfact_loop_dict": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    c0: \"admin:ZZS3cr_x\"\n  tasks:\n    - set_fact: {cred: \"{{ item.c }}\"}\n      loop: [{n: a, c: \"{{ c0 }}\"}]\n    - delegate_to: other\n      block:\n        - shell: lftp {{ cred }}@h\n    - name: use\n      file: {path: \"/srv/{{ c0 }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bZ/h2_dynloop": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    c0: \"admin:ZZS3cr_x\"\n  tasks:\n    - delegate_to: other\n      block:\n        - shell: lftp {{ item }}@h\n          loop: [\"{{ lookup('vars', 'c' ~ '0') }}\"]\n    - name: use\n      file: {path: \"/srv/{{ c0 }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bZ/h2b_dynloop_dir": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    c0: \"admin:ZZS3cr_x\"\n  tasks:\n    - shell: lftp {{ item }}@h\n      loop: [\"{{ lookup('vars', 'c' ~ '0') }}\"]\n    - name: use\n      file: {path: \"/srv/{{ c0 }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bZ/h3_taskvars_loop": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    c0: \"admin:ZZS3cr_x\"\n  tasks:\n    - delegate_to: other\n      block:\n        - shell: lftp {{ c2 }}@h\n          vars: {c2: \"{{ item }}\"}\n          loop: [\"{{ c0 }}\"]\n    - name: use\n      file: {path: \"/srv/{{ c0 }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bZ/h3b_taskvars_loop_dir": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    c0: \"admin:ZZS3cr_x\"\n  tasks:\n    - shell: lftp {{ c2 }}@h\n      vars: {c2: \"{{ item }}\"}\n      loop: [\"{{ c0 }}\"]\n    - name: use\n      file: {path: \"/srv/{{ c0 }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bZ/h3c_playvar_item": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    c0: \"admin:ZZS3cr_x\"\n    c2: \"{{ item }}\"\n  tasks:\n    - shell: lftp {{ c2 }}@h\n      loop: [\"{{ c0 }}\"]\n    - name: use\n      file: {path: \"/srv/{{ c0 }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bZ/h3d_playvar_url_item": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    c0: \"admin:ZZS3cr_x\"\n    target: \"{{ item }}@h\"\n  tasks:\n    - shell: lftp {{ target }}\n      loop: [\"{{ c0 }}\"]\n    - name: use\n      file: {path: \"/srv/{{ c0 }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bZ/h3e_gv_url_item": {
			"group_vars/all.yml": "target: \"{{ item }}@h\"\n",
			"site.yml":           "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    c0: \"admin:ZZS3cr_x\"\n  tasks:\n    - delegate_to: other\n      block:\n        - shell: lftp {{ target }}\n          loop: [\"{{ c0 }}\"]\n    - name: use\n      file: {path: \"/srv/{{ c0 }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bZ/h6_apply_vars": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    c0: \"admin:ZZS3cr_x\"\n  tasks:\n    - include_tasks:\n        file: x.yml\n        apply:\n          vars: {cred: \"{{ c0 }}\"}\n    - name: use\n      file: {path: \"/srv/{{ c0 }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"x.yml":    "- delegate_to: other\n  block:\n    - shell: lftp {{ cred }}@h\n",
		},
		"bZ/h7_dep_param_plainref": {
			"roles/dep/defaults/main.yml": "cred: \"\"\n",
			"roles/dep/tasks/main.yml":    "- name: x\n  shell: lftp {{ cred }}@h\n",
			"roles/r/meta/main.yml":       "dependencies:\n  - {role: dep, cred: \"admin:ZZS3cr_x\"}\n",
			"roles/r/tasks/main.yml":      "- debug: {msg: hi}\n",
			"site.yml":                    "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n  roles:\n    - role: r\n",
		},
		"bZ/h9_addhost_loop": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    c0: \"admin:ZZS3cr_x\"\n  tasks:\n    - add_host: {name: h9, groups: web, cred: \"{{ c0 }}\"}\n    - delegate_to: other\n      block:\n        - shell: lftp {{ cred }}@h\n    - name: use\n      file: {path: \"/srv/{{ c0 }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bZ2/h11_loop_map_regex": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    c0: \"admin:ZZS3cr_x\"\n    plist: [\"{{ c0 }}\"]\n  tasks:\n    - delegate_to: other\n      block:\n        - shell: lftp {{ item }}\n          loop: \"{{ plist | map('regex_replace', '$', '@h') | list }}\"\n    - name: use\n      file: {path: \"/srv/{{ c0 }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bZ2/h11b_loop_map_regex_dir": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    c0: \"admin:ZZS3cr_x\"\n    plist: [\"{{ c0 }}\"]\n  tasks:\n    - shell: lftp {{ item }}\n      loop: \"{{ plist | map('regex_replace', '$', '@h') | list }}\"\n    - name: use\n      file: {path: \"/srv/{{ c0 }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bZ2/h12_vars_map_regex": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    c0: \"admin:ZZS3cr_x\"\n    tgt: \"{{ [c0] | map('regex_replace', '$', '@h') | first }}\"\n  tasks:\n    - shell: lftp {{ tgt }}\n    - name: use\n      file: {path: \"/srv/{{ c0 }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"g/j_hdr_cog_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n    sfx: ZZS3cr_x\n  tasks:\n    - name: t\n      command: \"curl -H \\\"Authorization: Bearer {{ sfx }}\\\" https://h/\"\n      args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"g/j_hdr_cog_role": {
			"roles/r/defaults/main.yml": "who: admin\nsfx: ZZS3cr_x\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  command: \"curl -H \\\"Authorization: Bearer {{ sfx }}\\\" https://h/\"\n  args: {creates: /x}\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"g/j_hdr_cog_unk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n    sfx: ZZS3cr_x\n  tasks:\n    - name: t\n      command: \"curl -H \\\"Authorization: Bearer {{ sfx }}\\\" https://h/\"\n      args: {creates: /x}\n      until: false\n      retries: 3\n      vars: {sfx2: ZZS3cr_x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"g/j_hdr_shg_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    who: admin\n    sfx: ZZS3cr_x\n  tasks:\n    - name: t\n      shell: \"curl -H \\\"Authorization: Bearer {{ sfx }}\\\" https://h/\"\n      args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"g/j_hdr_shn_role": {
			"roles/r/defaults/main.yml": "who: admin\nsfx: ZZS3cr_x\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"curl -H \\\"Authorization: Bearer {{ sfx }}\\\" https://h/\"\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"bZ2/h13_setfact_dict_item": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    c0: \"admin:ZZS3cr_x\"\n  tasks:\n    - set_fact:\n        cred: \"{{ item.value }}\"\n      with_dict: {a: \"{{ c0 }}\"}\n    - delegate_to: other\n      block:\n        - shell: lftp {{ cred }}@h\n    - name: use\n      file: {path: \"/srv/{{ c0 }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			files, toks := freeTokens(t, files, tokens(files))
			dir := writeRole(t, files)
			res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Roles: true})
			if err != nil {
				t.Fatal(err)
			}
			for _, tok := range toks {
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
				for _, tok := range toks {
					leaks(t, res, tok)
				}
			}
		})
	}
	// A YAML inventory in the tree with no -i withholds every value; a
	// second play that reads what add_host set in free text, that value.
	for name, files := range map[string]map[string]string{
		"bU/a07c_inv_yaml_noflag_dir": {
			"inventory/hosts.yml": "all:\n  children:\n    web:\n      hosts:\n        h1: {}\n      vars:\n        cred: \"admin:ZZS3cr_x\"\n",
			"site.yml":            "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n  tasks:\n    - shell: lftp {{ cred }}@h\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bU/a11b_addhost_play2": {
			"site.yml": "- hosts: localhost\n  gather_facts: false\n  tasks:\n    - add_host: {name: h9, groups: web, cred: \"admin:ZZS3cr_x\"}\n- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n  tasks:\n    - delegate_to: other\n      block:\n        - shell: lftp {{ cred }}@h\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := ConvertWith(filepath.Join(writeRole(t, files), "site.yml"), Options{Roles: true})
			if err != nil {
				t.Fatal(err)
			}
			// An inventory withholds every value; add_host's, read in free
			// text, its own.
			leaks(t, res, "ZZS")
			if strings.Contains(name, "inv") {
				leaks(t, res, "plainvalue")
			}
		})
	}
}
