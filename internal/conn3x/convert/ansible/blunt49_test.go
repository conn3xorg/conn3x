// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Rescan 49's routes: a value filled in where the gate in front of a
// step never looks (a block that stays for review, an include, a file
// nothing includes, a role call's parameters, a chained var, set_fact),
// a loop item's nested field, nested Jinja, a -sSu cluster, quoted
// Jinja and a name with two secrets. Every secret must stay out, in a
// play and, where it has one, under -role.
func TestSecretPathsRescan49(t *testing.T) {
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
		"k/k_cred_cog_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      when: plainv is defined\n      block:\n        - name: t\n          command: \"lftp {{ cred }}@h\"\n          args: {creates: /x}\n      rescue:\n        - debug: {msg: x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_cred_cog_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          command: \"lftp {{ cred }}@h\"\n          args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_cred_cog_rblk": {
			"roles/r/defaults/main.yml": "cred: \"admin:ZZS3cr_x\"\ndbhost: db1\nport: 1\n",
			"roles/r/tasks/main.yml":    "- name: b\n  when: port is defined\n  block:\n    - name: t\n      command: \"lftp {{ cred }}@h\"\n      args: {creates: /x}\n  rescue:\n    - debug: {msg: x}\n- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_cred_shg_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      when: plainv is defined\n      block:\n        - name: t\n          shell: \"lftp {{ cred }}@h\"\n          args: {creates: /x}\n      rescue:\n        - debug: {msg: x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_cred_shg_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"lftp {{ cred }}@h\"\n          args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_cred_shg_rblk": {
			"roles/r/defaults/main.yml": "cred: \"admin:ZZS3cr_x\"\ndbhost: db1\nport: 1\n",
			"roles/r/tasks/main.yml":    "- name: b\n  when: port is defined\n  block:\n    - name: t\n      shell: \"lftp {{ cred }}@h\"\n      args: {creates: /x}\n  rescue:\n    - debug: {msg: x}\n- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_cred_shn_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      when: plainv is defined\n      block:\n        - name: t\n          shell: \"lftp {{ cred }}@h\"\n      rescue:\n        - debug: {msg: x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_cred_shn_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"lftp {{ cred }}@h\"\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_cred_shn_rblk": {
			"roles/r/defaults/main.yml": "cred: \"admin:ZZS3cr_x\"\ndbhost: db1\nport: 1\n",
			"roles/r/tasks/main.yml":    "- name: b\n  when: port is defined\n  block:\n    - name: t\n      shell: \"lftp {{ cred }}@h\"\n  rescue:\n    - debug: {msg: x}\n- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_credf_cog_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      when: plainv is defined\n      block:\n        - name: t\n          command: \"lftp {{ cred | trim }}@h\"\n          args: {creates: /x}\n      rescue:\n        - debug: {msg: x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_credf_cog_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          command: \"lftp {{ cred | trim }}@h\"\n          args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_credf_cog_rblk": {
			"roles/r/defaults/main.yml": "cred: \"admin:ZZS3cr_x\"\ndbhost: db1\nport: 1\n",
			"roles/r/tasks/main.yml":    "- name: b\n  when: port is defined\n  block:\n    - name: t\n      command: \"lftp {{ cred | trim }}@h\"\n      args: {creates: /x}\n  rescue:\n    - debug: {msg: x}\n- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_credf_shg_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      when: plainv is defined\n      block:\n        - name: t\n          shell: \"lftp {{ cred | trim }}@h\"\n          args: {creates: /x}\n      rescue:\n        - debug: {msg: x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_credf_shg_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"lftp {{ cred | trim }}@h\"\n          args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_credf_shg_rblk": {
			"roles/r/defaults/main.yml": "cred: \"admin:ZZS3cr_x\"\ndbhost: db1\nport: 1\n",
			"roles/r/tasks/main.yml":    "- name: b\n  when: port is defined\n  block:\n    - name: t\n      shell: \"lftp {{ cred | trim }}@h\"\n      args: {creates: /x}\n  rescue:\n    - debug: {msg: x}\n- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_credf_shn_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      when: plainv is defined\n      block:\n        - name: t\n          shell: \"lftp {{ cred | trim }}@h\"\n      rescue:\n        - debug: {msg: x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_credf_shn_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"lftp {{ cred | trim }}@h\"\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_credf_shn_rblk": {
			"roles/r/defaults/main.yml": "cred: \"admin:ZZS3cr_x\"\ndbhost: db1\nport: 1\n",
			"roles/r/tasks/main.yml":    "- name: b\n  when: port is defined\n  block:\n    - name: t\n      shell: \"lftp {{ cred | trim }}@h\"\n  rescue:\n    - debug: {msg: x}\n- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_credp_cog_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      when: plainv is defined\n      block:\n        - name: t\n          command: \"lftp {{ (cred) }}@h\"\n          args: {creates: /x}\n      rescue:\n        - debug: {msg: x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_credp_cog_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          command: \"lftp {{ (cred) }}@h\"\n          args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_credp_cog_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: t\n      command: \"lftp {{ (cred) }}@h\"\n      args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_credp_cog_rblk": {
			"roles/r/defaults/main.yml": "cred: \"admin:ZZS3cr_x\"\ndbhost: db1\nport: 1\n",
			"roles/r/tasks/main.yml":    "- name: b\n  when: port is defined\n  block:\n    - name: t\n      command: \"lftp {{ (cred) }}@h\"\n      args: {creates: /x}\n  rescue:\n    - debug: {msg: x}\n- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_credp_cog_role": {
			"roles/r/defaults/main.yml": "cred: \"admin:ZZS3cr_x\"\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  command: \"lftp {{ (cred) }}@h\"\n  args: {creates: /x}\n- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_credp_cog_unk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: t\n      command: \"lftp {{ (cred) }}@h\"\n      args: {creates: /x}\n      until: false\n      retries: 3\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_credp_shg_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      when: plainv is defined\n      block:\n        - name: t\n          shell: \"lftp {{ (cred) }}@h\"\n          args: {creates: /x}\n      rescue:\n        - debug: {msg: x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_credp_shg_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"lftp {{ (cred) }}@h\"\n          args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_credp_shg_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: t\n      shell: \"lftp {{ (cred) }}@h\"\n      args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_credp_shg_rblk": {
			"roles/r/defaults/main.yml": "cred: \"admin:ZZS3cr_x\"\ndbhost: db1\nport: 1\n",
			"roles/r/tasks/main.yml":    "- name: b\n  when: port is defined\n  block:\n    - name: t\n      shell: \"lftp {{ (cred) }}@h\"\n      args: {creates: /x}\n  rescue:\n    - debug: {msg: x}\n- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_credp_shg_role": {
			"roles/r/defaults/main.yml": "cred: \"admin:ZZS3cr_x\"\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"lftp {{ (cred) }}@h\"\n  args: {creates: /x}\n- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_credp_shg_unk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: t\n      shell: \"lftp {{ (cred) }}@h\"\n      args: {creates: /x}\n      until: false\n      retries: 3\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_credp_shn_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      when: plainv is defined\n      block:\n        - name: t\n          shell: \"lftp {{ (cred) }}@h\"\n      rescue:\n        - debug: {msg: x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_credp_shn_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"lftp {{ (cred) }}@h\"\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_credp_shn_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: t\n      shell: \"lftp {{ (cred) }}@h\"\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_credp_shn_rblk": {
			"roles/r/defaults/main.yml": "cred: \"admin:ZZS3cr_x\"\ndbhost: db1\nport: 1\n",
			"roles/r/tasks/main.yml":    "- name: b\n  when: port is defined\n  block:\n    - name: t\n      shell: \"lftp {{ (cred) }}@h\"\n  rescue:\n    - debug: {msg: x}\n- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_credp_shn_role": {
			"roles/r/defaults/main.yml": "cred: \"admin:ZZS3cr_x\"\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"lftp {{ (cred) }}@h\"\n- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_credp_shn_unk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: t\n      shell: \"lftp {{ (cred) }}@h\"\n      until: false\n      retries: 3\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_credx_cog_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      when: plainv is defined\n      block:\n        - name: t\n          command: \"lftp {{ cred ~ '' }}@h\"\n          args: {creates: /x}\n      rescue:\n        - debug: {msg: x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_credx_cog_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          command: \"lftp {{ cred ~ '' }}@h\"\n          args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_credx_cog_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: t\n      command: \"lftp {{ cred ~ '' }}@h\"\n      args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_credx_cog_rblk": {
			"roles/r/defaults/main.yml": "cred: \"admin:ZZS3cr_x\"\ndbhost: db1\nport: 1\n",
			"roles/r/tasks/main.yml":    "- name: b\n  when: port is defined\n  block:\n    - name: t\n      command: \"lftp {{ cred ~ '' }}@h\"\n      args: {creates: /x}\n  rescue:\n    - debug: {msg: x}\n- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_credx_cog_role": {
			"roles/r/defaults/main.yml": "cred: \"admin:ZZS3cr_x\"\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  command: \"lftp {{ cred ~ '' }}@h\"\n  args: {creates: /x}\n- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_credx_cog_unk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: t\n      command: \"lftp {{ cred ~ '' }}@h\"\n      args: {creates: /x}\n      until: false\n      retries: 3\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_credx_shg_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      when: plainv is defined\n      block:\n        - name: t\n          shell: \"lftp {{ cred ~ '' }}@h\"\n          args: {creates: /x}\n      rescue:\n        - debug: {msg: x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_credx_shg_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"lftp {{ cred ~ '' }}@h\"\n          args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_credx_shg_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: t\n      shell: \"lftp {{ cred ~ '' }}@h\"\n      args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_credx_shg_rblk": {
			"roles/r/defaults/main.yml": "cred: \"admin:ZZS3cr_x\"\ndbhost: db1\nport: 1\n",
			"roles/r/tasks/main.yml":    "- name: b\n  when: port is defined\n  block:\n    - name: t\n      shell: \"lftp {{ cred ~ '' }}@h\"\n      args: {creates: /x}\n  rescue:\n    - debug: {msg: x}\n- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_credx_shg_role": {
			"roles/r/defaults/main.yml": "cred: \"admin:ZZS3cr_x\"\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"lftp {{ cred ~ '' }}@h\"\n  args: {creates: /x}\n- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_credx_shg_unk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: t\n      shell: \"lftp {{ cred ~ '' }}@h\"\n      args: {creates: /x}\n      until: false\n      retries: 3\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_credx_shn_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      when: plainv is defined\n      block:\n        - name: t\n          shell: \"lftp {{ cred ~ '' }}@h\"\n      rescue:\n        - debug: {msg: x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_credx_shn_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"lftp {{ cred ~ '' }}@h\"\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_credx_shn_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: t\n      shell: \"lftp {{ cred ~ '' }}@h\"\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_credx_shn_rblk": {
			"roles/r/defaults/main.yml": "cred: \"admin:ZZS3cr_x\"\ndbhost: db1\nport: 1\n",
			"roles/r/tasks/main.yml":    "- name: b\n  when: port is defined\n  block:\n    - name: t\n      shell: \"lftp {{ cred ~ '' }}@h\"\n  rescue:\n    - debug: {msg: x}\n- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_credx_shn_role": {
			"roles/r/defaults/main.yml": "cred: \"admin:ZZS3cr_x\"\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"lftp {{ cred ~ '' }}@h\"\n- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_credx_shn_unk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: t\n      shell: \"lftp {{ cred ~ '' }}@h\"\n      until: false\n      retries: 3\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_dflt_cog_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      when: plainv is defined\n      block:\n        - name: t\n          command: \"lftp admin:{{ sfx | default({'a': {}}) }}@h\"\n          args: {creates: /x}\n      rescue:\n        - debug: {msg: x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_dflt_cog_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          command: \"lftp admin:{{ sfx | default({'a': {}}) }}@h\"\n          args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_dflt_cog_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: t\n      command: \"lftp admin:{{ sfx | default({'a': {}}) }}@h\"\n      args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_dflt_cog_rblk": {
			"roles/r/defaults/main.yml": "sfx: \"ZZS3cr_x\"\ndbhost: db1\nport: 1\n",
			"roles/r/tasks/main.yml":    "- name: b\n  when: port is defined\n  block:\n    - name: t\n      command: \"lftp admin:{{ sfx | default({'a': {}}) }}@h\"\n      args: {creates: /x}\n  rescue:\n    - debug: {msg: x}\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_dflt_cog_role": {
			"roles/r/defaults/main.yml": "sfx: \"ZZS3cr_x\"\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  command: \"lftp admin:{{ sfx | default({'a': {}}) }}@h\"\n  args: {creates: /x}\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_dflt_cog_unk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: t\n      command: \"lftp admin:{{ sfx | default({'a': {}}) }}@h\"\n      args: {creates: /x}\n      until: false\n      retries: 3\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_dflt_shg_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      when: plainv is defined\n      block:\n        - name: t\n          shell: \"lftp admin:{{ sfx | default({'a': {}}) }}@h\"\n          args: {creates: /x}\n      rescue:\n        - debug: {msg: x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_dflt_shg_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"lftp admin:{{ sfx | default({'a': {}}) }}@h\"\n          args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_dflt_shg_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: t\n      shell: \"lftp admin:{{ sfx | default({'a': {}}) }}@h\"\n      args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_dflt_shg_rblk": {
			"roles/r/defaults/main.yml": "sfx: \"ZZS3cr_x\"\ndbhost: db1\nport: 1\n",
			"roles/r/tasks/main.yml":    "- name: b\n  when: port is defined\n  block:\n    - name: t\n      shell: \"lftp admin:{{ sfx | default({'a': {}}) }}@h\"\n      args: {creates: /x}\n  rescue:\n    - debug: {msg: x}\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_dflt_shg_role": {
			"roles/r/defaults/main.yml": "sfx: \"ZZS3cr_x\"\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"lftp admin:{{ sfx | default({'a': {}}) }}@h\"\n  args: {creates: /x}\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_dflt_shg_unk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: t\n      shell: \"lftp admin:{{ sfx | default({'a': {}}) }}@h\"\n      args: {creates: /x}\n      until: false\n      retries: 3\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_dflt_shn_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      when: plainv is defined\n      block:\n        - name: t\n          shell: \"lftp admin:{{ sfx | default({'a': {}}) }}@h\"\n      rescue:\n        - debug: {msg: x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_dflt_shn_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"lftp admin:{{ sfx | default({'a': {}}) }}@h\"\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_dflt_shn_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: t\n      shell: \"lftp admin:{{ sfx | default({'a': {}}) }}@h\"\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_dflt_shn_rblk": {
			"roles/r/defaults/main.yml": "sfx: \"ZZS3cr_x\"\ndbhost: db1\nport: 1\n",
			"roles/r/tasks/main.yml":    "- name: b\n  when: port is defined\n  block:\n    - name: t\n      shell: \"lftp admin:{{ sfx | default({'a': {}}) }}@h\"\n  rescue:\n    - debug: {msg: x}\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_dflt_shn_role": {
			"roles/r/defaults/main.yml": "sfx: \"ZZS3cr_x\"\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"lftp admin:{{ sfx | default({'a': {}}) }}@h\"\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_dflt_shn_unk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: t\n      shell: \"lftp admin:{{ sfx | default({'a': {}}) }}@h\"\n      until: false\n      retries: 3\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_dict_cog_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      when: plainv is defined\n      block:\n        - name: t\n          command: \"lftp admin:{{ {'a': {'b': sfx}}['a']['b'] }}@h\"\n          args: {creates: /x}\n      rescue:\n        - debug: {msg: x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_dict_cog_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          command: \"lftp admin:{{ {'a': {'b': sfx}}['a']['b'] }}@h\"\n          args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_dict_cog_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: t\n      command: \"lftp admin:{{ {'a': {'b': sfx}}['a']['b'] }}@h\"\n      args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_dict_cog_rblk": {
			"roles/r/defaults/main.yml": "sfx: \"ZZS3cr_x\"\ndbhost: db1\nport: 1\n",
			"roles/r/tasks/main.yml":    "- name: b\n  when: port is defined\n  block:\n    - name: t\n      command: \"lftp admin:{{ {'a': {'b': sfx}}['a']['b'] }}@h\"\n      args: {creates: /x}\n  rescue:\n    - debug: {msg: x}\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_dict_cog_role": {
			"roles/r/defaults/main.yml": "sfx: \"ZZS3cr_x\"\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  command: \"lftp admin:{{ {'a': {'b': sfx}}['a']['b'] }}@h\"\n  args: {creates: /x}\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_dict_cog_unk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: t\n      command: \"lftp admin:{{ {'a': {'b': sfx}}['a']['b'] }}@h\"\n      args: {creates: /x}\n      until: false\n      retries: 3\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_dict_shg_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      when: plainv is defined\n      block:\n        - name: t\n          shell: \"lftp admin:{{ {'a': {'b': sfx}}['a']['b'] }}@h\"\n          args: {creates: /x}\n      rescue:\n        - debug: {msg: x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_dict_shg_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"lftp admin:{{ {'a': {'b': sfx}}['a']['b'] }}@h\"\n          args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_dict_shg_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: t\n      shell: \"lftp admin:{{ {'a': {'b': sfx}}['a']['b'] }}@h\"\n      args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_dict_shg_rblk": {
			"roles/r/defaults/main.yml": "sfx: \"ZZS3cr_x\"\ndbhost: db1\nport: 1\n",
			"roles/r/tasks/main.yml":    "- name: b\n  when: port is defined\n  block:\n    - name: t\n      shell: \"lftp admin:{{ {'a': {'b': sfx}}['a']['b'] }}@h\"\n      args: {creates: /x}\n  rescue:\n    - debug: {msg: x}\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_dict_shg_role": {
			"roles/r/defaults/main.yml": "sfx: \"ZZS3cr_x\"\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"lftp admin:{{ {'a': {'b': sfx}}['a']['b'] }}@h\"\n  args: {creates: /x}\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_dict_shg_unk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: t\n      shell: \"lftp admin:{{ {'a': {'b': sfx}}['a']['b'] }}@h\"\n      args: {creates: /x}\n      until: false\n      retries: 3\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_dict_shn_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      when: plainv is defined\n      block:\n        - name: t\n          shell: \"lftp admin:{{ {'a': {'b': sfx}}['a']['b'] }}@h\"\n      rescue:\n        - debug: {msg: x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_dict_shn_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"lftp admin:{{ {'a': {'b': sfx}}['a']['b'] }}@h\"\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_dict_shn_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: t\n      shell: \"lftp admin:{{ {'a': {'b': sfx}}['a']['b'] }}@h\"\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_dict_shn_rblk": {
			"roles/r/defaults/main.yml": "sfx: \"ZZS3cr_x\"\ndbhost: db1\nport: 1\n",
			"roles/r/tasks/main.yml":    "- name: b\n  when: port is defined\n  block:\n    - name: t\n      shell: \"lftp admin:{{ {'a': {'b': sfx}}['a']['b'] }}@h\"\n  rescue:\n    - debug: {msg: x}\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_dict_shn_role": {
			"roles/r/defaults/main.yml": "sfx: \"ZZS3cr_x\"\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"lftp admin:{{ {'a': {'b': sfx}}['a']['b'] }}@h\"\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_dict_shn_unk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: t\n      shell: \"lftp admin:{{ {'a': {'b': sfx}}['a']['b'] }}@h\"\n      until: false\n      retries: 3\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_dqsq_cog_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      when: plainv is defined\n      block:\n        - name: t\n          command: \"lftp \\\"admin:'{{ sfx }}'@h\\\"\"\n          args: {creates: /x}\n      rescue:\n        - debug: {msg: x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_dqsq_cog_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          command: \"lftp \\\"admin:'{{ sfx }}'@h\\\"\"\n          args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_dqsq_cog_rblk": {
			"roles/r/defaults/main.yml": "sfx: \"ZZS3cr_x\"\ndbhost: db1\nport: 1\n",
			"roles/r/tasks/main.yml":    "- name: b\n  when: port is defined\n  block:\n    - name: t\n      command: \"lftp \\\"admin:'{{ sfx }}'@h\\\"\"\n      args: {creates: /x}\n  rescue:\n    - debug: {msg: x}\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_dqsq_shg_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      when: plainv is defined\n      block:\n        - name: t\n          shell: \"lftp \\\"admin:'{{ sfx }}'@h\\\"\"\n          args: {creates: /x}\n      rescue:\n        - debug: {msg: x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_dqsq_shg_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"lftp \\\"admin:'{{ sfx }}'@h\\\"\"\n          args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_dqsq_shg_rblk": {
			"roles/r/defaults/main.yml": "sfx: \"ZZS3cr_x\"\ndbhost: db1\nport: 1\n",
			"roles/r/tasks/main.yml":    "- name: b\n  when: port is defined\n  block:\n    - name: t\n      shell: \"lftp \\\"admin:'{{ sfx }}'@h\\\"\"\n      args: {creates: /x}\n  rescue:\n    - debug: {msg: x}\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_dqsq_shn_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      when: plainv is defined\n      block:\n        - name: t\n          shell: \"lftp \\\"admin:'{{ sfx }}'@h\\\"\"\n      rescue:\n        - debug: {msg: x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_dqsq_shn_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"lftp \\\"admin:'{{ sfx }}'@h\\\"\"\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_dqsq_shn_rblk": {
			"roles/r/defaults/main.yml": "sfx: \"ZZS3cr_x\"\ndbhost: db1\nport: 1\n",
			"roles/r/tasks/main.yml":    "- name: b\n  when: port is defined\n  block:\n    - name: t\n      shell: \"lftp \\\"admin:'{{ sfx }}'@h\\\"\"\n  rescue:\n    - debug: {msg: x}\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_eq_cog_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      when: plainv is defined\n      block:\n        - name: t\n          command: \"lftp admin:\\\\\\\"{{ sfx }}\\\\\\\"@h\"\n          args: {creates: /x}\n      rescue:\n        - debug: {msg: x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_eq_cog_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          command: \"lftp admin:\\\\\\\"{{ sfx }}\\\\\\\"@h\"\n          args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_eq_cog_rblk": {
			"roles/r/defaults/main.yml": "sfx: \"ZZS3cr_x\"\ndbhost: db1\nport: 1\n",
			"roles/r/tasks/main.yml":    "- name: b\n  when: port is defined\n  block:\n    - name: t\n      command: \"lftp admin:\\\\\\\"{{ sfx }}\\\\\\\"@h\"\n      args: {creates: /x}\n  rescue:\n    - debug: {msg: x}\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_eq_shg_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      when: plainv is defined\n      block:\n        - name: t\n          shell: \"lftp admin:\\\\\\\"{{ sfx }}\\\\\\\"@h\"\n          args: {creates: /x}\n      rescue:\n        - debug: {msg: x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_eq_shg_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"lftp admin:\\\\\\\"{{ sfx }}\\\\\\\"@h\"\n          args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_eq_shg_rblk": {
			"roles/r/defaults/main.yml": "sfx: \"ZZS3cr_x\"\ndbhost: db1\nport: 1\n",
			"roles/r/tasks/main.yml":    "- name: b\n  when: port is defined\n  block:\n    - name: t\n      shell: \"lftp admin:\\\\\\\"{{ sfx }}\\\\\\\"@h\"\n      args: {creates: /x}\n  rescue:\n    - debug: {msg: x}\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_eq_shn_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      when: plainv is defined\n      block:\n        - name: t\n          shell: \"lftp admin:\\\\\\\"{{ sfx }}\\\\\\\"@h\"\n      rescue:\n        - debug: {msg: x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_eq_shn_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"lftp admin:\\\\\\\"{{ sfx }}\\\\\\\"@h\"\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_eq_shn_rblk": {
			"roles/r/defaults/main.yml": "sfx: \"ZZS3cr_x\"\ndbhost: db1\nport: 1\n",
			"roles/r/tasks/main.yml":    "- name: b\n  when: port is defined\n  block:\n    - name: t\n      shell: \"lftp admin:\\\\\\\"{{ sfx }}\\\\\\\"@h\"\n  rescue:\n    - debug: {msg: x}\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_esq_cog_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      when: plainv is defined\n      block:\n        - name: t\n          command: \"lftp admin:\\\\'{{ sfx }}\\\\'@h\"\n          args: {creates: /x}\n      rescue:\n        - debug: {msg: x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_esq_cog_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          command: \"lftp admin:\\\\'{{ sfx }}\\\\'@h\"\n          args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_esq_cog_rblk": {
			"roles/r/defaults/main.yml": "sfx: \"ZZS3cr_x\"\ndbhost: db1\nport: 1\n",
			"roles/r/tasks/main.yml":    "- name: b\n  when: port is defined\n  block:\n    - name: t\n      command: \"lftp admin:\\\\'{{ sfx }}\\\\'@h\"\n      args: {creates: /x}\n  rescue:\n    - debug: {msg: x}\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_esq_shg_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      when: plainv is defined\n      block:\n        - name: t\n          shell: \"lftp admin:\\\\'{{ sfx }}\\\\'@h\"\n          args: {creates: /x}\n      rescue:\n        - debug: {msg: x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_esq_shg_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"lftp admin:\\\\'{{ sfx }}\\\\'@h\"\n          args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_esq_shg_rblk": {
			"roles/r/defaults/main.yml": "sfx: \"ZZS3cr_x\"\ndbhost: db1\nport: 1\n",
			"roles/r/tasks/main.yml":    "- name: b\n  when: port is defined\n  block:\n    - name: t\n      shell: \"lftp admin:\\\\'{{ sfx }}\\\\'@h\"\n      args: {creates: /x}\n  rescue:\n    - debug: {msg: x}\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_esq_shn_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      when: plainv is defined\n      block:\n        - name: t\n          shell: \"lftp admin:\\\\'{{ sfx }}\\\\'@h\"\n      rescue:\n        - debug: {msg: x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_esq_shn_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"lftp admin:\\\\'{{ sfx }}\\\\'@h\"\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_esq_shn_rblk": {
			"roles/r/defaults/main.yml": "sfx: \"ZZS3cr_x\"\ndbhost: db1\nport: 1\n",
			"roles/r/tasks/main.yml":    "- name: b\n  when: port is defined\n  block:\n    - name: t\n      shell: \"lftp admin:\\\\'{{ sfx }}\\\\'@h\"\n  rescue:\n    - debug: {msg: x}\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_sqdq_cog_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      when: plainv is defined\n      block:\n        - name: t\n          command: \"lftp 'admin:\\\"{{ sfx }}\\\"@h'\"\n          args: {creates: /x}\n      rescue:\n        - debug: {msg: x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_sqdq_cog_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          command: \"lftp 'admin:\\\"{{ sfx }}\\\"@h'\"\n          args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_sqdq_cog_rblk": {
			"roles/r/defaults/main.yml": "sfx: \"ZZS3cr_x\"\ndbhost: db1\nport: 1\n",
			"roles/r/tasks/main.yml":    "- name: b\n  when: port is defined\n  block:\n    - name: t\n      command: \"lftp 'admin:\\\"{{ sfx }}\\\"@h'\"\n      args: {creates: /x}\n  rescue:\n    - debug: {msg: x}\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_sqdq_shg_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      when: plainv is defined\n      block:\n        - name: t\n          shell: \"lftp 'admin:\\\"{{ sfx }}\\\"@h'\"\n          args: {creates: /x}\n      rescue:\n        - debug: {msg: x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_sqdq_shg_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"lftp 'admin:\\\"{{ sfx }}\\\"@h'\"\n          args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_sqdq_shg_rblk": {
			"roles/r/defaults/main.yml": "sfx: \"ZZS3cr_x\"\ndbhost: db1\nport: 1\n",
			"roles/r/tasks/main.yml":    "- name: b\n  when: port is defined\n  block:\n    - name: t\n      shell: \"lftp 'admin:\\\"{{ sfx }}\\\"@h'\"\n      args: {creates: /x}\n  rescue:\n    - debug: {msg: x}\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"k/k_sqdq_shn_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      when: plainv is defined\n      block:\n        - name: t\n          shell: \"lftp 'admin:\\\"{{ sfx }}\\\"@h'\"\n      rescue:\n        - debug: {msg: x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_sqdq_shn_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"lftp 'admin:\\\"{{ sfx }}\\\"@h'\"\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"k/k_sqdq_shn_rblk": {
			"roles/r/defaults/main.yml": "sfx: \"ZZS3cr_x\"\ndbhost: db1\nport: 1\n",
			"roles/r/tasks/main.yml":    "- name: b\n  when: port is defined\n  block:\n    - name: t\n      shell: \"lftp 'admin:\\\"{{ sfx }}\\\"@h'\"\n  rescue:\n    - debug: {msg: x}\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_idx_cog_play": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n    pcreds:\n      - {cred: \"admin:ZZS3cr_x\"}\n    plist: [\"admin:ZZS3cr_x\"]\n  tasks:\n    - name: t\n      command: \"lftp {{ item.0 }}@h\"\n      args: {creates: /x}\n      loop:\n        - [\"admin:ZZS3cr_x\", x]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/l_idx_cog_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  command: \"lftp {{ item.0 }}@h\"\n  args: {creates: /x}\n  loop:\n    - [\"admin:ZZS3cr_x\", x]\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_idx_shg_play": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n    pcreds:\n      - {cred: \"admin:ZZS3cr_x\"}\n    plist: [\"admin:ZZS3cr_x\"]\n  tasks:\n    - name: t\n      shell: \"lftp {{ item.0 }}@h\"\n      args: {creates: /x}\n      loop:\n        - [\"admin:ZZS3cr_x\", x]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/l_idx_shg_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  shell: \"lftp {{ item.0 }}@h\"\n  args: {creates: /x}\n  loop:\n    - [\"admin:ZZS3cr_x\", x]\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_idx_shn_play": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n    pcreds:\n      - {cred: \"admin:ZZS3cr_x\"}\n    plist: [\"admin:ZZS3cr_x\"]\n  tasks:\n    - name: t\n      shell: \"lftp {{ item.0 }}@h\"\n      loop:\n        - [\"admin:ZZS3cr_x\", x]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/l_idx_shn_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  shell: \"lftp {{ item.0 }}@h\"\n  loop:\n    - [\"admin:ZZS3cr_x\", x]\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_idxb_cog_play": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n    pcreds:\n      - {cred: \"admin:ZZS3cr_x\"}\n    plist: [\"admin:ZZS3cr_x\"]\n  tasks:\n    - name: t\n      command: \"lftp {{ item[0] }}@h\"\n      args: {creates: /x}\n      loop:\n        - [\"admin:ZZS3cr_x\", x]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/l_idxb_cog_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  command: \"lftp {{ item[0] }}@h\"\n  args: {creates: /x}\n  loop:\n    - [\"admin:ZZS3cr_x\", x]\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_idxb_shg_play": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n    pcreds:\n      - {cred: \"admin:ZZS3cr_x\"}\n    plist: [\"admin:ZZS3cr_x\"]\n  tasks:\n    - name: t\n      shell: \"lftp {{ item[0] }}@h\"\n      args: {creates: /x}\n      loop:\n        - [\"admin:ZZS3cr_x\", x]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/l_idxb_shg_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  shell: \"lftp {{ item[0] }}@h\"\n  args: {creates: /x}\n  loop:\n    - [\"admin:ZZS3cr_x\", x]\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_idxb_shn_play": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n    pcreds:\n      - {cred: \"admin:ZZS3cr_x\"}\n    plist: [\"admin:ZZS3cr_x\"]\n  tasks:\n    - name: t\n      shell: \"lftp {{ item[0] }}@h\"\n      loop:\n        - [\"admin:ZZS3cr_x\", x]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/l_idxb_shn_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  shell: \"lftp {{ item[0] }}@h\"\n  loop:\n    - [\"admin:ZZS3cr_x\", x]\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_lmapg_cog_play": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n    pcreds:\n      - {cred: \"admin:ZZS3cr_x\"}\n    plist: [\"admin:ZZS3cr_x\"]\n  tasks:\n    - name: t\n      command: \"lftp {{ item.get('cred') }}@h\"\n      args: {creates: /x}\n      loop:\n        - {n: a, cred: \"admin:ZZS3cr_x\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/l_lmapg_cog_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  command: \"lftp {{ item.get('cred') }}@h\"\n  args: {creates: /x}\n  loop:\n    - {n: a, cred: \"admin:ZZS3cr_x\"}\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_lmapg_shg_play": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n    pcreds:\n      - {cred: \"admin:ZZS3cr_x\"}\n    plist: [\"admin:ZZS3cr_x\"]\n  tasks:\n    - name: t\n      shell: \"lftp {{ item.get('cred') }}@h\"\n      args: {creates: /x}\n      loop:\n        - {n: a, cred: \"admin:ZZS3cr_x\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/l_lmapg_shg_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  shell: \"lftp {{ item.get('cred') }}@h\"\n  args: {creates: /x}\n  loop:\n    - {n: a, cred: \"admin:ZZS3cr_x\"}\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_lmapg_shn_play": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n    pcreds:\n      - {cred: \"admin:ZZS3cr_x\"}\n    plist: [\"admin:ZZS3cr_x\"]\n  tasks:\n    - name: t\n      shell: \"lftp {{ item.get('cred') }}@h\"\n      loop:\n        - {n: a, cred: \"admin:ZZS3cr_x\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/l_lmapg_shn_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  shell: \"lftp {{ item.get('cred') }}@h\"\n  loop:\n    - {n: a, cred: \"admin:ZZS3cr_x\"}\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_lmapx_cog_play": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n    pcreds:\n      - {cred: \"admin:ZZS3cr_x\"}\n    plist: [\"admin:ZZS3cr_x\"]\n  tasks:\n    - name: t\n      command: \"lftp {{ item.cred ~ '' }}@h\"\n      args: {creates: /x}\n      loop:\n        - {n: a, cred: \"admin:ZZS3cr_x\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/l_lmapx_cog_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  command: \"lftp {{ item.cred ~ '' }}@h\"\n  args: {creates: /x}\n  loop:\n    - {n: a, cred: \"admin:ZZS3cr_x\"}\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_lmapx_shg_play": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n    pcreds:\n      - {cred: \"admin:ZZS3cr_x\"}\n    plist: [\"admin:ZZS3cr_x\"]\n  tasks:\n    - name: t\n      shell: \"lftp {{ item.cred ~ '' }}@h\"\n      args: {creates: /x}\n      loop:\n        - {n: a, cred: \"admin:ZZS3cr_x\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/l_lmapx_shg_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  shell: \"lftp {{ item.cred ~ '' }}@h\"\n  args: {creates: /x}\n  loop:\n    - {n: a, cred: \"admin:ZZS3cr_x\"}\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_lmapx_shn_play": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n    pcreds:\n      - {cred: \"admin:ZZS3cr_x\"}\n    plist: [\"admin:ZZS3cr_x\"]\n  tasks:\n    - name: t\n      shell: \"lftp {{ item.cred ~ '' }}@h\"\n      loop:\n        - {n: a, cred: \"admin:ZZS3cr_x\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/l_lmapx_shn_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  shell: \"lftp {{ item.cred ~ '' }}@h\"\n  loop:\n    - {n: a, cred: \"admin:ZZS3cr_x\"}\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_lpv_cog_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  command: \"lftp {{ item.cred }}@h\"\n  args: {creates: /x}\n  loop: \"{{ pcreds }}\"\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_lpv_shg_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  shell: \"lftp {{ item.cred }}@h\"\n  args: {creates: /x}\n  loop: \"{{ pcreds }}\"\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_lpv_shn_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  shell: \"lftp {{ item.cred }}@h\"\n  loop: \"{{ pcreds }}\"\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_lpvp_cog_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  command: \"lftp {{ item }}@h\"\n  args: {creates: /x}\n  loop: \"{{ plist }}\"\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_lpvp_shg_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  shell: \"lftp {{ item }}@h\"\n  args: {creates: /x}\n  loop: \"{{ plist }}\"\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_lpvp_shn_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  shell: \"lftp {{ item }}@h\"\n  loop: \"{{ plist }}\"\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_lvarv_cog_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  command: \"lftp {{ item.cred }}@h\"\n  args: {creates: /x}\n  loop: \"{{ creds }}\"\n  vars:\n    creds:\n      - {cred: \"admin:ZZS3cr_x\"}\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_lvarv_shg_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  shell: \"lftp {{ item.cred }}@h\"\n  args: {creates: /x}\n  loop: \"{{ creds }}\"\n  vars:\n    creds:\n      - {cred: \"admin:ZZS3cr_x\"}\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_lvarv_shn_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  shell: \"lftp {{ item.cred }}@h\"\n  loop: \"{{ creds }}\"\n  vars:\n    creds:\n      - {cred: \"admin:ZZS3cr_x\"}\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_nest_cog_play": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n    pcreds:\n      - {cred: \"admin:ZZS3cr_x\"}\n    plist: [\"admin:ZZS3cr_x\"]\n  tasks:\n    - name: t\n      command: \"lftp {{ item.a.cred }}@h\"\n      args: {creates: /x}\n      loop:\n        - {n: a, a: {cred: \"admin:ZZS3cr_x\"}}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/l_nest_cog_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  command: \"lftp {{ item.a.cred }}@h\"\n  args: {creates: /x}\n  loop:\n    - {n: a, a: {cred: \"admin:ZZS3cr_x\"}}\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_nest_shg_play": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n    pcreds:\n      - {cred: \"admin:ZZS3cr_x\"}\n    plist: [\"admin:ZZS3cr_x\"]\n  tasks:\n    - name: t\n      shell: \"lftp {{ item.a.cred }}@h\"\n      args: {creates: /x}\n      loop:\n        - {n: a, a: {cred: \"admin:ZZS3cr_x\"}}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/l_nest_shg_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  shell: \"lftp {{ item.a.cred }}@h\"\n  args: {creates: /x}\n  loop:\n    - {n: a, a: {cred: \"admin:ZZS3cr_x\"}}\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_nest_shn_play": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n    pcreds:\n      - {cred: \"admin:ZZS3cr_x\"}\n    plist: [\"admin:ZZS3cr_x\"]\n  tasks:\n    - name: t\n      shell: \"lftp {{ item.a.cred }}@h\"\n      loop:\n        - {n: a, a: {cred: \"admin:ZZS3cr_x\"}}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/l_nest_shn_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  shell: \"lftp {{ item.a.cred }}@h\"\n  loop:\n    - {n: a, a: {cred: \"admin:ZZS3cr_x\"}}\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_nestb_cog_play": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n    pcreds:\n      - {cred: \"admin:ZZS3cr_x\"}\n    plist: [\"admin:ZZS3cr_x\"]\n  tasks:\n    - name: t\n      command: \"lftp {{ item['a']['cred'] }}@h\"\n      args: {creates: /x}\n      loop:\n        - {n: a, a: {cred: \"admin:ZZS3cr_x\"}}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/l_nestb_cog_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  command: \"lftp {{ item['a']['cred'] }}@h\"\n  args: {creates: /x}\n  loop:\n    - {n: a, a: {cred: \"admin:ZZS3cr_x\"}}\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_nestb_shg_play": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n    pcreds:\n      - {cred: \"admin:ZZS3cr_x\"}\n    plist: [\"admin:ZZS3cr_x\"]\n  tasks:\n    - name: t\n      shell: \"lftp {{ item['a']['cred'] }}@h\"\n      args: {creates: /x}\n      loop:\n        - {n: a, a: {cred: \"admin:ZZS3cr_x\"}}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/l_nestb_shg_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  shell: \"lftp {{ item['a']['cred'] }}@h\"\n  args: {creates: /x}\n  loop:\n    - {n: a, a: {cred: \"admin:ZZS3cr_x\"}}\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_nestb_shn_play": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n    pcreds:\n      - {cred: \"admin:ZZS3cr_x\"}\n    plist: [\"admin:ZZS3cr_x\"]\n  tasks:\n    - name: t\n      shell: \"lftp {{ item['a']['cred'] }}@h\"\n      loop:\n        - {n: a, a: {cred: \"admin:ZZS3cr_x\"}}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/l_nestb_shn_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  shell: \"lftp {{ item['a']['cred'] }}@h\"\n  loop:\n    - {n: a, a: {cred: \"admin:ZZS3cr_x\"}}\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_tv_cog_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  command: \"lftp {{ c2 }}@h\"\n  args: {creates: /x}\n  vars: {c2: \"admin:ZZS3cr_x\"}\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_tv_shg_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  shell: \"lftp {{ c2 }}@h\"\n  args: {creates: /x}\n  vars: {c2: \"admin:ZZS3cr_x\"}\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_tv_shn_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  shell: \"lftp {{ c2 }}@h\"\n  vars: {c2: \"admin:ZZS3cr_x\"}\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_tvuse_cog_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  command: \"lftp {{ c2 }}@h\"\n  args: {creates: /x}\n  vars: {c2: \"{{ cred }}\"}\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_tvuse_shg_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  shell: \"lftp {{ c2 }}@h\"\n  args: {creates: /x}\n  vars: {c2: \"{{ cred }}\"}\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_tvuse_shn_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  shell: \"lftp {{ c2 }}@h\"\n  vars: {c2: \"{{ cred }}\"}\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_wdict_cog_play": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n    pcreds:\n      - {cred: \"admin:ZZS3cr_x\"}\n    plist: [\"admin:ZZS3cr_x\"]\n  tasks:\n    - name: t\n      command: \"lftp {{ item.value }}@h\"\n      args: {creates: /x}\n      with_dict: {a: \"admin:ZZS3cr_x\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/l_wdict_cog_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  command: \"lftp {{ item.value }}@h\"\n  args: {creates: /x}\n  with_dict: {a: \"admin:ZZS3cr_x\"}\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_wdict_shg_play": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n    pcreds:\n      - {cred: \"admin:ZZS3cr_x\"}\n    plist: [\"admin:ZZS3cr_x\"]\n  tasks:\n    - name: t\n      shell: \"lftp {{ item.value }}@h\"\n      args: {creates: /x}\n      with_dict: {a: \"admin:ZZS3cr_x\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/l_wdict_shg_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  shell: \"lftp {{ item.value }}@h\"\n  args: {creates: /x}\n  with_dict: {a: \"admin:ZZS3cr_x\"}\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_wdict_shn_play": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n    pcreds:\n      - {cred: \"admin:ZZS3cr_x\"}\n    plist: [\"admin:ZZS3cr_x\"]\n  tasks:\n    - name: t\n      shell: \"lftp {{ item.value }}@h\"\n      with_dict: {a: \"admin:ZZS3cr_x\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/l_wdict_shn_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  shell: \"lftp {{ item.value }}@h\"\n  with_dict: {a: \"admin:ZZS3cr_x\"}\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_wdictk_cog_play": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n    pcreds:\n      - {cred: \"admin:ZZS3cr_x\"}\n    plist: [\"admin:ZZS3cr_x\"]\n  tasks:\n    - name: t\n      command: \"lftp {{ item.key }}@h\"\n      args: {creates: /x}\n      with_dict: {\"admin:ZZS3cr_x\": a}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/l_wdictk_cog_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  command: \"lftp {{ item.key }}@h\"\n  args: {creates: /x}\n  with_dict: {\"admin:ZZS3cr_x\": a}\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_wdictk_shg_play": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n    pcreds:\n      - {cred: \"admin:ZZS3cr_x\"}\n    plist: [\"admin:ZZS3cr_x\"]\n  tasks:\n    - name: t\n      shell: \"lftp {{ item.key }}@h\"\n      args: {creates: /x}\n      with_dict: {\"admin:ZZS3cr_x\": a}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/l_wdictk_shg_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  shell: \"lftp {{ item.key }}@h\"\n  args: {creates: /x}\n  with_dict: {\"admin:ZZS3cr_x\": a}\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_wdictk_shn_play": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n    pcreds:\n      - {cred: \"admin:ZZS3cr_x\"}\n    plist: [\"admin:ZZS3cr_x\"]\n  tasks:\n    - name: t\n      shell: \"lftp {{ item.key }}@h\"\n      with_dict: {\"admin:ZZS3cr_x\": a}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/l_wdictk_shn_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  shell: \"lftp {{ item.key }}@h\"\n  with_dict: {\"admin:ZZS3cr_x\": a}\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_wnest_cog_play": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n    pcreds:\n      - {cred: \"admin:ZZS3cr_x\"}\n    plist: [\"admin:ZZS3cr_x\"]\n  tasks:\n    - name: t\n      command: \"lftp {{ item[0] }}@h\"\n      args: {creates: /x}\n      with_nested:\n        - [\"admin:ZZS3cr_x\"]\n        - [x]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/l_wnest_cog_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  command: \"lftp {{ item[0] }}@h\"\n  args: {creates: /x}\n  with_nested:\n    - [\"admin:ZZS3cr_x\"]\n    - [x]\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_wnest_shg_play": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n    pcreds:\n      - {cred: \"admin:ZZS3cr_x\"}\n    plist: [\"admin:ZZS3cr_x\"]\n  tasks:\n    - name: t\n      shell: \"lftp {{ item[0] }}@h\"\n      args: {creates: /x}\n      with_nested:\n        - [\"admin:ZZS3cr_x\"]\n        - [x]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/l_wnest_shg_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  shell: \"lftp {{ item[0] }}@h\"\n  args: {creates: /x}\n  with_nested:\n    - [\"admin:ZZS3cr_x\"]\n    - [x]\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_wnest_shn_play": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n    pcreds:\n      - {cred: \"admin:ZZS3cr_x\"}\n    plist: [\"admin:ZZS3cr_x\"]\n  tasks:\n    - name: t\n      shell: \"lftp {{ item[0] }}@h\"\n      with_nested:\n        - [\"admin:ZZS3cr_x\"]\n        - [x]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/l_wnest_shn_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  shell: \"lftp {{ item[0] }}@h\"\n  with_nested:\n    - [\"admin:ZZS3cr_x\"]\n    - [x]\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_wsub0_cog_play": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n    pcreds:\n      - {cred: \"admin:ZZS3cr_x\"}\n    plist: [\"admin:ZZS3cr_x\"]\n  tasks:\n    - name: t\n      command: \"lftp {{ item.0.cred }}@h\"\n      args: {creates: /x}\n      with_subelements:\n        - [{cred: \"admin:ZZS3cr_x\", l: [1]}]\n        - l\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/l_wsub0_cog_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  command: \"lftp {{ item.0.cred }}@h\"\n  args: {creates: /x}\n  with_subelements:\n    - [{cred: \"admin:ZZS3cr_x\", l: [1]}]\n    - l\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_wsub0_shg_play": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n    pcreds:\n      - {cred: \"admin:ZZS3cr_x\"}\n    plist: [\"admin:ZZS3cr_x\"]\n  tasks:\n    - name: t\n      shell: \"lftp {{ item.0.cred }}@h\"\n      args: {creates: /x}\n      with_subelements:\n        - [{cred: \"admin:ZZS3cr_x\", l: [1]}]\n        - l\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/l_wsub0_shg_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  shell: \"lftp {{ item.0.cred }}@h\"\n  args: {creates: /x}\n  with_subelements:\n    - [{cred: \"admin:ZZS3cr_x\", l: [1]}]\n    - l\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_wsub0_shn_play": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n    pcreds:\n      - {cred: \"admin:ZZS3cr_x\"}\n    plist: [\"admin:ZZS3cr_x\"]\n  tasks:\n    - name: t\n      shell: \"lftp {{ item.0.cred }}@h\"\n      with_subelements:\n        - [{cred: \"admin:ZZS3cr_x\", l: [1]}]\n        - l\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/l_wsub0_shn_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  shell: \"lftp {{ item.0.cred }}@h\"\n  with_subelements:\n    - [{cred: \"admin:ZZS3cr_x\", l: [1]}]\n    - l\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_wsub_cog_play": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n    pcreds:\n      - {cred: \"admin:ZZS3cr_x\"}\n    plist: [\"admin:ZZS3cr_x\"]\n  tasks:\n    - name: t\n      command: \"lftp {{ item.1 }}@h\"\n      args: {creates: /x}\n      with_subelements:\n        - [{n: a, creds: [\"admin:ZZS3cr_x\"]}]\n        - creds\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/l_wsub_cog_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  command: \"lftp {{ item.1 }}@h\"\n  args: {creates: /x}\n  with_subelements:\n    - [{n: a, creds: [\"admin:ZZS3cr_x\"]}]\n    - creds\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_wsub_shg_play": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n    pcreds:\n      - {cred: \"admin:ZZS3cr_x\"}\n    plist: [\"admin:ZZS3cr_x\"]\n  tasks:\n    - name: t\n      shell: \"lftp {{ item.1 }}@h\"\n      args: {creates: /x}\n      with_subelements:\n        - [{n: a, creds: [\"admin:ZZS3cr_x\"]}]\n        - creds\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/l_wsub_shg_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  shell: \"lftp {{ item.1 }}@h\"\n  args: {creates: /x}\n  with_subelements:\n    - [{n: a, creds: [\"admin:ZZS3cr_x\"]}]\n    - creds\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_wsub_shn_play": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n    pcreds:\n      - {cred: \"admin:ZZS3cr_x\"}\n    plist: [\"admin:ZZS3cr_x\"]\n  tasks:\n    - name: t\n      shell: \"lftp {{ item.1 }}@h\"\n      with_subelements:\n        - [{n: a, creds: [\"admin:ZZS3cr_x\"]}]\n        - creds\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/l_wsub_shn_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  shell: \"lftp {{ item.1 }}@h\"\n  with_subelements:\n    - [{n: a, creds: [\"admin:ZZS3cr_x\"]}]\n    - creds\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_wtog_cog_play": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n    pcreds:\n      - {cred: \"admin:ZZS3cr_x\"}\n    plist: [\"admin:ZZS3cr_x\"]\n  tasks:\n    - name: t\n      command: \"lftp {{ item.0 }}@h\"\n      args: {creates: /x}\n      with_together:\n        - [\"admin:ZZS3cr_x\"]\n        - [x]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/l_wtog_cog_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  command: \"lftp {{ item.0 }}@h\"\n  args: {creates: /x}\n  with_together:\n    - [\"admin:ZZS3cr_x\"]\n    - [x]\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_wtog_shg_play": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n    pcreds:\n      - {cred: \"admin:ZZS3cr_x\"}\n    plist: [\"admin:ZZS3cr_x\"]\n  tasks:\n    - name: t\n      shell: \"lftp {{ item.0 }}@h\"\n      args: {creates: /x}\n      with_together:\n        - [\"admin:ZZS3cr_x\"]\n        - [x]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/l_wtog_shg_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  shell: \"lftp {{ item.0 }}@h\"\n  args: {creates: /x}\n  with_together:\n    - [\"admin:ZZS3cr_x\"]\n    - [x]\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/l_wtog_shn_play": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n    pcreds:\n      - {cred: \"admin:ZZS3cr_x\"}\n    plist: [\"admin:ZZS3cr_x\"]\n  tasks:\n    - name: t\n      shell: \"lftp {{ item.0 }}@h\"\n      with_together:\n        - [\"admin:ZZS3cr_x\"]\n        - [x]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/l_wtog_shn_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\ncred: \"admin:ZZS3cr_x\"\npcreds:\n  - {cred: \"admin:ZZS3cr_x\"}\nplist: [\"admin:ZZS3cr_x\"]\n",
			"roles/r/tasks/main.yml":    "- name: t\n  shell: \"lftp {{ item.0 }}@h\"\n  with_together:\n    - [\"admin:ZZS3cr_x\"]\n    - [x]\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"l/r_blk_in": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      block:\n        - block:\n            - name: t\n              shell: \"lftp {{ cred }}@h\"\n          rescue:\n            - debug: {msg: x}\n      rescue:\n        - debug: {msg: y}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/r_blk_never": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      tags: [never]\n      block:\n        - name: t\n          shell: \"lftp {{ cred }}@h\"\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/r_flush": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - meta: flush_handlers\n      vars: {z: \"lftp {{ cred }}@h\"}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"l/r_imp_when": {
			"plainvalue.yml": "- name: t\n  shell: \"lftp {{ cred }}@h\"\n",
			"site.yml":       "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - import_tasks: sub.yml\n      delegate_to: x\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"sub.yml":        "- name: t\n  shell: \"lftp {{ cred }}@h\"\n",
		},
		"l/r_inc_loop": {
			"plainvalue.yml": "- name: t\n  shell: \"lftp {{ cred }}@h\"\n",
			"site.yml":       "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - include_tasks: sub.yml\n      loop: [1, 2]\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"sub.yml":        "- name: t\n  shell: \"lftp {{ cred }}@h\"\n",
		},
		"l/rr_othertf": {
			"roles/other/tasks/main.yml": "- name: t\n  shell: \"lftp {{ cred }}@h\"\n",
			"roles/r/defaults/main.yml":  "cred: \"admin:ZZS3cr_x\"\n",
			"roles/r/tasks/Debian.yml":   "- name: t\n  shell: \"lftp {{ cred }}@h\"\n",
			"roles/r/tasks/RedHat.yml":   "- name: t\n  shell: \"lftp {{ cred }}@h\"\n",
			"roles/r/tasks/extra.yml":    "- name: t\n  shell: \"lftp {{ cred }}@h\"\n",
			"roles/r/tasks/main.yml":     "- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"roles/r/tasks/sub.yml":      "- name: t\n  shell: \"lftp {{ cred }}@h\"\n",
			"site.yml":                   "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"m/m_blk_lmap": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"lftp {{ item.cred }}@h\"\n          loop:\n            - {n: a, cred: \"admin:ZZS3cr_x\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"m/m_blk_plain": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"lftp {{ item }}@h\"\n          loop: [\"admin:ZZS3cr_x\"]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"m/m_chain": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    cred: \"admin:ZZS3cr_x\"\n    tgt: \"{{ cred }}@h\"\n  tasks:\n    - name: t\n      shell: \"lftp {{ tgt }}\"\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"m/m_resc_lmap": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n  tasks:\n    - name: b\n      when: plainv is defined\n      block:\n        - name: t\n          shell: \"lftp {{ item.cred }}@h\"\n          loop:\n            - {n: a, cred: \"admin:ZZS3cr_x\"}\n      rescue:\n        - name: r\n          file: {path: /a, state: absent}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"m/m_setfact": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - set_fact:\n        tgt: \"{{ cred }}\"\n    - name: t\n      shell: \"lftp {{ tgt }}@h\"\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"nn/nm_n10_vf": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars_files: [\"sync https://u:ZZS3cr_n1@h then \\\"admin\\\":\\\"ZZS3cr_n2\\\"@h.yml\"]\n  tasks:\n    - name: a\n      file: {path: /opt/a, state: directory}\n",
		},
		"nn/nm_n14_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  tasks:\n    - name: a\n      file: {path: /opt/a, state: directory}\n      notify: \"sync a:ZZS3cr_n1@h (admin:\\\"ZZS3cr_n2\\\"@h)\"\n  handlers:\n    - name: \"sync a:ZZS3cr_n1@h (admin:\\\"ZZS3cr_n2\\\"@h)\"\n      service: {name: x, state: restarted}\n",
		},
		"nn/nm_n14_play": {
			"site.yml": "- name: \"sync a:ZZS3cr_n1@h (admin:\\\"ZZS3cr_n2\\\"@h)\"\n  hosts: web\n  gather_facts: false\n  tasks:\n    - name: a\n      file: {path: /opt/a, state: directory}\n",
		},
		"nn/nm_n14_vf": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars_files: [\"sync a:ZZS3cr_n1@h (admin:\\\"ZZS3cr_n2\\\"@h).yml\"]\n  tasks:\n    - name: a\n      file: {path: /opt/a, state: directory}\n",
		},
		"nn/nm_n1_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  tasks:\n    - name: a\n      file: {path: /opt/a, state: directory}\n      notify: \"sync a:ZZS3cr_n1@h and \\\"admin\\\":\\\"ZZS3cr_n2\\\"@h\"\n  handlers:\n    - name: \"sync a:ZZS3cr_n1@h and \\\"admin\\\":\\\"ZZS3cr_n2\\\"@h\"\n      service: {name: x, state: restarted}\n",
		},
		"nn/nm_n1_play": {
			"site.yml": "- name: \"sync a:ZZS3cr_n1@h and \\\"admin\\\":\\\"ZZS3cr_n2\\\"@h\"\n  hosts: web\n  gather_facts: false\n  tasks:\n    - name: a\n      file: {path: /opt/a, state: directory}\n",
		},
		"nn/nm_n1_vf": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars_files: [\"sync a:ZZS3cr_n1@h and \\\"admin\\\":\\\"ZZS3cr_n2\\\"@h.yml\"]\n  tasks:\n    - name: a\n      file: {path: /opt/a, state: directory}\n",
		},
		"nn/nm_n2_vf": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars_files: [\"sync a:ZZS3cr_n1@h with Bearer ZZS3cr_n2abcdefgh.yml\"]\n  tasks:\n    - name: a\n      file: {path: /opt/a, state: directory}\n",
		},
		"nn/nm_n5_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  tasks:\n    - name: a\n      file: {path: /opt/a, state: directory}\n      notify: \"sync a:ZZS3cr_n1@h then admin:'ZZS3cr_n2'@h\"\n  handlers:\n    - name: \"sync a:ZZS3cr_n1@h then admin:'ZZS3cr_n2'@h\"\n      service: {name: x, state: restarted}\n",
		},
		"nn/nm_n5_play": {
			"site.yml": "- name: \"sync a:ZZS3cr_n1@h then admin:'ZZS3cr_n2'@h\"\n  hosts: web\n  gather_facts: false\n  tasks:\n    - name: a\n      file: {path: /opt/a, state: directory}\n",
		},
		"nn/nm_n5_vf": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars_files: [\"sync a:ZZS3cr_n1@h then admin:'ZZS3cr_n2'@h.yml\"]\n  tasks:\n    - name: a\n      file: {path: /opt/a, state: directory}\n",
		},
		"nn/nm_n6_vf": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars_files: [\"sync a:ZZS3cr_n1@h; password = ZZS3cr_n2.yml\"]\n  tasks:\n    - name: a\n      file: {path: /opt/a, state: directory}\n",
		},
		"p2/p_stmt_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"curl -u {% if plainv %}{{ cred }}{% endif %} https://h/\"\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"p2/p_su_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"curl -sSu {{ cred }} https://h/\"\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"p2/p_sux_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"curl -sSu {{ cred ~ '' }} https://h/\"\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"p2/p_sux_direct": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: t\n      shell: \"curl -sSu {{ cred ~ '' }} https://h/\"\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"p2/p_sux_role": {
			"roles/r/defaults/main.yml": "cred: \"admin:ZZS3cr_x\"\n",
			"roles/r/tasks/main.yml":    "- name: t\n  shell: \"curl -sSu {{ cred ~ '' }} https://h/\"\n- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n  roles:\n    - role: r\n",
		},
		"q/q_pf1_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    who: admin\n    sfx: ZZS3cr_x\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"printf 'machine h\\\\nlogin {{ who }}\\\\npassword {{ sfx }}\\\\n' > ~/.netrc\"\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"q/q_pf2_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    who: admin\n    sfx: ZZS3cr_x\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"printf 'machine h\\\\nlogin {{ who }}\\\\npassword %s\\\\n' {{ sfx }} > ~/.netrc\"\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"q/q_pf3_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    who: admin\n    sfx: ZZS3cr_x\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"echo -e 'machine h\\\\nlogin {{ who | lower }}\\\\npassword {{ sfx | trim }}' > ~/.netrc\"\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"q/q_pf5_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    who: admin\n    sfx: ZZS3cr_x\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"printf 'machine h\\\\tlogin\\\\t{{ who }}\\\\tpassword\\\\t{{ sfx }}\\\\n' > ~/.netrc\"\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"q/q_pf6_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    who: admin\n    sfx: ZZS3cr_x\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"echo $'machine h\\\\nlogin {{ who }}\\\\npassword {{ sfx }}' > ~/.netrc\"\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"q/q_pf7_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    who: admin\n    sfx: ZZS3cr_x\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"printf 'login {{ who }}\\\\npassword {{ sfx }}\\\\n' >> ~/.netrc\"\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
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
	// Roles alone, a block with when and rescue (proof/e2e_su, e2e_netrc).
	for _, files := range []map[string]string{
		{"tasks/main.yml": "- name: fetch\n  when: on | bool\n  block:\n    - shell: \"curl -fsSu {{ api_cred }} https://api.example/v1/x\"\n  rescue:\n    - file: {path: /tmp/x.failed, state: touch}\n", "defaults/main.yml": "on: true\napi_cred: \"admin:ZZS3cr_x\"\n"},
		{"tasks/main.yml": "- name: login\n  when: on | bool\n  block:\n    - shell: \"printf 'machine m\\\\nlogin {{ u }}\\\\npassword {{ code }}\\\\n' > ~/.netrc\"\n      args: {creates: ~/.netrc}\n  rescue:\n    - file: {path: ~/.netrc, state: absent}\n", "defaults/main.yml": "on: true\nu: deploy\ncode: ZZS3cr_x\n"},
	} {
		res, err := ConvertRole(writeRole(t, files))
		if err != nil {
			t.Fatal(err)
		}
		leaks(t, res, "ZZS")
	}
	for _, v := range []string{"lftp admin:{{ {'a': {'b': x}}['a']['b'] }}@h", "curl -sSLu {{ pw }} https://h/", "curl -u {% if x %}{{ pw }}{% endif %} https://h/", "printf 'login {{ u }}\\npassword {{ p }}'", "lftp \"admin:'{{ x }}'@h\"", "{{ a }} }} b"} {
		if textGate([]string{v}) == "" {
			t.Errorf("textGate(%q) = \"\"", v)
		}
	}
	if s := redactedText(`sync a:ZZS1@h and "admin":"ZZS2"@h`); strings.Contains(s, "ZZS") {
		t.Errorf("redactedText = %q", s)
	}
}
