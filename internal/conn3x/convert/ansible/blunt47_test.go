// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Rescan 47's routes: user:password@host whatever the host is, Jinja or
// a shell variable too, and with a DOMAIN/user; a name, a play's hosts,
// a vars_files or import_playbook target and a role's name quoting one
// in a reason; and $'…' escapes the decoder didn't know. Every secret in
// a fixture must stay out, in a play and, where it has one, under -role.
// The d_j fixtures use their variables again in a plain path, so a missing
// signal shows (#2220 rescan 48).
func TestSecretPathsRescan47(t *testing.T) {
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
		"d_dom_arg": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target corp/admin:ZZS_d@10.0.0.5 whoami\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"d_dom_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      command: \"psexec.py corp/admin:ZZS_d@10.0.0.5 whoami\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"d_dom_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"psexec.py corp/admin:ZZS_d@10.0.0.5 whoami\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"d_dom_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"psexec.py corp/admin:ZZS_d@10.0.0.5 whoami\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"d_dom_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n    tgt: \"corp/admin:ZZS_d@10.0.0.5 whoami\"\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target {{ tgt }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"d_domb_arg": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target corp\\\\\\\\admin:ZZS_d@10.0.0.5 whoami\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"d_domb_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      command: \"psexec.py corp\\\\\\\\admin:ZZS_d@10.0.0.5 whoami\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"d_domb_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"psexec.py corp\\\\\\\\admin:ZZS_d@10.0.0.5 whoami\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"d_domb_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"psexec.py corp\\\\\\\\admin:ZZS_d@10.0.0.5 whoami\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"d_domb_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n    tgt: \"corp\\\\\\\\admin:ZZS_d@10.0.0.5 whoami\"\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target {{ tgt }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"d_jhost2_arg": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target -s admin:ZZS_d@{{inventory_hostname}}/x\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ dbp }}\", state: directory}\n    - name: ctl3\n      file: {path: \"/srv/{{ who }}\", state: directory}\n",
		},
		"d_jhost2_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      command: \"curl -s admin:ZZS_d@{{inventory_hostname}}/x\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ dbp }}\", state: directory}\n    - name: ctl3\n      file: {path: \"/srv/{{ who }}\", state: directory}\n",
		},
		"d_jhost2_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"curl -s admin:ZZS_d@{{inventory_hostname}}/x\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ dbp }}\", state: directory}\n    - name: ctl3\n      file: {path: \"/srv/{{ who }}\", state: directory}\n",
		},
		"d_jhost2_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"curl -s admin:ZZS_d@{{inventory_hostname}}/x\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ dbp }}\", state: directory}\n    - name: ctl3\n      file: {path: \"/srv/{{ who }}\", state: directory}\n",
		},
		"d_jhost2_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n    tgt: \"-s admin:ZZS_d@{{inventory_hostname}}/x\"\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target {{ tgt }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ dbp }}\", state: directory}\n    - name: ctl3\n      file: {path: \"/srv/{{ who }}\", state: directory}\n",
		},
		"d_jhost_arg": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target admin:ZZS_d@{{ inventory_hostname }}:9200/_cat\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ dbp }}\", state: directory}\n    - name: ctl3\n      file: {path: \"/srv/{{ who }}\", state: directory}\n",
		},
		"d_jhost_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      command: \"curl admin:ZZS_d@{{ inventory_hostname }}:9200/_cat\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ dbp }}\", state: directory}\n    - name: ctl3\n      file: {path: \"/srv/{{ who }}\", state: directory}\n",
		},
		"d_jhost_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"curl admin:ZZS_d@{{ inventory_hostname }}:9200/_cat\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ dbp }}\", state: directory}\n    - name: ctl3\n      file: {path: \"/srv/{{ who }}\", state: directory}\n",
		},
		"d_jhost_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"curl admin:ZZS_d@{{ inventory_hostname }}:9200/_cat\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ dbp }}\", state: directory}\n    - name: ctl3\n      file: {path: \"/srv/{{ who }}\", state: directory}\n",
		},
		"d_jhost_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n    tgt: \"admin:ZZS_d@{{ inventory_hostname }}:9200/_cat\"\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target {{ tgt }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ dbp }}\", state: directory}\n    - name: ctl3\n      file: {path: \"/srv/{{ who }}\", state: directory}\n",
		},
		"d_jhostpw_arg": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target admin:{{ dbp }}@{{ inventory_hostname }}:9200/\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ dbp }}\", state: directory}\n    - name: ctl3\n      file: {path: \"/srv/{{ who }}\", state: directory}\n",
		},
		"d_jhostpw_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      command: \"curl admin:{{ dbp }}@{{ inventory_hostname }}:9200/\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ dbp }}\", state: directory}\n    - name: ctl3\n      file: {path: \"/srv/{{ who }}\", state: directory}\n",
		},
		"d_jhostpw_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"curl admin:{{ dbp }}@{{ inventory_hostname }}:9200/\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ dbp }}\", state: directory}\n    - name: ctl3\n      file: {path: \"/srv/{{ who }}\", state: directory}\n",
		},
		"d_jhostpw_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"curl admin:{{ dbp }}@{{ inventory_hostname }}:9200/\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ dbp }}\", state: directory}\n    - name: ctl3\n      file: {path: \"/srv/{{ who }}\", state: directory}\n",
		},
		"d_jhostpw_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n    tgt: \"admin:{{ dbp }}@{{ inventory_hostname }}:9200/\"\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target {{ tgt }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n    - name: ctl2\n      file: {path: \"/srv/{{ dbp }}\", state: directory}\n    - name: ctl3\n      file: {path: \"/srv/{{ who }}\", state: directory}\n",
		},
		"d_shhost2_arg": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target admin:ZZS_d@${HOSTNAME}:9200/\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"d_shhost2_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      command: \"curl admin:ZZS_d@${HOSTNAME}:9200/\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"d_shhost2_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"curl admin:ZZS_d@${HOSTNAME}:9200/\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"d_shhost2_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"curl admin:ZZS_d@${HOSTNAME}:9200/\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"d_shhost2_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n    tgt: \"admin:ZZS_d@${HOSTNAME}:9200/\"\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target {{ tgt }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"d_shhost_arg": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target admin:ZZS_d@$HOSTNAME:9200/\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"d_shhost_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      command: \"curl admin:ZZS_d@$HOSTNAME:9200/\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"d_shhost_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"curl admin:ZZS_d@$HOSTNAME:9200/\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"d_shhost_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"curl admin:ZZS_d@$HOSTNAME:9200/\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"d_shhost_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n    tgt: \"admin:ZZS_d@$HOSTNAME:9200/\"\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target {{ tgt }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_U_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: |\n        curl -u $'admin\\U0000003aZZS_e' https://h/\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_U_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      command: \"curl -u $'admin\\\\U0000003aZZS_e' https://h/\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_U_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"curl -u $'admin\\\\U0000003aZZS_e' https://h/\"\n",
		},
		"e_U_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"curl -u $'admin\\\\U0000003aZZS_e' https://h/\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_U_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"curl -u $'admin\\\\U0000003aZZS_e' https://h/\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_U_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n    cmdline: \"curl -u $'admin\\\\U0000003aZZS_e' https://h/\"\n  tasks:\n    - name: t\n      shell: \"{{ cmdline }}\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_bare_atu_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: |\n        lftp $'deploy:ZZS_e\\u0040db1'\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_bare_atu_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      command: \"lftp $'deploy:ZZS_e\\\\u0040db1'\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_bare_atu_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"lftp $'deploy:ZZS_e\\\\u0040db1'\"\n",
		},
		"e_bare_atu_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"lftp $'deploy:ZZS_e\\\\u0040db1'\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_bare_atu_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"lftp $'deploy:ZZS_e\\\\u0040db1'\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_bare_atu_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n    cmdline: \"lftp $'deploy:ZZS_e\\\\u0040db1'\"\n  tasks:\n    - name: t\n      shell: \"{{ cmdline }}\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_bare_cu_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: |\n        lftp $'deploy\\u003aZZS_e@db1'\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_bare_cu_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      command: \"lftp $'deploy\\\\u003aZZS_e@db1'\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_bare_cu_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"lftp $'deploy\\\\u003aZZS_e@db1'\"\n",
		},
		"e_bare_cu_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"lftp $'deploy\\\\u003aZZS_e@db1'\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_bare_cu_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"lftp $'deploy\\\\u003aZZS_e@db1'\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_bare_cu_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n    cmdline: \"lftp $'deploy\\\\u003aZZS_e@db1'\"\n  tasks:\n    - name: t\n      shell: \"{{ cmdline }}\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_flagu_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: |\n        app $'--pass\\u0077ord' ZZS_e\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_flagu_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      command: \"app $'--pass\\\\u0077ord' ZZS_e\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_flagu_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"app $'--pass\\\\u0077ord' ZZS_e\"\n",
		},
		"e_flagu_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"app $'--pass\\\\u0077ord' ZZS_e\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_flagu_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"app $'--pass\\\\u0077ord' ZZS_e\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_flagu_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n    cmdline: \"app $'--pass\\\\u0077ord' ZZS_e\"\n  tasks:\n    - name: t\n      shell: \"{{ cmdline }}\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_pu_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: |\n        mysql $'-\\u0070'ZZS_e db\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_pu_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      command: \"mysql $'-\\\\u0070'ZZS_e db\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_pu_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"mysql $'-\\\\u0070'ZZS_e db\"\n",
		},
		"e_pu_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"mysql $'-\\\\u0070'ZZS_e db\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_pu_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"mysql $'-\\\\u0070'ZZS_e db\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_pu_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n    cmdline: \"mysql $'-\\\\u0070'ZZS_e db\"\n  tasks:\n    - name: t\n      shell: \"{{ cmdline }}\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_sshpu_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: |\n        sshpass $'-\\u0070' ZZS_e ssh h\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_sshpu_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      command: \"sshpass $'-\\\\u0070' ZZS_e ssh h\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_sshpu_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"sshpass $'-\\\\u0070' ZZS_e ssh h\"\n",
		},
		"e_sshpu_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"sshpass $'-\\\\u0070' ZZS_e ssh h\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_sshpu_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"sshpass $'-\\\\u0070' ZZS_e ssh h\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_sshpu_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n    cmdline: \"sshpass $'-\\\\u0070' ZZS_e ssh h\"\n  tasks:\n    - name: t\n      shell: \"{{ cmdline }}\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_url_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: |\n        curl $'https:/\\x2fu:ZZS_e@h/'\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_url_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      command: \"curl $'https:/\\\\x2fu:ZZS_e@h/'\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_url_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"curl $'https:/\\\\x2fu:ZZS_e@h/'\"\n",
		},
		"e_url_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"curl $'https:/\\\\x2fu:ZZS_e@h/'\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_url_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"curl $'https:/\\\\x2fu:ZZS_e@h/'\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_url_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n    cmdline: \"curl $'https:/\\\\x2fu:ZZS_e@h/'\"\n  tasks:\n    - name: t\n      shell: \"{{ cmdline }}\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_urlat_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: |\n        curl $'https://u:ZZS_e\\x40h/'\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_urlat_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      command: \"curl $'https://u:ZZS_e\\\\x40h/'\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_urlat_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"curl $'https://u:ZZS_e\\\\x40h/'\"\n",
		},
		"e_urlat_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"curl $'https://u:ZZS_e\\\\x40h/'\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_urlat_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"curl $'https://u:ZZS_e\\\\x40h/'\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_urlat_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n    cmdline: \"curl $'https://u:ZZS_e\\\\x40h/'\"\n  tasks:\n    - name: t\n      shell: \"{{ cmdline }}\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_urlatu_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: |\n        curl $'https://u:ZZS_e\\u0040h/'\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_urlatu_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      command: \"curl $'https://u:ZZS_e\\\\u0040h/'\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_urlatu_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"curl $'https://u:ZZS_e\\\\u0040h/'\"\n",
		},
		"e_urlatu_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"curl $'https://u:ZZS_e\\\\u0040h/'\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_urlatu_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"curl $'https://u:ZZS_e\\\\u0040h/'\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_urlatu_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n    cmdline: \"curl $'https://u:ZZS_e\\\\u0040h/'\"\n  tasks:\n    - name: t\n      shell: \"{{ cmdline }}\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_urlu_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: |\n        curl $'https:/\\u002fu:ZZS_e@h/'\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_urlu_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      command: \"curl $'https:/\\\\u002fu:ZZS_e@h/'\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_urlu_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"curl $'https:/\\\\u002fu:ZZS_e@h/'\"\n",
		},
		"e_urlu_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"curl $'https:/\\\\u002fu:ZZS_e@h/'\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_urlu_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"curl $'https:/\\\\u002fu:ZZS_e@h/'\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_urlu_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n    cmdline: \"curl $'https:/\\\\u002fu:ZZS_e@h/'\"\n  tasks:\n    - name: t\n      shell: \"{{ cmdline }}\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_uu_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: |\n        curl $'-\\u0075' admin:ZZS_e https://h/\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_uu_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      command: \"curl $'-\\\\u0075' admin:ZZS_e https://h/\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_uu_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"curl $'-\\\\u0075' admin:ZZS_e https://h/\"\n",
		},
		"e_uu_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"curl $'-\\\\u0075' admin:ZZS_e https://h/\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_uu_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"curl $'-\\\\u0075' admin:ZZS_e https://h/\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_uu_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n    cmdline: \"curl $'-\\\\u0075' admin:ZZS_e https://h/\"\n  tasks:\n    - name: t\n      shell: \"{{ cmdline }}\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_ux_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: |\n        curl $'-\\x75' admin:ZZS_e https://h/\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_ux_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      command: \"curl $'-\\\\x75' admin:ZZS_e https://h/\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_ux_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"curl $'-\\\\x75' admin:ZZS_e https://h/\"\n",
		},
		"e_ux_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"curl $'-\\\\x75' admin:ZZS_e https://h/\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_ux_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"curl $'-\\\\x75' admin:ZZS_e https://h/\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_ux_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n    cmdline: \"curl $'-\\\\x75' admin:ZZS_e https://h/\"\n  tasks:\n    - name: t\n      shell: \"{{ cmdline }}\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_xbrace_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: |\n        curl -u $'admin\\x{3a}ZZS_e' https://h/\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_xbrace_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      command: \"curl -u $'admin\\\\x{3a}ZZS_e' https://h/\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_xbrace_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"curl -u $'admin\\\\x{3a}ZZS_e' https://h/\"\n",
		},
		"e_xbrace_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"curl -u $'admin\\\\x{3a}ZZS_e' https://h/\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_xbrace_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n  tasks:\n    - name: t\n      shell: \"curl -u $'admin\\\\x{3a}ZZS_e' https://h/\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"e_xbrace_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbp: ZZS_d\n    dbu: admin\n    who: admin:ZZS_d\n    cmdline: \"curl -u $'admin\\\\x{3a}ZZS_e' https://h/\"\n  tasks:\n    - name: t\n      shell: \"{{ cmdline }}\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"ipt_C": {
			"site.yml": "- import_playbook: \"--password ZZS_c\"\n- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"ipt_S": {
			"site.yml": "- import_playbook: \"deploy:ZZS_b@db1\"\n- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"ipt_T": {
			"site.yml": "- import_playbook: \"ghp_ZZSAAAAbbbbCCCCddddEEEEffff012345\"\n- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"ipt_U": {
			"site.yml": "- import_playbook: \"https://u:ZZS_u@h/\"\n- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"irn_import_role_C": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n  tasks:\n    - import_role: {name: \"--password ZZS_c\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"irn_import_role_S": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n  tasks:\n    - import_role: {name: \"deploy:ZZS_b@db1\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"irn_import_role_T": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n  tasks:\n    - import_role: {name: \"ghp_ZZSAAAAbbbbCCCCddddEEEEffff012345\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"irn_import_role_U": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n  tasks:\n    - import_role: {name: \"https://u:ZZS_u@h/\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"irn_include_role_C": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n  tasks:\n    - include_role: {name: \"--password ZZS_c\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"irn_include_role_S": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n  tasks:\n    - include_role: {name: \"deploy:ZZS_b@db1\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"irn_include_role_T": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n  tasks:\n    - include_role: {name: \"ghp_ZZSAAAAbbbbCCCCddddEEEEffff012345\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"irn_include_role_U": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n  tasks:\n    - include_role: {name: \"https://u:ZZS_u@h/\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"nm_block0": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: \"backup to deploy:ZZS_b@db1\"\n      block:\n        - file: {path: /opt/a, state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"nm_block1": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: \"deploy:ZZS_b@db1\"\n      block:\n        - file: {path: /opt/a, state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"nm_block2": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: \"login admin:ZZS_b@10.0.0.1 now\"\n      block:\n        - file: {path: /opt/a, state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"nm_hand0": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: \"backup to deploy:ZZS_b@db1\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: \"backup to deploy:ZZS_b@db1\"\n      command: /bin/true\n",
		},
		"nm_hand1": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: \"deploy:ZZS_b@db1\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: \"deploy:ZZS_b@db1\"\n      command: /bin/true\n",
		},
		"nm_hand2": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: \"login admin:ZZS_b@10.0.0.1 now\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: \"login admin:ZZS_b@10.0.0.1 now\"\n      command: /bin/true\n",
		},
		"nm_play0": {
			"site.yml": "- name: \"backup to deploy:ZZS_b@db1\"\n  hosts: web\n  gather_facts: false\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/x\", state: directory}\n",
		},
		"nm_play1": {
			"site.yml": "- name: \"deploy:ZZS_b@db1\"\n  hosts: web\n  gather_facts: false\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/x\", state: directory}\n",
		},
		"nm_play2": {
			"site.yml": "- name: \"login admin:ZZS_b@10.0.0.1 now\"\n  hosts: web\n  gather_facts: false\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/x\", state: directory}\n",
		},
		"nm_role0": {
			"roles/r/defaults/main.yml": "x: 1\n",
			"roles/r/handlers/main.yml": "- name: \"backup to deploy:ZZS_b@db1\"\n  command: /bin/true\n",
			"roles/r/tasks/main.yml":    "- name: \"backup to deploy:ZZS_b@db1\"\n  file: {path: /opt/a, state: directory}\n  notify: \"backup to deploy:ZZS_b@db1\"\n- name: \"backup to deploy:ZZS_b@db1 x\"\n  community.general.zzz: {a: b}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"nm_role1": {
			"roles/r/defaults/main.yml": "x: 1\n",
			"roles/r/handlers/main.yml": "- name: \"deploy:ZZS_b@db1\"\n  command: /bin/true\n",
			"roles/r/tasks/main.yml":    "- name: \"deploy:ZZS_b@db1\"\n  file: {path: /opt/a, state: directory}\n  notify: \"deploy:ZZS_b@db1\"\n- name: \"deploy:ZZS_b@db1 x\"\n  community.general.zzz: {a: b}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"nm_role2": {
			"roles/r/defaults/main.yml": "x: 1\n",
			"roles/r/handlers/main.yml": "- name: \"login admin:ZZS_b@10.0.0.1 now\"\n  command: /bin/true\n",
			"roles/r/tasks/main.yml":    "- name: \"login admin:ZZS_b@10.0.0.1 now\"\n  file: {path: /opt/a, state: directory}\n  notify: \"login admin:ZZS_b@10.0.0.1 now\"\n- name: \"login admin:ZZS_b@10.0.0.1 now x\"\n  community.general.zzz: {a: b}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"nm_task0": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: \"backup to deploy:ZZS_b@db1\"\n      file: {path: /opt/a, state: directory}\n    - name: \"backup to deploy:ZZS_b@db1 x\"\n      community.general.zzz: {a: b}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"nm_task1": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: \"deploy:ZZS_b@db1\"\n      file: {path: /opt/a, state: directory}\n    - name: \"deploy:ZZS_b@db1 x\"\n      community.general.zzz: {a: b}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"nm_task2": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: \"login admin:ZZS_b@10.0.0.1 now\"\n      file: {path: /opt/a, state: directory}\n    - name: \"login admin:ZZS_b@10.0.0.1 now x\"\n      community.general.zzz: {a: b}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"p_hosts_C": {
			"site.yml": "- gather_facts: false\n  vars:\n    plainv: plainvalue\n  hosts: \"--password ZZS_c\"\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n    - name: t2\n      command: /bin/true\n      args: {creates: /x}\n    - name: t3\n      community.general.zzz: {a: b}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"p_hosts_S": {
			"site.yml": "- gather_facts: false\n  vars:\n    plainv: plainvalue\n  hosts: \"deploy:ZZS_b@db1\"\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n    - name: t2\n      command: /bin/true\n      args: {creates: /x}\n    - name: t3\n      community.general.zzz: {a: b}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"p_hosts_T": {
			"site.yml": "- gather_facts: false\n  vars:\n    plainv: plainvalue\n  hosts: \"ghp_ZZSAAAAbbbbCCCCddddEEEEffff012345\"\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n    - name: t2\n      command: /bin/true\n      args: {creates: /x}\n    - name: t3\n      community.general.zzz: {a: b}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"p_hosts_U": {
			"site.yml": "- gather_facts: false\n  vars:\n    plainv: plainvalue\n  hosts: \"https://u:ZZS_u@h/\"\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n    - name: t2\n      command: /bin/true\n      args: {creates: /x}\n    - name: t3\n      community.general.zzz: {a: b}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"p_hostsl_C": {
			"site.yml": "- gather_facts: false\n  vars:\n    plainv: plainvalue\n  hosts: [\"--password ZZS_c\", web]\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n    - name: t2\n      command: /bin/true\n      args: {creates: /x}\n    - name: t3\n      community.general.zzz: {a: b}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"p_hostsl_S": {
			"site.yml": "- gather_facts: false\n  vars:\n    plainv: plainvalue\n  hosts: [\"deploy:ZZS_b@db1\", web]\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n    - name: t2\n      command: /bin/true\n      args: {creates: /x}\n    - name: t3\n      community.general.zzz: {a: b}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"p_hostsl_T": {
			"site.yml": "- gather_facts: false\n  vars:\n    plainv: plainvalue\n  hosts: [\"ghp_ZZSAAAAbbbbCCCCddddEEEEffff012345\", web]\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n    - name: t2\n      command: /bin/true\n      args: {creates: /x}\n    - name: t3\n      community.general.zzz: {a: b}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"p_hostsl_U": {
			"site.yml": "- gather_facts: false\n  vars:\n    plainv: plainvalue\n  hosts: [\"https://u:ZZS_u@h/\", web]\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n    - name: t2\n      command: /bin/true\n      args: {creates: /x}\n    - name: t3\n      community.general.zzz: {a: b}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"p_vf_C": {
			"site.yml": "- gather_facts: false\n  vars:\n    plainv: plainvalue\n  hosts: web\n  vars_files: [\"--password ZZS_c\"]\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n    - name: t2\n      command: /bin/true\n      args: {creates: /x}\n    - name: t3\n      community.general.zzz: {a: b}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"p_vf_S": {
			"site.yml": "- gather_facts: false\n  vars:\n    plainv: plainvalue\n  hosts: web\n  vars_files: [\"deploy:ZZS_b@db1\"]\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n    - name: t2\n      command: /bin/true\n      args: {creates: /x}\n    - name: t3\n      community.general.zzz: {a: b}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"p_vf_T": {
			"site.yml": "- gather_facts: false\n  vars:\n    plainv: plainvalue\n  hosts: web\n  vars_files: [\"ghp_ZZSAAAAbbbbCCCCddddEEEEffff012345\"]\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n    - name: t2\n      command: /bin/true\n      args: {creates: /x}\n    - name: t3\n      community.general.zzz: {a: b}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"p_vf_U": {
			"site.yml": "- gather_facts: false\n  vars:\n    plainv: plainvalue\n  hosts: web\n  vars_files: [\"https://u:ZZS_u@h/\"]\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n    - name: t2\n      command: /bin/true\n      args: {creates: /x}\n    - name: t3\n      community.general.zzz: {a: b}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"p_vfj_C": {
			"site.yml": "- gather_facts: false\n  vars:\n    plainv: plainvalue\n  hosts: web\n  vars_files: [\"vars/{{ '--password ZZS_c' }}.yml\"]\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n    - name: t2\n      command: /bin/true\n      args: {creates: /x}\n    - name: t3\n      community.general.zzz: {a: b}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"p_vfj_S": {
			"site.yml": "- gather_facts: false\n  vars:\n    plainv: plainvalue\n  hosts: web\n  vars_files: [\"vars/{{ 'deploy:ZZS_b@db1' }}.yml\"]\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n    - name: t2\n      command: /bin/true\n      args: {creates: /x}\n    - name: t3\n      community.general.zzz: {a: b}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"p_vfj_T": {
			"site.yml": "- gather_facts: false\n  vars:\n    plainv: plainvalue\n  hosts: web\n  vars_files: [\"vars/{{ 'ghp_ZZSAAAAbbbbCCCCddddEEEEffff012345' }}.yml\"]\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n    - name: t2\n      command: /bin/true\n      args: {creates: /x}\n    - name: t3\n      community.general.zzz: {a: b}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"p_vfj_U": {
			"site.yml": "- gather_facts: false\n  vars:\n    plainv: plainvalue\n  hosts: web\n  vars_files: [\"vars/{{ 'https://u:ZZS_u@h/' }}.yml\"]\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n    - name: t2\n      command: /bin/true\n      args: {creates: /x}\n    - name: t3\n      community.general.zzz: {a: b}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"rname2_C": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n  roles:\n    - \"--password ZZS_c\"\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"rname2_S": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n  roles:\n    - \"deploy:ZZS_b@db1\"\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"rname2_T": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n  roles:\n    - \"ghp_ZZSAAAAbbbbCCCCddddEEEEffff012345\"\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"rname2_U": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n  roles:\n    - \"https://u:ZZS_u@h/\"\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"rname_C": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n  roles:\n    - role: \"--password ZZS_c\"\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"rname_S": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n  roles:\n    - role: \"deploy:ZZS_b@db1\"\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"rname_T": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n  roles:\n    - role: \"ghp_ZZSAAAAbbbbCCCCddddEEEEffff012345\"\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"rname_U": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n  roles:\n    - role: \"https://u:ZZS_u@h/\"\n  tasks:\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_imp2_argv": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command:\n        argv: [\"secretsdump.py\", \"corp.local/admin:ZZS_d@dc01\"]\n        creates: /x\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_imp2_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command: \"secretsdump.py corp.local/admin:ZZS_d@dc01\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_imp2_copy": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      copy: {dest: /etc/app.conf, content: \"target=corp.local/admin:ZZS_d@dc01\\n\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_imp2_dt": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      delegate_to: \"corp.local/admin:ZZS_d@dc01\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_imp2_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"secretsdump.py corp.local/admin:ZZS_d@dc01\"\n",
		},
		"x_imp2_line": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target=corp.local/admin:ZZS_d@dc01\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_imp2_role": {
			"roles/r/defaults/main.yml": "dbhost: db1.example\nrtgt: \"corp.local/admin:ZZS_d@dc01\"\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"secretsdump.py corp.local/admin:ZZS_d@dc01\"\n  args: {creates: /x}\n- name: rl\n  lineinfile: {path: /etc/app.conf, line: \"target={{ rtgt }}\"}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"x_imp2_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"secretsdump.py corp.local/admin:ZZS_d@dc01\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_imp2_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"secretsdump.py corp.local/admin:ZZS_d@dc01\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_imp2_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    tgt: \"corp.local/admin:ZZS_d@dc01\"\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target={{ tgt }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_imp2_when": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      when: mode == \"'corp.local/admin:ZZS_d@dc01'\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_imp_argv": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command:\n        argv: [\"wmiexec.py\", \"CORP/admin:ZZS_d@10.0.0.5\", \"hostname\"]\n        creates: /x\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_imp_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command: \"wmiexec.py CORP/admin:ZZS_d@10.0.0.5 hostname\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_imp_copy": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      copy: {dest: /etc/app.conf, content: \"target=CORP/admin:ZZS_d@10.0.0.5\\n\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_imp_dt": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      delegate_to: \"CORP/admin:ZZS_d@10.0.0.5\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_imp_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"wmiexec.py CORP/admin:ZZS_d@10.0.0.5 hostname\"\n",
		},
		"x_imp_line": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target=CORP/admin:ZZS_d@10.0.0.5\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_imp_role": {
			"roles/r/defaults/main.yml": "dbhost: db1.example\nrtgt: \"CORP/admin:ZZS_d@10.0.0.5\"\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"wmiexec.py CORP/admin:ZZS_d@10.0.0.5 hostname\"\n  args: {creates: /x}\n- name: rl\n  lineinfile: {path: /etc/app.conf, line: \"target={{ rtgt }}\"}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"x_imp_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"wmiexec.py CORP/admin:ZZS_d@10.0.0.5 hostname\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_imp_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"wmiexec.py CORP/admin:ZZS_d@10.0.0.5 hostname\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_imp_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    tgt: \"CORP/admin:ZZS_d@10.0.0.5\"\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target={{ tgt }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_imp_when": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      when: mode == \"'CORP/admin:ZZS_d@10.0.0.5'\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jah_argv": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command:\n        argv: [\"curl\", \"-s\", \"admin:ZZS_d@{{\", \"ansible_host\", \"}}:9200/_cat\"]\n        creates: /x\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jah_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command: \"curl -s admin:ZZS_d@{{ ansible_host }}:9200/_cat\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jah_copy": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      copy: {dest: /etc/app.conf, content: \"target=admin:ZZS_d@{{\\n\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jah_dt": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      delegate_to: \"admin:ZZS_d@{{\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jah_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"curl -s admin:ZZS_d@{{ ansible_host }}:9200/_cat\"\n",
		},
		"x_jah_line": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target=admin:ZZS_d@{{\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jah_role": {
			"roles/r/defaults/main.yml": "dbhost: db1.example\nrtgt: \"admin:ZZS_d@{{\"\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"curl -s admin:ZZS_d@{{ ansible_host }}:9200/_cat\"\n  args: {creates: /x}\n- name: rl\n  lineinfile: {path: /etc/app.conf, line: \"target={{ rtgt }}\"}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"x_jah_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"curl -s admin:ZZS_d@{{ ansible_host }}:9200/_cat\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jah_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"curl -s admin:ZZS_d@{{ ansible_host }}:9200/_cat\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jah_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    tgt: \"admin:ZZS_d@{{\"\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target={{ tgt }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jah_when": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      when: mode == \"'admin:ZZS_d@{{'\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jfq_argv": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command:\n        argv: [\"curl\", \"-s\", \"admin:ZZS_d@{{\", \"ansible_fqdn\", \"}}:9200/_cat\"]\n        creates: /x\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jfq_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command: \"curl -s admin:ZZS_d@{{ ansible_fqdn }}:9200/_cat\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jfq_copy": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      copy: {dest: /etc/app.conf, content: \"target=admin:ZZS_d@{{\\n\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jfq_dt": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      delegate_to: \"admin:ZZS_d@{{\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jfq_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"curl -s admin:ZZS_d@{{ ansible_fqdn }}:9200/_cat\"\n",
		},
		"x_jfq_line": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target=admin:ZZS_d@{{\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jfq_role": {
			"roles/r/defaults/main.yml": "dbhost: db1.example\nrtgt: \"admin:ZZS_d@{{\"\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"curl -s admin:ZZS_d@{{ ansible_fqdn }}:9200/_cat\"\n  args: {creates: /x}\n- name: rl\n  lineinfile: {path: /etc/app.conf, line: \"target={{ rtgt }}\"}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"x_jfq_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"curl -s admin:ZZS_d@{{ ansible_fqdn }}:9200/_cat\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jfq_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"curl -s admin:ZZS_d@{{ ansible_fqdn }}:9200/_cat\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jfq_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    tgt: \"admin:ZZS_d@{{\"\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target={{ tgt }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jfq_when": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      when: mode == \"'admin:ZZS_d@{{'\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jhv_argv": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command:\n        argv: [\"curl\", \"-s\", \"admin:ZZS_d@{{\", \"hostvars[groups['db'][0]].ansible_host\", \"}}:9200/_cat\"]\n        creates: /x\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jhv_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command: \"curl -s admin:ZZS_d@{{ hostvars[groups['db'][0]].ansible_host }}:9200/_cat\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jhv_copy": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      copy: {dest: /etc/app.conf, content: \"target=admin:ZZS_d@{{\\n\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jhv_dt": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      delegate_to: \"admin:ZZS_d@{{\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jhv_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"curl -s admin:ZZS_d@{{ hostvars[groups['db'][0]].ansible_host }}:9200/_cat\"\n",
		},
		"x_jhv_line": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target=admin:ZZS_d@{{\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jhv_role": {
			"roles/r/defaults/main.yml": "dbhost: db1.example\nrtgt: \"admin:ZZS_d@{{\"\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"curl -s admin:ZZS_d@{{ hostvars[groups['db'][0]].ansible_host }}:9200/_cat\"\n  args: {creates: /x}\n- name: rl\n  lineinfile: {path: /etc/app.conf, line: \"target={{ rtgt }}\"}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"x_jhv_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"curl -s admin:ZZS_d@{{ hostvars[groups['db'][0]].ansible_host }}:9200/_cat\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jhv_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"curl -s admin:ZZS_d@{{ hostvars[groups['db'][0]].ansible_host }}:9200/_cat\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jhv_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    tgt: \"admin:ZZS_d@{{\"\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target={{ tgt }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jhv_when": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      when: mode == \"'admin:ZZS_d@{{'\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jinv_argv": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command:\n        argv: [\"curl\", \"-s\", \"admin:ZZS_d@{{\", \"inventory_hostname\", \"}}:9200/_cat\"]\n        creates: /x\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jinv_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command: \"curl -s admin:ZZS_d@{{ inventory_hostname }}:9200/_cat\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jinv_copy": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      copy: {dest: /etc/app.conf, content: \"target=admin:ZZS_d@{{\\n\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jinv_dt": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      delegate_to: \"admin:ZZS_d@{{\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jinv_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"curl -s admin:ZZS_d@{{ inventory_hostname }}:9200/_cat\"\n",
		},
		"x_jinv_line": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target=admin:ZZS_d@{{\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jinv_role": {
			"roles/r/defaults/main.yml": "dbhost: db1.example\nrtgt: \"admin:ZZS_d@{{\"\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"curl -s admin:ZZS_d@{{ inventory_hostname }}:9200/_cat\"\n  args: {creates: /x}\n- name: rl\n  lineinfile: {path: /etc/app.conf, line: \"target={{ rtgt }}\"}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"x_jinv_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"curl -s admin:ZZS_d@{{ inventory_hostname }}:9200/_cat\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jinv_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"curl -s admin:ZZS_d@{{ inventory_hostname }}:9200/_cat\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jinv_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    tgt: \"admin:ZZS_d@{{\"\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target={{ tgt }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jinv_when": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      when: mode == \"'admin:ZZS_d@{{'\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jitem_argv": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command:\n        argv: [\"curl\", \"-s\", \"admin:ZZS_d@{{\", \"item\", \"}}:9200/_cat\"]\n        creates: /x\n      loop: [db1, db2]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jitem_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command: \"curl -s admin:ZZS_d@{{ item }}:9200/_cat\"\n      args: {creates: /x}\n      loop: [db1, db2]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jitem_copy": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      copy: {dest: /etc/app.conf, content: \"target=admin:ZZS_d@{{\\n\"}\n      loop: [db1, db2]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jitem_dt": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      delegate_to: \"admin:ZZS_d@{{\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jitem_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"curl -s admin:ZZS_d@{{ item }}:9200/_cat\"\n",
		},
		"x_jitem_line": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target=admin:ZZS_d@{{\"}\n      loop: [db1, db2]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jitem_role": {
			"roles/r/defaults/main.yml": "dbhost: db1.example\nrtgt: \"admin:ZZS_d@{{\"\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"curl -s admin:ZZS_d@{{ item }}:9200/_cat\"\n  args: {creates: /x}\n  loop: [db1, db2]\n- name: rl\n  lineinfile: {path: /etc/app.conf, line: \"target={{ rtgt }}\"}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"x_jitem_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"curl -s admin:ZZS_d@{{ item }}:9200/_cat\"\n      args: {creates: /x}\n      loop: [db1, db2]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jitem_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"curl -s admin:ZZS_d@{{ item }}:9200/_cat\"\n      loop: [db1, db2]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jitem_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    tgt: \"admin:ZZS_d@{{\"\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target={{ tgt }}\"}\n      loop: [db1, db2]\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jitem_when": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      when: mode == \"'admin:ZZS_d@{{'\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jlftp_argv": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command:\n        argv: [\"lftp\", \"-e\", \"\\\"mirror\", \"-R\", \"/srv\", \"/backup;\", \"quit\\\"\", \"backup:ZZS_d@{{\", \"dbhost\", \"}}\"]\n        creates: /x\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jlftp_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command: \"lftp -e \\\"mirror -R /srv /backup; quit\\\" backup:ZZS_d@{{ dbhost }}\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jlftp_copy": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      copy: {dest: /etc/app.conf, content: \"target=backup:ZZS_d@{{\\n\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jlftp_dt": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      delegate_to: \"backup:ZZS_d@{{\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jlftp_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"lftp -e \\\"mirror -R /srv /backup; quit\\\" backup:ZZS_d@{{ dbhost }}\"\n",
		},
		"x_jlftp_line": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target=backup:ZZS_d@{{\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jlftp_role": {
			"roles/r/defaults/main.yml": "dbhost: db1.example\nrtgt: \"backup:ZZS_d@{{\"\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"lftp -e \\\"mirror -R /srv /backup; quit\\\" backup:ZZS_d@{{ dbhost }}\"\n  args: {creates: /x}\n- name: rl\n  lineinfile: {path: /etc/app.conf, line: \"target={{ rtgt }}\"}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"x_jlftp_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"lftp -e \\\"mirror -R /srv /backup; quit\\\" backup:ZZS_d@{{ dbhost }}\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jlftp_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"lftp -e \\\"mirror -R /srv /backup; quit\\\" backup:ZZS_d@{{ dbhost }}\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jlftp_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    tgt: \"backup:ZZS_d@{{\"\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target={{ tgt }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jlftp_when": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      when: mode == \"'backup:ZZS_d@{{'\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jmongo_argv": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command:\n        argv: [\"mongo\", \"admin:ZZS_d@{{\", \"dbhost\", \"}}/admin\", \"--eval\", \"\\\"db.stats()\\\"\"]\n        creates: /x\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jmongo_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command: \"mongo admin:ZZS_d@{{ dbhost }}/admin --eval \\\"db.stats()\\\"\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jmongo_copy": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      copy: {dest: /etc/app.conf, content: \"target=admin:ZZS_d@{{\\n\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jmongo_dt": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      delegate_to: \"admin:ZZS_d@{{\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jmongo_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"mongo admin:ZZS_d@{{ dbhost }}/admin --eval \\\"db.stats()\\\"\"\n",
		},
		"x_jmongo_line": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target=admin:ZZS_d@{{\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jmongo_role": {
			"roles/r/defaults/main.yml": "dbhost: db1.example\nrtgt: \"admin:ZZS_d@{{\"\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"mongo admin:ZZS_d@{{ dbhost }}/admin --eval \\\"db.stats()\\\"\"\n  args: {creates: /x}\n- name: rl\n  lineinfile: {path: /etc/app.conf, line: \"target={{ rtgt }}\"}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"x_jmongo_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"mongo admin:ZZS_d@{{ dbhost }}/admin --eval \\\"db.stats()\\\"\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jmongo_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"mongo admin:ZZS_d@{{ dbhost }}/admin --eval \\\"db.stats()\\\"\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jmongo_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    tgt: \"admin:ZZS_d@{{\"\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target={{ tgt }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jmongo_when": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      when: mode == \"'admin:ZZS_d@{{'\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jv2_argv": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command:\n        argv: [\"curl\", \"-s\", \"admin:ZZS_d@{{dbhost}}:9200/_cat\"]\n        creates: /x\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jv2_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command: \"curl -s admin:ZZS_d@{{dbhost}}:9200/_cat\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jv2_copy": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      copy: {dest: /etc/app.conf, content: \"target=admin:ZZS_d@{{dbhost}}:9200/_cat\\n\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jv2_dt": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      delegate_to: \"admin:ZZS_d@{{dbhost}}:9200/_cat\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jv2_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"curl -s admin:ZZS_d@{{dbhost}}:9200/_cat\"\n",
		},
		"x_jv2_line": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target=admin:ZZS_d@{{dbhost}}:9200/_cat\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jv2_role": {
			"roles/r/defaults/main.yml": "dbhost: db1.example\nrtgt: \"admin:ZZS_d@{{dbhost}}:9200/_cat\"\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"curl -s admin:ZZS_d@{{dbhost}}:9200/_cat\"\n  args: {creates: /x}\n- name: rl\n  lineinfile: {path: /etc/app.conf, line: \"target={{ rtgt }}\"}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"x_jv2_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"curl -s admin:ZZS_d@{{dbhost}}:9200/_cat\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jv2_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"curl -s admin:ZZS_d@{{dbhost}}:9200/_cat\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jv2_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    tgt: \"admin:ZZS_d@{{dbhost}}:9200/_cat\"\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target={{ tgt }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jv2_when": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      when: mode == \"'admin:ZZS_d@{{dbhost}}:9200/_cat'\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jv_argv": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command:\n        argv: [\"curl\", \"-s\", \"admin:ZZS_d@{{\", \"dbhost\", \"}}:9200/_cat\"]\n        creates: /x\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jv_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command: \"curl -s admin:ZZS_d@{{ dbhost }}:9200/_cat\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jv_copy": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      copy: {dest: /etc/app.conf, content: \"target=admin:ZZS_d@{{\\n\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jv_dt": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      delegate_to: \"admin:ZZS_d@{{\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jv_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"curl -s admin:ZZS_d@{{ dbhost }}:9200/_cat\"\n",
		},
		"x_jv_line": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target=admin:ZZS_d@{{\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jv_role": {
			"roles/r/defaults/main.yml": "dbhost: db1.example\nrtgt: \"admin:ZZS_d@{{\"\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"curl -s admin:ZZS_d@{{ dbhost }}:9200/_cat\"\n  args: {creates: /x}\n- name: rl\n  lineinfile: {path: /etc/app.conf, line: \"target={{ rtgt }}\"}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"x_jv_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"curl -s admin:ZZS_d@{{ dbhost }}:9200/_cat\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jv_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"curl -s admin:ZZS_d@{{ dbhost }}:9200/_cat\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jv_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    tgt: \"admin:ZZS_d@{{\"\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target={{ tgt }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_jv_when": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      when: mode == \"'admin:ZZS_d@{{'\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_sh1_argv": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command:\n        argv: [\"curl\", \"-s\", \"admin:ZZS_d@$(hostname\", \"-f):9200/_cat\"]\n        creates: /x\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_sh1_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command: \"curl -s admin:ZZS_d@$(hostname -f):9200/_cat\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_sh1_copy": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      copy: {dest: /etc/app.conf, content: \"target=admin:ZZS_d@$(hostname\\n\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_sh1_dt": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      delegate_to: \"admin:ZZS_d@$(hostname\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_sh1_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"curl -s admin:ZZS_d@$(hostname -f):9200/_cat\"\n",
		},
		"x_sh1_line": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target=admin:ZZS_d@$(hostname\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_sh1_role": {
			"roles/r/defaults/main.yml": "dbhost: db1.example\nrtgt: \"admin:ZZS_d@$(hostname\"\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"curl -s admin:ZZS_d@$(hostname -f):9200/_cat\"\n  args: {creates: /x}\n- name: rl\n  lineinfile: {path: /etc/app.conf, line: \"target={{ rtgt }}\"}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"x_sh1_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"curl -s admin:ZZS_d@$(hostname -f):9200/_cat\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_sh1_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"curl -s admin:ZZS_d@$(hostname -f):9200/_cat\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_sh1_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    tgt: \"admin:ZZS_d@$(hostname\"\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target={{ tgt }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_sh1_when": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      when: mode == \"'admin:ZZS_d@$(hostname'\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_sh2_argv": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command:\n        argv: [\"curl\", \"-s\", \"admin:ZZS_d@${DB_HOST}:9200/_cat\"]\n        creates: /x\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_sh2_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command: \"curl -s admin:ZZS_d@${DB_HOST}:9200/_cat\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_sh2_copy": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      copy: {dest: /etc/app.conf, content: \"target=admin:ZZS_d@${DB_HOST}:9200/_cat\\n\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_sh2_dt": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      delegate_to: \"admin:ZZS_d@${DB_HOST}:9200/_cat\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_sh2_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"curl -s admin:ZZS_d@${DB_HOST}:9200/_cat\"\n",
		},
		"x_sh2_line": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target=admin:ZZS_d@${DB_HOST}:9200/_cat\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_sh2_role": {
			"roles/r/defaults/main.yml": "dbhost: db1.example\nrtgt: \"admin:ZZS_d@${DB_HOST}:9200/_cat\"\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"curl -s admin:ZZS_d@${DB_HOST}:9200/_cat\"\n  args: {creates: /x}\n- name: rl\n  lineinfile: {path: /etc/app.conf, line: \"target={{ rtgt }}\"}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"x_sh2_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"curl -s admin:ZZS_d@${DB_HOST}:9200/_cat\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_sh2_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"curl -s admin:ZZS_d@${DB_HOST}:9200/_cat\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_sh2_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    tgt: \"admin:ZZS_d@${DB_HOST}:9200/_cat\"\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target={{ tgt }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_sh2_when": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      when: mode == \"'admin:ZZS_d@${DB_HOST}:9200/_cat'\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_sh3_argv": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command:\n        argv: [\"curl\", \"-s\", \"admin:ZZS_d@$DB_HOST:9200/_cat\"]\n        creates: /x\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_sh3_cmd": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command: \"curl -s admin:ZZS_d@$DB_HOST:9200/_cat\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_sh3_copy": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      copy: {dest: /etc/app.conf, content: \"target=admin:ZZS_d@$DB_HOST:9200/_cat\\n\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_sh3_dt": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      delegate_to: \"admin:ZZS_d@$DB_HOST:9200/_cat\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_sh3_hand": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: a\n      file: {path: /opt/q, state: directory}\n      notify: hh\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n  handlers:\n    - name: hh\n      shell: \"curl -s admin:ZZS_d@$DB_HOST:9200/_cat\"\n",
		},
		"x_sh3_line": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target=admin:ZZS_d@$DB_HOST:9200/_cat\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_sh3_role": {
			"roles/r/defaults/main.yml": "dbhost: db1.example\nrtgt: \"admin:ZZS_d@$DB_HOST:9200/_cat\"\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"curl -s admin:ZZS_d@$DB_HOST:9200/_cat\"\n  args: {creates: /x}\n- name: rl\n  lineinfile: {path: /etc/app.conf, line: \"target={{ rtgt }}\"}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"x_sh3_sh": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"curl -s admin:ZZS_d@$DB_HOST:9200/_cat\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_sh3_shng": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"curl -s admin:ZZS_d@$DB_HOST:9200/_cat\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_sh3_var": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    tgt: \"admin:ZZS_d@$DB_HOST:9200/_cat\"\n  tasks:\n    - name: t\n      lineinfile: {path: /etc/app.conf, line: \"target={{ tgt }}\"}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"x_sh3_when": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      file: {path: /opt/a, state: directory}\n      when: mode == \"'admin:ZZS_d@$DB_HOST:9200/_cat'\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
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
	for _, v := range []string{"curl admin:x@{{ h }}", "lftp u:x@$DB_HOST", "app u:x@$(hostname)", "psexec.py CORP/admin:x@h", `app $'\u2d\u2dpassword' x`, `app $'\x{2d}\x{2d}password' x`, `app $'\q'`} {
		if textGate([]string{v}) == "" {
			t.Errorf("textGate(%q) = \"\"", v)
		}
	}
	for _, v := range []string{"backup to deploy:x@db1", "ghp_Zq8xK2mN4pR7tV1wY3bC6dF9gH0jL5sA2eU8"} {
		if strings.Contains(redactedText(v), "x@db1") || strings.Contains(redactedText(v), "Zq8x") {
			t.Errorf("redactedText(%q) = %q", v, redactedText(v))
		}
	}
}
