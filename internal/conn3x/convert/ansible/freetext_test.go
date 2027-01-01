// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The structural rule (#2220): a value free text reads is never written,
// and one only structured arguments read still is. A literal flag on a
// later line of a command, one split by a Jinja comment, and a block's
// loop key aren't echoed either (rescan 54).
func TestStructuralRule(t *testing.T) {
	play := func(tasks string) Result {
		t.Helper()
		dir := writeRole(t, map[string]string{"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    opts: ZZSpw\n    port: \"8080\"\n  tasks:\n" + tasks})
		res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Roles: true})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	res := play("    - shell: \"run --name {{ opts }}\"\n    - file: {path: \"/opt/{{ port }}\", state: directory}\n")
	leaks(t, res, "ZZS")
	if !strings.Contains(string(res.HCL), `"/opt/8080"`) {
		t.Errorf("a structured value was withheld:\n%s", res.HCL)
	}
	for name, tasks := range map[string]string{
		"expect on two lines": "    - expect:\n        command: |\n          mysql --host=db\n          -u root -p ZZSlit app\n        responses: {x: y}\n",
		"a comment in a flag": "    - shell: \"mysql -u root -{# #}p ZZSlit app\"\n",
		"a block's dict loop": "    - delegate_to: other\n      block:\n        - shell: lftp {{ item.key }}{{ item.value }}h\n          with_dict: {\"admin:ZZSlit\": \"@\"}\n",
		"a loop's items":      "    - shell: \"echo {{ item }}\"\n      loop: [ZZSlit]\n",
	} {
		t.Run(name, func(t *testing.T) { leaks(t, play(tasks), "ZZS") })
	}
}

// Rescan 55: each class of free text the rule missed. A play sets cred,
// whose value no output may hold, and each case reads it a way the
// rule didn't see: a lookup's argument, a URL-shaped structured
// argument, a play or role entry keyword, a bare condition, a call in a
// condition, a rendered file, a connection var, a literal in a loop's
// Jinja.
func TestStructuralRuleRescan55(t *testing.T) {
	const head = "- hosts: web\n  gather_facts: false\n  vars:\n    cred: ZZSpw\n"
	for name, tc := range map[string]struct{ play, tasks string }{
		"F-V1 lookup in a loop":       {tasks: "    - file: {path: /srv, state: directory}\n      loop: \"{{ lookup('pipe', 'lftp ' ~ cred ~ '@h').split() }}\"\n"},
		"F-V1 lookup in a var":        {tasks: "    - file: {path: \"/srv/{{ x }}\", state: directory}\n      vars:\n        x: \"{{ lookup('url', 'https://' ~ cred ~ '@h') }}\"\n"},
		"F-V1 lookup in an argument":  {tasks: "    - file: {path: \"/srv/{{ lookup('file', cred) }}\", state: directory}\n"},
		"F-V1 lookup in a name":       {tasks: "    - name: \"{{ lookup('pipe', 'echo ' ~ cred) }}\"\n      file: {path: /srv, state: directory}\n"},
		"F-V1 expandvars":             {tasks: "    - file: {path: \"{{ cred | expandvars }}\", state: directory}\n"},
		"F-A1 package URL":            {tasks: "    - package: {name: \"https://admin:{{ cred }}@h/x.rpm\"}\n"},
		"F-A1 package split URL":      {tasks: "    - dnf: {name: \"{{ scheme }}{{ cred }}@h/x.rpm\"}\n      vars: {scheme: \"https://admin:\"}\n"},
		"F-A1 rsync":                  {tasks: "    - synchronize: {src: /x, dest: \"admin@{{ cred }}:/y\"}\n"},
		"F-A1 libpq":                  {tasks: "    - postgresql_db: {name: app, db: \"postgresql://u:{{ cred }}@h/d\"}\n"},
		"F-A1 path with a colon":      {tasks: "    - file: {path: \"/x/{{ cred }}:y\", state: directory}\n"},
		"F-E1 play environment":       {play: "  environment: {FTP: \"{{ cred }}\"}\n", tasks: "    - file: {path: \"/srv/{{ cred }}\", state: directory}\n"},
		"F-E1 role entry environment": {play: "  roles:\n    - role: r\n      environment: {FTP: \"{{ cred }}\"}\n", tasks: "    - file: {path: \"/srv/{{ cred }}\", state: directory}\n"},
		"F-W1 bare when":              {tasks: "    - file: {path: \"/srv/{{ cred }}\", state: directory}\n      when: lookup('pipe', 'lftp ' ~ cred ~ '@h')\n"},
		"F-W2 call in a when":         {tasks: "    - file: {path: \"/srv/{{ cred }}\", state: directory}\n      when: (lookup)('items', cred)\n"},
		"F-W2 method call":            {tasks: "    - file: {path: \"/srv/{{ cred }}\", state: directory}\n      when: cred.startswith('x')\n"},
		"F-T1 k8s template":           {tasks: "    - kubernetes.core.k8s: {template: missing.j2}\n    - file: {path: \"/srv/{{ cred }}\", state: directory}\n"},
		"F-T1 ios_config src":         {tasks: "    - cisco.ios.ios_config: {src: missing.j2}\n    - file: {path: \"/srv/{{ cred }}\", state: directory}\n"},
		"F-K1 become_flags":           {tasks: "    - file: {path: \"/srv/{{ cred }}\", state: directory}\n      become_flags: \"-p {{ cred }}\"\n"},
		"F-K1 ssh args":               {play: "  roles:\n    - role: r\n      vars: {ansible_ssh_common_args: \"-o {{ cred }}\"}\n", tasks: "    - file: {path: \"/srv/{{ cred }}\", state: directory}\n"},
		"F-K1 user with an at":        {tasks: "    - file: {path: \"/srv/{{ cred }}\", state: directory}\n      vars: {ansible_user: \"admin@{{ cred }}\"}\n"},
		"an ansible_ var":             {tasks: "    - shell: \"lftp {{ ansible_mine }}@h\"\n      vars: {ansible_mine: \"{{ cred }}\"}\n    - file: {path: \"/srv/{{ cred }}\", state: directory}\n"},
		"ansible_loop's items":        {tasks: "    - shell: \"lftp {{ ansible_loop.allitems[0] }}@h\"\n      loop: [ZZSlit]\n      loop_control: {extended: true}\n"},
		"F-A1 URL loop item":          {tasks: "    - yum: {name: \"{{ item }}\"}\n      loop: [\"https://{{ cred }}{{ at }}h/x.rpm\"]\n      vars: {at: \"@\"}\n    - file: {path: \"/srv/{{ cred }}\", state: directory}\n"},
		"F-L1 literal in loop Jinja":  {tasks: "    - shell: \"lftp {{ item }}@h\"\n      loop: \"{{ creds | default(['admin:ZZSlit']) }}\"\n"},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{"site.yml": head + tc.play + "  tasks:\n" + tc.tasks}
			if strings.Contains(tc.play, "role: r") {
				files["roles/r/tasks/main.yml"] = "- file: {path: /srv/r, state: directory}\n"
			}
			dir := writeRole(t, files)
			res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Roles: true})
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
		})
	}
	// A loop's items read through ansible_loop are a loop's items.
	rres, err := ConvertRole(writeRole(t, map[string]string{
		"defaults/main.yml": "cred: \"admin:ZZSlit\"\n",
		"tasks/main.yml":    "- shell: \"lftp {{ ansible_loop.allitems[0] }}@h\"\n  loop: [\"admin:ZZSlit\"]\n  loop_control: {extended: true}\n",
	}))
	if err != nil {
		t.Fatal(err)
	}
	leaks(t, rres, "ZZS")
	// A plain condition, a path and a name aren't withheld: the echo
	// keeps the value.
	dir := writeRole(t, map[string]string{"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    d: data\n  tasks:\n    - file: {path: \"/srv/{{ d }}\", state: directory}\n      when: d is defined and (d | length > 0) and ansible_facts['os_family'] in ['Debian']\n"})
	res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Roles: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.HCL), `/srv/data`) && !strings.Contains(string(res.HCL), `/srv/{{ d }}`) {
		t.Errorf("a structured value under a plain condition was withheld:\n%s", res.HCL)
	}
}

// A value a structured argument reads has to keep the argument's shape
// too, through every name it reads, wherever it's bound; ordinary
// values, and the few exact forms some arguments take, still convert.
func TestStructuredValueShape(t *testing.T) {
	conv := func(vars, tasks string) Result {
		t.Helper()
		dir := writeRole(t, map[string]string{"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n" + vars + "  tasks:\n" + tasks})
		res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Roles: true})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	for name, tc := range map[string]struct{ vars, tasks string }{
		"owner":           {"    cred: \"admin:ZZSpw\"\n", "    - file: {path: /srv/x, owner: \"{{ cred }}\"}\n"},
		"through a var":   {"    cred: \"admin:ZZSpw\"\n    o: \"{{ cred }}\"\n", "    - user: {name: \"{{ o }}\"}\n"},
		"set_fact":        {"    cred: \"admin:ZZSpw\"\n", "    - set_fact: {o: \"{{ cred }}\"}\n    - service: {name: \"{{ o }}\", state: started}\n"},
		"task vars":       {"", "    - file: {path: /srv/x, mode: \"{{ m }}\"}\n      vars: {m: \"a@ZZSpw\"}\n"},
		"a default()":     {"", "    - file: {path: /srv/x, group: \"{{ g | default('admin:ZZSpw') }}\"}\n"},
		"path with colon": {"    d: \"admin:ZZSpw\"\n", "    - file: {path: \"/srv/{{ d }}\", state: directory}\n"},
		"timezone colon":  {"    z: \"a:ZZSpw\"\n", "    - timezone: {name: \"{{ z }}\"}\n"},
	} {
		t.Run(name, func(t *testing.T) { leaks(t, conv(tc.vars, tc.tasks), "ZZS") })
	}
	res := conv("    o: www-data\n    m: \"u=rwx,g-w\"\n    z: America/Denver\n    u: getty@tty1\n    c: \"*/5\"\n    p: 8080/tcp\n    n: 10.0.0.0/8\n    d: srv/data\n",
		"    - file: {path: \"/{{ d }}\", owner: \"{{ o }}\", state: directory}\n    - file: {path: /srv/y, mode: \"{{ m }}\", state: directory}\n"+
			"    - timezone: {name: \"{{ z }}\"}\n    - service: {name: \"{{ u }}\", state: started}\n"+
			"    - cron: {name: backup, minute: \"{{ c }}\", job: /bin/true}\n    - firewalld: {port: \"{{ p }}\", state: enabled, permanent: true, immediate: true}\n"+
			"    - iptables: {chain: INPUT, source: \"{{ n }}\", jump: ACCEPT}\n")
	for _, v := range []string{"www-data", "America/Denver", "getty@tty1", "*/5", "8080/tcp", "10.0.0.0/8", "/srv/data"} {
		if !strings.Contains(string(res.HCL), v) {
			t.Errorf("%s was withheld:\n%s", v, res.HCL)
		}
	}
	for _, i := range res.Review {
		if strings.Contains(i.Reason, "withholds") {
			t.Errorf("an ordinary value was withheld: %+v", i)
		}
	}
}

// Rescan 56: an argument on the structured list counts as structured only
// if its Jinja is plain references and every name it reads, through its
// loop too, resolves to values in its shape; anything else is free text,
// every name it reads withheld.
func TestStructuredOnlyWhenResolved(t *testing.T) {
	const head = "- hosts: web\n  gather_facts: false\n  vars:\n    p: ZZSpw\n"
	for name, tc := range map[string]struct {
		vars, play, tasks string
		files             map[string]string
	}{
		"F-S1 concat":            {vars: "    base: \"https://admin:\"\n    tail: \"@repo/x.rpm\"\n", tasks: "    - yum: {name: \"{{ base ~ p ~ tail }}\"}\n"},
		"F-S1 spans":             {vars: "    base: \"https://admin:\"\n", tasks: "    - yum: {name: \"{{ base }}-{{ p }}\"}\n"},
		"F-S1 user name":         {vars: "    pre: \"lftp \"\n", tasks: "    - user: {name: \"{{ pre }}{{ p | lower }}\"}\n"},
		"F-L2 loop var":          {vars: "    at: \"@\"\n    repos: [\"https://admin:{{ p }}{{ at }}h/x.rpm\"]\n", tasks: "    - yum: {name: \"{{ item }}\"}\n      loop: \"{{ repos }}\"\n"},
		"F-L2 item field":        {vars: "    repos: [{url: \"https://admin:{{ p }}@h/x.rpm\"}]\n", tasks: "    - yum: {name: \"{{ item.url }}\"}\n      loop: \"{{ repos }}\"\n"},
		"F-L2 literal item":      {vars: "    u: \"admin:{{ p }}\"\n", tasks: "    - yum: {name: \"{{ item }}\"}\n      loop: [\"{{ u }}\"]\n"},
		"F-L2 with_items lookup": {tasks: "    - file: {path: \"/srv/{{ item }}/{{ p }}\", state: directory}\n      with_lines: \"echo admin:x\"\n"},
		"F-L2 set_fact item":     {tasks: "    - set_fact: {pkg: \"{{ item }}\"}\n      loop: [\"lftp {{ p }} h\"]\n    - user: {name: \"{{ pkg }}\"}\n"},
		"F-B1 role entry vars":   {play: "  roles:\n    - role: q\n      vars: {pkg: \"lftp {{ p }} h\"}\n", files: map[string]string{"roles/q/tasks/main.yml": "- user: {name: \"{{ pkg }}\"}\n"}},
		"F-K2 set_fact conn":     {tasks: "    - set_fact: {ansible_ssh_common_args: \"lftp {{ p }} h\"}\n"},
		"F-K2 add_host":          {tasks: "    - add_host: name=h ansible_ssh_extra_args=\"-o {{ p }}\"\n"},
		"F-K3 ansible_user":      {vars: "    u: \"admin:{{ p }}\"\n", tasks: "    - file: {path: /srv/x, state: directory}\n      vars: {ansible_user: \"{{ u }}\"}\n"},
		"F-K3 remote_user":       {tasks: "    - file: {path: /srv/x, state: directory}\n      remote_user: \"lftp {{ p }} h\"\n"},
		"F-T2 sonic_config":      {tasks: "    - dellemc.enterprise_sonic.sonic_config: {src: a.j2}\n", files: map[string]string{"templates/a.j2": "username lftp {{ p }} h\n"}},
		"F-T2 net_put":           {tasks: "    - ansible.netcommon.net_put: {src: a.j2, mode: text}\n", files: map[string]string{"templates/a.j2": "username lftp {{ p }} h\n"}},
		"F-J1 format":            {tasks: "    - file: {path: /srv/x, owner: \"{{ 'a%sb' | format(p) }}\"}\n"},
		"F-J1 join":              {vars: "    q: [a, b]\n", tasks: "    - file: {path: /srv/x, owner: \"{{ [q, p] | join }}\"}\n"},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{"site.yml": head + tc.vars + tc.play + "  tasks:\n" + firstOf(tc.tasks, "    - file: {path: /srv/y, state: directory}\n")}
			for k, v := range tc.files {
				files[k] = v
			}
			dir := writeRole(t, files)
			res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Roles: true})
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
		})
	}
	// Plain references to values in their shape still convert, a loop
	// over a list of maps by the fields it reads included.
	dir := writeRole(t, map[string]string{"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    d: data\n  tasks:\n" +
		"    - file: {path: \"/srv/{{ d | lower }}\", state: directory}\n    - user: {name: \"{{ item.name }}\", shell: \"{{ item.shell }}\"}\n      loop: [{name: alice, shell: /bin/bash}]\n"})
	res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Roles: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"/srv/data", "alice", "/bin/bash"} {
		if !strings.Contains(string(res.HCL), v) {
			t.Errorf("%s was withheld:\n%s", v, res.HCL)
		}
	}
}

// Rescan 57: a loop var's field, a loop var in a default, a run-time
// binder behind a safe binding, an include's apply, add_host's names, a
// list where one string goes, and any space or control character, each
// in neutral text the older gates don't catch.
func TestStructuredRescan57(t *testing.T) {
	const head = "- hosts: web\n  gather_facts: false\n  vars:\n    p: ZZSpw\n"
	for name, tc := range map[string]struct {
		vars, tasks string
		files       map[string]string
	}{
		"F-L3 field":           {vars: "    u: \"lftp {{ p }} h\"\n    repos: [{n: \"{{ u }}\"}]\n", tasks: "    - user: {name: \"{{ item.n }}\"}\n      loop: \"{{ repos }}\"\n"},
		"F-L3 subscript":       {vars: "    repos: [{n: \"lftp {{ p }} h\"}]\n", tasks: "    - user: {name: \"{{ item['n'] }}\"}\n      loop: \"{{ repos }}\"\n"},
		"F-L3 through a name":  {vars: "    y: [\"lftp {{ p }} h\"]\n", tasks: "    - set_fact: {x: \"{{ y }}\"}\n    - user: {name: \"{{ item }}\"}\n      loop: \"{{ x }}\"\n"},
		"F-L3 two bindings":    {vars: "    x: [safe]\n    y: [\"lftp {{ p }} h\"]\n", tasks: "    - set_fact: {x: \"{{ y }}\"}\n    - user: {name: \"{{ item }}\"}\n      loop: \"{{ x }}\"\n"},
		"F-L3 nested list":     {vars: "    repos:\n      - - {n: \"lftp {{ p }} h\"}\n      - {n: bob}\n", tasks: "    - user: {name: \"{{ item.n }}\"}\n      loop: \"{{ repos }}\"\n"},
		"F-L3 index":           {vars: "    uss:\n      - [\"lftp {{ p }} h\"]\n", tasks: "    - user: {name: \"{{ item.0 }}\"}\n      loop: \"{{ uss }}\"\n"},
		"F-L3 jinja item":      {vars: "    om: {n: \"lftp {{ p }} h\"}\n    repos: [\"{{ om }}\"]\n", tasks: "    - user: {name: \"{{ item.n }}\"}\n      loop: \"{{ repos }}\"\n"},
		"F-D1 outer item":      {vars: "    us: [\"lftp {{ p }} h\"]\n    item: bob\n", tasks: "    - include_tasks: t.yml\n      loop: \"{{ us }}\"\n", files: map[string]string{"t.yml": "- user: {name: \"{{ item }}\"}\n  loop: [a]\n  loop_control: {loop_var: x}\n"}},
		"F-L3 dict value":      {vars: "    d: {k: \"lftp {{ p }} h\"}\n", tasks: "    - user: {name: \"{{ item.value }}\"}\n      with_dict: \"{{ d }}\"\n"},
		"F-B2 default(item)":   {vars: "    e: \"\"\n    us: [\"lftp {{ p }} h\"]\n", tasks: "    - user: {name: \"{{ e | default(item, true) }}\"}\n      loop: \"{{ us }}\"\n"},
		"F-B2 default(field)":  {vars: "    e: \"\"\n", tasks: "    - user: {name: \"{{ e | default(item.n, true) }}\"}\n      loop: [{n: \"lftp {{ p }} h\"}]\n"},
		"F-D1 include loop":    {vars: "    pkg: safe\n", tasks: "    - include_tasks: t.yml\n      loop: [\"lftp {{ p }} h\"]\n      loop_control: {loop_var: pkg}\n", files: map[string]string{"t.yml": "- user: {name: \"{{ pkg }}\"}\n"}},
		"F-D1 item var":        {vars: "    item: safe\n", tasks: "    - set_fact: {x: \"{{ item }}\"}\n      loop: [\"lftp {{ p }} h\"]\n    - user: {name: \"{{ x }}\"}\n"},
		"F-D1 include_vars":    {vars: "    x: safe\n", tasks: "    - include_vars: {file: v.yml, name: x}\n    - user: {name: \"{{ x.k }}\"}\n", files: map[string]string{"v.yml": "k: \"lftp {{ p }} h\"\n"}},
		"F-A2 apply vars":      {tasks: "    - include_tasks:\n        file: t.yml\n        apply: {vars: {ansible_ssh_common_args: \"lftp {{ p }} h\"}}\n", files: map[string]string{"t.yml": "- file: {path: /srv/x, state: directory}\n"}},
		"F-A2 apply become":    {tasks: "    - include_tasks:\n        file: t.yml\n        apply: {become_exe: \"lftp {{ p }} h\"}\n", files: map[string]string{"t.yml": "- file: {path: /srv/x, state: directory}\n"}},
		"F-H1 add_host":        {tasks: "    - add_host: {name: \"lftp {{ p }} h\"}\n    - command: \"echo {{ inventory_hostname }}\"\n"},
		"F-H1 add_host groups": {tasks: "    - add_host: {name: h, groups: \"lftp {{ p }} h\"}\n    - command: \"echo {{ group_names }}\"\n"},
		"LOW list":             {vars: "    q: [a, \"{{ p }}\"]\n", tasks: "    - file: {path: /srv/x, owner: \"{{ q }}\"}\n"},
		"LOW nbsp":             {vars: "    o: \"a\u00a0{{ p }}\"\n", tasks: "    - file: {path: /srv/x, owner: \"{{ o }}\"}\n"},
		"LOW cr":               {vars: "    o: \"a\\r{{ p }}\"\n", tasks: "    - file: {path: /srv/x, owner: \"{{ o }}\"}\n"},
	} {
		t.Run(name, func(t *testing.T) {
			// p is written only if nothing withholds it: a path reads it.
			use := "    - file: {path: \"/srv/{{ p }}\", state: directory}\n"
			files := map[string]string{"site.yml": head + tc.vars + "  tasks:\n" + tc.tasks + use}
			for k, v := range tc.files {
				files[k] = v
			}
			dir := writeRole(t, files)
			res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Roles: true})
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
		})
	}
}

// Rescan 58: a field no binding has is the root's, read whole; a list or
// a map reaches a string argument through any name a span reads, a
// with_dict item or ansible_loop; a name past ASCII could be any name.
func TestStructuredRescan58(t *testing.T) {
	const head = "- hosts: web\n  gather_facts: false\n  vars:\n    p: ZZSpw\n"
	for name, tc := range map[string]struct {
		vars, play, tasks string
		files             map[string]string
	}{
		"F-M1 dotted index":     {vars: "    x: [{cred: a}, {cred: \"lftp {{ p }} h\"}]\n", tasks: "    - user: {name: \"{{ x.1.cred }}\"}\n"},
		"F-M1 int-ish key":      {vars: "    x: {\"01\": \"lftp {{ p }} h\"}\n", tasks: "    - user: {name: \"{{ x.1 }}\"}\n"},
		"F-M1 item lacks field": {tasks: "    - user: {name: \"{{ item.n }}\"}\n      loop: [{n: a}, {m: \"lftp {{ p }} h\"}]\n"},
		"F-M1 subscript alias":  {vars: "    z: [{f: \"lftp {{ p }} h\"}]\n    y: \"{{ z[0] }}\"\n", tasks: "    - user: {name: \"{{ y.f }}\"}\n"},
		"F-M1 dotted default":   {vars: "    z: {f: \"lftp {{ p }} h\"}\n    y: \"{{ w | default(z.f) }}\"\n", tasks: "    - user: {name: \"{{ y.g }}\"}\n"},
		"F-C1 with_items map":   {vars: "    m: {cred: \"lftp {{ p }} h\"}\n", tasks: "    - user: {name: \"{{ item }}\"}\n      with_items: \"{{ m }}\"\n"},
		"F-C1 with_dict whole":  {vars: "    d: {k: \"lftp {{ p }} h\"}\n", tasks: "    - user: {name: \"{{ item }}\"}\n      with_dict: \"{{ d }}\"\n"},
		"F-C1 ansible_loop":     {tasks: "    - user: {name: \"{{ ansible_loop.allitems }}\"}\n      loop: [\"lftp {{ p }} h\"]\n      loop_control: {extended: true}\n"},
		"F-C1 non-lone alias":   {vars: "    z: [lftp, \"{{ p }}\"]\n    y: \"{{ z | default('a') }}\"\n", tasks: "    - file: {path: /srv/x, owner: \"{{ y }}\"}\n"},
		"F-C1 field alias":      {vars: "    z: {f: [lftp, \"{{ p }}\"]}\n    y: \"{{ z.f }}\"\n", tasks: "    - file: {path: /srv/x, owner: \"{{ y }}\"}\n"},
		"F-U1 non-ASCII name":   {play: "  vars_files: [v.yml]\n", tasks: "    - user: {name: \"{{ é1 }}\"}\n", files: map[string]string{"v.yml": "é1: \"lftp {{ p }} h\"\n"}},
		"F-U1 in free text":     {play: "  vars_files: [v.yml]\n", tasks: "    - shell: \"lftp {{ ｐ }} h\"\n", files: map[string]string{"v.yml": "ｐ: \"{{ p }}\"\n"}},
	} {
		t.Run(name, func(t *testing.T) {
			use := "    - file: {path: \"/srv/{{ p }}\", state: directory}\n"
			files := map[string]string{"site.yml": head + tc.vars + tc.play + "  tasks:\n" + tc.tasks + use}
			for k, v := range tc.files {
				files[k] = v
			}
			dir := writeRole(t, files)
			res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Roles: true})
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
		})
	}
}

// Rescan 58's DoS: a name standing for four others at each of 18 levels,
// and 20,000 names each standing for the last, convert in bounded time.
func TestResolveBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString("- hosts: web\n  gather_facts: false\n  vars:\n    v0: a\n")
	for i := 1; i <= 18; i++ {
		fmt.Fprintf(&b, "    v%d: \"{{ v%d | default(v%d) }}\"\n", i, i-1, i-1)
	}
	for i := 0; i < 20000; i++ {
		fmt.Fprintf(&b, "    c%d: \"{{ c%d }}\"\n", i+1, i)
	}
	b.WriteString("    c0: [a]\n  tasks:\n    - user: {name: \"{{ v18.f }}\"}\n    - file: {path: /srv/x, owner: \"{{ c20000 }}\"}\n")
	dir := writeRole(t, map[string]string{"site.yml": b.String()})
	start := time.Now()
	if _, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{}); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); !slowInstrumented() && d > 30*time.Second {
		t.Errorf("took %s", d)
	}
}

// Rescan 59: a list reaches a structured argument only whole, as plain
// values, as the argument's one name, where it takes a list; a name past
// ASCII anywhere in a span could be any name.
func TestStructuredRescan59(t *testing.T) {
	const head = "- hosts: web\n  gather_facts: false\n  vars:\n    p: ZZSpw\n"
	for name, tc := range map[string]struct {
		vars, play, tasks string
		files             map[string]string
	}{
		"F-M2 digit key":       {vars: "    y: [{cred: \"lftp {{ p }} h\", 0: bob}]\n", tasks: "    - user: {name: \"{{ y.0 }}\"}\n"},
		"F-M2 index field":     {vars: "    y: [{a: bob}, {cred: \"lftp {{ p }} h\", 0: bob}]\n", tasks: "    - user: {name: \"{{ y.1.cred }}\"}\n"},
		"F-M2 through alias":   {vars: "    y: [{cred: \"lftp {{ p }} h\", 0: bob}]\n    x: \"{{ y }}\"\n", tasks: "    - user: {name: \"{{ x.0 }}\"}\n"},
		"F-M2 package":         {vars: "    y: [{cred: \"lftp {{ p }} h\", 0: bob}]\n", tasks: "    - package: {name: \"{{ y.0 }}\"}\n"},
		"F-C2 text and list":   {vars: "    us: [lftp, \"{{ p }}\", h]\n    x: \"pre{{ us }}\"\n", tasks: "    - user: {name: \"{{ x }}\"}\n"},
		"F-C2 list then text":  {vars: "    us: [lftp, \"{{ p }}\", h]\n    x: \"{{ us }}x\"\n", tasks: "    - file: {path: \"/srv/{{ x }}\", state: directory}\n"},
		"F-C3 [] key":          {vars: "    m: {\"[]\": bob, a: lftp, b: \"{{ p }}\"}\n", tasks: "    - user: {name: \"{{ item }}\"}\n      with_items: \"{{ m }}\"\n"},
		"F-C4 nested list":     {vars: "    x: [[lftp, \"{{ p }}\", h]]\n", tasks: "    - package: {name: \"{{ x }}\"}\n"},
		"F-C4 list of maps":    {vars: "    x: [{a: lftp, b: \"{{ p }}\"}]\n", tasks: "    - package: {name: \"{{ x }}\"}\n"},
		"F-C4 literal nested":  {tasks: "    - package:\n        name: [[lftp, \"{{ p }}\", h]]\n"},
		"F-C4 list of a list":  {vars: "    us: [lftp, \"{{ p }}\", h]\n    x: [\"{{ us }}\"]\n", tasks: "    - package: {name: \"{{ x }}\"}\n"},
		"F-C4 list in text":    {vars: "    x: [lftp, \"{{ p }}\", h]\n", tasks: "    - package: {name: \"a{{ x }}\"}\n"},
		"F-C4 field in text":   {vars: "    y: {f: [lftp, \"{{ p }}\", h]}\n", tasks: "    - package: {name: \"pre{{ y.f }}\"}\n"},
		"F-C4 item in text":    {vars: "    uss: [[lftp, \"{{ p }}\", h]]\n", tasks: "    - package: {name: \"pre{{ item }}\"}\n      loop: \"{{ uss }}\"\n"},
		"F-C4 literal in text": {tasks: "    - package: {name: \"pre{{ item }}\"}\n      loop: [[lftp, \"{{ p }}\", h]]\n"},
		"F-C4 dict whole list": {vars: "    d: {lftp: \"{{ p }}\"}\n", tasks: "    - package: {name: \"{{ item }}\"}\n      with_dict: \"{{ d }}\"\n"},
		"F-C4 ansible_loop":    {tasks: "    - package: {name: \"{{ ansible_loop.allitems }}\"}\n      loop: [\"lftp {{ p }} h\"]\n      loop_control: {extended: true}\n"},
		"F-U2 vars subscript":  {play: "  vars_files: [v.yml]\n", tasks: "    - user: {name: \"{{ vars['é1'] }}\"}\n", files: map[string]string{"v.yml": "é1: \"lftp {{ p }} h\"\n"}},
		"F-U2 lookup in shell": {play: "  vars_files: [v.yml]\n", tasks: "    - shell: \"lftp {{ lookup('vars', 'é1') }} h\"\n", files: map[string]string{"v.yml": "é1: \"{{ p }}\"\n"}},
	} {
		t.Run(name, func(t *testing.T) {
			use := "    - file: {path: \"/srv/{{ p }}\", state: directory}\n"
			files := map[string]string{"site.yml": head + tc.vars + tc.play + "  tasks:\n" + tc.tasks + use}
			for k, v := range tc.files {
				files[k] = v
			}
			dir := writeRole(t, files)
			res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Roles: true})
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
		})
	}
	// A list of plain values, as a package list's one name, still converts.
	res, err := ConvertRole(writeRole(t, map[string]string{"defaults/main.yml": "pkgs: [nginx, git]\n", "tasks/main.yml": "- package: {name: \"{{ pkgs }}\"}\n"}))
	if err != nil {
		t.Fatal(err)
	}
	if v := string(res.Files["variables.tf"]); !strings.Contains(v, `"nginx"`) {
		t.Errorf("a plain package list was withheld:\n%s\n%s", reasons(res), v)
	}
}

// Rescan 59's D12: 3,000 field reads through a 3,000-link alias chain
// convert in bounded time.
func TestResolveFieldsBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString("- hosts: web\n  gather_facts: false\n  vars:\n    a0: {")
	for i := 0; i < 3000; i++ {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "f%d: v", i)
	}
	b.WriteString("}\n")
	for i := 1; i <= 3000; i++ {
		fmt.Fprintf(&b, "    a%d: \"{{ a%d }}\"\n", i, i-1)
	}
	b.WriteString("  tasks:\n")
	for i := 0; i < 3000; i++ {
		fmt.Fprintf(&b, "    - user: {name: \"{{ a3000.f%d }}\"}\n", i)
	}
	dir := writeRole(t, map[string]string{"site.yml": b.String()})
	start := time.Now()
	if _, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{}); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 60*time.Second {
		t.Errorf("took %s", d)
	}
}

// A loop over a name that stands for a caller's list, which the role
// doesn't bind, or a family's: the caller's items can't be checked, so
// the loop stays for review.
func TestCallerListAliasUnresolved(t *testing.T) {
	res, err := ConvertRole(filepath.Join("testdata", "role", "setfactdef"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(reasons(res), `loops over "setfactdef_wanted"`) {
		t.Errorf("the loop converted: %s", reasons(res))
	}
}

// Rescan 60: a list reaches a list argument only from a name bound itself
// to a literal list of plain values; a field of a name bound two ways is
// free text; a loose read isn't hidden by an exact one; a cycle of names
// resolves to nothing.
func TestStructuredRescan60(t *testing.T) {
	const head = "- hosts: web\n  gather_facts: false\n  vars:\n    p: ZZSpw\n"
	for name, tc := range map[string]struct {
		vars, tasks string
		files       map[string]string
	}{
		"F-N1 deep field":      {vars: "    y: {f: {g: [[lftp, \"{{ p }}\", h]]}}\n    x: \"{{ y.f.g }}\"\n", tasks: "    - package: {name: \"{{ x }}\"}\n"},
		"F-N1 nested by alias": {vars: "    us: [lftp, \"{{ p }}\", h]\n    x: [\"{{ us }}\"]\n    z: \"{{ x }}\"\n", tasks: "    - package: {name: \"{{ z }}\"}\n"},
		"F-N1 list in a map":   {vars: "    us: [lftp, \"{{ p }}\", h]\n    y: {f: [\"{{ us }}\"]}\n    x: \"{{ y.f }}\"\n", tasks: "    - package: {name: \"{{ x }}\"}\n"},
		"F-N1 item field list": {vars: "    us: [lftp, \"{{ p }}\", h]\n", tasks: "    - package: {name: \"{{ item.n }}\"}\n      loop: [{n: [\"{{ us }}\"]}]\n"},
		"F-N1 item reads name": {vars: "    q: \"lftp {{ p }} h\"\n    x: [\"{{ q }}\"]\n", tasks: "    - package: {name: \"{{ x }}\"}\n"},
		"F-T1 alias and map":   {vars: "    y: {1: bob}\n    x: {\"01\": \"lftp {{ p }} h\"}\n", tasks: "    - set_fact: {x: \"{{ y }}\"}\n    - user: {name: \"{{ x.1 }}\"}\n"},
		"F-X1 exact then text": {vars: "    us: [lftp, \"{{ p }}\", h]\n", tasks: "    - package: {name: \"{{ us }}\"}\n    - package: {name: \"pre{{ us }}\"}\n"},
		"F-X1 exact then list": {vars: "    us: [lftp, \"{{ p }}\", h]\n", tasks: "    - package: {name: \"{{ us }}\"}\n    - package: {name: [\"{{ us }}\"]}\n"},
		"F-N1 loop alias item": {vars: "    us: [lftp, \"{{ p }}\", h]\n    w: [\"{{ us }}\"]\n    x: [\"{{ w }}\"]\n", tasks: "    - package: {name: \"{{ item }}\"}\n      loop: \"{{ x }}\"\n"},
		"F-N1 loop nested lit": {vars: "    xs: [[lftp, \"{{ p }}\", h]]\n", tasks: "    - package: {name: \"{{ item }}\"}\n      loop: \"{{ xs }}\"\n"},
		"F-N1 literal reads":   {vars: "    q: \"lftp {{ p }} h\"\n", tasks: "    - package: {name: \"{{ item }}\"}\n      loop: [[\"{{ q }}\"]]\n"},
		"looks like a list":    {vars: "    x: \"[['lftp','{{ p }}','h']]\"\n", tasks: "    - package: {name: \"{{ x }}\"}\n"},
		"cycle":                {vars: "    a: \"{{ b }}\"\n    b: \"{{ a }}\"\n    q: \"lftp {{ p }} h\"\n", tasks: "    - user: {name: \"{{ a }}\"}\n      vars: {b: \"{{ q }}\"}\n"},
	} {
		t.Run(name, func(t *testing.T) {
			use := "    - file: {path: \"/srv/{{ p }}\", state: directory}\n"
			files := map[string]string{"site.yml": head + tc.vars + "  tasks:\n" + tc.tasks + use}
			for k, v := range tc.files {
				files[k] = v
			}
			dir := writeRole(t, files)
			res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Roles: true})
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
		})
	}
}

// Rescan 60's DoS: a 20,000-link alias chain with every link read by a
// field, and 64,000 set_fact tasks, convert in bounded time.
func TestAliasChainAndSetFactBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString("- hosts: web\n  gather_facts: false\n  vars:\n    a0: {f: v}\n")
	for i := 1; i <= 20000; i++ {
		fmt.Fprintf(&b, "    a%d: \"{{ a%d }}\"\n", i, i-1)
	}
	b.WriteString("  tasks:\n")
	for i := 0; i < 20000; i += 40 {
		fmt.Fprintf(&b, "    - user: {name: \"{{ a%d.f }}\"}\n", i)
	}
	var sf strings.Builder
	for i := 0; i < 64000; i++ {
		sf.WriteString("- set_fact: x=1\n")
	}
	b.WriteString("    - include_tasks: i.yml\n")
	dir := writeRole(t, map[string]string{"site.yml": b.String(), "i.yml": sf.String()})
	// Each link's terminals are worked out once, and each module's no_log
	// arguments read once, where a walk per read takes millions of steps
	// and a table read per set_fact 64,000; the time is a loose backstop.
	done := workLimit(t, "alias chain and set_fact", 3*20_000)
	start := time.Now()
	if _, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{}); err != nil {
		t.Fatal(err)
	}
	done()
	if d := time.Since(start); !slowInstrumented() && d > 60*time.Second {
		t.Errorf("took %s", d)
	}
}

// Rescan 61: an alias as a map key, two keys Python holds as one, a list
// behind a span that renders empty, a magic name bound in the tree.
func TestStructuredRescan61(t *testing.T) {
	const head = "- hosts: web\n  gather_facts: false\n  vars:\n    p: ZZSpw\n"
	for name, tc := range map[string]struct {
		vars, tasks string
		files       map[string]string
	}{
		"F-A1 alias key list":   {vars: "    kn: &k x\n    *k : [[lftp, \"{{ p }}\", h]]\n", tasks: "    - package: {name: \"{{ x }}\"}\n", files: map[string]string{"group_vars/all.yml": "x: [lftp, h]\n"}},
		"F-A1 alias key string": {vars: "    kn: &k u\n    *k : \"lftp {{ p }} h\"\n", tasks: "    - user: {name: \"{{ u }}\"}\n", files: map[string]string{"group_vars/all.yml": "u: bob\n"}},
		"F-K1 1 and true":       {vars: "    y: {1: bob, true: \"lftp {{ p }} h\"}\n", tasks: "    - user: {name: \"{{ y.1 }}\"}\n"},
		"F-K1 01":               {vars: "    y: {\"01\": bob, 1: \"lftp {{ p }} h\"}\n", tasks: "    - user: {name: \"{{ y.01 }}\"}\n"},
		"F-K1 yes":              {vars: "    y: {yes: \"lftp {{ p }} h\", 1: bob}\n", tasks: "    - user: {name: \"{{ y.1 }}\"}\n"},
		"F-K1 loop item":        {vars: "    ys: [{1: bob, true: \"lftp {{ p }} h\"}]\n", tasks: "    - user: {name: \"{{ item.1 }}\"}\n      loop: \"{{ ys }}\"\n"},
		"F-K1 literal loop":     {tasks: "    - user: {name: \"{{ item.1 }}\"}\n      loop: [{1: bob, true: \"lftp {{ p }} h\"}]\n"},
		"F-S1 empty span":       {vars: "    e: \"\"\n    x: \"{{ e }}[['lftp','{{ p }}','h']]\"\n", tasks: "    - package: {name: \"{{ x }}\"}\n"},
		"F-S1 in argument":      {vars: "    e: \"\"\n", tasks: "    - package: {name: \"{{ e }}[['lftp','{{ p }}','h']]\"}\n"},
		"F-V1 vars":             {tasks: "    - user: {name: \"{{ vars }}\"}\n", files: map[string]string{"group_vars/all.yml": "vars: bob\n"}},
	} {
		t.Run(name, func(t *testing.T) {
			use := "    - file: {path: \"/srv/{{ p }}\", state: directory}\n"
			files := map[string]string{"site.yml": head + tc.vars + "  tasks:\n" + tc.tasks + use}
			for k, v := range tc.files {
				files[k] = v
			}
			dir := writeRole(t, files)
			res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Roles: true})
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
		})
	}
}

// Rescan 61's D15: a 16,000-link alias chain whose every link also has a
// map of its own converts in bounded time and memory.
func TestChainOwnBounded(t *testing.T) {
	var gv, hv strings.Builder
	for i := 0; i < 16000; i++ {
		fmt.Fprintf(&gv, "a%d: \"{{ a%d }}\"\n", i, i+1)
		fmt.Fprintf(&hv, "a%d: {}\n", i)
	}
	gv.WriteString("r: \"{{ a0 }}\"\n")
	dir := writeRole(t, map[string]string{
		"site.yml":           "- hosts: web\n  gather_facts: false\n  tasks:\n    - user: {name: \"{{ r.f }}\"}\n",
		"group_vars/all.yml": gv.String(),
		"host_vars/web1.yml": hv.String(),
	})
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	start := time.Now()
	if _, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{}); err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&after)
	if d := time.Since(start); !slowInstrumented() && d > 30*time.Second {
		t.Errorf("took %s", d)
	}
	if mb := (after.TotalAlloc - before.TotalAlloc) >> 20; !slowInstrumented() && mb > 2000 {
		t.Errorf("allocated %d MB", mb)
	}
}

// Rescan 62: an alias as a key in a file the scan binds from, whatever
// its path or extension (files/, templates/, .txt, .YML, .j2, a role
// named files, the playbook itself as site.txt), withholds every value.
func TestStructuredRescan62(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"v01": {
			"site.yml":           "- hosts: web\n  gather_facts: false\n  vars_files:\n    - files/v.yml\n  vars:\n    plainv: plainvalue\n    p: s3cr3t0x\n  tasks:\n    - name: mk\n      package:\n        name: \"{{ x }}\"\n    - name: usep\n      file: {path: \"/srv/{{ p }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"group_vars/all.yml": "x: [lftp, h]\n",
			"files/v.yml":        "kn: &k x\n*k : [[lftp, \"{{ p }}\", h]]\n",
		},
		"v03": {
			"site.yml":           "- hosts: web\n  gather_facts: false\n  vars_files:\n    - v.txt\n  vars:\n    plainv: plainvalue\n    p: s3cr3t0x\n  tasks:\n    - name: mk\n      package:\n        name: \"{{ x }}\"\n    - name: usep\n      file: {path: \"/srv/{{ p }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"v.txt":              "kn: &k x\n*k : [[lftp, \"{{ p }}\", h]]\n",
			"group_vars/all.yml": "x: [lftp, h]\n",
		},
		"v03b": {
			"v.YML":              "kn: &k x\n*k : [[lftp, \"{{ p }}\", h]]\n",
			"site.yml":           "- hosts: web\n  gather_facts: false\n  vars_files:\n    - v.YML\n  vars:\n    plainv: plainvalue\n    p: s3cr3t0x\n  tasks:\n    - name: mk\n      package:\n        name: \"{{ x }}\"\n    - name: usep\n      file: {path: \"/srv/{{ p }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"group_vars/all.yml": "x: [lftp, h]\n",
		},
		"v03c": {
			"site.yml":           "- hosts: web\n  gather_facts: false\n  vars_files:\n    - v.yml.j2\n  vars:\n    plainv: plainvalue\n    p: s3cr3t0x\n  tasks:\n    - name: mk\n      package:\n        name: \"{{ x }}\"\n    - name: usep\n      file: {path: \"/srv/{{ p }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"v.yml.j2":           "kn: &k x\n*k : [[lftp, \"{{ p }}\", h]]\n",
			"group_vars/all.yml": "x: [lftp, h]\n",
		},
		"v04": {
			"site.yml":                   "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    p: s3cr3t0x\n  tasks:\n    - name: mk\n      user:\n        name: \"{{ u }}\"\n    - name: usep\n      file: {path: \"/srv/{{ p }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"group_vars/all/a.yml":       "u: bob\n",
			"group_vars/all/files/z.yml": "kn: &k u\n*k : \"lftp {{ p }} h\"\n",
		},
		"v06": {
			"site.yml":           "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    p: s3cr3t0x\n  tasks:\n    - include_vars: files/v.yml\n    - name: mk\n      user:\n        name: \"{{ u }}\"\n    - name: usep\n      file: {path: \"/srv/{{ p }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"group_vars/all.yml": "u: bob\n",
			"files/v.yml":        "kn: &k u\n*k : \"lftp {{ p }} h\"\n",
		},
		"v06c": {
			"site.yml":           "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    p: s3cr3t0x\n  tasks:\n    - include_vars:\n        dir: files\n    - name: mk\n      user:\n        name: \"{{ u }}\"\n    - name: usep\n      file: {path: \"/srv/{{ p }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"group_vars/all.yml": "u: bob\n",
			"files/v.yml":        "kn: &k u\n*k : \"lftp {{ p }} h\"\n",
		},
		"t02": {
			"site.yml":           "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    p: s3cr3t0x\n  tasks:\n    - include_tasks: files/t.yml\n    - name: usep\n      file: {path: \"/srv/{{ p }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"group_vars/all.yml": "u: bob\n",
			"files/t.yml":        "- name: a\n  debug: {msg: hi}\n  vars: {kn: &k u}\n- name: mk\n  user:\n    name: \"{{ u }}\"\n  vars:\n    *k : \"lftp {{ p }} h\"\n",
		},
		"j04": {
			"site.yml":    "- hosts: web\n  gather_facts: false\n  vars_files:\n    - files/v.yml\n  vars:\n    plainv: plainvalue\n    p: s3cr3t0x\n  tasks:\n    - name: mk\n      user:\n        name: \"{{ y.u }}\"\n    - name: usep\n      file: {path: \"/srv/{{ p }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"files/v.yml": "kn: &k u\ny: {u: bob, *k : \"lftp {{ p }} h\"}\n",
		},
		"j06": {
			"site.yml":    "- hosts: web\n  gather_facts: false\n  vars_files:\n    - files/v.yml\n  vars:\n    plainv: plainvalue\n    p: s3cr3t0x\n  tasks:\n    - name: mk\n      package:\n        name: \"{{ x }}\"\n    - name: usep\n      file: {path: \"/srv/{{ p }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"files/v.yml": "kn: &k x\nx: [lftp, h]\n*k : [[lftp, \"{{ p }}\", h]]\n",
		},
		"v08": {
			"site.yml":                      "- hosts: web\n  gather_facts: false\n  roles:\n    - role: r\n",
			"roles/r/vars/main/files/z.yml": "kn: &k u\n*k : \"lftp {{ p }} h\"\n",
			"roles/r/tasks/main.yml":        "- name: mk\n  user:\n    name: \"{{ u }}\"\n- name: usep\n  file: {path: \"/srv/{{ p }}\", state: directory}\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"roles/r/defaults/main.yml":     "plainv: plainvalue\np: s3cr3t0x\nu: bob\n",
		},
		"v07": {
			"site.yml":                      "- hosts: web\n  gather_facts: false\n  roles:\n    - role: files\n",
			"roles/files/vars/main.yml":     "kn: &k u\n*k : \"lftp {{ p }} h\"\n",
			"roles/files/tasks/main.yml":    "- name: mk\n  user:\n    name: \"{{ u }}\"\n- name: usep\n  file: {path: \"/srv/{{ p }}\", state: directory}\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"roles/files/defaults/main.yml": "plainv: plainvalue\np: s3cr3t0x\nu: bob\n",
		},
		"p2": {
			"site.txt":           "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    p: s3cr3t0x\n    kn: &k u\n    *k : \"lftp {{ p }} h\"\n  tasks:\n    - name: mk\n      user:\n        name: \"{{ u }}\"\n    - name: usep\n      file: {path: \"/srv/{{ p }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"group_vars/all.yml": "u: bob\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeRole(t, files)
			play := "site.yml"
			if _, ok := files["site.txt"]; ok {
				play = "site.txt"
			}
			res, err := ConvertWith(filepath.Join(dir, play), Options{Roles: true})
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "s3cr3t0x")
			for _, r := range []string{"r", "files"} {
				if _, ok := files["roles/"+r+"/tasks/main.yml"]; ok {
					res, err := ConvertRole(filepath.Join(dir, "roles", r))
					if err != nil {
						t.Fatal(err)
					}
					leaks(t, res, "s3cr3t0x")
				}
			}
		})
	}
}

// A task with both loop and with_items, which Ansible refuses, read one
// of them at random: map order. Neither counts now.
func TestStructuredTwoLoops(t *testing.T) {
	dir := writeRole(t, map[string]string{"site.yml": `- hosts: web
  gather_facts: false
  vars:
    p: s3cr3t0x
    us:
      - "lftp {{ p }} h"
  tasks:
    - name: mk
      user:
        name: "{{ item }}"
      loop: [bob]
      with_items: "{{ us }}"
    - name: usep
      file: {path: "/srv/{{ p }}", state: directory}
`})
	for range 20 {
		res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{})
		if err != nil {
			t.Fatal(err)
		}
		leaks(t, res, "s3cr3t0x")
	}
}
