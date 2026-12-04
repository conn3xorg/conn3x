// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// import_playbook converts the plays of the file it names in its place, as
// ansible-playbook runs them (ansible-core 2.21.3 lists play #1 web and
// play #2 db for this tree), with a nested import's paths resolved from its
// own directory. What it can't follow stays for review (#1751).
func TestConvertImportPlaybook(t *testing.T) {
	dir := t.TempDir()
	for _, sub := range []string{"tiers", filepath.Join("tiers", "files")} {
		if err := os.Mkdir(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, filepath.Join(dir, "web.yml"), "- hosts: web\n  tasks:\n    - name: nginx\n      package: {name: nginx, state: present}\n")
	writeFile(t, filepath.Join(dir, "tiers", "db.yml"), "- ansible.builtin.import_playbook: dbconf.yml\n")
	writeFile(t, filepath.Join(dir, "tiers", "dbconf.yml"), "- hosts: db\n  tasks:\n    - name: conf\n      copy: {src: files/my.cnf, dest: /etc/my.cnf, mode: '0644'}\n")
	writeFile(t, filepath.Join(dir, "tiers", "files", "my.cnf"), "[mysqld]\n")
	writeFile(t, filepath.Join(dir, "self.yml"), "- import_playbook: self.yml\n")
	writeFile(t, filepath.Join(dir, "vars.yml"), "a: b\n")
	// A linked directory that leads outside (as in Foothills' review of #1759).
	outside := t.TempDir()
	writeFile(t, filepath.Join(outside, "evil.yml"), "- hosts: all\n  tasks:\n    - copy: {dest: /etc/motd, content: x, mode: '0644'}\n")
	if err := os.Symlink(outside, filepath.Join(dir, "linked")); err != nil {
		t.Fatal(err)
	}
	convert := func(site string) Result {
		t.Helper()
		writeFile(t, filepath.Join(dir, "site.yml"), site)
		res, err := Convert(filepath.Join(dir, "site.yml"))
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	res := convert("- import_playbook: web.yml\n- name: db tier\n  import_playbook: tiers/db.yml\n")
	hcl := string(res.HCL)
	if res.Converted != 2 || len(res.Review) != 0 || !strings.Contains(hcl, `circuit "web"`) || !strings.Contains(hcl, `circuit "db"`) ||
		!strings.Contains(hcl, `step "conf"`) || !strings.Contains(hcl, `file("${path.module}/tiers/files/my.cnf")`) || strings.Contains(hcl, "unnamed_hosts") {
		t.Errorf("converted %d, review %+v:\n%s", res.Converted, res.Review, hcl)
	}

	for site, want := range map[string]string{
		"- import_playbook: web.yml\n  when: deploy_web\n": "sets when on import_playbook",
		"- import_playbook: web.yml\n  tags: [web]\n":      "sets tags on import_playbook",
		"- import_playbook: '{{ tier }}.yml'\n":            "named by a Jinja expression",
		"- import_playbook: ../web.yml\n":                  "outside the playbook's directory",
		"- import_playbook: missing.yml\n":                 "missing.yml, which can't be read",
		"- import_playbook: self.yml\n":                    "already being read",
		"- import_playbook: linked/evil.yml\n":             "through a link",
		"- import_playbook: vars.yml\n":                    "isn't a list of plays",
	} {
		res := convert(site)
		if len(res.Review) != 1 || res.Review[0].Task != "import_playbook" || !strings.Contains(res.Review[0].Reason, want) || strings.Contains(string(res.HCL), "unnamed_hosts") {
			t.Errorf("%q: review %+v, want %q:\n%s", site, res.Review, want, res.HCL)
		}
	}
}
