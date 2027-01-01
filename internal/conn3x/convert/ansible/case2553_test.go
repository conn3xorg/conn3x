// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// A top-level vars_files name there only in another case goes to review
// for the case, never read, whatever the disk: Ansible on a
// case-insensitive disk would load it, on Linux it wouldn't (#2553).
func TestVarsFilesTopLevelCase(t *testing.T) {
	for name, tc := range map[string]struct{ file, want string }{
		"the file":      {"x.yml", "X.yml"},
		"the directory": {"os/X.yml", "OS/X.yml"},
	} {
		t.Run(name, func(t *testing.T) {
			file, want := tc.file, tc.want
			dir := writeRole(t, map[string]string{file: "v: canary\n",
				"site.yml": "- hosts: all\n  vars_files: [" + want + "]\n  tasks:\n    - copy: {dest: /a, content: \"{{ v }}\", mode: '0644'}\n"})
			res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{})
			if err != nil {
				t.Fatal(err)
			}
			s := string(res.HCL) + fmt.Sprint(res.Review)
			if strings.Contains(s, "canary") {
				t.Errorf("read the file in another case:\n%s", s)
			}
			if !strings.Contains(s, "to "+want+", which is there only in another case") {
				t.Errorf("not sent to review for the case:\n%s", s)
			}
		})
	}
}

// The secret scan resolves an import_tasks name by its listing too, so a
// name there only in another case is one the scan can't read, as an
// absent one is: the output is the absent one's on any disk, and the
// file's never read (#2553).
func TestSecretScanImportCase(t *testing.T) {
	const canary = "- package: {name: canary}\n"
	for name, tc := range map[string]struct {
		files  map[string]string
		folded string
		role   bool
	}{
		"playbook, the directory": {map[string]string{"site.yml": "- hosts: all\n  tasks:\n    - import_tasks: Sub/t.yml\n"}, "sub/t.yml", false},
		"playbook, the file":      {map[string]string{"site.yml": "- hosts: all\n  tasks:\n    - import_tasks: T.yml\n"}, "t.yml", false},
		"role, the directory":     {map[string]string{"tasks/main.yml": "- import_tasks: Sub/t.yml\n"}, "tasks/sub/t.yml", true},
		"role, the file":          {map[string]string{"tasks/main.yml": "- import_tasks: T.yml\n"}, "tasks/t.yml", true},
	} {
		t.Run(name, func(t *testing.T) {
			conv := func(files map[string]string) string {
				// The same name each time: a role's circuit is named for it.
				dir := filepath.Join(writeRole(t, nil), "web")
				for name, src := range files {
					p := filepath.Join(dir, filepath.FromSlash(name))
					if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
						t.Fatal(err)
					}
				}
				var res Result
				var err error
				if tc.role {
					res, err = ConvertRole(dir)
				} else {
					res, err = ConvertWith(filepath.Join(dir, "site.yml"), Options{})
				}
				if err != nil {
					t.Fatal(err)
				}
				s := string(res.HCL) + fmt.Sprint(res.Review)
				for _, k := range slices.Sorted(maps.Keys(res.Files)) {
					s += "\n" + k + ":\n" + string(res.Files[k])
				}
				return s
			}
			absent := conv(tc.files)
			with := maps.Clone(tc.files)
			with[tc.folded] = canary
			folded := conv(with)
			if strings.Contains(folded, "canary") {
				t.Errorf("read the file in another case:\n%s", folded)
			}
			if folded != absent {
				t.Errorf("output differs from the absent file's:\n%s\nwant:\n%s", folded, absent)
			}
		})
	}
}

// An import_playbook name there only in another case goes to review for
// the case, never read, whatever the disk (#2553).
func TestImportPlaybookCase(t *testing.T) {
	dir := writeRole(t, map[string]string{"site.yml": "- import_playbook: Other.yml\n",
		"other.yml": "- hosts: all\n  tasks:\n    - package: {name: canary}\n"})
	res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	s := string(res.HCL) + fmt.Sprint(res.Review)
	if strings.Contains(s, "canary") {
		t.Errorf("read the file in another case:\n%s", s)
	}
	if !strings.Contains(s, "imports Other.yml, which is there only in another case") {
		t.Errorf("not sent to review for the case:\n%s", s)
	}
}

// A copy's src there only in another case, in files/ or beside the
// playbook, isn't found, on any disk, and files/'s stops the look, so
// the file beside the playbook isn't copied in its place (#2553).
func TestLocalSrcCase(t *testing.T) {
	const play = "- hosts: all\n  tasks:\n    - copy: {src: app.conf, dest: /etc/app.conf, mode: '0644'}\n"
	for name, files := range map[string]map[string]string{
		"in files/":                  {"files/App.conf": "canary\n"},
		"beside the playbook":        {"App.conf": "canary\n"},
		"in files/, exact beside it": {"files/App.conf": "canary\n", "app.conf": "canary\n"},
	} {
		t.Run(name, func(t *testing.T) {
			files["site.yml"] = play
			res, err := ConvertWith(filepath.Join(writeRole(t, files), "site.yml"), Options{})
			if err != nil {
				t.Fatal(err)
			}
			s := string(res.HCL) + fmt.Sprint(res.Review)
			for _, b := range res.Files {
				s += string(b)
			}
			if strings.Contains(s, "canary") {
				t.Errorf("read the file in another case:\n%s", s)
			}
			if !strings.Contains(s, "app.conf was not found beside the playbook or in files/") {
				t.Errorf("not sent to review as not found:\n%s", s)
			}
		})
	}
}

// The lookups that read a file a task or a play names, to learn what
// it sets or reads, pass over one there only in another case, as on a
// case-sensitive disk (#2553).
func TestNamedReadsCase(t *testing.T) {
	dir := writeRole(t, map[string]string{"templates/t.j2": "{{ pkg }}\n", "vars/x.yml": "a: canary\n", "x.yml": "ansible_user: canary\n"})
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	c := &converter{dir: dir, root: root, rootDir: dir}
	if f := c.walkFiles("X.yml"); len(f) != 0 {
		t.Errorf("walkFiles(X.yml) = %v, want none", f)
	}
	include := func(file string) *yaml.Node {
		var n yaml.Node
		if err := yaml.Unmarshal([]byte("include_vars: "+file+"\n"), &n); err != nil {
			t.Fatal(err)
		}
		return n.Content[0]
	}
	if u := c.unfollowedInclude(include("vars/X.yml")); u.knownFile {
		t.Errorf("unfollowedInclude read vars/X.yml: %+v", u)
	}
	c.role = &role{familyVars: map[string]map[string]string{}, defaultOf: map[string]string{"pkg": "x"}}
	src := &yaml.Node{Kind: yaml.ScalarNode, Value: "T.j2"}
	if n := c.templateNames(nil, map[string]*yaml.Node{"src": src}, nil); len(n) != 0 {
		t.Errorf("templateNames read templates/T.j2: %v", n)
	}
	// The exact names are read, so the checks above aren't empty.
	src.Value = "t.j2"
	if n := c.templateNames(nil, map[string]*yaml.Node{"src": src}, nil); !slices.Equal(n, []string{"pkg"}) {
		t.Errorf("templateNames(t.j2) = %v, want [pkg]", n)
	}
	if f := c.walkFiles("x.yml"); len(f) != 1 {
		t.Errorf("walkFiles(x.yml) = %v, want one", f)
	}
	if u := c.unfollowedInclude(include("vars/x.yml")); !u.knownFile {
		t.Errorf("unfollowedInclude didn't read vars/x.yml")
	}
}

// convertCase converts files, written under a directory named web, as a
// role or as site.yml with roles on, and gives every output as one text.
// Each setup runs on the directory before the conversion.
func convertCase(t *testing.T, files map[string]string, asRole bool, setup ...func(dir string)) string {
	t.Helper()
	// The same name each time: a role's circuit is named for it.
	dir := filepath.Join(writeRole(t, nil), "web")
	for name, src := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range setup {
		f(dir)
	}
	var res Result
	var err error
	if asRole {
		res, err = ConvertRole(dir)
	} else {
		res, err = ConvertWith(filepath.Join(dir, "site.yml"), Options{Roles: true})
	}
	if err != nil {
		t.Fatal(err)
	}
	s := string(res.HCL) + fmt.Sprint(res.Review)
	for _, k := range slices.Sorted(maps.Keys(res.Files)) {
		s += "\n" + k + ":\n" + string(res.Files[k])
	}
	return s
}

// A template src, an include_vars file, or a role's tasks_from or
// vars_from there only in another case is one Ansible on Linux doesn't
// find: the secret scan and the role call treat it as absent, so the
// output is the absent one's on any disk, and the file's never read
// (#2553).
func TestNamedFilesCase(t *testing.T) {
	const role = "- include_role: {name: web, %s: %s}\n"
	for name, tc := range map[string]struct {
		files        map[string]string
		folded, body string
		asRole       bool
	}{
		"template src":           {map[string]string{"tasks/main.yml": "- template: {src: T.j2, dest: /etc/x, mode: '0644', owner: root}\n"}, "templates/t.j2", "canary\n", true},
		"include_vars in a role": {map[string]string{"tasks/main.yml": "- include_vars: V.yml\n- package: {name: nginx}\n"}, "vars/v.yml", "pw: canary\n", true},
		"include_vars in a play": {map[string]string{"site.yml": "- hosts: all\n  tasks:\n    - include_vars: V.yml\n    - package: {name: nginx}\n"}, "v.yml", "pw: canary\n", false},
		"tasks_from":             {map[string]string{"site.yml": "- hosts: all\n  tasks:\n    " + fmt.Sprintf(role, "tasks_from", "Foo"), "roles/web/tasks/main.yml": "- package: {name: nginx}\n"}, "roles/web/tasks/foo.yml", "- package: {name: canary}\n", false},
		"vars_from":              {map[string]string{"site.yml": "- hosts: all\n  tasks:\n    " + fmt.Sprintf(role, "vars_from", "Bar"), "roles/web/tasks/main.yml": "- package: {name: nginx}\n"}, "roles/web/vars/bar.yml", "x: canary\n", false},
	} {
		t.Run(name, func(t *testing.T) {
			absent := convertCase(t, tc.files, tc.asRole)
			with := maps.Clone(tc.files)
			with[tc.folded] = tc.body
			folded := convertCase(t, with, tc.asRole)
			if strings.Contains(folded, "canary") {
				t.Errorf("read the file in another case:\n%s", folded)
			}
			if folded != absent {
				t.Errorf("output differs from the absent file's:\n%s\nwant:\n%s", folded, absent)
			}
		})
	}
}

// A role a play names that's there only in another case goes to review
// for the case, never read, whatever the disk: Ansible on Linux doesn't
// find it, and on a case-insensitive disk runs it (#2553).
func TestPlayRoleCase(t *testing.T) {
	for _, tc := range []struct{ name, dir string }{{"A", "roles/a"}, {"lib/A", "lib/a"}} {
		t.Run(tc.name, func(t *testing.T) {
			s := convertCase(t, map[string]string{"site.yml": "- hosts: all\n  roles: [" + tc.name + "]\n",
				tc.dir + "/tasks/main.yml": "- package: {name: canary}\n"}, false)
			if strings.Contains(s, "canary") {
				t.Errorf("ran the role in another case:\n%s", s)
			}
			if !strings.Contains(s, "runs the role "+tc.name+", which is there only in another case") {
				t.Errorf("not sent to review for the case:\n%s", s)
			}
		})
	}
}

// A roles_path directory from ansible.cfg there only in another case is
// matched part by part, as the role's name is: the role in it goes to
// review for the case, never read, whatever the disk (#2553).
func TestRolesPathCase(t *testing.T) {
	for _, tc := range []struct{ path, dir string }{{"Vendor", "vendor"}, {"lib/Vendor", "lib/vendor"}, {"Lib/vendor", "lib/vendor"}} {
		t.Run(tc.path, func(t *testing.T) {
			s := convertCase(t, map[string]string{"site.yml": "- hosts: all\n  roles: [a]\n",
				"ansible.cfg":                "[defaults]\nroles_path = " + tc.path + "\n",
				tc.dir + "/a/tasks/main.yml": "- package: {name: canary}\n"}, false)
			if strings.Contains(s, "canary") {
				t.Errorf("ran the role in another case:\n%s", s)
			}
			if !strings.Contains(s, "runs the role a, which is there only in another case") {
				t.Errorf("not sent to review for the case:\n%s", s)
			}
		})
	}
	// One with no role under it in any case is passed over, as on a
	// case-sensitive disk, where Vendor isn't there: the role beside the
	// playbook runs, as with no vendor at all.
	for name, extra := range map[string]string{"vendor without the role": "vendor/README", "vendor a file": "vendor"} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{"site.yml": "- hosts: all\n  roles: [a]\n",
				"ansible.cfg": "[defaults]\nroles_path = Vendor\n", "a/tasks/main.yml": "- package: {name: canary}\n"}
			absent := convertCase(t, files, false)
			with := maps.Clone(files)
			with[extra] = "x\n"
			s := convertCase(t, with, false)
			if !strings.Contains(s, "canary") {
				t.Errorf("didn't run the role beside the playbook:\n%s", s)
			}
			if s != absent {
				t.Errorf("output differs from no vendor's:\n%s\nwant:\n%s", s, absent)
			}
		})
	}
	// The exact name is read, so the checks above aren't empty.
	s := convertCase(t, map[string]string{"site.yml": "- hosts: all\n  roles: [a]\n",
		"ansible.cfg": "[defaults]\nroles_path = lib/vendor\n", "lib/vendor/a/tasks/main.yml": "- package: {name: canary}\n"}, false)
	if !strings.Contains(s, "canary") {
		t.Errorf("didn't run the role at its exact roles_path:\n%s", s)
	}
}

// A roles_path entry Ansible resolves outside the playbook's directory,
// from ~, an environment variable, Jinja, .. or an absolute path, comes
// before the later entry that has the role: the role goes to review as
// outside, rather than one read from a directory named ~ or from the
// later entry. One in roles/, where Ansible looks first, still runs.
func TestRolesPathOutside(t *testing.T) {
	for _, entry := range []string{"~/r", "~", "$HOME/r", "${HOME}/r", "{{ x }}/r", "../x", "/abs"} {
		t.Run(entry, func(t *testing.T) {
			files := map[string]string{"site.yml": "- hosts: all\n  roles: [a]\n",
				"ansible.cfg":             "[defaults]\nroles_path = " + entry + ":vendor\n",
				"vendor/a/tasks/main.yml": "- package: {name: canary}\n"}
			if filepath.IsLocal(entry) {
				files[entry+"/a/tasks/main.yml"] = "- package: {name: canary}\n"
			}
			s := convertCase(t, files, false)
			if strings.Contains(s, "canary") {
				t.Errorf("ran a role Ansible may not:\n%s", s)
			}
			if !strings.Contains(s, "runs the role a, which is outside the playbook's directory") {
				t.Errorf("not sent to review as outside:\n%s", s)
			}
			files["roles/a/tasks/main.yml"] = "- package: {name: first}\n"
			if s := convertCase(t, files, false); !strings.Contains(s, "first") {
				t.Errorf("didn't run the role in roles/:\n%s", s)
			}
		})
	}
}

// roles_path is read as Ansible's ConfigParser reads it: an inline ;
// comment, a key in any case, : as well as =, and [defaults] by its exact
// name, falling back to [DEFAULT] only when a [defaults] header is
// there, as ansible-config dump shows.
func TestRolesPathParse(t *testing.T) {
	for cfg, runs := range map[string]bool{
		"[defaults]\nroles_path = vendor ; a comment\n":                    true,
		"[defaults]\nROLES_PATH = vendor\n":                                true,
		"[defaults]\nroles_path: vendor\n":                                 true,
		"[defaults]\nRoles_Path : vendor\n":                                true,
		"[DEFAULT]\nroles_path = vendor\n":                                 false,
		"[DEFAULT]\nroles_path = vendor\n[defaults]\nforks = 5\n":          true,
		"[DEFAULT]\nroles_path = other\n[defaults]\nroles_path = vendor\n": true,
		"[Defaults]\nroles_path = vendor\n":                                false,
		"[ defaults ]\nroles_path = vendor\n":                              false,
	} {
		t.Run(cfg, func(t *testing.T) {
			s := convertCase(t, map[string]string{"site.yml": "- hosts: all\n  roles: [a]\n", "ansible.cfg": cfg,
				"vendor/a/tasks/main.yml": "- package: {name: canary}\n"}, false)
			if strings.Contains(s, "canary") != runs {
				t.Errorf("ran the role in vendor: %v, want %v:\n%s", !runs, runs, s)
			}
		})
	}
}

// A role name there only in another case that isn't a directory in any
// case, as a plain file, is passed over as on Linux, under the fixed
// roles/ too: the output is the absent file's on any disk (#2553).
func TestRoleNameFileCase(t *testing.T) {
	for name, tc := range map[string]struct {
		files map[string]string
		extra string
	}{
		// The role beside the playbook runs, as on Linux.
		"roles/A a file": {map[string]string{"site.yml": "- hosts: all\n  roles: [a]\n", "a/tasks/main.yml": "- package: {name: canary}\n"}, "roles/A"},
		// The reason is "isn't at", as for a plain name.
		"lib/a a file": {map[string]string{"site.yml": "- hosts: all\n  roles: [lib/A]\n"}, "lib/a"},
	} {
		t.Run(name, func(t *testing.T) {
			absent := convertCase(t, tc.files, false)
			with := maps.Clone(tc.files)
			with[tc.extra] = "x\n"
			if s := convertCase(t, with, false); s != absent {
				t.Errorf("output differs from the absent file's:\n%s\nwant:\n%s", s, absent)
			}
		})
	}
}

// What dirAnyCase can't tell from a listing counts as the role being
// there, so a folded name over one is refused on any disk, and the role
// beside the playbook isn't run in its place (#2553).
func TestRoleCaseFailsClosed(t *testing.T) {
	// Each setup takes the subtest's t, so its Skip or Fatal ends that one.
	link := func(target, name string) func(*testing.T, string) {
		return func(t *testing.T, dir string) {
			if err := os.MkdirAll(filepath.Join(dir, "roles"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
				t.Fatal(err)
			}
		}
	}
	const vendor = "[defaults]\nroles_path = Vendor\n"
	for name, tc := range map[string]struct {
		cfg   string
		setup func(*testing.T, string)
	}{
		"a link to a dir in the tree": {"", link("../lib", "roles/A")},
		"a link to a file":            {"", link("../lib/x", "roles/A")},
		"a link out of the tree":      {vendor, link(t.TempDir(), "vendor")},
		"an unreadable dir": {vendor, func(t *testing.T, dir string) {
			if os.Geteuid() == 0 {
				t.Skip("root reads any directory")
			}
			v := filepath.Join(dir, "vendor")
			if err := os.Mkdir(v, 0o111); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(v, 0o755) })
		}},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{"site.yml": "- hosts: all\n  roles: [a]\n",
				"a/tasks/main.yml": "- package: {name: canary}\n", "lib/x": "x\n"}
			if tc.cfg != "" {
				files["ansible.cfg"] = tc.cfg
			}
			s := convertCase(t, files, false, func(dir string) { tc.setup(t, dir) })
			if strings.Contains(s, "canary") {
				t.Errorf("ran the role beside the playbook:\n%s", s)
			}
			if !strings.Contains(s, "runs the role a, which is there only in another case") {
				t.Errorf("not sent to review for the case:\n%s", s)
			}
		})
	}
}

// A role name in another Unicode form, NFC in the playbook and NFD on
// disk, is one strings.EqualFold doesn't match and APFS does. Under a
// folded directory it's never looked at by a stat, so the role isn't
// read and the output is the absent role's on any disk (#2553).
func TestRoleNameUnicodeCase(t *testing.T) {
	const nfc, nfd = "\u00e9", "e\u0301"
	play := func(role string) string { return "- hosts: all\n  roles: [" + role + "]\n" }
	const canary = "- package: {name: canary}\n"
	for name, tc := range map[string]struct {
		files map[string]string
		extra string
	}{
		"Vendor": {map[string]string{"site.yml": play(nfc), "ansible.cfg": "[defaults]\nroles_path = Vendor\n"}, "vendor/" + nfd},
		// The role beside the playbook runs, as on Linux.
		"Vendor, exact beside it": {map[string]string{"site.yml": play(nfc), "ansible.cfg": "[defaults]\nroles_path = Vendor\n",
			nfc + "/tasks/main.yml": "- package: {name: nginx}\n"}, "vendor/" + nfd},
		"lib/Vendor": {map[string]string{"site.yml": play(nfc), "ansible.cfg": "[defaults]\nroles_path = lib/Vendor\n"}, "lib/vendor/" + nfd},
		"Lib/" + nfc: {map[string]string{"site.yml": play("Lib/" + nfc)}, "lib/" + nfd},
	} {
		t.Run(name, func(t *testing.T) {
			absent := convertCase(t, tc.files, false)
			with := maps.Clone(tc.files)
			with[tc.extra+"/tasks/main.yml"] = canary
			s := convertCase(t, with, false)
			if strings.Contains(s, "canary") {
				t.Errorf("ran the role in another form:\n%s", s)
			}
			if s != absent {
				t.Errorf("output differs from the absent role's:\n%s\nwant:\n%s", s, absent)
			}
		})
	}
}
