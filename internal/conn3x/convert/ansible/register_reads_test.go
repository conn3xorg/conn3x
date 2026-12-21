package ansible

import (
	"strings"
	"testing"
)

// A get_url's register read as {{ R.dest }} reads the file it saved, which
// is its dest argument when dest names a file (get_url.py returns
// dest=dest, and joins a name only when dest is a directory). The reads
// take that path; anything that could make dest a directory, or leave R
// without one, keeps the get_url task with a reason that says so. A register
// read some other way stays with a reason naming the read.
func TestRegisterReads(t *testing.T) {
	const key = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmDMEZ1469\n-----END PGP PUBLIC KEY BLOCK-----\n"
	getURL := func(dest, extra string) string {
		return `
- name: Download the signing key.
  get_url:
    url: https://deb.example.com/key.asc
    dest: ` + dest + `
    checksum: sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
    mode: '0444'
  register: signing_key
` + extra + `
- name: Add the repository.
  deb822_repository:
    name: example
    uris: https://deb.example.com/repo
    suites: stable
    components: main
    signed_by: "{{ signing_key.dest }}"
`
	}
	cases := []struct {
		name     string
		files    map[string]string
		review   map[string]string // task => part of its reason
		converts int
		hcl      []string
	}{
		{
			name:     "get_url dest is a file",
			files:    map[string]string{"tasks/main.yml": getURL("/etc/apt/keyrings/example.asc", ""), "files/example.asc": key},
			converts: 2,
			hcl:      []string{`dest   = "/etc/apt/keyrings/example.asc"`, `key        = file("${path.module}/files/example.asc")`},
		},
		{
			name:   "get_url dest ends in /",
			files:  map[string]string{"tasks/main.yml": getURL("/etc/apt/keyrings/", ""), "files/example.asc": key},
			review: map[string]string{"Download the signing key.": `registers signing_key, which tasks/main.yml line 16 reads as signing_key.dest; get_url returns there the file it saved, and dest "/etc/apt/keyrings/" ends in /, so it's a directory`},
		},
		{
			name: "get_url dest from a role default",
			files: map[string]string{
				"tasks/main.yml":    getURL(`"{{ key_dir }}"`, ""),
				"defaults/main.yml": "key_dir: /etc/apt/keyrings/example.asc\n",
			},
			review: map[string]string{"Download the signing key.": `dest "{{ key_dir }}" comes from a variable that could name a directory`},
		},
		{
			name:   "get_url dest under ~",
			files:  map[string]string{"tasks/main.yml": getURL("~/example.asc", "")},
			review: map[string]string{"Download the signing key.": `with ~ and $ expanded on the host`},
		},
		{
			name:   "get_url with a when its reader lacks",
			files:  map[string]string{"tasks/main.yml": getURL("/etc/apt/keyrings/example.asc", "  when: ansible_facts.os_family == 'Debian'\n"), "files/example.asc": key},
			review: map[string]string{"Download the signing key.": "it has a when that the task at line 11 doesn't, and where get_url is skipped, signing_key has no dest"},
		},
		{
			name: "package register read in a set_fact",
			files: map[string]string{"tasks/main.yml": `
- name: Install.
  package:
    name: example
  register: pkg_result
- name: Remember.
  set_fact:
    installed_now: "{{ pkg_result is defined and pkg_result.changed }}"
`},
			review: map[string]string{"Install.": "registers pkg_result, which tasks/main.yml line 8 reads as pkg_result is defined and pkg_result.changed inside a set_fact; a set_fact's value is fixed when Conn3x plans"},
		},
		{
			// A debug: var= read doesn't count, so the reason names the
			// set_fact after it, not the debug.
			name: "debug read before a read the converter can't follow",
			files: map[string]string{"tasks/main.yml": `
- name: Install.
  package:
    name: example
  register: pkg_result
- name: Show.
  debug:
    var: pkg_result
- name: Remember.
  set_fact:
    installed_now: "{{ pkg_result is defined and pkg_result.changed }}"
`},
			review: map[string]string{"Install.": "registers pkg_result, which tasks/main.yml line 11 reads as pkg_result is defined and pkg_result.changed inside a set_fact"},
		},
		{
			name: "find register looped over",
			files: map[string]string{"tasks/main.yml": `
- name: Find.
  find:
    paths: /etc/example
    contains: example
  register: found
- name: Remove.
  file:
    path: "{{ item.1.path }}"
    state: absent
  with_subelements:
    - "{{ found.results }}"
    - files
`},
			review: map[string]string{"Find.": "registers found, which tasks/main.yml line 12 reads as found.results in a loop; results holds each loop item's result, which the converter doesn't keep for a step to loop over"},
		},
		{
			name: "register tested as defined in a when, from a task and a handler",
			files: map[string]string{
				"tasks/main.yml": `
- name: Write.
  lineinfile:
    line: "x"
    path: /etc/example.conf
    create: true
  register: written
  notify: configure
- name: Restart.
  service: name=example state=restarted
  when: (written is defined and written.changed) or (configured is defined and configured.changed)
`,
				"handlers/main.yml": `
- name: configure
  lineinfile:
    line: "y"
    path: /etc/example.d/y.conf
    create: true
  register: configured
`,
			},
			review: map[string]string{
				"Write.":    "registers written, which tasks/main.yml line 11 reads as written is defined and written.changed in a when; the converter follows a register in a when only as written is changed or written.changed, unless its task is a probe",
				"configure": "is a handler that registers configured, which tasks/main.yml line 11 reads as configured is defined and configured.changed in a when",
			},
		},
		{
			name: "only a debug's var reads it",
			files: map[string]string{"tasks/main.yml": `
- name: Init.
  command: /usr/bin/example-setup
  args:
    creates: /etc/example/setup.done
  register: setup_result
- name: Show.
  debug:
    var: setup_result.stdout
    verbosity: 2
`},
			converts: 2,
		},
		{
			name: "the other register is in a file no host includes",
			files: map[string]string{
				"tasks/main.yml": `
- include_tasks: setup-Debian.yml
  when: ansible_facts.os_family == 'Debian'
- include_tasks: setup-Archlinux.yml
  when: ansible_facts.os_family == 'Archlinux'
`,
				"tasks/setup-Debian.yml": `
- name: Init.
  command: /usr/bin/example-setup
  args:
    creates: /etc/example/setup.done
  register: setup_result
- name: After.
  command: /usr/bin/example-after
  when: setup_result.changed
`,
				"tasks/setup-Archlinux.yml": `
- name: Init.
  command: /usr/bin/example-setup
  register: setup_result
- name: After.
  command: /usr/bin/example-after
  when: setup_result.changed
`,
			},
			review: map[string]string{"": "none of it would run"},
			hcl:    []string{`step "init" {`, "when = local.os_family[each.key] == \"debian\"\n    command {\n      command  = \"exec /usr/bin/example-after\"\n      triggers = [conn3x_command.n_"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.files["meta/main.yml"] = "galaxy_info: {}\n"
			res, err := ConvertRole(writeRole(t, tc.files))
			if err != nil {
				t.Fatal(err)
			}
			for task, want := range tc.review {
				found := false
				for _, r := range res.Review {
					found = found || r.Task == task && strings.Contains(r.Reason, want)
				}
				if !found {
					t.Errorf("%s: want %q; review %+v", task, want, res.Review)
				}
			}
			if tc.converts > 0 && (res.Converted != tc.converts || len(res.Review) != 0) {
				t.Errorf("converted %d, want %d; review %+v", res.Converted, tc.converts, res.Review)
			}
			for _, want := range tc.hcl {
				if hcl := string(res.Files["main.circuit.hcl"]); !strings.Contains(hcl, want) {
					t.Errorf("want %q in:\n%s", want, hcl)
				}
			}
		})
	}
}
