package ansible

import (
	"strings"
	"testing"
)

// changed_when only decides what Ansible reports, so it converts when
// nothing reads whether the task changed: no notify, and a register nothing
// but its own changed_when reads. Otherwise a step's revision, which changes
// whenever the step changes the host, would fire what Ansible's report
// wouldn't, and the task stays with a reason saying so.
func TestChangedWhen(t *testing.T) {
	cases := []struct {
		name, tasks, handlers string
		converted             int
		review                string // "" when everything converts
		hcl                   string
	}{
		{
			name: "false, nothing reads it",
			tasks: `
- name: Enable the repo.
  command: /usr/bin/enable-repo crb
  args:
    creates: /etc/repo.d/crb
  changed_when: false
`,
			converted: 1,
			hcl:       "nothing reads that: it has no notify",
		},
		{
			name: "output test, register read only by it",
			tasks: `
- name: Disable the module.
  command: /usr/bin/disable-module nodejs
  args:
    creates: /etc/module.d/nodejs.off
  register: module_disable
  changed_when: "'Nothing to do.' not in module_disable.stdout"
`,
			converted: 1,
			hcl:       `creates = "/etc/module.d/nodejs.off"`,
		},
		{
			name: "package lists only, under a when",
			tasks: `
- name: Check.
  stat:
    path: /etc/example.conf
  register: installed
- name: Update apt cache if not yet installed.
  apt:
    update_cache: true
  changed_when: false
  when: not installed.stat.exists
`,
			converted: 2,
			hcl:       "only refreshes the package lists",
		},
		{
			name: "false with a notify",
			tasks: `
- name: Enable the repo.
  command: /usr/bin/enable-repo crb
  args:
    creates: /etc/repo.d/crb
  changed_when: false
  notify: restart example
`,
			handlers: `
- name: restart example
  service: name=example state=restarted
`,
			review: "sets changed_when: false, so Ansible never reports it changed, and its notify handlers follow that",
		},
		{
			name: "output test someone reads",
			tasks: `
- name: Apply.
  command: /usr/bin/apply-manifest
  args:
    creates: /etc/manifest.done
  register: applied
  changed_when: "'created' in applied.stdout"
- name: After.
  command: /usr/bin/after
  when: applied is changed
`,
			review: "reports it changed only when 'created' in applied.stdout, and the tasks that read applied follow that",
		},
		{
			name: "true with a notify",
			tasks: `
- name: Refresh.
  command: /usr/bin/refresh
  args:
    creates: /etc/refreshed
  changed_when: true
  notify: restart example
`,
			handlers: `
- name: restart example
  service: name=example state=restarted
`,
			review: "reports it changed every time it runs",
		},
		{
			name: "another keyword says more",
			tasks: `
- name: Apply.
  command: /usr/bin/apply-manifest
  register: applied
  changed_when: "'created' in applied.stdout"
  until: "'done' in applied.stdout"
  retries: 3
  delay: 5
`,
			review: "retries until",
		},
		{
			name: "a handler's changed_when",
			tasks: `
- name: Write the config.
  lineinfile:
    line: "x"
    path: /etc/example.conf
    create: true
  notify: restart example
`,
			handlers: `
- name: restart example
  service: name=example state=restarted
  changed_when: false
`,
			converted: 1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{"tasks/main.yml": tc.tasks}
			if tc.handlers != "" {
				files["handlers/main.yml"] = tc.handlers
			}
			res, err := ConvertRole(writeRole(t, files))
			if err != nil {
				t.Fatal(err)
			}
			if tc.review == "" {
				if len(res.Review) != 0 || res.Converted != tc.converted {
					t.Fatalf("converted %d, want %d; review %+v", res.Converted, tc.converted, res.Review)
				}
			} else if len(res.Review) == 0 || !strings.Contains(res.Review[0].Reason, tc.review) {
				t.Fatalf("review %+v, want %q", res.Review, tc.review)
			}
			if hcl := string(res.Files["main.circuit.hcl"]); !strings.Contains(hcl, tc.hcl) {
				t.Errorf("want %q in:\n%s", tc.hcl, hcl)
			}
		})
	}
}
