// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"
)

// Handler forms from Galaxy roles: each converts, becomes the daemon-reload
// note, or stays for review saying what it does instead.
func TestHandlerForms(t *testing.T) {
	for _, tc := range []struct{ handler, note, review, hcl string }{
		{handler: "systemd: daemon-reload=true", note: "only runs systemctl daemon-reload"},
		{handler: "systemd: {daemon-reload: true}", note: "only runs systemctl daemon-reload"},
		{handler: "service: {name: app, state: restarted, sleep: 5}", hcl: "Ansible's sleep is dropped: under systemd"},
		{handler: "service: name=app state=reloaded sleep=3", hcl: `action = "reload"`},
		{handler: "service: {name: app, state: restarted, sleep: '{{ pause }}'}", review: "also sets sleep, which a Conn3x handler can't carry"},
		{handler: "systemd: {name: app, state: restarted, sleep: 5}", review: "also sets sleep, which a Conn3x handler can't carry"},
		{handler: "service: {name: app, state: restarted, pattern: app}", review: "also sets pattern,"},
		{handler: "service: {name: app, state: started}", review: `sets state to "started" rather than restarted or reloaded`},
		{handler: "service: {state: restarted}", review: "without a service name"},
		{handler: "apt: {update_cache: true}", review: "runs apt rather than restarting or reloading a service"},
		{handler: "command: exportfs -ra", review: "runs command rather than restarting"},
		{handler: "include_tasks: tasks/restart.yml", review: "runs other tasks, from tasks/restart.yml"},
	} {
		res := convertString(t, "- hosts: all\n  tasks:\n    - copy: {dest: /etc/a, content: x, mode: '0644'}\n      notify: h\n  handlers:\n    - name: h\n      "+tc.handler+"\n")
		hcl := string(res.HCL)
		switch {
		case tc.note != "":
			if len(res.Notes) != 1 || !strings.Contains(res.Notes[0].Reason, tc.note) || strings.Contains(hcl, "handler.h") {
				t.Errorf("%s: notes %+v\n%s", tc.handler, res.Notes, hcl)
			}
		case tc.review != "":
			// The handler and the task that notifies it.
			if len(res.Review) != 2 || !strings.Contains(res.Review[0].Reason+res.Review[1].Reason, tc.review) {
				t.Errorf("%s: review %+v", tc.handler, res.Review)
			}
		default:
			if len(res.Review) != 0 || !strings.Contains(hcl, "handler.h") || !strings.Contains(hcl, tc.hcl) {
				t.Errorf("%s: review %+v\n%s", tc.handler, res.Review, hcl)
			}
		}
	}
}

// geerlingguy.solr's handler: a when on a boolean role default and a
// sleep, which converts as the handler's when with the sleep dropped.
func TestRoleHandlerWhenAndSleep(t *testing.T) {
	res, err := ConvertRole(writeRole(t, map[string]string{
		"defaults/main.yml": "solr_service_name: solr\nsolr_restart_handler_enabled: true\n",
		"tasks/main.yml":    "- copy: {dest: /etc/solr.conf, content: x}\n  notify: restart solr\n",
		"handlers/main.yml": "- name: restart solr\n  service:\n    name: \"{{ solr_service_name }}\"\n    state: restarted\n    sleep: 5\n  when: solr_restart_handler_enabled\n",
	}))
	if err != nil {
		t.Fatal(err)
	}
	hcl := string(res.Files["main.circuit.hcl"])
	for _, want := range []string{"when = var.solr_restart_handler_enabled", "Ansible's sleep is dropped", "name   = var.solr_service_name", "handler.restart_solr"} {
		if !strings.Contains(hcl, want) {
			t.Errorf("missing %s in\n%s", want, hcl)
		}
	}
	if len(res.Review) != 0 {
		t.Errorf("review %+v", res.Review)
	}
}
