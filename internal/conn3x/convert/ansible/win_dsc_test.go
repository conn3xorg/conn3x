// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"
)

func TestConvertWinDSC(t *testing.T) {
	for task, want := range map[string][]string{
		`ansible.windows.win_dsc: {resource_name: Environment, Name: APP_MODE, Value: blue, Ensure: Present}`: {
			"windows_dsc {", `resource_name = "Environment"`, `module_name   = "PSDesiredStateConfiguration"`,
			`Name   = "APP_MODE"`, `Value  = "blue"`, `Ensure = "Present"`,
		},
		// YAML's types carry over; item_name is win_dsc's alias for Name.
		`win_dsc: {resource_name: windowsfeature, item_name: Web-Server, IncludeAllSubFeature: true, module_version: latest}`: {
			`resource_name = "WindowsFeature"`, `Name                 = "Web-Server"`, `IncludeAllSubFeature = true`,
		},
		`win_dsc: {resource_name: Registry, Key: 'HKEY_LOCAL_MACHINE\SOFTWARE\App', ValueName: Level, ValueType: Dword, ValueData: [1], module_version: 1.1}`: {
			`Key       = "HKEY_LOCAL_MACHINE\\SOFTWARE\\App"`, `ValueData = [1]`, `module_version = "1.1"`,
		},
	} {
		res := convertString(t, "- hosts: all\n  tasks:\n    - "+task+"\n")
		hcl := string(res.HCL)
		if res.Converted != 1 {
			t.Errorf("%s: converted %d, review %+v:\n%s", task, res.Converted, res.Review, hcl)
			continue
		}
		for _, w := range want {
			if !strings.Contains(hcl, w) {
				t.Errorf("%s: no %q in:\n%s", task, w, hcl)
			}
		}
	}
	for task, reason := range map[string]string{
		`win_dsc: {resource_name: xWebsite, Name: a}`: "needs its module_name",
		`win_dsc: {resource_name: Registry, Key: 'HKCU\App', ValueName: a, PsDscRunAsCredential_username: u, PsDscRunAsCredential_password: p}`: "sets credential PsDscRunAsCredential, which goes in windows_dsc's credentials_wo",
		`win_dsc: {resource_name: Environment, Name: A, Value: '{{ v }}'}`:                                                                      "Value refers to \"v\"",
		`win_dsc: {resource_name: Script, GetScript: '@{}'}`:                                                                                    "use windows_powershell",
		`win_dsc: {resource_name: Environment}`:                                                                                                 "sets no properties",
		`win_dsc: {resource_name: Environment, Name: {a: b}}`:                                                                                   "isn't a plain value",
	} {
		res := convertString(t, "- hosts: all\n  tasks:\n    - "+task+"\n")
		if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, reason) {
			t.Errorf("%s: converted %d, review %+v", task, res.Converted, res.Review)
		}
	}
	// A password never reaches the HCL.
	res := convertString(t, "- hosts: all\n  tasks:\n    - win_dsc: {resource_name: Service, Name: a, Credential_username: u, Credential_password: s3ntinel-dsc}\n")
	if strings.Contains(string(res.HCL), "s3ntinel-dsc") {
		t.Errorf("the password reached the HCL:\n%s", res.HCL)
	}
}
