// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"strings"
	"testing"
)

// The steps added to import in #1782, each found on the host: the id is
// the one a plan writes, and the state is in sync with what's there.
func TestWinImportMoreFound(t *testing.T) {
	sids := map[string]any{`.\svc_app`: "S-1-5-21-1-2-3-1001"}
	for typ, c := range map[string]struct {
		args    string
		answers map[string]any
		id      string
	}{
		"conn3x_windows_environment": {`{"name":"JAVA_HOME","value":"C:\\jdk"}`,
			map[string]any{"read_env.ps1": map[string]any{"exists": true, "kind": "String", "value": `C:\jdk`}}, ":windows_environment:JAVA_HOME:"},
		"conn3x_windows_path": {`{"element":"C:\\jdk\\bin","scope":"user"}`,
			map[string]any{"read_env.ps1": map[string]any{"exists": true, "value": `C:\Windows;c:\JDK\bin\`}}, ":windows_path:C:\\jdk\\bin:user"},
		"conn3x_windows_share": {`{"name":"Finance","path":"D:\\Shares\\Finance"}`,
			map[string]any{"read_share.ps1": map[string]any{"exists": true, "path": `d:\shares\finance\`, "sids": map[string]any{}}}, ":windows_share:Finance:D:\\Shares\\Finance"},
		"conn3x_windows_dns_record": {`{"zone":"corp.example.com","name":"www","type":"A","values":["192.0.2.10"]}`,
			map[string]any{"read_dns_record.ps1": map[string]any{"zone": true, "values": "192.0.2.10", "ttl": 3600}}, ":windows_dns_record:corp.example.com:www:A"},
		"conn3x_windows_choco_package": {`{"name":"git"}`,
			map[string]any{"read_choco_package.ps1": map[string]any{"chocolatey": true, "installed": true, "version": "2.44.0"}}, ":windows_choco_package:git"},
		"conn3x_windows_optional_feature": {`{"name":"TelnetClient"}`,
			map[string]any{"read_optional_feature.ps1": map[string]any{"exists": true, "state": "Enabled"}}, ":windows_optional_feature:TelnetClient"},
		"conn3x_windows_hostname": {`{"name":"web01"}`,
			map[string]any{"read_hostname.ps1": map[string]any{"running": "WEB01", "pending": "WEB01"}}, ":windows_hostname"},
		"conn3x_windows_timezone": {`{"name":"utc"}`,
			map[string]any{"read_timezone.ps1": map[string]any{"current": "UTC", "known": true}}, ":windows_timezone"},
		"conn3x_windows_firewall_profile": {`{"name":"public","enabled":true}`,
			map[string]any{"read_firewall_profile.ps1": map[string]any{"Enabled": "True", "Inbound": "Block", "Outbound": "Allow"}}, ":windows_firewall_profile:public"},
		"conn3x_windows_user_right": {`{"name":"SeServiceLogonRight","principals":[".\\svc_app"]}`,
			map[string]any{"read_user_right.ps1": map[string]any{"holders": []any{"S-1-5-21-1-2-3-1001"}, "sids": sids}}, ":windows_user_right:SeServiceLogonRight"},
		"conn3x_windows_audit_policy": {`{"subcategory":"Logon","failure":true}`,
			map[string]any{"read_audit_policy.ps1": map[string]any{"flags": 2}}, ":windows_audit_policy:Logon"},
		"conn3x_windows_security_policy": {`{"section":"System Access","key":"MinimumPasswordLength","value":"14"}`,
			map[string]any{"read_security_policy.ps1": winSeceditExport("14")}, ":windows_security_policy:System Access:MinimumPasswordLength"},
		"conn3x_windows_pagefile": {`{"drive":"D","initial_size":4096,"maximum_size":8192}`,
			map[string]any{"read_pagefile.ps1": map[string]any{"automatic": false, "drive_type": 3, "settings": []any{map[string]any{"name": `D:\pagefile.sys`, "initial": 4096, "maximum": 8192}}}}, ":windows_pagefile:D"},
		"conn3x_windows_volume": {`{"disk_unique_id":"DATA1","drive_letter":"D","label":"Data"}`,
			map[string]any{"read_volume.ps1": winVolumeAnswer("D", "Data")}, ":windows_volume::DATA1"},
	} {
		t.Run(typ, func(t *testing.T) {
			h := newWinFakeHost(t)
			for script, a := range c.answers {
				h.on(script, a)
			}
			state, err := ReadExisting(context.Background(), typ, winSysImportID(h, c.args))
			if err != nil {
				t.Fatal(err)
			}
			if !winSynced(t, state) || !strings.HasSuffix(state.GetAttr("id").AsString(), c.id) {
				t.Errorf("state %#v", state)
			}
		})
	}
}

// A different hostname, time zone, profile or right isn't missing: it
// imports out of sync, and the plan shows the change.
func TestWinImportMoreAlwaysThere(t *testing.T) {
	h := newWinFakeHost(t)
	h.on("read_hostname.ps1", map[string]any{"running": "WIN-ABC", "pending": "WIN-ABC"})
	state, err := ReadExisting(context.Background(), "conn3x_windows_hostname", winSysImportID(h, `{"name":"web01"}`))
	if err != nil || winSynced(t, state) {
		t.Errorf("hostname: %v %#v", err, state)
	}
	h.on("read_user_right.ps1", map[string]any{"holders": []any{}, "sids": map[string]any{`.\svc_app`: "S-1-5-21-1-2-3-1001"}})
	state, err = ReadExisting(context.Background(), "conn3x_windows_user_right", winSysImportID(h, `{"name":"SeServiceLogonRight","principals":[".\\svc_app"]}`))
	if err != nil || winSynced(t, state) {
		t.Errorf("user right: %v %#v", err, state)
	}
}

func TestWinImportMoreMissing(t *testing.T) {
	for typ, c := range map[string]struct {
		args, script string
		answer       any
		what         string
	}{
		"conn3x_windows_environment":      {`{"name":"JAVA_HOME","value":"x"}`, "read_env.ps1", map[string]any{"exists": false}, "the machine environment variable JAVA_HOME"},
		"conn3x_windows_path":             {`{"element":"C:\\jdk\\bin"}`, "read_env.ps1", map[string]any{"exists": true, "value": `C:\Windows`}, `C:\jdk\bin in the machine Path`},
		"conn3x_windows_share":            {`{"name":"Finance","path":"D:\\Shares\\Finance"}`, "read_share.ps1", map[string]any{"exists": false}, "share Finance"},
		"conn3x_windows_certificate":      {`{"path":"C:\\certs\\ca.cer","store_name":"Root"}`, "read_certificate.ps1", map[string]any{"in_store": false, "thumbprint": "AB12"}, `the certificate in C:\certs\ca.cer in its LocalMachine\Root store`},
		"conn3x_windows_dns_record":       {`{"zone":"corp.example.com","name":"www","type":"A","values":["192.0.2.10"]}`, "read_dns_record.ps1", map[string]any{"zone": true}, "A records for www in zone corp.example.com"},
		"conn3x_windows_choco_package":    {`{"name":"git"}`, "read_choco_package.ps1", map[string]any{"chocolatey": true, "installed": false}, "Chocolatey package git"},
		"conn3x_windows_optional_feature": {`{"name":"TelnetClient"}`, "read_optional_feature.ps1", map[string]any{"exists": true, "state": "Disabled"}, "optional feature TelnetClient enabled"},
		"conn3x_windows_volume":           {`{"disk_number":1,"drive_letter":"D"}`, "read_volume.ps1", winVolumeRaw(), "drive D: on disk 1"},
	} {
		t.Run(typ, func(t *testing.T) {
			h := newWinFakeHost(t)
			h.on(c.script, c.answer)
			_, err := ReadExisting(context.Background(), typ, winSysImportID(h, c.args))
			if err == nil || !strings.Contains(err.Error(), "web1 doesn't have "+c.what) {
				t.Errorf("err = %v", err)
			}
			if len(h.sent(c.script)) != 1 {
				t.Errorf("asked the host %d times", len(h.sent(c.script)))
			}
		})
	}
}

// A .cer imports with the file's thumbprint and hash, so the read after it
// finds the certificate; a .pfx is refused before the host is asked, since
// its certificate is behind password_wo.
func TestWinImportCertificate(t *testing.T) {
	h := newWinFakeHost(t)
	h.on("read_certificate.ps1", map[string]any{"in_store": true, "file_exists": true, "file_sha256": "abc", "thumbprint": "AB12"})
	state, err := ReadExisting(context.Background(), "conn3x_windows_certificate", winSysImportID(h, `{"path":"C:\\certs\\ca.cer","store_name":"Root"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !winSynced(t, state) || state.GetAttr("thumbprint").AsString() != "AB12" || state.GetAttr("file_sha256").AsString() != "abc" {
		t.Errorf("state %#v", state)
	}
	if !state.GetAttr("password_wo").IsNull() {
		t.Error("password_wo in state")
	}
	sent := h.sent("read_certificate.ps1")
	if len(sent) != 3 || sent[0]["from_file"] != true || sent[1]["from_file"] != false || sent[2]["from_file"] != true {
		t.Errorf("reads: %v", sent)
	}

	h = newWinFakeHost(t)
	_, err = ReadExisting(context.Background(), "conn3x_windows_certificate", winSysImportID(h, `{"path":"C:\\certs\\web.PFX","store_name":"My"}`))
	if err == nil || !strings.Contains(err.Error(), "can't import") || !strings.Contains(err.Error(), "password_wo") {
		t.Errorf("pfx: %v", err)
	}
	if len(h.sent("read_certificate.ps1")) != 0 {
		t.Error("asked the host about a .pfx")
	}
	if _, err := ReadExisting(context.Background(), "conn3x_windows_certificate", winSysImportID(h, `{"path":"C:\\certs\\web.pfx","store_name":"My","password_wo":"s3cret"}`)); err == nil || !strings.Contains(err.Error(), "can't hold password_wo") {
		t.Errorf("an ID with the password: %v", err)
	}
}

// A share on another folder is refused at import, as an apply would.
func TestWinImportShareOtherFolder(t *testing.T) {
	h := newWinFakeHost(t)
	h.on("read_share.ps1", map[string]any{"exists": true, "path": `E:\Other`})
	_, err := ReadExisting(context.Background(), "conn3x_windows_share", winSysImportID(h, `{"name":"Finance","path":"D:\\Shares\\Finance"}`))
	if err == nil || !strings.Contains(err.Error(), `share Finance is E:\Other, not D:\Shares\Finance`) {
		t.Errorf("err = %v", err)
	}
	// An adopted share is deleted with its step, as a made one is.
	_, prior, err := importPrior("conn3x_windows_share", winSysImportID(h, `{"name":"Finance","path":"D:\\Shares\\Finance"}`))
	if err != nil || prior.GetAttr("on_remove").AsString() != onRemoveDelete {
		t.Errorf("on_remove: %v %#v", err, prior.GetAttr("on_remove"))
	}
}
