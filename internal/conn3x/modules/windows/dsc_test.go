// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package windows

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// The Environment resource as read_dsc_resource.ps1 answers for it.
func envResource() map[string]any {
	return map[string]any{
		"wsman": true, "versions": []string{"1.1"}, "name": "Environment", "module": "PSDesiredStateConfiguration", "module_version": "1.1",
		"properties": []map[string]any{
			{"name": "Name", "type": "String", "key": true, "required": true},
			{"name": "Value", "type": "String"},
			{"name": "Ensure", "type": "String"},
			{"name": "Path", "type": "Boolean"},
			{"name": "Target", "type": "StringArray"},
			{"name": "PsDscRunAsCredential", "type": "Instance", "class": "MSFT_Credential"},
			{"name": "Count", "type": "UInt32"},
			{"name": "Offset", "type": "SInt8"},
			{"name": "Ratio", "type": "Real64"},
			{"name": "When", "type": "DateTime"},
			{"name": "Letter", "type": "Char16"},
			{"name": "Pairs", "type": "InstanceArray", "class": "MSFT_KeyValuePair"},
		},
	}
}

func resolveEnv(t *testing.T, d DSC) DSCResource {
	t.Helper()
	r, err := ResolveDSC(context.Background(), &fake{answers: []map[string]any{ok(envResource())}}, d)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestDSCValidate(t *testing.T) {
	good := DSC{Resource: "Environment", Module: "PSDesiredStateConfiguration", Properties: map[string]any{"Name": "A"}}
	if err := good.Validate(); err != nil {
		t.Error(err)
	}
	for _, d := range []DSC{
		{Resource: "Env*", Module: "PSDesiredStateConfiguration"},
		{Resource: "Environment", Module: "PSDesired*"},
		{Resource: "Environment", Module: "M", Version: "latest"},
		{Resource: "Environment", Module: "M", Properties: map[string]any{"Na me": "x"}},
		{Resource: "Environment; Remove-Item", Module: "M"},
	} {
		if err := d.Validate(); err == nil {
			t.Errorf("%+v passed", d)
		}
	}
}

func TestResolveDSC(t *testing.T) {
	ctx := context.Background()
	d := DSC{Resource: "Environment", Module: "PSDesiredStateConfiguration", Version: "1.1"}
	f := &fake{answers: []map[string]any{ok(envResource())}}
	r, err := ResolveDSC(ctx, f, d)
	if err != nil || r.Name != "Environment" || r.ModuleVersion != "1.1" || len(r.Properties) != 12 || !r.HasEnsure() {
		t.Fatalf("%+v, %v", r, err)
	}
	if a := args(f, 0); a["resource"] != "Environment" || a["module"] != "PSDesiredStateConfiguration" || a["version"] != "1.1" {
		t.Errorf("sent %v", a)
	}
	for answer, want := range map[string]map[string]any{
		"Install-Module -Name xMod":             {"wsman": true, "versions": []string{}},
		"only in version 1.0, 2.0, not 9.1.0":   {"wsman": true, "versions": []string{"1.0", "2.0"}},
		"WinRM HTTP listener on port 5985":      {"wsman": false, "port": "5985"},
		"composite resource":                    {"wsman": true, "composite": true},
		"the host's answer wasn't valid":        {"versions": []string{}},
		"the host's answer wasn't valid ":       {"wsman": true, "name": "Env; x", "module": "m"},
		"the host's answer wasn't valid  ":      {"wsman": true, "name": "E", "module": "m", "properties": []map[string]any{{"name": "a b"}}},
		"Conn3x doesn't install modules, so in": {"wsman": true},
	} {
		d := DSC{Resource: "Environment", Module: "xMod"}
		if strings.Contains(answer, "9.1.0") {
			d.Version = "9.1.0"
		}
		_, err := ResolveDSC(ctx, &fake{answers: []map[string]any{ok(want)}}, d)
		if err == nil || !strings.Contains(err.Error(), strings.TrimSpace(answer)) {
			t.Errorf("%v: %v", want, err)
		}
	}
}

// Every value is checked against the type the resource declares and sent in
// the form -as reads exactly; a name it doesn't declare is refused, with the
// list it does.
func TestTypeDSC(t *testing.T) {
	r := resolveEnv(t, DSC{Resource: "Environment", Module: "PSDesiredStateConfiguration"})
	d := DSC{Resource: "Environment", Module: "PSDesiredStateConfiguration", Properties: map[string]any{
		"name": "APP", "Path": "yes", "Target": []any{"Process", json.Number("7")}, "Count": json.Number("4294967295"),
		"Offset": "-128", "Ratio": json.Number("0.5"), "When": "2026-01-02T15:04:05Z", "Letter": "x", "Ensure": "Present",
	}}
	p, err := TypeDSC(d, r, []string{"PsDscRunAsCredential"})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]dscProp{}
	for _, x := range p.props {
		got[x.Name] = x
	}
	want := map[string]dscProp{
		"Name":   {Name: "Name", Type: "String", Values: []any{"APP"}},
		"Path":   {Name: "Path", Type: "Boolean", Values: []any{true}},
		"Target": {Name: "Target", Type: "String", Array: true, Values: []any{"Process", "7"}},
		"Count":  {Name: "Count", Type: "UInt32", Values: []any{"4294967295"}},
		"Offset": {Name: "Offset", Type: "SInt8", Values: []any{"-128"}},
		"Ratio":  {Name: "Ratio", Type: "Real64", Values: []any{"0.5"}},
		"When":   {Name: "When", Type: "DateTime", Values: []any{"2026-01-02T15:04:05Z"}},
		"Letter": {Name: "Letter", Type: "Char16", Values: []any{"x"}},
		"Ensure": {Name: "Ensure", Type: "String", Values: []any{"Present"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("typed\n%+v\nwant\n%+v", got, want)
	}
	if !reflect.DeepEqual(p.Keys(), []string{"name"}) {
		t.Errorf("keys %v", p.Keys())
	}

	for msg, props := range map[string]map[string]any{
		"Environment has no property Colour; it declares Count, Ensure, Letter, Name, Offset, Pairs, Path, PsDscRunAsCredential, Ratio, Target, Value, When": {"Name": "A", "Colour": "red"},
		"Environment needs Name":                          {"Value": "x"},
		"are the same property":                           {"Name": "A", "NAME": "B"},
		`property Path: "maybe" isn't a Boolean`:          {"Name": "A", "Path": "maybe"},
		"property Ensure: is a String, not true or false": {"Name": "A", "Ensure": true},
		`"4294967296" isn't a UInt32`:                     {"Name": "A", "Count": json.Number("4294967296")},
		`"1.5" isn't a UInt32`:                            {"Name": "A", "Count": json.Number("1.5")},
		`"-1" isn't a UInt32`:                             {"Name": "A", "Count": "-1"},
		`"0x10" isn't a UInt32`:                           {"Name": "A", "Count": "0x10"},
		`"-129" isn't a SInt8`:                            {"Name": "A", "Offset": "-129"},
		`isn't a DateTime as RFC 3339 writes it`:          {"Name": "A", "When": "1/2/2026"},
		`"xy" isn't a Char16`:                             {"Name": "A", "Letter": "xy"},
		"is one String, not a list":                       {"Name": []any{"A"}},
		"is a credential; set it in credentials_wo":       {"Name": "A", "PsDscRunAsCredential": "u"},
		"InstanceArray of MSFT_KeyValuePair":              {"Name": "A", "Pairs": "x"},
		"has a NUL":                                       {"Name": "A\x00"},
	} {
		_, err := TypeDSC(DSC{Resource: "Environment", Properties: props}, r, nil)
		if err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("%v: %v, want %q", props, err, msg)
		}
	}
	if _, err := TypeDSC(DSC{Properties: map[string]any{"Name": "A"}}, r, []string{"Value"}); err == nil || !strings.Contains(err.Error(), "Value isn't a credential") {
		t.Errorf("a string as a credential: %v", err)
	}

	abs := p.Absent(r)
	if len(abs.props) != 2 || abs.props[0].Name != "Name" || abs.props[1].Name != "Ensure" || abs.props[1].Values[0] != "Absent" {
		t.Errorf("absent %+v", abs.props)
	}
}

// Awkward strings travel as JSON data to the fixed script, so each arrives
// exactly as written and no value is in the script's text.
func TestDSCValuesTravelAsData(t *testing.T) {
	r := resolveEnv(t, DSC{Resource: "Environment", Module: "PSDesiredStateConfiguration"})
	awkward := []string{`$(Remove-Item C:\ -Recurse)`, "it's \"quoted\"", "back`tick`n", "two\r\nlines\n", `@{a=1}; exit`, "'; Set-Content x y; '", "é ✓ \u2028"}
	for _, v := range awkward {
		p, err := TypeDSC(DSC{Properties: map[string]any{"Name": "A", "Value": v, "Target": []any{v}}}, r, nil)
		if err != nil {
			t.Fatal(err)
		}
		f := &fake{answers: []map[string]any{ok(map[string]any{"in_sync": true, "got": true, "current": map[string]any{"Value": []string{v}}})}}
		s, err := TestDSC(context.Background(), f, r, p)
		if err != nil {
			t.Fatal(err)
		}
		if f.sent[0]["script"] != script("read_dsc.ps1").Body {
			t.Fatalf("%q: the script isn't read_dsc.ps1 as embedded", v)
		}
		got := map[string]any{}
		for _, x := range args(f, 0)["properties"].([]any) {
			x := x.(map[string]any)
			got[x["name"].(string)] = x["list"].([]any)[0]
		}
		if got["Value"] != v || got["Target"] != v {
			t.Errorf("sent %q, want %q", got, v)
		}
		if s.Current["Value"] != v {
			t.Errorf("current %q, want %q", s.Current["Value"], v)
		}
	}
}

// Get's answer: lists joined, a property Get left out or returned null
// missing, by the step's spelling; no Get at all is nil.
func TestDSCGetOutput(t *testing.T) {
	r := resolveEnv(t, DSC{Resource: "Environment", Module: "PSDesiredStateConfiguration"})
	p, err := TypeDSC(DSC{Properties: map[string]any{"name": "A", "target": []any{"Machine", "Process"}, "Value": "v"}}, r, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := &fake{answers: []map[string]any{ok(map[string]any{"in_sync": false, "got": true, "current": map[string]any{"Name": []string{"A"}, "Target": []string{"Machine", "Process"}, "Value": nil, "Other": []string{"x"}}})}}
	s, err := TestDSC(context.Background(), f, r, p)
	if err != nil || s.InSync || !reflect.DeepEqual(s.Current, map[string]string{"name": "A", "target": "Machine, Process"}) {
		t.Errorf("%+v, %v", s, err)
	}
	s, err = TestDSC(context.Background(), &fake{answers: []map[string]any{ok(map[string]any{"in_sync": true, "got": false, "current": map[string]any{}})}}, r, p)
	if err != nil || !s.InSync || s.Current != nil {
		t.Errorf("no Get: %+v, %v", s, err)
	}
	if _, err := TestDSC(context.Background(), &fake{answers: []map[string]any{ok(map[string]any{"current": map[string]any{}})}}, r, p); err == nil {
		t.Error("an answer without in_sync passed")
	}
}

// Credentials go only to apply_dsc.ps1, by the resource's spelling, and a
// password the resource echoes in an error doesn't come back.
func TestApplyDSCCredentials(t *testing.T) {
	ctx := context.Background()
	r := resolveEnv(t, DSC{Resource: "Environment", Module: "PSDesiredStateConfiguration"})
	creds := map[string]DSCCredential{"psdscrunascredential": {User: `LAB\svc`, Password: "s3ntinel-dsc-pw"}}
	p, err := TypeDSC(DSC{Properties: map[string]any{"Name": "A"}}, r, credentialKeys(creds))
	if err != nil {
		t.Fatal(err)
	}
	f := &fake{answers: []map[string]any{ok(map[string]any{"in_sync": true, "changed": true, "reboot": true, "got": false})}}
	s, err := ApplyDSC(ctx, f, r, p, creds)
	if err != nil || !s.Changed || !s.Reboot || !s.InSync {
		t.Fatalf("%+v, %v", s, err)
	}
	sent := args(f, 0)["credentials"].([]any)[0].(map[string]any)
	if sent["name"] != "PsDscRunAsCredential" || sent["user"] != `LAB\svc` || sent["password"] != "s3ntinel-dsc-pw" {
		t.Errorf("sent %v", sent)
	}
	if !strings.HasPrefix(f.sent[0]["script"].(string), "param($A)") || !strings.Contains(f.sent[0]["script"].(string), "-Method Set") {
		t.Error("credentials went to a script other than apply_dsc.ps1")
	}
	f = &fake{answers: []map[string]any{{"ok": false, "error": "logon failure for s3ntinel-dsc-pw"}}}
	if _, err := ApplyDSC(ctx, f, r, p, creds); err == nil || strings.Contains(err.Error(), "s3ntinel-dsc-pw") {
		t.Errorf("error: %v", err)
	}
	if _, err := ApplyDSC(ctx, &fake{}, r, p, map[string]DSCCredential{"Value": {User: "u"}}); err == nil || !strings.Contains(err.Error(), "isn't a credential property") {
		t.Errorf("a string property as a credential: %v", err)
	}
	if _, err := ApplyDSC(ctx, &fake{}, r, p, map[string]DSCCredential{"PsDscRunAsCredential": {}}); err == nil || !strings.Contains(err.Error(), "needs a user") {
		t.Errorf("no user: %v", err)
	}
}

func credentialKeys(c map[string]DSCCredential) []string {
	var out []string
	for k := range c {
		out = append(out, k)
	}
	return out
}
