// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package windows

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/opentofu/opentofu/internal/conn3x/modules/windows/ps"
)

// DSC is one PowerShell DSC resource, run with Invoke-DscResource in Windows
// PowerShell 5.1, as Ansible's win_dsc runs it.
type DSC struct {
	Resource, Module string
	Version          string // "" for the newest installed
	// Properties are the resource's properties by name. Each value is a
	// string, a bool, a json.Number or a []any of those. They travel to the
	// host as JSON and never become PowerShell source.
	Properties map[string]any
}

// DSCCredential is a PSCredential property, made on the host from these.
type DSCCredential struct {
	User, Password string
}

var (
	dscName    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	dscModule  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	dscVersion = regexp.MustCompile(`^[0-9]+(\.[0-9]+){1,3}$`)
)

// Validate checks the step before anything reaches a host. The names go to
// Get-DscResource, which takes wildcards, so they must be plain names.
func (d DSC) Validate() error {
	switch {
	case !dscName.MatchString(d.Resource):
		return fmt.Errorf("resource_name %q must be a DSC resource's name, such as Environment: letters, digits and _", d.Resource)
	case !dscModule.MatchString(d.Module):
		return fmt.Errorf("module_name %q must be a module's name, such as PSDesiredStateConfiguration", d.Module)
	case d.Version != "" && !dscVersion.MatchString(d.Version):
		return fmt.Errorf("module_version %q must be a version such as 9.1.0", d.Version)
	}
	for name := range d.Properties {
		if !dscName.MatchString(name) {
			return fmt.Errorf("property %q isn't a DSC property name", name)
		}
	}
	return nil
}

// DSCProperty is a property the resource's CIM class declares, as
// Get-CimClass lists it.
type DSCProperty struct {
	Name     string `json:"name"`
	Type     string `json:"type"`  // the CimType, such as String, StringArray or UInt32
	Class    string `json:"class"` // the ReferenceClassName of an Instance, such as MSFT_Credential
	Key      bool   `json:"key"`
	Required bool   `json:"required"` // Key or Required
}

// DSCResource is the resource as the host has it.
type DSCResource struct {
	Name          string
	Module        string // "" for a binary resource, which Invoke-DscResource finds in PSDesiredStateConfiguration
	ModuleVersion string
	Properties    []DSCProperty
}

func (r DSCResource) property(name string) (DSCProperty, bool) {
	for _, p := range r.Properties {
		if strings.EqualFold(p.Name, name) {
			return p, true
		}
	}
	return DSCProperty{}, false
}

func (r DSCResource) names() string {
	out := make([]string, len(r.Properties))
	for i, p := range r.Properties {
		out[i] = p.Name
	}
	slices.SortFunc(out, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
	return strings.Join(out, ", ")
}

// HasEnsure reports whether the resource declares Ensure, which on_remove
// "absent" sets.
func (r DSCResource) HasEnsure() bool {
	_, ok := r.property("Ensure")
	return ok
}

// ResolveDSC finds the resource on the host and reads the properties it
// declares. A module or version that isn't installed is refused: Conn3x
// never installs one.
func ResolveDSC(ctx context.Context, r ps.Runner, d DSC) (DSCResource, error) {
	if err := d.Validate(); err != nil {
		return DSCResource{}, err
	}
	res, err := ps.Read(ctx, r, script("read_dsc_resource.ps1"), map[string]any{"resource": d.Resource, "module": d.Module, "version": d.Version})
	if err != nil {
		return DSCResource{}, err
	}
	var raw struct {
		WSMan         *bool         `json:"wsman"`
		Port          string        `json:"port"`
		Versions      []string      `json:"versions"`
		Composite     bool          `json:"composite"`
		Name          string        `json:"name"`
		Module        string        `json:"module"`
		ModuleVersion string        `json:"module_version"`
		Properties    []DSCProperty `json:"properties"`
	}
	if err := json.Unmarshal(res.Value, &raw); err != nil || raw.WSMan == nil {
		return DSCResource{}, fmt.Errorf("reading DSC resource %s: the host's answer wasn't valid", d.Resource)
	}
	install := "Install-Module -Name " + d.Module
	if d.Version != "" {
		install += " -RequiredVersion " + d.Version
	}
	switch {
	case !*raw.WSMan:
		return DSCResource{}, fmt.Errorf("Invoke-DscResource needs the WinRM HTTP listener on port %s, as Ansible's win_dsc does, and it isn't answering; run winrm quickconfig on the host", raw.Port)
	case raw.Composite:
		return DSCResource{}, fmt.Errorf("%s is a composite resource, which Invoke-DscResource can't run", d.Resource)
	case raw.Name == "" && len(raw.Versions) == 0:
		return DSCResource{}, fmt.Errorf("the host has no DSC resource %s in module %s; Conn3x doesn't install modules, so install it first, such as with %s", d.Resource, d.Module, install)
	case raw.Name == "":
		return DSCResource{}, fmt.Errorf("the host has %s %s only in version %s, not %s; install it first, such as with %s", d.Module, d.Resource, strings.Join(raw.Versions, ", "), d.Version, install)
	case !dscName.MatchString(raw.Name) || raw.Module != "" && !dscModule.MatchString(raw.Module) || raw.ModuleVersion != "" && !dscVersion.MatchString(raw.ModuleVersion):
		return DSCResource{}, fmt.Errorf("reading DSC resource %s: the host's answer wasn't valid", d.Resource)
	}
	for _, p := range raw.Properties {
		if !dscName.MatchString(p.Name) {
			return DSCResource{}, fmt.Errorf("reading DSC resource %s: the host's answer wasn't valid", d.Resource)
		}
	}
	return DSCResource{Name: raw.Name, Module: raw.Module, ModuleVersion: raw.ModuleVersion, Properties: raw.Properties}, nil
}

// dscTypes are the CIM types windows_dsc can set, and the bits of each
// integer type: 0 for one that isn't an integer.
var dscTypes = map[string]int{
	"Boolean": 0, "String": 0, "Char16": 0, "DateTime": 0, "Real32": 0, "Real64": 0,
	"SInt8": 8, "UInt8": 8, "SInt16": 16, "UInt16": 16, "SInt32": 32, "UInt32": 32, "SInt64": 64, "UInt64": 64,
}

// dscProp is a property ready for the host: its name as the resource spells
// it, the type of each element, and the values in a form PowerShell's -as
// turns into that type exactly, such as "42" for a UInt32.
type dscProp struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Array  bool   `json:"array"`
	Values []any  `json:"list"` // not "values", which a .NET dictionary also has as a property
}

// DSCProps are the properties typed for one resource.
type DSCProps struct {
	props []dscProp
	given map[string]string // the resource's spelling to the step's
	keys  []string          // the step's spelling of each Key property
}

// Keys lists the Key properties the step sets, as the step spells them.
func (p DSCProps) Keys() []string { return p.keys }

// TypeDSC checks every property against what the resource declares and
// converts each value to its declared type, as Ansible's win_dsc builds its
// argument spec from the CIM class. credentials names the properties set as
// PSCredentials.
func TypeDSC(d DSC, r DSCResource, credentials []string) (DSCProps, error) {
	out := DSCProps{given: map[string]string{}}
	seen := map[string]string{}
	names := make([]string, 0, len(d.Properties))
	for n := range d.Properties {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range append(names, credentials...) {
		decl, ok := r.property(n)
		if !ok {
			return DSCProps{}, fmt.Errorf("%s has no property %s; it declares %s", r.Name, n, r.names())
		}
		if prev, dup := seen[strings.ToLower(decl.Name)]; dup {
			return DSCProps{}, fmt.Errorf("%s and %s are the same property", prev, n)
		}
		seen[strings.ToLower(decl.Name)] = n
		out.given[decl.Name] = n
		if decl.Key {
			out.keys = append(out.keys, n)
		}
	}
	for _, c := range credentials {
		if decl, _ := r.property(c); decl.Class != "MSFT_Credential" {
			return DSCProps{}, fmt.Errorf("%s isn't a credential: it's a %s; put it in properties", c, decl.Type)
		}
	}
	for _, decl := range r.Properties {
		if _, ok := seen[strings.ToLower(decl.Name)]; decl.Required && !ok {
			return DSCProps{}, fmt.Errorf("%s needs %s, which is a key or required property", r.Name, decl.Name)
		}
	}
	for _, n := range names {
		decl, _ := r.property(n)
		p, err := typeDSCValue(decl, d.Properties[n])
		if err != nil {
			return DSCProps{}, fmt.Errorf("property %s: %w", n, err)
		}
		out.props = append(out.props, p)
	}
	return out, nil
}

func typeDSCValue(decl DSCProperty, v any) (dscProp, error) {
	elem, array := strings.CutSuffix(decl.Type, "Array")
	switch {
	case decl.Class == "MSFT_Credential":
		return dscProp{}, errors.New("is a credential; set it in credentials_wo")
	case elem == "Instance" || elem == "Reference":
		return dscProp{}, fmt.Errorf("is a %s of %s, which windows_dsc can't set", decl.Type, decl.Class)
	}
	bits, ok := dscTypes[elem]
	if !ok {
		return dscProp{}, fmt.Errorf("is a %s, which windows_dsc can't set", decl.Type)
	}
	values, isList := v.([]any)
	if !isList {
		values = []any{v}
	} else if !array {
		return dscProp{}, fmt.Errorf("is one %s, not a list", elem)
	}
	out := dscProp{Name: decl.Name, Type: elem, Array: array, Values: make([]any, len(values))}
	for i, e := range values {
		c, err := dscScalar(elem, bits, e)
		if err != nil {
			return dscProp{}, err
		}
		out.Values[i] = c
	}
	return out, nil
}

// dscScalar checks one value against a CIM type, and returns a bool for a
// Boolean and a string PowerShell's -as reads exactly for anything else.
func dscScalar(typ string, bits int, v any) (any, error) {
	var s string
	switch x := v.(type) {
	case bool:
		if typ != "Boolean" {
			return nil, fmt.Errorf("is a %s, not true or false", typ)
		}
		return x, nil
	case json.Number:
		s = x.String()
	case string:
		s = x
	default:
		return nil, fmt.Errorf("holds a %T; a value is a string, number or bool, or a list of them", v)
	}
	if strings.ContainsRune(s, 0) {
		return nil, errors.New("has a NUL")
	}
	bad := fmt.Errorf("%q isn't a %s", s, typ)
	switch {
	case typ == "Boolean":
		// The strings Ansible's boolean() takes.
		switch strings.ToLower(s) {
		case "true", "yes", "on", "y", "t", "1":
			return true, nil
		case "false", "no", "off", "n", "f", "0":
			return false, nil
		}
		return nil, bad
	case typ == "String":
		return s, nil
	case typ == "Char16":
		if len(utf16.Encode([]rune(s))) != 1 {
			return nil, bad
		}
		return s, nil
	case typ == "DateTime":
		if _, err := time.Parse(time.RFC3339, s); err != nil {
			return nil, fmt.Errorf("%q isn't a DateTime as RFC 3339 writes it, such as 2026-01-02T15:04:05Z", s)
		}
		return s, nil
	case typ == "Real32" || typ == "Real64":
		size := 64
		if typ == "Real32" {
			size = 32
		}
		f, err := strconv.ParseFloat(s, size)
		if err != nil {
			return nil, bad
		}
		return strconv.FormatFloat(f, 'g', -1, size), nil
	case strings.HasPrefix(typ, "U"):
		n, err := strconv.ParseUint(s, 10, bits)
		if err != nil {
			return nil, bad
		}
		return strconv.FormatUint(n, 10), nil
	default:
		n, err := strconv.ParseInt(s, 10, bits)
		if err != nil {
			return nil, bad
		}
		return strconv.FormatInt(n, 10), nil
	}
}

// Absent is the properties on_remove "absent" sends: the key and required
// ones, with Ensure set to Absent.
func (p DSCProps) Absent(r DSCResource) DSCProps {
	out := DSCProps{given: p.given, keys: p.keys}
	for _, x := range p.props {
		if decl, _ := r.property(x.Name); decl.Required && !strings.EqualFold(x.Name, "Ensure") {
			out.props = append(out.props, x)
		}
	}
	decl, _ := r.property("Ensure")
	out.props = append(out.props, dscProp{Name: decl.Name, Type: "String", Values: []any{"Absent"}})
	return out
}

// DSCState is what the resource's Test and Get said.
type DSCState struct {
	InSync bool
	// Current holds what Get returned for each property the step sets, by
	// the step's spelling, with a list's items joined by ", ". It's nil when
	// Get failed: Get is only for showing, so its failure isn't the step's.
	Current map[string]string
	Reboot  bool // Set asked for a restart
	Changed bool // Set ran
}

func dscArgs(r DSCResource, p DSCProps) map[string]any {
	props := p.props
	if props == nil {
		props = []dscProp{}
	}
	return map[string]any{"resource": r.Name, "module": r.Module, "module_version": r.ModuleVersion, "properties": props}
}

func (p DSCProps) parse(res ps.Result, what string) (DSCState, error) {
	var raw struct {
		InSync  *bool                `json:"in_sync"`
		Changed bool                 `json:"changed"`
		Reboot  bool                 `json:"reboot"`
		Current map[string]*[]string `json:"current"`
		Got     bool                 `json:"got"`
	}
	if err := json.Unmarshal(res.Value, &raw); err != nil || raw.InSync == nil {
		return DSCState{}, fmt.Errorf("%s: the host's answer wasn't valid", what)
	}
	s := DSCState{InSync: *raw.InSync, Changed: raw.Changed, Reboot: raw.Reboot}
	if raw.Got {
		s.Current = map[string]string{}
		for name, v := range raw.Current {
			given, ok := p.given[name]
			if ok && v != nil {
				s.Current[given] = strings.Join(*v, ", ")
			}
		}
	}
	return s, nil
}

// TestDSC runs the resource's Test, which decides whether the step is in
// sync, and its Get, for the values to show.
func TestDSC(ctx context.Context, r ps.Runner, res DSCResource, p DSCProps) (DSCState, error) {
	out, err := ps.Read(ctx, r, script("read_dsc.ps1"), dscArgs(res, p))
	if err != nil {
		return DSCState{}, err
	}
	return p.parse(out, "testing DSC resource "+res.Name)
}

// ApplyDSC runs Test, then Set when Test says the host differs, then Test
// again, all with the credentials, which only an apply sends.
func ApplyDSC(ctx context.Context, r ps.Runner, res DSCResource, p DSCProps, credentials map[string]DSCCredential) (DSCState, error) {
	args := dscArgs(res, p)
	creds := []map[string]string{}
	names := make([]string, 0, len(credentials))
	for n := range credentials {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		decl, ok := res.property(n)
		c := credentials[n]
		if !ok || decl.Class != "MSFT_Credential" {
			return DSCState{}, fmt.Errorf("%s isn't a credential property of %s", n, res.Name)
		}
		if c.User == "" || strings.ContainsRune(c.User+c.Password, 0) {
			return DSCState{}, fmt.Errorf("credential %s needs a user, and neither may hold a NUL", n)
		}
		creds = append(creds, map[string]string{"name": decl.Name, "user": c.User, "password": c.Password})
	}
	args["credentials"] = creds
	out, err := ps.Apply(ctx, r, script("apply_dsc.ps1"), args, 30*time.Minute)
	if err != nil {
		return DSCState{}, scrub(err, credentials)
	}
	return p.parse(out, "running DSC resource "+res.Name)
}

// scrub keeps a password a resource echoed in its error out of the error.
func scrub(err error, credentials map[string]DSCCredential) error {
	msg := err.Error()
	for _, c := range credentials {
		if c.Password != "" {
			msg = strings.ReplaceAll(msg, c.Password, "(password)")
		}
	}
	if msg == err.Error() {
		return err
	}
	return errors.New(msg)
}
