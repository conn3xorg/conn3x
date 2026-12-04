// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"strings"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/conn3x/modules/windows"
)

// The Windows reads report only whether a host matches, so a missing
// object and a different one look alike after them. These ask the host
// first, for import.

func hasWinService(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	exists, _, err := windows.ServiceInSync(ctx, h.raw(), winServiceFrom(v))
	return exists, err
}

// hasWinRegistry asks for the value's hash only: its data may be secret.
func hasWinRegistry(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	a, err := windows.ReadRegistry(ctx, h.raw(), winRegistryFrom(v, ""), true)
	return a.Exists, err
}

// hasWinFeature: the feature is installed. Its sub-features and tools are
// what the step then manages.
func hasWinFeature(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	installed, _, err := windows.FeatureInSync(ctx, h.raw(), windows.Feature{Name: v.GetAttr("name").AsString()})
	return installed, err
}

func hasWinUser(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	a, err := windows.ReadUser(ctx, h.raw(), v.GetAttr("name").AsString())
	return a.Exists, err
}

// hasWinPackage: Windows lists the product code as installed. The .msi
// it came from isn't checked, so source, url and sha256 are what a later
// reinstall would use.
func hasWinPackage(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	return windows.PackageInstalled(ctx, h.raw(), v.GetAttr("product_code").AsString())
}

func hasWinFirewallRule(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	a, err := windows.ReadFirewallRule(ctx, h.raw(), v.GetAttr("name").AsString())
	return a.Exists, err
}

func hasWinTask(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	a, err := windows.ReadTask(ctx, h.raw(), winTaskFrom(v))
	return a.Exists, err
}

// hasWinAppPool and hasWinSite: a host without IIS has neither.
func hasWinAppPool(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	a, err := windows.ReadAppPool(ctx, h.raw(), v.GetAttr("name").AsString())
	return a.Installed && a.Exists, err
}

func hasWinSite(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	a, err := windows.ReadSite(ctx, h.raw(), v.GetAttr("name").AsString())
	return a.Installed && a.Exists, err
}

// hasWinPath: an ACL step's file or folder is there, and not behind a
// link, which the step won't follow. Its rules are what the step manages.
func hasWinPath(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	s, err := windows.ReadPath(ctx, h.raw(), v.GetAttr("path").AsString(), nil, false)
	return (s.Kind == "file" || s.Kind == "directory") && s.LinkOnWay == "", err
}

// hasWinInterface: the network interface is there. Its DNS servers are
// what the step manages.
func hasWinInterface(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	a, err := windows.ReadDNSClient(ctx, h.raw(), winDNSClientFrom(v))
	return a.Found, err
}

// hasWinADOU and hasWinADGroup run on a domain controller, as the steps do.
func hasWinADOU(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	a, err := windows.ReadOU(ctx, h.raw(), winADOUFrom(v))
	return a.Exists, err
}

func hasWinADGroup(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	a, err := windows.ReadADGroup(ctx, h.raw(), winADGroupFrom(v))
	return a.Exists, err
}

// hasWinADUser: the domain has the user. Its password stays as it is until
// a step sets one, since password_wo never goes into an import ID.
func hasWinADUser(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	a, err := windows.ReadADUser(ctx, h.raw(), winADUserFrom(v))
	return a.Exists, err
}

func hasWinGroup(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	a, err := windows.ReadGroup(ctx, h.raw(), winGroupFrom(v))
	return a.Exists, err
}

// importFill adds to an import's state what the read leaves out but the
// step sets, so the first plan compares the host with the step.
var importFill = map[string]func(context.Context, *hostConn, cty.Value) (cty.Value, error){
	"conn3x_windows_file":        fillWinFile,
	"conn3x_windows_certificate": fillWinCert,
}

// fillWinFile reads the file's content, which a windows_file read never
// does: without it, an adopted file plans an update that changes nothing
// but still fires its handlers. The read's hash must match what it got.
func fillWinFile(ctx context.Context, h *hostConn, v cty.Value) (cty.Value, error) {
	path := v.GetAttr("path").AsString()
	content, err := windows.ReadFileContent(ctx, h.raw(), path)
	if err != nil {
		return cty.NilVal, err
	}
	if sum := v.GetAttr("sha256"); known(sum) && sum.AsString() != digest(content) {
		return cty.NilVal, fmt.Errorf("%s changed while it was being imported; plan again", path)
	}
	vals := v.AsValueMap()
	vals["content"] = cty.StringVal(content)
	return cty.ObjectVal(vals), nil
}

// hasWinForest and the three below: the host is already what the step
// would make it, by the same test a refresh uses. A promotion still
// waiting for its reboot counts, as it does for in_sync.
func hasWinForest(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	a, err := windows.ReadForest(ctx, h.raw())
	return winForestFrom(v).Matches(a), err
}

func hasWinChildDomain(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	a, err := windows.ReadForest(ctx, h.raw())
	return winChildDomainFrom(v).Matches(a), err
}

func hasWinDC(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	a, err := windows.ReadForest(ctx, h.raw())
	return winDCFrom(v).Matches(a), err
}

func hasWinMembership(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	a, err := windows.ReadForest(ctx, h.raw())
	return winMembershipFrom(v).Matches(a), err
}

func hasWinEnv(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	e := winEnvFrom(v)
	a, err := windows.ReadEnv(ctx, h.raw(), e.Name, e.User)
	return a.Exists, err
}

// hasWinPathEntry: Path has the folder. The step owns that one folder,
// not the rest of Path.
func hasWinPathEntry(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	p := winPathFrom(v)
	a, err := windows.ReadEnv(ctx, h.raw(), "Path", p.User)
	p.Absent = false
	return p.Matches(a), err
}

// hasWinShare: the share is there, on the step's folder. One on another
// folder is refused here, as an apply would refuse it, rather than adopted
// and then failed.
func hasWinShare(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	s := winShareFrom(v)
	a, err := windows.ReadShare(ctx, h.raw(), s)
	if err != nil || !a.Exists {
		return false, err
	}
	if !strings.EqualFold(strings.TrimRight(a.Path, `\`), strings.TrimRight(s.Path, `\`)) {
		return false, fmt.Errorf("share %s is %s, not %s; a share's folder can't change in place, so set path to %s or pick another name", s.Name, a.Path, s.Path, a.Path)
	}
	return true, nil
}

// hasWinCert: the store has the certificate the file holds. A .pfx is
// refused: its certificate can only be read with password_wo, which never
// goes into an import ID, so no secret reaches state.
func hasWinCert(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	c := winCertFrom(v)
	if c.PFX() {
		return false, fmt.Errorf("a windows_certificate step for a .pfx or .p12 can't import: its certificate can only be read with password_wo, which stays out of import IDs and state. Leave import off, and the step's apply imports %s with the password", c.Path)
	}
	a, err := windows.ReadCertificateFile(ctx, h.raw(), c)
	return a.InStore, err
}

// hasWinDNSRecord: the zone has the name with at least one record of the
// type. Its values and TTL are what the step then manages.
func hasWinDNSRecord(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	a, err := windows.ReadDNSRecord(ctx, h.raw(), winDNSRecordFrom(v))
	return a.Zone && len(a.Values) > 0, err
}

// hasWinChoco: Chocolatey has the package installed, at any version.
func hasWinChoco(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	a, err := windows.ReadChoco(ctx, h.raw(), v.GetAttr("name").AsString())
	return a.Installed, err
}

// hasWinOptionalFeature: the feature is on, or waiting for a reboot to be.
func hasWinOptionalFeature(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	on, _, err := windows.OptionalFeatureInSync(ctx, h.raw(), windows.OptionalFeature{Name: v.GetAttr("name").AsString()})
	return on, err
}

// fillWinCert records the thumbprint and hash an apply would have: a read
// looks only for the thumbprint state already has.
func fillWinCert(ctx context.Context, h *hostConn, v cty.Value) (cty.Value, error) {
	c := winCertFrom(v)
	a, err := windows.ReadCertificateFile(ctx, h.raw(), c)
	if err != nil {
		return cty.NilVal, err
	}
	vals := v.AsValueMap()
	vals["thumbprint"], vals["file_sha256"] = cty.StringVal(a.Thumbprint), cty.StringVal(a.FileSHA256)
	vals["in_sync"] = cty.BoolVal(c.Matches(a, a.FileSHA256))
	return cty.ObjectVal(vals), nil
}
