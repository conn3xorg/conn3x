// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/zclconf/go-cty/cty"
	ctyjson "github.com/zclconf/go-cty/cty/json"

	"github.com/opentofu/opentofu/internal/conn3x/importid"
	"github.com/opentofu/opentofu/internal/conn3x/modules/container"
	"github.com/opentofu/opentofu/internal/conn3x/modules/file"
	"github.com/opentofu/opentofu/internal/conn3x/modules/firewall"
	"github.com/opentofu/opentofu/internal/conn3x/modules/mount"
	"github.com/opentofu/opentofu/internal/conn3x/modules/mysql"
	"github.com/opentofu/opentofu/internal/conn3x/modules/nm"
	"github.com/opentofu/opentofu/internal/conn3x/modules/pkg"
	"github.com/opentofu/opentofu/internal/conn3x/modules/postgresql"
	"github.com/opentofu/opentofu/internal/conn3x/modules/selinux"
	"github.com/opentofu/opentofu/internal/conn3x/modules/service"
	"github.com/opentofu/opentofu/internal/conn3x/modules/sshkey"
	"github.com/opentofu/opentofu/internal/conn3x/modules/storage"
	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
	"github.com/opentofu/opentofu/internal/providers"
	"github.com/opentofu/opentofu/internal/tfdiags"
)

// A step with import = true adopts what is already on a host. The circuit
// lowering writes an import block whose ID is JSON (see conn3x_import.go in
// internal/configs):
//
//	{"v":1,"key":"web1","ssh":{...},"args":{"path":"/etc/motd"},"write_only":true}
//
// ssh says how to reach the host, args are the step's own arguments except
// content, and write_only says the content goes to content_wo, so the
// import must keep it out of state too.

const importVersion = importid.Version

type importID struct {
	V         int                        `json:"v"`
	Key       string                     `json:"key"`
	SSH       json.RawMessage            `json:"ssh"`
	Args      map[string]json.RawMessage `json:"args"`
	WriteOnly bool                       `json:"write_only"`
}

// importable maps each resource type a step can adopt to what names the
// object in its id, and how to tell whether the host has it after a read.
// A resource whose read reports only in_sync can't tell a missing object
// from a different one, so it asks the host with probe before the read.
var importable = map[string]struct {
	id     func(state cty.Value) []string
	exists func(read cty.Value) bool
	what   string
	probe  func(ctx context.Context, h *hostConn, prior cty.Value) (bool, error)
}{
	"conn3x_file":      {pathID(""), notNull, "file %s", nil},
	"conn3x_directory": {pathID("directory"), notNull, "directory %s", nil},
	"conn3x_link":      {pathID("link"), notNull, "link %s", nil},
	"conn3x_package":   {nameID("package", nil), observed("installed_version"), "package %s", nil},
	"conn3x_service":   {nameID("service", service.Unit), observed("running"), "service %s", nil},
	"conn3x_user":      {nameID("user", nil), observed("uid"), "user %s", nil},
	"conn3x_group":     {nameID("group", nil), observed("gid"), "group %s", nil},

	"conn3x_authorized_key": {authorizedKeyID, notNull, "the key in %s's authorized_keys", hasAuthorizedKey},
	"conn3x_cron":           {nameID("cron", nil), notNull, "cron job %s", hasCron},
	"conn3x_timer":          {nameID("timer", nil), notNull, "timer %s", hasTimer},
	"conn3x_sysctl":         {nameID("sysctl", nil), notNull, "kernel parameter %s", hasSysctl},
	"conn3x_mount":          {pathID("mount"), notNull, "mount %s", hasMount},
	"conn3x_repository":     {nameID("repository", nil), notNull, "repository %s", hasRepository},

	// Storage and the rest: what's adopted is what's there, and a plan
	// shows where it differs. A file system with another type, or a group
	// missing a PV, plans the change, which force still guards.
	"conn3x_filesystem":         {keysID("filesystem", "device"), notNull, "a file system on %s", hasFilesystem},
	"conn3x_lvm_volume_group":   {nameID("lvm_volume_group", nil), notNull, "volume group %s", hasVolumeGroup},
	"conn3x_lvm_logical_volume": {keysID("lvm_logical_volume", "vg", "name"), notNull, "logical volume %s", hasLogicalVolume},
	"conn3x_container":          {nameID("container", nil), notNull, "container %s", hasContainer},
	"conn3x_nm_connection":      {nameID("nm_connection", nil), notNull, "NetworkManager connection %s", hasNMConnection},

	"conn3x_postgresql_database": {nameID("postgresql_database", nil), notNull, "PostgreSQL database %s", hasPgDatabase},
	"conn3x_postgresql_role":     {nameID("postgresql_role", nil), notNull, "PostgreSQL role %s", hasPgRole},

	// A MySQL account is its name and host together: app@localhost and
	// app@% are two accounts, so both are in the id.
	"conn3x_mysql_database": {nameID("mysql_database", nil), notNull, "MySQL database %s", hasMysqlDatabase},
	"conn3x_mysql_user":     {keysID("mysql_user", "name", "host"), notNull, "", hasMysqlUser},

	"conn3x_windows_file":           {pathID(""), notNull, "file %s", nil},
	"conn3x_windows_directory":      {pathID("windows_directory"), notNull, "directory %s", nil},
	"conn3x_windows_service":        {nameID("windows_service", nil), notNull, "service %s", hasWinService},
	"conn3x_windows_registry_value": {keysID("windows_registry_value", "key", "name"), notNull, "registry value %s", hasWinRegistry},
	"conn3x_windows_feature":        {nameID("windows_feature", nil), notNull, "feature %s", hasWinFeature},
	"conn3x_windows_user":           {nameID("windows_user", nil), notNull, "local user %s", hasWinUser},
	"conn3x_windows_group":          {nameID("windows_group", nil), notNull, "local group %s", hasWinGroup},
	"conn3x_windows_package":        {keysID("windows_package", "product_code"), notNull, "MSI package %s", hasWinPackage},
	"conn3x_windows_firewall_rule":  {nameID("windows_firewall_rule", nil), notNull, "firewall rule %s", hasWinFirewallRule},
	"conn3x_windows_scheduled_task": {keysID("windows_scheduled_task", "path", "name"), notNull, "scheduled task %s", hasWinTask},
	"conn3x_windows_iis_app_pool":   {nameID("windows_iis_app_pool", nil), notNull, "IIS application pool %s", hasWinAppPool},
	"conn3x_windows_iis_site":       {nameID("windows_iis_site", nil), notNull, "IIS site %s", hasWinSite},
	"conn3x_windows_acl":            {pathID("windows_acl"), notNull, "file or folder %s", hasWinPath},
	"conn3x_windows_dns_client":     {keysID("windows_dns_client", "interface"), notNull, "network interface %s", hasWinInterface},
	"conn3x_windows_ad_ou":          {keysID("windows_ad_ou", "name", "path"), notNull, "organizational unit %s", hasWinADOU},
	"conn3x_windows_ad_group":       {nameID("windows_ad_group", nil), notNull, "Active Directory group %s", hasWinADGroup},
	"conn3x_windows_ad_user":        {nameID("windows_ad_user", nil), notNull, "Active Directory user %s", hasWinADUser},

	// Promotions and joins: what's adopted is that the host already is one.
	"conn3x_windows_ad_forest":            {keysID("windows_ad_forest", "domain_name"), notNull, "forest %s", hasWinForest},
	"conn3x_windows_ad_domain":            {keysID("windows_ad_domain", "domain_name"), notNull, "domain %s", hasWinChildDomain},
	"conn3x_windows_ad_domain_controller": {keysID("windows_ad_domain_controller", "domain_name"), notNull, "domain controller in %s", hasWinDC},
	"conn3x_windows_domain_membership":    {keysID("windows_domain_membership", "domain"), notNull, "membership of domain %s", hasWinMembership},

	// A volume is adopted only when the disk already holds the one
	// partition the step describes, with its letter and file system.
	"conn3x_windows_volume": {keysID("windows_volume", "disk_number", "disk_unique_id"), notNull, "", hasWinVolume},

	"conn3x_windows_environment":      {keysID("windows_environment", "name", "level"), notNull, "", hasWinEnv},
	"conn3x_windows_path":             {keysID("windows_path", "element", "scope"), notNull, "", hasWinPathEntry},
	"conn3x_windows_share":            {keysID("windows_share", "name", "path"), notNull, "", hasWinShare},
	"conn3x_windows_certificate":      {keysID("windows_certificate", "path", "store_location", "store_name"), notNull, "", hasWinCert},
	"conn3x_windows_dns_record":       {keysID("windows_dns_record", "zone", "name", "type"), notNull, "", hasWinDNSRecord},
	"conn3x_windows_choco_package":    {nameID("windows_choco_package", nil), notNull, "Chocolatey package %s", hasWinChoco},
	"conn3x_windows_optional_feature": {nameID("windows_optional_feature", nil), notNull, "optional feature %s enabled", hasWinOptionalFeature},

	// Like the hostname: a host always has each firewall profile, a time
	// zone, every user right, every audit subcategory, every security
	// policy key and page file settings, so a different one imports and
	// plans an update. A right
	// or subcategory Windows doesn't know, or a policy section secedit
	// doesn't export, fails the read.
	"conn3x_windows_hostname":         {singleID("windows_hostname"), notNull, "%s", nil},
	"conn3x_windows_timezone":         {singleID("windows_timezone"), notNull, "%s", nil},
	"conn3x_windows_firewall_profile": {keysID("windows_firewall_profile", "name"), notNull, "firewall profile %s", nil},
	"conn3x_windows_user_right":       {keysID("windows_user_right", "name"), notNull, "user right %s", nil},
	"conn3x_windows_pagefile":         {keysID("windows_pagefile", "drive"), notNull, "page file on drive %s", nil},
	"conn3x_windows_audit_policy":     {keysID("windows_audit_policy", "subcategory"), notNull, "audit policy subcategory %s", nil},
	"conn3x_windows_security_policy":  {keysID("windows_security_policy", "section", "key"), notNull, "security policy key %s", nil},

	// A host always has a hostname, time zone and locale, so there's
	// nothing to find first: a different one imports and plans an update.
	"conn3x_hostname": {singleID("hostname"), notNull, "%s", nil},
	"conn3x_timezone": {singleID("timezone"), notNull, "%s", nil},
	"conn3x_locale":   {singleID("locale"), notNull, "%s", nil},

	// A rule's id is all its fields, as planRule writes it.
	"conn3x_firewalld":        {keysID("firewalld", "zone", "service", "port"), notNull, "", hasFirewalld},
	"conn3x_ufw_rule":         {func(v cty.Value) []string { return keysID("ufw", ufwKeys(v)...)(v) }, notNull, "", hasUFWRule},
	"conn3x_selinux_boolean":  {keysID("selinux_boolean", "name"), notNull, "SELinux boolean %s", hasSELinuxBoolean},
	"conn3x_selinux_fcontext": {keysID("selinux_fcontext", "target"), notNull, "a local SELinux file context for %s", hasFcontext},
}

// importDeletes are the types whose on_remove defaults to delete at plan
// time (deleteByDefault), so an import must default it the same way.
var importDeletes = map[string]bool{"conn3x_authorized_key": true, "conn3x_cron": true, "conn3x_timer": true, "conn3x_firewalld": true, "conn3x_ufw_rule": true,
	"conn3x_windows_firewall_rule": true, "conn3x_windows_scheduled_task": true, "conn3x_windows_iis_app_pool": true, "conn3x_windows_iis_site": true,
	"conn3x_windows_share": true}

// ruleWhat says which rule a missing-object error is about, since no one
// part of a rule's id names it.
var ruleWhat = map[string]func(cty.Value) string{
	"conn3x_windows_volume": func(v cty.Value) string {
		disk := "disk " + stringOr(v.GetAttr("disk_unique_id"), "")
		if n := v.GetAttr("disk_number"); known(n) {
			disk = "disk " + n.AsBigFloat().Text('f', -1)
		}
		return "drive " + stringOr(v.GetAttr("drive_letter"), "") + ": on " + disk
	},
	"conn3x_firewalld": func(v cty.Value) string {
		what := "the firewalld rule allowing " + stringOr(v.GetAttr("service"), "") + stringOr(v.GetAttr("port"), "")
		if z := stringOr(v.GetAttr("zone"), ""); z != "" {
			what += " in zone " + z
		}
		return what
	},
	"conn3x_mysql_user": func(v cty.Value) string {
		u := mysqlUserFrom(v)
		return fmt.Sprintf("MySQL account '%s'@'%s'", u.Name, u.Host)
	},
	"conn3x_ufw_rule": func(v cty.Value) string {
		what := "the ufw rule " + v.GetAttr("action").AsString() + " " + stringOr(v.GetAttr("port"), "") + stringOr(v.GetAttr("app"), "")
		if from := stringOr(v.GetAttr("from"), ""); from != "" {
			what += " from " + from
		}
		return what
	},
	"conn3x_windows_environment": func(v cty.Value) string {
		return fmt.Sprintf("the %s environment variable %s", stringOr(v.GetAttr("level"), "machine"), v.GetAttr("name").AsString())
	},
	"conn3x_windows_path": func(v cty.Value) string {
		return fmt.Sprintf("%s in the %s Path", v.GetAttr("element").AsString(), stringOr(v.GetAttr("scope"), "machine"))
	},
	"conn3x_windows_share": func(v cty.Value) string { return "share " + v.GetAttr("name").AsString() },
	"conn3x_windows_certificate": func(v cty.Value) string {
		c := winCertFrom(v)
		return fmt.Sprintf("the certificate in %s in its %s\\%s store", c.Path, c.Location, c.Store)
	},
	"conn3x_windows_dns_record": func(v cty.Value) string {
		d := winDNSRecordFrom(v)
		return fmt.Sprintf("%s records for %s in zone %s", d.Type, d.Name, d.Zone)
	},
}

// keysID is the id planSynced writes for these key attributes.
func keysID(kind string, keys ...string) func(cty.Value) []string {
	return func(v cty.Value) []string {
		id := []string{kind}
		for _, k := range keys {
			id = append(id, keyString(v.GetAttr(k)))
		}
		return id
	}
}

// hasFirewalld: the running or the permanent firewall allows it; allowed
// in only one, it imports and plans an update.
func hasFirewalld(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	runtime, permanent, err := firewall.ReadFirewalld(ctx, h, firewalldFrom(v))
	return runtime || permanent, err
}

func hasUFWRule(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	return firewall.ReadUFW(ctx, h, ufwRuleFrom(v))
}

// hasSELinuxBoolean: the policy has the boolean. With SELinux off there is
// no /sys/fs/selinux, and the read that follows says so.
func hasSELinuxBoolean(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	f := "/sys/fs/selinux/booleans/" + v.GetAttr("name").AsString()
	res, err := h.Run(ctx, "test ! -d /sys/fs/selinux || test -e "+ssh.Quote(f), nil)
	return err == nil && res.ExitCode == 0, err
}

func hasFcontext(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	ty, err := selinux.ReadFcontext(ctx, h, fcontextFrom(v))
	return ty != "", err
}

// singleID names one-per-host settings by kind alone, as planSynced does
// with no keys.
func singleID(kind string) func(cty.Value) []string {
	return func(cty.Value) []string { return []string{kind} }
}

func authorizedKeyID(v cty.Value) []string {
	return []string{"authorized_key", v.GetAttr("user").AsString()}
}

// hasAuthorizedKey: the user exists and the key is already in the file.
func hasAuthorizedKey(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	loc, err := sshkey.Locate(ctx, h, v.GetAttr("user").AsString())
	if err != nil {
		return false, nil // no such user, as readAuthorizedKey treats it
	}
	content, err := sshkey.Read(ctx, h, loc)
	if err != nil {
		return false, err
	}
	edited, err := sshkey.Edit(content, v.GetAttr("key").AsString(), true)
	return err == nil && edited == content, err
}

func hasCron(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	a, err := file.Read(ctx, h, cronFrom(v).Path())
	return a.Exists, err
}

func hasTimer(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	u, err := service.Read(ctx, h, v.GetAttr("name").AsString()+".timer")
	return u.Exists, err
}

// hasSysctl: the kernel has the parameter. Its value and drop-in file are
// what the step then manages, so a different value plans a change.
func hasSysctl(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	res, err := h.Run(ctx, "sysctl -n -- "+ssh.Quote(v.GetAttr("name").AsString()), nil)
	return err == nil && res.ExitCode == 0, err
}

// hasPgDatabase: the server has a database of that name. Its owner and
// encoding are what the step then manages. Reading it runs psql as the
// postgres user, so it needs become = true, and says so without it.
func hasPgDatabase(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	s, err := postgresql.ReadDatabase(ctx, h, v.GetAttr("name").AsString())
	return s.Exists, err
}

// hasPgRole: the server has a role of that name. Its password stays as it
// is: password_wo never goes into an import ID, so the role keeps the one
// it has until a step sets one.
func hasPgRole(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	s, err := postgresql.ReadRole(ctx, h, v.GetAttr("name").AsString())
	return s.Exists, err
}

// hasMysqlDatabase: the server has a database of that name. Its charset and
// collation are what the step then manages. The client logs in as root over
// the server's socket, so it needs become = true, and says so without it.
func hasMysqlDatabase(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	s, err := mysql.ReadDatabase(ctx, h, v.GetAttr("name").AsString())
	return s.Exists, err
}

// hasMysqlUser: the server has the account, name and host together. Its
// password stays as it is until a step sets one, since password_wo never
// goes into an import ID.
func hasMysqlUser(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	s, err := mysql.ReadUser(ctx, h, mysqlUserFrom(v))
	return s.Exists, err
}

// hasMount: fstab has an entry for the path, or something is mounted there.
func hasMount(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	a, err := mount.Read(ctx, h, mountFrom(v))
	return a.Entry != "" || a.Mounted, err
}

// allNull reports whether v is null, or a list or tuple of nothing but
// nulls.
func allNull(v cty.Value) bool {
	if v.IsNull() {
		return true
	}
	if !v.IsKnown() || !v.CanIterateElements() {
		return false
	}
	for it := v.ElementIterator(); it.Next(); {
		if _, e := it.Element(); !e.IsNull() {
			return false
		}
	}
	return true
}

// hasFilesystem: the device holds a file system, of any type.
func hasFilesystem(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	a, err := storage.ReadFilesystem(ctx, h, filesystemFrom(v))
	return a.Type != "", err
}

func hasVolumeGroup(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	a, err := storage.ReadVolumeGroup(ctx, h, volumeGroupFrom(v))
	return a.Exists, err
}

func hasLogicalVolume(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	a, err := storage.ReadLogicalVolume(ctx, h, logicalVolumeFrom(v))
	return a.Exists, err
}

func hasContainer(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	a, err := container.Read(ctx, h, containerFrom(v))
	return a.Exists, err
}

// hasNMConnection: its keyfile is there, whoever wrote it.
func hasNMConnection(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	a, err := nm.Read(ctx, h, nmConnectionFrom(v))
	return a.Content != "", err
}

// hasRepository: any of the repository's files is there.
func hasRepository(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	family, err := h.packageFamily(ctx)
	if err != nil {
		return false, err
	}
	for path := range repoFrom(v).Files(family) {
		a, err := file.Read(ctx, h, path)
		if err != nil || a.Exists {
			return a.Exists, err
		}
	}
	return false, nil
}

func pathID(kind string) func(cty.Value) []string {
	return func(v cty.Value) []string {
		if kind == "" {
			return []string{v.GetAttr("path").AsString()}
		}
		return []string{kind, v.GetAttr("path").AsString()}
	}
}

func nameID(kind string, norm func(string) string) func(cty.Value) []string {
	return func(v cty.Value) []string {
		name := v.GetAttr("name").AsString()
		if norm != nil {
			name = norm(name)
		}
		return []string{kind, name}
	}
}

func notNull(v cty.Value) bool { return !v.IsNull() }

func observed(attr string) func(cty.Value) bool {
	return func(v cty.Value) bool { return !v.IsNull() && !v.GetAttr(attr).IsNull() }
}

func (p *Provider) ImportResourceState(ctx context.Context, req providers.ImportResourceStateRequest) providers.ImportResourceStateResponse {
	var resp providers.ImportResourceStateResponse
	state, key, what, diags := p.readExisting(ctx, req.TypeName, req.Target.ID)
	resp.Diagnostics = diags
	if what != "" {
		resp.Diagnostics = resp.Diagnostics.Append(tfdiags.Sourceless(tfdiags.Error,
			fmt.Sprintf("Nothing to import on %s", key),
			fmt.Sprintf("The step imports %s on %s, but %s doesn't have it, so there's nothing to adopt. "+
				"Remove %s from the step's import, or set import to the hosts that already have it; "+
				"Conn3x then creates it on the rest.", what, key, key, key)))
	}
	if resp.Diagnostics.HasErrors() {
		return resp
	}
	if gatedType(req.TypeName) {
		state = dressGate(state, cty.NullVal(cty.Bool), withOnlyIf(resourceTypes[req.TypeName].schema()).Block.ImpliedType())
	}
	resp.ImportedResources = []providers.ImportedResource{{TypeName: req.TypeName, State: state}}
	return resp
}

// ReadExisting reads what an import ID names on its host, the way an import
// does, for conn3x generate step: the state an import would adopt, or an
// error naming what the host doesn't have.
func ReadExisting(ctx context.Context, typeName, rawID string) (cty.Value, error) {
	state, key, what, diags := (&Provider{}).readExisting(ctx, typeName, rawID)
	if what != "" {
		return cty.NilVal, fmt.Errorf("%s doesn't have %s", key, what)
	}
	if err := diags.Err(); err != nil {
		return cty.NilVal, err
	}
	return state, nil
}

// readExisting reads the object an import ID names. When the host doesn't
// have it, what describes the object and the state is empty.
func (p *Provider) readExisting(ctx context.Context, typeName, rawID string) (state cty.Value, key, what string, diags tfdiags.Diagnostics) {
	kind, ok := importable[typeName]
	if !ok {
		return cty.NilVal, "", "", unsupported("importing " + typeName)
	}
	id, prior, err := importPrior(typeName, rawID)
	if err != nil {
		return cty.NilVal, "", "", diags.Append(tfdiags.Sourceless(tfdiags.Error, "Invalid import ID", err.Error()))
	}
	missing := func() (cty.Value, string, string, tfdiags.Diagnostics) {
		if describe, ok := ruleWhat[typeName]; ok {
			return cty.NilVal, id.Key, describe(prior), diags
		}
		return cty.NilVal, id.Key, fmt.Sprintf(kind.what, kind.id(prior)[len(kind.id(prior))-1]), diags
	}

	// Read here rather than leave it to the refresh that follows, so a
	// missing object gets an error that says what to do about it.
	ctx, done := p.withStop(ctx)
	defer done()
	if kind.probe != nil {
		h, err := dialConnection(ctx, prior.GetAttr("ssh"))
		if err != nil {
			return cty.NilVal, id.Key, "", diags.Append(attrError("ssh", err.Error()))
		}
		found, err := kind.probe(ctx, h, prior)
		if err != nil {
			return cty.NilVal, id.Key, "", diags.Append(err)
		}
		if !found {
			return missing()
		}
	}
	read := resourceTypes[typeName].read(ctx, providers.ReadResourceRequest{TypeName: typeName, PriorState: prior})
	diags = diags.Append(read.Diagnostics)
	if diags.HasErrors() {
		return cty.NilVal, id.Key, "", diags
	}
	if !kind.exists(read.NewState) {
		return missing()
	}
	state = adopted(typeName, read.NewState)
	if fill, ok := importFill[typeName]; ok {
		h, err := dialConnection(ctx, prior.GetAttr("ssh"))
		if err == nil {
			state, err = fill(ctx, h, state)
		}
		if err != nil {
			return cty.NilVal, id.Key, "", diags.Append(err)
		}
	}
	return state, id.Key, "", diags
}

// importPrior decodes an import ID into the state a read starts from.
func importPrior(typeName, raw string) (importID, cty.Value, error) {
	var id importID
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&id); err != nil {
		return id, cty.NilVal, fmt.Errorf("a step's import ID is JSON written by the circuit, and this one doesn't read: %w", err)
	}
	if id.V != importVersion {
		return id, cty.NilVal, fmt.Errorf("import ID version %d isn't one this Conn3x reads (it reads %d); was it written by a newer Conn3x?", id.V, importVersion)
	}
	if id.Key == "" || len(id.SSH) == 0 {
		return id, cty.NilVal, fmt.Errorf("import ID needs key and ssh")
	}
	attrs := map[string]json.RawMessage{"ssh": id.SSH}
	for k, v := range id.Args {
		if k == "ssh" || importid.LeftOut(k) {
			return id, cty.NilVal, fmt.Errorf("import ID args can't hold %s", k)
		}
		attrs[k] = v
	}
	// A dynamic argument, such as the earlier_revisions a circuit sets,
	// comes as plain JSON; cty's decoder wants its type alongside.
	for name, a := range resourceTypes[typeName].schema().Block.Attributes {
		raw, ok := attrs[name]
		if !ok || !a.Type.Equals(cty.DynamicPseudoType) {
			continue
		}
		t, err := ctyjson.ImpliedType(raw)
		if err != nil {
			return id, cty.NilVal, fmt.Errorf("import ID for %s: %s: %w", typeName, name, err)
		}
		tj, err := ctyjson.MarshalType(t)
		if err != nil {
			return id, cty.NilVal, err
		}
		attrs[name], _ = json.Marshal(map[string]json.RawMessage{"value": raw, "type": tj})
	}
	b, err := json.Marshal(attrs)
	if err != nil {
		return id, cty.NilVal, err
	}
	ty := resourceTypes[typeName].schema().Block.ImpliedType()
	// Attributes left out decode as null; an unknown one is an error.
	v, err := ctyjson.Unmarshal(b, ty)
	if err != nil {
		return id, cty.NilVal, fmt.Errorf("import ID for %s: %w", typeName, err)
	}
	// The step always sets its required arguments; reads and ids rely on them.
	var missing []string
	for name, a := range resourceTypes[typeName].schema().Block.Attributes {
		if a.Required && !importid.LeftOut(name) && v.GetAttr(name).IsNull() {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return id, cty.NilVal, fmt.Errorf("import ID for %s has no %s", typeName, strings.Join(missing, " or "))
	}
	if v.GetAttr("ssh").GetAttr("host").IsNull() {
		return id, cty.NilVal, fmt.Errorf("import ID has no ssh host")
	}
	vals := v.AsValueMap()
	// Revisions the circuit hands a step are strings, null until those
	// steps are in state; JSON's nulls carry no type, so give them that one,
	// or the plan after the import would see a change of type.
	if r, ok := vals["earlier_revisions"]; ok && !r.IsNull() && allNull(r) && r.Type().IsTupleType() {
		nulls := make([]cty.Value, r.LengthInt())
		for i := range nulls {
			nulls[i] = cty.NullVal(cty.String)
		}
		vals["earlier_revisions"] = cty.TupleVal(nulls)
	}
	if ty.HasAttribute("on_remove") && vals["on_remove"].IsNull() {
		vals["on_remove"] = cty.StringVal(defaultOnRemove)
		if importDeletes[typeName] && (typeName != "conn3x_authorized_key" || !keyExclusive(v)) { // as planAuthorizedKey
			vals["on_remove"] = cty.StringVal(onRemoveDelete)
		}
	}
	if typeName == "conn3x_package" && vals["state"].IsNull() {
		vals["state"] = cty.StringVal(string(pkg.Present)) // what planPackage defaults it to
	}
	if typeName == "conn3x_mysql_user" && vals["host"].IsNull() {
		vals["host"] = cty.StringVal("localhost") // what planMysqlUser defaults it to
	}
	if id.WriteOnly {
		if typeName == "conn3x_windows_file" {
			return id, cty.NilVal, fmt.Errorf("a windows_file step with content_wo can't import yet; import it with content, or leave import off and let the step write it")
		}
		if typeName != "conn3x_file" {
			return id, cty.NilVal, fmt.Errorf("write_only applies to files only")
		}
		// Make sure there is a key: the read hashes the content with it,
		// so the content itself never reaches state.
		if _, err := hmacKey(true); err != nil {
			return id, cty.NilVal, err
		}
		vals["content_hmac"] = cty.UnknownVal(cty.String)
	}
	vals["id"] = cty.StringVal(strings.Join(append([]string{hostPort(vals["ssh"])}, importable[typeName].id(cty.ObjectVal(vals))...), ":"))
	return id, cty.ObjectVal(vals), nil
}

// adopted is a freshly read object with the arguments the step sets but a
// read doesn't fill taken from the host, so a plan shows how the host
// differs from the step rather than how the step differs from nothing.
func adopted(typeName string, read cty.Value) cty.Value {
	if typeName != "conn3x_service" {
		return read
	}
	vals := read.AsValueMap()
	if !vals["state"].IsNull() {
		vals["state"] = cty.StringVal(string(service.Stopped))
		if vals["running"].True() {
			vals["state"] = cty.StringVal(string(service.Started))
		}
	}
	if !vals["enabled"].IsNull() {
		vals["enabled"] = vals["is_enabled"]
	}
	return cty.ObjectVal(vals)
}
