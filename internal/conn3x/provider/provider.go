// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

// Package provider is Conn3x's built-in provider. Its resources describe
// the state of hosts: files, packages, services and users.
package provider

import (
	"context"
	"fmt"
	"log"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/configs/configschema"
	"github.com/opentofu/opentofu/internal/providers"
	"github.com/opentofu/opentofu/internal/tfdiags"
)

// Provider implements providers.Interface in process.
type Provider struct {
	// stopped is cancelled by Stop, which is how OpenTofu passes on the
	// first Ctrl-C or SIGTERM: reads end, and no new step starts. Nil in
	// a Provider built bare.
	stopped context.Context
	stop    context.CancelFunc
	// killed is cancelled grace after Stop, ending the steps that were
	// left to finish. The second interrupt ends them sooner, through the
	// context OpenTofu passes to apply.
	killed context.Context
	kill   context.CancelFunc
	grace  time.Duration
	closed atomic.Bool

	// ran holds what this apply did, for a handler to tell whether a step
	// it watches ran; see holdBack.
	ran applyLog
}

// resourceType is everything the provider needs to serve one resource type.
type resourceType struct {
	schema   func() providers.Schema
	validate func(cty.Value) tfdiags.Diagnostics
	plan     func(providers.PlanResourceChangeRequest) providers.PlanResourceChangeResponse
	read     func(context.Context, providers.ReadResourceRequest) providers.ReadResourceResponse
	apply    func(context.Context, providers.ApplyResourceChangeRequest) providers.ApplyResourceChangeResponse
	upgrade  func(providers.UpgradeResourceStateRequest) providers.UpgradeResourceStateResponse
}

var resourceTypes = map[string]resourceType{
	"conn3x_file":                 {fileSchema, validateFile, planFile, readFile, applyFile, upgradeFile},
	"conn3x_package":              {packageSchema, validatePackage, planPackage, readPackage, applyPackage, upgradePackage},
	"conn3x_pip":                  {pipSchema, validatePip, planPip, readPip, applyPip, upgradeWith(pipSchema)},
	"conn3x_pipx":                 {pipxSchema, validatePipx, planPipx, readPipx, applyPipx, upgradeWith(pipxSchema)},
	"conn3x_npm":                  {npmSchema, validateNpm, planNpm, readNpm, applyNpm, upgradeWith(npmSchema)},
	"conn3x_gem":                  {gemSchema, validateGem, planGem, readGem, applyGem, upgradeWith(gemSchema)},
	"conn3x_service":              {serviceSchema, validateService, planService, readService, applyService, upgradeService},
	"conn3x_user":                 {userSchema, validateUser, planUser, readUser, applyUser, upgradeWith(userSchema)},
	"conn3x_service_action":       {serviceActionSchema, validateServiceAction, planServiceAction, readServiceAction, applyServiceAction, upgradeWith(serviceActionSchema)},
	"conn3x_command_action":       {commandActionSchema, validateCommandAction, planCommandAction, readServiceAction, applyCommandAction, upgradeWith(commandActionSchema)},
	"conn3x_command":              {commandSchema, validateCommand, planCommand, readCommand, applyCommand, upgradeWith(commandSchema)},
	"conn3x_directory":            {directorySchema, validateDirectory, planDirectory, readDirectory, applyDirectory, upgradeWith(directorySchema)},
	"conn3x_link":                 {linkSchema, validateLink, planLink, readLink, applyLink, upgradeWith(linkSchema)},
	"conn3x_line":                 {lineKind.schema, lineKind.validate, lineKind.plan, lineKind.read, lineKind.apply, upgradeWith(lineKind.schema)},
	"conn3x_block":                {blockKind.schema, blockKind.validate, blockKind.plan, blockKind.read, blockKind.apply, upgradeWith(blockKind.schema)},
	"conn3x_ini":                  {iniKind.schema, iniKind.validate, iniKind.plan, iniKind.read, iniKind.apply, upgradeWith(iniKind.schema)},
	"conn3x_xml_value":            {xmlValueKind.schema, xmlValueKind.validate, xmlValueKind.plan, xmlValueKind.read, xmlValueKind.apply, upgradeWith(xmlValueKind.schema)},
	"conn3x_json_value":           {jsonValueKind.schema, jsonValueKind.validate, jsonValueKind.plan, jsonValueKind.read, jsonValueKind.apply, upgradeWith(jsonValueKind.schema)},
	"conn3x_yaml_value":           {yamlValueKind.schema, yamlValueKind.validate, yamlValueKind.plan, yamlValueKind.read, yamlValueKind.apply, upgradeWith(yamlValueKind.schema)},
	"conn3x_replace":              {replaceKind.schema, replaceKind.validate, replaceKind.plan, replaceKind.read, replaceKind.apply, upgradeWith(replaceKind.schema)},
	"conn3x_htpasswd":             {htpasswdKind.schema, htpasswdKind.validate, planHtpasswd, htpasswdKind.read, applyHtpasswd, upgradeWith(htpasswdKind.schema)},
	"conn3x_limit":                {limitKind.schema, limitKind.validate, limitKind.plan, limitKind.read, limitKind.apply, upgradeWith(limitKind.schema)},
	"conn3x_pam_rule":             {pamRuleKind.schema, pamRuleKind.validate, pamRuleKind.plan, pamRuleKind.read, pamRuleKind.apply, upgradeWith(pamRuleKind.schema)},
	"conn3x_known_hosts":          {knownHostsSchema, validateKnownHosts, planKnownHosts, readKnownHosts, applyKnownHosts, upgradeWith(knownHostsSchema)},
	"conn3x_authorized_key":       {authorizedKeySchema, validateAuthorizedKey, planAuthorizedKey, readAuthorizedKey, applyAuthorizedKey, upgradeWith(authorizedKeySchema)},
	"conn3x_cron":                 {cronSchema, validateCron, planCron, readCron, applyCron, upgradeWith(cronSchema)},
	"conn3x_crontab":              {crontabSchema, validateCrontab, planCrontab, readCrontab, applyCrontab, upgradeWith(crontabSchema)},
	"conn3x_package_sources":      {packageSourcesSchema, validatePackageSources, planPackageSources, readPackageSources, applyPackageSources, upgradeWith(packageSourcesSchema)},
	"conn3x_rhel_subscription":    {rhelSubscriptionSchema, validateRHELSubscription, planRHELSubscription, readRHELSubscription, applyRHELSubscription, upgradeWith(rhelSubscriptionSchema)},
	"conn3x_realm_join":           {realmJoinSchema, validateRealmJoin, planRealmJoin, readRealmJoin, applyRealmJoin, upgradeWith(realmJoinSchema)},
	"conn3x_kernel_args":          {kernelArgsSchema, validateKernelArgs, planKernelArgs, readKernelArgs, applyKernelArgs, upgradeWith(kernelArgsSchema)},
	"conn3x_timer":                {timerSchema, validateTimer, planTimer, readTimer, applyTimer, upgradeWith(timerSchema)},
	"conn3x_acl":                  {aclSchema, validateACL, planACL, readACL, applyACL, upgradeWith(aclSchema)},
	"conn3x_file_capabilities":    {capsSchema, validateCaps, planCaps, readCaps, applyCaps, upgradeWith(capsSchema)},
	"conn3x_fetch":                {fetchSchema, validateFetch, planFetch, readFetch, applyFetch, upgradeWith(fetchSchema)},
	"conn3x_supervisor_program":   {supervisorSchema, validateSupervisor, planSupervisor, readSupervisor, applySupervisor, upgradeWith(supervisorSchema)},
	"conn3x_patch":                {patchSchema, validatePatch, planPatch, readPatch, applyPatch, upgradeWith(patchSchema)},
	"conn3x_uri":                  {uriSchema, validateURI, planURI, readURI, applyURI, upgradeWith(uriSchema)},
	"conn3x_sysctl":               {sysctlSchema, validateSysctl, planSysctl, readSysctl, applySysctl, upgradeWith(sysctlSchema)},
	"conn3x_debconf":              {debconfSchema, validateDebconf, planDebconf, readDebconf, applyDebconf, upgradeWith(debconfSchema)},
	"conn3x_test_container":       {testContainerSchema, validateTestContainer, planTestContainer, readTestContainer, applyTestContainer, upgradeWith(testContainerSchema)},
	"conn3x_package_hold":         {packageHoldSchema, validatePackageHold, planPackageHold, readPackageHold, applyPackageHold, upgradeWith(packageHoldSchema)},
	"conn3x_hostname":             {hostnameSchema, validateHostname, planHostname, readHostname, applyHostname, upgradeWith(hostnameSchema)},
	"conn3x_timezone":             {timezoneSchema, validateTimezone, planTimezone, readTimezone, applyTimezone, upgradeWith(timezoneSchema)},
	"conn3x_locale":               {localeSchema, validateLocale, planLocale, readLocale, applyLocale, upgradeWith(localeSchema)},
	"conn3x_locale_gen":           {localeGenSchema, validateLocaleGen, planLocaleGen, readLocaleGen, applyLocaleGen, upgradeWith(localeGenSchema)},
	"conn3x_firewalld":            {firewalldSchema, validateFirewalld, planRule("firewalld", []string{"zone", "service", "port", "rich_rule", "source"}), readFirewalld, applyFirewalld, upgradeWith(firewalldSchema)},
	"conn3x_ufw_settings":         {ufwSettingsSchema, validateUFWSettings, planUFWSettings, readUFWSettings, applyUFWSettings, upgradeWith(ufwSettingsSchema)},
	"conn3x_ufw_rule":             {ufwRuleSchema, validateUFWRule, planUFWRule, readUFWRule, applyUFWRule, upgradeWith(ufwRuleSchema)},
	"conn3x_iptables_rule":        {iptablesRuleSchema, validateIPTablesRule, planIPTablesRule, readIPTablesRule, applyIPTablesRule, upgradeWith(iptablesRuleSchema)},
	"conn3x_nftables":             {nftablesSchema, validateNftables, planNftables, readNftables, applyNftables, upgradeWith(nftablesSchema)},
	"conn3x_selinux_boolean":      {selinuxBooleanSchema, validateSELinuxBoolean, planSELinuxBoolean, readSELinuxBoolean, applySELinuxBoolean, upgradeWith(selinuxBooleanSchema)},
	"conn3x_selinux_fcontext":     {selinuxFcontextSchema, validateSELinuxFcontext, planSELinuxFcontext, readSELinuxFcontext, applySELinuxFcontext, upgradeWith(selinuxFcontextSchema)},
	"conn3x_selinux_port":         {selinuxPortSchema, validateSELinuxPort, planSELinuxPort, readSELinuxPort, applySELinuxPort, upgradeWith(selinuxPortSchema)},
	"conn3x_selinux_permissive":   {selinuxPermissiveSchema, validateSELinuxPermissive, planSELinuxPermissive, readSELinuxPermissive, applySELinuxPermissive, upgradeWith(selinuxPermissiveSchema)},
	"conn3x_selinux_mode":         {selinuxModeSchema, validateSELinuxMode, planSELinuxMode, readSELinuxMode, applySELinuxMode, upgradeWith(selinuxModeSchema)},
	"conn3x_repository":           {repositorySchema, validateRepository, planRepository, readRepository, applyRepository, upgradeWith(repositorySchema)},
	"conn3x_tls_private_key":      {tlsKeySchema, validateWith("path", func(v cty.Value) error { return tlsKeyFrom(v).Validate() }), planTLSKey, readTLSKey, applyTLSKey, upgradeWith(tlsKeySchema)},
	"conn3x_tls_dh_params":        {tlsDHParamsSchema, validateWith("path", func(v cty.Value) error { return tlsDHParamsFrom(v).Validate() }), planTLSDHParams, readTLSDHParams, applyTLSDHParams, upgradeWith(tlsDHParamsSchema)},
	"conn3x_ssh_certificate":      {sshCertificateSchema, validateWith("signing_key_path", validSSHCertificate), planSSHCertificate, readSSHCertificate, applySSHCertificate, upgradeWith(sshCertificateSchema)},
	"conn3x_ssh_keypair":          {sshKeypairSchema, validateWith("path", func(v cty.Value) error { return sshKeypairFrom(v).Validate() }), planSSHKeypair, readSSHKeypair, applySSHKeypair, upgradeWith(sshKeypairSchema)},
	"conn3x_tls_csr":              {tlsCSRSchema, validateWith("common_name", func(v cty.Value) error { return tlsCSRFrom(v).Validate() }), planTLSCSR, readTLSCSR, applyTLSCSR, upgradeWith(tlsCSRSchema)},
	"conn3x_tls_self_signed_cert": {tlsCertSchema, validateWith("common_name", func(v cty.Value) error { return tlsCertFrom(v).Validate() }), planTLSCert, readTLSCert, applyTLSCert, upgradeWith(tlsCertSchema)},
	"conn3x_download":             {downloadSchema, validateWith("url", func(v cty.Value) error { return downloadFrom(v).Validate() }), planDownload, readDownload, applyDownload, upgradeWith(downloadSchema)},
	"conn3x_archive":              {archiveSchema, validateWith("src", func(v cty.Value) error { return archiveFrom(v).Validate() }), planArchive, readArchive, applyArchive, upgradeWith(archiveSchema)},
	"conn3x_pack":                 {packSchema, validatePack, planPack, readPack, applyPack, upgradeWith(packSchema)},
	"conn3x_git":                  {gitSchema, validateGit, planGit, readGit, applyGit, upgradeWith(gitSchema)},
	"conn3x_modprobe":             {modprobeSchema, validateModprobe, planModprobe, readModprobe, applyModprobe, upgradeWith(modprobeSchema)},
	"conn3x_sudoers":              {sudoersSchema, validateWith("name", func(v cty.Value) error { return sudoersFrom(v).Validate() }), planSudoers, readSudoers, applySudoers, upgradeWith(sudoersSchema)},
	"conn3x_container":            {containerSchema, validateWith("name", func(v cty.Value) error { return containerFrom(v).Validate() }), planContainer, readContainer, applyContainer, upgradeWith(containerSchema)},
	"conn3x_container_image":      {containerImageSchema, validateWith("name", func(v cty.Value) error { return containerImageFrom(v).Validate() }), planContainerImage, readContainerImage, applyContainerImage, upgradeWith(containerImageSchema)},
	"conn3x_container_network":    {containerNetworkSchema, validateWith("name", func(v cty.Value) error { return containerNetworkFrom(v).Validate() }), planContainerNetwork, readContainerNetwork, applyContainerNetwork, upgradeWith(containerNetworkSchema)},
	"conn3x_container_volume":     {containerVolumeSchema, validateWith("name", func(v cty.Value) error { return containerVolumeFrom(v).Validate() }), planContainerVolume, readContainerVolume, applyContainerVolume, upgradeWith(containerVolumeSchema)},
	"conn3x_compose_project":      {composeProjectSchema, validateWith("project_dir", func(v cty.Value) error { return composeProjectFrom(v).Validate() }), planComposeProject, readComposeProject, applyComposeProject, upgradeWith(composeProjectSchema)},
	"conn3x_nm_connection":        {nmConnectionSchema, validateNMConnection, planNMConnection, readNMConnection, applyNMConnection, upgradeWith(nmConnectionSchema)},
	"conn3x_directory_copy":       {dircopySchema, validateDircopy, planDircopy, readDircopy, applyDircopy, upgradeWith(dircopySchema)},
	"conn3x_mount":                {mountSchema, validateMount, planMount, readMount, applyMount, upgradeWith(mountSchema)},
	"conn3x_script":               {scriptSchema, validateWith("program", validateScript), planScript, readScript, applyScript, upgradeWith(scriptSchema)},
	"conn3x_swap":                 {swapSchema, validateWith("path", func(v cty.Value) error { return swapFrom(v).Validate() }), planSwap, readSwap, applySwap, upgradeWith(swapSchema)},
	"conn3x_alternatives":         {alternativesSchema, validateWith("name", func(v cty.Value) error { return alternativeFrom(v).Validate() }), planAlternatives, readAlternatives, applyAlternatives, upgradeWith(alternativesSchema)},
	"conn3x_snap":                 {snapSchema, validateWith("name", validateSnap), planSnap, readSnap, applySnap, upgradeWith(snapSchema)},
	"conn3x_flatpak":              {flatpakSchema, validateFlatpak, planFlatpak, readFlatpak, applyFlatpak, upgradeWith(flatpakSchema)},
	"conn3x_filesystem":           storageTypes["conn3x_filesystem"],
	"conn3x_lvm_volume_group":     storageTypes["conn3x_lvm_volume_group"],
	"conn3x_lvm_logical_volume":   storageTypes["conn3x_lvm_logical_volume"],
	"conn3x_partition":            storageTypes["conn3x_partition"],
	"conn3x_luks_device":          {luksDeviceSchema, validateLUKSDevice, planLUKSDevice, readLUKSDevice, applyLUKSDevice, upgradeWith(luksDeviceSchema)},
	"conn3x_zfs_dataset":          {zfsDatasetSchema, validateZFSDataset, planZFSDataset, readZFSDataset, applyZFSDataset, upgradeWith(zfsDatasetSchema)},
	"conn3x_wait_for":             {waitForSchema, validateWaitFor, planWaitFor, readWaitFor, applyWaitFor, upgradeWith(waitForSchema)},
	"conn3x_reboot":               {rebootSchema, validateReboot, planReboot, readReboot, applyReboot, upgradeWith(rebootSchema)},
	"conn3x_eos_config":           {eosConfigSchema, validateEOSConfig, planEOSConfig, eosConfigKind.read, applyEOSConfig, upgradeWith(eosConfigSchema)},
	"conn3x_eos_hostname":         eosHostnameKind.entry(eosHostnameSchema, validateEOSHostname),
	"conn3x_eos_vlan":             eosVLANKind.entry(eosVLANSchema, validateEOSVLAN),
	"conn3x_eos_interface":        eosInterfaceKind.entry(eosInterfaceSchema, validateEOSInterface),
	"conn3x_eos_static_route":     eosStaticRouteKind.entry(eosStaticRouteSchema, validateEOSStaticRoute),
	"conn3x_eos_user":             {eosUserSchema, validateEOSUser, planEOSUser, eosUserKind.read, applyEOSUser, upgradeWith(eosUserSchema)},
	"conn3x_eos_commit":           {eosCommitSchema, func(cty.Value) tfdiags.Diagnostics { return nil }, planEOSCommit, readEOSCommit, applyEOSCommit, upgradeWith(eosCommitSchema)},
	"conn3x_junos_config":         {junosConfigSchema, validateJunosConfig, planJunosConfig, junosConfigKind.read, applyJunosConfig, upgradeWith(junosConfigSchema)},
	"conn3x_junos_hostname":       junosHostnameKind.entry(junosHostnameSchema, validateJunosHostname),
	"conn3x_junos_vlan":           junosVLANKind.entry(junosVLANSchema, validateJunosVLAN),
	"conn3x_junos_interface":      junosInterfaceKind.entry(junosInterfaceSchema, validateJunosInterface),
	"conn3x_junos_static_route":   junosStaticRouteKind.entry(junosStaticRouteSchema, validateJunosStaticRoute),
	"conn3x_junos_user":           {junosUserSchema, validateJunosUser, planJunosUser, junosUserKind.read, applyJunosUser, upgradeWith(junosUserSchema)},
	"conn3x_vyos_config":          {vyosConfigSchema, validateVyOSConfig, planVyOSConfig, vyosConfigKind.read, applyVyOSConfig, upgradeWith(vyosConfigSchema)},
	"conn3x_vyos_hostname":        vyosHostnameKind.entry(vyosHostnameSchema, validateVyOSHostname),
	"conn3x_vyos_interface":       vyosInterfaceKind.entry(vyosInterfaceSchema, validateVyOSInterface),
	"conn3x_vyos_static_route":    vyosStaticRouteKind.entry(vyosStaticRouteSchema, validateVyOSStaticRoute),
	"conn3x_vyos_user":            {vyosUserSchema, validateVyOSUser, planVyOSUser, vyosUserKind.read, applyVyOSUser, upgradeWith(vyosUserSchema)},
	"conn3x_vyos_commit":          vyosCommitTypes["conn3x_vyos_commit"],
	"conn3x_vyos_removals":        vyosCommitTypes["conn3x_vyos_removals"],
	"conn3x_ios_config":           {iosConfigSchema, validateIOSConfig, planIOSConfig, iosConfigKind.read, applyIOSConfig, upgradeWith(iosConfigSchema)},
	"conn3x_ios_hostname":         iosHostnameKind.entry(iosHostnameSchema, validateIOSHostname),
	"conn3x_ios_banner":           iosBannerKind.entry(iosBannerSchema, validateIOSBanner),
	"conn3x_ios_interface":        iosInterfaceKind.entry(iosInterfaceSchema, validateIOSInterface),
	"conn3x_ios_vlan":             iosVLANKind.entry(iosVLANSchema, validateIOSVLAN),
	"conn3x_ios_static_route":     iosStaticRouteKind.entry(iosStaticRouteSchema, validateIOSStaticRoute),
	"conn3x_ios_user":             {iosUserSchema, validateIOSUser, planIOSUser, iosUserKind.read, applyIOSUser, upgradeWith(iosUserSchema)},
	"conn3x_ios_commit":           iosCommitTypes["conn3x_ios_commit"],
	"conn3x_ios_removals":         iosCommitTypes["conn3x_ios_removals"],
	"conn3x_junos_commit":         junosCommitTypes["conn3x_junos_commit"],
	"conn3x_junos_removals":       junosCommitTypes["conn3x_junos_removals"],
	"conn3x_eos_removals":         {eosRemovalsSchema, func(cty.Value) tfdiags.Diagnostics { return nil }, planEOSRemovals, readEOSCommit, applyEOSRemovals, upgradeWith(eosRemovalsSchema)},
	"conn3x_group":                {groupSchema, validateGroup, planGroup, readGroup, applyGroup, upgradeWith(groupSchema)},

	"conn3x_windows_acl":                  {winACLSchema, validateWinACL, planWinACL, readWinACL, applyWinACL, upgradeWith(winACLSchema)},
	"conn3x_windows_ad_group":             {winADGroupSchema, validateWinADGroup, planWinADGroup, readWinADGroup, applyWinADGroup, upgradeWith(winADGroupSchema)},
	"conn3x_windows_ad_ou":                {winADOUSchema, validateWinADOU, planWinADOU, readWinADOU, applyWinADOU, upgradeWith(winADOUSchema)},
	"conn3x_windows_ad_user":              {winADUserSchema, validateWinADUser, planWinADUser, readWinADUser, applyWinADUser, upgradeWith(winADUserSchema)},
	"conn3x_windows_ad_forest":            {winForestSchema, validateWinForest, planWinForest, readWinForest, applyWinForest, upgradeWith(winForestSchema)},
	"conn3x_windows_directory":            {winDirectorySchema, validateWinDirectory, planWinDirectory, readWinDirectory, applyWinDirectory, upgradeWith(winDirectorySchema)},
	"conn3x_windows_ad_domain":            {winChildDomainSchema, validateWinChildDomain, planWinChildDomain, readWinChildDomain, applyWinChildDomain, upgradeWith(winChildDomainSchema)},
	"conn3x_windows_ad_domain_controller": {winDCSchema, validateWinDC, planWinDC, readWinDC, applyWinDC, upgradeWith(winDCSchema)},
	"conn3x_windows_domain_membership":    {winMembershipSchema, validateWinMembership, planWinMembership, readWinMembership, applyWinMembership, upgradeWith(winMembershipSchema)},
	"conn3x_windows_dns_client":           {winDNSClientSchema, validateWinDNSClient, planWinDNSClient, readWinDNSClient, applyWinDNSClient, upgradeWith(winDNSClientSchema)},
	"conn3x_windows_feature":              {winFeatureSchema, validateWinFeature, planWinFeature, readWinFeature, applyWinFeature, upgradeWith(winFeatureSchema)},
	"conn3x_windows_line":                 {winLineSchema, validateWinLine, planWinLine, readWinLine, applyWinLine, upgradeWith(winLineSchema)},
	"conn3x_windows_firewall_profile":     {winFirewallProfileSchema, validateWinFirewallProfile, planWinFirewallProfile, readWinFirewallProfile, applyWinFirewallProfile, upgradeWith(winFirewallProfileSchema)},
	"conn3x_windows_timezone":             {winTimezoneSchema, validateWinTimezone, planWinTimezone, readWinTimezone, applyWinTimezone, upgradeWith(winTimezoneSchema)},
	"conn3x_windows_download":             {winDownloadSchema, validateWinDownload, planWinDownload, readWinDownload, applyWinDownload, upgradeWith(winDownloadSchema)},
	"conn3x_windows_hotfix":               {winHotfixSchema, validateWinHotfix, planWinHotfix, readWinHotfix, applyWinHotfix, upgradeWith(winHotfixSchema)},
	"conn3x_windows_archive":              {winArchiveSchema, validateWinArchive, planWinArchive, readWinArchive, applyWinArchive, upgradeWith(winArchiveSchema)},
	"conn3x_windows_hostname":             {winHostnameSchema, validateWinHostname, planWinHostname, readWinHostname, applyWinHostname, upgradeWith(winHostnameSchema)},
	"conn3x_windows_optional_feature":     {winOptionalFeatureSchema, validateWinOptionalFeature, planWinOptionalFeature, readWinOptionalFeature, applyWinOptionalFeature, upgradeWith(winOptionalFeatureSchema)},
	"conn3x_windows_file":                 {winFileSchema, validateWinFile, planWinFile, readWinFile, applyWinFile, upgradeWith(winFileSchema)},
	"conn3x_windows_group":                {winGroupSchema, validateWinGroup, planWinGroup, readWinGroup, applyWinGroup, upgradeWith(winGroupSchema)},
	"conn3x_windows_user_right":           {winUserRightSchema, validateWinUserRight, planWinUserRight, readWinUserRight, applyWinUserRight, upgradeWith(winUserRightSchema)},
	"conn3x_windows_audit_policy":         {winAuditPolicySchema, validateWinAuditPolicy, planWinAuditPolicy, readWinAuditPolicy, applyWinAuditPolicy, upgradeWith(winAuditPolicySchema)},
	"conn3x_windows_volume":               {winVolumeSchema, validateWinVolume, planWinVolume, readWinVolume, applyWinVolume, upgradeWith(winVolumeSchema)},
	"conn3x_windows_dsc":                  {winDSCSchema, validateWinDSC, planWinDSC, readWinDSC, applyWinDSC, upgradeWith(winDSCSchema)},
	"conn3x_windows_pagefile":             {winPagefileSchema, validateWinPagefile, planWinPagefile, readWinPagefile, applyWinPagefile, upgradeWith(winPagefileSchema)},
	"conn3x_windows_security_policy":      {winSecurityPolicySchema, validateWinSecurityPolicy, planWinSecurityPolicy, readWinSecurityPolicy, applyWinSecurityPolicy, upgradeWith(winSecurityPolicySchema)},
	"conn3x_windows_iis_app_pool":         {winAppPoolSchema, validateWinAppPool, planWinAppPool, readWinAppPool, applyWinAppPool, upgradeWith(winAppPoolSchema)},
	"conn3x_windows_iis_site":             {winSiteSchema, validateWinSite, planWinSite, readWinSite, applyWinSite, upgradeWith(winSiteSchema)},
	"conn3x_windows_firewall_rule":        {winFirewallRuleSchema, validateWinFirewallRule, planWinFirewallRule, readWinFirewallRule, applyWinFirewallRule, upgradeWith(winFirewallRuleSchema)},
	"conn3x_mysql_database":               {mysqlDatabaseSchema, validateMysqlDatabase, planMysqlDatabase, readMysqlDatabase, applyMysqlDatabase, upgradeWith(mysqlDatabaseSchema)},
	"conn3x_mysql_variable":               {mysqlVariableSchema, validateMysqlVariable, planMysqlVariable, readMysqlVariable, applyMysqlVariable, upgradeWith(mysqlVariableSchema)},
	"conn3x_mysql_user":                   {mysqlUserSchema, validateMysqlUser, planMysqlUser, readMysqlUser, applyMysqlUser, upgradeWith(mysqlUserSchema)},
	"conn3x_postgresql_database":          {pgDatabaseSchema, validatePgDatabase, planPgDatabase, readPgDatabase, applyPgDatabase, upgradeWith(pgDatabaseSchema)},
	"conn3x_postgresql_extension":         {pgExtensionSchema, validatePgExtension, planPgExtension, readPgExtension, applyPgExtension, upgradeWith(pgExtensionSchema)},
	"conn3x_postgresql_schema":            {pgSchemaSchema, validatePgSchema, planPgSchema, readPgSchema, applyPgSchema, upgradeWith(pgSchemaSchema)},
	"conn3x_postgresql_setting":           {pgSettingSchema, validatePgSetting, planPgSetting, readPgSetting, applyPgSetting, upgradeWith(pgSettingSchema)},
	"conn3x_postgresql_role":              {pgRoleSchema, validatePgRole, planPgRole, readPgRole, applyPgRole, upgradeWith(pgRoleSchema)},
	"conn3x_windows_package":              {winPackageSchema, validateWinPackage, planWinPackage, readWinPackage, applyWinPackage, upgradeWith(winPackageSchema)},
	"conn3x_windows_choco_package":        {winChocoSchema, validateWinChoco, planWinChoco, readWinChoco, applyWinChoco, upgradeWith(winChocoSchema)},
	"conn3x_windows_powershell":           {winPowershellSchema, validateWinPowershell, planWinPowershell, readWinPowershell, applyWinPowershell, upgradeWith(winPowershellSchema)},
	"conn3x_windows_registry_value":       {winRegistrySchema, validateWinRegistry, planWinRegistry, readWinRegistry, applyWinRegistry, upgradeWith(winRegistrySchema)},
	"conn3x_windows_environment":          {winEnvSchema, validateWinEnv, planWinEnv, readWinEnv, applyWinEnv, upgradeWith(winEnvSchema)},
	"conn3x_windows_path":                 {winPathSchema, validateWinPath, planWinPath, readWinPath, applyWinPath, upgradeWith(winPathSchema)},
	"conn3x_windows_share":                {winShareSchema, validateWinShare, planWinShare, readWinShare, applyWinShare, upgradeWith(winShareSchema)},
	"conn3x_windows_certificate":          {winCertSchema, validateWinCert, planWinCert, readWinCert, applyWinCert, upgradeWith(winCertSchema)},
	"conn3x_windows_dns_record":           {winDNSRecordSchema, validateWinDNSRecord, planWinDNSRecord, readWinDNSRecord, applyWinDNSRecord, upgradeWith(winDNSRecordSchema)},
	"conn3x_windows_update":               {winUpdateSchema, validateWinUpdate, planWinUpdate, readWinUpdate, applyWinUpdate, upgradeWith(winUpdateSchema)},
	"conn3x_windows_reboot":               {winRebootSchema, validateReboot, planWinReboot, readWinReboot, applyWinReboot, upgradeWith(winRebootSchema)},
	"conn3x_windows_scheduled_task":       {winTaskSchema, validateWinTask, planWinTask, readWinTask, applyWinTask, upgradeWith(winTaskSchema)},
	"conn3x_windows_service":              {winServiceSchema, validateWinService, planWinService, readWinService, applyWinService, upgradeWith(winServiceSchema)},
	"conn3x_windows_user":                 {winUserSchema, validateWinUser, planWinUser, readWinUser, applyWinUser, upgradeWith(winUserSchema)},
	"conn3x_windows_wait_for":             {winWaitForSchema, validateWinWaitFor, planWinWaitFor, readWinWaitFor, applyWinWaitFor, upgradeWith(winWaitForSchema)},
	"conn3x_tls_locally_signed_cert":      {tlsSignedCertSchema, validateWith("csr_path", func(v cty.Value) error { return tlsSignedCertFrom(v).Validate() }), planTLSSignedCert, readTLSSignedCert, applyTLSSignedCert, upgradeWith(tlsSignedCertSchema)},
}

// New returns the built-in conn3x provider.
func New() (providers.Interface, error) {
	openProviders.Add(1)
	ctx, stop := context.WithCancel(context.Background())
	killed, kill := context.WithCancel(context.Background())
	return &Provider{stopped: ctx, stop: stop, killed: killed, kill: kill, grace: stopGrace}, nil
}

// stopGrace is how long the steps running at the first interrupt get to
// finish before they're cancelled: a reboot step's default wait, the
// longest a built-in step waits on its own.
const stopGrace = 10 * time.Minute

// withStop returns ctx, also cancelled when Stop is called.
func (p *Provider) withStop(ctx context.Context) (context.Context, context.CancelFunc) {
	return cancelAlso(ctx, p.stopped)
}

// cancelAlso returns ctx, also cancelled when also is.
func cancelAlso(ctx, also context.Context) (context.Context, context.CancelFunc) {
	if also == nil {
		return ctx, func() {}
	}
	ctx, cancel := context.WithCancel(ctx)
	unhook := context.AfterFunc(also, cancel)
	return ctx, func() { unhook(); cancel() }
}

// stopping reports whether Stop was called: no new step may start.
func (p *Provider) stopping() bool {
	return p.stopped != nil && p.stopped.Err() != nil
}

var _ providers.Interface = (*Provider)(nil)

func unsupported(what string) tfdiags.Diagnostics {
	var diags tfdiags.Diagnostics
	return diags.Append(fmt.Errorf("the conn3x provider does not support %s", what))
}

func (p *Provider) GetProviderSchema(context.Context) providers.GetProviderSchemaResponse {
	return providers.GetProviderSchemaResponse{
		Provider:      providers.Schema{Block: providerConfigSchema()},
		ResourceTypes: resourceSchemas(),
		DataSources: map[string]providers.Schema{
			"conn3x_host": hostDataSchema(), "conn3x_eos_device": eosDeviceSchema(), "conn3x_junos_device": junosDeviceSchema(), "conn3x_vyos_device": vyosDeviceSchema(), "conn3x_ios_device": iosDeviceSchema(),
			"conn3x_packages": packagesDataSchema(), "conn3x_services": servicesDataSchema(),
			"conn3x_file": fileDataSchema(), "conn3x_command": commandDataSchema(),
		},
		EphemeralResources: ephemeralSchemas(),
		Functions:          functions,
	}
}

// ephemeralSchemas returns the ephemeral resource schemas, each block marked
// ephemeral. OpenTofu marks a value ephemeral only from that flag, and
// without it a value that reaches an ordinary argument is saved in plan and
// state. Plugin providers get it from ProtoToEphemeralProviderSchema.
func ephemeralSchemas() map[string]providers.Schema {
	s := map[string]providers.Schema{secretsType: secretsSchema(), tunnelType: tunnelSchema(), hostdataType: hostdataSchema()}
	for _, v := range s {
		v.Block.Ephemeral = true
	}
	return s
}

func (p *Provider) ValidateProviderConfig(_ context.Context, req providers.ValidateProviderConfigRequest) providers.ValidateProviderConfigResponse {
	_, diags := parseProviderKeys(req.Config)
	return providers.ValidateProviderConfigResponse{PreparedConfig: req.Config, Diagnostics: diags}
}

func (p *Provider) ValidateResourceConfig(_ context.Context, req providers.ValidateResourceConfigRequest) providers.ValidateResourceConfigResponse {
	if rt, ok := resourceTypes[req.TypeName]; ok {
		block := rt.schema().Block
		if gatedType(req.TypeName) && hasGate(req.Config) {
			block = withOnlyIf(rt.schema()).Block
		}
		diags := validateReadOnly(req.TypeName, block, req.Config)
		req.Config = stripGate(req.Config) // the type's own checks see only its own arguments
		diags = diags.Append(rt.validate(req.Config))
		diags = diags.Append(validateSSH(req.Config))
		if strings.HasPrefix(req.TypeName, windowsTypePrefix) {
			diags = diags.Append(validateWindowsSSH(req.Config))
		}
		if strings.HasPrefix(req.TypeName, eosTypePrefix) {
			diags = diags.Append(validateEOSSSH(req.Config))
		} else if strings.HasPrefix(req.TypeName, junosTypePrefix) {
			diags = diags.Append(validateJunosSSH(req.Config))
		} else if strings.HasPrefix(req.TypeName, vyosTypePrefix) {
			diags = diags.Append(validateVyOSSSH(req.Config))
		} else if strings.HasPrefix(req.TypeName, iosTypePrefix) {
			diags = diags.Append(validateIOSSSH(req.Config))
		} else {
			diags = diags.Append(validateNotEOS(req.Config))
		}
		return providers.ValidateResourceConfigResponse{Diagnostics: diags}
	}
	return providers.ValidateResourceConfigResponse{Diagnostics: unsupported("resource type " + req.TypeName)}
}

// readOnlyHints names the argument to set instead of a read-only attribute.
var readOnlyHints = map[string]string{
	"conn3x_service.running":    `To start or stop the unit, set state = "started" or state = "stopped".`,
	"conn3x_service.is_enabled": "To start the unit at boot or not, set enabled.",
	"conn3x_service.is_masked":  "To mask or unmask the unit, set masked.",
}

// validateReadOnly refuses a value for a computed-only attribute. OpenTofu
// core leaves this check to the provider (the plugin SDKs do it there), so
// without it a read-only attribute in a step or resource was silently ignored.
func validateReadOnly(typeName string, schema *configschema.Block, cfg cty.Value) tfdiags.Diagnostics {
	var diags tfdiags.Diagnostics
	if cfg.IsNull() || !cfg.IsKnown() {
		return diags
	}
	for _, name := range slices.Sorted(maps.Keys(schema.Attributes)) {
		if a := schema.Attributes[name]; !a.Computed || a.Optional || cfg.GetAttr(name).IsNull() {
			continue
		}
		detail := fmt.Sprintf("%s is read-only: Conn3x works it out itself, so a configuration can't set it.", name)
		if hint, ok := readOnlyHints[typeName+"."+name]; ok {
			detail += " " + hint
		}
		diags = diags.Append(tfdiags.AttributeValue(tfdiags.Error, "Read-only attribute "+name, detail, cty.GetAttrPath(name)))
	}
	return diags
}

// settled reports whether a resource's own settings are all known, so its
// checks can run. A circuit's step takes its ssh block from hosts and each,
// and earlier_revisions from the steps before it, so neither is known at
// validate; no step's checks read them (validateSSH checks ssh on its own),
// so they don't hold the rest up. Any other unknown still skips the checks:
// treating it as unset could fail a required or either-or setting.
func settled(cfg cty.Value) bool {
	if !cfg.IsKnown() {
		return false
	}
	for name, v := range cfg.AsValueMap() {
		if name != "ssh" && name != "earlier_revisions" && !v.IsWhollyKnown() {
			return false
		}
	}
	return true
}

func (p *Provider) ValidateDataResourceConfig(_ context.Context, req providers.ValidateDataResourceConfigRequest) providers.ValidateDataResourceConfigResponse {
	if req.TypeName == "conn3x_vyos_device" {
		return providers.ValidateDataResourceConfigResponse{Diagnostics: validateSSH(req.Config).Append(validateVyOSSSH(req.Config))}
	}
	if req.TypeName == "conn3x_junos_device" {
		return providers.ValidateDataResourceConfigResponse{Diagnostics: validateSSH(req.Config).Append(validateJunosSSH(req.Config))}
	}
	if req.TypeName == "conn3x_ios_device" {
		return providers.ValidateDataResourceConfigResponse{Diagnostics: validateSSH(req.Config).Append(validateIOSSSH(req.Config))}
	}
	if req.TypeName == "conn3x_eos_device" {
		return providers.ValidateDataResourceConfigResponse{Diagnostics: validateSSH(req.Config).Append(validateEOSSSH(req.Config))}
	}
	if req.TypeName == "conn3x_file" || req.TypeName == "conn3x_command" {
		check := validateFileData
		if req.TypeName == "conn3x_command" {
			check = validateCommandData
		}
		return providers.ValidateDataResourceConfigResponse{Diagnostics: validateSSH(req.Config).Append(validateNotEOS(req.Config)).Append(check(req.Config))}
	}
	if req.TypeName == "conn3x_packages" || req.TypeName == "conn3x_services" {
		return providers.ValidateDataResourceConfigResponse{Diagnostics: validateSSH(req.Config).Append(validateNotEOS(req.Config))}
	}
	if req.TypeName != "conn3x_host" {
		return providers.ValidateDataResourceConfigResponse{Diagnostics: unsupported("data source " + req.TypeName)}
	}
	diags := validateSSH(req.Config).Append(validateNotEOS(req.Config)).Append(validateAllowFamilies(req.Config))
	if v := optional(req.Config, "allow_windows"); known(v) && v.True() {
		diags = diags.Append(validateWindowsSSH(req.Config))
	}
	return providers.ValidateDataResourceConfigResponse{Diagnostics: diags}
}

func (p *Provider) ValidateEphemeralConfig(_ context.Context, req providers.ValidateEphemeralConfigRequest) providers.ValidateEphemeralConfigResponse {
	switch req.TypeName {
	case tunnelType:
		return providers.ValidateEphemeralConfigResponse{Diagnostics: validateTunnel(req.Config)}
	case hostdataType:
		return providers.ValidateEphemeralConfigResponse{Diagnostics: validateHostdataEphemeral(req.Config)}
	}
	return validateSecrets(req)
}

func (p *Provider) MoveResourceState(context.Context, providers.MoveResourceStateRequest) providers.MoveResourceStateResponse {
	return providers.MoveResourceStateResponse{Diagnostics: unsupported("moving resource state")}
}

func (p *Provider) ConfigureProvider(_ context.Context, req providers.ConfigureProviderRequest) providers.ConfigureProviderResponse {
	keys, diags := parseProviderKeys(req.Config)
	addProviderKeys(keys)
	return providers.ConfigureProviderResponse{Diagnostics: diags}
}

// Close aborts, with the last open instance, any config session still
// staged on a switch: a failed or stopped run never committed it.
func (p *Provider) Close(context.Context) error {
	if p.stop != nil && !p.closed.Swap(true) && openProviders.Add(-1) == 0 {
		abortStaged()
		closeTunnels()
		if err := finishCLI(); err != nil {
			log.Printf("[WARN] conn3x: %v", err)
		}
	}
	return nil
}

// Stop is OpenTofu's first interrupt (tofu.Context.Stop, through
// watchStop). As OpenTofu's own walk does then, no new step starts, and a
// step already running finishes, so a host stops between two steps, not
// half way through one. The second interrupt cancels the context apply
// was given (backend/local's cancelCtx), which kills the steps at once.
func (p *Provider) Stop(context.Context) error {
	if p.stop != nil {
		p.stop()
		time.AfterFunc(p.grace, p.kill)
	}
	return nil
}

func (p *Provider) UpgradeResourceState(_ context.Context, req providers.UpgradeResourceStateRequest) providers.UpgradeResourceStateResponse {
	if rt, ok := resourceTypes[req.TypeName]; ok {
		if !gatedType(req.TypeName) {
			return rt.upgrade(req)
		}
		resp := upgradeGated(rt, req)
		if isAction(req.TypeName) && !resp.Diagnostics.HasErrors() {
			resp.UpgradedState = clearRuns(resp.UpgradedState)
		}
		return resp
	}
	return providers.UpgradeResourceStateResponse{Diagnostics: unsupported("resource type " + req.TypeName)}
}

func (p *Provider) UpgradeResourceIdentity(context.Context, providers.UpgradeResourceIdentityRequest) providers.UpgradeResourceIdentityResponse {
	return providers.UpgradeResourceIdentityResponse{Diagnostics: unsupported("resource identity")}
}

func (p *Provider) ReadResource(ctx context.Context, req providers.ReadResourceRequest) providers.ReadResourceResponse {
	if rt, ok := resourceTypes[req.TypeName]; ok {
		if gatedType(req.TypeName) && hasGate(req.PriorState) {
			return p.readGated(ctx, rt, req)
		}
		return p.readStep(ctx, rt, req)
	}
	return providers.ReadResourceResponse{Diagnostics: unsupported("resource type " + req.TypeName)}
}

func (p *Provider) readStep(ctx context.Context, rt resourceType, req providers.ReadResourceRequest) providers.ReadResourceResponse {
	ctx, done := p.withStop(ctx)
	defer done()
	if conn := priorSSH(req.PriorState); !conn.IsNull() {
		if diags := reachable(ctx, conn); len(diags) > 0 {
			return providers.ReadResourceResponse{NewState: req.PriorState, Private: req.Private, Diagnostics: diags}
		}
	}
	start := time.Now()
	defer lockForReboot(req.TypeName, priorSSH(req.PriorState))()
	locked := time.Now()
	defer logStep("read", req.TypeName, req.PriorState, start, locked)
	return rt.read(ctx, req)
}

// logStep logs, at debug, how long a step took on its host, and how much
// of that it waited for a reboot on the same host, so a slow plan shows
// which step and host the time went to. It names the step by its id,
// never by an attribute's value.
func logStep(op, typeName string, state cty.Value, start, locked time.Time) {
	name := typeName
	if !state.IsNull() && state.IsKnown() && state.Type().IsObjectType() && state.Type().HasAttribute("id") {
		if id := state.GetAttr("id"); id.IsKnown() && !id.IsNull() {
			name += " " + id.AsString()
		} else if conn := priorSSH(state); !conn.IsNull() {
			name += " on " + hostPort(conn)
		}
	}
	msg := fmt.Sprintf("[DEBUG] conn3x: %s %s took %s", op, name, time.Since(start).Round(time.Millisecond))
	if wait := locked.Sub(start); wait >= time.Millisecond {
		msg += fmt.Sprintf(", %s of it waiting for a reboot", wait.Round(time.Millisecond))
	}
	log.Print(msg)
}

// priorSSH is a step's recorded ssh block, or null when it has none.
func priorSSH(prior cty.Value) cty.Value {
	if prior.IsNull() || !prior.IsKnown() || !prior.Type().IsObjectType() || !prior.Type().HasAttribute("ssh") {
		return cty.NullVal(cty.DynamicPseudoType)
	}
	conn := prior.GetAttr("ssh")
	if !conn.IsWhollyKnown() {
		return cty.NullVal(cty.DynamicPseudoType)
	}
	return conn
}

// planReads add to a resource's plan what only the host can say, such as
// the updates a new windows_update step would install. They may not change
// the planned state: the apply has to match it.
var planReads = map[string]func(context.Context, providers.PlanResourceChangeRequest, *providers.PlanResourceChangeResponse){
	"conn3x_windows_update":  planWinUpdateReads,
	"conn3x_script":          planScriptReads,
	"conn3x_windows_package": planWinPackageReads,
}

func (p *Provider) PlanResourceChange(ctx context.Context, req providers.PlanResourceChangeRequest) providers.PlanResourceChangeResponse {
	if rt, ok := resourceTypes[req.TypeName]; ok {
		if gatedType(req.TypeName) && hasGate(req.ProposedNewState) {
			return p.planGated(ctx, rt, req)
		}
		return p.planStep(ctx, rt, req)
	}
	return providers.PlanResourceChangeResponse{Diagnostics: unsupported("resource type " + req.TypeName)}
}

// planStep plans a step as its resource type does, with the revision and
// the other settings every step shares.
func (p *Provider) planStep(ctx context.Context, rt resourceType, req providers.PlanResourceChangeRequest) providers.PlanResourceChangeResponse {
	resp := rt.plan(onRemoveFromConfig(req))
	if read, ok := planReads[req.TypeName]; ok && !resp.Diagnostics.HasErrors() {
		ctx, done := p.withStop(ctx)
		read(ctx, req, &resp)
		done()
	}
	resp.PlannedState = planBackupFile(req.PriorState, resp.PlannedState)
	resp.PlannedState = planRevision(req.PriorState, resp.PlannedState)
	if isAction(req.TypeName) && !resp.Diagnostics.HasErrors() {
		resp.PlannedState = p.planRuns(req.PriorState, req.Config, resp.PlannedState)
	}
	if anotherMachine(req.PriorState, resp.PlannedState) && !keepsIdentity[req.TypeName] {
		resp.RequiresReplace = append(resp.RequiresReplace, cty.GetAttrPath("ssh").GetAttr("port"))
	}
	return resp
}

// onRemoveFromConfig hands the planner on_remove as the config has it.
// on_remove is Optional and Computed, so the proposed state carries the
// prior value when the circuit leaves it out; with config's null instead,
// the planner fills in the step's default, as it does on a create.
func onRemoveFromConfig(req providers.PlanResourceChangeRequest) providers.PlanResourceChangeRequest {
	p, c := req.ProposedNewState, req.Config
	if p.IsNull() || !p.IsKnown() || c.IsNull() || !c.IsKnown() || !p.Type().IsObjectType() || !c.Type().IsObjectType() ||
		!p.Type().HasAttribute("on_remove") || !c.Type().HasAttribute("on_remove") {
		return req
	}
	vals := p.AsValueMap()
	vals["on_remove"] = c.GetAttr("on_remove")
	req.ProposedNewState = cty.ObjectVal(vals)
	return req
}

// keepsIdentity are the types that are never replaced, since the removal
// half of a replacement can destroy data: a change to what the step is, or
// which machine it's on, plans an update that its apply refuses.
var keepsIdentity = map[string]bool{"conn3x_zfs_dataset": true, "conn3x_realm_join": true}

// isAction reports the types a circuit's handler lowers to.
func isAction(typeName string) bool {
	return typeName == "conn3x_service_action" || typeName == "conn3x_command_action"
}

func (p *Provider) ApplyResourceChange(ctx context.Context, req providers.ApplyResourceChangeRequest) providers.ApplyResourceChangeResponse {
	if rt, ok := resourceTypes[req.TypeName]; ok {
		if gatedType(req.TypeName) && (hasGate(req.PlannedState) || hasGate(req.PriorState)) {
			return p.applyGated(ctx, rt, req)
		}
		return p.applyStep(ctx, rt, req)
	}
	return providers.ApplyResourceChangeResponse{Diagnostics: unsupported("resource type " + req.TypeName)}
}

// applyStep applies a step as its resource type does, giving it a new
// revision when it changed the host.
func (p *Provider) applyStep(ctx context.Context, rt resourceType, req providers.ApplyResourceChangeRequest) providers.ApplyResourceChangeResponse {
	ctx, done := cancelAlso(ctx, p.killed)
	defer done()
	if p.stopped != nil {
		ctx = context.WithValue(ctx, connectStopKey{}, &connectStop{stopped: p.stopped})
	}
	start := time.Now()
	defer lockForReboot(req.TypeName, priorSSH(req.PlannedState))()
	locked := time.Now()
	named := req.PlannedState
	if named.IsNull() {
		named = req.PriorState // a destroy
	}
	if p.stopping() {
		return providers.ApplyResourceChangeResponse{NewState: req.PriorState, Diagnostics: tfdiags.Diagnostics{}.Append(tfdiags.Sourceless(tfdiags.Error,
			"Step not started", "The step was not started, because the run was interrupted. The host has none of its changes."))}
	}
	defer logStep("apply", req.TypeName, named, start, locked)
	var resp providers.ApplyResourceChangeResponse
	action := isAction(req.TypeName)
	if action && req.PlannedState.IsNull() {
		p.ran.remove(req.TypeName, req.PriorState, string(req.PlannedPrivate))
	}
	held := action && p.holdBack(req)
	if held {
		resp.NewState = req.PlannedState // see holdBack: nothing it watches ran
	} else {
		resp = p.applyRetrying(ctx, rt, req, named)
	}
	if action {
		resp.NewState = settleRuns(resp.NewState, !held && actionRuns(req))
	}
	if action && resp.Diagnostics.HasErrors() && !req.PriorState.IsNull() && !req.PlannedState.IsNull() {
		// A handler's update that failed keeps the triggers it last ran
		// for, so the next plan fires it again. OpenTofu saves what an
		// apply returns even with an error, and taints only a create.
		resp.NewState = req.PriorState
		return resp
	}
	resp.NewState = applyRevision(req.PlannedState, resp.NewState)
	p.minted(req.PlannedState, resp.NewState)
	resp.NewState = applyBackupFile(req.PriorState, resp.NewState)
	resp.Diagnostics = locateApplyErrors(rt.schema().Block, resp.Diagnostics)
	return resp
}

// applyRetrying applies a step, and, while it fails, again, up to its
// retry attempts with its retry delay between tries, as Ansible's until,
// retries and delay do. Each try starts from the same plan: a step whose
// first try changed part of the host converges from there, and a command
// runs again, as Ansible's does.
func (p *Provider) applyRetrying(ctx context.Context, rt resourceType, req providers.ApplyResourceChangeRequest, named cty.Value) providers.ApplyResourceChangeResponse {
	attempts, delay, _ := stepRetry(priorSSH(named)) // validate already refused a bad one
	// As Ansible's until doesn't retry a host it can't reach, a try
	// that couldn't connect or log in isn't retried.
	connectFailed := &atomic.Bool{}
	tryCtx := context.WithValue(ctx, connectFailedKey{}, connectFailed)
	resp := rt.apply(tryCtx, req)
	var stopped <-chan struct{} // nil, so never ready, in a Provider built bare
	if p.stopped != nil {
		stopped = p.stopped.Done()
	}
	for try := 1; try < attempts && resp.Diagnostics.HasErrors() && !connectFailed.Load(); try++ {
		log.Printf("[WARN] conn3x: %s try %d of %d failed: %s; trying again in %s", req.TypeName, try, attempts, resp.Diagnostics.Err(), delay)
		select {
		case <-ctx.Done():
			return resp
		case <-stopped: // the run was interrupted: no new try
			return resp
		case <-time.After(delay):
		}
		resp = rt.apply(tryCtx, req)
	}
	if attempts > 1 && resp.Diagnostics.HasErrors() && !connectFailed.Load() {
		resp.Diagnostics = resp.Diagnostics.Append(tfdiags.Sourceless(tfdiags.Warning, "Step failed every try",
			fmt.Sprintf("The step failed %d times, %s apart, and the error above is from the last try.", attempts, delay)))
	}
	return resp
}

// locateApplyErrors points each apply error that has no place in the
// configuration at the argument that names the object, such as a command
// step's command. OpenTofu then prints which step and host failed, as in
// "with conn3x_command.web__migrate["web2"]", instead of a bare message
// that, with per_host, isn't even where the run stopped.
func locateApplyErrors(block *configschema.Block, diags tfdiags.Diagnostics) tfdiags.Diagnostics {
	attr := ""
	for _, name := range []string{"command", "path", "name", "target", "user", "key"} {
		if a := block.Attributes[name]; a != nil && a.Required {
			attr = name
			break
		}
	}
	if attr == "" {
		return diags
	}
	out := make(tfdiags.Diagnostics, 0, len(diags))
	for _, d := range diags {
		if d.Severity() == tfdiags.Error && d.Source().Subject == nil && tfdiags.GetAttribute(d) == nil {
			desc := d.Description()
			d = tfdiags.AttributeValue(tfdiags.Error, desc.Summary, desc.Detail, cty.GetAttrPath(attr))
		}
		out = append(out, d)
	}
	return out
}

func (p *Provider) ReadDataSource(ctx context.Context, req providers.ReadDataSourceRequest) providers.ReadDataSourceResponse {
	read, ok := map[string]func(context.Context, providers.ReadDataSourceRequest) providers.ReadDataSourceResponse{
		"conn3x_host": readHostData, "conn3x_eos_device": readEOSDevice, "conn3x_junos_device": readJunosDevice, "conn3x_vyos_device": readVyOSDevice, "conn3x_ios_device": readIOSDevice,
		"conn3x_packages": readPackagesData, "conn3x_services": readServicesData,
		"conn3x_file": readFileData, "conn3x_command": readCommandData,
	}[req.TypeName]
	if !ok {
		return providers.ReadDataSourceResponse{Diagnostics: unsupported("data source " + req.TypeName)}
	}
	ctx, done := p.withStop(ctx)
	defer done()
	return read(ctx, req)
}

func (p *Provider) OpenEphemeralResource(ctx context.Context, req providers.OpenEphemeralResourceRequest) providers.OpenEphemeralResourceResponse {
	switch req.TypeName {
	case tunnelType:
		return openTunnel(ctx, req)
	case hostdataType:
		return openHostdata(req)
	}
	return openSecrets(req)
}

// RenewEphemeralResource has nothing to do: a secrets file and host data
// are read once, and a tunnel stays open until it's closed.
func (p *Provider) RenewEphemeralResource(context.Context, providers.RenewEphemeralResourceRequest) providers.RenewEphemeralResourceResponse {
	return providers.RenewEphemeralResourceResponse{}
}

// CloseEphemeralResource closes a tunnel; a secrets file holds nothing open.
func (p *Provider) CloseEphemeralResource(_ context.Context, req providers.CloseEphemeralResourceRequest) providers.CloseEphemeralResourceResponse {
	if req.TypeName == tunnelType {
		return closeTunnel(req)
	}
	return providers.CloseEphemeralResourceResponse{}
}

func resourceSchemas() map[string]providers.Schema {
	out := make(map[string]providers.Schema, len(resourceTypes))
	for name, rt := range resourceTypes {
		out[name] = rt.schema()
		if gatedType(name) {
			out[name] = withOnlyIf(out[name])
		}
	}
	return out
}

// ResourceTypeNames lists the resource types the provider serves.
func ResourceTypeNames() []string {
	names := make([]string, 0, len(resourceTypes))
	for name := range resourceTypes {
		names = append(names, name)
	}
	return names
}
