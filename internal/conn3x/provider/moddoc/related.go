// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"fmt"
	"sort"
	"strings"
)

// relatedGroups are modules a reader of one page is likely to want next:
// the same job on another kind of host, or the next step in the same job.
// A page's "See also" lists every other member of each group it's in.
// Network devices are grouped by vendorRelated, not here.
var relatedGroups = [][]string{
	// Files and folders.
	{"file", "directory", "link", "acl", "file_capabilities"},
	{"line", "block", "replace", "patch", "template"},
	{"ini", "json_value", "yaml_value", "xml_value", "line"},
	{"directory_copy", "file", "template", "fetch"},
	{"archive", "pack", "download", "git", "uri"},
	// Packages.
	{"package", "package_hold", "package_sources", "repository", "rhel_subscription", "debconf", "alternatives"},
	{"pip", "pipx", "npm", "gem", "flatpak", "snap"},
	// Services and scheduled work.
	{"service", "service_action", "timer", "supervisor_program"},
	{"cron", "crontab", "timer"},
	{"command", "script", "wait_for", "reboot"},
	// Accounts and access.
	{"user", "group", "authorized_key", "sudoers"},
	{"limit", "pam_rule", "sudoers", "realm_join"},
	{"ssh_keypair", "ssh_certificate", "known_hosts", "authorized_key"},
	{"htpasswd", "user"},
	// System settings.
	{"hostname", "timezone", "locale", "locale_gen", "nm_connection"},
	{"sysctl", "kernel_args", "modprobe", "reboot"},
	// Disks.
	{"partition", "filesystem", "mount", "swap", "luks_device"},
	{"lvm_volume_group", "lvm_logical_volume", "filesystem", "partition"},
	{"zfs_dataset", "mount"},
	// Firewalls and SELinux.
	{"firewalld", "ufw", "ufw_settings", "iptables_rule", "nftables"},
	{"selinux_mode", "selinux_boolean", "selinux_fcontext", "selinux_port", "selinux_permissive"},
	// TLS.
	{"tls_private_key", "tls_csr", "tls_self_signed_cert", "tls_locally_signed_cert", "tls_dh_params"},
	// Containers.
	{"container", "container_image", "container_network", "container_volume", "compose_project"},
	// Databases.
	{"postgresql_database", "postgresql_role", "postgresql_schema", "postgresql_extension", "postgresql_setting"},
	{"mysql_database", "mysql_user", "mysql_variable"},
	// Windows.
	{"windows_user", "windows_group", "windows_user_right", "windows_security_policy", "windows_audit_policy"},
	{"windows_file", "windows_directory", "windows_acl", "windows_line", "windows_share"},
	{"windows_archive", "windows_download", "windows_file"},
	{"windows_service", "windows_scheduled_task", "windows_powershell", "windows_dsc"},
	{"windows_feature", "windows_optional_feature", "windows_package", "windows_choco_package", "windows_hotfix", "windows_update"},
	{"windows_hostname", "windows_timezone", "windows_dns_client", "windows_domain_membership"},
	{"windows_environment", "windows_path", "windows_registry_value"},
	{"windows_volume", "windows_pagefile", "windows_directory"},
	{"windows_ad_forest", "windows_ad_domain", "windows_ad_domain_controller", "windows_ad_ou", "windows_ad_user", "windows_ad_group"},
	{"windows_dns_record", "windows_dns_client", "windows_ad_domain_controller"},
	{"windows_firewall_profile", "windows_firewall_rule"},
	{"windows_iis_site", "windows_iis_app_pool", "windows_certificate"},
	{"windows_reboot", "windows_wait_for", "windows_update"},
	// The same job on Linux and on Windows.
	{"hostname", "windows_hostname"},
	{"timezone", "windows_timezone"},
	{"user", "windows_user"},
	{"group", "windows_group"},
	{"service", "windows_service"},
	{"file", "windows_file"},
	{"directory", "windows_directory"},
	{"line", "windows_line"},
	{"acl", "windows_acl"},
	{"archive", "windows_archive"},
	{"download", "windows_download"},
	{"package", "windows_package"},
	{"reboot", "windows_reboot"},
	{"wait_for", "windows_wait_for"},
	{"cron", "windows_scheduled_task"},
	{"realm_join", "windows_domain_membership"},
	{"swap", "windows_pagefile"},
	{"filesystem", "windows_volume"},
	{"firewalld", "windows_firewall_rule"},
	{"tls_self_signed_cert", "windows_certificate"},
	{"hostname", "eos_hostname", "ios_hostname", "junos_hostname", "vyos_hostname"},
	{"user", "eos_user", "ios_user", "junos_user", "vyos_user"},
}

// vendors are the network device module prefixes. A device module's page
// links the vendor's other modules and the same module on the other vendors.
var vendors = []string{"eos", "ios", "junos", "vyos"}

// related lists the modules a page's "See also" links, sorted, without name.
func related(name string, modules map[string]string) []string {
	seen := map[string]bool{name: true}
	var out []string
	add := func(m string) {
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	for _, g := range relatedGroups {
		for _, m := range g {
			if m == name {
				for _, o := range g {
					add(o)
				}
				break
			}
		}
	}
	for _, v := range vendors {
		suffix, ok := strings.CutPrefix(name, v+"_")
		if !ok {
			continue
		}
		for m := range modules {
			if strings.HasPrefix(m, v+"_") {
				add(m)
			}
		}
		for _, o := range vendors {
			if _, exists := modules[o+"_"+suffix]; exists {
				add(o + "_" + suffix)
			}
		}
	}
	sort.Strings(out)
	return out
}

// seeAlso is the "See also" section that closes a module's page.
func seeAlso(name string, modules map[string]string) string {
	rel := related(name, modules)
	if len(rel) == 0 {
		return ""
	}
	links := make([]string, len(rel))
	for i, m := range rel {
		links[i] = fmt.Sprintf("[`%s`](/modules/%s)", m, m)
	}
	return "\n## See also\n\n" + strings.Join(links, ", ") + ".\n"
}
