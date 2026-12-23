// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// The structural rule (#2220): a variable whose value is read anywhere in
// free text, a command line, a URL, a header, a file's content, a
// condition or anything else the converter can't tell apart from one,
// never has its value written: it's withheld, as a secret is, and the
// caller sets it. Only arguments on a module's structured list, whose
// value is a name, a state, a number or a path the module never hands
// to a shell, a URL parser or a credential slot, are read as structured;
// every other argument, every argument of a module not listed and the
// keywords below are free text.

// freeTextRule is whether the rule is on: a test of how a template's
// text translates turns it off, to see the values it renders.
var freeTextRule = true

// structuredCommon are the arguments structured in every listed module.
var structuredCommon = []string{"state", "mode", "owner", "group", "seuser", "serole", "setype", "selevel",
	"force", "backup", "follow", "recurse", "unsafe_writes", "attributes", "create", "directory_mode"}

// structuredArgs lists, by module, the arguments read as structured. A
// module not here has only free text.
var structuredArgs = map[string][]string{
	"file":                    {"path", "dest", "name", "src", "access_time", "modification_time", "access_time_format", "modification_time_format"},
	"copy":                    {"dest", "src", "remote_src", "local_follow", "checksum"},
	"template":                {"dest", "newline_sequence", "trim_blocks", "lstrip_blocks"},
	"lineinfile":              {"path", "dest", "name", "firstmatch"},
	"blockinfile":             {"path", "dest", "name"},
	"stat":                    {"path", "dest", "name", "get_checksum", "get_mime", "get_attributes", "checksum_algorithm"},
	"package":                 {"name", "pkg", "use", "enablerepo", "disablerepo"},
	"dnf":                     {"name", "pkg", "update_cache", "autoremove", "allow_downgrade", "install_weak_deps", "disable_gpg_check", "enablerepo", "disablerepo", "security", "bugfix", "update_only", "nobest"},
	"dnf5":                    {"name", "pkg", "update_cache", "autoremove", "allow_downgrade", "install_weak_deps", "disable_gpg_check", "enablerepo", "disablerepo", "security", "bugfix", "update_only", "nobest"},
	"yum":                     {"name", "pkg", "update_cache", "autoremove", "allow_downgrade", "install_weak_deps", "disable_gpg_check", "enablerepo", "disablerepo", "security", "bugfix", "update_only"},
	"apt":                     {"name", "pkg", "update_cache", "cache_valid_time", "autoremove", "autoclean", "purge", "install_recommends", "only_upgrade", "upgrade", "default_release", "allow_downgrade", "allow_unauthenticated"},
	"apk":                     {"name", "update_cache", "upgrade", "available", "no_cache"},
	"zypper":                  {"name", "pkg", "update_cache", "type", "disable_recommends", "disable_gpg_check", "oldpackage"},
	"pacman":                  {"name", "pkg", "update_cache", "upgrade", "force"},
	"service":                 {"name", "enabled", "runlevel", "sleep", "use"},
	"systemd":                 {"name", "enabled", "daemon_reload", "daemon_reexec", "masked", "scope", "no_block"},
	"systemd_service":         {"name", "enabled", "daemon_reload", "daemon_reexec", "masked", "scope", "no_block"},
	"user":                    {"name", "uid", "group", "groups", "append", "shell", "home", "system", "create_home", "move_home", "remove", "expires", "non_unique", "local"},
	"group":                   {"name", "gid", "system", "non_unique", "local"},
	"hostname":                {"name", "use"},
	"timezone":                {"name", "hwclock"},
	"sysctl":                  {"name", "sysctl_set", "reload", "sysctl_file", "ignoreerrors"},
	"modprobe":                {"name", "persistent"},
	"mount":                   {"path", "name", "fstype", "boot", "dump", "passno", "fstab"},
	"firewalld":               {"service", "port", "zone", "permanent", "immediate", "interface", "masquerade", "protocol", "icmp_block", "icmp_block_inversion", "offline", "target"},
	"ufw":                     {"rule", "port", "proto", "direction", "interface", "route", "logging", "policy", "default", "delete", "insert", "insert_relative_to"},
	"selinux":                 {"policy", "configfile", "update_kernel_param"},
	"seboolean":               {"name", "persistent", "ignore_selinux_state"},
	"alternatives":            {"name", "path", "link", "priority", "subcommands"},
	"cron":                    {"name", "minute", "hour", "day", "month", "weekday", "special_time", "user", "cron_file", "disabled", "env", "insertafter", "insertbefore", "backup"},
	"pip":                     {"virtualenv_python", "virtualenv_site_packages", "umask"},
	"wait_for":                {"port", "path", "timeout", "delay", "sleep", "connect_timeout"},
	"reboot":                  {"reboot_timeout", "connect_timeout", "pre_reboot_delay", "post_reboot_delay"},
	"get_url":                 {},
	"unarchive":               {"remote_src", "list_files", "keep_newer"},
	"git":                     {"force", "update", "clone", "bare", "depth", "recursive", "track_submodules", "accept_hostkey", "accept_newhostkey", "single_branch"},
	"uri":                     {"status_code", "timeout", "follow_redirects", "validate_certs", "return_content", "force_basic_auth", "use_proxy"},
	"apache2_module":          {"name", "identifier", "ignore_configcheck", "warn_mpm_absent"},
	"capabilities":            {"path", "capability"},
	"locale_gen":              {"name"},
	"dpkg_selections":         {"name", "selection"},
	"yum_versionlock":         {"name"},
	"kernel_blacklist":        {"name", "blacklist_file"},
	"sudoers":                 {"name", "user", "group", "nopassword", "runas", "sudoers_path", "host", "setenv", "noexec"},
	"filesystem":              {"dev", "fstype", "resizefs"},
	"parted":                  {"device", "number", "part_type", "part_start", "part_end", "label", "unit", "flags", "name", "align", "fs_type", "resize"},
	"lvg":                     {"vg", "pvs", "pvresize", "pesize"},
	"lvol":                    {"vg", "lv", "size", "shrink", "resizefs", "active", "thinpool"},
	"luks_device":             {"device", "name", "type", "label", "uuid"},
	"zfs":                     {"name"},
	"docker_container":        {"name", "restart_policy", "network_mode", "pull", "recreate", "restart", "detach", "privileged", "read_only", "init", "auto_remove"},
	"podman_container":        {"name", "restart_policy", "network", "recreate", "restart", "detach", "privileged", "read_only", "init", "rm"},
	"docker_image":            {"name", "tag", "source", "force_source", "force_tag"},
	"podman_image":            {"name", "tag", "pull", "force"},
	"docker_network":          {"name", "driver", "internal", "attachable", "enable_ipv6"},
	"podman_network":          {"name", "driver", "internal", "ipv6"},
	"docker_volume":           {"volume_name", "name", "driver"},
	"podman_volume":           {"name", "driver"},
	"snap":                    {"name", "classic", "channel"},
	"flatpak":                 {"name", "remote", "method"},
	"apt_repository":          {"update_cache", "filename", "codename"},
	"yum_repository":          {"name", "enabled", "gpgcheck", "file", "reposdir", "priority", "repo_gpgcheck", "skip_if_unavailable", "module_hotfixes"},
	"apt_key":                 {"id", "keyring"},
	"rpm_key":                 {"fingerprint"},
	"zypper_repository":       {"name", "priority", "enabled", "autorefresh", "auto_import_keys", "disable_gpg_check", "overwrite_multiple"},
	"deb822_repository":       {"name", "enabled", "types", "suites", "components", "architectures", "trusted", "pdiffs", "by_hash", "allow_insecure", "allow_weak", "allow_downgrade_to_insecure", "check_date", "check_valid_until", "inrelease_path", "languages", "targets", "date_max_future", "install_python_debian"},
	"known_hosts":             {"name", "path", "hash_host"},
	"authorized_key":          {"user", "path", "manage_dir", "exclusive"},
	"pam_limits":              {"domain", "limit_type", "limit_item", "value", "dest", "use_max", "use_min"},
	"pamd":                    {"name", "type", "control", "module_path", "new_type", "new_control", "new_module_path", "path"},
	"supervisorctl":           {"name", "config", "signal"},
	"patch":                   {"src", "dest", "basedir", "strip", "remote_src", "binary", "ignore_whitespace"},
	"fetch":                   {"src", "dest", "flat", "fail_on_missing", "validate_checksum"},
	"synchronize":             {"src", "dest", "archive", "delete", "recursive", "compress", "checksum", "links", "copy_links", "perms", "times", "dirs"},
	"ini_file":                {"path", "dest", "section", "option", "no_extra_spaces", "allow_no_value", "exclusive"},
	"replace":                 {"path", "dest"},
	"xml":                     {"path", "pretty_print", "count", "print_match"},
	"openssl_privatekey":      {"path", "size", "type", "curve", "format", "return_content"},
	"openssl_dhparam":         {"path", "size"},
	"openssh_keypair":         {"path", "type", "size", "regenerate"},
	"openssh_cert":            {"path", "type", "signing_key", "public_key", "valid_from", "valid_to", "regenerate"},
	"openssl_csr":             {"path", "privatekey_path"},
	"x509_certificate":        {"path", "privatekey_path", "csr_path", "provider", "selfsigned_not_after", "selfsigned_not_before"},
	"postgresql_db":           {"name", "db", "owner", "encoding", "lc_collate", "lc_ctype", "template", "port"},
	"postgresql_ext":          {"name", "ext", "db", "schema", "version", "cascade", "port"},
	"postgresql_schema":       {"name", "schema", "db", "database", "owner", "cascade_drop", "port"},
	"postgresql_alter_system": {"param", "port"},
	"postgresql_set":          {"name", "db", "port", "reset"},
	"postgresql_user":         {"name", "user", "db", "port", "expires", "role_attr_flags", "no_password_changes"},
	"postgresql_privs":        {"database", "db", "roles", "role", "type", "objs", "obj", "privs", "priv", "schema", "grant_option", "port"},
	"mysql_db":                {"name", "db", "encoding", "collation", "login_port", "single_transaction", "quick"},
	"mysql_user":              {"name", "user", "host", "login_port", "append_privs", "host_all", "check_implicit_admin"},
	"mysql_variables":         {"variable", "mode", "login_port"},
	"htpasswd":                {"path", "name", "crypt_scheme"},
	"redhat_subscription":     {"auto_attach", "release", "force_register"},
	"iptables":                {"chain", "table", "protocol", "jump", "policy", "action", "ip_version", "rule_num", "destination_port", "destination_ports", "source_port", "ctstate", "in_interface", "out_interface", "source", "destination", "match", "syn", "flush", "reject_with", "to_ports", "to_destination", "to_source", "limit", "limit_burst", "icmp_type", "uid_owner", "gid_owner", "set_counters", "src_range", "dst_range", "match_set", "match_set_flags", "wait", "chain_management", "numeric", "fragment", "goto", "log_level", "log_prefix", "set_dscp_mark", "set_dscp_mark_class", "tcp_flags"},
	"sefcontext":              {"target", "ftype", "reload", "ignore_selinux_state"},
	"seport":                  {"ports", "proto", "reload", "ignore_selinux_state", "local"},
	"nmcli":                   {"conn_name", "ifname", "type", "ip4", "gw4", "ip6", "gw6", "method4", "method6", "dns4", "dns6", "autoconnect", "mtu", "vlanid", "vlandev", "master", "slave_type", "zone", "never_default4"},
	"archive":                 {"path", "dest", "format", "remove", "exclude_path", "force_archive"},
	"acl":                     {"path", "entity", "etype", "permissions", "default", "recalculate_mask", "use_nfsv4_acls", "entry"},
	"debconf":                 {"name", "question", "vtype", "unseen"},
	"win_feature":             {"name", "include_management_tools", "include_sub_features", "restart"},
	"win_optional_feature":    {"name", "include_parent"},
	"win_service":             {"name", "start_mode", "display_name", "force_dependent_services", "username"},
	"win_file":                {"path"},
	"win_copy":                {"dest", "src", "remote_src"},
	"win_template":            {"dest", "newline_sequence"},
	"win_regedit":             {"path", "name", "type", "delete_key", "hive"},
	"win_user":                {"name", "groups", "groups_action", "password_never_expires", "password_expired", "user_cannot_change_password", "account_disabled", "account_locked", "update_password"},
	"win_group":               {"name"},
	"win_group_membership":    {"name", "members"},
	"win_firewall_rule":       {"name", "enabled", "action", "direction", "protocol", "localport", "remoteport", "localip", "remoteip", "profiles", "program", "service", "group"},
	"win_firewall":            {"profiles", "inbound_action", "outbound_action"},
	"win_hostname":            {"name"},
	"win_timezone":            {"timezone"},
	"win_path":                {"name", "elements", "scope"},
	"win_environment":         {"name", "level"},
	"win_chocolatey":          {"name", "version", "allow_prerelease", "force", "ignore_dependencies"},
	"win_reboot":              {"reboot_timeout", "pre_reboot_delay", "post_reboot_delay", "connect_timeout"},
	"win_updates":             {"category_names", "reboot", "reboot_timeout", "server_selection", "accept_list", "reject_list", "log_path"},
	"win_scheduled_task":      {"name", "path", "enabled"},
	"win_share":               {"name", "path", "list", "caching_mode", "encrypt", "full", "change", "read", "deny"},
	"win_dns_record":          {"name", "zone", "type", "ttl"},
	"win_dns_client":          {"adapter_names", "dns_servers"},
	"win_hosts":               {"canonical_name", "ip_address", "aliases", "action"},
	"win_acl":                 {"path", "user", "rights", "type", "inherit", "propagation"},
	"win_acl_inheritance":     {"path", "reorganize"},
	"win_iis_webapppool":      {"name"},
	"win_iis_website":         {"name", "site_id", "physical_path", "application_pool", "port", "ip", "hostname"},
	"win_partition":           {"drive_letter", "disk_number", "partition_number", "partition_size", "active", "hidden", "read_only", "offline", "mbr_type", "gpt_type"},
	"win_pagefile":            {"drive", "initial_size", "maximum_size", "automatic", "remove_all", "system_managed", "test_path"},
	"win_format":              {"drive_letter", "path", "label", "file_system", "allocation_unit_size", "large_frs", "compress", "integrity_streams", "full", "force"},
	"win_initialize_disk":     {"disk_number", "uniqueid", "path", "style", "online", "force"},
	"win_audit_policy_system": {"category", "subcategory", "audit_type"},
	"win_user_right":          {"name", "users", "action"},
	"win_certificate_store":   {"path", "store_name", "store_location", "store_type", "file_type", "thumbprint", "key_exportable", "key_storage"},
	"win_wait_for":            {"port", "path", "timeout", "delay", "sleep", "connect_timeout", "host"},
	"win_hotfix":              {"hotfix_kb", "hotfix_identifier", "source"},
	"win_unzip":               {"src", "dest", "delete_archive", "recurse"},
	"win_domain_membership":   {"hostname", "domain_admin_user", "domain_ou_path", "workgroup_name"},
	"win_domain_group":        {"name", "scope", "category", "path", "protect", "ignore_protection"},
	"win_lineinfile":          {"path", "dest", "name", "newline", "encoding"},
}

// freeKeywords are a task's keywords free text reads: a condition, which
// can echo a value, an environment, a handler's name and where it runs.
var freeKeywords = []string{"when", "changed_when", "failed_when", "until", "environment", "notify", "listen", "delegate_to"}

// knownCollections are the collections whose modules of a listed name
// are the one the list means.
var knownCollections = map[string]bool{"ansible.builtin": true, "ansible.legacy": true, "ansible.posix": true, "community.general": true,
	"ansible.windows": true, "community.windows": true, "community.docker": true, "containers.podman": true, "community.mysql": true,
	"community.postgresql": true, "community.crypto": true}

// conditionKeys are the free keywords that hold a condition.
var conditionKeys = map[string]bool{"when": true, "changed_when": true, "failed_when": true, "until": true}

var (
	condString = regexp.MustCompile(`'[^'\\{}%]*'|"[^"\\{}%]*"`)
	condCall   = regexp.MustCompile(`([A-Za-z_][\w.]*)\s*\(`)
	condFilter = regexp.MustCompile(`\|\s*([A-Za-z_][\w.]*)`)
)

// plainFilters are the filters a plain condition may use.
var plainFilters = map[string]bool{"bool": true, "int": true, "float": true, "length": true, "count": true, "lower": true, "upper": true,
	"string": true, "trim": true, "default": true, "d": true, "list": true, "first": true, "last": true}

// plainCondition reports whether a condition s, bare, reads names only to
// compare or test them: no braces, no ~, + or % joining text, no lookup
// or other call but a plain filter's.
func plainCondition(s string) bool {
	rest := condString.ReplaceAllString(s, "''")
	if strings.ContainsAny(rest, "{}~+%[") || strings.Contains(rest, "#") {
		return false
	}
	for _, m := range condFilter.FindAllStringSubmatch(rest, -1) {
		if !plainFilters[m[1]] {
			return false
		}
	}
	for _, m := range condCall.FindAllStringSubmatch(rest, -1) {
		if !plainFilters[m[1]] {
			return false
		}
	}
	return true
}

// structured reports whether argument k of module mod is read as
// structured.
func structured(mod, k string) bool {
	if i := strings.LastIndex(mod, "."); i >= 0 && !knownCollections[mod[:i]] {
		return false // another collection's module of the same name could read it any way
	}
	short := mod[strings.LastIndex(mod, ".")+1:]
	list, ok := structuredArgs[short]
	if !ok {
		return false
	}
	for _, a := range list {
		if a == k {
			return true
		}
	}
	// A module given a URL keeps the common arguments only where they
	// can't hold one.
	for _, a := range structuredCommon {
		if a == k {
			return true
		}
	}
	return false
}

// structuredModule reports whether mod has a structured list.
func structuredModule(mod string) bool {
	if i := strings.LastIndex(mod, "."); i >= 0 && !knownCollections[mod[:i]] {
		return false
	}
	_, ok := structuredArgs[mod[strings.LastIndex(mod, ".")+1:]]
	return ok
}

// bindsNames are modules whose arguments bind names rather than read
// them: what they bind, the graph ties to what it reads.
var bindsNames = map[string]bool{"set_fact": true, "set_stats": true, "include_role": true, "import_role": true, "include_tasks": true,
	"import_tasks": true, "include": true, "include_vars": true, "add_host": true, "meta": true}

// freeTextReads calls f with each name task t reads in free text: every
// argument its module's structured list doesn't hold, and each of the
// free keywords. A loop whose item free text reads gives what its items
// read, as the hidden argument rule has it.
func freeTextReads(t map[string]*yaml.Node, seen map[bareNode]bool, f func(string)) {
	if !freeTextRule {
		return
	}
	mod, args := taskModule(t)
	if mod != "" && !bindsNames[mod[strings.LastIndex(mod, ".")+1:]] {
		for _, m := range argMaps(t, args) {
			for k, v := range m {
				// A listed module's free form is read as the name=value
				// pairs Ansible's parse_kv gives it, each checked on its own.
				if k == "_raw" && structuredModule(mod) {
					continue
				}
				if k == "args" || !structured(mod, k) {
					readsFree(k, v, seen, f)
				}
			}
		}
		for _, a := range []*yaml.Node{t["args"], args["args"]} {
			if a = deref(a); a != nil && a.Kind == yaml.ScalarNode {
				readsFree("args", a, seen, f)
			}
		}
	}
	for _, k := range freeKeywords {
		v := t[k]
		if v == nil {
			continue
		}
		// A condition made only of names, literals, comparisons, tests
		// and the plain filters writes nothing of what it reads; one that
		// calls a lookup, joins text or formats it could pass a value on.
		if conditionKeys[k] {
			plain := true
			scalarsIn(v, func(s string) { plain = plain && plainCondition(s) })
			if plain {
				continue
			}
		}
		readsFree(k, v, seen, f)
	}
}

// freeLoopIn reports whether node, or a task in a block of it, has a
// loop freeLoopItems keeps out: an echo of it would show the items.
func freeLoopIn(node *yaml.Node) bool {
	seen := map[*yaml.Node]bool{}
	var walk func(n *yaml.Node) bool
	walk = func(n *yaml.Node) bool {
		if n = deref(n); n == nil || seen[n] {
			return false
		}
		seen[n] = true
		t := mapping(n)
		if freeLoopItems(t) != "" {
			return true
		}
		for _, k := range []string{"block", "rescue", "always"} {
			for _, c := range seq(deref(t[k])) {
				if walk(c) {
					return true
				}
			}
		}
		return false
	}
	return walk(node)
}

// freeLoopItems is why a task's loop can't be written: free text reads
// its item, and it lists a literal one, which a step would write as it
// is. "" when neither.
func freeLoopItems(t map[string]*yaml.Node) string {
	if !freeTextRule {
		return ""
	}
	loopVar := firstOf(scalar(mapping(deref(t["loop_control"]))["loop_var"]), "item")
	read := false
	check := func(x string) {
		if x == loopVar || x == "ansible_loop" || x == "*" {
			read = true
		}
	}
	// A block's loop reaches the tasks in it.
	var each func(t map[string]*yaml.Node, seen map[*yaml.Node]bool)
	each = func(t map[string]*yaml.Node, seen map[*yaml.Node]bool) {
		freeTextReads(t, map[bareNode]bool{}, check)
		for _, k := range []string{"block", "rescue", "always"} {
			for _, n := range seq(deref(t[k])) {
				if n = deref(n); n != nil && !seen[n] {
					seen[n] = true
					each(mapping(n), seen)
				}
			}
		}
	}
	each(t, map[*yaml.Node]bool{})
	if !read {
		return ""
	}
	literal := false
	for k, v := range t {
		if k == "loop" || strings.HasPrefix(k, "with_") {
			scalarsIn(v, func(s string) {
				if strings.TrimSpace(jinjaReplace(s, func(string) string { return "" })) != "" {
					literal = true
				}
			})
		}
	}
	if !literal {
		return ""
	}
	return "loops over items it reads in a command line, a URL or other free text, so the converter doesn't copy them, as one could be a secret; set them yourself"
}

// readsFree calls f with each name the Jinja under n, the value of key k,
// could read, as free text does: every name in an expression, whatever
// it does with it, and "*" for one built at run time, as lookup('vars',
// ...) or vars[x] reads, which could be any. A bare key, as when:, is an
// expression whole. It follows aliases, and reads each node once a scan.
func readsFree(k string, n *yaml.Node, seen map[bareNode]bool, f func(string)) {
	bare := bareKeys[k[strings.LastIndex(k, ".")+1:]] || strings.HasPrefix(k, "with_")
	if n == nil || seen[bareNode{bare, n}] {
		return
	}
	seen[bareNode{bare, n}] = true
	switch n.Kind {
	case yaml.AliasNode:
		readsFree(k, n.Alias, seen, f)
	case yaml.ScalarNode:
		freeNames(n.Value, bare, f)
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			freeNames(n.Content[i].Value, false, f)
			readsFree(n.Content[i].Value, n.Content[i+1], seen, f)
		}
	case yaml.SequenceNode:
		for _, e := range n.Content {
			readsFree(k, e, seen, f)
		}
	}
}

// freeNames calls f with each name an expression in s could read: s
// whole when bare, else each Jinja span in it.
func freeNames(s string, bare bool, f func(string)) {
	if strings.HasPrefix(s, "#jinja2:") {
		f("*") // a header that changes Jinja's own delimiters
	}
	parts := []string{s}
	if !bare {
		parts = parts[:0]
		for _, sp := range jinjaSpans(s) {
			parts = append(parts, s[sp[0]:sp[1]])
		}
	}
	for _, p := range parts {
		if builtName(p) || varsSelf.MatchString(p) || aggregateRead(p) {
			f("*") // a name built at run time, or read by one: it could be any
		}
		skip := map[int]bool{}
		for _, m := range filterOrTest.FindAllStringSubmatchIndex(p, -1) {
			for i := m[2]; i < m[3]; i++ {
				skip[i] = true
			}
		}
		for _, m := range jinjaWord.FindAllStringIndex(p, -1) {
			if !skip[m[0]] {
				f(p[m[0]:m[1]])
			}
		}
	}
}
