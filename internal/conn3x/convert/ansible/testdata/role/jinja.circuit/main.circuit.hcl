# Converted from the Ansible role jinja by conn3x convert ansible.
# Search for TODO(convert) to find what still needs a person.

circuit "jinja" {
  hosts = var.hosts

  ssh {
    user             = var.ssh_user
    port             = var.ssh_port
    private_key_file = var.ssh_private_key_file
    known_hosts_file = var.ssh_known_hosts_file
    become           = var.ssh_become
  }

  # Task "Include OS-specific variables" (tasks/main.yml line 2) loads per-OS values from vars/: the steps below that use those values look them up by each host's family.

  # Task "Define jinja_user" (tasks/main.yml line 5) defaults jinja_user to __jinja_user from vars/<family>.yml: it's a variable the caller can set, and the steps below use the family's value when it's null.

  # Task "Define nginx_user" (tasks/main.yml line 10) defaults nginx_user to __nginx_user from vars/<family>.yml: it's a variable the caller can set, and the steps below use the family's value when it's null.

  step "directory" {
    directory {
      path = "/tmp/jinja"
      mode = "0755"
    }
  }

  # TODO(convert): Set mode if this file isn't meant to be 0644. The task set none, so Ansible left a file that was already there as it was; this step sets 0644.
  step "every_construct" {
    template {
      source      = "${path.module}/templates/constructs.tftpl"
      destination = "/tmp/jinja/constructs"
      vars = {
        if_13        = (!(var.jinja_flag)) && ((var.jinja_name != "") || (contains(["1", "on", "true", "yes"], lower(var.jinja_switch))))
        if_16        = length(var.jinja_list) > 0
        if_26        = length(var.jinja_list) > 0
        if_28        = true
        if_5         = var.jinja_name == "web"
        if_7         = var.jinja_number != 0
        jinja_flag   = var.jinja_flag
        jinja_list   = var.jinja_list
        jinja_name   = var.jinja_name
        jinja_number = var.jinja_number
      }
    }
  }

  # TODO(convert): Set mode if this file isn't meant to be 0644. The task set none, so Ansible left a file that was already there as it was; this step sets 0644.
  step "exports" {
    template {
      source      = "${path.module}/templates/exports.tftpl"
      destination = "/tmp/jinja/exports"
      vars = {
        nfs_exports = var.nfs_exports
      }
    }
  }

  # TODO(convert): Set mode if this file isn't meant to be 0644. The task set none, so Ansible left a file that was already there as it was; this step sets 0644.
  step "varnish_params" {
    template {
      source      = "${path.module}/templates/varnish.params.tftpl"
      destination = "/tmp/jinja/varnish.params"
      vars = {
        if_35                     = var.varnishd_extra_options != ""
        varnish_admin_listen_host = var.varnish_admin_listen_host
        varnish_admin_listen_port = var.varnish_admin_listen_port
        varnish_config_path       = var.varnish_config_path
        varnish_listen_address    = var.varnish_listen_address
        varnish_listen_port       = var.varnish_listen_port
        varnish_storage           = var.varnish_storage
        varnishd_extra_options    = var.varnishd_extra_options
      }
    }
  }

  # TODO(convert): Set mode if this file isn't meant to be 0644. The task set none, so Ansible left a file that was already there as it was; this step sets 0644.
  step "opcache" {
    template {
      source      = "${path.module}/templates/opcache.ini.tftpl"
      destination = "/tmp/jinja/opcache.ini"
      vars = {
        if_1                                = var.php_opcache_zend_extension != ""
        if_14                               = var.php_opcache_blacklist_filename != ""
        php_opcache_blacklist_filename      = var.php_opcache_blacklist_filename
        php_opcache_enable                  = var.php_opcache_enable
        php_opcache_enable_cli              = var.php_opcache_enable_cli
        php_opcache_interned_strings_buffer = var.php_opcache_interned_strings_buffer
        php_opcache_max_accelerated_files   = var.php_opcache_max_accelerated_files
        php_opcache_max_file_size           = var.php_opcache_max_file_size
        php_opcache_max_wasted_percentage   = var.php_opcache_max_wasted_percentage
        php_opcache_memory_consumption      = var.php_opcache_memory_consumption
        php_opcache_revalidate_freq         = var.php_opcache_revalidate_freq
        php_opcache_revalidate_path         = var.php_opcache_revalidate_path
        php_opcache_validate_timestamps     = var.php_opcache_validate_timestamps
        php_opcache_zend_extension          = var.php_opcache_zend_extension
      }
    }
  }

  # TODO(convert): Set mode if this file isn't meant to be 0644. The task set none, so Ansible left a file that was already there as it was; this step sets 0644.
  step "ending" {
    template {
      source      = "${path.module}/templates/ending.tftpl"
      destination = "/tmp/jinja/ending"
      vars = {
        jinja_flag = var.jinja_flag
      }
    }
  }

  # TODO(convert): Set mode if this file isn't meant to be 0644. The task set none, so Ansible left a file that was already there as it was; this step sets 0644.
  step "only_an_if" {
    template {
      source      = "${path.module}/templates/only.tftpl"
      destination = "/tmp/jinja/only"
      vars = {
        jinja_flag = var.jinja_flag
      }
    }
  }

  # TODO(convert): Set mode if this file isn't meant to be 0644. The task set none, so Ansible left a file that was already there as it was; this step sets 0644.
  step "a_number_alone" {
    template {
      source      = "${path.module}/templates/alone.tftpl"
      destination = "/tmp/jinja/alone"
      vars = {
        jinja_number = var.jinja_number
      }
    }
  }

  # TODO(convert): Set mode if this file isn't meant to be 0644. The task set none, so Ansible left a file that was already there as it was; this step sets 0644.
  step "items_of_a_list_of_maps" {
    template {
      source      = "${path.module}/templates/items.tftpl"
      destination = "/tmp/jinja/items"
      vars = {
        jinja_name  = var.jinja_name
        jinja_sites = var.jinja_sites
        jinja_ups   = var.jinja_ups
      }
    }
  }

  # TODO(convert): Set mode if this file isn't meant to be 0644. The task set none, so Ansible left a file that was already there as it was; this step sets 0644.
  step "blocks" {
    template {
      source      = "${path.module}/templates/blocks.tftpl"
      destination = "/tmp/jinja/blocks"
      vars = {
        jinja_flag = var.jinja_flag
        jinja_name = var.jinja_name
      }
    }
  }

  # TODO(convert): Set mode if this file isn't meant to be 0644. The task set none, so Ansible left a file that was already there as it was; this step sets 0644.
  step "bools_and_a_hash" {
    template {
      source      = "${path.module}/templates/bools.tftpl"
      destination = "/tmp/jinja/bools"
      vars = {
        jinja_flag        = var.jinja_flag
        jinja_note        = var.jinja_note
        jinja_on          = var.jinja_on
        sha1_jinja_secret = sha1(var.jinja_secret)
      }
    }
  }

  # TODO(convert): Set mode if this file isn't meant to be 0644. The task set none, so Ansible left a file that was already there as it was; this step sets 0644.
  step "a_bool_alone" {
    template {
      source      = "${path.module}/templates/lonebool.tftpl"
      destination = "/tmp/jinja/lonebool"
      vars = {
        jinja_on = var.jinja_on
      }
    }
  }

  # TODO(convert): Set mode if this file isn't meant to be 0644. The task set none, so Ansible left a file that was already there as it was; this step sets 0644.
  step "indent" {
    template {
      source      = "${path.module}/templates/indent.tftpl"
      destination = "/tmp/jinja/indent"
      vars = {
        indent_jinja_text_23            = join("\n", [for i, l in split("\n", var.jinja_text) : i > 0 && l != "" ? "                       ${l}" : l])
        indent_jinja_text_2_first       = "  ${join("\n", [for i, l in split("\n", var.jinja_text) : i > 0 && l != "" ? "  ${l}" : l])}"
        indent_jinja_text_2_first_blank = "  ${replace(var.jinja_text, "\n", "\n  ")}"
        indent_jinja_text_4             = join("\n", [for i, l in split("\n", var.jinja_text) : i > 0 && l != "" ? "    ${l}" : l])
      }
    }
  }

  # TODO(convert): Set mode if this file isn't meant to be 0644. The task set none, so Ansible left a file that was already there as it was; this step sets 0644.
  step "values_per_family" {
    template {
      source      = "${path.module}/templates/family.tftpl"
      destination = "/tmp/jinja/family"
      vars = {
        if_12       = { debian = true, redhat = false }[local.os_family[each.key]]
        if_3        = { debian = true, redhat = false }[local.os_family[each.key]]
        if_6        = { debian = true, redhat = false }[local.os_family[each.key]]
        if_9        = { debian = (true) && (!(true)), redhat = (true) && (!(false)) }[local.os_family[each.key]]
        jinja_pid   = { debian = "/run/x.pid", redhat = "/var/run/x.pid" }[local.os_family[each.key]]
        jinja_user  = var.jinja_user != null ? var.jinja_user : { debian = "www-data", redhat = "nginx" }[local.os_family[each.key]]
        jinja_vhost = { debian = "/etc/x/sites-enabled", redhat = "/etc/x/conf.d" }[local.os_family[each.key]]
        jinja_zend  = { debian = "opcache.so", redhat = "" }[local.os_family[each.key]]
      }
    }
  }

  # TODO(convert): Set mode if this file isn't meant to be 0644. The task set none, so Ansible left a file that was already there as it was; this step sets 0644.
  step "facts" {
    template {
      source      = "${path.module}/templates/cpu.tftpl"
      destination = "/tmp/jinja/cpu"
      vars = {
        jinja_cpu_note         = var.jinja_cpu_note != null ? var.jinja_cpu_note : "cpus ${nonsensitive(chomp(data.conn3x_command.ansible_processor_vcpus[each.key].stdout))} $${x} %%{y} \\ \"q\""
        jinja_cpus             = var.jinja_cpus != null ? var.jinja_cpus : "${nonsensitive(chomp(data.conn3x_command.ansible_processor_vcpus[each.key].stdout))}"
        nginx_worker_processes = var.nginx_worker_processes != null ? var.nginx_worker_processes : "\"${nonsensitive(chomp(data.conn3x_command.ansible_processor_vcpus[each.key].stdout))}\""
      }
    }
  }

  # TODO(convert): Set mode if this file isn't meant to be 0644. The task set none, so Ansible left a file that was already there as it was; this step sets 0644.
  step "nested_loops" {
    template {
      source      = "${path.module}/templates/nested.tftpl"
      destination = "/tmp/jinja/nested"
      vars = {
        jinja_pools     = var.jinja_pools
        nginx_upstreams = var.nginx_upstreams
      }
    }
  }

  # TODO(convert): Set mode if this file isn't meant to be 0644. The task set none, so Ansible left a file that was already there as it was; this step sets 0644.
  step "geerlingguy_nginx_s_nginx_conf" {
    template {
      source      = "${path.module}/templates/nginx.conf.tftpl"
      destination = "/tmp/jinja/nginx.conf"
      vars = {
        if_10                               = var.nginx_extra_conf_options != ""
        if_44                               = var.nginx_proxy_cache_path != ""
        if_53                               = var.nginx_extra_http_options != ""
        if_75                               = { debian = true, redhat = false }[local.os_family[each.key]]
        indent_nginx_extra_http_options_4   = join("\n", [for i, l in split("\n", var.nginx_extra_http_options) : i > 0 && l != "" ? "    ${l}" : l])
        indent_nginx_log_format_23          = join("\n", [for i, l in split("\n", var.nginx_log_format) : i > 0 && l != "" ? "                       ${l}" : l])
        nginx_access_log                    = var.nginx_access_log
        nginx_client_max_body_size          = var.nginx_client_max_body_size
        nginx_conf_path                     = "/etc/nginx/conf.d"
        nginx_error_log                     = var.nginx_error_log
        nginx_extra_conf_options            = var.nginx_extra_conf_options
        nginx_keepalive_requests            = var.nginx_keepalive_requests
        nginx_keepalive_timeout             = var.nginx_keepalive_timeout
        nginx_mime_file_path                = "/etc/nginx/mime.types"
        nginx_multi_accept                  = var.nginx_multi_accept
        nginx_pidfile                       = { debian = "/run/nginx.pid", redhat = "/var/run/nginx.pid" }[local.os_family[each.key]]
        nginx_proxy_cache_path              = var.nginx_proxy_cache_path
        nginx_sendfile                      = var.nginx_sendfile
        nginx_server_names_hash_bucket_size = var.nginx_server_names_hash_bucket_size
        nginx_server_tokens                 = var.nginx_server_tokens
        nginx_tcp_nodelay                   = var.nginx_tcp_nodelay
        nginx_tcp_nopush                    = var.nginx_tcp_nopush
        nginx_upstreams                     = var.nginx_upstreams
        nginx_user                          = var.nginx_user != null ? var.nginx_user : { debian = "www-data", redhat = "nginx" }[local.os_family[each.key]]
        nginx_vhost_path                    = { debian = "/etc/nginx/sites-enabled", redhat = "/etc/nginx/conf.d" }[local.os_family[each.key]]
        nginx_worker_connections            = var.nginx_worker_connections
        nginx_worker_processes              = var.nginx_worker_processes != null ? var.nginx_worker_processes : "\"${nonsensitive(chomp(data.conn3x_command.ansible_processor_vcpus[each.key].stdout))}\""
      }
    }
  }

  # TODO(convert): Set mode if this file isn't meant to be 0644. The task set none, so Ansible left a file that was already there as it was; this step sets 0644.
  step "version_tests" {
    template {
      source      = "${path.module}/templates/version.tftpl"
      destination = "/tmp/jinja/version"
      vars = {
        if_1  = concat([for d in concat([for i, c in split(".", var.jinja_version) : tonumber(c) - [3, 12, 10][i] if i < 3], [length(split(".", var.jinja_version)) - 3]) : d if d != 0], [0])[0] >= 0
        if_12 = (!(concat([for d in concat([for i, c in split(".", var.jinja_version) : tonumber(c) - [1, 4][i] if i < 2], [length(split(".", var.jinja_version)) - 2]) : d if d != 0], [0])[0] <= 0)) && (var.jinja_name == "web")
        if_6  = concat([for d in concat([for i, c in split(".", var.jinja_version) : tonumber(c) - [4, 1][i] if i < 2], [length(split(".", var.jinja_version)) - 2]) : d if d != 0], [0])[0] < 0
        if_9  = (concat([for d in concat([for i, c in split(".", var.jinja_version) : tonumber(c) - [3, 12][i] if i < 2], [length(split(".", var.jinja_version)) - 2]) : d if d != 0], [0])[0] == 0) || (concat([for d in concat([for i, c in split(".", var.jinja_version) : tonumber(c) - [3, 12, 0][i] if i < 3], [length(split(".", var.jinja_version)) - 3]) : d if d != 0], [0])[0] == 0)
      }
    }
  }

  # TODO(convert): Set mode if this file isn't meant to be 0644. The task set none, so Ansible left a file that was already there as it was; this step sets 0644.
  step "the_string_and_sameas_tests" {
    template {
      source      = "${path.module}/templates/types.tftpl"
      destination = "/tmp/jinja/types"
      vars = {
        if_13         = true
        if_2          = true
        if_28         = (var.jinja_panic) && (var.jinja_name != "")
        if_30         = !(var.jinja_awake)
        if_9          = true
        jinja_listen  = var.jinja_listen
        jinja_listens = var.jinja_listens
        jinja_name    = var.jinja_name
        jinja_panic   = var.jinja_panic
      }
    }
  }

  # TODO(convert): Set mode if this file isn't meant to be 0644. The task set none, so Ansible left a file that was already there as it was; this step sets 0644.
  step "lists_and_text_built_with_jinja" {
    template {
      source      = "${path.module}/templates/servers.tftpl"
      destination = "/tmp/jinja/servers"
      vars = {
        jinja_greeting = local.jinja_greeting
        jinja_hosts    = local.jinja_hosts
        jinja_servers  = local.jinja_servers
      }
    }
  }

  # TODO(convert): Set mode if this file isn't meant to be 0644. The task set none, so Ansible left a file that was already there as it was; this step sets 0644.
  # TODO(convert): Change the "Ansible managed" text in this step's templates if your ansible.cfg sets ansible_managed. The converter writes ansible-core's default, which is what {{ ansible_managed }} renders when ansible.cfg doesn't set it.
  step "template_by_family" {
    template {
      source      = local.os_family[each.key] == "redhat" ? "${path.module}/templates/managed-RedHat.tftpl" : { debian = "${path.module}/templates/managed-Debian.tftpl" }[local.os_family[each.key]]
      destination = "/tmp/jinja/managed-RedHat"
      vars = {
        jinja_flag = var.jinja_flag
        jinja_name = var.jinja_name
      }
    }
  }
}

# Each host's OS family, for the values the role loads per family. A host
# object's os, such as "ubuntu", is used when given, as for a host this
# plan creates; otherwise its facts are read.
data "conn3x_host" "facts" {
  for_each = var.hosts

  ssh {
    host             = try(each.value.address, each.value)
    port             = try(each.value.port, var.ssh_port)
    user             = try(each.value.user, var.ssh_user)
    host_key         = try(each.value.host_key, null)
    container        = try(each.value.container, null)
    private_key_file = var.ssh_private_key_file
    known_hosts_file = var.ssh_known_hosts_file
    become           = var.ssh_become
  }

  lifecycle {
    postcondition {
      condition     = contains(["debian", "redhat"], self.os_family)
      error_message = "Host ${each.key} is ${self.os_family} family. This circuit picks its values for the Debian and Red Hat families only."
    }
    postcondition {
      condition     = try(local.os_families[each.value.os], self.os_family) == self.os_family
      error_message = "Host ${each.key} is ${self.os_family} family, not what its os says."
    }
  }
}

locals {
  os_families = {
    debian = "debian", ubuntu = "debian",
    rhel   = "redhat", rocky = "redhat", almalinux = "redhat", fedora = "redhat",
  }
  os_family = { for name, h in var.hosts : name => try(local.os_families[h.os], data.conn3x_host.facts[name].os_family) }
}

# Each host's processor_vcpus, counted from /proc/cpuinfo as Ansible's
# fact gathering counts it, which can differ from nproc. Read at plan time,
# so the host has to be up then.
data "conn3x_command" "ansible_processor_vcpus" {
  for_each = var.hosts
  command  = <<-EOT
[ -r /proc/cpuinfo ] || { echo "/proc/cpuinfo can't be read, so Ansible has no processor_vcpus" >&2; exit 1; }
xen=0
if [ -e /proc/xen ]; then
  xen=1
elif [ -r /sys/hypervisor/type ]; then
  if LC_ALL=C grep -q '[^[:print:][:blank:]]' /sys/hypervisor/type; then echo "/sys/hypervisor/type has bytes the probe doesn't read as Ansible does" >&2; exit 1; fi
  if [ "$(LC_ALL=C awk 'NF { sub(/^[ \t]+/, ""); sub(/[ \t]+$/, ""); print; exit }' /sys/hypervisor/type)" = xen ]; then xen=1; fi
fi
if LC_ALL=C grep -q '[^[:print:][:blank:]]' /proc/cpuinfo; then echo "/proc/cpuinfo has bytes the probe doesn't read as Ansible does" >&2; exit 1; fi
LC_ALL=C awk -v xen="$xen" -v arch="$(uname -m)" '
function strip(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
function num(s) { if (s !~ /^[0-9]+$/) { print "/proc/cpuinfo has " key ": " s ", which Ansible cannot read as a number" > "/dev/stderr"; bad = 1; exit 1 } return s + 0 }
function pyround(a, b,   q, r) { q = int(a / b); r = a - q * b; if (2 * r > b || 2 * r == b && q % 2 == 1) q++; return q }
BEGIN { physid = SUBSEP; coreid = SUBSEP }
{
  p = index($0, ":")
  if (p) { key = strip(substr($0, 1, p - 1)); val = strip(substr($0, p + 1)) } else { key = strip($0); val = "" }
  if (xen && key == "flags" && index(val, "vme") == 0) pv = 1
  if (key == "model name" || key == "Processor" || key == "vendor_id" || key == "cpu" || key == "Vendor" || key == "processor") {
    if (key == "vendor_id") vendor++
    if (key == "model name") model++
    if (key == "processor") proc++
    i++
  } else if (key == "physical id") {
    physid = val
    if (!(physid in sockets)) { sockets[physid] = 1; sorder[++ns] = physid }
  } else if (key == "core id") {
    coreid = val
    if (!(coreid in sockets)) { if (!(coreid in cores)) corder[++nc] = coreid; cores[coreid] = 1 }
  } else if (key == "cpu cores") {
    if (!(physid in sockets)) sorder[++ns] = physid
    sockets[physid] = num(val)
  } else if (key == "siblings") {
    if (!(coreid in cores)) corder[++nc] = coreid
    cores[coreid] = num(val)
  } else if (key == "# processors") zp = num(val)
  else if (key == "max thread id") zmt = num(val) + 1
  else if (key == "ncpus active") i = num(val)
}
END {
  if (bad) exit 1
  if (vendor > 0 && vendor == model) i = vendor
  if (arch ~ /^(armv|aarch|ppc)/) i = proc
  if (arch == "s390x") { if (zmt == 0) { print "/proc/cpuinfo has no max thread id, where Ansible divides by it" > "/dev/stderr"; exit 1 } print zp + 0; exit }
  if (pv) { print i + 0; exit }
  count = ns ? ns : i
  c = ns && sockets[sorder[1]] ? sockets[sorder[1]] : 1
  t = nc ? pyround(cores[corder[1]], c) : pyround(1, c)
  print t * count * c
}' /proc/cpuinfo
EOT

  ssh {
    host             = try(each.value.address, each.value)
    port             = try(each.value.port, var.ssh_port)
    user             = try(each.value.user, var.ssh_user)
    host_key         = try(each.value.host_key, null)
    container        = try(each.value.container, null)
    private_key_file = var.ssh_private_key_file
    known_hosts_file = var.ssh_known_hosts_file
    become           = var.ssh_become
  }

  lifecycle {
    postcondition {
      condition     = self.exit_code == 0
      error_message = "Counting the CPUs in /proc/cpuinfo exited ${self.exit_code} on host ${each.key}, where Ansible would have no processor_vcpus."
    }
  }
}
