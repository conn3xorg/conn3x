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
