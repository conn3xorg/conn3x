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
}
