# Converted from the Ansible role defined by conn3x convert ansible.
# Search for TODO(convert) to find what still needs a person.

circuit "defined" {
  hosts = var.hosts

  ssh {
    user             = var.ssh_user
    port             = var.ssh_port
    private_key_file = var.ssh_private_key_file
    known_hosts_file = var.ssh_known_hosts_file
    become           = var.ssh_become
  }

  # Task "Default the marker when the caller sets none." (tasks/main.yml line 2) sets defined_marker where its when holds: the steps after it that read it use a local named after it, which holds for each host the value of the last such set_fact whose when holds, else the caller's value.

  step "mark_that_the_caller_set_a_site" {
    when = var.defined_site != null
    line {
      path   = "/etc/defined-site"
      create = true
      line   = "set"
      mode   = "0644"
    }
  }

  step "mark_that_no_site_was_set" {
    when = var.defined_site == null
    line {
      path   = "/etc/defined-nosite"
      create = true
      line   = "unset"
      mode   = "0644"
    }
  }

  step "write_the_label_if_there_is_one" {
    when = var.defined_label != ""
    line {
      path   = "/etc/defined-label"
      create = true
      line   = var.defined_label
      mode   = "0644"
    }
  }

  # Task "Never runs, as the role always defines its default." (tasks/main.yml line 31) tests whether defined_dir is defined, and inside the role it always is: a caller can override a role default but not undefine it, so the when is false and the task never runs, and converts to nothing.

  step "write_the_marker" {
    line {
      path   = "/etc/defined-marker"
      create = true
      line   = "${local.defined_marker}"
      mode   = "0644"
    }
  }
}

# The values the role's set_facts give, for the steps after them that
# read them. Null where none of them holds and the role has no default,
# which stops the plan for a step that reads it there, as Ansible stops
# on the undefined name.
locals {
  defined_marker = (var.defined_marker == null) ? "unset" : var.defined_marker
}
