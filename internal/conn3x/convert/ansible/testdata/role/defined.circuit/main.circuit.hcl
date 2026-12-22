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

  # TODO(convert): Task "Default the marker when the caller sets none." (tasks/main.yml line 2) tests whether defined_marker is defined, and the role sets defined_marker as it runs (tasks/main.yml line 2, set_fact), so whether it's defined turns on whether that ran.
  #   - (secret left out; see the playbook): (secret left out; see the playbook)
  #     (secret left out; see the playbook): (secret left out; see the playbook)
  #     (secret left out; see the playbook): (secret left out; see the playbook)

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

  # TODO(convert): Task "Write the marker." (tasks/main.yml line 39) line reads "defined_marker" after a set_fact of it that stays for review, so its value here isn't known.
  #   - name: (secret left out; see the playbook)
  #     lineinfile:
  #       path: (secret left out; see the playbook)
  #       line: (secret left out; see the playbook)
  #       mode: (secret left out; see the playbook)
  #       create: (secret left out; see the playbook)
}
