# Converted from the Ansible role mapdef by conn3x convert ansible.
# Search for TODO(convert) to find what still needs a person.

circuit "mapdef" {
  hosts = var.hosts

  ssh {
    user             = var.ssh_user
    port             = var.ssh_port
    private_key_file = var.ssh_private_key_file
    known_hosts_file = var.ssh_known_hosts_file
    become           = var.ssh_become
  }

  step "mark_the_flannel_network" {
    when = var.mapdef_net.cni == "flannel"
    line {
      path   = "/etc/mapdef-flannel"
      create = true
      line   = "flannel"
      mode   = "0644"
    }
  }

  step "mark_another_network" {
    when = var.mapdef_net.cni != "flannel"
    line {
      path   = "/etc/mapdef-other"
      create = true
      line   = "other"
      mode   = "0644"
    }
  }

  step "mark_options_set" {
    when = length(keys(var.mapdef_opts)) > 0
    line {
      path   = "/etc/mapdef-opts"
      create = true
      line   = "opts"
      mode   = "0644"
    }
  }

  step "mark_entries_set" {
    when = length(var.mapdef_hba) > 0
    line {
      path   = "/etc/mapdef-hba"
      create = true
      line   = "hba"
      mode   = "0644"
    }
  }
}
