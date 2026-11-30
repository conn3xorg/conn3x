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
    file {
      path    = "/etc/mapdef-flannel"
      content = "flannel\n"
      mode    = "0644"
    }
  }

  step "mark_another_network" {
    when = var.mapdef_net.cni != "flannel"
    file {
      path    = "/etc/mapdef-other"
      content = "other\n"
      mode    = "0644"
    }
  }

  step "mark_options_set" {
    when = length(keys(var.mapdef_opts)) > 0
    file {
      path    = "/etc/mapdef-opts"
      content = "opts\n"
      mode    = "0644"
    }
  }

  step "mark_entries_set" {
    when = length(var.mapdef_hba) > 0
    file {
      path    = "/etc/mapdef-hba"
      content = "hba\n"
      mode    = "0644"
    }
  }
}
