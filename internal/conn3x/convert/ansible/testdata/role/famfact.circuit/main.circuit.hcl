# Converted from the Ansible role famfact by conn3x convert ansible.
# Search for TODO(convert) to find what still needs a person.

circuit "famfact" {
  hosts = var.hosts

  ssh {
    user             = var.ssh_user
    port             = var.ssh_port
    private_key_file = var.ssh_private_key_file
    known_hosts_file = var.ssh_known_hosts_file
    become           = var.ssh_become
  }

  # Task "Include OS-specific variables." (tasks/main.yml line 2) loads per-OS values from vars/: the steps below that use those values look them up by each host's family.

  # Task "Define famfact_file." (tasks/setup.yml line 2) defaults famfact_file to __famfact_file from vars/<family>.yml: it's a variable the caller can set, and the steps below use the family's value when it's null.

  # Task "Define famfact_dirs." (tasks/setup.yml line 7) defaults famfact_dirs to __famfact_dirs from vars/<family>.yml: it's a variable the caller can set, and the steps below use the family's value when it's null.

  # TODO(convert): Task "Write the config file." (tasks/setup.yml line 12) refers to "famfact_file", a secret the role sets for each OS family, which the converter doesn't write into the circuit; set it yourself.
  #   - name: (secret left out; see the playbook)
  #     lineinfile:
  #       path: (secret left out; see the playbook)
  #       line: (secret left out; see the playbook)
  #       mode: (secret left out; see the playbook)
  #       create: (secret left out; see the playbook)
  #     when:
  #       - (secret left out; see the playbook)

  step "make_the_directories" {
    for_each = var.famfact_dirs != null ? var.famfact_dirs : { "debian" = ["famfact-deb-a", "famfact-deb-b"], "redhat" = ["famfact-rh"] }[local.os_family[each.key]]
    when     = var.famfact_enabled
    directory {
      path = "/srv/${item.value}"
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
