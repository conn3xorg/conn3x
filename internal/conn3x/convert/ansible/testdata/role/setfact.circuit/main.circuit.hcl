# Converted from the Ansible role setfact by conn3x convert ansible.
# Search for TODO(convert) to find what still needs a person.

circuit "setfact" {
  hosts = var.hosts

  ssh {
    user             = var.ssh_user
    port             = var.ssh_port
    private_key_file = var.ssh_private_key_file
    known_hosts_file = var.ssh_known_hosts_file
    become           = var.ssh_become
  }

  step "before_the_set_fact_the_default" {
    directory {
      path = var.setfact_marker
    }
  }

  # Task "Red Hat 10 and later pick their own." (tasks/main.yml line 7) sets setfact_marker where its when holds: the steps after it that read it use a local named after it, which holds for each host the value of the last such set_fact whose when holds, else the role default.

  step "after_it_the_set_fact_s_value_where_it_held" {
    directory {
      path = "${local.setfact_marker[each.key]}-after"
    }
  }

  # Task "Pick the tool on Ubuntu." (tasks/setup-Debian.yml line 2) sets setfact_tool where its when holds: the steps after it that read it use a local named after it, which holds for each host the value of the last such set_fact whose when holds, and a host none of them holds for stops at plan, as Ansible stops on the undefined name.

  # TODO(convert): Set mode if this file isn't meant to be 0644. The task set none, so Ansible left a file that was already there as it was; this step sets 0644.
  step "record_the_tool" {
    when = local.os_family[each.key] == "debian"
    file {
      path    = "/etc/setfact-tool"
      content = "${local.setfact_tool_1[each.key]}\n"
    }
  }

  # Task "Pick the tool." (tasks/setup-RedHat.yml line 2) sets setfact_tool where its when holds: the steps after it that read it use a local named after it, which holds for each host the value of the last such set_fact whose when holds, and a host none of them holds for stops at plan, as Ansible stops on the undefined name.

  # TODO(convert): Set mode if this file isn't meant to be 0644. The task set none, so Ansible left a file that was already there as it was; this step sets 0644.
  step "record_the_tool_2" {
    when = local.os_family[each.key] == "redhat"
    file {
      path    = "/etc/setfact-tool"
      content = "${local.setfact_tool[each.key]}\n"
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

# The values the role's set_facts give, for the steps after them that
# read them. Null where none of them holds and the role has no default,
# which stops the plan for a step that reads it there, as Ansible stops
# on the undefined name.
locals {
  setfact_marker = { for name, h in var.hosts : name => ((local.os_family[name] == "redhat") && (try(tonumber(split(".", data.conn3x_host.facts[name].os_version)[0]), 0) >= 10)) ? "/srv/setfact-redhat10" : var.setfact_marker }
  setfact_tool   = { for name, h in var.hosts : name => (local.os_family[name] == "redhat") ? "dnf" : (try(var.hosts[name].os, data.conn3x_host.facts[name].os_id) == "ubuntu") && (local.os_family[name] == "debian") ? "apt" : null }
  setfact_tool_1 = { for name, h in var.hosts : name => (try(var.hosts[name].os, data.conn3x_host.facts[name].os_id) == "ubuntu") && (local.os_family[name] == "debian") ? "apt" : null }
}
