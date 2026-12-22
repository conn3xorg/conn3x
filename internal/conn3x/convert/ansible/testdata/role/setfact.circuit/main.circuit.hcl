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

  # TODO(convert): Task "Pick the tool on Ubuntu." (tasks/setup-Debian.yml line 2) sets setfact_tool, which nothing in the role reads: it's for a role later in the play, and a circuit doesn't hand facts to another. Set the value where you call the circuit that reads it.
  #   - (secret left out; see the playbook): (secret left out; see the playbook)
  #     (secret left out; see the playbook): (secret left out; see the playbook)
  #     (secret left out; see the playbook): (secret left out; see the playbook)

  # TODO(convert): Task "Record the tool." (tasks/setup-Debian.yml line 7) line reads "setfact_tool" after a set_fact of it that stays for review, so its value here isn't known.
  #   - name: (secret left out; see the playbook)
  #     lineinfile:
  #       path: (secret left out; see the playbook)
  #       line: (secret left out; see the playbook)
  #       create: (secret left out; see the playbook)
  #     when: (secret left out; see the playbook)

  # TODO(convert): Task "Pick the tool." (tasks/setup-RedHat.yml line 2) sets setfact_tool, which nothing in the role reads: it's for a role later in the play, and a circuit doesn't hand facts to another. Set the value where you call the circuit that reads it.
  #   - (secret left out; see the playbook): (secret left out; see the playbook)
  #     (secret left out; see the playbook): (secret left out; see the playbook)
  #     (secret left out; see the playbook): (secret left out; see the playbook)

  # TODO(convert): Task "Record the tool." (tasks/setup-RedHat.yml line 6) line reads "setfact_tool" after a set_fact of it that stays for review, so its value here isn't known.
  #   - name: (secret left out; see the playbook)
  #     lineinfile:
  #       path: (secret left out; see the playbook)
  #       line: (secret left out; see the playbook)
  #       create: (secret left out; see the playbook)
  #     when: (secret left out; see the playbook)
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
}
