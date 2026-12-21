# Converted from the Ansible role whentail by conn3x convert ansible.
# Search for TODO(convert) to find what still needs a person.

circuit "whentail" {
  hosts = var.hosts

  ssh {
    user             = var.ssh_user
    port             = var.ssh_port
    private_key_file = var.ssh_private_key_file
    known_hosts_file = var.ssh_known_hosts_file
    become           = var.ssh_become
  }

  # Task "Read the installed version." (tasks/main.yml line 2) probes each host: data.conn3x_command.whentail_installed, after the circuit, runs it at plan time, and the steps whose when read whentail_installed test its result.

  step "mark_that_the_system_is_linux" {
    when = true
    line {
      path   = "/etc/whentail-linux"
      create = true
      line   = "linux"
      mode   = "0644"
    }
  }

  step "mark_an_installed_version_that_isn_t_the_one_wanted" {
    when = data.conn3x_command.whentail_installed[each.key].exit_code == 0 && !nonsensitive(strcontains(chomp(data.conn3x_command.whentail_installed[each.key].stdout), var.whentail_version))
    line {
      path   = "/etc/whentail-stale"
      create = true
      line   = "stale"
      mode   = "0644"
    }
  }

  step "mark_a_version_to_install" {
    when = (data.conn3x_command.whentail_installed[each.key].exit_code != 0) || (!nonsensitive(strcontains(chomp(data.conn3x_command.whentail_installed[each.key].stdout), var.whentail_version)))
    line {
      path   = "/etc/whentail-install"
      create = true
      line   = "install"
      mode   = "0644"
    }
  }

  step "mark_exactly_one_file" {
    when = length(var.whentail_files) == 1
    line {
      path   = "/etc/whentail-one"
      create = true
      line   = "one"
      mode   = "0644"
    }
  }
}

# Task "Read the installed version." (tasks/main.yml line 2) probes each host at plan time,
# as Ansible ran it before any task had changed the host. The steps whose
# when read whentail_installed test its result.
data "conn3x_command" "whentail_installed" {
  for_each = var.hosts
  command  = "exec cat /etc/whentail-version"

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
}
