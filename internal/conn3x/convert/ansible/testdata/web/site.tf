# Converted from site.yml by conn3x convert ansible.
# Search for TODO(convert) to find what still needs a person.

variable "web_hosts" {
  type        = map(string)
  description = "Hosts in the Ansible group \"web\", as name = address."
}

variable "ssh_user" {
  type        = string
  description = "User Conn3x logs in as."
}

variable "ssh_private_key_file" {
  type        = string
  description = "Private key Conn3x logs in with."
}

circuit "web_servers" {
  hosts = var.web_hosts

  ssh {
    user             = var.ssh_user
    private_key_file = var.ssh_private_key_file
    become           = true
  }

  step "install_nginx" {
    package {
      name = "nginx"
    }
  }

  # update_cache dropped: Conn3x refreshes the package lists when a package isn't found.
  step "install_tools_curl" {
    package {
      name = "curl"
    }
  }

  step "install_tools_git" {
    package {
      name = "git"
    }
  }

  # TODO(convert): Task "Write the home page" (site.yml line 18) line uses a value the converter withholds, a secret the play or inventory sets or one that free text, as a command line, a URL or a template, reads, so it doesn't write it into the circuit; set it yourself, a secret from a sensitive variable into a write-only argument.
  #   - name: (secret left out; see the playbook)
  #     lineinfile:
  #       path: (secret left out; see the playbook)
  #       line: (secret left out; see the playbook)
  #       mode: (secret left out; see the playbook)
  #       create: (secret left out; see the playbook)
  #     notify: (secret left out; see the playbook)

  step "ship_the_nginx_config" {
    file {
      path    = "/etc/nginx/nginx.conf"
      content = file("${path.module}/files/nginx.conf")
      mode    = "0644"
    }
    notify = [handler.restart_nginx]
  }

  # TODO(convert): Task "Listen on the port" (site.yml line 34) line uses a value the converter withholds, a secret the play or inventory sets or one that free text, as a command line, a URL or a template, reads, so it doesn't write it into the circuit; set it yourself, a secret from a sensitive variable into a write-only argument.
  #   - name: (secret left out; see the playbook)
  #     lineinfile:
  #       path: (secret left out; see the playbook)
  #       regexp: (secret left out; see the playbook)
  #       line: (secret left out; see the playbook)

  step "start_nginx" {
    service {
      name    = "nginx"
      state   = "started"
      enabled = true
    }
  }

  step "allow_http" {
    firewalld {
      service = "http"
    }
  }

  # Conn3x keeps the job in /etc/cron.d, 0600, rather than the user's crontab.
  # TODO(convert): Delete the "#Ansible: clean tmp" job Ansible left in the user's crontab, or it runs twice.
  step "nightly_cleanup" {
    cron {
      name     = "clean-tmp"
      schedule = "15 3 * * *"
      command  = "find /tmp -mtime +7 -delete"
      mode     = "0600"
    }
  }

  step "build_the_site" {
    command {
      command = "exec make -C /srv/site"
      creates = "/srv/site/public"
    }
  }

  step "users_from_a_list" {
    for_each = ["alice", "bob"]
    user {
      name = item.value
    }
  }

  # Task "Say hello" (site.yml line 70): debug only prints, so it changes nothing on hosts and is left out. Its message isn't copied here, in case it holds a secret; see the playbook.

  # TODO(convert): Task "Check the disk" (site.yml line 73) uses the stat module, which has no Conn3x equivalent yet.
  #   - name: (secret left out; see the playbook)
  #     stat:
  #       path: (secret left out; see the playbook)

  handler "reload_nginx" {
    service {
      name   = "nginx"
      action = "reload"
    }
  }

  handler "restart_nginx" {
    service {
      name   = "nginx"
      action = "restart"
    }
  }
}
