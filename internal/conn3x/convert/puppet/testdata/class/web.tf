# Converted from the Puppet class web by conn3x convert puppet.
# Search for TODO(convert) to find what still needs a person.

variable "web_hosts" {
  type        = map(string)
  description = "Hosts to apply the Puppet class web to, as name = address."
}

variable "ssh_user" {
  type        = string
  description = "User Conn3x logs in as."
}

variable "ssh_private_key_file" {
  type        = string
  description = "Private key Conn3x logs in with."
}

circuit "web" {
  hosts = var.web_hosts

  ssh {
    user             = var.ssh_user
    private_key_file = var.ssh_private_key_file
    become           = true
  }

  # Puppet carries on past a failed resource with every resource that doesn't depend on it; this circuit stops a host at its first failed step.

  # Puppet: modules/web/manifests/init.pp line 7, Package[nginx]
  # TODO(convert): takes $web::package from the class's default; Puppet looks it up in Hiera first, and the control repo has no hiera.yaml for the converter to read
  # TODO(convert): takes $web::version from the class's default; Puppet looks it up in Hiera first, and the control repo has no hiera.yaml for the converter to read
  step "package_nginx" {
    package {
      name  = "nginx"
      state = "latest"
    }
  }

  # Puppet: modules/web/manifests/init.pp line 8, Package[curl]
  step "package_curl" {
    package {
      name = "curl"
    }
  }

  # Puppet: modules/web/manifests/init.pp line 9, Package[telnet]
  step "package_telnet" {
    package {
      name  = "telnet"
      state = "absent"
    }
  }

  # Puppet: modules/web/manifests/init.pp line 10, Package[pinned]
  step "package_pinned" {
    package {
      name    = "pinned"
      version = "1.2.3"
    }
  }

  # Puppet: modules/web/manifests/init.pp line 12, Service[nginx]
  # TODO(convert): takes $web::manage_service from the class's default; Puppet looks it up in Hiera first, and the control repo has no hiera.yaml for the converter to read
  # TODO(convert): takes $web::package from the class's default; Puppet looks it up in Hiera first, and the control repo has no hiera.yaml for the converter to read
  step "service_nginx" {
    service {
      name    = "nginx"
      state   = "started"
      enabled = true
    }
  }

  # Puppet: modules/web/manifests/init.pp line 18, Service[debug-shell]
  step "service_debug_shell" {
    service {
      name   = "debug-shell"
      state  = "stopped"
      masked = true
    }
  }

  # Puppet: modules/web/manifests/init.pp line 8, Package[git]
  step "package_git" {
    package {
      name = "git"
    }
  }

  # Puppet: modules/web/manifests/init.pp line 19, File[/etc/motd]
  # TODO(convert): Set mode if this file isn't meant to be 0644. The resource sets none, so Puppet leaves the mode of one that's already there, and OpenVox created a new one 0644 under the umask 022 it ran with; this step sets 0644.
  step "file_etc_motd" {
    file {
      path    = "/etc/motd"
      content = "hi"
    }
    notify = [handler.service_reloaded]
  }

  # TODO(convert): Resource Package[vim] (modules/web/manifests/extra.pp line 2) has ensure => purged, which the converter doesn't convert.

  # TODO(convert): Resource Service[other] (modules/web/manifests/extra.pp line 3) sets hasrestart, which the converter doesn't convert.

  # TODO(convert): Resource Service[quiet] (modules/web/manifests/extra.pp line 4) sets neither ensure nor enable, and nothing refreshes it, so it leaves a step nothing to do.

  # Puppet: modules/web/manifests/extra.pp line 6, Package[yum-utils]
  step "package_yum_utils" {
    when = lower({ redhat = "RedHat", debian = "Debian", suse = "Suse", alpine = "Alpine", arch = "Archlinux" }[data.conn3x_host.facts[each.key].os_family]) == "redhat"
    package {
      name = "yum-utils"
    }
  }

  # Puppet: modules/web/manifests/extra.pp line 9, Service[reloaded]
  # TODO(convert): On the first apply the steps that notify this handler are new to Conn3x, so it runs once even where Puppet would find nothing changed.
  # TODO(convert): Puppet doesn't restart the service when the same run started it, as OpenVox did; the handler still runs then, so that apply restarts it once more.
  step "service_reloaded" {
    service {
      name  = "reloaded"
      state = "started"
    }
  }

  # Puppet refreshes Service[reloaded] here.
  flush "restart_service_reloaded" {
  }

  # Puppet: modules/web/manifests/site.pp line 2, Package[site-shop]
  step "package_site_shop" {
    package {
      name = "site-shop"
    }
  }

  # Puppet: modules/web/manifests/site.pp line 3, Service[site-shop]
  step "service_site_shop" {
    service {
      name    = "site-shop"
      state   = "stopped"
      enabled = false
    }
  }

  handler "service_reloaded" {
    service {
      name   = "reloaded"
      action = "restart"
    }
  }
}

# Each host's facts, for the steps in branches on facts.
# A when reads them in Puppet's spelling, and fails the plan on a host it doesn't name.
data "conn3x_host" "facts" {
  for_each = var.web_hosts

  ssh {
    host             = each.value
    user             = var.ssh_user
    private_key_file = var.ssh_private_key_file
  }
}
