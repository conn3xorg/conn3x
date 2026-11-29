variable "hosts" {
  type        = any
  description = "The hosts to configure: a map of names to addresses, or to host objects with an address and settings such as host_key, and os (debian, ubuntu, rocky, almalinux, rhel or fedora) for a host whose facts can't be read yet."

  validation {
    condition     = can(keys(var.hosts)) && alltrue([for v in values(var.hosts) : can(tostring(v)) || can(tostring(v.address))])
    error_message = "hosts must be a map whose values are addresses, or objects with an address."
  }

  validation {
    condition     = alltrue([for h in var.hosts : contains(["debian", "ubuntu", "rocky", "almalinux", "rhel", "fedora"], try(h.os, "debian"))])
    error_message = "A host object's os must be one of debian, ubuntu, rocky, almalinux, rhel or fedora. CentOS Linux reached end of life on 30 June 2024: use Rocky Linux."
  }
}

variable "ssh_user" {
  type        = string
  default     = "root"
  description = "The user to log in as."
}

variable "ssh_port" {
  type        = number
  default     = 22
  description = "The SSH port."
}

variable "ssh_private_key_file" {
  type        = string
  default     = null
  description = "Path to a private key file. When null, Conn3x uses the SSH agent."
}

variable "ssh_known_hosts_file" {
  type        = string
  default     = null
  description = "The known_hosts file to check host keys against. When null, Conn3x uses ~/.ssh/known_hosts."
}

variable "ssh_become" {
  type        = bool
  default     = false
  description = "Run every command as root through sudo. Set this when ssh_user isn't root."
}

variable "setfact_marker" {
  type        = string
  default     = "/etc/setfact-default"
  description = "From the role's defaults/main.yml."
  validation {
    condition     = startswith(var.setfact_marker, "/")
    error_message = "setfact_marker goes in a path, so it must be an absolute path, starting with /."
  }
  validation {
    condition     = !strcontains(var.setfact_marker, "$")
    error_message = "setfact_marker goes in a path, so it must be a path without a $, which Ansible expands from the environment on the host."
  }
  validation {
    condition     = !strcontains(var.setfact_marker, "\u0000")
    error_message = "setfact_marker goes in a path, so it must be a path without a NUL character, which no path can hold."
  }
}
