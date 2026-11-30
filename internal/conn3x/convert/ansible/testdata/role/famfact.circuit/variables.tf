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

variable "famfact_enabled" {
  type        = bool
  default     = true
  description = "From the role's defaults/main.yml."
}

variable "famfact_file" {
  type        = string
  default     = null
  description = "Set by the caller; otherwise __famfact_file from vars/<family>.yml, for each host's family."
}

variable "famfact_dirs" {
  type        = list(string)
  default     = null
  description = "Set by the caller; otherwise the list __famfact_dirs sets in the vars/ file each host loads. Each item is one pass of the loop that uses it."
  validation {
    condition     = var.famfact_dirs == null || length(distinct(var.famfact_dirs)) == length(var.famfact_dirs)
    error_message = "famfact_dirs can't hold the same value twice: a step runs once per item."
  }
}
