variable "hosts" {
  type        = any
  description = "The hosts to configure: a map of names to addresses, or to host objects with an address and settings such as host_key."

  validation {
    condition     = can(keys(var.hosts)) && alltrue([for v in values(var.hosts) : can(tostring(v)) || can(tostring(v.address))])
    error_message = "hosts must be a map whose values are addresses, or objects with an address."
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

variable "defined_dir" {
  type        = string
  default     = "/etc"
  description = "From the role's defaults/main.yml."
}

variable "defined_label" {
  type        = string
  default     = ""
  description = "From the role's defaults/main.yml."
}

variable "defined_marker" {
  type        = any
  default     = null
  description = "Set by the caller: the role has no default for it, and tests whether it's defined, which null reads as not."
}

variable "defined_site" {
  type        = any
  default     = null
  description = "Set by the caller: the role has no default for it, and tests whether it's defined, which null reads as not."
}
