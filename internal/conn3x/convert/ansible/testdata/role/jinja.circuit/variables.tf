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

variable "jinja_flag" {
  type        = bool
  default     = false
  description = "From the role's defaults/main.yml."
}

variable "jinja_name" {
  type        = string
  default     = "web"
  description = "From the role's defaults/main.yml."
}

variable "jinja_number" {
  type        = number
  default     = 0
  description = "From the role's defaults/main.yml."
}

variable "jinja_switch" {
  type        = string
  default     = "yes"
  description = "From the role's defaults/main.yml."
}

variable "varnish_config_path" {
  type        = string
  default     = "/etc/varnish"
  description = "From the role's defaults/main.yml."
}

variable "varnish_listen_address" {
  type        = string
  default     = ""
  description = "From the role's defaults/main.yml."
}

variable "varnish_listen_port" {
  type        = string
  default     = "80"
  description = "From the role's defaults/main.yml."
}

variable "varnish_admin_listen_host" {
  type        = string
  default     = "127.0.0.1"
  description = "From the role's defaults/main.yml."
}

variable "varnish_admin_listen_port" {
  type        = string
  default     = "6082"
  description = "From the role's defaults/main.yml."
}

variable "varnish_storage" {
  type        = string
  default     = "file,/var/lib/varnish/varnish_storage.bin,256M"
  description = "From the role's defaults/main.yml."
}

variable "varnishd_extra_options" {
  type        = string
  default     = ""
  description = "From the role's defaults/main.yml."
}

variable "php_opcache_zend_extension" {
  type        = string
  default     = "opcache.so"
  description = "From the role's defaults/main.yml."
}

variable "php_opcache_enable" {
  type        = string
  default     = "1"
  description = "From the role's defaults/main.yml."
}

variable "php_opcache_enable_cli" {
  type        = string
  default     = "0"
  description = "From the role's defaults/main.yml."
}

variable "php_opcache_memory_consumption" {
  type        = string
  default     = "96"
  description = "From the role's defaults/main.yml."
}

variable "php_opcache_interned_strings_buffer" {
  type        = string
  default     = "16"
  description = "From the role's defaults/main.yml."
}

variable "php_opcache_max_accelerated_files" {
  type        = string
  default     = "4096"
  description = "From the role's defaults/main.yml."
}

variable "php_opcache_max_wasted_percentage" {
  type        = string
  default     = "5"
  description = "From the role's defaults/main.yml."
}

variable "php_opcache_validate_timestamps" {
  type        = string
  default     = "1"
  description = "From the role's defaults/main.yml."
}

variable "php_opcache_revalidate_path" {
  type        = string
  default     = "0"
  description = "From the role's defaults/main.yml."
}

variable "php_opcache_revalidate_freq" {
  type        = string
  default     = "2"
  description = "From the role's defaults/main.yml."
}

variable "php_opcache_max_file_size" {
  type        = string
  default     = "0"
  description = "From the role's defaults/main.yml."
}

variable "php_opcache_blacklist_filename" {
  type        = string
  default     = ""
  description = "From the role's defaults/main.yml."
}

variable "jinja_on" {
  type        = bool
  default     = true
  description = "From the role's defaults/main.yml."
}

variable "jinja_secret" {
  type        = string
  default     = "s3cret"
  description = "From the role's defaults/main.yml."
}

variable "jinja_note" {
  type        = string
  default     = "note"
  description = "From the role's defaults/main.yml."
  validation {
    condition     = !endswith(var.jinja_note, "\n")
    error_message = "jinja_note can't end in a line break: a template prints it last, and Ansible adds the template's own line breaks back only as far as the file lacks them, which Conn3x doesn't."
  }
}

variable "jinja_list" {
  type        = list(string)
  default     = ["one", "two"]
  description = "From the role's defaults/main.yml. Each item is one pass of the loop that uses it, so the list can't hold the same value twice."
}

variable "nfs_exports" {
  type        = list(string)
  default     = []
  description = "From the role's defaults/main.yml. Each item is one pass of the loop that uses it, so the list can't hold the same value twice."
}

variable "jinja_sites" {
  type = list(object({ alias = optional(string), mode = string, name = string, root = optional(string) }))
  default = [{
    mode = "rw"
    name = "one"
    root = "/srv/one"
    }, {
    alias = "www.two"
    mode  = ""
    name  = "two"
  }]
  description = "From the role's defaults/main.yml. Each item is one pass of the loop that uses it."
}

variable "jinja_ups" {
  type        = list(object({ host = string }))
  default     = []
  description = "From the role's defaults/main.yml. Each item is one pass of the loop that uses it."
}
