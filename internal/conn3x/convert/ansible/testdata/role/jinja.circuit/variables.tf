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

# Default "jinja_zend" (defaults/main.yml line 49) is also set in vars/RedHat.yml, which wins in Ansible once an include_vars loads it, so tasks use the value from there. Tasks that use it are marked TODO(convert).

variable "jinja_flag" {
  type        = bool
  default     = false
  description = "From the role's defaults/main.yml."
}

variable "jinja_name" {
  type        = string
  default     = "web"
  description = "From the role's defaults/main.yml."
  validation {
    condition     = !endswith(var.jinja_name, "\n")
    error_message = "jinja_name can't end in a line break: a template prints it last, and Ansible adds the template's own line breaks back only as far as the file lacks them, which Conn3x doesn't."
  }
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

variable "jinja_text" {
  type        = string
  default     = "'one' 'two'\n\n'three'"
  description = "From the role's defaults/main.yml."
  validation {
    condition     = length(regexall("[\\r\\v\\f\\x1c-\\x1e\\x{85}\\x{2028}\\x{2029}]", var.jinja_text)) == 0
    error_message = "jinja_text can't have a line separator other than \\n, such as \\r: a template indents it, and Jinja's indent starts a line at each of them, which Conn3x doesn't."
  }
}

variable "nginx_worker_connections" {
  type        = string
  default     = "1024"
  description = "From the role's defaults/main.yml."
}

variable "nginx_multi_accept" {
  type        = string
  default     = "off"
  description = "From the role's defaults/main.yml."
}

variable "nginx_error_log" {
  type        = string
  default     = "/var/log/nginx/error.log warn"
  description = "From the role's defaults/main.yml."
}

variable "nginx_access_log" {
  type        = string
  default     = "/var/log/nginx/access.log main buffer=16k flush=2m"
  description = "From the role's defaults/main.yml."
}

variable "nginx_sendfile" {
  type        = string
  default     = "on"
  description = "From the role's defaults/main.yml."
}

variable "nginx_tcp_nopush" {
  type        = string
  default     = "on"
  description = "From the role's defaults/main.yml."
}

variable "nginx_tcp_nodelay" {
  type        = string
  default     = "on"
  description = "From the role's defaults/main.yml."
}

variable "nginx_keepalive_timeout" {
  type        = string
  default     = "75"
  description = "From the role's defaults/main.yml."
}

variable "nginx_keepalive_requests" {
  type        = string
  default     = "600"
  description = "From the role's defaults/main.yml."
}

variable "nginx_server_tokens" {
  type        = string
  default     = "on"
  description = "From the role's defaults/main.yml."
}

variable "nginx_client_max_body_size" {
  type        = string
  default     = "64m"
  description = "From the role's defaults/main.yml."
}

variable "nginx_server_names_hash_bucket_size" {
  type        = string
  default     = "64"
  description = "From the role's defaults/main.yml."
}

variable "nginx_proxy_cache_path" {
  type        = string
  default     = ""
  description = "From the role's defaults/main.yml."
}

variable "nginx_extra_conf_options" {
  type        = string
  default     = ""
  description = "From the role's defaults/main.yml."
}

variable "nginx_extra_http_options" {
  type        = string
  default     = ""
  description = "From the role's defaults/main.yml."
  validation {
    condition     = length(regexall("[\\r\\v\\f\\x1c-\\x1e\\x{85}\\x{2028}\\x{2029}]", var.nginx_extra_http_options)) == 0
    error_message = "nginx_extra_http_options can't have a line separator other than \\n, such as \\r: a template indents it, and Jinja's indent starts a line at each of them, which Conn3x doesn't."
  }
}

variable "nginx_log_format" {
  type        = string
  default     = "'$remote_addr - $remote_user [$time_local] \"$request\" '\n'$status $body_bytes_sent \"$http_referer\" '\n'\"$http_user_agent\" \"$http_x_forwarded_for\"'"
  description = "From the role's defaults/main.yml."
  validation {
    condition     = length(regexall("[\\r\\v\\f\\x1c-\\x1e\\x{85}\\x{2028}\\x{2029}]", var.nginx_log_format)) == 0
    error_message = "nginx_log_format can't have a line separator other than \\n, such as \\r: a template indents it, and Jinja's indent starts a line at each of them, which Conn3x doesn't."
  }
}

variable "jinja_version" {
  type        = string
  default     = "3.12.2"
  description = "From the role's defaults/main.yml."
  validation {
    condition     = can(regex("^[0-9]{1,100}(?:\\.[0-9]{1,100})*$", var.jinja_version))
    error_message = "jinja_version must be numbers of up to 100 digits separated by dots, such as 3.12.2: Ansible's version test compares it, and Conn3x compares only that form the same way."
  }
}

variable "jinja_listen" {
  type        = string
  default     = "127.0.0.1"
  description = "From the role's defaults/main.yml."
}

variable "jinja_panic" {
  type        = bool
  default     = false
  description = "From the role's defaults/main.yml."
}

variable "jinja_awake" {
  type        = bool
  default     = true
  description = "From the role's defaults/main.yml."
}

variable "jinja_area" {
  type        = string
  default     = ""
  description = "From the role's defaults/main.yml."
}

variable "jinja_greeting" {
  type        = string
  default     = null
  description = "From the role's defaults/main.yml. Left null, it's built from jinja_name as the role builds it, in local.jinja_greeting."
}

locals {
  jinja_greeting = var.jinja_greeting != null ? var.jinja_greeting : var.jinja_name != "" ? "hi ${var.jinja_name}" : "nobody"
}

variable "jinja_cpu_note" {
  type        = string
  default     = null
  description = "From the role's defaults/main.yml. Left null, each host gets the value Ansible builds from that host's facts."
}

variable "jinja_cpus" {
  type        = string
  default     = null
  description = "From the role's defaults/main.yml. Left null, each host gets the value Ansible builds from that host's facts."
}

variable "nginx_worker_processes" {
  type        = string
  default     = null
  description = "From the role's defaults/main.yml. Left null, each host gets the value Ansible builds from that host's facts."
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

variable "nginx_upstreams" {
  type        = list(object({ keepalive = optional(string), name = string, servers = list(string), strategy = optional(string) }))
  default     = []
  description = "From the role's defaults/main.yml. Each item is one pass of the loop that uses it."
}

variable "jinja_pools" {
  type = list(object({ hosts = list(string), members = list(object({ addr = string, port = optional(string) })), name = string, tags = optional(list(string)) }))
  default = [{
    hosts = ["a.example", "b.example weight=3", "8080"]
    members = [{
      addr = "10.0.0.1"
      port = "80"
      }, {
      addr = "10.0.0.2"
    }]
    name = "one"
    tags = ["x"]
    }, {
    hosts   = []
    members = []
    name    = "two"
  }]
  description = "From the role's defaults/main.yml. Each item is one pass of the loop that uses it."
}

variable "jinja_listens" {
  type        = list(string)
  default     = ["10.0.0.1", "10.0.0.2"]
  description = "From the role's defaults/main.yml. Each item is one pass of the loop that uses it, so the list can't hold the same value twice."
}

variable "jinja_servers" {
  type        = list(string)
  default     = null
  description = "From the role's defaults/main.yml. Each item is one pass of the loop that uses it, so the list can't hold the same value twice. Left null, it's built from jinja_area as the role builds it, in local.jinja_servers."
}

locals {
  jinja_servers = var.jinja_servers != null ? var.jinja_servers : [
    "0${var.jinja_area != "" ? ".${var.jinja_area}" : ""}.pool.ntp.org iburst",
    "1${var.jinja_area != "" ? ".${var.jinja_area}" : ""}.pool.ntp.org iburst",
  ]
}

variable "jinja_hosts" {
  type        = list(string)
  default     = null
  description = "From the role's defaults/main.yml. Each item is one pass of the loop that uses it, so the list can't hold the same value twice. Left null, it's built from jinja_area, jinja_name and jinja_note as the role builds it, in local.jinja_hosts."
}

locals {
  jinja_hosts = var.jinja_hosts != null ? var.jinja_hosts : [
    "${var.jinja_area == "" ? "${var.jinja_name}-${var.jinja_area}" : var.jinja_area}.example",
    "x:${var.jinja_note}",
  ]
}

variable "jinja_user" {
  type        = string
  default     = null
  description = "Set by the caller; otherwise __jinja_user from vars/<family>.yml, for each host's family."
}

variable "nginx_user" {
  type        = string
  default     = null
  description = "Set by the caller; otherwise __nginx_user from vars/<family>.yml, for each host's family."
}
