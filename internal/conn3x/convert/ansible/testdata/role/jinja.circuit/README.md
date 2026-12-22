# circuit-jinja

A [Conn3x](https://conn3x.org) circuit converted from the Ansible role `jinja` by `conn3x convert ansible -role`.

Every task converted.

## Usage

```hcl
module "jinja" {
  source = "./circuit-jinja"

  hosts = {
    web1 = "203.0.113.10"
  }

  ssh_private_key_file = "~/.ssh/id_ed25519"

  # Values the role withholds, secrets or ones free text such as a command line or a template reads; set them yourself.
  jinja_secret = var.jinja_secret
}
```

Then run `conn3x init` and `conn3x apply`.

## Variables

`hosts` and the `ssh_` variables say where to log in and how; see `variables.tf`. The rest are the role's defaults:

| Name | Default |
| --- | --- |
| `jinja_flag` | `false` |
| `jinja_name` | `"web"` |
| `jinja_number` | `0` |
| `jinja_switch` | `"yes"` |
| `varnish_config_path` | `"/etc/varnish"` |
| `varnish_listen_address` | `""` |
| `varnish_listen_port` | `"80"` |
| `varnish_admin_listen_host` | `"127.0.0.1"` |
| `varnish_admin_listen_port` | `"6082"` |
| `varnish_storage` | `"file,/var/lib/varnish/varnish_storage.bin,256M"` |
| `varnishd_extra_options` | `""` |
| `php_opcache_zend_extension` | `"opcache.so"` |
| `php_opcache_enable` | `"1"` |
| `php_opcache_enable_cli` | `"0"` |
| `php_opcache_memory_consumption` | `"96"` |
| `php_opcache_interned_strings_buffer` | `"16"` |
| `php_opcache_max_accelerated_files` | `"4096"` |
| `php_opcache_max_wasted_percentage` | `"5"` |
| `php_opcache_validate_timestamps` | `"1"` |
| `php_opcache_revalidate_path` | `"0"` |
| `php_opcache_revalidate_freq` | `"2"` |
| `php_opcache_max_file_size` | `"0"` |
| `php_opcache_blacklist_filename` | `""` |
| `jinja_on` | `true` |
| `jinja_secret` | (withheld: set it yourself) |
| `jinja_note` | `"note"` |
| `jinja_text` | `"'one' 'two'\n\n'three'"` |
| `nginx_worker_connections` | `"1024"` |
| `nginx_multi_accept` | `"off"` |
| `nginx_error_log` | `"/var/log/nginx/error.log warn"` |
| `nginx_access_log` | `"/var/log/nginx/access.log main buffer=16k flush=2m"` |
| `nginx_sendfile` | `"on"` |
| `nginx_tcp_nopush` | `"on"` |
| `nginx_tcp_nodelay` | `"on"` |
| `nginx_keepalive_timeout` | `"75"` |
| `nginx_keepalive_requests` | `"600"` |
| `nginx_server_tokens` | `"on"` |
| `nginx_client_max_body_size` | `"64m"` |
| `nginx_server_names_hash_bucket_size` | `"64"` |
| `nginx_proxy_cache_path` | `""` |
| `nginx_extra_conf_options` | `""` |
| `nginx_extra_http_options` | `""` |
| `nginx_log_format` | `"'$remote_addr - $remote_user [$time_local] \"$request\" '\n'$status $body_bytes_sent \"$http_referer\" '\n'\"$http_user_agent\" \"$http_x_forwarded_for\"'"` |
| `jinja_version` | `"3.12.2"` |
| `jinja_listen` | `"127.0.0.1"` |
| `jinja_panic` | `false` |
| `jinja_awake` | `true` |
| `jinja_area` | `""` |
| `jinja_greeting` | `var.jinja_name != "" ? "hi ${var.jinja_name}" : "nobody"` |

OpenTofu stores every string in Unicode NFC, so a value you pass with `e` followed by U+0301 reaches the host as `é`, U+00E9, where Ansible writes it as given.

These take each host's OS family's value from the role's `vars/` unless you set them:

| Name | Debian and Ubuntu | Red Hat family |
| --- | --- | --- |
| `jinja_user` | `www-data` | `nginx` |
| `nginx_user` | `www-data` | `nginx` |

These are built on each host from its facts, as Ansible builds them, unless you set them: `jinja_cpu_note`, `jinja_cpus`, `nginx_worker_processes`. processor_vcpus is counted from the host's /proc/cpuinfo at plan time, as Ansible counts it, so the host has to be up then.
