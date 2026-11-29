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
| `jinja_secret` | `"s3cret"` |
| `jinja_note` | `"note"` |
| `jinja_text` | `"'one' 'two'\n\n'three'"` |

These take each host's OS family's value from the role's `vars/` unless you set them:

| Name | Debian and Ubuntu | Red Hat family |
| --- | --- | --- |
| `jinja_user` | `www-data` | `nginx` |
