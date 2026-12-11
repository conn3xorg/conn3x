# Attributes the nginx recipes read.
default['nginx']['workers'] = 4
default['nginx']['port'] = 80
default['nginx']['user'] = 'www-data'
default['nginx']['packages'] = %w(nginx nginx-common)
default['nginx']['log_dir'] = "#{node['nginx']['prefix']}/log"

case node['platform_family']
when 'rhel', 'fedora'
  default['nginx']['user'] = 'nginx'
when 'debian'
  override['nginx']['conf_dir'] = '/etc/nginx'
end

force_default['nginx']['gzip'] = { 'level' => 6, types: ['text/css'] }
