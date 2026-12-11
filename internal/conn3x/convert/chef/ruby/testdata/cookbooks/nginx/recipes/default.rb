#
# Cookbook:: nginx
# Recipe:: default
#
include_recipe 'nginx::repo'

package 'nginx'

template '/etc/nginx/nginx.conf' do
  source 'nginx.conf.erb'
  mode '0644'
  owner 'root'
  group 'root'
  variables(workers: node['nginx']['workers'])
  notifies :reload, 'service[nginx]', :delayed
end

directory node['nginx']['log_dir'] do
  owner node['nginx']['user']
  mode 0755
  recursive true
end

service 'nginx' do
  action [:enable, :start]
end
