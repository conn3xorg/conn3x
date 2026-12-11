if platform_family?('debian')
  apt_repository 'nginx' do
    uri 'https://nginx.org/packages/debian'
    components ['nginx']
    key 'nginx_signing.key'
  end
elsif platform_family?('rhel')
  yum_repository 'nginx' do
    baseurl 'https://nginx.org/packages/rhel/$releasever/$basearch/'
    gpgkey 'https://nginx.org/keys/nginx_signing.key'
  end
end

node.default['nginx']['repo'] = true

execute 'apt-get update' do
  command 'apt-get update'
  not_if 'test -f /var/lib/apt/periodic/update-success-stamp', cwd: '/'
  only_if { platform_family?('debian') }
end
