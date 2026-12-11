package 'nginx'

service 'nginx' do
  action [:enable, :start]
end

package 'telnet' do
  action :remove
end

package 'ca-certificates' do
  action :upgrade
end
