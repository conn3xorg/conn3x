# Which resources this makes depends on Ruby the converter doesn't run.
users = data_bag('users')

users.each do |name|
  u = data_bag_item('users', name)
  user name do
    shell u['shell']
  end
end

bash 'migrate' do
  cwd '/srv/app'
  code <<-EOH
    ./bin/migrate --env "#{node.chef_environment}"
  EOH
end

file '/etc/motd' do
  content "Welcome to #{node['hostname']}\n"
end
