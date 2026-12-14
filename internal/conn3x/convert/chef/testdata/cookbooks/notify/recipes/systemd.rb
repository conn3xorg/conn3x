# What the systemd provider runs for each, with c3x-a, c3x-b and c3x-c
# running and c3x-d stopped.
file '/srv/c3x-notify/trigger' do
  content "1\n"
  notifies :restart, 'service[c3x-a]', :delayed
  notifies :restart, 'service[c3x-b]', :delayed
  notifies :reload, 'service[c3x-c]', :delayed
  notifies :reload, 'service[c3x-d]', :delayed
end

service 'c3x-a' do
  action :nothing
end

service 'c3x-b' do
  supports restart: false
  action :nothing
end

service 'c3x-c' do
  supports reload: false
  action :nothing
end

service 'c3x-d' do
  action :nothing
end
