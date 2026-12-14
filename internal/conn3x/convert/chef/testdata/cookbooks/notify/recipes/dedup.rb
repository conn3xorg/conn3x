# Three resources that change queue log-a, and the last log-b too: Chef
# runs log-a once.
execute 'log-a' do
  command 'echo log-a >> /srv/c3x-notify/log'
  action :nothing
end

execute 'log-b' do
  command 'echo log-b >> /srv/c3x-notify/log'
  action :nothing
end

file '/srv/c3x-notify/one' do
  content "1\n"
  notifies :run, 'execute[log-a]', :delayed
end

file '/srv/c3x-notify/two' do
  content "2\n"
  notifies :run, 'execute[log-a]', :delayed
end

file '/srv/c3x-notify/three' do
  content "3\n"
  notifies :run, 'execute[log-a]', :delayed
  notifies :run, 'execute[log-b]', :delayed
end
