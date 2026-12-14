# boom, queued first, fails: Chef still runs log-a, queued after it.
execute 'boom' do
  command 'false'
  action :nothing
end

execute 'log-a' do
  command 'echo log-a >> /srv/c3x-notify/log'
  action :nothing
end

file '/srv/c3x-notify/one' do
  content "1\n"
  notifies :run, 'execute[boom]', :delayed
  notifies :run, 'execute[log-a]', :delayed
end
