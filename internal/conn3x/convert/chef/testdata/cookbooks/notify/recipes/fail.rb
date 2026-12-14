# boom fails after one queued log-a: Chef still runs log-a.
execute 'log-a' do
  command 'echo log-a >> /srv/c3x-notify/log'
  action :nothing
end

file '/srv/c3x-notify/one' do
  content "1\n"
  notifies :run, 'execute[log-a]', :delayed
end

execute 'boom' do
  command 'false'
  creates '/srv/c3x-notify/never'
end
