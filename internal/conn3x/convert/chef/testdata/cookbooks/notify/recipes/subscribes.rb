# one's notifications queue as Chef compiles them: log-b's subscribes,
# above it, then its own notifies, then log-c's subscribes, below it.
# log-d subscribes to a resource the run doesn't have.
execute 'log-b' do
  command 'echo log-b >> /srv/c3x-notify/log'
  action :nothing
  subscribes :run, 'file[/srv/c3x-notify/one]', :delayed
end

execute 'log-a' do
  command 'echo log-a >> /srv/c3x-notify/log'
  action :nothing
end

file '/srv/c3x-notify/one' do
  content "1\n"
  notifies :run, 'execute[log-a]', :delayed
end

execute 'log-c' do
  command 'echo log-c >> /srv/c3x-notify/log'
  action :nothing
  subscribes :run, 'file[/srv/c3x-notify/one]', :delayed
end

execute 'log-d' do
  command 'echo log-d >> /srv/c3x-notify/log'
  action :nothing
  subscribes :run, 'file[/srv/c3x-notify/nowhere]', :delayed
end
