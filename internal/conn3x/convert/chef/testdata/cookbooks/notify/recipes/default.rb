# The recipe chef.gen.sh applies over and over, changing the host in
# between, and TestConvertChefNotify applies converted. The c3x-a, c3x-b
# and c3x-c units log each start, stop and reload, and the commands log
# their names, so the log says what Chef ran and in what order.

# Reloaded right here, before the resources below.
file '/srv/c3x-notify/b.conf' do
  content "b\n"
  notifies :reload, 'service[c3x-b]', :immediately
end

service 'c3x-b' do
  action :start
end

# Restarted at the end of the run, even when the start below started it.
file '/srv/c3x-notify/a.conf' do
  content "a\n"
  notifies :restart, 'service[c3x-a]'
end

service 'c3x-a' do
  action :start
end

# Fails while halt is there, with c3x-a's restart queued.
execute 'after' do
  command 'test ! -e /srv/c3x-notify/halt && echo after >> /srv/c3x-notify/log && touch /srv/c3x-notify/made'
  creates '/srv/c3x-notify/made'
end

# Runs log-c, then restarts c3x-c, at the end of the run.
file '/srv/c3x-notify/c.conf' do
  content "c\n"
  notifies :run, 'execute[log-c]', :delayed
end

service 'c3x-c' do
  action :nothing
  subscribes :restart, 'file[/srv/c3x-notify/c.conf]', :delayed
end

execute 'log-c' do
  command 'echo log-c >> /srv/c3x-notify/log'
  action :nothing
end
