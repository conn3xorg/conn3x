# one runs log-b right away, so its handler is written first; two runs
# log-a, then log-b, right away, in the order its block gives them.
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
  notifies :run, 'execute[log-b]', :immediately
end

file '/srv/c3x-notify/two' do
  content "2\n"
  notifies :run, 'execute[log-a]', :immediately
  notifies :run, 'execute[log-b]', :immediately
end

file '/srv/c3x-notify/three' do
  content "3\n"
end
