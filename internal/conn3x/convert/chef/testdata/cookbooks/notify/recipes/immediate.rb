# two runs log-a right away, then three queues it for the end: Chef runs
# it twice, before and after mark.
execute 'log-a' do
  command 'echo log-a >> /srv/c3x-notify/log'
  action :nothing
end

file '/srv/c3x-notify/two' do
  content "2\n"
  notifies :run, 'execute[log-a]', :immediately
end

execute 'mark' do
  command 'echo mark >> /srv/c3x-notify/log && touch /srv/c3x-notify/marked'
  creates '/srv/c3x-notify/marked'
end

file '/srv/c3x-notify/three' do
  content "3\n"
  notifies :run, 'execute[log-a]', :delayed
end
