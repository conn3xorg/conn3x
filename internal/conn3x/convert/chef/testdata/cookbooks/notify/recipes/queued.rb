# one queues log-a for the end before two runs it right away: Chef runs it
# after two, and again at the end, where a flush after two would run it
# there only.
execute 'log-a' do
  command 'echo log-a >> /srv/c3x-notify/log'
  action :nothing
end

file '/srv/c3x-notify/one' do
  content "1\n"
  notifies :run, 'execute[log-a]', :delayed
end

file '/srv/c3x-notify/two' do
  content "2\n"
  notifies :run, 'execute[log-a]', :immediately
end

execute 'mark' do
  command 'echo mark >> /srv/c3x-notify/log && touch /srv/c3x-notify/marked'
  creates '/srv/c3x-notify/marked'
end
