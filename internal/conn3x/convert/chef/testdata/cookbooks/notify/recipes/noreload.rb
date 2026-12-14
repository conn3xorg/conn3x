# c3x-e runs but has no ExecReload, so it can't reload.
file '/srv/c3x-notify/trigger' do
  content "1\n"
  notifies :reload, 'service[c3x-e]', :delayed
end

service 'c3x-e' do
  action :nothing
end
