# A common shape: resources the converter takes, with ones it doesn't,
# apt_update and log, between them.
apt_update 'update' do
  action :periodic
end

log 'installing'

file '/srv/c3x-scope/a' do
  content "a\n"
end

log 'between' do
  message 'between a and b'
  level :info
end

file '/srv/c3x-scope/b' do
  content "b\n"
end
