directory '/srv/conn3x-fixture'

directory '/srv/conn3x-fixture/d'

directory '/srv/conn3x-fixture/owned' do
  owner 'nobody'
  mode '0750'
end

directory '/srv/conn3x-fixture/deep/a/b' do
  recursive true
  mode '0700'
end

file '/srv/conn3x-fixture/d/plain' do
  content "hello\n"
end

file '/srv/conn3x-fixture/d/private' do
  content "not for the plan\n"
  mode 0600
  owner 'nobody'
  sensitive true
end

file 'by path' do
  path '/srv/conn3x-fixture/d/by-path'
  content 'no newline'
  mode '640'
end

cookbook_file '/srv/conn3x-fixture/d/motd' do
  source 'motd'
end

cookbook_file '/srv/conn3x-fixture/d/root.conf'

remote_file '/srv/conn3x-fixture/d/LICENSE' do
  source 'https://raw.githubusercontent.com/conn3xorg/conn3x/7b473303c4b74c994c4c8eda111a464e5b56d2e2/LICENSE'
  checksum '3f3d9e0024b1921b067d6f7f88deb4a60cbe7a78e76c64e3f1d7fc3b779b9d04'
end

link '/srv/conn3x-fixture/plain' do
  to '/srv/conn3x-fixture/d/plain'
end

link '/srv/conn3x-fixture/relative' do
  to 'd/plain'
end

file '/srv/conn3x-fixture/gone' do
  action :delete
end

link '/srv/conn3x-fixture/no-link' do
  action :delete
end

directory '/srv/conn3x-fixture/emptied'

directory '/srv/conn3x-fixture/emptied' do
  action :delete
end
