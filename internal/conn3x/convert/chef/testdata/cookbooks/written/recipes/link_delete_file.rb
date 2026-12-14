directory '/srv/conn3x-fixture'

file '/srv/conn3x-fixture/link' do
  content "a regular file\n"
end

link '/srv/conn3x-fixture/link' do
  action :delete
end
