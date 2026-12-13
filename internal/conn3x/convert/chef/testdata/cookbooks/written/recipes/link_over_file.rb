directory '/srv/conn3x-fixture'

file '/srv/conn3x-fixture/target' do
  content "target\n"
end

file '/srv/conn3x-fixture/link' do
  content "a regular file\n"
end

link '/srv/conn3x-fixture/link' do
  to '/srv/conn3x-fixture/target'
end
