directory '/srv/conn3x-fixture'

file '/srv/conn3x-fixture/f' do
  content "first\n"
  mode '0600'
end

file '/srv/conn3x-fixture/f' do
  content "second\n"
end
