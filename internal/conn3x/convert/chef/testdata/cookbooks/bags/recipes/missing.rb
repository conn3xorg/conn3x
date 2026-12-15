file '/srv/c3x-bags/missing' do
  content data_bag_item('users', 'nosuch')['shell']
end
