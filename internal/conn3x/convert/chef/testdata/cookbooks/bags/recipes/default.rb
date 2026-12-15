file '/srv/c3x-bags/shell' do
  content data_bag_item('users', 'deploy')['shell']
end

file '/srv/c3x-bags/nested' do
  content data_bag_item('users', 'deploy')['nested']['k']
end

file '/srv/c3x-bags/id' do
  content data_bag_item('users', 'renamed')['id']
end

file '/srv/c3x-bags/by_attr' do
  content data_bag_item(node['c3x']['bag'], 'deploy')['shell']
end

file '/srv/c3x-bags/noid' do
  content data_bag_item('users', 'noid')['id']
end

file '/srv/c3x-bags/symbol' do
  content data_bag_item('users', 'deploy')[:nested][:k]
end

file '/srv/c3x-bags/dotted' do
  content data_bag_item('users', 'dot.ted')['shell']
end

file '/srv/c3x-bags/wrapped' do
  content data_bag_item('users', 'wrapped')['shell']
end

template '/srv/c3x-bags/tmpl' do
  source 'bag.erb'
  variables(shell: data_bag_item('users', 'deploy')['shell'], groups: data_bag_item('users', 'deploy')['groups'],
            nested: data_bag_item('users', 'deploy')['nested'])
end
