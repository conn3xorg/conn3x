# Each file's path and content are attributes as the recipe reads them,
# and which files a run makes, its platform branches.
directory '/srv/c3x-attrs'

file '/srv/c3x-attrs/before' do
  content node['c3x']['late']
end
node.default['c3x']['late'] = 'recipe'
file '/srv/c3x-attrs/after' do
  content node['c3x']['late']
end

file '/srv/c3x-attrs/order' do
  content "#{node['c3x']['order']} #{node['c3x']['dep']} #{node['c3x']['first']} #{node['c3x']['lexical']}"
  mode node['c3x']['mode']
end
file "/srv/c3x-attrs/#{node['c3x']['num']}" do
  content node['c3x']['interp']
end
file '/srv/c3x-attrs/level' do
  content "#{node['c3x']['level']} #{node['c3x']['lower']} #{node['c3x']['copy']}"
end

node.override['c3x']['recipe'] = 'override'
node.default['c3x']['recipe'] = 'default'
file '/srv/c3x-attrs/recipe' do
  content node['c3x']['recipe']
end

if platform_family?('debian')
  file '/srv/c3x-attrs/debian' do
    content 'debian'
  end
elsif platform?('rocky')
  file '/srv/c3x-attrs/rocky' do
    content 'rocky'
  end
else
  file '/srv/c3x-attrs/other' do
    content 'other'
  end
end

case node['platform_family']
when 'rhel', 'fedora'
  file '/srv/c3x-attrs/rhel' do
    content 'rhel'
  end
when :debian
  file '/srv/c3x-attrs/symbol' do
    content 'a symbol never equals the text Ohai gives'
  end
end

unless platform?('debian')
  file '/srv/c3x-attrs/not_debian' do
    content 'not debian'
  end
end

case node['c3x']['kind']
when 'a'
  file '/srv/c3x-attrs/kind_a' do
    content 'a'
  end
when 'b'
  file '/srv/c3x-attrs/kind_b' do
    content 'b'
  end
end
