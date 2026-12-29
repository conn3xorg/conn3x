file '/srv/c3x-policy/pd_cd' do
  content node['c3x']['pd_cd']
end

file '/srv/c3x-policy/po_co' do
  content node['c3x']['po_co']
end

file '/srv/c3x-policy/fo_po' do
  content node['c3x']['fo_po']
end

file '/srv/c3x-policy/hd' do
  content node['c3x']['hd']
end

file '/srv/c3x-policy/ho' do
  content node['c3x']['ho']
end

file '/srv/c3x-policy/plain' do
  content node['c3x']['plain']
end

file '/srv/c3x-policy/group' do
  content node['prod']['c3x']['hd']
end

file '/srv/c3x-policy/policy_group' do
  content node['policy_group']
end

file '/srv/c3x-policy/policy_name' do
  content node['policy_name']
end

file '/srv/c3x-policy/chef_environment' do
  content node['chef_environment']
end
