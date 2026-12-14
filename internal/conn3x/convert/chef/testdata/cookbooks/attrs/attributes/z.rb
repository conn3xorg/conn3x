# Loaded last: the rest load in lexical order after default.rb.
default['c3x']['lexical'] = 'z.rb'
# A read takes the value set so far, not the one the run ends with.
default['c3x']['copy'] = node['c3x']['level']
default['c3x']['interp'] = "v#{node['c3x']['num']}-#{node['c3x']['sym']}"
