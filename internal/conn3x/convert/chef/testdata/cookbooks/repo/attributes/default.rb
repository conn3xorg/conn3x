# Each key is one precedence question, named by the levels that set it:
# rd and ro are a role's default and override, ed and eo an
# environment's, cd, co and fo the cookbook's default, override and
# force_override, and n the node's normal.
default['c3x']['who'] = 'repo'
default['c3x']['ed_cd'] = 'cookbook'
default['c3x']['rd_ed'] = 'cookbook'
override['c3x']['co_eo'] = 'cookbook'
force_override['c3x']['fo_eo'] = 'cookbook'
default['c3x']['arr'] = ['cookbook']
override['c3x']['oarr'] = ['cookbook']
default['c3x']['plain'] = 'same'
