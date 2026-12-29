# Each key is one precedence question, named by the levels that set it:
# pd and po are the policy's default and override, cd, co and fo the
# cookbook's default, override and force_override; hd and ho are hoisted
# from the policy group's key.
default['c3x']['pd_cd'] = 'cookbook'
override['c3x']['po_co'] = 'cookbook'
force_override['c3x']['fo_po'] = 'cookbook'
default['c3x']['arr'] = ['cookbook']
override['c3x']['oarr'] = ['cookbook']
default['c3x']['plain'] = 'cookbook'
default['policy_group'] = 'cookbook'
default['policy_name'] = 'cookbook'
