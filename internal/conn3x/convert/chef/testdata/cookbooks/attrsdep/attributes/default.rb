# Chef loads the attribute files of a cookbook's dependencies first, so
# attrs, which depends on this, sets order after it.
default['c3x']['order'] = 'attrsdep'
default['c3x']['dep'] = 'attrsdep'
