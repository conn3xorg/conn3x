default['c3x']['order'] = 'attrs'
default['c3x']['first'] = 'default.rb'
default['c3x']['lexical'] = 'default.rb'
default['c3x']['num'] = 3
default['c3x']['sym'] = :on
default['c3x']['mode'] = '0640'
default['c3x']['late'] = 'attribute file'
default['c3x']['kind'] = 'b'

# Each level over the one before it.
default['c3x']['level'] = 'default'
force_default['c3x']['level'] = 'force_default'
normal['c3x']['level'] = 'normal'
override['c3x']['level'] = 'override'
force_override['c3x']['level'] = 'force_override'
default['c3x']['lower'] = 'default'
force_default['c3x']['lower'] = 'force_default'
normal['c3x']['lower'] = 'normal'

# Hashes merge key by key across levels.
default['c3x']['hash'] = { 'x' => 1, 'y' => 2 }
override['c3x']['hash']['y'] = 3

# Arrays set at more than one level.
default['c3x']['arr_dd'] = %w(a b)
default['c3x']['arr_dfd'] = %w(a b)
force_default['c3x']['arr_dfd'] = %w(c)
default['c3x']['arr_dn'] = %w(a b)
normal['c3x']['arr_dn'] = %w(c)
default['c3x']['arr_do'] = %w(a b)
override['c3x']['arr_do'] = %w(c)
normal['c3x']['arr_no'] = %w(a b)
override['c3x']['arr_no'] = %w(c)
override['c3x']['arr_ofo'] = %w(a b)
force_override['c3x']['arr_ofo'] = %w(c)
default['c3x']['arr_in']['l'] = %w(a b)
override['c3x']['arr_in']['l'] = %w(c)
override['c3x']['arr_in']['m'] = 1
default['c3x']['arr_same'] = %w(a b)
override['c3x']['arr_same'] = %w(a b)
default['c3x']['arr_dfd_dup'] = %w(a b b)
force_default['c3x']['arr_dfd_dup'] = %w(c b c)
override['c3x']['arr_ofo_dup'] = %w(a b)
force_override['c3x']['arr_ofo_dup'] = %w(b c)
default['c3x']['arr_dfd_in']['l'] = %w(a)
force_default['c3x']['arr_dfd_in']['l'] = %w(b)
default['c3x']['arr_dfd_hash'] = [{ 'k' => 1 }]
force_default['c3x']['arr_dfd_hash'] = [{ 'k' => 1 }, { 'k' => 2 }]
default['c3x']['arr_single_dup'] = %w(a a)
default['c3x']['mix_dfd'] = %w(a)
force_default['c3x']['mix_dfd'] = 'b'
default['c3x']['nil_dfd'] = 'a'
force_default['c3x']['nil_dfd'] = nil
normal['c3x']['nil_no'] = 'a'
override['c3x']['nil_no'] = nil

# Ohai's, which differ by host.
default['c3x']['plat'] = node['platform']
case node['platform_family']
when 'debian'
  default['c3x']['branch'] = 'debian'
when 'rhel'
  default['c3x']['branch'] = 'rhel'
end
