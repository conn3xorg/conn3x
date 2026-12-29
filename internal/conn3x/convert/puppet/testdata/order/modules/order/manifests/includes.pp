# include splices a class in where it's first declared, and adds nothing
# the second time; require also orders the class before this one.
class order::includes {
  notify { 'i1': }
  include order::inc_a
  notify { 'i2': }
  include order::inc_a
  class { 'order::inc_b': message => 'from includes' }
  notify { 'i3': }
  require order::inc_c
}
