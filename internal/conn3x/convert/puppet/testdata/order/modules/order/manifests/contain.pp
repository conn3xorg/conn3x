# A relationship with a class reaches what it contains, and what the
# classes it contains contain, but not the classes it only includes.
class order::contain {
  notify { 'waits': require => Class['order::outer'] }
  notify { 'first': }
  include order::outer
  notify { 'last': }
}
