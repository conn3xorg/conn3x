# The name attribute first, then the title.
class dupes::user_rev {
  user { 'c3xdupe2': ensure => present, name => 'c3xdupe' }
  user { 'c3xdupe': ensure => present }
}
