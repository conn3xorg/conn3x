# Each one's name is the other's title.
class dupes::user_cross {
  user { 'c3xa': ensure => present, name => 'c3xb' }
  user { 'c3xb': ensure => present, name => 'c3xa' }
}
