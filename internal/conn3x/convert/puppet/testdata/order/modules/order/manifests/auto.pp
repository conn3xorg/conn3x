# Autorequires: a file waits for its parent directories and its owner and
# group, a user for its groups, an exec for its cwd and user.
class order::auto {
  exec { 'in-dir': command => '/bin/true', cwd => '/tmp/conn3x-order/dir', user => 'ovuser' }
  file { '/tmp/conn3x-order/dir/file': ensure => file, owner => 'ovuser', group => 'ovgroup' }
  user { 'ovuser': ensure => present, gid => 'ovgroup', groups => ['ovextra'] }
  group { 'ovextra': ensure => present }
  group { 'ovgroup': ensure => present }
  file { '/tmp/conn3x-order/dir': ensure => directory }
  file { '/tmp/conn3x-order': ensure => directory }
}
