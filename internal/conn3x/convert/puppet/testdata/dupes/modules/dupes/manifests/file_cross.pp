# The second's path is the first's title.
class dupes::file_cross {
  file { '/srv/c3xdupe': ensure => absent, path => '/srv/c3xother' }
  file { 'c3xdupe2': ensure => absent, path => '/srv/c3xdupe' }
}
