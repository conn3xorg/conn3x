class dupes::file {
  file { '/srv/c3xdupe': ensure => absent }
  file { 'c3xdupe2': ensure => absent, path => '/srv/c3xdupe' }
}
