class dupes::file_name {
  file { '/srv/c3xdupe': ensure => absent }
  file { 'c3xdupe2': ensure => absent, name => '/srv/c3xdupe' }
}
