class dupes::file_trail_dot {
  file { '/srv/c3xdupe': ensure => absent }
  file { '/srv/c3xdupe/.': ensure => absent }
}
