class dupes::file_slash {
  file { '/srv/c3xdupe': ensure => absent }
  file { '/srv/c3xdupe/': ensure => absent }
}
