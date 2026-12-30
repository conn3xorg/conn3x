class dupes::file_dotdot {
  file { '/srv/c3xdupe': ensure => absent }
  file { '/srv/y/../c3xdupe': ensure => absent }
}
