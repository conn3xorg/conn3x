class dupes::file_titles_both {
  file { '/srv/./c3xdupe': ensure => absent, path => '/srv/c3xa' }
  file { '/srv//c3xdupe': ensure => absent, path => '/srv/c3xb' }
}
