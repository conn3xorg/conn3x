# With path set, the title is held as written: these are two files.
class dupes::file_title_raw {
  file { '/srv/c3xdupe/': ensure => absent, path => '/srv/c3xother' }
  file { '/srv/c3xdupe': ensure => absent }
}
