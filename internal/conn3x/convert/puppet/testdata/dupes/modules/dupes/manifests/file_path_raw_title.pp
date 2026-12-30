# A path against a title, with a trailing /, of a file that sets path.
class dupes::file_path_raw_title {
  file { '/srv/c3xdupe/': ensure => absent, path => '/srv/c3xother' }
  file { 'c3xdupe2': ensure => absent, path => '/srv/c3xdupe' }
}
