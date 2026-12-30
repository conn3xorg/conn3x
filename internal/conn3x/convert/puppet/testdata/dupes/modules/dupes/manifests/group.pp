class dupes::group {
  group { 'c3xdupe': ensure => present }
  group { 'c3xdupe2': ensure => present, name => 'c3xdupe' }
}
