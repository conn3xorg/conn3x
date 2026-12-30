class dupes::service {
  service { 'c3xdupe': ensure => stopped }
  service { 'c3xdupe2': ensure => stopped, name => 'c3xdupe' }
}
