class dupes::package {
  package { 'c3xdupe': ensure => absent }
  package { 'c3xdupe2': ensure => absent, name => 'c3xdupe' }
}
