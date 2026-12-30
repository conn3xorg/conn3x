class dupes::host_name {
  host { 'c3xdupe': ensure => absent, ip => '192.0.2.1' }
  host { 'c3xdupe2': ensure => absent, name => 'c3xdupe', ip => '192.0.2.1' }
}
