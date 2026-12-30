class dupes::host_cross {
  host { 'c3xa': ensure => absent, name => 'c3xb', ip => '192.0.2.1' }
  host { 'c3xc': ensure => absent, name => 'c3xa', ip => '192.0.2.1' }
}
