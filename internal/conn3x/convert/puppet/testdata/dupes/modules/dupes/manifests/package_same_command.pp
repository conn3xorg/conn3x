class dupes::package_same_command {
  package { 'c3xdupe': ensure => absent, provider => 'gem', command => '/usr/bin/gem' }
  package { 'c3xdupe-gem': ensure => absent, name => 'c3xdupe', provider => 'gem', command => '/usr/bin/gem' }
}
