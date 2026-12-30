class dupes::package_same_provider {
  package { 'c3xdupe': ensure => absent, provider => 'gem' }
  package { 'c3xdupe-gem': ensure => absent, name => 'c3xdupe', provider => 'gem' }
}
