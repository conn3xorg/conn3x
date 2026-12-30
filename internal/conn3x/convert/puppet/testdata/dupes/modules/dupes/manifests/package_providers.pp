# One name, two providers.
class dupes::package_providers {
  package { 'c3xdupe': ensure => absent }
  package { 'c3xdupe-gem': ensure => absent, name => 'c3xdupe', provider => 'gem' }
}
