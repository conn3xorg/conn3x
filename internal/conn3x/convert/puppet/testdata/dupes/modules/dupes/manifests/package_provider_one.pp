# A provider on the titled one only.
class dupes::package_provider_one {
  package { 'c3xdupe': ensure => absent, provider => 'gem' }
  package { 'c3xdupe-2': ensure => absent, name => 'c3xdupe' }
}
