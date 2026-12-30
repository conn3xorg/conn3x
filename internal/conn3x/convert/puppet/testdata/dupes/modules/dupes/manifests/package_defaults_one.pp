# Resource defaults give one of the two its provider.
class dupes::package_defaults_one {
  Package { provider => 'gem' }
  package { 'c3xdupe': ensure => absent, provider => 'pip' }
  package { 'c3xdupe-2': ensure => absent, name => 'c3xdupe' }
}
