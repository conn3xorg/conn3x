# Resource defaults give the second the provider the first sets.
class dupes::package_defaults_same {
  Package { provider => 'gem' }
  package { 'c3xdupe': ensure => absent, provider => 'gem' }
  package { 'c3xdupe-2': ensure => absent, name => 'c3xdupe' }
}
