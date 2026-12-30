# Resource defaults give both one provider.
class dupes::package_defaults {
  Package { provider => 'gem' }
  package { 'c3xdupe': ensure => absent }
  package { 'c3xdupe-2': ensure => absent, name => 'c3xdupe' }
}
