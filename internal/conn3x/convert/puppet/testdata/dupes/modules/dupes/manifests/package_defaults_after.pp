# Resource defaults after the resources: whether they still apply.
class dupes::package_defaults_after {
  package { 'c3xdupe': ensure => absent, provider => 'gem' }
  package { 'c3xdupe-2': ensure => absent, name => 'c3xdupe' }
  Package { provider => 'gem' }
}
