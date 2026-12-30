# One name and provider, two commands.
class dupes::package_command {
  package { 'c3xdupe': ensure => absent, provider => 'gem', command => '/usr/bin/gem' }
  package { 'c3xdupe-gem': ensure => absent, name => 'c3xdupe', provider => 'gem', command => '/opt/c3x/gem' }
}
