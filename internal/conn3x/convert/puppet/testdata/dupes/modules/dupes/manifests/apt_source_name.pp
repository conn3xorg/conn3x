# With puppetlabs-apt.
class dupes::apt_source_name {
  apt::source { 'c3xdupe': ensure => absent, location => 'http://deb.example.invalid/debian' }
  apt::source { 'c3xdupe2': ensure => absent, name => 'c3xdupe', location => 'http://deb.example.invalid/debian' }
}
