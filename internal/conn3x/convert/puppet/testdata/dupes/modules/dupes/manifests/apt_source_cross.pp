class dupes::apt_source_cross {
  apt::source { 'c3xa': ensure => absent, name => 'c3xb', location => 'http://deb.example.invalid/debian' }
  apt::source { 'c3xc': ensure => absent, name => 'c3xa', location => 'http://deb.example.invalid/debian' }
}
