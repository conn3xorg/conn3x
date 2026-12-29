# The class TestConvertClass converts.
class web (
  String $package = 'nginx',
  Boolean $manage_service = true,
  String $version = 'latest',
) {
  package { $package: ensure => $version }
  package { ['curl', 'git']: }
  package { 'telnet': ensure => absent }
  package { 'pinned': ensure => '1.2.3' }
  if $manage_service and $package == 'NGINX' {
    service { 'nginx':
      ensure  => running,
      enable  => true,
      require => Package[$package],
    }
  }
  service { 'debug-shell': ensure => stopped, enable => mask }
  file { '/etc/motd': content => 'hi' }
  include web::extra
  web::site { 'shop': }
  Package['git'] <- Service['debug-shell']
}
