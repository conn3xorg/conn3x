class web::extra {
  package { 'vim': ensure => purged }
  service { 'other': ensure => running, hasrestart => true }
  service { 'quiet': }
  case $facts['os']['family'] {
    'RedHat': { package { 'yum-utils': } }
    default: { }
  }
  service { 'reloaded': ensure => running }
  File['/etc/motd'] ~> Service['reloaded']
}
