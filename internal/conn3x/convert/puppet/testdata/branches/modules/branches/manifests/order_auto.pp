# The same, the class's resource autorequiring the directory instead.
class branches::order_auto {
  include branches::order_auto::inner
  file { '/srv/conn3x-fixture/y': content => 'y', require => Class['branches::order_auto::inner'] }
  exec { '/bin/cp /srv/conn3x-fixture/y /srv/conn3x-fixture/e': creates => '/srv/conn3x-fixture/e' }
  if $facts['os']['family'] == 'RedHat' {
    file { '/srv/conn3x-fixture/zz': ensure => directory }
  }
}
