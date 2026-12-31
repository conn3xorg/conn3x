# An exec requires a class declared after a file, whose only resource is
# in a branch on facts: on every host it waits for the file.
class branches::order_late {
  exec { '/bin/cp /srv/conn3x-fixture/d/x /srv/conn3x-fixture/e': creates => '/srv/conn3x-fixture/e', require => Class['branches::order_late::inner'] }
  file { '/srv/conn3x-fixture/d/x': content => 'x' }
  include branches::order_late::inner
  if $facts['os']['family'] == 'RedHat' {
    file { '/srv/conn3x-fixture/d': ensure => directory }
  }
}
