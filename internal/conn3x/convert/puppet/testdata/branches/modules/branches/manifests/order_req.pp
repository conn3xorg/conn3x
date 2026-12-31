# A require on a file that autorequires a directory only a branch on facts
# declares: the exec after them goes before them on the hosts that
# declare it.
class branches::order_req {
  file { '/srv/conn3x-fixture/d/x': content => 'x' }
  file { '/srv/conn3x-fixture/y': content => 'y', require => File['/srv/conn3x-fixture/d/x'] }
  exec { '/bin/cp /srv/conn3x-fixture/y /srv/conn3x-fixture/e': creates => '/srv/conn3x-fixture/e' }
  if $facts['os']['family'] == 'RedHat' {
    file { '/srv/conn3x-fixture/d': ensure => directory }
  }
}
