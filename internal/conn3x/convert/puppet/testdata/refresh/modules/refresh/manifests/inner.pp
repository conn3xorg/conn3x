class refresh::inner {
  include refresh::loose
  service { 'b':
    ensure => running,
  }
  exec { 'inner':
    command     => '/bin/echo inner >> /srv/conn3x-fixture/log',
    refreshonly => true,
  }
}
