class branches::order_class::inner {
  if $facts['os']['family'] == 'RedHat' {
    file { '/srv/conn3x-fixture/a': content => 'a', require => File['/srv/conn3x-fixture/z'] }
  }
}
