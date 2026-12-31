class branches::order_auto::inner {
  if $facts['os']['family'] == 'RedHat' {
    file { '/srv/conn3x-fixture/zz/a': content => 'a' }
  }
}
