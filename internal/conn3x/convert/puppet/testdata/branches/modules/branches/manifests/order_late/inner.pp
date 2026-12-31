class branches::order_late::inner {
  if $facts['os']['family'] == 'RedHat' {
    file { '/srv/conn3x-fixture/k': content => 'k' }
  }
}
