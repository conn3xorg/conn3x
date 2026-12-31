# A require on a class whose only resource is in a branch on facts, and
# requires another resource in such a branch.
class branches::order_class {
  include branches::order_class::inner
  file { '/srv/conn3x-fixture/y': content => 'y', require => Class['branches::order_class::inner'] }
  exec { '/bin/cp /srv/conn3x-fixture/y /srv/conn3x-fixture/e': creates => '/srv/conn3x-fixture/e' }
  if $facts['os']['family'] == 'RedHat' {
    file { '/srv/conn3x-fixture/z': content => 'z' }
  }
}
