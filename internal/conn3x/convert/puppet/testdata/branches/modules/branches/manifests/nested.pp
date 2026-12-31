# A test on facts inside another.
class branches::nested {
  if $facts['os']['family'] == 'RedHat' {
    if $facts['os']['release']['major'] == '10' {
      file { '/srv/conn3x-fixture/el10': content => 'el10' }
    } else {
      file { '/srv/conn3x-fixture/el_other': content => 'el_other' }
    }
  }
}
