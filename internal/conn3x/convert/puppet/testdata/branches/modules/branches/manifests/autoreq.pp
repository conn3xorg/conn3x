# A file autorequires its parent directory, which only a branch on facts
# declares, and an exec after it copies the file.
class branches::autoreq {
  file { '/srv/conn3x-fixture/d/x': content => 'x' }
  exec { '/bin/cp /srv/conn3x-fixture/d/x /srv/conn3x-fixture/copied': creates => '/srv/conn3x-fixture/copied' }
  if $facts['os']['family'] == 'RedHat' {
    file { '/srv/conn3x-fixture/d': ensure => directory }
  }
}
