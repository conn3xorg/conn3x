# Defaults added after a resource took the class's first ones.
class defaults::grow {
  File { owner => 'nobody' }
  file { '/srv/conn3x-fixture/g1': content => 'g1' }
  File { mode => '0600' }
  file { '/srv/conn3x-fixture/g2': content => 'g2' }
}
